use crate::config::{
    SecretRef, StickyKeySpec, TransportConfig, UpstreamTarget, DEFAULT_CONNECT_TIMEOUT_MS,
    DEFAULT_READ_TIMEOUT_SECS,
};
use crate::filters::{
    build_error_envelope_json, resolve_request_id, AuthOutcome, CompiledErrorEnvelope,
    RateLimitDecision,
};
use crate::hybrid::CompiledHybridUpstream;
use crate::metrics::MetricsRegistry;
use crate::proxy::route::{uds_path_string, CompiledRouter, RouteResolution};
use crate::telemetry;
use crate::vault::SecretStore;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::*;
use pingora::protocols::{TcpKeepalive, ALPN};
use pingora::proxy::FailToProxy;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub fn default_tcp_keepalive() -> TcpKeepalive {
    TcpKeepalive {
        idle: Duration::from_secs(60),
        interval: Duration::from_secs(15),
        count: 4,
        #[cfg(target_os = "linux")]
        user_timeout: Duration::from_secs(60),
    }
}

async fn resolve_socket_addr(addr: &str) -> pingora::Result<SocketAddr> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Ok(sock);
    }
    let mut iter = tokio::net::lookup_host(addr).await.map_err(|e| {
        Error::explain(
            ErrorType::ConnectError,
            format!("Failed to resolve upstream '{}': {}", addr, e),
        )
    })?;
    iter.next().ok_or_else(|| {
        Error::explain(
            ErrorType::ConnectError,
            format!("No socket addresses resolved for upstream '{}'", addr),
        )
    })
}

#[derive(Debug, Clone)]
pub struct FallbackCandidate {
    pub upstream_ref: Arc<CompiledHybridUpstream>,
    pub name: String,
    pub upstream: UpstreamTarget,
    pub transport: TransportConfig,
    pub rewrite_host: Option<String>,
    pub headers_up: Vec<(String, SecretRef)>,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub flush_immediately: bool,
    pub fallback_on_status: Vec<u16>,
    pub fallback_on_headers: Vec<(String, String)>,
}

impl FallbackCandidate {
    fn from_hybrid(up: Arc<CompiledHybridUpstream>) -> Self {
        Self {
            name: up.name.clone(),
            upstream: up.target.clone(),
            transport: up.transport.clone(),
            rewrite_host: up.rewrite_host.clone(),
            headers_up: up.headers_up.clone(),
            connect_timeout: Duration::from_millis(up.connect_timeout_ms),
            read_timeout: Duration::from_millis(up.read_timeout_ms),
            flush_immediately: up.flush_immediately,
            fallback_on_status: up.fallback_on_status.clone(),
            fallback_on_headers: up.fallback_on_headers.clone(),
            upstream_ref: up,
        }
    }
}

pub struct FluxgateProxy {
    pub router: Arc<ArcSwap<CompiledRouter>>,
    pub https_enabled: bool,
    pub metrics: Option<Arc<MetricsRegistry>>,
    pub secret_store: Option<Arc<SecretStore>>,
}

pub struct FluxgateCtx {
    pub upstream: Option<UpstreamTarget>,
    pub transport: TransportConfig,
    pub rewrite_host: Option<String>,
    pub headers_up: Vec<(String, SecretRef)>,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub flush_immediately: bool,
    pub host: String,
    pub request_id: String,
    pub verified_tenant: Option<String>,
    pub error_envelope: Option<CompiledErrorEnvelope>,
    pub envelope_rewrite_status: Option<u16>,
    pub envelope_retry_after: Option<String>,
    pub route_label: &'static str,
    pub hybrid_pool_id: Option<String>,
    pub hybrid_active_upstream: Option<Arc<CompiledHybridUpstream>>,
    pub hybrid_attempt_start: Option<Instant>,
    pub hybrid_upstream_name: Option<String>,
    pub hybrid_used_fallback: bool,
    pub hybrid_fallback_reason: Option<&'static str>,
    pub fallback_queue: VecDeque<FallbackCandidate>,
    pub fallback_on_status: Vec<u16>,
    pub fallback_on_headers: Vec<(String, String)>,
    pub pending_fallback_reason: Option<&'static str>,
    pub pending_fallback_status: Option<u16>,
    pub start_time: Instant,
    pub active_counted: bool,
    pub trace_span: telemetry::RequestSpan,
}

impl Drop for FluxgateCtx {
    fn drop(&mut self) {
        if let Some(up) = self.hybrid_active_upstream.take() {
            up.dec_in_flight();
        }
    }
}

impl Default for FluxgateCtx {
    fn default() -> Self {
        Self {
            upstream: None,
            transport: TransportConfig::default(),
            rewrite_host: None,
            headers_up: Vec::new(),
            connect_timeout: Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS),
            read_timeout: Duration::from_secs(DEFAULT_READ_TIMEOUT_SECS),
            flush_immediately: false,
            host: String::new(),
            request_id: String::new(),
            verified_tenant: None,
            error_envelope: None,
            envelope_rewrite_status: None,
            envelope_retry_after: None,
            route_label: "unknown",
            hybrid_pool_id: None,
            hybrid_active_upstream: None,
            hybrid_attempt_start: None,
            hybrid_upstream_name: None,
            hybrid_used_fallback: false,
            hybrid_fallback_reason: None,
            fallback_queue: VecDeque::new(),
            fallback_on_status: Vec::new(),
            fallback_on_headers: Vec::new(),
            pending_fallback_reason: None,
            pending_fallback_status: None,
            start_time: Instant::now(),
            active_counted: false,
            trace_span: telemetry::RequestSpan::noop(),
        }
    }
}

impl FluxgateProxy {
    pub fn new(
        router: Arc<ArcSwap<CompiledRouter>>,
        https_enabled: bool,
        metrics: Option<Arc<MetricsRegistry>>,
    ) -> Self {
        Self {
            router,
            https_enabled,
            metrics,
            secret_store: None,
        }
    }

    pub fn with_secret_store(mut self, store: Arc<SecretStore>) -> Self {
        self.secret_store = Some(store);
        self
    }

    fn extract_host(session: &Session) -> String {
        if let Some(h) = session.req_header().headers.get("host") {
            if let Ok(s) = h.to_str() {
                return s.to_string();
            }
        }
        if let Some(auth) = session.req_header().uri.authority() {
            return auth.as_str().to_string();
        }
        String::new()
    }

    fn extract_sticky_value(session: &Session, spec: &StickyKeySpec) -> Option<String> {
        match spec {
            StickyKeySpec::Header(name) => session
                .req_header()
                .headers
                .get(name.as_str())
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            StickyKeySpec::Cookie(name) => session
                .req_header()
                .headers
                .get_all(http::header::COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .find_map(|hdr| {
                    hdr.split(';').find_map(|pair| {
                        let (k, v) = pair.trim().split_once('=')?;
                        if k.trim() == name {
                            let val = v.trim();
                            if val.is_empty() {
                                None
                            } else {
                                Some(val.to_string())
                            }
                        } else {
                            None
                        }
                    })
                }),
            StickyKeySpec::ClientIp => session
                .client_addr()
                .and_then(|a| a.as_inet())
                .map(|inet| inet.ip().to_string()),
            StickyKeySpec::Path => Some(session.req_header().uri.path().to_string()),
        }
    }

    async fn send_static_response(
        session: &mut Session,
        status: u16,
        body: &str,
    ) -> pingora::Result<bool> {
        let mut resp = ResponseHeader::build(status, Some(2))?;
        let bytes = Bytes::copy_from_slice(body.as_bytes());
        resp.insert_header("Content-Type", "text/plain; charset=utf-8")?;
        resp.insert_header("Content-Length", bytes.len().to_string())?;
        session.write_response_header(Box::new(resp), false).await?;
        session.write_response_body(Some(bytes), true).await?;
        Ok(true)
    }

    async fn send_json_error_response(
        session: &mut Session,
        status: u16,
        request_id: &str,
        www_authenticate: Option<&str>,
        retry_after: Option<&str>,
        body: &str,
    ) -> pingora::Result<bool> {
        let is_head = session.req_header().method == http::Method::HEAD;
        let mut resp = ResponseHeader::build(status, Some(5))?;
        let bytes = Bytes::copy_from_slice(body.as_bytes());
        resp.insert_header("Content-Type", "application/json")?;
        resp.insert_header("X-Request-Id", request_id)?;
        if let Some(challenge) = www_authenticate {
            resp.insert_header("WWW-Authenticate", challenge)?;
        }
        if let Some(ra) = retry_after {
            resp.insert_header("Retry-After", ra)?;
        }
        resp.insert_header("Content-Length", bytes.len().to_string())?;
        session
            .write_response_header(Box::new(resp), is_head)
            .await?;
        if !is_head {
            session.write_response_body(Some(bytes), true).await?;
        }
        Ok(true)
    }
}

fn response_header_matches_any(headers: &http::HeaderMap, configured: &[(String, String)]) -> bool {
    configured.iter().any(|(name, expected)| {
        headers
            .get(name.as_str())
            .and_then(|value| value.to_str().ok())
            .is_some_and(|actual| actual == expected)
    })
}

fn fallback_response_reason(
    status: u16,
    headers: &http::HeaderMap,
    statuses: &[u16],
    configured_headers: &[(String, String)],
) -> Option<&'static str> {
    if statuses.contains(&status) {
        Some("status")
    } else if response_header_matches_any(headers, configured_headers) {
        Some("header")
    } else {
        None
    }
}

fn request_can_be_replayed(method: &str, retry_buffer_truncated: bool) -> bool {
    http::Method::from_bytes(method.as_bytes()).is_ok_and(|method| method.is_idempotent())
        && !retry_buffer_truncated
}

fn fallback_retry_allowed(
    method: &str,
    retry_buffer_truncated: bool,
    response_started: bool,
) -> bool {
    !response_started && request_can_be_replayed(method, retry_buffer_truncated)
}

fn activate_hybrid_fallback(
    session: &mut Session,
    ctx: &mut FluxgateCtx,
    metrics: Option<&MetricsRegistry>,
    reason: &'static str,
) -> bool {
    let Some(fallback) = ctx.fallback_queue.pop_front() else {
        return false;
    };
    let pending_status = ctx.pending_fallback_status.take();
    if let Some(prev) = ctx.hybrid_active_upstream.take() {
        prev.dec_in_flight();
        // Passive failure guard: NEVER eject on 404 (CF Pages static miss), 3xx, 403, or header fallback.
        let is_passive_failure = reason == "connect_error"
            || reason == "upstream_error"
            || (reason == "status" && pending_status.is_some_and(|s| s == 429 || s >= 500));
        if is_passive_failure {
            prev.record_passive_failure();
        }
    }
    let failed_upstream = ctx.hybrid_upstream_name.clone();
    fallback.upstream_ref.inc_in_flight();
    ctx.hybrid_active_upstream = Some(fallback.upstream_ref);
    ctx.hybrid_attempt_start = Some(Instant::now());
    ctx.upstream = Some(fallback.upstream);
    ctx.transport = fallback.transport;
    ctx.rewrite_host = fallback.rewrite_host;
    ctx.headers_up = fallback.headers_up;
    ctx.connect_timeout = fallback.connect_timeout;
    ctx.read_timeout = fallback.read_timeout;
    ctx.flush_immediately = fallback.flush_immediately;
    ctx.fallback_on_status = fallback.fallback_on_status;
    ctx.fallback_on_headers = fallback.fallback_on_headers;
    ctx.hybrid_upstream_name = Some(fallback.name);
    ctx.hybrid_used_fallback = true;
    ctx.hybrid_fallback_reason = Some(reason);
    if let (Some(m), Some(failed)) = (metrics, failed_upstream.as_deref()) {
        m.record_hybrid_fallback(failed, reason);
    }
    session.set_read_timeout(Some(ctx.read_timeout));
    session.set_write_timeout(Some(ctx.read_timeout));
    session.set_keepalive(Some(ctx.transport.idle_timeout_secs));
    if ctx.flush_immediately {
        session.upstream_compression.adjust_level(0);
    }
    true
}

#[async_trait]
impl ProxyHttp for FluxgateProxy {
    type CTX = FluxgateCtx;

    fn new_ctx(&self) -> Self::CTX {
        FluxgateCtx::default()
    }

    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<bool> {
        ctx.start_time = Instant::now();
        if let Some(m) = &self.metrics {
            m.inc_active();
            ctx.active_counted = true;
        }

        let host = Self::extract_host(session);
        ctx.host = host.clone();
        let original_uri = session.req_header().uri.clone();
        let req_headers = session.req_header().headers.clone();
        let req_id = resolve_request_id(&req_headers);
        ctx.request_id = req_id.clone();

        // Snapshot route decision & filter handles without holding ArcSwap guard across `.await`.
        let (site_oidc, site_rl, site_ee, site_otel, route_policy, resolution) = {
            let router = self.router.load();
            match router.find_site(&host) {
                Some(site) => (
                    site.oidc_jwks.clone(),
                    site.rate_limit.clone(),
                    site.error_envelope.clone(),
                    site.otel_trace.clone(),
                    site.matched_route_policy(&original_uri, Some(&req_headers)),
                    site.resolve_with_headers(&original_uri, Some(&req_headers)),
                ),
                None => (None, None, None, None, None, RouteResolution::NotFound),
            }
        };

        let otel_policy = route_policy
            .as_ref()
            .and_then(|p| p.otel_trace.as_ref())
            .or(site_otel.as_ref());
        ctx.trace_span = telemetry::start_request_span_with_policy(session, &req_id, otel_policy);
        ctx.error_envelope = route_policy
            .as_ref()
            .and_then(|p| p.error_envelope.clone())
            .or(site_ee);

        let is_tls = session
            .digest()
            .is_some_and(|digest| digest.ssl_digest.is_some());

        // Redirect plain HTTP to HTTPS when TLS is enabled (matching Caddy auto_https)
        if self.https_enabled && !is_tls && !host.is_empty() {
            ctx.route_label = "redirect";
            let host_only = host.split(':').next().unwrap_or(&host);
            let path_and_query = session
                .req_header()
                .uri
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/");
            let location = format!("https://{}{}", host_only, path_and_query);
            let mut resp = ResponseHeader::build(308, Some(2))?;
            resp.insert_header("Location", location)?;
            resp.insert_header("Content-Length", "0")?;
            session.write_response_header(Box::new(resp), true).await?;
            return Ok(true);
        }

        // Always enforce surface_guard denials (403) BEFORE oidc_jwks, rate_limit, and upstream selection.
        if let RouteResolution::Forbidden {
            path,
            matched_prefix,
        } = &resolution
        {
            ctx.route_label = "surface_guard";
            if let Some(m) = &self.metrics {
                m.record_surface_guard_denied(&host, matched_prefix);
            }
            let body = build_error_envelope_json(
                "surface_forbidden",
                "requested surface path is forbidden",
                false,
                &req_id,
                serde_json::json!({ "path": path }),
            );
            return Self::send_json_error_response(session, 403, &req_id, None, None, &body).await;
        }

        // Enforce site-level and route-level oidc_jwks offline JWT verification BEFORE rate_limit and upstream selection.
        let route_oidc = route_policy
            .as_ref()
            .and_then(|p| p.oidc_jwks.clone().map(|f| (f, p.effective_path.clone())));
        for (filter, path) in [
            site_oidc.map(|f| (f, original_uri.path().to_string())),
            route_oidc,
        ]
        .into_iter()
        .flatten()
        {
            let (outcome, refresh_outcome) = filter.verify_request(&path, &req_headers).await;
            if let (Some(m), Some(rf)) = (&self.metrics, refresh_outcome) {
                m.record_oidc_jwks_refresh(&filter.issuer, rf.as_label());
            }
            match outcome {
                AuthOutcome::Bypass => {}
                AuthOutcome::Allow(claims) => {
                    if ctx.verified_tenant.is_none() {
                        ctx.verified_tenant = claims.tenant.or(claims.sub);
                    }
                    if let Some(m) = &self.metrics {
                        m.record_oidc_jwks_result(&host, "allow", "ok");
                    }
                }
                AuthOutcome::Deny { reason, message } => {
                    ctx.route_label = "oidc_jwks";
                    if let Some(m) = &self.metrics {
                        m.record_oidc_jwks_result(&host, "deny", reason);
                    }
                    let body = build_error_envelope_json(
                        "unauthorized",
                        message,
                        false,
                        &req_id,
                        serde_json::json!({}),
                    );
                    return Self::send_json_error_response(
                        session,
                        401,
                        &req_id,
                        Some("Bearer"),
                        None,
                        &body,
                    )
                    .await;
                }
            }
        }

        // Enforce site-level and route-level rate_limit BEFORE upstream selection.
        // Uses verified JWT tenant from oidc_jwks when present; NEVER trusts client X-Tenant-Id.
        let client_ip = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map(|inet| inet.ip().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let route_key = route_policy
            .as_ref()
            .map(|p| p.route_key.as_str())
            .unwrap_or("/");
        let route_rl = route_policy
            .as_ref()
            .and_then(|p| p.rate_limit.clone().map(|f| (f, p.effective_path.clone())));
        for (limiter, path) in [
            site_rl.map(|f| (f, original_uri.path().to_string())),
            route_rl,
        ]
        .into_iter()
        .flatten()
        {
            if let Some(decision) =
                limiter.check_request(&path, &client_ip, ctx.verified_tenant.as_deref(), route_key)
            {
                match decision {
                    RateLimitDecision::Allow => {
                        if let Some(m) = &self.metrics {
                            m.record_rate_limit(&host, limiter.key_label(), "allowed");
                        }
                    }
                    RateLimitDecision::Deny { retry_after_secs } => {
                        ctx.route_label = "rate_limit";
                        if let Some(m) = &self.metrics {
                            m.record_rate_limit(&host, limiter.key_label(), "denied");
                        }
                        let ra_str = retry_after_secs.to_string();
                        let body = build_error_envelope_json(
                            "rate_limited",
                            "rate limit exceeded",
                            true,
                            &req_id,
                            serde_json::json!({ "retry_after_secs": retry_after_secs }),
                        );
                        return Self::send_json_error_response(
                            session,
                            429,
                            &req_id,
                            None,
                            Some(&ra_str),
                            &body,
                        )
                        .await;
                    }
                }
            }
        }

        match resolution {
            RouteResolution::Forbidden { .. } => unreachable!(),
            RouteResolution::Respond { status, body } => {
                ctx.route_label = "static";
                if let Some(env) = &ctx.error_envelope {
                    if env.should_rewrite(status, &http::HeaderMap::new()) {
                        if let Some(m) = &self.metrics {
                            m.record_error_envelope_rewritten(&host, status);
                        }
                        let envelope = env.build_for_status(status, &req_id);
                        return Self::send_json_error_response(
                            session, status, &req_id, None, None, &envelope,
                        )
                        .await;
                    }
                }
                Self::send_static_response(session, status, &body).await
            }
            RouteResolution::NotFound => {
                ctx.route_label = "not_found";
                if let Some(env) = &ctx.error_envelope {
                    if env.should_rewrite(404, &http::HeaderMap::new()) {
                        if let Some(m) = &self.metrics {
                            m.record_error_envelope_rewritten(&host, 404);
                        }
                        let envelope = env.build_for_status(404, &req_id);
                        return Self::send_json_error_response(
                            session, 404, &req_id, None, None, &envelope,
                        )
                        .await;
                    }
                }
                Self::send_static_response(session, 404, "Not Found").await
            }
            RouteResolution::Proxy {
                upstream,
                flush_immediately,
                transport,
                rewrite_host,
                new_uri,
            } => {
                ctx.route_label = match &upstream {
                    UpstreamTarget::Uds(_) => "uds",
                    UpstreamTarget::Tcp(_) => "tcp",
                    UpstreamTarget::Https { .. } => "https",
                };
                if let Some(uri) = new_uri {
                    session.req_header_mut().set_uri(uri);
                }
                let rw_timeout = Duration::from_secs(transport.read_timeout_secs);
                session.set_read_timeout(Some(rw_timeout));
                session.set_write_timeout(Some(rw_timeout));
                session.set_keepalive(Some(transport.idle_timeout_secs));
                if flush_immediately {
                    session.upstream_compression.adjust_level(0);
                }
                ctx.upstream = Some(upstream);
                ctx.transport = transport;
                ctx.rewrite_host = rewrite_host;
                ctx.connect_timeout = Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS);
                ctx.read_timeout = rw_timeout;
                ctx.flush_immediately = flush_immediately;
                Ok(false)
            }
            RouteResolution::HybridProxy { pool, new_uri } => {
                ctx.route_label = "hybrid";
                if let Some(uri) = new_uri {
                    session.req_header_mut().set_uri(uri);
                }
                let sticky_val = pool
                    .sticky_key
                    .as_ref()
                    .and_then(|spec| Self::extract_sticky_value(session, spec));
                let Some(sel) = pool.select(sticky_val.as_deref()) else {
                    return Self::send_static_response(session, 503, "Service Unavailable").await;
                };

                let chosen = sel.primary;
                let rw_timeout = Duration::from_millis(chosen.read_timeout_ms);
                session.set_read_timeout(Some(rw_timeout));
                session.set_write_timeout(Some(rw_timeout));
                session.set_keepalive(Some(chosen.transport.idle_timeout_secs));
                if chosen.flush_immediately {
                    session.upstream_compression.adjust_level(0);
                }

                let method = session.req_header().method.as_str();
                if pool.is_retry_safe_method(method) {
                    ctx.fallback_queue = sel
                        .fallbacks
                        .into_iter()
                        .map(FallbackCandidate::from_hybrid)
                        .collect();
                }

                if let Some(reason) = sel.health_fallback_reason {
                    ctx.hybrid_used_fallback = true;
                    ctx.hybrid_fallback_reason = Some(reason);
                    if let (Some(m), Some(skipped)) =
                        (&self.metrics, sel.skipped_unhealthy_upstream)
                    {
                        m.record_hybrid_fallback(&skipped.name, reason);
                    }
                }
                if let Some(reason) = sel.budget_fallback_reason {
                    ctx.hybrid_used_fallback = true;
                    ctx.hybrid_fallback_reason = Some(reason);
                    if let (Some(m), Some(skipped)) = (&self.metrics, sel.skipped_budget_upstream) {
                        m.record_hybrid_fallback(&skipped.name, reason);
                    }
                }

                chosen.inc_in_flight();
                if let Some(m) = &self.metrics {
                    m.record_hybrid_scheduling(&pool.pool_id, &chosen.name, pool.mode.as_str());
                }

                ctx.hybrid_pool_id = Some(pool.pool_id.clone());
                ctx.hybrid_active_upstream = Some(chosen.clone());
                ctx.hybrid_attempt_start = Some(Instant::now());
                ctx.upstream = Some(chosen.target.clone());
                ctx.transport = chosen.transport.clone();
                ctx.rewrite_host = chosen.rewrite_host.clone();
                ctx.headers_up = chosen.headers_up.clone();
                ctx.connect_timeout = Duration::from_millis(chosen.connect_timeout_ms);
                ctx.read_timeout = rw_timeout;
                ctx.flush_immediately = chosen.flush_immediately;
                ctx.hybrid_upstream_name = Some(chosen.name.clone());
                ctx.fallback_on_status = chosen.fallback_on_status.clone();
                ctx.fallback_on_headers = chosen.fallback_on_headers.clone();
                Ok(false)
            }
        }
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<Box<HttpPeer>> {
        let upstream = ctx.upstream.as_ref().ok_or_else(|| {
            Error::explain(
                ErrorType::InternalError,
                "Missing upstream target in context",
            )
        })?;

        let mut peer = match upstream {
            UpstreamTarget::Uds(path) => {
                let path_str = uds_path_string(path);
                HttpPeer::new_uds(&path_str, false, String::new())?
            }
            UpstreamTarget::Tcp(addr) => {
                let sock = resolve_socket_addr(addr).await?;
                HttpPeer::new(sock, false, String::new())
            }
            UpstreamTarget::Https { addr, sni, .. } => {
                let sock = resolve_socket_addr(addr).await?;
                let mut p = HttpPeer::new(sock, true, sni.clone());
                p.options.alpn = ALPN::H2H1;
                p
            }
        };

        if ctx.transport.h2c {
            peer.options.set_http_version(2, 2);
            peer.options.max_h2_streams = ctx.transport.max_h2_streams;
            peer.options.h2_stream_window_size = Some(ctx.transport.h2_stream_window_size);
            peer.options.h2_connection_window_size = Some(ctx.transport.h2_connection_window_size);
            peer.options.h2_ping_interval =
                Some(Duration::from_secs(ctx.transport.h2_ping_interval_secs));
        }

        peer.options.connection_timeout = Some(ctx.connect_timeout);
        peer.options.read_timeout = Some(ctx.read_timeout);
        peer.options.write_timeout = Some(ctx.read_timeout);
        peer.options.idle_timeout = Some(Duration::from_secs(ctx.transport.idle_timeout_secs));
        peer.options.tcp_fast_open = true;
        peer.options.tcp_keepalive = Some(default_tcp_keepalive());

        Ok(Box::new(peer))
    }

    fn response_body_filter(
        &self,
        _session: &mut Session,
        _body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<Option<Duration>> {
        if ctx.flush_immediately {
            return Ok(None);
        }
        Ok(None)
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()> {
        if let Some(rw_host) = &ctx.rewrite_host {
            if !ctx.host.is_empty() && upstream_request.headers.get("x-forwarded-host").is_none() {
                upstream_request.insert_header("X-Forwarded-Host", &ctx.host)?;
            }
            upstream_request.insert_header("Host", rw_host)?;
        } else if !ctx.host.is_empty() && upstream_request.headers.get("host").is_none() {
            upstream_request.insert_header("Host", &ctx.host)?;
        }

        for (h_name, h_ref) in &ctx.headers_up {
            let resolved_opt = if let Some(store) = &self.secret_store {
                store.resolve_secret_ref(h_ref).ok().map(|z| z.to_string())
            } else {
                match h_ref {
                    SecretRef::Literal(s) => Some(s.clone()),
                    SecretRef::Env(var) => std::env::var(var).ok(),
                    SecretRef::Vault { .. } => None,
                }
            };
            if let Some(val) = resolved_opt {
                upstream_request.insert_header(h_name.clone(), val)?;
            }
        }

        if let Some(client_addr) = session.client_addr() {
            if let Some(inet) = client_addr.as_inet() {
                upstream_request.insert_header("X-Forwarded-For", inet.ip().to_string())?;
            }
        }
        let proto = if session.digest().is_some_and(|d| d.ssl_digest.is_some()) {
            "https"
        } else if let Some(existing) = session.req_header().headers.get("x-forwarded-proto") {
            existing.to_str().unwrap_or("http")
        } else {
            "http"
        };
        upstream_request.insert_header("X-Forwarded-Proto", proto)?;
        telemetry::inject_upstream_headers(&ctx.trace_span, upstream_request);
        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()> {
        if let Some(up_name) = &ctx.hybrid_upstream_name {
            upstream_response.insert_header("X-Fluxgate-Upstream", up_name)?;
            upstream_response.insert_header("X-Canary-Upstream", up_name)?;
            if !ctx.fallback_queue.is_empty()
                && fallback_retry_allowed(
                    session.req_header().method.as_str(),
                    session.as_ref().retry_buffer_truncated(),
                    session.response_written().is_some(),
                )
            {
                if let Some(reason) = fallback_response_reason(
                    upstream_response.status.as_u16(),
                    &upstream_response.headers,
                    &ctx.fallback_on_status,
                    &ctx.fallback_on_headers,
                ) {
                    ctx.pending_fallback_reason = Some(reason);
                    ctx.pending_fallback_status = Some(upstream_response.status.as_u16());
                    return Err(Error::explain(
                        ErrorType::HTTPStatus(upstream_response.status.as_u16()),
                        "Configured hybrid response fallback matched",
                    ));
                }
            }
            if ctx.hybrid_used_fallback {
                upstream_response.insert_header(
                    "X-Fluxgate-Fallback",
                    ctx.hybrid_fallback_reason.unwrap_or("upstream_error"),
                )?;
            }
        }

        // Normalize non-JSON upstream error responses matching error_envelope statuses.
        // Returning HTTPStatus triggers fail_to_proxy with response_written()==None so framing
        // (Content-Length, empty bodies, chunked responses, HEAD) is always strictly valid.
        let status = upstream_response.status.as_u16();
        if session.response_written().is_none()
            && ctx
                .error_envelope
                .as_ref()
                .is_some_and(|env| env.should_rewrite(status, &upstream_response.headers))
        {
            ctx.envelope_rewrite_status = Some(status);
            ctx.envelope_retry_after = upstream_response
                .headers
                .get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            return Err(Error::explain(
                ErrorType::HTTPStatus(status),
                "Normalized non-JSON upstream error to Core API v1 envelope",
            ));
        }

        Ok(())
    }

    fn fail_to_connect(
        &self,
        session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut e: Box<Error>,
    ) -> Box<Error> {
        if session.response_written().is_none()
            && activate_hybrid_fallback(session, ctx, self.metrics.as_deref(), "connect_error")
        {
            tracing::warn!(
                "Primary hybrid upstream failed to connect ({}), failing over to '{}'",
                e,
                ctx.hybrid_upstream_name.as_deref().unwrap_or("unknown")
            );
            e.set_retry(true);
            return e;
        }
        e.set_retry(false);
        e
    }

    fn error_while_proxy(
        &self,
        peer: &HttpPeer,
        session: &mut Session,
        e: Box<Error>,
        ctx: &mut Self::CTX,
        client_reused: bool,
    ) -> Box<Error> {
        let mut e = e.more_context(format!(
            "Peer: {} (h2c={}, reused={})",
            peer, ctx.transport.h2c, client_reused
        ));
        let response_not_started = session.response_written().is_none();
        let request_replayable = fallback_retry_allowed(
            session.req_header().method.as_str(),
            session.as_ref().retry_buffer_truncated(),
            session.response_written().is_some(),
        );

        if ctx.envelope_rewrite_status.is_some() {
            e.set_retry(false);
            return e;
        }

        if let Some(reason) = ctx.pending_fallback_reason.take() {
            if response_not_started
                && request_replayable
                && activate_hybrid_fallback(session, ctx, self.metrics.as_deref(), reason)
            {
                tracing::warn!(
                    "Configured hybrid {} fallback selected after upstream response/error: '{}'",
                    reason,
                    ctx.hybrid_upstream_name.as_deref().unwrap_or("unknown")
                );
                e.set_retry(true);
                return e;
            }
            e.set_retry(false);
            return e;
        }

        if response_not_started
            && request_replayable
            && !ctx.fallback_queue.is_empty()
            && e.esource() == &ErrorSource::Upstream
            && activate_hybrid_fallback(session, ctx, self.metrics.as_deref(), "upstream_error")
        {
            tracing::warn!(
                "Hybrid primary upstream error before downstream response; failing over to '{}'",
                ctx.hybrid_upstream_name.as_deref().unwrap_or("unknown")
            );
            e.set_retry(true);
        } else if response_not_started && request_replayable {
            e.retry.decide_reuse(client_reused);
        } else {
            e.set_retry(false);
        }
        e
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        let code = match e.etype() {
            ErrorType::HTTPStatus(code) => *code,
            _ => match e.esource() {
                ErrorSource::Upstream => match e.etype() {
                    ErrorType::ConnectTimedout
                    | ErrorType::ReadTimedout
                    | ErrorType::WriteTimedout => 504,
                    _ => 502,
                },
                ErrorSource::Downstream => match e.etype() {
                    ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed => 0,
                    _ => 400,
                },
                ErrorSource::Internal | ErrorSource::Unset => 500,
            },
        };

        if code > 0 && session.response_written().is_none() {
            if let Some(env) = &ctx.error_envelope {
                if env.should_rewrite(code, &http::HeaderMap::new()) {
                    if let Some(m) = &self.metrics {
                        m.record_error_envelope_rewritten(&ctx.host, code);
                    }
                    let req_id = if ctx.request_id.is_empty() {
                        resolve_request_id(&session.req_header().headers)
                    } else {
                        ctx.request_id.clone()
                    };
                    let body = env.build_for_status(code, &req_id);
                    let ra = ctx.envelope_retry_after.as_deref();
                    if let Err(err) =
                        Self::send_json_error_response(session, code, &req_id, None, ra, &body)
                            .await
                    {
                        tracing::error!("failed to send error_envelope response: {err}");
                    }
                    return FailToProxy {
                        error_code: code,
                        can_reuse_downstream: false,
                    };
                }
            }
            if let Err(err) = session.respond_error(code).await {
                tracing::error!("failed to send error response to downstream: {err}");
            }
        }

        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    fn suppress_error_log(&self, _session: &Session, ctx: &Self::CTX, error: &Error) -> bool {
        if ctx.envelope_rewrite_status.is_some() {
            return true;
        }
        let err_text = error.to_string();
        error.esource() == &ErrorSource::Downstream
            || err_text.contains("Client closed H2")
            || err_text.contains("stream no longer needed")
            || err_text.contains("Broken pipe")
            || err_text.contains("Connection reset by peer")
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Self::CTX) {
        let is_downstream_cancel = e.is_some_and(|err| {
            err.esource() == &ErrorSource::Downstream
                || err.to_string().contains("stream no longer needed")
                || err.to_string().contains("Client closed H2")
        });
        let status = session
            .response_written()
            .map(|resp| resp.status.as_u16())
            .unwrap_or(if is_downstream_cancel {
                499
            } else if e.is_some() {
                502
            } else {
                0
            });
        let err_msg = e
            .filter(|_| !is_downstream_cancel && ctx.envelope_rewrite_status.is_none())
            .map(|err| err.to_string());
        telemetry::finish_request_span(
            std::mem::take(&mut ctx.trace_span),
            status,
            ctx.route_label,
            err_msg.as_deref(),
        );

        if let Some(up) = ctx.hybrid_active_upstream.take() {
            up.dec_in_flight();
            let elapsed_us = ctx
                .hybrid_attempt_start
                .unwrap_or(ctx.start_time)
                .elapsed()
                .as_micros() as u64;
            if !is_downstream_cancel {
                if e.is_some_and(|err| err.esource() == &ErrorSource::Upstream)
                    || status == 429
                    || status >= 500
                {
                    up.record_passive_failure();
                } else if (100..500).contains(&status) {
                    up.record_request_success(elapsed_us);
                }
            }
        }

        if let Some(m) = &self.metrics {
            if ctx.active_counted {
                m.dec_active();
                ctx.active_counted = false;
            }
            let elapsed = ctx.start_time.elapsed().as_secs_f64();
            m.record_request(&ctx.host, ctx.route_label, status, elapsed);
            if let Some(err) = e {
                if !is_downstream_cancel && err.esource() == &ErrorSource::Upstream {
                    if let Some(up) = &ctx.upstream {
                        let up_label = match up {
                            UpstreamTarget::Uds(p) => p.to_string_lossy().to_string(),
                            UpstreamTarget::Tcp(a) => a.clone(),
                            UpstreamTarget::Https { addr, .. } => addr.clone(),
                        };
                        m.record_upstream_error(&up_label);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        DEFAULT_H2_CONNECTION_WINDOW_SIZE, DEFAULT_H2_PING_INTERVAL_SECS,
        DEFAULT_H2_STREAM_WINDOW_SIZE, DEFAULT_IDLE_TIMEOUT_SECS, DEFAULT_MAX_H2_STREAMS,
    };

    #[test]
    fn test_default_tcp_keepalive_and_transport_defaults() {
        let ka = default_tcp_keepalive();
        assert_eq!(ka.idle, Duration::from_secs(60));
        assert_eq!(ka.interval, Duration::from_secs(15));
        assert_eq!(ka.count, 4);
        #[cfg(target_os = "linux")]
        assert_eq!(ka.user_timeout, Duration::from_secs(60));

        let transport = TransportConfig::default();
        assert!(!transport.h2c);
        assert_eq!(
            transport.h2_stream_window_size,
            DEFAULT_H2_STREAM_WINDOW_SIZE
        );
        assert_eq!(
            transport.h2_connection_window_size,
            DEFAULT_H2_CONNECTION_WINDOW_SIZE
        );
        assert_eq!(
            transport.h2_ping_interval_secs,
            DEFAULT_H2_PING_INTERVAL_SECS
        );
        assert_eq!(transport.max_h2_streams, DEFAULT_MAX_H2_STREAMS);
        assert_eq!(transport.read_timeout_secs, DEFAULT_READ_TIMEOUT_SECS);
        assert_eq!(transport.idle_timeout_secs, DEFAULT_IDLE_TIMEOUT_SECS);
    }

    #[test]
    fn test_hybrid_response_fallback_matching() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-xconnect-fallback", "origin-go".parse().unwrap());
        let configured_headers = vec![("X-XConnect-Fallback".to_string(), "origin-go".to_string())];

        assert_eq!(
            fallback_response_reason(503, &headers, &[429, 503], &[]),
            Some("status")
        );
        assert_eq!(
            fallback_response_reason(200, &headers, &[503], &configured_headers),
            Some("header")
        );
        assert_eq!(
            fallback_response_reason(
                200,
                &headers,
                &[503],
                &[("x-xconnect-fallback".into(), "other".into())]
            ),
            None
        );
    }

    #[test]
    fn test_hybrid_fallback_replay_safety() {
        assert!(fallback_retry_allowed("GET", false, false));
        assert!(fallback_retry_allowed("HEAD", false, false));
        assert!(!fallback_retry_allowed("POST", false, false));
        assert!(!fallback_retry_allowed("GET", true, false));
        assert!(!fallback_retry_allowed("GET", false, true));
    }
}
