use crate::config::ast::*;
use crate::filters::{
    normalize_prefix, CompiledErrorEnvelope, CompiledOidcJwks, CompiledRateLimiter,
    CompiledSurfaceGuard,
};
use crate::hybrid::CompiledHybridPool;
use crate::proxy::rewrite::{rebuild_uri, remove_query_param, strip_path_prefix};
use crate::telemetry::CompiledOtelTrace;
use http::Uri;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct CompiledRouter {
    pub sites: Vec<CompiledSite>,
}

#[derive(Debug, Clone)]
pub struct CompiledMatcher {
    pub paths: Vec<String>,
    pub headers: Vec<HeaderMatcher>,
    pub cookies: Vec<CookieMatcher>,
}

impl CompiledMatcher {
    fn from_named(m: &NamedMatcher) -> Self {
        Self {
            paths: m.paths.clone(),
            headers: m.headers.clone(),
            cookies: m.cookies.clone(),
        }
    }

    pub fn matches(&self, req_path: &str, headers: Option<&http::HeaderMap>) -> bool {
        if !self.paths.is_empty() && !paths_match(req_path, &self.paths) {
            return false;
        }
        if !self.headers.is_empty() {
            let Some(hmap) = headers else {
                return false;
            };
            if !self.headers.iter().all(|expected| {
                hmap.get_all(expected.name.as_str())
                    .iter()
                    .any(|val| val.to_str().is_ok_and(|s| s.trim() == expected.value))
            }) {
                return false;
            }
        }
        if !self.cookies.is_empty() {
            let Some(hmap) = headers else {
                return false;
            };
            if !self.cookies.iter().all(|expected| {
                hmap.get_all(http::header::COOKIE)
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .any(|cookie_header| cookie_header_matches(cookie_header, expected))
            }) {
                return false;
            }
        }
        true
    }
}

fn cookie_header_matches(cookie_header: &str, expected: &CookieMatcher) -> bool {
    cookie_header.split(';').any(|pair| {
        pair.trim()
            .split_once('=')
            .is_some_and(|(name, val)| name.trim() == expected.name && val.trim() == expected.value)
    })
}

#[derive(Debug, Clone)]
pub struct CompiledSite {
    pub hosts: Vec<String>,
    pub tls: Option<TlsConfig>,
    pub matchers: HashMap<String, CompiledMatcher>,
    pub pre_rewrites: Vec<CompiledRewrite>,
    pub surface_guard: Option<CompiledSurfaceGuard>,
    pub oidc_jwks: Option<Arc<CompiledOidcJwks>>,
    pub rate_limit: Option<Arc<CompiledRateLimiter>>,
    pub error_envelope: Option<CompiledErrorEnvelope>,
    pub otel_trace: Option<CompiledOtelTrace>,
    pub routes: Vec<CompiledRouteBlock>,
    pub fallback: Option<RespondConfig>,
}

#[derive(Debug, Clone)]
pub struct CompiledRewrite {
    pub matcher: Option<CompiledMatcher>,
    pub target: String,
}

#[derive(Debug, Clone)]
pub struct CompiledRouteBlock {
    pub kind: RouteBlockKind,
    pub route_key: String,
    pub query_removals: Vec<String>,
    pub inner_rewrites: Vec<String>,
    pub surface_guard: Option<CompiledSurfaceGuard>,
    pub oidc_jwks: Option<Arc<CompiledOidcJwks>>,
    pub rate_limit: Option<Arc<CompiledRateLimiter>>,
    pub error_envelope: Option<CompiledErrorEnvelope>,
    pub otel_trace: Option<CompiledOtelTrace>,
    pub action: RouteAction,
}

#[derive(Debug, Clone)]
pub struct MatchedRoutePolicy {
    pub route_key: String,
    pub effective_path: String,
    pub oidc_jwks: Option<Arc<CompiledOidcJwks>>,
    pub rate_limit: Option<Arc<CompiledRateLimiter>>,
    pub error_envelope: Option<CompiledErrorEnvelope>,
    pub otel_trace: Option<CompiledOtelTrace>,
}

#[derive(Debug, Clone)]
pub enum RouteBlockKind {
    HandlePath { prefix: String },
    Handle { matcher: Option<CompiledMatcher> },
}

#[derive(Debug, Clone)]
pub enum RouteAction {
    ReverseProxy(ReverseProxyConfig),
    HybridProxy(Arc<CompiledHybridPool>),
    Respond(RespondConfig),
}

#[derive(Debug, Clone)]
pub enum RouteResolution {
    Forbidden {
        path: String,
        matched_prefix: String,
    },
    Proxy {
        upstream: UpstreamTarget,
        flush_immediately: bool,
        transport: crate::config::TransportConfig,
        rewrite_host: Option<String>,
        new_uri: Option<Uri>,
    },
    HybridProxy {
        pool: Arc<CompiledHybridPool>,
        new_uri: Option<Uri>,
    },
    Respond {
        status: u16,
        body: String,
    },
    NotFound,
}

impl CompiledRouter {
    pub fn compile(config: &FluxgateConfig) -> Self {
        let sites = config.sites.iter().map(CompiledSite::compile).collect();
        Self { sites }
    }

    pub fn find_site(&self, host: &str) -> Option<&CompiledSite> {
        let host_clean = host.split(':').next().unwrap_or(host).to_ascii_lowercase();

        // Prefer exact match first, then wildcard match
        if let Some(site) = self.sites.iter().find(|site| {
            site.hosts
                .iter()
                .any(|h| h.to_ascii_lowercase() == host_clean)
        }) {
            return Some(site);
        }
        self.sites.iter().find(|site| {
            site.hosts
                .iter()
                .any(|h| host_matches_wildcard(h, &host_clean))
        })
    }

    /// Return the primary TLS config if configured on any site.
    pub fn primary_tls(&self) -> Option<&TlsConfig> {
        self.sites.iter().find_map(|s| s.tls.as_ref())
    }

    /// Return all compiled `hybrid_proxy` pools across all sites.
    pub fn hybrid_pools(&self) -> Vec<Arc<CompiledHybridPool>> {
        let mut pools = Vec::new();
        for site in &self.sites {
            for route in &site.routes {
                if let RouteAction::HybridProxy(pool) = &route.action {
                    pools.push(pool.clone());
                }
            }
        }
        pools
    }

    /// Resolve an incoming request (host + URI) into a concrete proxy or respond decision.
    pub fn resolve(&self, host: &str, original_uri: &Uri) -> RouteResolution {
        self.resolve_with_headers(host, original_uri, None)
    }

    /// Resolve an incoming request (host + URI + optional headers for header/cookie matchers).
    pub fn resolve_with_headers(
        &self,
        host: &str,
        original_uri: &Uri,
        headers: Option<&http::HeaderMap>,
    ) -> RouteResolution {
        let Some(site) = self.find_site(host) else {
            return RouteResolution::NotFound;
        };
        site.resolve_with_headers(original_uri, headers)
    }
}

impl CompiledSite {
    fn compile(site: &SiteConfig) -> Self {
        let matchers: HashMap<String, CompiledMatcher> = site
            .matchers
            .iter()
            .map(|m| (m.name.clone(), CompiledMatcher::from_named(m)))
            .collect();

        let mut pre_rewrites = Vec::new();
        let mut surface_guard_cfg: Option<SurfaceGuardConfig> = None;
        let mut oidc_jwks: Option<Arc<CompiledOidcJwks>> = None;
        let mut rate_limit: Option<Arc<CompiledRateLimiter>> = None;
        let mut error_envelope: Option<CompiledErrorEnvelope> = None;
        let mut otel_trace: Option<CompiledOtelTrace> = None;
        let mut routes = Vec::new();
        let mut fallback = None;

        let site_label = site.hosts.first().map(String::as_str).unwrap_or("*");

        for directive in &site.directives {
            match directive {
                Directive::SurfaceGuard(sg) => {
                    let merged = surface_guard_cfg.get_or_insert_with(SurfaceGuardConfig::default);
                    if sg.preset.is_some() {
                        merged.preset = sg.preset.clone();
                    }
                    merged.deny_prefixes.extend(sg.deny_prefixes.clone());
                }
                Directive::OidcJwks(jwks) => {
                    oidc_jwks = Some(Arc::new(CompiledOidcJwks::compile(jwks)));
                }
                Directive::RateLimit(rl) => {
                    rate_limit = Some(Arc::new(CompiledRateLimiter::compile(rl)));
                }
                Directive::ErrorEnvelope(ee) => {
                    error_envelope = Some(CompiledErrorEnvelope::compile(ee));
                }
                Directive::OtelTrace(ot) => {
                    otel_trace = Some(CompiledOtelTrace::compile(ot));
                }
                Directive::Rewrite { matcher, target } => {
                    let compiled_matcher = matcher
                        .as_ref()
                        .and_then(|name| matchers.get(name).cloned());
                    pre_rewrites.push(CompiledRewrite {
                        matcher: compiled_matcher,
                        target: target.clone(),
                    });
                }
                Directive::HandlePath { prefix, directives } => {
                    let route_idx = routes.len();
                    if let Some(block) = compile_block(
                        RouteBlockKind::HandlePath {
                            prefix: prefix.clone(),
                        },
                        route_idx,
                        site_label,
                        directives,
                    ) {
                        routes.push(block);
                    }
                }
                Directive::Handle {
                    matcher,
                    directives,
                } => {
                    let compiled_matcher = matcher
                        .as_ref()
                        .and_then(|name| matchers.get(name).cloned());
                    let route_idx = routes.len();
                    if let Some(block) = compile_block(
                        RouteBlockKind::Handle {
                            matcher: compiled_matcher,
                        },
                        route_idx,
                        site_label,
                        directives,
                    ) {
                        routes.push(block);
                    }
                }
                Directive::ReverseProxy(rp) => {
                    routes.push(CompiledRouteBlock {
                        kind: RouteBlockKind::Handle { matcher: None },
                        route_key: "/".to_string(),
                        query_removals: Vec::new(),
                        inner_rewrites: Vec::new(),
                        surface_guard: None,
                        oidc_jwks: None,
                        rate_limit: None,
                        error_envelope: None,
                        otel_trace: None,
                        action: RouteAction::ReverseProxy(rp.clone()),
                    });
                }
                Directive::HybridProxy(hp) => {
                    let pool_id = hp
                        .pool_name
                        .clone()
                        .unwrap_or_else(|| format!("{site_label}:/"));
                    routes.push(CompiledRouteBlock {
                        kind: RouteBlockKind::Handle { matcher: None },
                        route_key: "/".to_string(),
                        query_removals: Vec::new(),
                        inner_rewrites: Vec::new(),
                        surface_guard: None,
                        oidc_jwks: None,
                        rate_limit: None,
                        error_envelope: None,
                        otel_trace: None,
                        action: RouteAction::HybridProxy(Arc::new(
                            CompiledHybridPool::compile_with_id(hp, pool_id),
                        )),
                    });
                }
                Directive::Respond(resp) => {
                    fallback = Some(resp.clone());
                }
                Directive::UriQueryRemove { .. } => {}
            }
        }

        Self {
            hosts: site.hosts.clone(),
            tls: site.tls.clone(),
            matchers,
            pre_rewrites,
            surface_guard: surface_guard_cfg
                .as_ref()
                .map(CompiledSurfaceGuard::compile),
            oidc_jwks,
            rate_limit,
            error_envelope,
            otel_trace,
            routes,
            fallback,
        }
    }

    pub fn resolve(&self, original_uri: &Uri) -> RouteResolution {
        self.resolve_with_headers(original_uri, None)
    }

    pub fn resolve_with_headers(
        &self,
        original_uri: &Uri,
        headers: Option<&http::HeaderMap>,
    ) -> RouteResolution {
        // Step 0: Site-level surface_guard evaluates BEFORE rewrites or upstream selection.
        if let Some(guard) = &self.surface_guard {
            if let Some(decision) = guard.check_path(original_uri.path()) {
                return RouteResolution::Forbidden {
                    path: decision.path,
                    matched_prefix: decision.matched_prefix,
                };
            }
        }

        let mut current_path = original_uri.path().to_string();
        let mut current_query = original_uri.query().map(|q| q.to_string());
        let mut uri_mutated = false;

        // Step 1: Apply top-level rewrites (e.g. `rewrite @xhttp_root /split/`)
        for rw in &self.pre_rewrites {
            let matched = match &rw.matcher {
                Some(m) => m.matches(&current_path, headers),
                None => true,
            };
            if matched && current_path != rw.target {
                current_path = rw.target.clone();
                uri_mutated = true;
            }
        }

        // Step 2: Match first matching `handle_path` / `handle` block (Caddy mutually-exclusive semantics)
        for route in &self.routes {
            let matched = match &route.kind {
                RouteBlockKind::HandlePath { prefix } => {
                    path_matches_pattern(&current_path, prefix)
                }
                RouteBlockKind::Handle { matcher } => match matcher {
                    Some(m) => m.matches(&current_path, headers),
                    None => true,
                },
            };

            if !matched {
                continue;
            }

            if let RouteBlockKind::HandlePath { prefix } = &route.kind {
                let stripped = strip_path_prefix(&current_path, prefix);
                if stripped != current_path {
                    current_path = stripped;
                    uri_mutated = true;
                }
            }

            // Route-level surface_guard runs before inner rewrites and upstream selection.
            if let Some(guard) = &route.surface_guard {
                if let Some(decision) = guard.check_path(&current_path) {
                    return RouteResolution::Forbidden {
                        path: original_uri.path().to_string(),
                        matched_prefix: decision.matched_prefix,
                    };
                }
            }

            for target in &route.inner_rewrites {
                if &current_path != target {
                    current_path = target.clone();
                    uri_mutated = true;
                }
            }

            for param in &route.query_removals {
                if let Some(q) = current_query.take() {
                    let cleaned = remove_query_param(&q, param);
                    if cleaned.as_deref() != Some(q.as_str()) {
                        uri_mutated = true;
                    }
                    current_query = cleaned;
                }
            }

            match &route.action {
                RouteAction::ReverseProxy(rp) => {
                    let new_uri = if uri_mutated {
                        rebuild_uri(original_uri, &current_path, current_query.as_deref())
                    } else {
                        None
                    };
                    return RouteResolution::Proxy {
                        upstream: rp.upstream.clone(),
                        flush_immediately: rp.flush_interval < 0,
                        transport: rp.transport.clone(),
                        rewrite_host: rp.rewrite_host.clone(),
                        new_uri,
                    };
                }
                RouteAction::HybridProxy(pool) => {
                    let new_uri = if uri_mutated {
                        rebuild_uri(original_uri, &current_path, current_query.as_deref())
                    } else {
                        None
                    };
                    return RouteResolution::HybridProxy {
                        pool: pool.clone(),
                        new_uri,
                    };
                }
                RouteAction::Respond(resp) => {
                    return RouteResolution::Respond {
                        status: resp.status,
                        body: resp.body.clone(),
                    };
                }
            }
        }

        // Step 3: Default fallback response
        if let Some(resp) = &self.fallback {
            return RouteResolution::Respond {
                status: resp.status,
                body: resp.body.clone(),
            };
        }

        RouteResolution::NotFound
    }

    /// Return the route-level policy bundle (route key, effective path, and optional filters)
    /// for the matched route, if any.
    pub fn matched_route_policy(
        &self,
        original_uri: &Uri,
        headers: Option<&http::HeaderMap>,
    ) -> Option<MatchedRoutePolicy> {
        let mut current_path = original_uri.path().to_string();
        for rw in &self.pre_rewrites {
            let matched = match &rw.matcher {
                Some(m) => m.matches(&current_path, headers),
                None => true,
            };
            if matched && current_path != rw.target {
                current_path = rw.target.clone();
            }
        }

        for route in &self.routes {
            let matched = match &route.kind {
                RouteBlockKind::HandlePath { prefix } => {
                    path_matches_pattern(&current_path, prefix)
                }
                RouteBlockKind::Handle { matcher } => match matcher {
                    Some(m) => m.matches(&current_path, headers),
                    None => true,
                },
            };
            if !matched {
                continue;
            }
            if let RouteBlockKind::HandlePath { prefix } = &route.kind {
                current_path = strip_path_prefix(&current_path, prefix);
            }
            return Some(MatchedRoutePolicy {
                route_key: route.route_key.clone(),
                effective_path: current_path,
                oidc_jwks: route.oidc_jwks.clone(),
                rate_limit: route.rate_limit.clone(),
                error_envelope: route.error_envelope.clone(),
                otel_trace: route.otel_trace.clone(),
            });
        }

        None
    }

    /// Return the route-level `oidc_jwks` filter (and effective route path) for the matched route, if any.
    pub fn matched_route_oidc_jwks(
        &self,
        original_uri: &Uri,
        headers: Option<&http::HeaderMap>,
    ) -> Option<(Arc<CompiledOidcJwks>, String)> {
        let policy = self.matched_route_policy(original_uri, headers)?;
        policy.oidc_jwks.map(|f| (f, policy.effective_path))
    }
}

fn route_key_for_kind(kind: &RouteBlockKind, route_idx: usize) -> String {
    match kind {
        RouteBlockKind::HandlePath { prefix } => {
            let stripped = prefix.trim_end_matches('*');
            let norm = normalize_prefix(stripped);
            if norm.is_empty() {
                "/".to_string()
            } else {
                norm
            }
        }
        RouteBlockKind::Handle { matcher: Some(m) } => {
            if let Some(first_path) = m.paths.first() {
                let stripped = first_path.trim_end_matches('*');
                let norm = normalize_prefix(stripped);
                if !norm.is_empty() {
                    return norm;
                }
            }
            format!("route:{route_idx}")
        }
        RouteBlockKind::Handle { matcher: None } => "/".to_string(),
    }
}

fn compile_block(
    kind: RouteBlockKind,
    route_idx: usize,
    site_label: &str,
    directives: &[Directive],
) -> Option<CompiledRouteBlock> {
    let route_key = route_key_for_kind(&kind, route_idx);
    let mut query_removals = Vec::new();
    let mut inner_rewrites = Vec::new();
    let mut surface_guard_cfg: Option<SurfaceGuardConfig> = None;
    let mut oidc_jwks: Option<Arc<CompiledOidcJwks>> = None;
    let mut rate_limit: Option<Arc<CompiledRateLimiter>> = None;
    let mut error_envelope: Option<CompiledErrorEnvelope> = None;
    let mut otel_trace: Option<CompiledOtelTrace> = None;
    let mut action = None;

    for d in directives {
        match d {
            Directive::UriQueryRemove { param } => query_removals.push(param.clone()),
            Directive::Rewrite { target, .. } => inner_rewrites.push(target.clone()),
            Directive::SurfaceGuard(sg) => {
                let merged = surface_guard_cfg.get_or_insert_with(SurfaceGuardConfig::default);
                if sg.preset.is_some() {
                    merged.preset = sg.preset.clone();
                }
                merged.deny_prefixes.extend(sg.deny_prefixes.clone());
            }
            Directive::OidcJwks(jwks) => {
                oidc_jwks = Some(Arc::new(CompiledOidcJwks::compile(jwks)));
            }
            Directive::RateLimit(rl) => {
                rate_limit = Some(Arc::new(CompiledRateLimiter::compile(rl)));
            }
            Directive::ErrorEnvelope(ee) => {
                error_envelope = Some(CompiledErrorEnvelope::compile(ee));
            }
            Directive::OtelTrace(ot) => {
                otel_trace = Some(CompiledOtelTrace::compile(ot));
            }
            Directive::ReverseProxy(rp) => action = Some(RouteAction::ReverseProxy(rp.clone())),
            Directive::HybridProxy(hp) => {
                let pool_id = hp
                    .pool_name
                    .clone()
                    .unwrap_or_else(|| format!("{site_label}:{route_key}"));
                action = Some(RouteAction::HybridProxy(Arc::new(
                    CompiledHybridPool::compile_with_id(hp, pool_id),
                )));
            }
            Directive::Respond(resp) => action = Some(RouteAction::Respond(resp.clone())),
            _ => {}
        }
    }

    action.map(|act| CompiledRouteBlock {
        kind,
        route_key,
        query_removals,
        inner_rewrites,
        surface_guard: surface_guard_cfg
            .as_ref()
            .map(CompiledSurfaceGuard::compile),
        oidc_jwks,
        rate_limit,
        error_envelope,
        otel_trace,
        action: act,
    })
}

fn host_matches_wildcard(pattern: &str, host: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    if p == "*" {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        return host.ends_with(&format!(".{}", suffix)) && host.len() > suffix.len() + 1;
    }
    false
}

fn paths_match(req_path: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| path_matches_pattern(req_path, p))
}

fn path_matches_pattern(req_path: &str, pattern: &str) -> bool {
    if let Some(prefix_with_slash) = pattern.strip_suffix('*') {
        let trimmed = prefix_with_slash.trim_end_matches('/');
        if trimmed.is_empty() {
            return true;
        }
        req_path == trimmed || req_path.starts_with(&format!("{}/", trimmed))
    } else {
        req_path == pattern
    }
}

pub fn uds_path_string(path: &Path) -> String {
    path.to_string_lossy().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parser::Parser;
    use std::io::Write;
    use std::path::PathBuf;
    use tempfile::NamedTempFile;

    #[test]
    fn test_xconnect_route_resolution() {
        let cfg_text = r#"
jp-xconnect-01.svc.plus jp-xconnect-02.svc.plus {
    tls /tmp/cert.crt /tmp/cert.key

    handle_path /xray-exporter/xhttp/* {
        reverse_proxy 127.0.0.1:8080
    }

    handle_path /xray-exporter/tcp/* {
        reverse_proxy 127.0.0.1:8081
    }

    @xhttp {
        path /split /split/*
    }

    @xhttp_root path /split
    rewrite @xhttp_root /split/

    handle @xhttp {
        uri query -x_padding

        reverse_proxy unix//dev/shm/xray.sock {
            flush_interval -1

            transport http {
                versions h2c 2
            }
        }
    }

    respond "Agent Service Plus Node"
}
"#;
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(cfg_text.as_bytes()).unwrap();
        let mut parser = Parser::new();
        let cfg = parser.parse_file(tmp.path()).unwrap();
        let router = CompiledRouter::compile(&cfg);

        // 1. Default respond
        let res = router.resolve("jp-xconnect-01.svc.plus", &"/".parse().unwrap());
        match res {
            RouteResolution::Respond { status, body } => {
                assert_eq!(status, 200);
                assert_eq!(body, "Agent Service Plus Node");
            }
            other => panic!("Expected Respond, got {:?}", other),
        }

        // 2. Exporter xhttp strip prefix
        let res = router.resolve(
            "jp-xconnect-02.svc.plus",
            &"/xray-exporter/xhttp/snapshots?w=1".parse().unwrap(),
        );
        match res {
            RouteResolution::Proxy {
                upstream,
                transport,
                new_uri,
                ..
            } => {
                assert_eq!(upstream, UpstreamTarget::Tcp("127.0.0.1:8080".to_string()));
                assert!(!transport.h2c);
                assert_eq!(new_uri.unwrap().to_string(), "/snapshots?w=1");
            }
            other => panic!("Expected Proxy, got {:?}", other),
        }

        // 3. /split?x_padding= -> /split/ over h2c UDS
        let res = router.resolve(
            "jp-xconnect-01.svc.plus",
            &"/split?x_padding=".parse().unwrap(),
        );
        match res {
            RouteResolution::Proxy {
                upstream,
                flush_immediately,
                transport,
                new_uri,
                ..
            } => {
                assert_eq!(
                    upstream,
                    UpstreamTarget::Uds(PathBuf::from("/dev/shm/xray.sock"))
                );
                assert!(transport.h2c);
                assert!(flush_immediately);
                assert_eq!(new_uri.unwrap().to_string(), "/split/");
            }
            other => panic!("Expected Proxy, got {:?}", other),
        }

        // 4. /split/sub?x_padding=abc&foo=bar -> /split/sub?foo=bar
        let res = router.resolve(
            "jp-xconnect-01.svc.plus",
            &"/split/sub?x_padding=abc&foo=bar".parse().unwrap(),
        );
        match res {
            RouteResolution::Proxy { new_uri, .. } => {
                assert_eq!(new_uri.unwrap().to_string(), "/split/sub?foo=bar");
            }
            other => panic!("Expected Proxy, got {:?}", other),
        }
    }
}
