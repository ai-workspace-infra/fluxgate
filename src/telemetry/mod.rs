use crate::config::ast::OtelTraceConfig;
use crate::filters::{collapse_slashes, normalize_prefix, path_matches_prefix, resolve_request_id};
use http::HeaderMap;
use pingora::http::RequestHeader;
use pingora::proxy::Session;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

static TRACING_ENABLED: AtomicBool = AtomicBool::new(false);
static ID_SEQ: AtomicU64 = AtomicU64::new(1);
static ID_SEED: OnceLock<u64> = OnceLock::new();

pub const DEFAULT_OTLP_EXPORT_TIMEOUT_SECS: u64 = 5;
pub const DEFAULT_OTLP_MAX_QUEUE_SIZE: usize = 2048;
pub const DEFAULT_OTLP_MAX_EXPORT_BATCH_SIZE: usize = 512;
pub const DEFAULT_OTLP_SCHEDULED_DELAY_SECS: u64 = 5;

pub fn is_enabled() -> bool {
    TRACING_ENABLED.load(Ordering::Relaxed)
}

pub fn is_otel_sdk_disabled() -> bool {
    env_truthy("OTEL_SDK_DISABLED") == Some(true)
}

fn env_truthy(key: &str) -> Option<bool> {
    std::env::var(key)
        .ok()
        .and_then(|v| match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        })
}

#[cfg(any(feature = "apm", test))]
fn first_non_empty(keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Ok(v) = std::env::var(k) {
            let t = v.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

#[cfg(any(feature = "apm", test))]
fn resolve_runtime_enabled() -> bool {
    if is_otel_sdk_disabled() {
        return false;
    }
    if let Some(flag) =
        env_truthy("FLUXGATE_APM_ENABLED").or_else(|| env_truthy("DD_TRACE_ENABLED"))
    {
        if !flag {
            return false;
        }
    }
    first_non_empty(&[
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
    ])
    .is_some()
}

pub fn reload_from_env() -> bool {
    #[cfg(feature = "apm")]
    {
        let next = resolve_runtime_enabled();
        TRACING_ENABLED.store(next, Ordering::Relaxed);
        next
    }
    #[cfg(not(feature = "apm"))]
    {
        TRACING_ENABLED.store(false, Ordering::Relaxed);
        false
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompiledOtelTrace {
    pub enabled: bool,
    pub sample_ratio: f64,
    exclude_prefixes: Vec<String>,
}

impl CompiledOtelTrace {
    pub fn compile(cfg: &OtelTraceConfig) -> Self {
        let mut exclude_prefixes = Vec::new();
        for raw in &cfg.exclude_prefixes {
            let norm = normalize_prefix(raw);
            if !norm.is_empty() && !exclude_prefixes.contains(&norm) {
                exclude_prefixes.push(norm);
            }
        }
        Self {
            enabled: cfg.enabled,
            sample_ratio: cfg.sample_ratio.clamp(0.0, 1.0),
            exclude_prefixes,
        }
    }

    pub fn exclude_prefixes(&self) -> &[String] {
        &self.exclude_prefixes
    }

    pub fn is_excluded(&self, req_path: &str) -> bool {
        if self.exclude_prefixes.is_empty() {
            return false;
        }
        let collapsed = collapse_slashes(req_path);
        self.exclude_prefixes.iter().any(|prefix| {
            path_matches_prefix(req_path, prefix) || path_matches_prefix(&collapsed, prefix)
        })
    }
}

/// First-hop W3C Trace Context + Baggage + X-Request-Id propagation context.
/// Always computed and propagated even when OTLP export or the `apm` feature is disabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent_span_id: Option<[u8; 8]>,
    pub trace_flags: u8,
    pub traceparent: Option<String>,
    pub baggage: Option<String>,
    pub request_id: String,
    pub sampled: bool,
    pub excluded: bool,
}

fn process_seed() -> u64 {
    *ID_SEED.get_or_init(|| {
        let mut buf = [0u8; 8];
        if openssl::rand::rand_bytes(&mut buf).is_ok() {
            u64::from_ne_bytes(buf)
        } else {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x9e37_79b9_7f4a_7c15)
        }
    })
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn next_nonzero_u64() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut val = splitmix64(process_seed() ^ nanos.rotate_left(17) ^ seq);
    if val == 0 {
        val = 1;
    }
    val
}

pub fn mint_trace_id() -> [u8; 16] {
    let mut out = [0u8; 16];
    let hi = next_nonzero_u64();
    let lo = next_nonzero_u64();
    out[..8].copy_from_slice(&hi.to_be_bytes());
    out[8..].copy_from_slice(&lo.to_be_bytes());
    out
}

pub fn mint_span_id() -> [u8; 8] {
    next_nonzero_u64().to_be_bytes()
}

/// Parse a W3C `traceparent` header (`{version}-{trace_id}-{parent_id}-{flags}`).
/// Rejects version `ff`, all-zero `trace_id`, all-zero `parent_id`, and malformed hex.
pub fn parse_traceparent(raw: &str) -> Option<(u8, [u8; 16], [u8; 8], u8)> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('-');
    let version_hex = parts.next()?;
    let trace_hex = parts.next()?;
    let parent_hex = parts.next()?;
    let flags_hex = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version_hex.len() != 2
        || trace_hex.len() != 32
        || parent_hex.len() != 16
        || flags_hex.len() != 2
    {
        return None;
    }

    let version = parse_hex_u8(version_hex)?;
    if version == 0xff {
        return None;
    }
    let mut trace_id = [0u8; 16];
    hex::decode_to_slice(trace_hex, &mut trace_id).ok()?;
    if trace_id.iter().all(|&b| b == 0) {
        return None;
    }
    let mut parent_id = [0u8; 8];
    hex::decode_to_slice(parent_hex, &mut parent_id).ok()?;
    if parent_id.iter().all(|&b| b == 0) {
        return None;
    }
    let flags = parse_hex_u8(flags_hex)?;
    Some((version, trace_id, parent_id, flags))
}

fn parse_hex_u8(s: &str) -> Option<u8> {
    let mut out = [0u8; 1];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out[0])
}

pub fn format_traceparent(trace_id: &[u8; 16], span_id: &[u8; 8], trace_flags: u8) -> String {
    format!(
        "00-{}-{}-{:02x}",
        hex::encode(trace_id),
        hex::encode(span_id),
        trace_flags
    )
}

fn extract_baggage(headers: &HeaderMap) -> Option<String> {
    let parts: Vec<&str> = headers
        .get_all("baggage")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

fn sample_decision(trace_id: &[u8; 16], sample_ratio: f64) -> bool {
    if sample_ratio <= 0.0 {
        return false;
    }
    if sample_ratio >= 1.0 {
        return true;
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&trace_id[8..16]);
    let val = u64::from_be_bytes(bytes);
    let threshold = (sample_ratio * (u64::MAX as f64)) as u64;
    val <= threshold
}

/// Resolve first-hop W3C `traceparent`, `baggage`, and `X-Request-Id` for a request.
pub fn resolve_trace_context(
    headers: &HeaderMap,
    path: &str,
    request_id: &str,
    policy: Option<&CompiledOtelTrace>,
) -> TraceContext {
    let baggage = extract_baggage(headers);
    let excluded = policy.is_some_and(|p| p.is_excluded(path));

    if excluded {
        let existing_tp = headers
            .get("traceparent")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| parse_traceparent(s).map(|_| s.trim().to_string()));
        return TraceContext {
            trace_id: [0u8; 16],
            span_id: [0u8; 8],
            parent_span_id: None,
            trace_flags: 0,
            traceparent: existing_tp,
            baggage,
            request_id: request_id.to_string(),
            sampled: false,
            excluded: true,
        };
    }

    let incoming = headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_traceparent);

    let (trace_id, parent_span_id, trace_flags, sampled) = match incoming {
        Some((_ver, trace_id, parent_id, flags)) => {
            (trace_id, Some(parent_id), flags, (flags & 0x01) != 0)
        }
        None => {
            let trace_id = mint_trace_id();
            let ratio = policy.map_or(1.0, |p| p.sample_ratio);
            let sampled = sample_decision(&trace_id, ratio);
            let flags = if sampled { 0x01 } else { 0x00 };
            (trace_id, None, flags, sampled)
        }
    };

    let span_id = mint_span_id();
    let traceparent = format_traceparent(&trace_id, &span_id, trace_flags);

    TraceContext {
        trace_id,
        span_id,
        parent_span_id,
        trace_flags,
        traceparent: Some(traceparent),
        baggage,
        request_id: request_id.to_string(),
        sampled,
        excluded: false,
    }
}

fn inject_common_context(trace_ctx: &TraceContext, upstream_request: &mut RequestHeader) {
    if !trace_ctx.request_id.is_empty() {
        let _ = upstream_request.insert_header("X-Request-Id", &trace_ctx.request_id);
    }
    if let Some(baggage) = &trace_ctx.baggage {
        let _ = upstream_request.insert_header("baggage", baggage);
    }
}

#[cfg(feature = "apm")]
mod imp {
    use super::*;
    use opentelemetry::global;
    use opentelemetry::propagation::{Extractor, Injector, TextMapPropagator};
    use opentelemetry::trace::{Span, SpanKind, Status, TraceContextExt, Tracer};
    use opentelemetry::{Context, KeyValue};
    use opentelemetry_otlp::{SpanExporter, WithExportConfig};
    use opentelemetry_sdk::propagation::TraceContextPropagator;
    use opentelemetry_sdk::runtime::Tokio;
    use opentelemetry_sdk::trace::{BatchConfigBuilder, Sampler, TracerProvider};
    use opentelemetry_sdk::Resource;
    use std::sync::OnceLock;
    use std::time::Duration;

    static PROPAGATOR: OnceLock<TraceContextPropagator> = OnceLock::new();

    fn propagator() -> &'static TraceContextPropagator {
        PROPAGATOR.get_or_init(TraceContextPropagator::new)
    }

    struct HeaderExtractor<'a>(&'a http::HeaderMap);

    impl Extractor for HeaderExtractor<'_> {
        fn get(&self, key: &str) -> Option<&str> {
            self.0.get(key).and_then(|v| v.to_str().ok())
        }

        fn keys(&self) -> Vec<&str> {
            self.0.keys().map(|k| k.as_str()).collect()
        }
    }

    struct PingoraHeaderInjector<'a>(&'a mut RequestHeader);

    impl Injector for PingoraHeaderInjector<'_> {
        fn set(&mut self, key: &str, value: String) {
            let _ = self.0.insert_header(key.to_string(), value);
        }
    }

    pub struct TelemetryGuard {
        provider: Option<TracerProvider>,
    }

    impl Drop for TelemetryGuard {
        fn drop(&mut self) {
            if let Some(p) = self.provider.take() {
                let _ = p.shutdown();
            }
        }
    }

    #[derive(Default)]
    pub struct RequestSpan {
        cx: Option<Context>,
        trace_ctx: Option<TraceContext>,
    }

    impl RequestSpan {
        pub fn noop() -> Self {
            Self::default()
        }

        pub fn trace_context(&self) -> Option<&TraceContext> {
            self.trace_ctx.as_ref()
        }

        pub fn otel_active(&self) -> bool {
            self.cx.is_some()
        }

        pub fn is_excluded(&self) -> bool {
            self.trace_ctx.as_ref().is_some_and(|t| t.excluded)
        }
    }

    static TELEMETRY_RUNTIME: std::sync::OnceLock<Option<tokio::runtime::Runtime>> =
        std::sync::OnceLock::new();

    fn telemetry_runtime() -> Option<&'static tokio::runtime::Runtime> {
        TELEMETRY_RUNTIME
            .get_or_init(|| {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .thread_name("fluxgate-otel")
                    .enable_all()
                    .build()
                    .ok()
            })
            .as_ref()
    }

    pub fn init_from_env() -> TelemetryGuard {
        global::set_text_map_propagator(TraceContextPropagator::new());
        if is_otel_sdk_disabled() {
            TRACING_ENABLED.store(false, Ordering::Relaxed);
            return TelemetryGuard { provider: None };
        }
        let endpoint = match first_non_empty(&[
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "OTEL_EXPORTER_OTLP_ENDPOINT",
        ]) {
            Some(ep) => ep,
            None => {
                TRACING_ENABLED.store(false, Ordering::Relaxed);
                return TelemetryGuard { provider: None };
            }
        };

        let service = first_non_empty(&["OTEL_SERVICE_NAME", "DD_SERVICE"])
            .unwrap_or_else(|| "fluxgate".to_string());
        let env_name = first_non_empty(&["DD_ENV", "ENVIRONMENT"]);
        let sample_rate = first_non_empty(&["OTEL_TRACES_SAMPLER_ARG"])
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(1.0)
            .clamp(0.0, 1.0);
        let export_timeout_secs = first_non_empty(&["OTEL_EXPORTER_OTLP_TIMEOUT"])
            .and_then(|s| s.parse::<u64>().ok())
            .map(|ms| (ms / 1000).max(1))
            .unwrap_or(DEFAULT_OTLP_EXPORT_TIMEOUT_SECS);
        let export_timeout = Duration::from_secs(export_timeout_secs);

        let _rt_guard = if tokio::runtime::Handle::try_current().is_ok() {
            None
        } else {
            telemetry_runtime().map(|rt| rt.enter())
        };

        let exporter = match SpanExporter::builder()
            .with_http()
            .with_endpoint(endpoint.clone())
            .with_timeout(export_timeout)
            .build()
        {
            Ok(exp) => exp,
            Err(err) => {
                tracing::warn!(error = %err, "Failed to initialize OTLP HTTP exporter; tracing disabled");
                TRACING_ENABLED.store(false, Ordering::Relaxed);
                return TelemetryGuard { provider: None };
            }
        };

        let mut attrs = vec![KeyValue::new("service.name", service.clone())];
        if let Some(env_val) = env_name {
            attrs.push(KeyValue::new("deployment.environment", env_val));
        }

        // Bounded async batch queue and export timeout so slow exporters never stall requests or OOM.
        let batch_config = BatchConfigBuilder::default()
            .with_max_queue_size(DEFAULT_OTLP_MAX_QUEUE_SIZE)
            .with_max_export_batch_size(DEFAULT_OTLP_MAX_EXPORT_BATCH_SIZE)
            .with_scheduled_delay(Duration::from_secs(DEFAULT_OTLP_SCHEDULED_DELAY_SECS))
            .with_max_export_timeout(export_timeout)
            .build();
        let processor = opentelemetry_sdk::trace::BatchSpanProcessor::builder(exporter, Tokio)
            .with_batch_config(batch_config)
            .build();

        let provider = TracerProvider::builder()
            .with_span_processor(processor)
            .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
                sample_rate,
            ))))
            .with_resource(Resource::new(attrs))
            .build();

        global::set_tracer_provider(provider.clone());
        let enabled = resolve_runtime_enabled();
        TRACING_ENABLED.store(enabled, Ordering::Relaxed);
        tracing::info!(
            service = %service,
            endpoint = %endpoint,
            sample_rate,
            export_timeout_secs,
            max_queue_size = DEFAULT_OTLP_MAX_QUEUE_SIZE,
            enabled,
            "Initialized optional OTLP HTTP telemetry"
        );
        TelemetryGuard {
            provider: Some(provider),
        }
    }

    pub fn start_request_span(session: &Session) -> RequestSpan {
        let req_id = resolve_request_id(&session.req_header().headers);
        start_request_span_with_policy(session, &req_id, None)
    }

    pub fn start_request_span_with_policy(
        session: &Session,
        request_id: &str,
        policy: Option<&CompiledOtelTrace>,
    ) -> RequestSpan {
        let req = session.req_header();
        let path = req.uri.path().to_string();
        let trace_ctx = resolve_trace_context(&req.headers, &path, request_id, policy);

        let policy_enabled = policy.is_none_or(|p| p.enabled);
        if trace_ctx.excluded || !policy_enabled || !is_enabled() || is_otel_sdk_disabled() {
            return RequestSpan {
                cx: None,
                trace_ctx: Some(trace_ctx),
            };
        }

        let parent_cx = propagator().extract(&HeaderExtractor(&req.headers));
        let method = req.method.as_str().to_string();
        let host = req
            .headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let span_name = format!("HTTP {}", method);

        let tracer = global::tracer("fluxgate");
        let mut builder = tracer.span_builder(span_name);
        builder.span_kind = Some(SpanKind::Server);
        let mut span = tracer.build_with_context(builder, &parent_cx);
        span.set_attribute(KeyValue::new("http.request.method", method));
        span.set_attribute(KeyValue::new("url.path", path));
        if !host.is_empty() {
            span.set_attribute(KeyValue::new("server.address", host));
        }
        if !request_id.is_empty() {
            span.set_attribute(KeyValue::new("http.request.id", request_id.to_string()));
        }
        let cx = parent_cx.with_span(span);
        RequestSpan {
            cx: Some(cx),
            trace_ctx: Some(trace_ctx),
        }
    }

    pub fn inject_upstream_headers(span: &RequestSpan, upstream_request: &mut RequestHeader) {
        if let Some(trace_ctx) = &span.trace_ctx {
            inject_common_context(trace_ctx, upstream_request);
            if trace_ctx.excluded {
                return;
            }
            if let Some(cx) = &span.cx {
                if cx.span().span_context().is_valid() {
                    propagator().inject_context(cx, &mut PingoraHeaderInjector(upstream_request));
                    return;
                }
            }
            if let Some(tp) = &trace_ctx.traceparent {
                let _ = upstream_request.insert_header("traceparent", tp);
            }
        } else if is_enabled() {
            if let Some(cx) = &span.cx {
                propagator().inject_context(cx, &mut PingoraHeaderInjector(upstream_request));
            }
        }
    }

    pub fn finish_request_span(
        mut span: RequestSpan,
        status: u16,
        route_label: &str,
        err_msg: Option<&str>,
    ) {
        if let Some(cx) = span.cx.take() {
            let s = cx.span();
            s.set_attribute(KeyValue::new("http.response.status_code", status as i64));
            s.set_attribute(KeyValue::new("fluxgate.route", route_label.to_string()));
            if let Some(msg) = err_msg {
                s.set_status(Status::error(msg.to_string()));
            } else if status >= 500 {
                s.set_status(Status::error(format!("HTTP {}", status)));
            }
            s.end();
        }
    }
}

#[cfg(not(feature = "apm"))]
mod imp {
    use super::*;

    pub struct TelemetryGuard;

    #[derive(Default)]
    pub struct RequestSpan {
        trace_ctx: Option<TraceContext>,
    }

    impl RequestSpan {
        pub fn noop() -> Self {
            Self::default()
        }

        pub fn trace_context(&self) -> Option<&TraceContext> {
            self.trace_ctx.as_ref()
        }

        pub fn otel_active(&self) -> bool {
            false
        }

        pub fn is_excluded(&self) -> bool {
            self.trace_ctx.as_ref().is_some_and(|t| t.excluded)
        }
    }

    pub fn init_from_env() -> TelemetryGuard {
        TRACING_ENABLED.store(false, Ordering::Relaxed);
        TelemetryGuard
    }

    pub fn start_request_span(session: &Session) -> RequestSpan {
        let req_id = resolve_request_id(&session.req_header().headers);
        start_request_span_with_policy(session, &req_id, None)
    }

    pub fn start_request_span_with_policy(
        session: &Session,
        request_id: &str,
        policy: Option<&CompiledOtelTrace>,
    ) -> RequestSpan {
        let req = session.req_header();
        let trace_ctx = resolve_trace_context(&req.headers, req.uri.path(), request_id, policy);
        RequestSpan {
            trace_ctx: Some(trace_ctx),
        }
    }

    pub fn inject_upstream_headers(span: &RequestSpan, upstream_request: &mut RequestHeader) {
        if let Some(trace_ctx) = &span.trace_ctx {
            inject_common_context(trace_ctx, upstream_request);
            if !trace_ctx.excluded {
                if let Some(tp) = &trace_ctx.traceparent {
                    let _ = upstream_request.insert_header("traceparent", tp);
                }
            }
        }
    }

    pub fn finish_request_span(
        _span: RequestSpan,
        _status: u16,
        _route_label: &str,
        _err_msg: Option<&str>,
    ) {
    }
}

pub use imp::{
    finish_request_span, init_from_env, inject_upstream_headers, start_request_span,
    start_request_span_with_policy, RequestSpan, TelemetryGuard,
};

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[cfg(feature = "apm")]
    #[test]
    fn init_on_sync_thread_with_endpoint_does_not_panic() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var(
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "http://127.0.0.1:4318/v1/traces",
        );
        std::env::set_var("OTEL_SDK_DISABLED", "false");
        std::env::set_var("FLUXGATE_APM_ENABLED", "true");
        let guard = init_from_env();
        assert!(is_enabled());
        drop(guard);
        std::env::remove_var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT");
        std::env::remove_var("OTEL_SDK_DISABLED");
        std::env::remove_var("FLUXGATE_APM_ENABLED");
    }

    #[test]
    fn runtime_disabled_when_endpoint_missing() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::remove_var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT");
        std::env::remove_var("OTEL_EXPORTER_OTLP_ENDPOINT");
        std::env::remove_var("OTEL_SDK_DISABLED");
        assert!(!resolve_runtime_enabled());
    }

    #[test]
    fn runtime_respects_otel_sdk_disabled() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var(
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "http://127.0.0.1:9529/otel/v1/traces",
        );
        std::env::set_var("OTEL_SDK_DISABLED", "true");
        assert!(!resolve_runtime_enabled());
        std::env::set_var("OTEL_SDK_DISABLED", "false");
        assert!(resolve_runtime_enabled());
        std::env::remove_var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT");
        std::env::remove_var("OTEL_SDK_DISABLED");
    }

    #[test]
    fn w3c_traceparent_mint_preserve_and_exclude() {
        // 1. Absent traceparent -> mint valid fresh 16-byte trace-id and 8-byte span-id
        let mut h = HeaderMap::new();
        h.insert("baggage", HeaderValue::from_static("tenant=acme,env=prod"));
        let ctx = resolve_trace_context(&h, "/v1/principal", "req-1", None);
        assert!(!ctx.excluded);
        let tp = ctx.traceparent.as_deref().unwrap();
        let (ver, tid, sid, flags) = parse_traceparent(tp).expect("valid minted traceparent");
        assert_eq!(ver, 0);
        assert_ne!(tid, [0u8; 16]);
        assert_ne!(sid, [0u8; 8]);
        assert_eq!(flags, 0x01);
        assert_eq!(ctx.baggage.as_deref(), Some("tenant=acme,env=prod"));
        assert_eq!(ctx.request_id, "req-1");

        // 2. Valid incoming traceparent -> preserve trace-id, mint new child span-id
        let incoming_tid = "4bf92f3577b34da6a3ce929d0e0e4736";
        let incoming_pid = "00f067aa0ba902b7";
        let mut h2 = HeaderMap::new();
        h2.insert(
            "traceparent",
            HeaderValue::from_str(&format!("00-{incoming_tid}-{incoming_pid}-01")).unwrap(),
        );
        let ctx2 = resolve_trace_context(&h2, "/v1/principal", "req-2", None);
        let (_, out_tid, out_sid, out_flags) =
            parse_traceparent(ctx2.traceparent.as_deref().unwrap()).unwrap();
        assert_eq!(hex::encode(out_tid), incoming_tid);
        assert_ne!(hex::encode(out_sid), incoming_pid);
        assert_eq!(out_flags, 0x01);

        // 3. Invalid incoming traceparent (all-zero trace-id) -> mint fresh
        let mut h_bad = HeaderMap::new();
        h_bad.insert(
            "traceparent",
            HeaderValue::from_static("00-00000000000000000000000000000000-00f067aa0ba902b7-01"),
        );
        let ctx_bad = resolve_trace_context(&h_bad, "/v1/principal", "req-3", None);
        let (_, bad_tid, _, _) =
            parse_traceparent(ctx_bad.traceparent.as_deref().unwrap()).unwrap();
        assert_ne!(bad_tid, [0u8; 16]);

        // 4. exclude_prefix skips minting
        let policy = CompiledOtelTrace::compile(&OtelTraceConfig {
            enabled: true,
            sample_ratio: 0.1,
            exclude_prefixes: vec!["/healthz".to_string(), "/metrics".to_string()],
        });
        let ctx_ex = resolve_trace_context(&HeaderMap::new(), "/healthz", "req-4", Some(&policy));
        assert!(ctx_ex.excluded);
        assert!(ctx_ex.traceparent.is_none());
    }
}
