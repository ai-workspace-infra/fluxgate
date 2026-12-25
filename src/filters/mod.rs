pub mod oidc_jwks;
pub mod surface_guard;

pub use oidc_jwks::{
    AuthOutcome, CompiledOidcJwks, JwksCache, JwksRefreshOutcome, JwksSnapshot, VerifiedClaims,
};
pub use surface_guard::{CompiledSurfaceGuard, SurfaceGuardDecision, CORE_V1_DENY_PREFIXES};

use http::HeaderMap;
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static REQUEST_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Normalize a path prefix for segment-boundary matching.
/// Ensures leading `/`, collapses repeated slashes, and strips trailing `/` (except root `/`).
pub fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    let collapsed = collapse_slashes(&with_slash);
    if collapsed.len() > 1 {
        collapsed.trim_end_matches('/').to_string()
    } else {
        collapsed
    }
}

/// Collapse consecutive `/` characters in a URL path (ignoring any query string if passed).
pub fn collapse_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out
}

/// Check whether `req_path` matches `prefix` on a segment boundary.
/// For example, prefix `/v1/internal` matches `/v1/internal`, `/v1/internal/`,
/// and `/v1/internal/entitlements/grants`, but NOT `/v1/internalized`.
pub fn path_matches_prefix(req_path: &str, normalized_prefix: &str) -> bool {
    if normalized_prefix.is_empty() {
        return false;
    }
    if normalized_prefix == "/" {
        return req_path.starts_with('/');
    }
    if req_path == normalized_prefix {
        return true;
    }
    req_path
        .strip_prefix(normalized_prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Preserve a valid incoming `X-Request-Id` header or generate a compact unique identifier.
pub fn resolve_request_id(headers: &HeaderMap) -> String {
    if let Some(val) = headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        if !val.is_empty() && val.len() <= 128 && val.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return val.to_string();
        }
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = REQUEST_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("fg-{nanos:016x}-{seq:06x}")
}

/// Build a Core API v1 Unified Error Envelope JSON string.
pub fn build_error_envelope_json(
    code: &str,
    message: &str,
    retryable: bool,
    request_id: &str,
    details: serde_json::Value,
) -> String {
    json!({
        "error": {
            "code": code,
            "message": message,
            "retryable": retryable,
            "request_id": request_id,
            "details": details,
        }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn test_normalize_and_match_prefix() {
        assert_eq!(normalize_prefix("/v1/internal/"), "/v1/internal");
        assert_eq!(normalize_prefix("/v1//introspect/"), "/v1/introspect");
        assert_eq!(normalize_prefix("/"), "/");

        assert!(path_matches_prefix("/v1/internal", "/v1/internal"));
        assert!(path_matches_prefix("/v1/internal/", "/v1/internal"));
        assert!(path_matches_prefix(
            "/v1/internal/entitlements/grants",
            "/v1/internal"
        ));
        assert!(!path_matches_prefix("/v1/internalized", "/v1/internal"));
        assert!(!path_matches_prefix("/v1/principal", "/v1/internal"));
        assert!(path_matches_prefix("/anything", "/"));
    }

    #[test]
    fn test_resolve_request_id_preserves_or_generates() {
        let mut h = HeaderMap::new();
        h.insert("x-request-id", HeaderValue::from_static("req-abc-123"));
        assert_eq!(resolve_request_id(&h), "req-abc-123");

        let empty = HeaderMap::new();
        let g1 = resolve_request_id(&empty);
        let g2 = resolve_request_id(&empty);
        assert!(g1.starts_with("fg-"));
        assert_ne!(g1, g2);

        let mut bad = HeaderMap::new();
        bad.insert("x-request-id", HeaderValue::from_static("bad value"));
        assert!(resolve_request_id(&bad).starts_with("fg-"));
    }
}
