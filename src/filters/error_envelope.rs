use crate::config::ast::ErrorEnvelopeConfig;
use http::HeaderMap;
use serde_json::{json, Value};

pub const DEFAULT_ERROR_ENVELOPE_FORMAT: &str = "core_v1";
pub const DEFAULT_ERROR_ENVELOPE_STATUSES: &[u16] = &[429, 502, 503, 504];

/// Build a Core API v1 Unified Error Envelope JSON string.
/// Shared across `surface_guard`, `oidc_jwks`, `rate_limit`, and `error_envelope`.
pub fn build_error_envelope_json(
    code: &str,
    message: &str,
    retryable: bool,
    request_id: &str,
    details: Value,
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

/// Map an HTTP error status code to `(code, message, retryable)` for `core_v1`.
pub fn status_error_spec(status: u16) -> (&'static str, &'static str, bool) {
    match status {
        400 => ("bad_request", "bad request", false),
        401 => ("unauthorized", "unauthorized", false),
        403 => ("forbidden", "forbidden", false),
        404 => ("not_found", "not found", false),
        408 => ("request_timeout", "request timeout", true),
        429 => ("rate_limited", "rate limit exceeded", true),
        500 => ("internal_error", "internal server error", true),
        502 => ("bad_gateway", "upstream bad gateway", true),
        503 => ("service_unavailable", "upstream service unavailable", true),
        504 => ("gateway_timeout", "upstream gateway timeout", true),
        402 | 405..=407 | 409..=428 | 430..=499 => ("client_error", "request failed", false),
        501 | 505..=599 => ("upstream_error", "upstream error", true),
        _ => ("error", "request failed", false),
    }
}

/// Return true if `headers` declares a JSON `Content-Type` (e.g. `application/json`, `application/problem+json`).
pub fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|raw| {
            let media_type = raw
                .split(';')
                .next()
                .unwrap_or(raw)
                .trim()
                .to_ascii_lowercase();
            media_type == "application/json" || media_type.ends_with("+json")
        })
        .unwrap_or(false)
}

pub fn is_supported_format(format: &str) -> bool {
    matches!(format, DEFAULT_ERROR_ENVELOPE_FORMAT)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledErrorEnvelope {
    pub enabled: bool,
    pub format: String,
    statuses: Vec<u16>,
}

impl CompiledErrorEnvelope {
    pub fn compile(cfg: &ErrorEnvelopeConfig) -> Self {
        let mut statuses = cfg.statuses.clone();
        statuses.sort_unstable();
        statuses.dedup();
        Self {
            enabled: cfg.enabled,
            format: cfg.format.clone(),
            statuses,
        }
    }

    pub fn statuses(&self) -> &[u16] {
        &self.statuses
    }

    /// Returns true when the response should be rewritten into a Core API v1 JSON envelope.
    /// Leaves valid upstream JSON responses untouched.
    pub fn should_rewrite(&self, status: u16, headers: &HeaderMap) -> bool {
        self.enabled
            && self.statuses.binary_search(&status).is_ok()
            && !is_json_content_type(headers)
    }

    /// Build a Core API v1 JSON error envelope for the given HTTP status code.
    pub fn build_for_status(&self, status: u16, request_id: &str) -> String {
        let (code, message, retryable) = status_error_spec(status);
        build_error_envelope_json(
            code,
            message,
            retryable,
            request_id,
            json!({ "status": status }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn test_is_json_content_type() {
        let mut h = HeaderMap::new();
        assert!(!is_json_content_type(&h));

        h.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        assert!(!is_json_content_type(&h));

        h.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert!(is_json_content_type(&h));

        h.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        assert!(is_json_content_type(&h));

        h.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        assert!(is_json_content_type(&h));
    }

    #[test]
    fn test_should_rewrite_and_envelope_format() {
        let compiled = CompiledErrorEnvelope::compile(&ErrorEnvelopeConfig::default());
        let mut text_headers = HeaderMap::new();
        text_headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain"),
        );
        let mut json_headers = HeaderMap::new();
        json_headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );

        assert!(compiled.should_rewrite(502, &text_headers));
        assert!(compiled.should_rewrite(503, &HeaderMap::new()));
        assert!(compiled.should_rewrite(504, &text_headers));
        assert!(compiled.should_rewrite(429, &text_headers));
        assert!(!compiled.should_rewrite(502, &json_headers));
        assert!(!compiled.should_rewrite(404, &text_headers));
        assert!(!compiled.should_rewrite(200, &text_headers));

        let body = compiled.build_for_status(502, "req-123");
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["error"]["code"], "bad_gateway");
        assert_eq!(parsed["error"]["retryable"], true);
        assert_eq!(parsed["error"]["request_id"], "req-123");
        assert_eq!(parsed["error"]["details"]["status"], 502);
    }

    #[test]
    fn test_disabled_error_envelope_never_rewrites() {
        let compiled = CompiledErrorEnvelope::compile(&ErrorEnvelopeConfig {
            enabled: false,
            format: DEFAULT_ERROR_ENVELOPE_FORMAT.to_string(),
            statuses: DEFAULT_ERROR_ENVELOPE_STATUSES.to_vec(),
        });
        assert!(!compiled.should_rewrite(502, &HeaderMap::new()));
    }
}
