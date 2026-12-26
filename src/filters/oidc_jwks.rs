use crate::config::ast::OidcJwksConfig;
use crate::filters::{collapse_slashes, normalize_prefix, path_matches_prefix};
use arc_swap::ArcSwap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use http::header::AUTHORIZATION;
use http::HeaderMap;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Public};
use openssl::rsa::Rsa;
use openssl::sign::Verifier;
use serde::Deserialize;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

pub const DEFAULT_JWKS_CACHE_TTL_SECS: u64 = 300;
pub const DEFAULT_JWKS_CLOCK_SKEW_SECS: u64 = 30;
pub const DEFAULT_UNKNOWN_KID_REFRESH_COOLDOWN_SECS: u64 = 10;
const JWKS_HTTP_TIMEOUT_SECS: u64 = 5;
const MAX_BEARER_TOKEN_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtAlg {
    Rs256,
    Es256,
}

impl JwtAlg {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "RS256" => Some(Self::Rs256),
            "ES256" => Some(Self::Es256),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Es256 => "ES256",
        }
    }
}

#[derive(Clone)]
pub enum CachedJwkKind {
    Rsa,
    EcP256,
}

#[derive(Clone)]
pub struct CachedJwk {
    pub kid: Option<String>,
    pub alg: Option<JwtAlg>,
    pub kind: CachedJwkKind,
    pub pkey: PKey<Public>,
}

impl fmt::Debug for CachedJwk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            CachedJwkKind::Rsa => "RSA",
            CachedJwkKind::EcP256 => "EC-P256",
        };
        f.debug_struct("CachedJwk")
            .field("kid", &self.kid)
            .field("alg", &self.alg)
            .field("kind", &kind)
            .finish()
    }
}

impl CachedJwk {
    fn matches_alg(&self, alg: JwtAlg) -> bool {
        let kind_ok = matches!(
            (&self.kind, alg),
            (CachedJwkKind::Rsa, JwtAlg::Rs256) | (CachedJwkKind::EcP256, JwtAlg::Es256)
        );
        if !kind_ok {
            return false;
        }
        match self.alg {
            Some(key_alg) => key_alg == alg,
            None => true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct JwksSnapshot {
    pub keys: Vec<CachedJwk>,
    pub etag: Option<String>,
    pub expires_at: Option<Instant>,
}

impl JwksSnapshot {
    pub fn is_fresh(&self, now: Instant) -> bool {
        self.expires_at.is_some_and(|exp| now < exp)
    }

    fn has_candidate_for(&self, kid: Option<&str>, alg: JwtAlg) -> bool {
        self.keys.iter().any(|k| {
            k.matches_alg(alg)
                && match kid {
                    Some(expected) => k.kid.as_deref() == Some(expected),
                    None => true,
                }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwksRefreshOutcome {
    Updated,
    NotModified,
    Error,
}

impl JwksRefreshOutcome {
    pub fn as_label(self) -> &'static str {
        match self {
            Self::Updated => "updated",
            Self::NotModified => "not_modified",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClaims {
    pub iss: String,
    pub sub: Option<String>,
    pub tenant: Option<String>,
    pub aud: Vec<String>,
    pub exp: i64,
    pub nbf: Option<i64>,
    pub kid: Option<String>,
    pub alg: JwtAlg,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Bypass,
    Allow(VerifiedClaims),
    Deny {
        reason: &'static str,
        message: &'static str,
    },
}

pub struct JwksCache {
    jwks_url: String,
    cache_ttl: Duration,
    min_refresh_interval: Duration,
    snapshot: ArcSwap<JwksSnapshot>,
    refresh_lock: Mutex<()>,
    created_at: Instant,
    last_unknown_kid_refresh_ms: AtomicU64,
    client: OnceLock<Result<reqwest::Client, String>>,
}

impl fmt::Debug for JwksCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwksCache")
            .field("jwks_url", &self.jwks_url)
            .field("cache_ttl", &self.cache_ttl)
            .field("min_refresh_interval", &self.min_refresh_interval)
            .finish()
    }
}

impl JwksCache {
    pub fn new(jwks_url: String, cache_ttl: Duration) -> Self {
        Self {
            jwks_url,
            cache_ttl,
            min_refresh_interval: Duration::from_secs(DEFAULT_UNKNOWN_KID_REFRESH_COOLDOWN_SECS),
            snapshot: ArcSwap::from_pointee(JwksSnapshot::default()),
            refresh_lock: Mutex::new(()),
            created_at: Instant::now(),
            last_unknown_kid_refresh_ms: AtomicU64::new(0),
            client: OnceLock::new(),
        }
    }

    pub fn with_min_refresh_interval(mut self, interval: Duration) -> Self {
        self.min_refresh_interval = interval;
        self
    }

    pub fn snapshot(&self) -> Arc<JwksSnapshot> {
        self.snapshot.load_full()
    }

    pub fn set_snapshot(&self, snap: JwksSnapshot) {
        self.snapshot.store(Arc::new(snap));
    }

    fn http_client(&self) -> Result<&reqwest::Client, String> {
        self.client
            .get_or_init(|| {
                reqwest::Client::builder()
                    .timeout(Duration::from_secs(JWKS_HTTP_TIMEOUT_SECS))
                    .build()
                    .map_err(|e| format!("failed to build JWKS HTTP client: {e}"))
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    fn elapsed_ms_token(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.created_at)
            .as_millis()
            .min(u64::MAX as u128 - 1) as u64
            + 1
    }

    fn can_attempt_unknown_kid_refresh(&self, now: Instant) -> bool {
        let last = self.last_unknown_kid_refresh_ms.load(Ordering::Acquire);
        if last == 0 {
            return true;
        }
        let now_tok = self.elapsed_ms_token(now);
        let cooldown_ms = self.min_refresh_interval.as_millis().min(u64::MAX as u128) as u64;
        now_tok.saturating_sub(last) >= cooldown_ms
    }

    /// Refresh the cached JWKS if expired or if `force_for_unknown_kid` is true and cooldown allows.
    /// Returns `Some(outcome)` when a network refresh attempt was actually performed.
    pub async fn refresh_if_needed(
        &self,
        expected_kid: Option<&str>,
        expected_alg: JwtAlg,
        force_for_unknown_kid: bool,
    ) -> Option<JwksRefreshOutcome> {
        let now = Instant::now();
        let snap = self.snapshot.load();
        let ttl_expired = !snap.is_fresh(now);
        let need_unknown_kid = force_for_unknown_kid
            && !snap.has_candidate_for(expected_kid, expected_alg)
            && self.can_attempt_unknown_kid_refresh(now);

        if !ttl_expired && !need_unknown_kid {
            return None;
        }

        let _guard = self.refresh_lock.lock().await;
        // Re-check under singleflight lock so concurrent requests don't stampede the JWKS server.
        let now = Instant::now();
        let current = self.snapshot.load_full();
        let ttl_expired = !current.is_fresh(now);
        let need_unknown_kid = force_for_unknown_kid
            && !current.has_candidate_for(expected_kid, expected_alg)
            && self.can_attempt_unknown_kid_refresh(now);

        if !ttl_expired && !need_unknown_kid {
            return None;
        }

        if need_unknown_kid {
            self.last_unknown_kid_refresh_ms
                .store(self.elapsed_ms_token(now), Ordering::Release);
        }

        let outcome = self.fetch_and_swap(&current).await;
        Some(outcome)
    }

    async fn fetch_and_swap(&self, current: &JwksSnapshot) -> JwksRefreshOutcome {
        let client = match self.http_client() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(jwks_url = %self.jwks_url, error = %e, "JWKS client init failed");
                return JwksRefreshOutcome::Error;
            }
        };

        let mut req = client.get(&self.jwks_url);
        if let Some(etag) = &current.etag {
            req = req.header(reqwest::header::IF_NONE_MATCH, etag.as_str());
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(jwks_url = %self.jwks_url, error = %e, "JWKS fetch failed");
                return JwksRefreshOutcome::Error;
            }
        };

        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            let next_etag = resp
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
                .or_else(|| current.etag.clone());
            self.snapshot.store(Arc::new(JwksSnapshot {
                keys: current.keys.clone(),
                etag: next_etag,
                expires_at: Some(Instant::now() + self.cache_ttl),
            }));
            return JwksRefreshOutcome::NotModified;
        }

        if !resp.status().is_success() {
            tracing::warn!(
                jwks_url = %self.jwks_url,
                status = resp.status().as_u16(),
                "JWKS endpoint returned non-success status"
            );
            return JwksRefreshOutcome::Error;
        }

        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        let body = match resp.text().await {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(jwks_url = %self.jwks_url, error = %e, "Failed reading JWKS response body");
                return JwksRefreshOutcome::Error;
            }
        };

        match parse_jwks_json(&body) {
            Ok(keys) => {
                self.snapshot.store(Arc::new(JwksSnapshot {
                    keys,
                    etag,
                    expires_at: Some(Instant::now() + self.cache_ttl),
                }));
                JwksRefreshOutcome::Updated
            }
            Err(e) => {
                tracing::warn!(jwks_url = %self.jwks_url, error = %e, "Failed parsing JWKS payload");
                JwksRefreshOutcome::Error
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompiledOidcJwks {
    pub issuer: String,
    pub audiences: Vec<String>,
    pub clock_skew_secs: i64,
    include_prefixes: Vec<String>,
    exclude_prefixes: Vec<String>,
    cache: Arc<JwksCache>,
}

impl CompiledOidcJwks {
    pub fn compile(cfg: &OidcJwksConfig) -> Self {
        let include_prefixes = cfg
            .include_prefixes
            .iter()
            .map(|p| normalize_prefix(p))
            .filter(|p| !p.is_empty())
            .collect();
        let exclude_prefixes = cfg
            .exclude_prefixes
            .iter()
            .map(|p| normalize_prefix(p))
            .filter(|p| !p.is_empty())
            .collect();
        let cache = Arc::new(JwksCache::new(
            cfg.jwks_url.clone(),
            Duration::from_secs(cfg.cache_ttl_secs),
        ));
        Self {
            issuer: cfg.issuer.clone(),
            audiences: cfg.audiences.clone(),
            clock_skew_secs: cfg.clock_skew_secs as i64,
            include_prefixes,
            exclude_prefixes,
            cache,
        }
    }

    pub fn with_cache(mut self, cache: Arc<JwksCache>) -> Self {
        self.cache = cache;
        self
    }

    pub fn cache(&self) -> &Arc<JwksCache> {
        &self.cache
    }

    pub fn jwks_url(&self) -> &str {
        &self.cache.jwks_url
    }

    pub fn applies_to_path(&self, req_path: &str) -> bool {
        let collapsed = collapse_slashes(req_path);
        if self.exclude_prefixes.iter().any(|prefix| {
            path_matches_prefix(req_path, prefix) || path_matches_prefix(&collapsed, prefix)
        }) {
            return false;
        }
        if self.include_prefixes.is_empty() {
            return true;
        }
        self.include_prefixes.iter().any(|prefix| {
            path_matches_prefix(req_path, prefix) || path_matches_prefix(&collapsed, prefix)
        })
    }

    /// Evaluate a request path and headers, refreshing the JWKS cache lazily when needed.
    /// Returns `(AuthOutcome, Option<JwksRefreshOutcome>)`.
    /// Never logs raw bearer tokens or credentials.
    pub async fn verify_request(
        &self,
        req_path: &str,
        headers: &HeaderMap,
    ) -> (AuthOutcome, Option<JwksRefreshOutcome>) {
        if !self.applies_to_path(req_path) {
            return (AuthOutcome::Bypass, None);
        }

        let token = match extract_bearer_token(headers) {
            Ok(t) => t,
            Err((reason, message)) => return (AuthOutcome::Deny { reason, message }, None),
        };

        let now_unix = current_unix_secs();
        self.verify_bearer_token(&token, now_unix).await
    }

    /// Verify a raw JWT string against the cached JWKS (performing TTL or rate-limited
    /// unknown-`kid` refresh only after the token structure and `alg` pass strict checks).
    pub async fn verify_bearer_token(
        &self,
        token: &str,
        now_unix: i64,
    ) -> (AuthOutcome, Option<JwksRefreshOutcome>) {
        let parsed = match parse_jwt(token) {
            Ok(p) => p,
            Err((reason, message)) => return (AuthOutcome::Deny { reason, message }, None),
        };

        let mut refresh_outcome = self
            .cache
            .refresh_if_needed(parsed.header.kid.as_deref(), parsed.header.alg, false)
            .await;

        let snap = self.cache.snapshot();
        if !snap.has_candidate_for(parsed.header.kid.as_deref(), parsed.header.alg) {
            if let Some(outcome) = self
                .cache
                .refresh_if_needed(parsed.header.kid.as_deref(), parsed.header.alg, true)
                .await
            {
                refresh_outcome = Some(outcome);
            }
        }

        let snap = self.cache.snapshot();
        let outcome = verify_parsed_jwt(
            &parsed,
            &snap,
            &self.issuer,
            &self.audiences,
            now_unix,
            self.clock_skew_secs,
        );
        (outcome, refresh_outcome)
    }

    /// Pure offline verification helper (no HTTP refresh), useful for unit tests.
    pub fn verify_offline(
        &self,
        token: &str,
        snapshot: &JwksSnapshot,
        now_unix: i64,
    ) -> AuthOutcome {
        let parsed = match parse_jwt(token) {
            Ok(p) => p,
            Err((reason, message)) => return AuthOutcome::Deny { reason, message },
        };
        verify_parsed_jwt(
            &parsed,
            snapshot,
            &self.issuer,
            &self.audiences,
            now_unix,
            self.clock_skew_secs,
        )
    }
}

#[derive(Deserialize)]
struct RawJwks {
    keys: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct RawJwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(rename = "use", default)]
    key_use: Option<String>,
    // RSA fields
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    // EC fields
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

pub fn parse_jwks_json(raw: &str) -> Result<Vec<CachedJwk>, String> {
    let jwks: RawJwks = serde_json::from_str(raw).map_err(|e| format!("invalid JWKS JSON: {e}"))?;
    let mut keys = Vec::new();
    for item in jwks.keys {
        if let Some(parsed) = parse_single_jwk(item)? {
            keys.push(parsed);
        }
    }
    if keys.is_empty() {
        return Err("JWKS contains no supported RS256/ES256 signing keys".to_string());
    }
    Ok(keys)
}

fn parse_single_jwk(val: serde_json::Value) -> Result<Option<CachedJwk>, String> {
    let raw: RawJwk = serde_json::from_value(val).map_err(|e| format!("invalid JWK entry: {e}"))?;

    if let Some(u) = raw.key_use.as_deref() {
        if u != "sig" {
            return Ok(None);
        }
    }

    let alg = match raw.alg.as_deref() {
        None => None,
        Some(a) => match JwtAlg::parse(a) {
            Some(parsed) => Some(parsed),
            None => return Ok(None),
        },
    };

    match raw.kty.as_str() {
        "RSA" => {
            if matches!(alg, Some(JwtAlg::Es256)) {
                return Ok(None);
            }
            let (Some(n_b64), Some(e_b64)) = (raw.n.as_deref(), raw.e.as_deref()) else {
                return Err("RSA JWK missing 'n' or 'e' parameter".to_string());
            };
            let n_bytes = URL_SAFE_NO_PAD
                .decode(n_b64)
                .map_err(|_| "RSA JWK invalid base64url modulus 'n'".to_string())?;
            let e_bytes = URL_SAFE_NO_PAD
                .decode(e_b64)
                .map_err(|_| "RSA JWK invalid base64url exponent 'e'".to_string())?;
            if n_bytes.is_empty() || e_bytes.is_empty() {
                return Err("RSA JWK contains empty modulus or exponent".to_string());
            }
            let n = BigNum::from_slice(&n_bytes)
                .map_err(|e| format!("RSA modulus parse failed: {e}"))?;
            let e = BigNum::from_slice(&e_bytes)
                .map_err(|e| format!("RSA exponent parse failed: {e}"))?;
            let rsa = Rsa::from_public_components(n, e)
                .map_err(|err| format!("RSA public key build failed: {err}"))?;
            let pkey =
                PKey::from_rsa(rsa).map_err(|err| format!("RSA PKey conversion failed: {err}"))?;
            Ok(Some(CachedJwk {
                kid: raw.kid,
                alg,
                kind: CachedJwkKind::Rsa,
                pkey,
            }))
        }
        "EC" => {
            if raw.crv.as_deref() != Some("P-256") || matches!(alg, Some(JwtAlg::Rs256)) {
                return Ok(None);
            }
            let (Some(x_b64), Some(y_b64)) = (raw.x.as_deref(), raw.y.as_deref()) else {
                return Err("EC JWK missing 'x' or 'y' parameter".to_string());
            };
            let x_bytes = URL_SAFE_NO_PAD
                .decode(x_b64)
                .map_err(|_| "EC JWK invalid base64url coordinate 'x'".to_string())?;
            let y_bytes = URL_SAFE_NO_PAD
                .decode(y_b64)
                .map_err(|_| "EC JWK invalid base64url coordinate 'y'".to_string())?;
            if x_bytes.len() != 32 || y_bytes.len() != 32 {
                return Err("EC P-256 JWK coordinates must be 32 bytes each".to_string());
            }
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
                .map_err(|err| format!("EC group init failed: {err}"))?;
            let x =
                BigNum::from_slice(&x_bytes).map_err(|err| format!("EC x parse failed: {err}"))?;
            let y =
                BigNum::from_slice(&y_bytes).map_err(|err| format!("EC y parse failed: {err}"))?;
            let ec_key = EcKey::from_public_key_affine_coordinates(&group, &x, &y)
                .map_err(|err| format!("EC public key build failed: {err}"))?;
            let pkey = PKey::from_ec_key(ec_key)
                .map_err(|err| format!("EC PKey conversion failed: {err}"))?;
            Ok(Some(CachedJwk {
                kid: raw.kid,
                alg,
                kind: CachedJwkKind::EcP256,
                pkey,
            }))
        }
        _ => Ok(None),
    }
}

fn extract_bearer_token(
    headers: &HeaderMap,
) -> Result<Zeroizing<String>, (&'static str, &'static str)> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(val) = values.next() else {
        return Err(("missing_bearer", "missing Authorization Bearer token"));
    };
    if values.next().is_some() {
        return Err((
            "malformed_token",
            "multiple Authorization headers are not allowed",
        ));
    }
    let raw = val
        .to_str()
        .map_err(|_| ("malformed_token", "invalid Authorization header encoding"))?;
    let trimmed = raw.trim();
    let Some((scheme, rest)) = trimmed.split_once(' ') else {
        return Err((
            "missing_bearer",
            "Authorization header must use Bearer scheme",
        ));
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err((
            "missing_bearer",
            "Authorization header must use Bearer scheme",
        ));
    }
    let token = rest.trim();
    if token.is_empty()
        || token.len() > MAX_BEARER_TOKEN_BYTES
        || token.chars().any(char::is_whitespace)
    {
        return Err(("malformed_token", "malformed Bearer token"));
    }
    Ok(Zeroizing::new(token.to_string()))
}

struct JwtHeader {
    alg: JwtAlg,
    kid: Option<String>,
}

struct ParsedJwt {
    header: JwtHeader,
    signing_input: Vec<u8>,
    signature: Vec<u8>,
    payload: serde_json::Map<String, serde_json::Value>,
}

fn parse_jwt(token: &str) -> Result<ParsedJwt, (&'static str, &'static str)> {
    let mut parts = token.split('.');
    let Some(header_b64) = parts.next() else {
        return Err(("malformed_token", "malformed JWT"));
    };
    let Some(payload_b64) = parts.next() else {
        return Err(("malformed_token", "malformed JWT"));
    };
    let Some(sig_b64) = parts.next() else {
        return Err(("malformed_token", "malformed JWT"));
    };
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(("malformed_token", "malformed JWT"));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| ("malformed_token", "invalid JWT header encoding"))?;
    let header_val: serde_json::Value = serde_json::from_slice(&header_bytes)
        .map_err(|_| ("malformed_token", "invalid JWT header JSON"))?;
    let header_obj = header_val
        .as_object()
        .ok_or(("malformed_token", "JWT header must be a JSON object"))?;

    // RFC 7515 §4.1.11: reject unsupported critical header extensions.
    if header_obj.contains_key("crit") {
        return Err(("malformed_token", "unsupported critical JWT header"));
    }

    let alg_raw = header_obj
        .get("alg")
        .and_then(|v| v.as_str())
        .ok_or(("unsupported_alg", "JWT missing alg header"))?;
    let alg =
        JwtAlg::parse(alg_raw).ok_or(("unsupported_alg", "unsupported JWT signing algorithm"))?;

    let kid = match header_obj.get("kid") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) if !s.is_empty() => Some(s.clone()),
        _ => return Err(("malformed_token", "invalid JWT kid header")),
    };

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| ("malformed_token", "invalid JWT payload encoding"))?;
    let payload_val: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| ("malformed_token", "invalid JWT payload JSON"))?;
    let payload = match payload_val {
        serde_json::Value::Object(map) => map,
        _ => return Err(("malformed_token", "JWT payload must be a JSON object")),
    };

    let signature = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| ("malformed_token", "invalid JWT signature encoding"))?;

    let mut signing_input = Vec::with_capacity(header_b64.len() + 1 + payload_b64.len());
    signing_input.extend_from_slice(header_b64.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(payload_b64.as_bytes());

    Ok(ParsedJwt {
        header: JwtHeader { alg, kid },
        signing_input,
        signature,
        payload,
    })
}

fn verify_parsed_jwt(
    parsed: &ParsedJwt,
    snapshot: &JwksSnapshot,
    expected_issuer: &str,
    expected_audiences: &[String],
    now_unix: i64,
    clock_skew_secs: i64,
) -> AuthOutcome {
    if snapshot.keys.is_empty() {
        return AuthOutcome::Deny {
            reason: "jwks_unavailable",
            message: "JWKS signing keys are unavailable",
        };
    }

    let candidates: Vec<&CachedJwk> = snapshot
        .keys
        .iter()
        .filter(|k| {
            k.matches_alg(parsed.header.alg)
                && match parsed.header.kid.as_deref() {
                    Some(expected) => k.kid.as_deref() == Some(expected),
                    None => true,
                }
        })
        .collect();

    if candidates.is_empty() {
        return AuthOutcome::Deny {
            reason: "unknown_kid",
            message: "no matching JWKS signing key found",
        };
    }

    let mut sig_valid = false;
    for jwk in candidates {
        if verify_signature(
            parsed.header.alg,
            jwk,
            &parsed.signing_input,
            &parsed.signature,
        ) {
            sig_valid = true;
            break;
        }
    }
    if !sig_valid {
        return AuthOutcome::Deny {
            reason: "invalid_signature",
            message: "invalid JWT signature",
        };
    }

    // Verify claims only after signature verification succeeds.
    let iss = match parsed.payload.get("iss").and_then(|v| v.as_str()) {
        Some(s) if s == expected_issuer => s.to_string(),
        _ => {
            return AuthOutcome::Deny {
                reason: "invalid_issuer",
                message: "JWT issuer mismatch",
            };
        }
    };

    let aud = extract_audiences(parsed.payload.get("aud"));
    let aud_ok = aud
        .iter()
        .any(|claimed| expected_audiences.iter().any(|exp| exp == claimed));
    if !aud_ok {
        return AuthOutcome::Deny {
            reason: "invalid_audience",
            message: "JWT audience mismatch",
        };
    }

    let exp = match parsed.payload.get("exp").and_then(json_as_i64) {
        Some(v) => v,
        None => {
            return AuthOutcome::Deny {
                reason: "expired",
                message: "JWT missing valid exp claim",
            };
        }
    };
    if now_unix >= exp.saturating_add(clock_skew_secs) {
        return AuthOutcome::Deny {
            reason: "expired",
            message: "JWT has expired",
        };
    }

    let nbf = match parsed.payload.get("nbf") {
        None => None,
        Some(v) => match json_as_i64(v) {
            Some(ts) => {
                if now_unix.saturating_add(clock_skew_secs) < ts {
                    return AuthOutcome::Deny {
                        reason: "not_yet_valid",
                        message: "JWT is not yet valid",
                    };
                }
                Some(ts)
            }
            None => {
                return AuthOutcome::Deny {
                    reason: "not_yet_valid",
                    message: "JWT has invalid nbf claim",
                };
            }
        },
    };

    let sub = parsed
        .payload
        .get("sub")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let tenant = extract_verified_tenant(&parsed.payload).or_else(|| sub.clone());

    tracing::debug!(
        alg = parsed.header.alg.as_str(),
        kid = parsed.header.kid.as_deref().unwrap_or(""),
        "oidc_jwks verification succeeded"
    );

    AuthOutcome::Allow(VerifiedClaims {
        iss,
        sub,
        tenant,
        aud,
        exp,
        nbf,
        kid: parsed.header.kid.clone(),
        alg: parsed.header.alg,
    })
}

fn verify_signature(alg: JwtAlg, jwk: &CachedJwk, signing_input: &[u8], signature: &[u8]) -> bool {
    match (alg, &jwk.kind) {
        (JwtAlg::Rs256, CachedJwkKind::Rsa) => {
            let Ok(mut verifier) = Verifier::new(MessageDigest::sha256(), &jwk.pkey) else {
                return false;
            };
            verifier.update(signing_input).is_ok() && verifier.verify(signature).unwrap_or(false)
        }
        (JwtAlg::Es256, CachedJwkKind::EcP256) => {
            // JOSE ES256 signatures are strictly fixed-width raw R || S (64 bytes).
            if signature.len() != 64 {
                return false;
            }
            let (Ok(r), Ok(s)) = (
                BigNum::from_slice(&signature[..32]),
                BigNum::from_slice(&signature[32..]),
            ) else {
                return false;
            };
            let Ok(ecdsa_sig) = EcdsaSig::from_private_components(r, s) else {
                return false;
            };
            let Ok(der_sig) = ecdsa_sig.to_der() else {
                return false;
            };
            let Ok(mut verifier) = Verifier::new(MessageDigest::sha256(), &jwk.pkey) else {
                return false;
            };
            verifier.update(signing_input).is_ok() && verifier.verify(&der_sig).unwrap_or(false)
        }
        _ => false,
    }
}

fn extract_verified_tenant(payload: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    for claim in ["tenant_id", "tid", "tenant", "org_id"] {
        if let Some(val) = payload
            .get(claim)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(val.to_string());
        }
    }
    None
}

fn extract_audiences(val: Option<&serde_json::Value>) -> Vec<String> {
    match val {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

fn json_as_i64(val: &serde_json::Value) -> Option<i64> {
    if let Some(i) = val.as_i64() {
        return Some(i);
    }
    if let Some(u) = val.as_u64() {
        return i64::try_from(u).ok();
    }
    if let Some(f) = val.as_f64() {
        if f.is_finite() && f.fract() == 0.0 && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
            return Some(f as i64);
        }
    }
    None
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
