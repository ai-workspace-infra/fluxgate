use arc_swap::ArcSwap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use fluxgate::config::{load_config_with_options, ValidateOptions};
use fluxgate::filters::{AuthOutcome, CompiledOidcJwks, JwksCache, JwksRefreshOutcome};
use fluxgate::metrics::MetricsRegistry;
use fluxgate::proxy::route::RouteResolution;
use fluxgate::proxy::{CompiledRouter, FluxgateProxy};
use http::header::AUTHORIZATION;
use http::{HeaderMap, HeaderValue};
use openssl::bn::BigNumContext;
use openssl::ec::{EcGroup, EcKey, PointConversionForm};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::sign::Signer;
use pingora::proxy::http_proxy_service_with_name;
use pingora::server::configuration::ServerConf;
use pingora::server::Server;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ISSUER: &str = "https://accounts.example.invalid";
const AUDIENCE: &str = "shipyard-core-v1";

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

struct TestRsaKey {
    kid: String,
    pkey: PKey<Private>,
    jwk: Value,
}

impl TestRsaKey {
    fn generate(kid: &str) -> Self {
        let rsa = Rsa::generate(2048).unwrap();
        let n_b64 = URL_SAFE_NO_PAD.encode(rsa.n().to_vec());
        let e_b64 = URL_SAFE_NO_PAD.encode(rsa.e().to_vec());
        let pkey = PKey::from_rsa(rsa).unwrap();
        let jwk = json!({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid,
            "n": n_b64,
            "e": e_b64,
        });
        Self {
            kid: kid.to_string(),
            pkey,
            jwk,
        }
    }

    fn sign_jwt(&self, claims: &Value) -> String {
        let header = json!({
            "alg": "RS256",
            "typ": "JWT",
            "kid": self.kid,
        });
        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let input = format!("{h_b64}.{p_b64}");
        let mut signer = Signer::new(MessageDigest::sha256(), &self.pkey).unwrap();
        signer.update(input.as_bytes()).unwrap();
        let sig = signer.sign_to_vec().unwrap();
        let s_b64 = URL_SAFE_NO_PAD.encode(sig);
        format!("{input}.{s_b64}")
    }
}

struct TestEcKey {
    kid: String,
    pkey: PKey<Private>,
    jwk: Value,
}

impl TestEcKey {
    fn generate(kid: &str) -> Self {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let mut ctx = BigNumContext::new().unwrap();
        let uncompressed = ec
            .public_key()
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
            .unwrap();
        assert_eq!(uncompressed.len(), 65);
        assert_eq!(uncompressed[0], 0x04);
        let x_b64 = URL_SAFE_NO_PAD.encode(&uncompressed[1..33]);
        let y_b64 = URL_SAFE_NO_PAD.encode(&uncompressed[33..65]);
        let pkey = PKey::from_ec_key(ec).unwrap();
        let jwk = json!({
            "kty": "EC",
            "use": "sig",
            "alg": "ES256",
            "crv": "P-256",
            "kid": kid,
            "x": x_b64,
            "y": y_b64,
        });
        Self {
            kid: kid.to_string(),
            pkey,
            jwk,
        }
    }

    fn sign_jwt(&self, claims: &Value) -> String {
        let header = json!({
            "alg": "ES256",
            "typ": "JWT",
            "kid": self.kid,
        });
        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let input = format!("{h_b64}.{p_b64}");
        let mut signer = Signer::new(MessageDigest::sha256(), &self.pkey).unwrap();
        signer.update(input.as_bytes()).unwrap();
        let der = signer.sign_to_vec().unwrap();
        let parsed = EcdsaSig::from_der(&der).unwrap();
        let mut raw = [0u8; 64];
        let r = parsed.r().to_vec_padded(32).unwrap();
        let s = parsed.s().to_vec_padded(32).unwrap();
        raw[..32].copy_from_slice(&r);
        raw[32..].copy_from_slice(&s);
        let s_b64 = URL_SAFE_NO_PAD.encode(raw);
        format!("{input}.{s_b64}")
    }
}

fn unsigned_jwt(alg: &str, claims: &Value) -> String {
    let header = json!({ "alg": alg, "typ": "JWT" });
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    format!("{h_b64}.{p_b64}.fake-sig")
}

fn valid_claims(now: i64) -> Value {
    json!({
        "iss": ISSUER,
        "sub": "user-42",
        "aud": AUDIENCE,
        "iat": now - 10,
        "nbf": now - 10,
        "exp": now + 300,
    })
}

struct MockJwksState {
    etag: String,
    body: String,
}

struct MockJwksServer {
    url: String,
    state: Arc<Mutex<MockJwksState>>,
    requests: Arc<AtomicUsize>,
    if_none_match_seen: Arc<Mutex<Vec<String>>>,
}

impl MockJwksServer {
    async fn start(initial_etag: &str, keys: Vec<Value>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = json!({ "keys": keys }).to_string();
        let state = Arc::new(Mutex::new(MockJwksState {
            etag: initial_etag.to_string(),
            body,
        }));
        let requests = Arc::new(AtomicUsize::new(0));
        let if_none_match_seen = Arc::new(Mutex::new(Vec::new()));

        let state_bg = state.clone();
        let req_bg = requests.clone();
        let inm_bg = if_none_match_seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let state_c = state_bg.clone();
                let req_c = req_bg.clone();
                let inm_c = inm_bg.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    req_c.fetch_add(1, Ordering::SeqCst);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let inm = req.lines().find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("if-none-match") {
                            Some(v.trim().to_string())
                        } else {
                            None
                        }
                    });
                    if let Some(ref val) = inm {
                        inm_c.lock().unwrap().push(val.clone());
                    }

                    let (etag, body) = {
                        let st = state_c.lock().unwrap();
                        (st.etag.clone(), st.body.clone())
                    };
                    let response = if inm.as_deref() == Some(etag.as_str()) {
                        format!(
                            "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });

        Self {
            url: format!("http://{addr}/.well-known/jwks.json"),
            state,
            requests,
            if_none_match_seen,
        }
    }

    fn set_keys(&self, etag: &str, keys: Vec<Value>) {
        let mut st = self.state.lock().unwrap();
        st.etag = etag.to_string();
        st.body = json!({ "keys": keys }).to_string();
    }
}

fn free_local_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

async fn send_raw_http_request(
    port: u16,
    method: &str,
    path: &str,
    host: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, String, String) {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse::<u16>()
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim().to_string())
        } else {
            None
        }
    })
}

#[tokio::test]
async fn test_fluxgatefile_parse_and_strict_gitops_offline_makes_zero_network_calls() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_addr = listener.local_addr().unwrap();
    let touched = Arc::new(AtomicBool::new(false));
    let touched_bg = touched.clone();
    tokio::spawn(async move {
        if listener.accept().await.is_ok() {
            touched_bg.store(true, Ordering::SeqCst);
        }
    });

    let cfg_text = format!(
        r#"
api.example.invalid {{
    surface_guard {{
        preset core_v1
        deny_prefix /v1/internal /v1/introspect
    }}

    oidc_jwks {{
        jwks_url http://{probe_addr}/.well-known/jwks.json
        issuer {ISSUER}
        audience {AUDIENCE}
        cache_ttl 300s
        clock_skew 30s
        include_prefix /v1/
        exclude_prefix /.well-known/ /healthz
    }}

    reverse_proxy 127.0.0.1:18080
}}
"#
    );

    let mut tmp = NamedTempFile::new().unwrap();
    tmp.write_all(cfg_text.as_bytes()).unwrap();

    let cfg = load_config_with_options(
        tmp.path(),
        ValidateOptions {
            offline: true,
            strict_gitops: true,
        },
    )
    .expect("valid Fluxgatefile should pass --strict-gitops --offline");

    let router = CompiledRouter::compile(&cfg);
    // Give listener a brief moment to prove neither validate nor compile opened a connection.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !touched.load(Ordering::SeqCst),
        "offline validation/compile must NEVER connect to jwks_url"
    );

    // Check surface_guard blocks /v1/internal/*, /v1/internal, /v1/introspect; allows /v1/principal
    for blocked in [
        "/v1/internal/entitlements/grants",
        "/v1/internal",
        "/v1/introspect",
    ] {
        match router.resolve("api.example.invalid", &blocked.parse().unwrap()) {
            RouteResolution::Forbidden { path, .. } => assert_eq!(path, blocked),
            other => panic!("expected Forbidden for {blocked}, got {other:?}"),
        }
    }
    match router.resolve("api.example.invalid", &"/v1/principal".parse().unwrap()) {
        RouteResolution::Proxy { .. } => {}
        other => panic!("expected Proxy for /v1/principal, got {other:?}"),
    }
}

#[test]
fn test_validation_rejects_invalid_surface_guard_and_oidc_jwks() {
    let cases = [
        (
            "bad preset",
            r#"
a.example.invalid {
    surface_guard {
        preset unknown_preset
    }
    respond "ok"
}
"#,
        ),
        (
            "empty surface_guard",
            r#"
a.example.invalid {
    surface_guard {
    }
    respond "ok"
}
"#,
        ),
        (
            "deny_prefix missing slash",
            r#"
a.example.invalid {
    surface_guard {
        deny_prefix v1/internal
    }
    respond "ok"
}
"#,
        ),
        (
            "jwks_url embedded credentials strict_gitops",
            r#"
a.example.invalid {
    oidc_jwks {
        jwks_url https://user:secret@accounts.example.invalid/.well-known/jwks.json
        issuer https://accounts.example.invalid
        audience shipyard-core-v1
    }
    respond "ok"
}
"#,
        ),
        (
            "missing audience",
            r#"
a.example.invalid {
    oidc_jwks {
        jwks_url https://accounts.example.invalid/.well-known/jwks.json
        issuer https://accounts.example.invalid
    }
    respond "ok"
}
"#,
        ),
        (
            "zero cache_ttl",
            r#"
a.example.invalid {
    oidc_jwks {
        jwks_url https://accounts.example.invalid/.well-known/jwks.json
        issuer https://accounts.example.invalid
        audience shipyard-core-v1
        cache_ttl 0s
    }
    respond "ok"
}
"#,
        ),
    ];

    for (label, text) in cases {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(text.as_bytes()).unwrap();
        let res = load_config_with_options(
            tmp.path(),
            ValidateOptions {
                offline: true,
                strict_gitops: true,
            },
        );
        assert!(res.is_err(), "expected validation failure for '{label}'");
    }
}

#[tokio::test]
async fn test_oidc_jwks_verifies_rs256_es256_and_rejects_all_invalid_tokens() {
    let rsa_key = TestRsaKey::generate("rsa-1");
    let ec_key = TestEcKey::generate("ec-1");
    let server =
        MockJwksServer::start("\"v1\"", vec![rsa_key.jwk.clone(), ec_key.jwk.clone()]).await;

    let cfg_text = format!(
        r#"
api.example.invalid {{
    oidc_jwks {{
        jwks_url {}
        issuer {ISSUER}
        audience {AUDIENCE}
        cache_ttl 300s
        clock_skew 30s
        include_prefix /v1/
        exclude_prefix /.well-known/ /healthz
    }}
    respond "ok"
}}
"#,
        server.url
    );
    let mut tmp = NamedTempFile::new().unwrap();
    tmp.write_all(cfg_text.as_bytes()).unwrap();
    let cfg = load_config_with_options(
        tmp.path(),
        ValidateOptions {
            offline: true,
            strict_gitops: true,
        },
    )
    .unwrap();
    let router = CompiledRouter::compile(&cfg);
    let filter = router.sites[0].oidc_jwks.clone().unwrap();
    let now = now_unix();

    // Excluded paths bypass without Authorization header and without fetching JWKS
    let empty_headers = HeaderMap::new();
    let (bypass_healthz, rf) = filter.verify_request("/healthz", &empty_headers).await;
    assert_eq!(bypass_healthz, AuthOutcome::Bypass);
    assert!(rf.is_none());
    let (bypass_wk, _) = filter
        .verify_request("/.well-known/openid-configuration", &empty_headers)
        .await;
    assert_eq!(bypass_wk, AuthOutcome::Bypass);
    assert_eq!(server.requests.load(Ordering::SeqCst), 0);

    // 1. Missing Authorization header
    let (out, _) = filter.verify_request("/v1/principal", &empty_headers).await;
    assert!(matches!(
        out,
        AuthOutcome::Deny {
            reason: "missing_bearer",
            ..
        }
    ));

    // 2. Non-Bearer scheme
    let mut basic = HeaderMap::new();
    basic.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Basic dXNlcjpwYXNz"),
    );
    let (out, _) = filter.verify_request("/v1/principal", &basic).await;
    assert!(matches!(
        out,
        AuthOutcome::Deny {
            reason: "missing_bearer",
            ..
        }
    ));

    // 3. alg:none and HS256 rejected BEFORE any JWKS fetch
    let none_tok = unsigned_jwt("none", &valid_claims(now));
    let (out, rf) = filter.verify_bearer_token(&none_tok, now).await;
    assert!(matches!(
        out,
        AuthOutcome::Deny {
            reason: "unsupported_alg",
            ..
        }
    ));
    assert!(rf.is_none());

    let hs256_tok = unsigned_jwt("HS256", &valid_claims(now));
    let (out, rf) = filter.verify_bearer_token(&hs256_tok, now).await;
    assert!(matches!(
        out,
        AuthOutcome::Deny {
            reason: "unsupported_alg",
            ..
        }
    ));
    assert!(rf.is_none());
    assert_eq!(server.requests.load(Ordering::SeqCst), 0);

    // 4. Valid RS256 token triggers initial JWKS fetch and passes
    let valid_rsa = rsa_key.sign_jwt(&valid_claims(now));
    let (out, rf) = filter.verify_bearer_token(&valid_rsa, now).await;
    assert!(matches!(out, AuthOutcome::Allow(_)), "got {out:?}");
    assert_eq!(rf, Some(JwksRefreshOutcome::Updated));
    assert_eq!(server.requests.load(Ordering::SeqCst), 1);

    // 5. Valid ES256 token reuses ArcSwap cache (0 extra HTTP fetches)
    let valid_ec = ec_key.sign_jwt(&valid_claims(now));
    let (out, rf) = filter.verify_bearer_token(&valid_ec, now).await;
    assert!(matches!(out, AuthOutcome::Allow(_)), "got {out:?}");
    assert!(rf.is_none());
    assert_eq!(server.requests.load(Ordering::SeqCst), 1);

    // 6. Array aud containing configured audience is accepted
    let mut arr_aud_claims = valid_claims(now);
    arr_aud_claims["aud"] = json!(["other-service", AUDIENCE]);
    let arr_aud_tok = ec_key.sign_jwt(&arr_aud_claims);
    let (out, _) = filter.verify_bearer_token(&arr_aud_tok, now).await;
    assert!(matches!(out, AuthOutcome::Allow(_)));

    // 7. Expired token (beyond 30s skew)
    let mut expired = valid_claims(now);
    expired["exp"] = json!(now - 31);
    let (out, _) = filter
        .verify_bearer_token(&rsa_key.sign_jwt(&expired), now)
        .await;
    assert!(matches!(
        out,
        AuthOutcome::Deny {
            reason: "expired",
            ..
        }
    ));

    // 8. Just-expired token inside 30s clock_skew is allowed
    let mut skew_ok = valid_claims(now);
    skew_ok["exp"] = json!(now - 10);
    let (out, _) = filter
        .verify_bearer_token(&rsa_key.sign_jwt(&skew_ok), now)
        .await;
    assert!(matches!(out, AuthOutcome::Allow(_)));

    // 9. Premature nbf beyond skew
    let mut nbf_future = valid_claims(now);
    nbf_future["nbf"] = json!(now + 60);
    let (out, _) = filter
        .verify_bearer_token(&ec_key.sign_jwt(&nbf_future), now)
        .await;
    assert!(matches!(
        out,
        AuthOutcome::Deny {
            reason: "not_yet_valid",
            ..
        }
    ));

    // 10. Wrong iss
    let mut wrong_iss = valid_claims(now);
    wrong_iss["iss"] = json!("https://evil.example.invalid");
    let (out, _) = filter
        .verify_bearer_token(&rsa_key.sign_jwt(&wrong_iss), now)
        .await;
    assert!(matches!(
        out,
        AuthOutcome::Deny {
            reason: "invalid_issuer",
            ..
        }
    ));

    // 11. Wrong aud
    let mut wrong_aud = valid_claims(now);
    wrong_aud["aud"] = json!("some-other-audience");
    let (out, _) = filter
        .verify_bearer_token(&ec_key.sign_jwt(&wrong_aud), now)
        .await;
    assert!(matches!(
        out,
        AuthOutcome::Deny {
            reason: "invalid_audience",
            ..
        }
    ));

    // 12. Tampered payload (signature no longer verifies)
    let parts: Vec<&str> = valid_rsa.split('.').collect();
    let tampered_payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&wrong_aud).unwrap());
    let tampered_tok = format!("{}.{}.{}", parts[0], tampered_payload, parts[2]);
    let (out, _) = filter.verify_bearer_token(&tampered_tok, now).await;
    assert!(matches!(
        out,
        AuthOutcome::Deny {
            reason: "invalid_signature",
            ..
        }
    ));

    // 13. Tampered ES256 signature (flip last byte)
    let ec_parts: Vec<&str> = valid_ec.split('.').collect();
    let mut sig_bytes = URL_SAFE_NO_PAD.decode(ec_parts[2]).unwrap();
    *sig_bytes.last_mut().unwrap() ^= 0xff;
    let bad_ec_tok = format!(
        "{}.{}.{}",
        ec_parts[0],
        ec_parts[1],
        URL_SAFE_NO_PAD.encode(sig_bytes)
    );
    let (out, _) = filter.verify_bearer_token(&bad_ec_tok, now).await;
    assert!(matches!(
        out,
        AuthOutcome::Deny {
            reason: "invalid_signature",
            ..
        }
    ));

    // 14. Algorithm/key-type confusion: ES256 header pointing at the EC kid but carrying an
    //     RSA-produced signature over a different payload must fail signature verification.
    let ec_header = json!({ "alg": "ES256", "typ": "JWT", "kid": "ec-1" });
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&ec_header).unwrap());
    let mut confused_claims = valid_claims(now);
    confused_claims["sub"] = json!("attacker");
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&confused_claims).unwrap());
    let confused = format!("{h_b64}.{p_b64}.{}", ec_parts[2]);
    let (out, _) = filter.verify_bearer_token(&confused, now).await;
    assert!(matches!(
        out,
        AuthOutcome::Deny {
            reason: "invalid_signature",
            ..
        }
    ));

    // 15. RS256 header referencing the EC-only kid never matches (key type != alg).
    let rs_header = json!({ "alg": "RS256", "typ": "JWT", "kid": "ec-1" });
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&rs_header).unwrap());
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&valid_claims(now)).unwrap());
    let rs_confused = format!("{h_b64}.{p_b64}.{}", ec_parts[2]);
    let (out, _) = filter.verify_bearer_token(&rs_confused, now).await;
    assert!(matches!(
        out,
        AuthOutcome::Deny {
            reason: "unknown_kid",
            ..
        }
    ));
}

#[tokio::test]
async fn test_oidc_jwks_etag_304_and_kid_rotation_rate_limited() {
    let key_v1 = TestRsaKey::generate("kid-v1");
    let key_v2 = TestEcKey::generate("kid-v2");
    let server = MockJwksServer::start("\"etag-v1\"", vec![key_v1.jwk.clone()]).await;

    let cache = Arc::new(
        JwksCache::new(server.url.clone(), Duration::from_secs(1))
            .with_min_refresh_interval(Duration::from_millis(150)),
    );
    let cfg = fluxgate::config::OidcJwksConfig {
        jwks_url: server.url.clone(),
        issuer: ISSUER.to_string(),
        audiences: vec![AUDIENCE.to_string()],
        cache_ttl_secs: 1,
        clock_skew_secs: 30,
        include_prefixes: vec!["/v1/".to_string()],
        exclude_prefixes: Vec::new(),
    };
    let filter = CompiledOidcJwks::compile(&cfg).with_cache(cache);
    let now = now_unix();

    // 1. Cold fetch loads kid-v1 with ETag "etag-v1"
    let tok_v1 = key_v1.sign_jwt(&valid_claims(now));
    let (out, rf) = filter.verify_bearer_token(&tok_v1, now).await;
    assert!(matches!(out, AuthOutcome::Allow(_)));
    assert_eq!(rf, Some(JwksRefreshOutcome::Updated));
    assert_eq!(server.requests.load(Ordering::SeqCst), 1);

    // 2. Wait for TTL expiry -> server returns 304 Not Modified via If-None-Match
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (out, rf) = filter.verify_bearer_token(&tok_v1, now).await;
    assert!(matches!(out, AuthOutcome::Allow(_)));
    assert_eq!(rf, Some(JwksRefreshOutcome::NotModified));
    assert_eq!(server.requests.load(Ordering::SeqCst), 2);
    assert_eq!(
        server.if_none_match_seen.lock().unwrap().as_slice(),
        &["\"etag-v1\""]
    );

    // 3. Rotate server JWKS to include kid-v2 with new ETag; unknown-kid triggers refresh
    server.set_keys("\"etag-v2\"", vec![key_v1.jwk.clone(), key_v2.jwk.clone()]);
    let tok_v2 = key_v2.sign_jwt(&valid_claims(now));
    let (out, rf) = filter.verify_bearer_token(&tok_v2, now).await;
    assert!(matches!(out, AuthOutcome::Allow(_)));
    assert_eq!(rf, Some(JwksRefreshOutcome::Updated));
    assert_eq!(server.requests.load(Ordering::SeqCst), 3);

    // 4. Unknown kid immediately again within cooldown is rate-limited (no extra HTTP call)
    let unknown_key = TestRsaKey::generate("kid-unknown");
    let tok_unknown = unknown_key.sign_jwt(&valid_claims(now));
    let (out, rf) = filter.verify_bearer_token(&tok_unknown, now).await;
    assert!(matches!(
        out,
        AuthOutcome::Deny {
            reason: "unknown_kid",
            ..
        }
    ));
    assert!(rf.is_none());
    assert_eq!(server.requests.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn test_end_to_end_pingora_surface_guard_and_oidc_jwks_envelopes() {
    let rsa_key = TestRsaKey::generate("e2e-rsa");
    let ec_key = TestEcKey::generate("e2e-ec");
    let jwks =
        MockJwksServer::start("\"e2e-v1\"", vec![rsa_key.jwk.clone(), ec_key.jwk.clone()]).await;

    // Mock upstream server counting how many requests ever reach it.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = upstream_hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = upstream_listener.accept().await else {
                break;
            };
            let hits_c = hits_bg.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                hits_c.fetch_add(1, Ordering::SeqCst);
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let cfg_text = format!(
        r#"
api.example.invalid {{
    surface_guard {{
        preset core_v1
        deny_prefix /v1/internal /v1/introspect
    }}

    oidc_jwks {{
        jwks_url {}
        issuer {ISSUER}
        audience {AUDIENCE}
        cache_ttl 300s
        clock_skew 30s
        include_prefix /v1/
        exclude_prefix /.well-known/ /healthz
    }}

    reverse_proxy {upstream_addr}
}}
"#,
        jwks.url
    );
    let mut tmp = NamedTempFile::new().unwrap();
    tmp.write_all(cfg_text.as_bytes()).unwrap();
    let cfg = load_config_with_options(
        tmp.path(),
        ValidateOptions {
            offline: true,
            strict_gitops: true,
        },
    )
    .unwrap();

    let proxy_port = free_local_port();
    let router = Arc::new(ArcSwap::from_pointee(CompiledRouter::compile(&cfg)));
    let metrics = Arc::new(MetricsRegistry::new());
    let metrics_check = metrics.clone();

    std::thread::spawn(move || {
        let mut conf = ServerConf::new().unwrap();
        conf.threads = 1;
        let mut server = Server::new_with_opt_and_conf(None, conf);
        server.bootstrap();
        let proxy = FluxgateProxy::new(router, false, Some(metrics));
        let mut service =
            http_proxy_service_with_name(&server.configuration, proxy, "Test Fluxgate G1");
        service.add_tcp(&format!("127.0.0.1:{proxy_port}"));
        server.add_service(service);
        server.run_forever();
    });

    // Wait for Pingora listener to become ready.
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 1. /v1/internal/entitlements/grants -> 403 Unified Error Envelope, preserves X-Request-Id, 0 upstream hits
    let (status, head, body) = send_raw_http_request(
        proxy_port,
        "GET",
        "/v1/internal/entitlements/grants",
        "api.example.invalid",
        &[("X-Request-Id", "req-guard-1")],
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(
        header_value(&head, "content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(
        header_value(&head, "x-request-id").as_deref(),
        Some("req-guard-1")
    );
    let env: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(env["error"]["code"], "surface_forbidden");
    assert_eq!(env["error"]["retryable"], false);
    assert_eq!(env["error"]["request_id"], "req-guard-1");
    assert_eq!(
        env["error"]["details"]["path"],
        "/v1/internal/entitlements/grants"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // 2. /v1/introspect -> 403 Unified Error Envelope with generated X-Request-Id
    let (status, head, body) = send_raw_http_request(
        proxy_port,
        "POST",
        "/v1/introspect",
        "api.example.invalid",
        &[],
    )
    .await;
    assert_eq!(status, 403);
    let generated_rid = header_value(&head, "x-request-id").unwrap();
    assert!(!generated_rid.is_empty());
    let env: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(env["error"]["code"], "surface_forbidden");
    assert_eq!(env["error"]["request_id"], generated_rid);
    assert_eq!(env["error"]["details"]["path"], "/v1/introspect");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // 3. /v1/principal without Authorization -> 401 Unified Error Envelope + WWW-Authenticate: Bearer
    let (status, head, body) = send_raw_http_request(
        proxy_port,
        "GET",
        "/v1/principal",
        "api.example.invalid",
        &[("X-Request-Id", "req-auth-1")],
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(
        header_value(&head, "www-authenticate").as_deref(),
        Some("Bearer")
    );
    assert_eq!(
        header_value(&head, "content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(
        header_value(&head, "x-request-id").as_deref(),
        Some("req-auth-1")
    );
    let env: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(env["error"]["code"], "unauthorized");
    assert_eq!(env["error"]["retryable"], false);
    assert_eq!(env["error"]["request_id"], "req-auth-1");
    assert_eq!(env["error"]["details"], json!({}));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // 4. /v1/principal with valid ES256 Bearer -> 200 from mock upstream
    let now = now_unix();
    let bearer_ec = format!("Bearer {}", ec_key.sign_jwt(&valid_claims(now)));
    let (status, _, body) = send_raw_http_request(
        proxy_port,
        "GET",
        "/v1/principal",
        "api.example.invalid",
        &[("Authorization", &bearer_ec)],
    )
    .await;
    assert_eq!(status, 200, "body={body}");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 5. /v1/principal with valid RS256 Bearer -> 200 from mock upstream
    let bearer_rsa = format!("Bearer {}", rsa_key.sign_jwt(&valid_claims(now)));
    let (status, _, _) = send_raw_http_request(
        proxy_port,
        "GET",
        "/v1/principal",
        "api.example.invalid",
        &[("Authorization", &bearer_rsa)],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

    // 6. /healthz bypasses oidc_jwks -> 200 from mock upstream
    let (status, _, _) =
        send_raw_http_request(proxy_port, "GET", "/healthz", "api.example.invalid", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 3);

    // 7. Verify Prometheus counters recorded denials, allows, and JWKS refresh
    let prom = metrics_check.render_prometheus();
    assert!(
        prom.contains(r#"fluxgate_surface_guard_denied_total{host="api.example.invalid",prefix="/v1/internal"} 1"#),
        "metrics:\n{prom}"
    );
    assert!(
        prom.contains(r#"fluxgate_surface_guard_denied_total{host="api.example.invalid",prefix="/v1/introspect"} 1"#),
        "metrics:\n{prom}"
    );
    assert!(
        prom.contains(r#"fluxgate_oidc_jwks_requests_total{host="api.example.invalid",result="deny",reason="missing_bearer"} 1"#),
        "metrics:\n{prom}"
    );
    assert!(
        prom.contains(r#"fluxgate_oidc_jwks_requests_total{host="api.example.invalid",result="allow",reason="ok"} 2"#),
        "metrics:\n{prom}"
    );
    assert!(
        prom.contains(r#"fluxgate_oidc_jwks_refresh_total{issuer="https://accounts.example.invalid",result="updated"} 1"#),
        "metrics:\n{prom}"
    );
}

#[test]
fn test_route_level_filters_and_arc_swap_hot_reload() {
    let v1_cfg = r#"
api.example.invalid {
    handle_path /api/* {
        surface_guard {
            deny_prefix /v1/secret
        }
        oidc_jwks {
            jwks_url https://accounts.example.invalid/.well-known/jwks.json
            issuer https://accounts.example.invalid
            audience aud-v1
        }
        reverse_proxy 127.0.0.1:18080
    }
    respond "public"
}
"#;
    let v2_cfg = r#"
api.example.invalid {
    handle_path /api/* {
        surface_guard {
            preset core_v1
            deny_prefix /v1/secret /v1/admin
        }
        oidc_jwks {
            jwks_url https://accounts.example.invalid/.well-known/jwks.json
            issuer https://accounts.example.invalid
            audience aud-v2
        }
        reverse_proxy 127.0.0.1:18080
    }
    respond "public"
}
"#;

    let mut tmp = NamedTempFile::new().unwrap();
    tmp.write_all(v1_cfg.as_bytes()).unwrap();
    let cfg1 = load_config_with_options(
        tmp.path(),
        ValidateOptions {
            offline: true,
            strict_gitops: true,
        },
    )
    .unwrap();
    let router = Arc::new(ArcSwap::from_pointee(CompiledRouter::compile(&cfg1)));

    // Before reload: /api/v1/secret blocked, /api/v1/admin allowed, route audience is aud-v1
    let guard1 = router.load();
    assert!(matches!(
        guard1.resolve(
            "api.example.invalid",
            &"/api/v1/secret/keys".parse().unwrap()
        ),
        RouteResolution::Forbidden { .. }
    ));
    assert!(matches!(
        guard1.resolve("api.example.invalid", &"/api/v1/admin".parse().unwrap()),
        RouteResolution::Proxy { .. }
    ));
    let (oidc1, eff_path1) = guard1.sites[0]
        .matched_route_oidc_jwks(&"/api/v1/principal".parse().unwrap(), None)
        .unwrap();
    assert_eq!(oidc1.audiences, vec!["aud-v1"]);
    assert_eq!(eff_path1, "/v1/principal");

    // Hot-reload via ArcSwap::store
    let mut tmp2 = NamedTempFile::new().unwrap();
    tmp2.write_all(v2_cfg.as_bytes()).unwrap();
    let cfg2 = load_config_with_options(
        tmp2.path(),
        ValidateOptions {
            offline: true,
            strict_gitops: true,
        },
    )
    .unwrap();
    router.store(Arc::new(CompiledRouter::compile(&cfg2)));

    // New requests see v2 immediately; old guard stays on v1 safely
    let guard2 = router.load();
    assert!(matches!(
        guard2.resolve("api.example.invalid", &"/api/v1/admin".parse().unwrap()),
        RouteResolution::Forbidden { .. }
    ));
    assert!(matches!(
        guard2.resolve(
            "api.example.invalid",
            &"/api/v1/internal/x".parse().unwrap()
        ),
        RouteResolution::Forbidden { .. }
    ));
    let (oidc2, _) = guard2.sites[0]
        .matched_route_oidc_jwks(&"/api/v1/principal".parse().unwrap(), None)
        .unwrap();
    assert_eq!(oidc2.audiences, vec!["aud-v2"]);
    assert!(matches!(
        guard1.resolve("api.example.invalid", &"/api/v1/admin".parse().unwrap()),
        RouteResolution::Proxy { .. }
    ));
}
