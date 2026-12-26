use arc_swap::ArcSwap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use fluxgate::config::{load_config_with_options, ValidateOptions};
use fluxgate::filters::{CompiledRateLimiter, RateLimitDecision};
use fluxgate::metrics::MetricsRegistry;
use fluxgate::proxy::{CompiledRouter, FluxgateProxy};
use fluxgate::telemetry::parse_traceparent;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::sign::Signer;
use pingora::proxy::http_proxy_service_with_name;
use pingora::server::configuration::ServerConf;
use pingora::server::Server;
use serde_json::{json, Value};
use std::collections::HashMap;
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
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}

fn tenant_claims(now: i64, sub: &str, tenant_id: &str) -> Value {
    json!({
        "iss": ISSUER,
        "sub": sub,
        "tenant_id": tenant_id,
        "aud": AUDIENCE,
        "iat": now - 10,
        "nbf": now - 10,
        "exp": now + 300,
    })
}

async fn start_mock_jwks(keys: Vec<Value>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let body = json!({ "keys": keys }).to_string();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let body_c = body.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_c}",
                    body_c.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}/.well-known/jwks.json")
}

fn free_local_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn spawn_pingora(router: Arc<ArcSwap<CompiledRouter>>, metrics: Arc<MetricsRegistry>) -> u16 {
    let port = free_local_port();
    std::thread::spawn(move || {
        let mut conf = ServerConf::new().unwrap();
        conf.threads = 1;
        let mut server = Server::new_with_opt_and_conf(None, conf);
        server.bootstrap();
        let proxy = FluxgateProxy::new(router, false, Some(metrics));
        let mut service =
            http_proxy_service_with_name(&server.configuration, proxy, "Test Fluxgate G2-G3");
        service.add_tcp(&format!("127.0.0.1:{port}"));
        server.add_service(service);
        server.run_forever();
    });
    port
}

async fn wait_for_port(port: u16) {
    for _ in 0..60 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    panic!("Pingora listener on port {port} did not become ready in time");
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

fn parse_request_headers(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in raw.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    map
}

#[tokio::test]
async fn test_strict_gitops_offline_g1_g2_g3_zero_network_io() {
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_addr = probe_listener.local_addr().unwrap();
    let touched = Arc::new(AtomicBool::new(false));
    let touched_bg = touched.clone();
    tokio::spawn(async move {
        if probe_listener.accept().await.is_ok() {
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
        exclude_prefix /healthz
    }}

    rate_limit {{
        key tenant_route
        rps 50
        burst 100
        prefix /v1/
        max_entries 10000
    }}

    error_envelope {{
        format core_v1
        statuses 429 502 503 504
    }}

    otel_trace {{
        enabled true
        sample_ratio 0.1
        exclude_prefix /healthz /readyz /metrics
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
    .expect("G1+G2+G3 config must validate offline");
    let _router = CompiledRouter::compile(&cfg);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !touched.load(Ordering::SeqCst),
        "strict-gitops offline validation must make zero network calls"
    );
}

#[test]
fn test_validation_rejects_invalid_g2_g3_directives() {
    let cases = [
        (
            "bad rate_limit key",
            r#"
a.example.invalid {
    rate_limit {
        key header_x_tenant
        rps 10
    }
    respond "ok"
}
"#,
        ),
        (
            "zero rps",
            r#"
a.example.invalid {
    rate_limit {
        key ip
        rps 0
        burst 5
    }
    respond "ok"
}
"#,
        ),
        (
            "zero max_entries",
            r#"
a.example.invalid {
    rate_limit {
        key ip
        rps 10
        burst 5
        max_entries 0
    }
    respond "ok"
}
"#,
        ),
        (
            "rate_limit prefix missing slash",
            r#"
a.example.invalid {
    rate_limit {
        key ip
        rps 10
        prefix v1/
    }
    respond "ok"
}
"#,
        ),
        (
            "unknown error_envelope format",
            r#"
a.example.invalid {
    error_envelope {
        format legacy_xml
        statuses 502
    }
    respond "ok"
}
"#,
        ),
        (
            "non-error status in error_envelope",
            r#"
a.example.invalid {
    error_envelope {
        format core_v1
        statuses 200 502
    }
    respond "ok"
}
"#,
        ),
        (
            "sample_ratio > 1",
            r#"
a.example.invalid {
    otel_trace {
        enabled true
        sample_ratio 1.5
    }
    respond "ok"
}
"#,
        ),
        (
            "otel exclude_prefix missing slash",
            r#"
a.example.invalid {
    otel_trace {
        exclude_prefix healthz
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

#[test]
fn test_rate_limiter_max_entries_and_arc_swap_hot_reload() {
    let v1_cfg = r#"
api.example.invalid {
    rate_limit {
        key ip
        rps 1
        burst 2
        prefix /v1/
        max_entries 16
    }
    error_envelope on
    otel_trace {
        enabled true
        sample_ratio 1.0
        exclude_prefix /healthz
    }
    reverse_proxy 127.0.0.1:18080
}
"#;
    let v2_cfg = r#"
api.example.invalid {
    rate_limit {
        key ip_route
        rps 5
        burst 5
        prefix /v1/
        max_entries 32
    }
    error_envelope {
        format core_v1
        statuses 502 503
    }
    otel_trace {
        enabled false
        sample_ratio 0.0
        exclude_prefix /healthz /readyz
    }
    reverse_proxy 127.0.0.1:18080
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

    {
        let r = router.load();
        let site = r.find_site("api.example.invalid").unwrap();
        let rl = site.rate_limit.as_ref().unwrap();
        assert_eq!(rl.key_label(), "ip");
        assert_eq!(rl.max_entries(), 16);
        assert!(site.error_envelope.as_ref().unwrap().statuses() == [429, 502, 503, 504]);
        assert!(site.otel_trace.as_ref().unwrap().enabled);
    }

    // Flood 200 distinct IPs into the v1 limiter and verify memory cap holds.
    let rl_v1: Arc<CompiledRateLimiter> = router
        .load()
        .find_site("api.example.invalid")
        .unwrap()
        .rate_limit
        .clone()
        .unwrap();
    for i in 0..200 {
        let _ = rl_v1.check_key_at(&format!("ip:192.0.2.{i}"), i as u64);
    }
    assert!(rl_v1.tracked_entries() <= 16);
    assert!(matches!(
        rl_v1.check_key_at("ip:198.51.100.1", 1000),
        RateLimitDecision::Allow
    ));

    // Hot-reload v2 config via ArcSwap.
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

    let r2 = router.load();
    let site2 = r2.find_site("api.example.invalid").unwrap();
    assert_eq!(site2.rate_limit.as_ref().unwrap().key_label(), "ip_route");
    assert_eq!(site2.rate_limit.as_ref().unwrap().max_entries(), 32);
    assert_eq!(
        site2.error_envelope.as_ref().unwrap().statuses(),
        &[502, 503]
    );
    assert!(!site2.otel_trace.as_ref().unwrap().enabled);
    assert!(site2.otel_trace.as_ref().unwrap().is_excluded("/readyz"));
}

#[tokio::test]
async fn test_e2e_rate_limit_tenant_isolation_spoof_ignored_and_429_envelope() {
    let rsa = TestRsaKey::generate("rl-kid");
    let jwks_url = start_mock_jwks(vec![rsa.jwk.clone()]).await;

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
    oidc_jwks {{
        jwks_url {jwks_url}
        issuer {ISSUER}
        audience {AUDIENCE}
        include_prefix /v1/
        exclude_prefix /healthz
    }}

    rate_limit {{
        key tenant_route
        rps 1
        burst 2
        prefix /v1/
        max_entries 100
    }}

    reverse_proxy {upstream_addr}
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
    .unwrap();

    let router = Arc::new(ArcSwap::from_pointee(CompiledRouter::compile(&cfg)));
    let metrics = Arc::new(MetricsRegistry::new());
    let proxy_port = spawn_pingora(router, metrics.clone());
    wait_for_port(proxy_port).await;

    let now = now_unix();
    let bearer_a = format!(
        "Bearer {}",
        rsa.sign_jwt(&tenant_claims(now, "user-a", "tenant-a"))
    );
    let bearer_b = format!(
        "Bearer {}",
        rsa.sign_jwt(&tenant_claims(now, "user-b", "tenant-b"))
    );

    // Tenant A gets burst=2 allowed, even when spoofing different X-Tenant-Id headers!
    let (s1, _, _) = send_raw_http_request(
        proxy_port,
        "GET",
        "/v1/items",
        "api.example.invalid",
        &[("Authorization", &bearer_a), ("X-Tenant-Id", "spoof-1")],
    )
    .await;
    let (s2, _, _) = send_raw_http_request(
        proxy_port,
        "GET",
        "/v1/items",
        "api.example.invalid",
        &[("Authorization", &bearer_a), ("X-Tenant-Id", "spoof-2")],
    )
    .await;
    assert_eq!(s1, 200);
    assert_eq!(s2, 200);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

    // 3rd request for tenant A (even with a BRAND NEW spoofed X-Tenant-Id!) -> 429 + envelope
    let (s3, h3, b3) = send_raw_http_request(
        proxy_port,
        "GET",
        "/v1/items",
        "api.example.invalid",
        &[
            ("Authorization", &bearer_a),
            ("X-Tenant-Id", "spoof-3"),
            ("X-Request-Id", "req-rl-429"),
        ],
    )
    .await;
    assert_eq!(s3, 429, "body={b3}");
    assert_eq!(
        header_value(&h3, "content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(
        header_value(&h3, "x-request-id").as_deref(),
        Some("req-rl-429")
    );
    let retry_after = header_value(&h3, "retry-after")
        .expect("Retry-After header must be set on 429")
        .parse::<u64>()
        .unwrap();
    assert!(retry_after >= 1);
    let env: Value = serde_json::from_str(&b3).unwrap();
    assert_eq!(env["error"]["code"], "rate_limited");
    assert_eq!(env["error"]["retryable"], true);
    assert_eq!(env["error"]["request_id"], "req-rl-429");
    // Upstream hit count MUST NOT increase on 429.
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

    // Tenant B has its own isolated bucket -> 200 OK!
    let (sb, _, _) = send_raw_http_request(
        proxy_port,
        "GET",
        "/v1/items",
        "api.example.invalid",
        &[("Authorization", &bearer_b), ("X-Tenant-Id", "tenant-a")],
    )
    .await;
    assert_eq!(sb, 200);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 3);

    let prom = metrics.render_prometheus();
    assert!(
        prom.contains(
            r#"fluxgate_rate_limit_requests_total{host="api.example.invalid",key="tenant_route",result="allowed"} 3"#
        ),
        "metrics:\n{prom}"
    );
    assert!(
        prom.contains(
            r#"fluxgate_rate_limit_requests_total{host="api.example.invalid",key="tenant_route",result="denied"} 1"#
        ),
        "metrics:\n{prom}"
    );
}

#[tokio::test]
async fn test_e2e_error_envelope_and_otel_trace_propagation() {
    let seen_headers: Arc<Mutex<HashMap<String, HashMap<String, String>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let seen_bg = seen_headers.clone();

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = upstream_listener.accept().await else {
                break;
            };
            let seen_c = seen_bg.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = raw
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_string();
                let hdrs = parse_request_headers(&raw);
                seen_c.lock().unwrap().insert(path.clone(), hdrs);

                let resp = match path.as_str() {
                    "/plain-502" => {
                        let b = "nginx bad gateway";
                        format!(
                            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    "/empty-504" => {
                        "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    }
                    "/plain-503" => {
                        let b = "overloaded";
                        format!(
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    "/json-502" => {
                        let b = r#"{"custom_upstream":true,"detail":"keep me verbatim"}"#;
                        format!(
                            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    "/plain-429" => {
                        let b = "too many";
                        format!(
                            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/plain\r\nRetry-After: 7\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    _ => {
                        let b = r#"{"ok":true}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                };
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Dead port to test gateway-generated 502 envelope normalization.
    let dead_port = free_local_port();

    let cfg_text = format!(
        r#"
api.example.invalid {{
    error_envelope {{
        format core_v1
        statuses 429 502 503 504
    }}

    otel_trace {{
        enabled true
        sample_ratio 1.0
        exclude_prefix /healthz /readyz /metrics
    }}

    handle_path /dead/* {{
        reverse_proxy 127.0.0.1:{dead_port}
    }}

    reverse_proxy {upstream_addr}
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
    .unwrap();

    // Ensure OTEL_SDK_DISABLED=true still preserves first-hop W3C traceparent/baggage/X-Request-Id.
    std::env::set_var("OTEL_SDK_DISABLED", "true");
    let router = Arc::new(ArcSwap::from_pointee(CompiledRouter::compile(&cfg)));
    let metrics = Arc::new(MetricsRegistry::new());
    let proxy_port = spawn_pingora(router, metrics.clone());
    wait_for_port(proxy_port).await;

    // 1. Non-JSON upstream 502 -> rewritten to Core API v1 JSON envelope
    let (s, h, b) = send_raw_http_request(
        proxy_port,
        "GET",
        "/plain-502",
        "api.example.invalid",
        &[("X-Request-Id", "req-502-html")],
    )
    .await;
    assert_eq!(s, 502);
    assert_eq!(
        header_value(&h, "content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(
        header_value(&h, "x-request-id").as_deref(),
        Some("req-502-html")
    );
    let env: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(env["error"]["code"], "bad_gateway");
    assert_eq!(env["error"]["retryable"], true);
    assert_eq!(env["error"]["request_id"], "req-502-html");

    // 2. Non-JSON upstream 503 -> rewritten
    let (s, h, b) = send_raw_http_request(
        proxy_port,
        "GET",
        "/plain-503",
        "api.example.invalid",
        &[("X-Request-Id", "req-503-txt")],
    )
    .await;
    assert_eq!(s, 503);
    assert_eq!(
        header_value(&h, "content-type").as_deref(),
        Some("application/json")
    );
    let env: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(env["error"]["code"], "service_unavailable");
    assert_eq!(env["error"]["request_id"], "req-503-txt");

    // 3. Empty upstream 504 -> rewritten with strictly valid Content-Length
    let (s, h, b) = send_raw_http_request(
        proxy_port,
        "GET",
        "/empty-504",
        "api.example.invalid",
        &[("X-Request-Id", "req-504-empty")],
    )
    .await;
    assert_eq!(s, 504);
    assert_eq!(
        header_value(&h, "content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(
        header_value(&h, "content-length")
            .unwrap()
            .parse::<usize>()
            .unwrap(),
        b.len()
    );
    let env: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(env["error"]["code"], "gateway_timeout");
    assert_eq!(env["error"]["request_id"], "req-504-empty");

    // 4. Non-JSON upstream 429 -> rewritten AND preserves Retry-After
    let (s, h, b) =
        send_raw_http_request(proxy_port, "GET", "/plain-429", "api.example.invalid", &[]).await;
    assert_eq!(s, 429);
    assert_eq!(header_value(&h, "retry-after").as_deref(), Some("7"));
    let env: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(env["error"]["code"], "rate_limited");
    assert_eq!(env["error"]["retryable"], true);

    // 5. Valid upstream JSON 502 -> preserved verbatim!
    let (s, h, b) =
        send_raw_http_request(proxy_port, "GET", "/json-502", "api.example.invalid", &[]).await;
    assert_eq!(s, 502);
    assert!(header_value(&h, "content-type")
        .unwrap()
        .starts_with("application/json"));
    assert_eq!(b, r#"{"custom_upstream":true,"detail":"keep me verbatim"}"#);

    // 6. Gateway-generated 502 (dead upstream) -> rewritten to Core API v1 JSON envelope!
    let (s, h, b) = send_raw_http_request(
        proxy_port,
        "GET",
        "/dead/ping",
        "api.example.invalid",
        &[("X-Request-Id", "req-dead-502")],
    )
    .await;
    assert_eq!(s, 502);
    assert_eq!(
        header_value(&h, "content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(
        header_value(&h, "x-request-id").as_deref(),
        Some("req-dead-502")
    );
    let env: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(env["error"]["code"], "bad_gateway");
    assert_eq!(env["error"]["retryable"], true);

    // 7. W3C traceparent minting when absent + baggage + minted X-Request-Id propagation
    let (s, _, _) = send_raw_http_request(
        proxy_port,
        "GET",
        "/trace-mint",
        "api.example.invalid",
        &[("baggage", "tenant=acme,region=ap-northeast-1")],
    )
    .await;
    assert_eq!(s, 200);
    {
        let map = seen_headers.lock().unwrap();
        let hdrs = map.get("/trace-mint").expect("upstream saw /trace-mint");
        let tp = hdrs
            .get("traceparent")
            .expect("fluxgate must mint traceparent when absent");
        let (ver, tid, sid, flags) = parse_traceparent(tp).expect("valid W3C traceparent");
        assert_eq!(ver, 0);
        assert_ne!(tid, [0u8; 16]);
        assert_ne!(sid, [0u8; 8]);
        assert_eq!(flags, 0x01);
        assert_eq!(
            hdrs.get("baggage").map(String::as_str),
            Some("tenant=acme,region=ap-northeast-1")
        );
        let rid = hdrs
            .get("x-request-id")
            .expect("fluxgate must mint X-Request-Id");
        assert!(rid.starts_with("fg-"));
    }

    // 8. Incoming valid W3C traceparent -> trace-id preserved, NEW child span-id minted
    let parent_tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let parent_sid = "00f067aa0ba902b7";
    let (s, _, _) = send_raw_http_request(
        proxy_port,
        "GET",
        "/trace-propagate",
        "api.example.invalid",
        &[
            ("traceparent", &format!("00-{parent_tid}-{parent_sid}-01")),
            ("baggage", "plan=pro"),
            ("X-Request-Id", "req-prop-1"),
        ],
    )
    .await;
    assert_eq!(s, 200);
    {
        let map = seen_headers.lock().unwrap();
        let hdrs = map
            .get("/trace-propagate")
            .expect("upstream saw /trace-propagate");
        let tp = hdrs.get("traceparent").unwrap();
        let (_, out_tid, out_sid, out_flags) = parse_traceparent(tp).unwrap();
        assert_eq!(hex::encode(out_tid), parent_tid);
        assert_ne!(hex::encode(out_sid), parent_sid);
        assert_eq!(out_flags, 0x01);
        assert_eq!(hdrs.get("baggage").map(String::as_str), Some("plan=pro"));
        assert_eq!(
            hdrs.get("x-request-id").map(String::as_str),
            Some("req-prop-1")
        );
    }

    // 9. exclude_prefix (/healthz) skips traceparent minting while keeping X-Request-Id
    let (s, _, _) = send_raw_http_request(
        proxy_port,
        "GET",
        "/healthz",
        "api.example.invalid",
        &[("X-Request-Id", "req-healthz")],
    )
    .await;
    assert_eq!(s, 200);
    {
        let map = seen_headers.lock().unwrap();
        let hdrs = map.get("/healthz").expect("upstream saw /healthz");
        assert!(
            !hdrs.contains_key("traceparent"),
            "excluded path /healthz must not mint traceparent"
        );
        assert_eq!(
            hdrs.get("x-request-id").map(String::as_str),
            Some("req-healthz")
        );
    }

    std::env::remove_var("OTEL_SDK_DISABLED");

    let prom = metrics.render_prometheus();
    assert!(
        prom.contains(
            r#"fluxgate_error_envelope_rewritten_total{host="api.example.invalid",status="502"} 2"#
        ),
        "metrics:\n{prom}"
    );
    assert!(
        prom.contains(
            r#"fluxgate_error_envelope_rewritten_total{host="api.example.invalid",status="503"} 1"#
        ),
        "metrics:\n{prom}"
    );
    assert!(
        prom.contains(
            r#"fluxgate_error_envelope_rewritten_total{host="api.example.invalid",status="504"} 1"#
        ),
        "metrics:\n{prom}"
    );
    assert!(
        prom.contains(
            r#"fluxgate_error_envelope_rewritten_total{host="api.example.invalid",status="429"} 1"#
        ),
        "metrics:\n{prom}"
    );
}
