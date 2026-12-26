use crate::config::{HealthCheckMethod, HybridHealthCheckConfig, SecretRef, UpstreamTarget};
use crate::hybrid::{current_unix_ms, current_unix_secs, current_utc_day, CompiledHybridUpstream};
use crate::metrics::MetricsRegistry;
use crate::proxy::CompiledRouter;
use crate::vault::SecretStore;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::Semaphore;

const DEFAULT_MAX_CONCURRENT_PROBES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProbeSignature {
    target_key: String,
    method: &'static str,
    path: Option<String>,
    rewrite_host: Option<String>,
    expected_status: Vec<u16>,
    timeout_ms: u64,
}

impl ProbeSignature {
    fn from_upstream(up: &CompiledHybridUpstream, hc: &HybridHealthCheckConfig) -> Self {
        let target_key = match &up.target {
            UpstreamTarget::Tcp(addr) => format!("tcp://{addr}"),
            UpstreamTarget::Uds(path) => format!("uds://{}", path.display()),
            UpstreamTarget::Https { addr, sni, .. } => format!("https://{addr}?sni={sni}"),
        };
        let method = match hc.method {
            HealthCheckMethod::Get => "GET",
            HealthCheckMethod::Head => "HEAD",
        };
        Self {
            target_key,
            method,
            path: hc.path.clone(),
            rewrite_host: up.rewrite_host.clone(),
            expected_status: hc.expected_status.clone(),
            timeout_ms: hc.timeout_ms,
        }
    }
}

pub struct HybridHealthCheckService {
    pub router: Arc<ArcSwap<CompiledRouter>>,
    pub secret_store: Arc<SecretStore>,
    pub metrics: Option<Arc<MetricsRegistry>>,
    client: reqwest::Client,
    max_concurrent_probes: usize,
}

impl HybridHealthCheckService {
    pub fn new(
        router: Arc<ArcSwap<CompiledRouter>>,
        secret_store: Arc<SecretStore>,
        metrics: Option<Arc<MetricsRegistry>>,
    ) -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(2)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            router,
            secret_store,
            metrics,
            client,
            max_concurrent_probes: DEFAULT_MAX_CONCURRENT_PROBES,
        }
    }

    pub async fn probe_once(&self, targets: Vec<(String, Arc<CompiledHybridUpstream>)>) {
        if targets.is_empty() {
            return;
        }

        // Deduplicate probes across routes/sites sharing the exact same upstream signature.
        let mut grouped: HashMap<ProbeSignature, Vec<(String, Arc<CompiledHybridUpstream>)>> =
            HashMap::new();
        for (pool_id, up) in targets {
            let Some(hc) = up.health_check.as_ref() else {
                continue;
            };
            if !hc.enabled {
                continue;
            }
            let sig = ProbeSignature::from_upstream(&up, hc);
            grouped.entry(sig).or_default().push((pool_id, up));
        }

        let sem = Arc::new(Semaphore::new(self.max_concurrent_probes));
        let mut handles = Vec::with_capacity(grouped.len());

        for (_sig, members) in grouped {
            let sem = sem.clone();
            let client = self.client.clone();
            let store = self.secret_store.clone();
            let metrics = self.metrics.clone();
            let sample_up = members[0].1.clone();
            let hc = sample_up.health_check.clone().unwrap();

            handles.push(tokio::spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return;
                };
                let start = Instant::now();
                let ok = execute_probe(&client, &store, &sample_up, &hc).await;
                let rtt_us = start.elapsed().as_micros() as u64;
                let now_unix = current_unix_secs();
                let now_ms = current_unix_ms();

                for (pool_id, up) in members {
                    let transition = up.record_probe_result(ok, rtt_us, now_unix, now_ms);
                    if let Some(became_healthy) = transition {
                        tracing::warn!(
                            pool = %pool_id,
                            upstream = %up.name,
                            healthy = became_healthy,
                            rtt_ms = rtt_us as f64 / 1000.0,
                            "Hybrid upstream health state changed"
                        );
                    }
                    if let Some(m) = &metrics {
                        m.record_upstream_health_probe(
                            &pool_id,
                            &up.name,
                            ok,
                            rtt_us as f64 / 1_000_000.0,
                        );
                    }
                }
            }));
        }

        for h in handles {
            let _ = h.await;
        }
    }

    fn refresh_runtime_metrics(&self, router: &CompiledRouter) {
        let Some(m) = &self.metrics else {
            return;
        };
        let now_ms = current_unix_ms();
        for pool in router.hybrid_pools() {
            for up in &pool.upstreams {
                let eff_w = up.effective_weight(pool.mode, pool.latency_target_ms, now_ms);
                m.update_upstream_runtime_metrics(
                    &pool.pool_id,
                    &up.name,
                    up.is_healthy(),
                    up.ewma_latency_ms() / 1000.0,
                    eff_w,
                    up.in_flight(),
                );
            }
        }
    }
}

#[async_trait]
impl BackgroundService for HybridHealthCheckService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        tracing::info!(
            max_concurrent = self.max_concurrent_probes,
            "Active upstream health checker started"
        );
        let mut next_due: HashMap<usize, Instant> = HashMap::new();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    tracing::info!("Shutting down active upstream health checker");
                    break;
                }
                _ = tick.tick() => {
                    let router = self.router.load_full();
                    let pools = router.hybrid_pools();
                    let now = Instant::now();
                    let mut live_ptrs: HashSet<usize> = HashSet::new();
                    let mut due: Vec<(String, Arc<CompiledHybridUpstream>)> = Vec::new();

                    for pool in &pools {
                        for up in &pool.upstreams {
                            let Some(hc) = &up.health_check else {
                                continue;
                            };
                            if !hc.enabled {
                                continue;
                            }
                            let ptr = Arc::as_ptr(up) as usize;
                            live_ptrs.insert(ptr);
                            let is_due = match next_due.get(&ptr) {
                                Some(&due_at) => now >= due_at,
                                None => true,
                            };
                            if is_due {
                                next_due.insert(ptr, now + Duration::from_millis(hc.interval_ms));
                                due.push((pool.pool_id.clone(), up.clone()));
                            }
                        }
                    }

                    // Prune stale pointers after ArcSwap router reloads (zero leaks).
                    next_due.retain(|ptr, _| live_ptrs.contains(ptr));

                    if !due.is_empty() {
                        self.probe_once(due).await;
                    }
                    self.refresh_runtime_metrics(&router);
                }
            }
        }
    }
}

fn status_is_healthy(status: u16, expected: &[u16]) -> bool {
    if expected.is_empty() {
        (200..=399).contains(&status)
    } else {
        expected.contains(&status)
    }
}

fn resolve_headers(
    store: &SecretStore,
    configured: &[(String, SecretRef)],
) -> Vec<(String, String)> {
    configured
        .iter()
        .filter_map(|(k, v)| {
            store
                .resolve_secret_ref(v)
                .ok()
                .map(|z| (k.clone(), z.to_string()))
        })
        .collect()
}

fn split_host_port(addr: &str) -> (&str, u16) {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return match sock {
            SocketAddr::V4(_) => (
                addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr),
                sock.port(),
            ),
            SocketAddr::V6(_) => (
                addr.rsplit_once(':')
                    .map(|(h, _)| h.trim_matches(['[', ']']))
                    .unwrap_or(addr),
                sock.port(),
            ),
        };
    }
    if let Some((host, port_str)) = addr.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return (host.trim_matches(['[', ']']), port);
        }
    }
    (addr, 443)
}

async fn execute_probe(
    client: &reqwest::Client,
    store: &SecretStore,
    up: &CompiledHybridUpstream,
    hc: &HybridHealthCheckConfig,
) -> bool {
    let timeout = Duration::from_millis(hc.timeout_ms);
    match &up.target {
        UpstreamTarget::Tcp(addr) => match &hc.path {
            None => matches!(
                tokio::time::timeout(timeout, TcpStream::connect(addr)).await,
                Ok(Ok(_))
            ),
            Some(path) => {
                let url = format!("http://{addr}{path}");
                let mut req = match hc.method {
                    HealthCheckMethod::Get => client.get(&url),
                    HealthCheckMethod::Head => client.head(&url),
                }
                .timeout(timeout);
                if let Some(rh) = &up.rewrite_host {
                    req = req.header("Host", rh);
                }
                for (k, v) in resolve_headers(store, &up.headers_up) {
                    req = req.header(k, v);
                }
                match req.send().await {
                    Ok(resp) => status_is_healthy(resp.status().as_u16(), &hc.expected_status),
                    Err(_) => false,
                }
            }
        },
        UpstreamTarget::Https { addr, sni, .. } => {
            let path = hc.path.as_deref().unwrap_or("/");
            let (host, port) = split_host_port(addr);
            let port_suffix = if port == 443 {
                String::new()
            } else {
                format!(":{port}")
            };
            let url = format!("https://{sni}{port_suffix}{path}");

            let host_is_ip = host.parse::<std::net::IpAddr>().is_ok();
            let probe_client = if host_is_ip || !host.eq_ignore_ascii_case(sni) {
                let resolved = match addr.parse::<SocketAddr>() {
                    Ok(s) => Some(s),
                    Err(_) => tokio::net::lookup_host(addr)
                        .await
                        .ok()
                        .and_then(|mut it| it.next()),
                };
                let Some(sock_addr) = resolved else {
                    return false;
                };
                match reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .resolve(sni, sock_addr)
                    .timeout(timeout)
                    .build()
                {
                    Ok(c) => c,
                    Err(_) => return false,
                }
            } else {
                client.clone()
            };

            let mut req = match hc.method {
                HealthCheckMethod::Get => probe_client.get(&url),
                HealthCheckMethod::Head => probe_client.head(&url),
            }
            .timeout(timeout);
            if let Some(rh) = &up.rewrite_host {
                if !rh.eq_ignore_ascii_case(sni) {
                    req = req.header("Host", rh);
                }
            }
            for (k, v) in resolve_headers(store, &up.headers_up) {
                req = req.header(k, v);
            }
            match req.send().await {
                Ok(resp) => status_is_healthy(resp.status().as_u16(), &hc.expected_status),
                Err(_) => false,
            }
        }
        UpstreamTarget::Uds(path) => match &hc.path {
            None => matches!(
                tokio::time::timeout(timeout, UnixStream::connect(path)).await,
                Ok(Ok(_))
            ),
            Some(req_path) => {
                let method = match hc.method {
                    HealthCheckMethod::Get => "GET",
                    HealthCheckMethod::Head => "HEAD",
                };
                let host = up.rewrite_host.as_deref().unwrap_or("localhost");
                let res = tokio::time::timeout(timeout, async {
                    let mut stream = UnixStream::connect(path).await?;
                    let req = format!(
                        "{method} {req_path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                    );
                    stream.write_all(req.as_bytes()).await?;
                    let mut buf = [0u8; 256];
                    let n = stream.read(&mut buf).await?;
                    let first_line = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let status = first_line
                        .split_whitespace()
                        .nth(1)
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(0);
                    Ok::<u16, std::io::Error>(status)
                })
                .await;
                match res {
                    Ok(Ok(status)) => status_is_healthy(status, &hc.expected_status),
                    _ => false,
                }
            }
        },
    }
}

pub fn build_upstreams_status_json(router: &CompiledRouter) -> serde_json::Value {
    let now_ms = current_unix_ms();
    let utc_day = current_utc_day();
    let pools: Vec<serde_json::Value> = router
        .hybrid_pools()
        .into_iter()
        .map(|pool| {
            let upstreams: Vec<serde_json::Value> = pool
                .upstreams
                .iter()
                .map(|up| {
                    let role = match up.role {
                        crate::config::HybridUpstreamRole::Primary => "primary",
                        crate::config::HybridUpstreamRole::Fallback => "fallback",
                    };
                    let eff_w = up.effective_weight(pool.mode, pool.latency_target_ms, now_ms);
                    serde_json::json!({
                        "name": up.name,
                        "role": role,
                        "healthy": up.is_healthy(),
                        "base_weight": up.weight,
                        "effective_weight": eff_w,
                        "ewma_latency_ms": (up.ewma_latency_ms() * 100.0).round() / 100.0,
                        "last_probe_latency_ms": (up.last_probe_latency_ms() * 100.0).round() / 100.0,
                        "last_probe_unix": up.last_probe_unix(),
                        "in_flight": up.in_flight(),
                        "consecutive_failures": up.consecutive_failures(),
                        "consecutive_successes": up.consecutive_successes(),
                        "probes_ok": up.probes_ok(),
                        "probes_fail": up.probes_fail(),
                        "health_check_enabled": up.health_check.as_ref().is_some_and(|hc| hc.enabled),
                        "daily_budget": up.daily_budget,
                        "daily_budget_used": up.daily_budget_used(utc_day),
                    })
                })
                .collect();
            serde_json::json!({
                "pool_id": pool.pool_id,
                "mode": pool.mode.as_str(),
                "latency_target_ms": pool.latency_target_ms,
                "upstreams": upstreams,
            })
        })
        .collect();
    serde_json::json!({ "pools": pools })
}
