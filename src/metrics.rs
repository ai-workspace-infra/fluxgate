use crate::proxy::CompiledRouter;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const DURATION_BUCKETS: [f64; 12] = [
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

#[derive(Default)]
struct RouteSeries {
    count: u64,
    sum_secs: f64,
    buckets: [u64; 12],
}

#[derive(Default, Clone, Copy)]
struct VaultMetricState {
    success: bool,
    last_sync_unix: i64,
    version: u64,
}

pub struct MetricsRegistry {
    start_time: Instant,
    active_connections: AtomicI64,
    requests_by_status: Mutex<HashMap<(String, String, u16), u64>>,
    latency_by_route: Mutex<HashMap<(String, String), RouteSeries>>,
    upstream_errors: Mutex<HashMap<String, u64>>,
    hybrid_fallbacks: Mutex<HashMap<(String, String), u64>>,
    hybrid_scheduling: Mutex<HashMap<(String, String, String), u64>>,
    upstream_health_status: Mutex<HashMap<(String, String), bool>>,
    upstream_health_probes: Mutex<HashMap<(String, String, String), u64>>,
    upstream_health_probe_latency: Mutex<HashMap<(String, String), f64>>,
    upstream_ewma_latency: Mutex<HashMap<(String, String), f64>>,
    upstream_effective_weight: Mutex<HashMap<(String, String), u64>>,
    upstream_in_flight: Mutex<HashMap<(String, String), u64>>,
    surface_guard_denied: Mutex<HashMap<(String, String), u64>>,
    oidc_jwks_requests: Mutex<HashMap<(String, String, String), u64>>,
    oidc_jwks_refresh: Mutex<HashMap<(String, String), u64>>,
    rate_limit_requests: Mutex<HashMap<(String, String, String), u64>>,
    error_envelope_rewritten: Mutex<HashMap<(String, u16), u64>>,
    vault_sync: Mutex<HashMap<String, VaultMetricState>>,
    config_reload_success: AtomicI64,
    config_last_reload_unix: AtomicI64,
    config_hash: Mutex<String>,
    tls_cert_expiry: Mutex<HashMap<String, i64>>,
    acme_renews: Mutex<HashMap<(String, String, String), u64>>,
    hyperdrive_snapshot: Mutex<Option<HyperdriveSnapshot>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HyperdriveQueryBucket {
    pub config_id: String,
    pub cache_status: String,
    pub event_status: String,
    pub count: u64,
}

#[derive(Debug, Clone, Default)]
pub struct HyperdriveSnapshot {
    pub scrape_success: bool,
    pub last_scrape_unix: i64,
    pub daily_buckets: Vec<HyperdriveQueryBucket>,
    pub recent_5m_buckets: Vec<HyperdriveQueryBucket>,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Self {
            start_time: Instant::now(),
            active_connections: AtomicI64::new(0),
            requests_by_status: Mutex::new(HashMap::new()),
            latency_by_route: Mutex::new(HashMap::new()),
            upstream_errors: Mutex::new(HashMap::new()),
            hybrid_fallbacks: Mutex::new(HashMap::new()),
            hybrid_scheduling: Mutex::new(HashMap::new()),
            upstream_health_status: Mutex::new(HashMap::new()),
            upstream_health_probes: Mutex::new(HashMap::new()),
            upstream_health_probe_latency: Mutex::new(HashMap::new()),
            upstream_ewma_latency: Mutex::new(HashMap::new()),
            upstream_effective_weight: Mutex::new(HashMap::new()),
            upstream_in_flight: Mutex::new(HashMap::new()),
            surface_guard_denied: Mutex::new(HashMap::new()),
            oidc_jwks_requests: Mutex::new(HashMap::new()),
            oidc_jwks_refresh: Mutex::new(HashMap::new()),
            rate_limit_requests: Mutex::new(HashMap::new()),
            error_envelope_rewritten: Mutex::new(HashMap::new()),
            vault_sync: Mutex::new(HashMap::new()),
            config_reload_success: AtomicI64::new(1),
            config_last_reload_unix: AtomicI64::new(now_unix),
            config_hash: Mutex::new(String::new()),
            tls_cert_expiry: Mutex::new(HashMap::new()),
            acme_renews: Mutex::new(HashMap::new()),
            hyperdrive_snapshot: Mutex::new(None),
        }
    }

    pub fn inc_active(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active(&self) {
        self.active_connections.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn record_request(&self, host: &str, route: &str, status: u16, duration_secs: f64) {
        let h = if host.is_empty() { "unknown" } else { host };
        let host_clean = h.split(':').next().unwrap_or(h).to_ascii_lowercase();

        if let Ok(mut map) = self.requests_by_status.lock() {
            *map.entry((host_clean.clone(), route.to_string(), status))
                .or_insert(0) += 1;
        }

        if let Ok(mut lat) = self.latency_by_route.lock() {
            let entry = lat.entry((host_clean, route.to_string())).or_default();
            entry.count += 1;
            entry.sum_secs += duration_secs;
            for (idx, bound) in DURATION_BUCKETS.iter().enumerate() {
                if duration_secs <= *bound {
                    entry.buckets[idx] += 1;
                }
            }
        }
    }

    pub fn record_upstream_error(&self, upstream: &str) {
        if let Ok(mut map) = self.upstream_errors.lock() {
            *map.entry(upstream.to_string()).or_insert(0) += 1;
        }
    }

    pub fn record_hybrid_fallback(&self, upstream: &str, reason: &str) {
        if let Ok(mut map) = self.hybrid_fallbacks.lock() {
            *map.entry((upstream.to_string(), reason.to_string()))
                .or_insert(0) += 1;
        }
    }

    pub fn record_hybrid_scheduling(&self, pool: &str, upstream: &str, mode: &str) {
        if let Ok(mut map) = self.hybrid_scheduling.lock() {
            *map.entry((pool.to_string(), upstream.to_string(), mode.to_string()))
                .or_insert(0) += 1;
        }
    }

    pub fn record_upstream_health_probe(
        &self,
        pool: &str,
        upstream: &str,
        ok: bool,
        rtt_secs: f64,
    ) {
        let result = if ok { "ok" } else { "fail" };
        if let Ok(mut map) = self.upstream_health_probes.lock() {
            *map.entry((pool.to_string(), upstream.to_string(), result.to_string()))
                .or_insert(0) += 1;
        }
        if let Ok(mut map) = self.upstream_health_probe_latency.lock() {
            map.insert((pool.to_string(), upstream.to_string()), rtt_secs);
        }
    }

    pub fn update_upstream_runtime_metrics(
        &self,
        pool: &str,
        upstream: &str,
        healthy: bool,
        ewma_secs: f64,
        effective_weight: u64,
        in_flight: u64,
    ) {
        let key = (pool.to_string(), upstream.to_string());
        if let Ok(mut map) = self.upstream_health_status.lock() {
            map.insert(key.clone(), healthy);
        }
        if let Ok(mut map) = self.upstream_ewma_latency.lock() {
            map.insert(key.clone(), ewma_secs);
        }
        if let Ok(mut map) = self.upstream_effective_weight.lock() {
            map.insert(key.clone(), effective_weight);
        }
        if let Ok(mut map) = self.upstream_in_flight.lock() {
            map.insert(key, in_flight);
        }
    }

    pub fn record_surface_guard_denied(&self, host: &str, prefix: &str) {
        let h = if host.is_empty() { "unknown" } else { host };
        let host_clean = h.split(':').next().unwrap_or(h).to_ascii_lowercase();
        if let Ok(mut map) = self.surface_guard_denied.lock() {
            *map.entry((host_clean, prefix.to_string())).or_insert(0) += 1;
        }
    }

    pub fn record_oidc_jwks_result(&self, host: &str, result: &str, reason: &str) {
        let h = if host.is_empty() { "unknown" } else { host };
        let host_clean = h.split(':').next().unwrap_or(h).to_ascii_lowercase();
        if let Ok(mut map) = self.oidc_jwks_requests.lock() {
            *map.entry((host_clean, result.to_string(), reason.to_string()))
                .or_insert(0) += 1;
        }
    }

    pub fn record_oidc_jwks_refresh(&self, issuer: &str, result: &str) {
        if let Ok(mut map) = self.oidc_jwks_refresh.lock() {
            *map.entry((issuer.to_string(), result.to_string()))
                .or_insert(0) += 1;
        }
    }

    pub fn record_rate_limit(&self, host: &str, key_kind: &str, result: &str) {
        let h = if host.is_empty() { "unknown" } else { host };
        let host_clean = h.split(':').next().unwrap_or(h).to_ascii_lowercase();
        if let Ok(mut map) = self.rate_limit_requests.lock() {
            *map.entry((host_clean, key_kind.to_string(), result.to_string()))
                .or_insert(0) += 1;
        }
    }

    pub fn record_error_envelope_rewritten(&self, host: &str, status: u16) {
        let h = if host.is_empty() { "unknown" } else { host };
        let host_clean = h.split(':').next().unwrap_or(h).to_ascii_lowercase();
        if let Ok(mut map) = self.error_envelope_rewritten.lock() {
            *map.entry((host_clean, status)).or_insert(0) += 1;
        }
    }

    pub fn record_vault_sync(&self, alias: &str, success: bool, version: u64, timestamp_secs: i64) {
        if let Ok(mut map) = self.vault_sync.lock() {
            let entry = map.entry(alias.to_string()).or_default();
            entry.success = success;
            if success {
                entry.last_sync_unix = timestamp_secs;
                entry.version = version;
            }
        }
    }

    pub fn record_config_reload(&self, success: bool, config_hash: &str, timestamp_secs: i64) {
        self.config_reload_success
            .store(if success { 1 } else { 0 }, Ordering::Relaxed);
        if success {
            self.config_last_reload_unix
                .store(timestamp_secs, Ordering::Relaxed);
            if let Ok(mut h) = self.config_hash.lock() {
                *h = config_hash.to_string();
            }
        }
    }

    pub fn record_tls_cert_expiry(&self, domains: &str, not_after_unix: i64) {
        if let Ok(mut map) = self.tls_cert_expiry.lock() {
            map.insert(domains.to_string(), not_after_unix);
        }
    }

    pub fn record_acme_renew(&self, domains: &str, provider: &str, result: &str) {
        if let Ok(mut map) = self.acme_renews.lock() {
            *map.entry((
                domains.to_string(),
                provider.to_string(),
                result.to_string(),
            ))
            .or_insert(0) += 1;
        }
    }

    pub fn update_hyperdrive_snapshot(&self, snapshot: HyperdriveSnapshot) {
        if let Ok(mut guard) = self.hyperdrive_snapshot.lock() {
            *guard = Some(snapshot);
        }
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);

        let _ = writeln!(out, "# HELP fluxgate_up Whether Fluxgate proxy is up.");
        let _ = writeln!(out, "# TYPE fluxgate_up gauge");
        let _ = writeln!(out, "fluxgate_up 1");

        let uptime = self.start_time.elapsed().as_secs_f64();
        let _ = writeln!(
            out,
            "# HELP fluxgate_process_uptime_seconds Fluxgate uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE fluxgate_process_uptime_seconds gauge");
        let _ = writeln!(out, "fluxgate_process_uptime_seconds {:.3}", uptime);

        if let Some(rss) = read_resident_memory_bytes() {
            let _ = writeln!(
                out,
                "# HELP fluxgate_process_resident_memory_bytes Resident memory size in bytes."
            );
            let _ = writeln!(out, "# TYPE fluxgate_process_resident_memory_bytes gauge");
            let _ = writeln!(out, "fluxgate_process_resident_memory_bytes {}", rss);
        }

        let active = self.active_connections.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "# HELP fluxgate_active_connections Current number of active requests."
        );
        let _ = writeln!(out, "# TYPE fluxgate_active_connections gauge");
        let _ = writeln!(out, "fluxgate_active_connections {}", active.max(0));

        let _ = writeln!(
            out,
            "# HELP fluxgate_http_requests_total Total HTTP requests handled by Fluxgate."
        );
        let _ = writeln!(out, "# TYPE fluxgate_http_requests_total counter");
        if let Ok(map) = self.requests_by_status.lock() {
            for ((host, route, status), count) in map.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_http_requests_total{{host=\"{}\",route=\"{}\",status=\"{}\"}} {}",
                    escape_label(host),
                    escape_label(route),
                    status,
                    count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_http_request_duration_seconds HTTP request duration in seconds."
        );
        let _ = writeln!(
            out,
            "# TYPE fluxgate_http_request_duration_seconds histogram"
        );
        if let Ok(lat) = self.latency_by_route.lock() {
            for ((host, route), series) in lat.iter() {
                let h = escape_label(host);
                let r = escape_label(route);
                for (idx, bound) in DURATION_BUCKETS.iter().enumerate() {
                    let _ = writeln!(
                        out,
                        "fluxgate_http_request_duration_seconds_bucket{{host=\"{}\",route=\"{}\",le=\"{}\"}} {}",
                        h, r, bound, series.buckets[idx]
                    );
                }
                let _ = writeln!(
                    out,
                    "fluxgate_http_request_duration_seconds_bucket{{host=\"{}\",route=\"{}\",le=\"+Inf\"}} {}",
                    h, r, series.count
                );
                let _ = writeln!(
                    out,
                    "fluxgate_http_request_duration_seconds_sum{{host=\"{}\",route=\"{}\"}} {:.6}",
                    h, r, series.sum_secs
                );
                let _ = writeln!(
                    out,
                    "fluxgate_http_request_duration_seconds_count{{host=\"{}\",route=\"{}\"}} {}",
                    h, r, series.count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_upstream_errors_total Total upstream connection/proxy errors."
        );
        let _ = writeln!(out, "# TYPE fluxgate_upstream_errors_total counter");
        if let Ok(errs) = self.upstream_errors.lock() {
            for (upstream, count) in errs.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_upstream_errors_total{{upstream=\"{}\"}} {}",
                    escape_label(upstream),
                    count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_hybrid_fallback_total Total hybrid_proxy fallbacks triggered by upstream and reason."
        );
        let _ = writeln!(out, "# TYPE fluxgate_hybrid_fallback_total counter");
        if let Ok(fbs) = self.hybrid_fallbacks.lock() {
            for ((upstream, reason), count) in fbs.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_hybrid_fallback_total{{upstream=\"{}\",reason=\"{}\"}} {}",
                    escape_label(upstream),
                    escape_label(reason),
                    count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_hybrid_scheduling_total Total hybrid_proxy upstream selections by pool, upstream, and mode."
        );
        let _ = writeln!(out, "# TYPE fluxgate_hybrid_scheduling_total counter");
        if let Ok(sched) = self.hybrid_scheduling.lock() {
            for ((pool, upstream, mode), count) in sched.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_hybrid_scheduling_total{{pool=\"{}\",upstream=\"{}\",mode=\"{}\"}} {}",
                    escape_label(pool),
                    escape_label(upstream),
                    escape_label(mode),
                    count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_upstream_health_status Current active health status per pool upstream (1=healthy, 0=unhealthy)."
        );
        let _ = writeln!(out, "# TYPE fluxgate_upstream_health_status gauge");
        if let Ok(hs) = self.upstream_health_status.lock() {
            for ((pool, upstream), healthy) in hs.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_upstream_health_status{{pool=\"{}\",upstream=\"{}\"}} {}",
                    escape_label(pool),
                    escape_label(upstream),
                    if *healthy { 1 } else { 0 }
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_upstream_health_probes_total Total active health probes executed by pool, upstream, and result."
        );
        let _ = writeln!(out, "# TYPE fluxgate_upstream_health_probes_total counter");
        if let Ok(hp) = self.upstream_health_probes.lock() {
            for ((pool, upstream, result), count) in hp.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_upstream_health_probes_total{{pool=\"{}\",upstream=\"{}\",result=\"{}\"}} {}",
                    escape_label(pool),
                    escape_label(upstream),
                    escape_label(result),
                    count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_upstream_health_probe_latency_seconds Last active health probe RTT in seconds."
        );
        let _ = writeln!(
            out,
            "# TYPE fluxgate_upstream_health_probe_latency_seconds gauge"
        );
        if let Ok(pl) = self.upstream_health_probe_latency.lock() {
            for ((pool, upstream), secs) in pl.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_upstream_health_probe_latency_seconds{{pool=\"{}\",upstream=\"{}\"}} {:.6}",
                    escape_label(pool),
                    escape_label(upstream),
                    secs
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_upstream_ewma_latency_seconds EWMA upstream latency in seconds."
        );
        let _ = writeln!(out, "# TYPE fluxgate_upstream_ewma_latency_seconds gauge");
        if let Ok(ew) = self.upstream_ewma_latency.lock() {
            for ((pool, upstream), secs) in ew.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_upstream_ewma_latency_seconds{{pool=\"{}\",upstream=\"{}\"}} {:.6}",
                    escape_label(pool),
                    escape_label(upstream),
                    secs
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_upstream_effective_weight Current dynamic effective scheduling weight per pool upstream."
        );
        let _ = writeln!(out, "# TYPE fluxgate_upstream_effective_weight gauge");
        if let Ok(ew) = self.upstream_effective_weight.lock() {
            for ((pool, upstream), weight) in ew.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_upstream_effective_weight{{pool=\"{}\",upstream=\"{}\"}} {}",
                    escape_label(pool),
                    escape_label(upstream),
                    weight
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_upstream_in_flight Current in-flight requests per pool upstream."
        );
        let _ = writeln!(out, "# TYPE fluxgate_upstream_in_flight gauge");
        if let Ok(infl) = self.upstream_in_flight.lock() {
            for ((pool, upstream), count) in infl.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_upstream_in_flight{{pool=\"{}\",upstream=\"{}\"}} {}",
                    escape_label(pool),
                    escape_label(upstream),
                    count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_surface_guard_denied_total Total requests blocked by surface_guard."
        );
        let _ = writeln!(out, "# TYPE fluxgate_surface_guard_denied_total counter");
        if let Ok(sg) = self.surface_guard_denied.lock() {
            for ((host, prefix), count) in sg.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_surface_guard_denied_total{{host=\"{}\",prefix=\"{}\"}} {}",
                    escape_label(host),
                    escape_label(prefix),
                    count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_oidc_jwks_requests_total Total oidc_jwks verification decisions."
        );
        let _ = writeln!(out, "# TYPE fluxgate_oidc_jwks_requests_total counter");
        if let Ok(reqs) = self.oidc_jwks_requests.lock() {
            for ((host, result, reason), count) in reqs.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_oidc_jwks_requests_total{{host=\"{}\",result=\"{}\",reason=\"{}\"}} {}",
                    escape_label(host),
                    escape_label(result),
                    escape_label(reason),
                    count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_oidc_jwks_refresh_total Total JWKS cache refresh attempts."
        );
        let _ = writeln!(out, "# TYPE fluxgate_oidc_jwks_refresh_total counter");
        if let Ok(refs) = self.oidc_jwks_refresh.lock() {
            for ((issuer, result), count) in refs.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_oidc_jwks_refresh_total{{issuer=\"{}\",result=\"{}\"}} {}",
                    escape_label(issuer),
                    escape_label(result),
                    count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_rate_limit_requests_total Total rate_limit decisions."
        );
        let _ = writeln!(out, "# TYPE fluxgate_rate_limit_requests_total counter");
        if let Ok(rl) = self.rate_limit_requests.lock() {
            for ((host, key_kind, result), count) in rl.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_rate_limit_requests_total{{host=\"{}\",key=\"{}\",result=\"{}\"}} {}",
                    escape_label(host),
                    escape_label(key_kind),
                    escape_label(result),
                    count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_error_envelope_rewritten_total Total error responses normalized to Core API v1 JSON envelope."
        );
        let _ = writeln!(
            out,
            "# TYPE fluxgate_error_envelope_rewritten_total counter"
        );
        if let Ok(ee) = self.error_envelope_rewritten.lock() {
            for ((host, status), count) in ee.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_error_envelope_rewritten_total{{host=\"{}\",status=\"{}\"}} {}",
                    escape_label(host),
                    status,
                    count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_vault_sync_success Whether the last Vault KV sync succeeded (1=ok, 0=err)."
        );
        let _ = writeln!(out, "# TYPE fluxgate_vault_sync_success gauge");
        let _ = writeln!(
            out,
            "# HELP fluxgate_vault_last_sync_timestamp_seconds Unix timestamp of last successful Vault KV sync."
        );
        let _ = writeln!(
            out,
            "# TYPE fluxgate_vault_last_sync_timestamp_seconds gauge"
        );
        let _ = writeln!(
            out,
            "# HELP fluxgate_vault_sync_version Current KV v2 metadata version cached for Vault alias."
        );
        let _ = writeln!(out, "# TYPE fluxgate_vault_sync_version gauge");
        if let Ok(vaults) = self.vault_sync.lock() {
            for (alias, st) in vaults.iter() {
                let a = escape_label(alias);
                let _ = writeln!(
                    out,
                    "fluxgate_vault_sync_success{{alias=\"{}\"}} {}",
                    a,
                    if st.success { 1 } else { 0 }
                );
                let _ = writeln!(
                    out,
                    "fluxgate_vault_last_sync_timestamp_seconds{{alias=\"{}\"}} {}",
                    a, st.last_sync_unix
                );
                let _ = writeln!(
                    out,
                    "fluxgate_vault_sync_version{{alias=\"{}\"}} {}",
                    a, st.version
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_config_reload_success Whether the last configuration reload succeeded."
        );
        let _ = writeln!(out, "# TYPE fluxgate_config_reload_success gauge");
        let _ = writeln!(
            out,
            "fluxgate_config_reload_success {}",
            self.config_reload_success.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP fluxgate_config_last_reload_timestamp_seconds Unix timestamp of last successful config reload."
        );
        let _ = writeln!(
            out,
            "# TYPE fluxgate_config_last_reload_timestamp_seconds gauge"
        );
        let _ = writeln!(
            out,
            "fluxgate_config_last_reload_timestamp_seconds {}",
            self.config_last_reload_unix.load(Ordering::Relaxed)
        );

        if let Ok(hash) = self.config_hash.lock() {
            if !hash.is_empty() {
                let _ = writeln!(
                    out,
                    "# HELP fluxgate_config_info Active configuration SHA-256 fingerprint."
                );
                let _ = writeln!(out, "# TYPE fluxgate_config_info gauge");
                let _ = writeln!(
                    out,
                    "fluxgate_config_info{{sha256=\"{}\"}} 1",
                    escape_label(&hash)
                );
            }
        }

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let _ = writeln!(
            out,
            "# HELP fluxgate_tls_cert_expiry_timestamp_seconds Certificate NotAfter Unix timestamp."
        );
        let _ = writeln!(
            out,
            "# TYPE fluxgate_tls_cert_expiry_timestamp_seconds gauge"
        );
        let _ = writeln!(
            out,
            "# HELP fluxgate_tls_cert_days_remaining Remaining certificate validity in days."
        );
        let _ = writeln!(out, "# TYPE fluxgate_tls_cert_days_remaining gauge");
        if let Ok(certs) = self.tls_cert_expiry.lock() {
            for (domains, not_after) in certs.iter() {
                let d = escape_label(domains);
                let days = (*not_after - now_unix) as f64 / 86400.0;
                let _ = writeln!(
                    out,
                    "fluxgate_tls_cert_expiry_timestamp_seconds{{domains=\"{}\"}} {}",
                    d, not_after
                );
                let _ = writeln!(
                    out,
                    "fluxgate_tls_cert_days_remaining{{domains=\"{}\"}} {:.2}",
                    d, days
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP fluxgate_acme_renew_total Total ACME renewal attempts by result."
        );
        let _ = writeln!(out, "# TYPE fluxgate_acme_renew_total counter");
        if let Ok(renews) = self.acme_renews.lock() {
            for ((domains, provider, result), count) in renews.iter() {
                let _ = writeln!(
                    out,
                    "fluxgate_acme_renew_total{{domains=\"{}\",provider=\"{}\",result=\"{}\"}} {}",
                    escape_label(domains),
                    escape_label(provider),
                    escape_label(result),
                    count
                );
            }
        }

        if let Ok(guard) = self.hyperdrive_snapshot.lock() {
            if let Some(hd) = guard.as_ref() {
                let _ = writeln!(
                    out,
                    "# HELP cloudflare_hyperdrive_scrape_success Whether the last Cloudflare Hyperdrive GraphQL poll succeeded (1=ok, 0=err)."
                );
                let _ = writeln!(out, "# TYPE cloudflare_hyperdrive_scrape_success gauge");
                let _ = writeln!(
                    out,
                    "cloudflare_hyperdrive_scrape_success {}",
                    if hd.scrape_success { 1 } else { 0 }
                );
                let _ = writeln!(
                    out,
                    "# HELP cloudflare_hyperdrive_scrape_timestamp_seconds Unix timestamp of last Hyperdrive GraphQL poll."
                );
                let _ = writeln!(
                    out,
                    "# TYPE cloudflare_hyperdrive_scrape_timestamp_seconds gauge"
                );
                let _ = writeln!(
                    out,
                    "cloudflare_hyperdrive_scrape_timestamp_seconds {}",
                    hd.last_scrape_unix
                );

                let _ = writeln!(
                    out,
                    "# HELP cloudflare_hyperdrive_daily_queries UTC day cumulative Cloudflare Hyperdrive queries."
                );
                let _ = writeln!(out, "# TYPE cloudflare_hyperdrive_daily_queries gauge");
                let mut totals_by_cfg: HashMap<String, (u64, u64)> = HashMap::new();
                for b in &hd.daily_buckets {
                    let _ = writeln!(
                        out,
                        r#"cloudflare_hyperdrive_daily_queries{{config_id="{}",cache_status="{}",event_status="{}"}} {}"#,
                        escape_label(&b.config_id),
                        escape_label(&b.cache_status),
                        escape_label(&b.event_status),
                        b.count
                    );
                    let entry = totals_by_cfg.entry(b.config_id.clone()).or_insert((0, 0));
                    entry.0 += b.count;
                    if b.cache_status == "hit" || b.cache_status == "clienthit" {
                        entry.1 += b.count;
                    }
                }

                let _ = writeln!(
                    out,
                    "# HELP cloudflare_hyperdrive_daily_total_queries Total UTC day queries per Hyperdrive config."
                );
                let _ = writeln!(
                    out,
                    "# TYPE cloudflare_hyperdrive_daily_total_queries gauge"
                );
                let _ = writeln!(
                    out,
                    "# HELP cloudflare_hyperdrive_daily_quota_ratio Fraction of the 100k SQL/day Hyperdrive quota consumed today (UTC)."
                );
                let _ = writeln!(out, "# TYPE cloudflare_hyperdrive_daily_quota_ratio gauge");
                let _ = writeln!(
                    out,
                    "# HELP cloudflare_hyperdrive_daily_cache_hit_ratio Cache hit ratio (hit + clienthit) / total for UTC day."
                );
                let _ = writeln!(
                    out,
                    "# TYPE cloudflare_hyperdrive_daily_cache_hit_ratio gauge"
                );
                for (cfg_id, (total, hits)) in &totals_by_cfg {
                    let cid = escape_label(cfg_id);
                    let _ = writeln!(
                        out,
                        r#"cloudflare_hyperdrive_daily_total_queries{{config_id="{}"}} {}"#,
                        cid, total
                    );
                    let _ = writeln!(
                        out,
                        r#"cloudflare_hyperdrive_daily_quota_ratio{{config_id="{}"}} {:.6}"#,
                        cid,
                        *total as f64 / 100_000.0
                    );
                    let hit_ratio = if *total > 0 {
                        *hits as f64 / *total as f64
                    } else {
                        0.0
                    };
                    let _ = writeln!(
                        out,
                        r#"cloudflare_hyperdrive_daily_cache_hit_ratio{{config_id="{}"}} {:.6}"#,
                        cid, hit_ratio
                    );
                }

                let _ = writeln!(
                    out,
                    "# HELP cloudflare_hyperdrive_queries_5m Latest 5-minute bucket Hyperdrive queries."
                );
                let _ = writeln!(out, "# TYPE cloudflare_hyperdrive_queries_5m gauge");
                for b in &hd.recent_5m_buckets {
                    let _ = writeln!(
                        out,
                        r#"cloudflare_hyperdrive_queries_5m{{config_id="{}",cache_status="{}",event_status="{}"}} {}"#,
                        escape_label(&b.config_id),
                        escape_label(&b.cache_status),
                        escape_label(&b.event_status),
                        b.count
                    );
                }
            }
        }

        out
    }
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn read_resident_memory_bytes() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4096)
}

pub struct MetricsService {
    pub addr: String,
    pub registry: Arc<MetricsRegistry>,
    pub router: Option<Arc<ArcSwap<CompiledRouter>>>,
}

#[async_trait]
impl BackgroundService for MetricsService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let listener = match TcpListener::bind(&self.addr).await {
            Ok(l) => {
                tracing::info!("Metrics endpoint listening on http://{}/metrics", self.addr);
                l
            }
            Err(e) => {
                tracing::error!("Failed to bind metrics listener {}: {}", self.addr, e);
                return;
            }
        };

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    tracing::info!("Shutting down metrics listener");
                    break;
                }
                accept_res = listener.accept() => {
                    if let Ok((mut stream, _)) = accept_res {
                        let reg = self.registry.clone();
                        let router = self.router.clone();
                        tokio::spawn(async move {
                            let mut buf = [0u8; 1024];
                            let n = stream.read(&mut buf).await.unwrap_or(0);
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let first_line = req.lines().next().unwrap_or("");
                            let path = first_line.split_whitespace().nth(1).unwrap_or("/");

                            let (status_line, content_type, body) = if path == "/healthz" {
                                (
                                    "HTTP/1.1 200 OK",
                                    "text/plain; charset=utf-8",
                                    "ok\n".to_string(),
                                )
                            } else if path == "/status/upstreams" {
                                let json = match router {
                                    Some(r) => {
                                        let snap = r.load();
                                        crate::hybrid::build_upstreams_status_json(&snap)
                                    }
                                    None => serde_json::json!({ "pools": [] }),
                                };
                                (
                                    "HTTP/1.1 200 OK",
                                    "application/json",
                                    format!("{}\n", json),
                                )
                            } else {
                                (
                                    "HTTP/1.1 200 OK",
                                    "text/plain; version=0.0.4; charset=utf-8",
                                    reg.render_prometheus(),
                                )
                            };

                            let header = format!(
                                "{}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                status_line,
                                content_type,
                                body.len()
                            );
                            let _ = stream.write_all(header.as_bytes()).await;
                            let _ = stream.write_all(body.as_bytes()).await;
                        });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_rendering() {
        let reg = MetricsRegistry::new();
        reg.inc_active();
        reg.record_request("jp-xconnect-01.svc.plus:443", "xhttp", 200, 0.012);
        reg.record_upstream_error("/dev/shm/xray.sock");
        reg.record_surface_guard_denied("api.svc.plus:443", "/v1/internal");
        reg.record_oidc_jwks_result("api.svc.plus:443", "allow", "ok");
        reg.record_oidc_jwks_result("api.svc.plus:443", "deny", "expired");
        reg.record_oidc_jwks_refresh("https://accounts.example.invalid", "updated");
        reg.record_rate_limit("api.svc.plus:443", "ip", "allowed");
        reg.record_rate_limit("api.svc.plus:443", "tenant", "denied");
        reg.record_error_envelope_rewritten("api.svc.plus:443", 502);
        reg.dec_active();

        let text = reg.render_prometheus();
        assert!(text.contains("fluxgate_up 1"));
        assert!(text.contains("fluxgate_active_connections 0"));
        assert!(text.contains(
            "fluxgate_http_requests_total{host=\"jp-xconnect-01.svc.plus\",route=\"xhttp\",status=\"200\"} 1"
        ));
        assert!(text.contains("fluxgate_upstream_errors_total{upstream=\"/dev/shm/xray.sock\"} 1"));
        assert!(text.contains(
            "fluxgate_surface_guard_denied_total{host=\"api.svc.plus\",prefix=\"/v1/internal\"} 1"
        ));
        assert!(text.contains(
            "fluxgate_oidc_jwks_requests_total{host=\"api.svc.plus\",result=\"allow\",reason=\"ok\"} 1"
        ));
        assert!(text.contains(
            "fluxgate_oidc_jwks_requests_total{host=\"api.svc.plus\",result=\"deny\",reason=\"expired\"} 1"
        ));
        assert!(text.contains(
            "fluxgate_oidc_jwks_refresh_total{issuer=\"https://accounts.example.invalid\",result=\"updated\"} 1"
        ));
        assert!(text.contains(
            "fluxgate_rate_limit_requests_total{host=\"api.svc.plus\",key=\"ip\",result=\"allowed\"} 1"
        ));
        assert!(text.contains(
            "fluxgate_rate_limit_requests_total{host=\"api.svc.plus\",key=\"tenant\",result=\"denied\"} 1"
        ));
        assert!(text.contains(
            "fluxgate_error_envelope_rewritten_total{host=\"api.svc.plus\",status=\"502\"} 1"
        ));
    }
}

pub struct CloudflareHyperdrivePoller {
    pub account_id: String,
    pub api_token: String,
    pub interval_secs: u64,
    pub registry: Arc<MetricsRegistry>,
}

impl CloudflareHyperdrivePoller {
    pub fn from_env(registry: Arc<MetricsRegistry>) -> Option<Self> {
        let enabled = std::env::var("FLUXGATE_CLOUDFLARE_HYPERDRIVE_METRICS_ENABLED")
            .ok()
            .map(|v| {
                !matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "0" | "false" | "off"
                )
            })
            .unwrap_or(true);
        if !enabled {
            return None;
        }
        let account_id = std::env::var("CLOUDFLARE_ACCOUNT_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let api_token = std::env::var("CLOUDFLARE_API_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let interval_secs = std::env::var("FLUXGATE_CLOUDFLARE_METRICS_INTERVAL_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(300)
            .max(60);
        Some(Self {
            account_id,
            api_token,
            interval_secs,
            registry,
        })
    }
}

pub fn parse_hyperdrive_graphql_response(
    raw: &str,
    now_unix: i64,
) -> Result<HyperdriveSnapshot, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid json: {}", e))?;
    if let Some(errs) = val.get("errors").and_then(|e| e.as_array()) {
        if !errs.is_empty() {
            return Err(format!("graphql errors: {}", errs[0]));
        }
    }
    let acct = val
        .pointer("/data/viewer/accounts/0")
        .ok_or_else(|| "missing data.viewer.accounts[0]".to_string())?;

    let mut daily_buckets = Vec::new();
    if let Some(rows) = acct.get("daily").and_then(|v| v.as_array()) {
        for r in rows {
            let dims = r.get("dimensions");
            let config_id = dims
                .and_then(|d| d.get("configId"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let cache_status = dims
                .and_then(|d| d.get("cacheStatus"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("none")
                .to_string();
            let event_status = dims
                .and_then(|d| d.get("eventStatus"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_string();
            let count = r.get("count").and_then(|v| v.as_u64()).unwrap_or(0);
            daily_buckets.push(HyperdriveQueryBucket {
                config_id,
                cache_status,
                event_status,
                count,
            });
        }
    }

    let mut recent_5m_buckets = Vec::new();
    if let Some(rows) = acct.get("recent5m").and_then(|v| v.as_array()) {
        let latest_ts = rows
            .iter()
            .filter_map(|r| {
                r.pointer("/dimensions/datetimeFiveMinutes")
                    .and_then(|v| v.as_str())
            })
            .max()
            .map(|s| s.to_string());
        if let Some(latest) = latest_ts {
            for r in rows {
                let ts = r
                    .pointer("/dimensions/datetimeFiveMinutes")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if ts != latest {
                    continue;
                }
                let dims = r.get("dimensions");
                let config_id = dims
                    .and_then(|d| d.get("configId"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let cache_status = dims
                    .and_then(|d| d.get("cacheStatus"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("none")
                    .to_string();
                let event_status = dims
                    .and_then(|d| d.get("eventStatus"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("unknown")
                    .to_string();
                let count = r.get("count").and_then(|v| v.as_u64()).unwrap_or(0);
                recent_5m_buckets.push(HyperdriveQueryBucket {
                    config_id,
                    cache_status,
                    event_status,
                    count,
                });
            }
        }
    }

    Ok(HyperdriveSnapshot {
        scrape_success: true,
        last_scrape_unix: now_unix,
        daily_buckets,
        recent_5m_buckets,
    })
}

async fn poll_hyperdrive_once(
    client: &reqwest::Client,
    account_id: &str,
    api_token: &str,
) -> Result<HyperdriveSnapshot, String> {
    let now = chrono::Utc::now();
    let day_start = now
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .ok_or_else(|| "invalid UTC midnight".to_string())?
        .and_utc();
    let recent_start = now - chrono::Duration::minutes(20);

    let query = r#"
query($acc: String!, $dayStart: Time!, $recentStart: Time!, $now: Time!) {
  viewer {
    accounts(filter: {accountTag: $acc}) {
      daily: hyperdriveQueriesAdaptiveGroups(
        limit: 200
        filter: { datetime_geq: $dayStart, datetime_leq: $now }
      ) {
        count
        dimensions { configId cacheStatus eventStatus }
      }
      recent5m: hyperdriveQueriesAdaptiveGroups(
        limit: 200
        filter: { datetime_geq: $recentStart, datetime_leq: $now }
        orderBy: [datetimeFiveMinutes_DESC]
      ) {
        count
        dimensions { datetimeFiveMinutes configId cacheStatus eventStatus }
      }
    }
  }
}
"#;

    let payload = serde_json::json!({
        "query": query,
        "variables": {
            "acc": account_id,
            "dayStart": day_start.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "recentStart": recent_start.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "now": now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        }
    });

    let resp = client
        .post("https://api.cloudflare.com/client/v4/graphql")
        .bearer_auth(api_token)
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("request error: {}", e))?;

    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("HTTP {}: {}", code, &body[..body.len().min(200)]));
    }

    let body = resp
        .text()
        .await
        .map_err(|e| format!("read body error: {}", e))?;
    parse_hyperdrive_graphql_response(&body, now.timestamp())
}

#[async_trait]
impl BackgroundService for CloudflareHyperdrivePoller {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let client = match reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "Failed to build reqwest client for Hyperdrive poller");
                return;
            }
        };

        tracing::info!(
            interval_secs = self.interval_secs,
            "Cloudflare Hyperdrive GraphQL poller started"
        );

        let mut first = true;
        loop {
            if first {
                first = false;
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                    _ = shutdown.changed() => { return; }
                }
            } else {
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(self.interval_secs)) => {}
                    _ = shutdown.changed() => { return; }
                }
            }

            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);

            match poll_hyperdrive_once(&client, &self.account_id, &self.api_token).await {
                Ok(snap) => {
                    self.registry.update_hyperdrive_snapshot(snap);
                }
                Err(err) => {
                    tracing::warn!(error = %err, "Cloudflare Hyperdrive GraphQL poll failed");
                    if let Ok(mut guard) = self.registry.hyperdrive_snapshot.lock() {
                        match guard.as_mut() {
                            Some(prev) => {
                                prev.scrape_success = false;
                                prev.last_scrape_unix = now_unix;
                            }
                            None => {
                                *guard = Some(HyperdriveSnapshot {
                                    scrape_success: false,
                                    last_scrape_unix: now_unix,
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod hyperdrive_tests {
    use super::*;

    #[test]
    fn parses_hyperdrive_graphql_and_renders_prometheus() {
        let sample = r#"{
          "data": {
            "viewer": {
              "accounts": [{
                "daily": [
                  {"count": 1000, "dimensions": {"configId": "cfg1", "cacheStatus": "hit", "eventStatus": "complete"}},
                  {"count": 500, "dimensions": {"configId": "cfg1", "cacheStatus": "clienthit", "eventStatus": "complete"}},
                  {"count": 500, "dimensions": {"configId": "cfg1", "cacheStatus": "miss", "eventStatus": "complete"}}
                ],
                "recent5m": [
                  {"count": 40, "dimensions": {"datetimeFiveMinutes": "2026-12-06T14:00:00Z", "configId": "cfg1", "cacheStatus": "hit", "eventStatus": "complete"}},
                  {"count": 10, "dimensions": {"datetimeFiveMinutes": "2026-12-06T14:00:00Z", "configId": "cfg1", "cacheStatus": "miss", "eventStatus": "complete"}},
                  {"count": 99, "dimensions": {"datetimeFiveMinutes": "2026-12-06T13:55:00Z", "configId": "cfg1", "cacheStatus": "miss", "eventStatus": "complete"}}
                ]
              }]
            }
          },
          "errors": null
        }"#;

        let snap = parse_hyperdrive_graphql_response(sample, 1796565600).unwrap();
        assert!(snap.scrape_success);
        assert_eq!(snap.daily_buckets.len(), 3);
        assert_eq!(snap.recent_5m_buckets.len(), 2);

        let reg = MetricsRegistry::new();
        reg.update_hyperdrive_snapshot(snap);
        let prom = reg.render_prometheus();
        assert!(prom.contains("cloudflare_hyperdrive_scrape_success 1"));
        assert!(
            prom.contains(r#"cloudflare_hyperdrive_daily_total_queries{config_id="cfg1"} 2000"#)
        );
        assert!(
            prom.contains(r#"cloudflare_hyperdrive_daily_quota_ratio{config_id="cfg1"} 0.020000"#)
        );
        assert!(prom
            .contains(r#"cloudflare_hyperdrive_daily_cache_hit_ratio{config_id="cfg1"} 0.750000"#));
        assert!(prom.contains(r#"cloudflare_hyperdrive_queries_5m{config_id="cfg1",cache_status="hit",event_status="complete"} 40"#));
        assert!(!prom.contains(" 99\n"));
    }
}
