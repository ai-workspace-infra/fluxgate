pub mod health;

pub use health::{build_upstreams_status_json, HybridHealthCheckService};

use crate::config::{
    HybridHealthCheckConfig, HybridMode, HybridProxyConfig, HybridUpstreamConfig,
    HybridUpstreamRole, SecretRef, StickyKeySpec, TransportConfig, UpstreamTarget,
    DEFAULT_HYBRID_LATENCY_TARGET_MS,
};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const FNV1A_64_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
const FNV1A_64_PRIME: u64 = 0x00000100000001b3;
const SECS_PER_UTC_DAY: u64 = 86_400;
const EWMA_ALPHA: f64 = 0.2;

#[derive(Debug)]
struct DailyBudgetCounter {
    utc_day: AtomicU64,
    used_today: AtomicU64,
}

impl DailyBudgetCounter {
    fn new() -> Self {
        Self {
            utc_day: AtomicU64::new(0),
            used_today: AtomicU64::new(0),
        }
    }

    /// Consume 1 unit of budget for `now_utc_day`. Returns `false` if `limit` is exhausted.
    fn try_consume(&self, now_utc_day: u64, limit: u64) -> bool {
        let mut current_day = self.utc_day.load(Ordering::Acquire);
        if current_day != now_utc_day {
            match self.utc_day.compare_exchange(
                current_day,
                now_utc_day,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.used_today.store(0, Ordering::Release);
                }
                Err(observed) => {
                    current_day = observed;
                    if current_day != now_utc_day {
                        return false;
                    }
                }
            }
        }

        let mut used = self.used_today.load(Ordering::Acquire);
        loop {
            if used >= limit {
                return false;
            }
            match self.used_today.compare_exchange_weak(
                used,
                used + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => used = observed,
            }
        }
    }

    fn used_for_day(&self, now_utc_day: u64) -> u64 {
        if self.utc_day.load(Ordering::Acquire) == now_utc_day {
            self.used_today.load(Ordering::Acquire)
        } else {
            0
        }
    }
}

pub fn current_utc_day() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / SECS_PER_UTC_DAY)
        .unwrap_or(0)
}

pub fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug)]
struct UpstreamHealthState {
    healthy: AtomicBool,
    consecutive_failures: AtomicU32,
    consecutive_successes: AtomicU32,
    passive_failures: AtomicU32,
    in_flight: AtomicU64,
    ewma_latency_us: AtomicU64,
    last_probe_latency_us: AtomicU64,
    last_probe_unix: AtomicI64,
    recovered_at_ms: AtomicU64,
    probes_ok: AtomicU64,
    probes_fail: AtomicU64,
}

impl UpstreamHealthState {
    fn new() -> Self {
        Self {
            healthy: AtomicBool::new(true),
            consecutive_failures: AtomicU32::new(0),
            consecutive_successes: AtomicU32::new(0),
            passive_failures: AtomicU32::new(0),
            in_flight: AtomicU64::new(0),
            ewma_latency_us: AtomicU64::new(0),
            last_probe_latency_us: AtomicU64::new(0),
            last_probe_unix: AtomicI64::new(0),
            recovered_at_ms: AtomicU64::new(0),
            probes_ok: AtomicU64::new(0),
            probes_fail: AtomicU64::new(0),
        }
    }

    fn update_ewma_us(&self, sample_us: u64) {
        let mut current = self.ewma_latency_us.load(Ordering::Acquire);
        loop {
            let next = if current == 0 {
                sample_us
            } else {
                ((1.0 - EWMA_ALPHA) * (current as f64) + EWMA_ALPHA * (sample_us as f64)).round()
                    as u64
            };
            match self.ewma_latency_us.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompiledHybridUpstream {
    pub name: String,
    pub target: UpstreamTarget,
    pub weight: u32,
    pub role: HybridUpstreamRole,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
    pub daily_budget: Option<u64>,
    budget_counter: Arc<DailyBudgetCounter>,
    pub fallback_on_status: Vec<u16>,
    pub fallback_on_headers: Vec<(String, String)>,
    pub headers_up: Vec<(String, SecretRef)>,
    pub flush_immediately: bool,
    pub transport: TransportConfig,
    pub rewrite_host: Option<String>,
    pub health_check: Option<HybridHealthCheckConfig>,
    health_state: Arc<UpstreamHealthState>,
}

impl CompiledHybridUpstream {
    pub fn from_config(cfg: &HybridUpstreamConfig) -> Self {
        Self::from_config_with_default_hc(cfg, None)
    }

    pub fn from_config_with_default_hc(
        cfg: &HybridUpstreamConfig,
        pool_default_hc: Option<&HybridHealthCheckConfig>,
    ) -> Self {
        let effective_rewrite_host = cfg.rewrite_host.clone().or_else(|| match &cfg.target {
            UpstreamTarget::Https { rewrite_host, .. } => rewrite_host.clone(),
            _ => None,
        });
        let health_check = cfg
            .health_check
            .as_ref()
            .or(pool_default_hc)
            .filter(|hc| hc.enabled)
            .cloned();
        Self {
            name: cfg.name.clone(),
            target: cfg.target.clone(),
            weight: cfg.weight,
            role: cfg.role,
            connect_timeout_ms: cfg.connect_timeout_ms,
            read_timeout_ms: cfg.read_timeout_ms,
            daily_budget: cfg.daily_budget,
            budget_counter: Arc::new(DailyBudgetCounter::new()),
            fallback_on_status: cfg.fallback_on_status.clone(),
            fallback_on_headers: cfg.fallback_on_headers.clone(),
            headers_up: cfg.headers_up.clone(),
            flush_immediately: cfg.flush_interval < 0,
            transport: cfg.transport.clone(),
            rewrite_host: effective_rewrite_host,
            health_check,
            health_state: Arc::new(UpstreamHealthState::new()),
        }
    }

    pub fn try_consume_budget(&self, now_utc_day: u64) -> bool {
        match self.daily_budget {
            Some(limit) => self.budget_counter.try_consume(now_utc_day, limit),
            None => true,
        }
    }

    pub fn daily_budget_used(&self, now_utc_day: u64) -> u64 {
        self.budget_counter.used_for_day(now_utc_day)
    }

    pub fn is_healthy(&self) -> bool {
        self.health_state.healthy.load(Ordering::Acquire)
    }

    pub fn in_flight(&self) -> u64 {
        self.health_state.in_flight.load(Ordering::Acquire)
    }

    pub fn inc_in_flight(&self) {
        self.health_state.in_flight.fetch_add(1, Ordering::AcqRel);
    }

    pub fn dec_in_flight(&self) {
        let mut cur = self.health_state.in_flight.load(Ordering::Acquire);
        loop {
            if cur == 0 {
                break;
            }
            match self.health_state.in_flight.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => cur = observed,
            }
        }
    }

    pub fn ewma_latency_ms(&self) -> f64 {
        self.health_state.ewma_latency_us.load(Ordering::Acquire) as f64 / 1000.0
    }

    pub fn last_probe_latency_secs(&self) -> f64 {
        self.health_state
            .last_probe_latency_us
            .load(Ordering::Acquire) as f64
            / 1_000_000.0
    }

    pub fn last_probe_latency_ms(&self) -> f64 {
        self.health_state
            .last_probe_latency_us
            .load(Ordering::Acquire) as f64
            / 1000.0
    }

    pub fn last_probe_unix(&self) -> i64 {
        self.health_state.last_probe_unix.load(Ordering::Acquire)
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.health_state
            .consecutive_failures
            .load(Ordering::Acquire)
    }

    pub fn consecutive_successes(&self) -> u32 {
        self.health_state
            .consecutive_successes
            .load(Ordering::Acquire)
    }

    pub fn probes_ok(&self) -> u64 {
        self.health_state.probes_ok.load(Ordering::Acquire)
    }

    pub fn probes_fail(&self) -> u64 {
        self.health_state.probes_fail.load(Ordering::Acquire)
    }

    pub fn slow_start_factor(&self, now_ms: u64) -> f64 {
        let Some(hc) = &self.health_check else {
            return 1.0;
        };
        if hc.slow_start_ms == 0 {
            return 1.0;
        }
        let recovered_at = self.health_state.recovered_at_ms.load(Ordering::Acquire);
        if recovered_at == 0 {
            return 1.0;
        }
        let elapsed = now_ms.saturating_sub(recovered_at) as f64;
        let ratio = (elapsed / hc.slow_start_ms as f64).clamp(0.0, 1.0);
        0.1 + 0.9 * ratio
    }

    pub fn effective_weight(&self, mode: HybridMode, latency_target_ms: u64, now_ms: u64) -> u64 {
        if self.weight == 0 || !self.is_healthy() {
            return 0;
        }
        let slow_start = self.slow_start_factor(now_ms);
        match mode {
            HybridMode::WeightedFailover => {
                ((self.weight as f64) * slow_start).round().max(1.0) as u64
            }
            HybridMode::DynamicWeighted | HybridMode::P2cEwma => {
                let ewma_ms = self.ewma_latency_ms();
                let in_flight = self.in_flight() as f64;
                let target = latency_target_ms.max(1) as f64;
                let load_factor = 1.0 + (ewma_ms / target) + (in_flight * 0.25);
                ((self.weight as f64) * slow_start / load_factor)
                    .round()
                    .max(1.0) as u64
            }
        }
    }

    pub fn p2c_cost(&self, now_ms: u64) -> f64 {
        let ewma_ms = self.ewma_latency_ms().max(1.0);
        let in_flight = self.in_flight() as f64;
        let denom = ((self.weight.max(1) as f64) * self.slow_start_factor(now_ms)).max(0.1);
        (ewma_ms * (1.0 + in_flight)) / denom
    }

    pub fn update_ewma_us(&self, sample_us: u64) {
        self.health_state.update_ewma_us(sample_us);
    }

    /// Record the outcome of an active health probe.
    /// Returns `Some(true)` on transition unhealthy->healthy, `Some(false)` on healthy->unhealthy.
    pub fn record_probe_result(
        &self,
        ok: bool,
        rtt_us: u64,
        now_unix: i64,
        now_ms: u64,
    ) -> Option<bool> {
        let Some(hc) = &self.health_check else {
            return None;
        };
        self.health_state
            .last_probe_unix
            .store(now_unix, Ordering::Release);
        self.health_state
            .last_probe_latency_us
            .store(rtt_us, Ordering::Release);

        if ok {
            self.health_state.probes_ok.fetch_add(1, Ordering::AcqRel);
            self.health_state.update_ewma_us(rtt_us);
            self.health_state
                .consecutive_failures
                .store(0, Ordering::Release);
            self.health_state
                .passive_failures
                .store(0, Ordering::Release);
            let succ = self
                .health_state
                .consecutive_successes
                .fetch_add(1, Ordering::AcqRel)
                + 1;
            if !self.is_healthy() && succ >= hc.healthy_threshold {
                let was_healthy = self.health_state.healthy.swap(true, Ordering::AcqRel);
                if !was_healthy {
                    self.health_state
                        .recovered_at_ms
                        .store(now_ms, Ordering::Release);
                    return Some(true);
                }
            }
        } else {
            self.health_state.probes_fail.fetch_add(1, Ordering::AcqRel);
            self.health_state
                .consecutive_successes
                .store(0, Ordering::Release);
            let fails = self
                .health_state
                .consecutive_failures
                .fetch_add(1, Ordering::AcqRel)
                + 1;
            if self.is_healthy() && fails >= hc.unhealthy_threshold {
                let was_healthy = self.health_state.healthy.swap(false, Ordering::AcqRel);
                if was_healthy {
                    return Some(false);
                }
            }
        }
        None
    }

    pub fn record_request_success(&self, elapsed_us: u64) {
        self.health_state.update_ewma_us(elapsed_us);
        self.health_state
            .passive_failures
            .store(0, Ordering::Release);
    }

    /// Passive circuit-breaker ejection. Only active when an active health check is enabled
    /// AND `passive_fail_threshold > 0`, ensuring active probes can always recover the upstream.
    pub fn record_passive_failure(&self) -> bool {
        let Some(hc) = &self.health_check else {
            return false;
        };
        if !hc.enabled || hc.passive_fail_threshold == 0 {
            return false;
        }
        let fails = self
            .health_state
            .passive_failures
            .fetch_add(1, Ordering::AcqRel)
            + 1;
        if fails >= hc.passive_fail_threshold {
            let was_healthy = self.health_state.healthy.swap(false, Ordering::AcqRel);
            if was_healthy {
                self.health_state
                    .consecutive_successes
                    .store(0, Ordering::Release);
                return true;
            }
        }
        false
    }
}

#[derive(Debug)]
pub struct CompiledHybridPool {
    pub pool_id: String,
    pub mode: HybridMode,
    pub sticky_key: Option<StickyKeySpec>,
    pub retry_safe_methods: Vec<String>,
    pub latency_target_ms: u64,
    pub upstreams: Vec<Arc<CompiledHybridUpstream>>,
    rr_counter: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct HybridSelection {
    pub primary_index: usize,
    pub primary: Arc<CompiledHybridUpstream>,
    pub fallbacks: Vec<Arc<CompiledHybridUpstream>>,
    pub skipped_budget_upstream: Option<Arc<CompiledHybridUpstream>>,
    pub budget_fallback_reason: Option<&'static str>,
    pub skipped_unhealthy_upstream: Option<Arc<CompiledHybridUpstream>>,
    pub health_fallback_reason: Option<&'static str>,
}

impl CompiledHybridPool {
    pub fn compile(cfg: &HybridProxyConfig) -> Self {
        let pool_id = cfg
            .pool_name
            .clone()
            .unwrap_or_else(|| "default".to_string());
        Self::compile_with_id(cfg, pool_id)
    }

    pub fn compile_with_id(cfg: &HybridProxyConfig, pool_id: String) -> Self {
        let retry_safe_methods = if cfg.retry_safe_methods.is_empty() {
            vec!["GET".to_string(), "HEAD".to_string(), "OPTIONS".to_string()]
        } else {
            cfg.retry_safe_methods
                .iter()
                .map(|m| m.to_ascii_uppercase())
                .collect()
        };

        let pool_default_hc = cfg.health_check.as_ref();
        let latency_target_ms = if cfg.latency_target_ms == 0 {
            DEFAULT_HYBRID_LATENCY_TARGET_MS
        } else {
            cfg.latency_target_ms
        };

        Self {
            pool_id,
            mode: cfg.mode,
            sticky_key: cfg.sticky_key.clone(),
            retry_safe_methods,
            latency_target_ms,
            upstreams: cfg
                .upstreams
                .iter()
                .map(|u| {
                    Arc::new(CompiledHybridUpstream::from_config_with_default_hc(
                        u,
                        pool_default_hc,
                    ))
                })
                .collect(),
            rr_counter: AtomicU64::new(0),
        }
    }

    pub fn is_retry_safe_method(&self, method: &str) -> bool {
        self.retry_safe_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method))
    }

    /// Select a primary upstream by GitOps-configured proportional weight (or dynamic latency/load
    /// aware mode), along with an ordered chain of `Fallback` upstream candidates for retry-safe
    /// failover (healthy fallbacks first).
    pub fn select(&self, sticky_value: Option<&str>) -> Option<HybridSelection> {
        self.select_at_utc_day_and_now(sticky_value, current_utc_day(), current_unix_ms())
    }

    pub fn select_at_utc_day(
        &self,
        sticky_value: Option<&str>,
        utc_day: u64,
    ) -> Option<HybridSelection> {
        self.select_at_utc_day_and_now(sticky_value, utc_day, current_unix_ms())
    }

    pub fn select_at_utc_day_and_now(
        &self,
        sticky_value: Option<&str>,
        utc_day: u64,
        now_ms: u64,
    ) -> Option<HybridSelection> {
        if self.upstreams.is_empty() {
            return None;
        }

        let healthy_primaries: Vec<usize> = self
            .upstreams
            .iter()
            .enumerate()
            .filter(|(_, u)| u.weight > 0 && u.is_healthy())
            .map(|(idx, _)| idx)
            .collect();

        let any_unhealthy_primary = self
            .upstreams
            .iter()
            .enumerate()
            .find(|(_, u)| u.weight > 0 && !u.is_healthy())
            .map(|(idx, _)| idx);

        let has_sticky = sticky_value.is_some_and(|v| !v.is_empty());

        let (chosen_index, skipped_unhealthy_upstream, health_fallback_reason) =
            if !healthy_primaries.is_empty() {
                let chosen = if self.mode == HybridMode::P2cEwma && !has_sticky {
                    if healthy_primaries.len() == 1 {
                        healthy_primaries[0]
                    } else {
                        let n = healthy_primaries.len() as u64;
                        let seed = self.rr_counter.fetch_add(1, Ordering::Relaxed);
                        let i1 = (seed % n) as usize;
                        let mut i2 = ((seed / n) % (n - 1)) as usize;
                        if i2 >= i1 {
                            i2 += 1;
                        }
                        let idx_a = healthy_primaries[i1];
                        let idx_b = healthy_primaries[i2];
                        let cost_a = self.upstreams[idx_a].p2c_cost(now_ms);
                        let cost_b = self.upstreams[idx_b].p2c_cost(now_ms);
                        if cost_a < cost_b || (cost_a == cost_b && idx_a <= idx_b) {
                            idx_a
                        } else {
                            idx_b
                        }
                    }
                } else {
                    let eff_weights: Vec<(usize, u64)> = healthy_primaries
                        .iter()
                        .map(|&idx| {
                            let w = self.upstreams[idx]
                                .effective_weight(self.mode, self.latency_target_ms, now_ms)
                                .max(1);
                            (idx, w)
                        })
                        .collect();
                    let total_weight: u64 = eff_weights.iter().map(|(_, w)| *w).sum();
                    let slot = match sticky_value {
                        Some(v) if !v.is_empty() => fnv1a_64(v.as_bytes()) % total_weight,
                        _ => self.rr_counter.fetch_add(1, Ordering::Relaxed) % total_weight,
                    };
                    let mut acc = 0u64;
                    let mut picked = eff_weights[0].0;
                    for (idx, w) in eff_weights {
                        acc += w;
                        if slot < acc {
                            picked = idx;
                            break;
                        }
                    }
                    picked
                };
                (chosen, None, None)
            } else {
                // No healthy weighted primary — choose first healthy fallback, or fail-open to
                // first fallback (or index 0) so traffic is never blackholed.
                let fallback_idx = self
                    .upstreams
                    .iter()
                    .position(|u| u.role == HybridUpstreamRole::Fallback && u.is_healthy())
                    .or_else(|| {
                        self.upstreams
                            .iter()
                            .position(|u| u.role == HybridUpstreamRole::Fallback)
                    })
                    .unwrap_or(0);
                let (skipped_unhealthy, reason) = match any_unhealthy_primary {
                    Some(u_idx) if u_idx != fallback_idx => {
                        (Some(self.upstreams[u_idx].clone()), Some("unhealthy"))
                    }
                    _ => (None, None),
                };
                (fallback_idx, skipped_unhealthy, reason)
            };

        // Order fallback queue: healthy fallbacks first (config order), then unhealthy fallbacks (config order).
        let mut healthy_fallbacks = Vec::new();
        let mut unhealthy_fallbacks = Vec::new();
        for (idx, u) in self.upstreams.iter().enumerate() {
            if idx != chosen_index && u.role == HybridUpstreamRole::Fallback {
                if u.is_healthy() {
                    healthy_fallbacks.push(idx);
                } else {
                    unhealthy_fallbacks.push(idx);
                }
            }
        }
        let mut fallback_indices = healthy_fallbacks;
        fallback_indices.extend(unhealthy_fallbacks);

        if self.upstreams[chosen_index].try_consume_budget(utc_day) {
            return Some(HybridSelection {
                primary_index: chosen_index,
                primary: self.upstreams[chosen_index].clone(),
                fallbacks: fallback_indices
                    .into_iter()
                    .map(|idx| self.upstreams[idx].clone())
                    .collect(),
                skipped_budget_upstream: None,
                budget_fallback_reason: None,
                skipped_unhealthy_upstream,
                health_fallback_reason,
            });
        }

        let skipped_budget = self.upstreams[chosen_index].clone();
        for (pos, &fb_idx) in fallback_indices.iter().enumerate() {
            if self.upstreams[fb_idx].try_consume_budget(utc_day) {
                let remaining = fallback_indices[pos + 1..]
                    .iter()
                    .map(|&idx| self.upstreams[idx].clone())
                    .collect();
                return Some(HybridSelection {
                    primary_index: fb_idx,
                    primary: self.upstreams[fb_idx].clone(),
                    fallbacks: remaining,
                    skipped_budget_upstream: Some(skipped_budget),
                    budget_fallback_reason: Some("daily_budget"),
                    skipped_unhealthy_upstream,
                    health_fallback_reason,
                });
            }
        }

        // If every configured upstream exhausted its daily_budget, degrade to the last
        // fallback (or the chosen upstream) so service stays available instead of hard-failing.
        let last_idx = fallback_indices.last().copied().unwrap_or(chosen_index);
        Some(HybridSelection {
            primary_index: last_idx,
            primary: self.upstreams[last_idx].clone(),
            fallbacks: Vec::new(),
            skipped_budget_upstream: Some(skipped_budget),
            budget_fallback_reason: Some("daily_budget"),
            skipped_unhealthy_upstream,
            health_fallback_reason,
        })
    }
}

#[inline]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_64_OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_upstream(
        name: &str,
        target: UpstreamTarget,
        weight: u32,
        role: HybridUpstreamRole,
        daily_budget: Option<u64>,
        hc: Option<HybridHealthCheckConfig>,
    ) -> HybridUpstreamConfig {
        HybridUpstreamConfig {
            name: name.to_string(),
            target,
            weight,
            role,
            connect_timeout_ms: 800,
            read_timeout_ms: 2000,
            daily_budget,
            fallback_on_status: vec![429, 501, 502, 503, 504],
            fallback_on_headers: vec![("X-XConnect-Fallback".to_string(), "origin-go".to_string())],
            headers_up: Vec::new(),
            flush_interval: -1,
            transport: TransportConfig::default(),
            rewrite_host: None,
            health_check: hc,
        }
    }

    fn sample_pool(cf_weight: u32, go_weight: u32) -> CompiledHybridPool {
        let cfg = HybridProxyConfig {
            pool_name: None,
            mode: HybridMode::WeightedFailover,
            sticky_key: Some(StickyKeySpec::Header("Authorization".to_string())),
            retry_safe_methods: Vec::new(),
            latency_target_ms: DEFAULT_HYBRID_LATENCY_TARGET_MS,
            health_check: None,
            upstreams: vec![
                mk_upstream(
                    "cf_worker",
                    UpstreamTarget::Https {
                        addr: "edge.example.workers.dev:443".to_string(),
                        sni: "edge.example.workers.dev".to_string(),
                        rewrite_host: Some("edge.example.workers.dev".to_string()),
                    },
                    cf_weight,
                    HybridUpstreamRole::Primary,
                    Some(85_000),
                    None,
                ),
                mk_upstream(
                    "go_origin",
                    UpstreamTarget::Tcp("127.0.0.1:8080".to_string()),
                    go_weight,
                    HybridUpstreamRole::Fallback,
                    None,
                    None,
                ),
            ],
        };
        CompiledHybridPool::compile(&cfg)
    }

    fn sample_three_tier_pool(worker_budget: Option<u64>) -> CompiledHybridPool {
        let cfg = HybridProxyConfig {
            pool_name: None,
            mode: HybridMode::WeightedFailover,
            sticky_key: None,
            retry_safe_methods: Vec::new(),
            latency_target_ms: DEFAULT_HYBRID_LATENCY_TARGET_MS,
            health_check: None,
            upstreams: vec![
                mk_upstream(
                    "cf_content_edge",
                    UpstreamTarget::Https {
                        addr: "content-service-edge.example.workers.dev:443".to_string(),
                        sni: "content-service-edge.example.workers.dev".to_string(),
                        rewrite_host: Some("content-service-edge.example.workers.dev".to_string()),
                    },
                    100,
                    HybridUpstreamRole::Primary,
                    worker_budget,
                    None,
                ),
                mk_upstream(
                    "cf_pages_direct",
                    UpstreamTarget::Https {
                        addr: "xworktech-content-pages.pages.dev:443".to_string(),
                        sni: "xworktech-content-pages.pages.dev".to_string(),
                        rewrite_host: Some("xworktech-content-pages.pages.dev".to_string()),
                    },
                    0,
                    HybridUpstreamRole::Fallback,
                    None,
                    None,
                ),
                mk_upstream(
                    "vps_content_static",
                    UpstreamTarget::Tcp("127.0.0.1:8080".to_string()),
                    0,
                    HybridUpstreamRole::Fallback,
                    None,
                    None,
                ),
            ],
        };
        CompiledHybridPool::compile(&cfg)
    }

    #[test]
    fn test_weighted_round_robin_exact_ratio() {
        let pool = sample_pool(80, 20);
        let mut cf_hits = 0usize;
        let mut go_hits = 0usize;

        for _ in 0..100 {
            let sel = pool.select(None).unwrap();
            match sel.primary.name.as_str() {
                "cf_worker" => {
                    cf_hits += 1;
                    assert_eq!(sel.fallbacks.len(), 1);
                    assert_eq!(sel.fallbacks[0].name, "go_origin");
                }
                "go_origin" => {
                    go_hits += 1;
                    assert!(sel.fallbacks.is_empty());
                }
                other => panic!("unexpected upstream {}", other),
            }
        }

        assert_eq!(cf_hits, 80);
        assert_eq!(go_hits, 20);
    }

    #[test]
    fn test_sticky_key_deterministic_bucketing() {
        let pool = sample_pool(80, 20);
        let first = pool
            .select(Some("Bearer tok-user-42"))
            .unwrap()
            .primary
            .name
            .clone();
        for _ in 0..20 {
            let again = pool
                .select(Some("Bearer tok-user-42"))
                .unwrap()
                .primary
                .name
                .clone();
            assert_eq!(first, again);
        }

        let mut cf_count = 0usize;
        for i in 0..1000 {
            let token = format!("Bearer user-session-{}", i);
            if pool.select(Some(&token)).unwrap().primary.name == "cf_worker" {
                cf_count += 1;
            }
        }
        assert!(
            (740..=860).contains(&cf_count),
            "expected ~80% cf_worker distribution, got {}",
            cf_count
        );
    }

    #[test]
    fn test_zero_primary_weight_routes_all_to_fallback() {
        let pool = sample_pool(0, 0);
        for _ in 0..10 {
            let sel = pool.select(Some("Bearer any")).unwrap();
            assert_eq!(sel.primary.name, "go_origin");
        }
    }

    #[test]
    fn test_three_tier_ordered_fallback_chain() {
        let pool = sample_three_tier_pool(Some(10));
        let sel = pool.select_at_utc_day(None, 20_000).unwrap();
        assert_eq!(sel.primary.name, "cf_content_edge");
        let fb_names: Vec<&str> = sel.fallbacks.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(fb_names, vec!["cf_pages_direct", "vps_content_static"]);
        assert!(sel.budget_fallback_reason.is_none());
    }

    #[test]
    fn test_daily_budget_exhaustion_and_utc_day_reset() {
        let pool = sample_three_tier_pool(Some(2));

        let s1 = pool.select_at_utc_day(None, 20_000).unwrap();
        assert_eq!(s1.primary.name, "cf_content_edge");
        assert!(s1.budget_fallback_reason.is_none());

        let s2 = pool.select_at_utc_day(None, 20_000).unwrap();
        assert_eq!(s2.primary.name, "cf_content_edge");
        assert!(s2.budget_fallback_reason.is_none());

        // 3rd request on same UTC day skips cf_content_edge -> promotes cf_pages_direct, keeping vps_content_static queued
        let s3 = pool.select_at_utc_day(None, 20_000).unwrap();
        assert_eq!(s3.primary.name, "cf_pages_direct");
        assert_eq!(s3.budget_fallback_reason, Some("daily_budget"));
        assert_eq!(
            s3.skipped_budget_upstream.as_ref().map(|u| u.name.as_str()),
            Some("cf_content_edge")
        );
        let fb_names: Vec<&str> = s3.fallbacks.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(fb_names, vec!["vps_content_static"]);

        // Next UTC day resets budget counter cleanly
        let s4 = pool.select_at_utc_day(None, 20_001).unwrap();
        assert_eq!(s4.primary.name, "cf_content_edge");
        assert!(s4.budget_fallback_reason.is_none());
    }

    #[test]
    fn test_unhealthy_primary_skipped_and_all_unhealthy_fail_open() {
        let hc = HybridHealthCheckConfig {
            unhealthy_threshold: 2,
            healthy_threshold: 2,
            ..Default::default()
        };
        let cfg = HybridProxyConfig {
            pool_name: Some("test-hc".to_string()),
            mode: HybridMode::WeightedFailover,
            sticky_key: None,
            retry_safe_methods: Vec::new(),
            latency_target_ms: 200,
            health_check: Some(hc),
            upstreams: vec![
                mk_upstream(
                    "primary_a",
                    UpstreamTarget::Tcp("127.0.0.1:9001".to_string()),
                    100,
                    HybridUpstreamRole::Primary,
                    None,
                    None,
                ),
                mk_upstream(
                    "fallback_b",
                    UpstreamTarget::Tcp("127.0.0.1:9002".to_string()),
                    0,
                    HybridUpstreamRole::Fallback,
                    None,
                    None,
                ),
            ],
        };
        let pool = CompiledHybridPool::compile(&cfg);

        // Eject primary_a after 2 failures
        assert!(pool.upstreams[0]
            .record_probe_result(false, 5_000, 100, 100_000)
            .is_none());
        assert_eq!(
            pool.upstreams[0].record_probe_result(false, 5_000, 101, 101_000),
            Some(false)
        );
        assert!(!pool.upstreams[0].is_healthy());

        let sel = pool
            .select_at_utc_day_and_now(None, 20_000, 102_000)
            .unwrap();
        assert_eq!(sel.primary.name, "fallback_b");
        assert_eq!(sel.health_fallback_reason, Some("unhealthy"));
        assert_eq!(
            sel.skipped_unhealthy_upstream
                .as_ref()
                .map(|u| u.name.as_str()),
            Some("primary_a")
        );

        // Eject fallback_b too -> must fail-open to fallback_b, never panic or return None
        pool.upstreams[1].record_probe_result(false, 5_000, 103, 103_000);
        pool.upstreams[1].record_probe_result(false, 5_000, 104, 104_000);
        let sel_open = pool
            .select_at_utc_day_and_now(None, 20_000, 105_000)
            .unwrap();
        assert_eq!(sel_open.primary.name, "fallback_b");
    }

    #[test]
    fn test_dynamic_weighted_shifts_away_from_slow_and_loaded_upstream() {
        let cfg = HybridProxyConfig {
            pool_name: Some("dyn".to_string()),
            mode: HybridMode::DynamicWeighted,
            sticky_key: None,
            retry_safe_methods: Vec::new(),
            latency_target_ms: 100,
            health_check: None,
            upstreams: vec![
                mk_upstream(
                    "fast",
                    UpstreamTarget::Tcp("127.0.0.1:9001".to_string()),
                    50,
                    HybridUpstreamRole::Primary,
                    None,
                    None,
                ),
                mk_upstream(
                    "slow",
                    UpstreamTarget::Tcp("127.0.0.1:9002".to_string()),
                    50,
                    HybridUpstreamRole::Primary,
                    None,
                    None,
                ),
            ],
        };
        let pool = CompiledHybridPool::compile(&cfg);
        // fast: 10ms EWMA, 0 in_flight; slow: 500ms EWMA, 8 in_flight
        pool.upstreams[0].update_ewma_us(10_000);
        pool.upstreams[1].update_ewma_us(500_000);
        for _ in 0..8 {
            pool.upstreams[1].inc_in_flight();
        }

        let eff_fast = pool.upstreams[0].effective_weight(HybridMode::DynamicWeighted, 100, 0);
        let eff_slow = pool.upstreams[1].effective_weight(HybridMode::DynamicWeighted, 100, 0);
        assert!(
            eff_fast > eff_slow * 5,
            "expected fast effective weight >> slow, got fast={eff_fast} slow={eff_slow}"
        );

        let mut fast_hits = 0usize;
        for _ in 0..100 {
            if pool
                .select_at_utc_day_and_now(None, 20_000, 0)
                .unwrap()
                .primary
                .name
                == "fast"
            {
                fast_hits += 1;
            }
        }
        assert!(fast_hits >= 80, "expected >=80 fast hits, got {fast_hits}");
    }

    #[test]
    fn test_p2c_ewma_prefers_lower_cost_upstream() {
        let cfg = HybridProxyConfig {
            pool_name: Some("p2c".to_string()),
            mode: HybridMode::P2cEwma,
            sticky_key: None,
            retry_safe_methods: Vec::new(),
            latency_target_ms: 100,
            health_check: None,
            upstreams: vec![
                mk_upstream(
                    "a",
                    UpstreamTarget::Tcp("127.0.0.1:9001".to_string()),
                    50,
                    HybridUpstreamRole::Primary,
                    None,
                    None,
                ),
                mk_upstream(
                    "b",
                    UpstreamTarget::Tcp("127.0.0.1:9002".to_string()),
                    50,
                    HybridUpstreamRole::Primary,
                    None,
                    None,
                ),
            ],
        };
        let pool = CompiledHybridPool::compile(&cfg);
        pool.upstreams[0].update_ewma_us(200_000);
        pool.upstreams[1].update_ewma_us(15_000);
        for _ in 0..20 {
            assert_eq!(
                pool.select_at_utc_day_and_now(None, 20_000, 0)
                    .unwrap()
                    .primary
                    .name,
                "b"
            );
        }
    }

    #[test]
    fn test_slow_start_linear_ramp_after_recovery() {
        let hc = HybridHealthCheckConfig {
            unhealthy_threshold: 1,
            healthy_threshold: 1,
            slow_start_ms: 10_000,
            ..Default::default()
        };
        let u = CompiledHybridUpstream::from_config(&mk_upstream(
            "u",
            UpstreamTarget::Tcp("127.0.0.1:9001".to_string()),
            100,
            HybridUpstreamRole::Primary,
            None,
            Some(hc),
        ));
        assert_eq!(
            u.effective_weight(HybridMode::WeightedFailover, 200, 0),
            100
        );
        assert_eq!(u.record_probe_result(false, 1000, 1, 1000), Some(false));
        assert_eq!(
            u.effective_weight(HybridMode::WeightedFailover, 200, 1500),
            0
        );
        assert_eq!(u.record_probe_result(true, 1000, 2, 2000), Some(true));
        // At recovery instant: 10%
        assert_eq!(
            u.effective_weight(HybridMode::WeightedFailover, 200, 2000),
            10
        );
        // Halfway (5s elapsed): 55%
        assert_eq!(
            u.effective_weight(HybridMode::WeightedFailover, 200, 7000),
            55
        );
        // Completed (10s elapsed): 100%
        assert_eq!(
            u.effective_weight(HybridMode::WeightedFailover, 200, 12_000),
            100
        );
    }

    #[test]
    fn test_passive_fail_threshold_ejects_and_resets_on_success() {
        let hc = HybridHealthCheckConfig {
            passive_fail_threshold: 3,
            unhealthy_threshold: 3,
            healthy_threshold: 2,
            ..Default::default()
        };
        let u = CompiledHybridUpstream::from_config(&mk_upstream(
            "u",
            UpstreamTarget::Tcp("127.0.0.1:9001".to_string()),
            100,
            HybridUpstreamRole::Primary,
            None,
            Some(hc),
        ));
        assert!(!u.record_passive_failure());
        assert!(!u.record_passive_failure());
        // Success resets passive counter
        u.record_request_success(5_000);
        assert!(!u.record_passive_failure());
        assert!(!u.record_passive_failure());
        assert!(u.record_passive_failure());
        assert!(!u.is_healthy());
    }
}
