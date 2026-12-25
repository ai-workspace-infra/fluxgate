use crate::config::{
    HybridMode, HybridProxyConfig, HybridUpstreamConfig, HybridUpstreamRole, SecretRef,
    StickyKeySpec, TransportConfig, UpstreamTarget,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const FNV1A_64_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
const FNV1A_64_PRIME: u64 = 0x00000100000001b3;
const SECS_PER_UTC_DAY: u64 = 86_400;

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
}

pub fn current_utc_day() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / SECS_PER_UTC_DAY)
        .unwrap_or(0)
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
}

impl CompiledHybridUpstream {
    pub fn from_config(cfg: &HybridUpstreamConfig) -> Self {
        let effective_rewrite_host = cfg.rewrite_host.clone().or_else(|| match &cfg.target {
            UpstreamTarget::Https { rewrite_host, .. } => rewrite_host.clone(),
            _ => None,
        });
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
        }
    }

    pub fn try_consume_budget(&self, now_utc_day: u64) -> bool {
        match self.daily_budget {
            Some(limit) => self.budget_counter.try_consume(now_utc_day, limit),
            None => true,
        }
    }
}

#[derive(Debug)]
pub struct CompiledHybridPool {
    pub mode: HybridMode,
    pub sticky_key: Option<StickyKeySpec>,
    pub retry_safe_methods: Vec<String>,
    pub upstreams: Vec<CompiledHybridUpstream>,
    rr_counter: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct HybridSelection<'a> {
    pub primary_index: usize,
    pub primary: &'a CompiledHybridUpstream,
    pub fallbacks: Vec<&'a CompiledHybridUpstream>,
    pub skipped_budget_upstream: Option<&'a CompiledHybridUpstream>,
    pub budget_fallback_reason: Option<&'static str>,
}

impl CompiledHybridPool {
    pub fn compile(cfg: &HybridProxyConfig) -> Self {
        let retry_safe_methods = if cfg.retry_safe_methods.is_empty() {
            vec!["GET".to_string(), "HEAD".to_string(), "OPTIONS".to_string()]
        } else {
            cfg.retry_safe_methods
                .iter()
                .map(|m| m.to_ascii_uppercase())
                .collect()
        };

        Self {
            mode: cfg.mode,
            sticky_key: cfg.sticky_key.clone(),
            retry_safe_methods,
            upstreams: cfg
                .upstreams
                .iter()
                .map(CompiledHybridUpstream::from_config)
                .collect(),
            rr_counter: AtomicU64::new(0),
        }
    }

    pub fn is_retry_safe_method(&self, method: &str) -> bool {
        self.retry_safe_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method))
    }

    /// Select a primary upstream by GitOps-configured proportional weight, along with an
    /// ordered chain of `Fallback` upstream candidates for retry-safe failover.
    /// When the selected upstream's UTC `daily_budget` is exhausted, promotes the first
    /// eligible fallback upstream automatically.
    pub fn select(&self, sticky_value: Option<&str>) -> Option<HybridSelection<'_>> {
        self.select_at_utc_day(sticky_value, current_utc_day())
    }

    pub fn select_at_utc_day(
        &self,
        sticky_value: Option<&str>,
        utc_day: u64,
    ) -> Option<HybridSelection<'_>> {
        if self.upstreams.is_empty() {
            return None;
        }

        let total_weight: u64 = self.upstreams.iter().map(|u| u64::from(u.weight)).sum();

        let chosen_index = if total_weight > 0 {
            let slot = match sticky_value {
                Some(v) if !v.is_empty() => fnv1a_64(v.as_bytes()) % total_weight,
                _ => self.rr_counter.fetch_add(1, Ordering::Relaxed) % total_weight,
            };

            let mut acc = 0u64;
            let mut chosen = 0usize;
            for (idx, up) in self.upstreams.iter().enumerate() {
                if up.weight == 0 {
                    continue;
                }
                acc += u64::from(up.weight);
                if slot < acc {
                    chosen = idx;
                    break;
                }
            }
            chosen
        } else {
            self.upstreams
                .iter()
                .position(|u| u.role == HybridUpstreamRole::Fallback)
                .unwrap_or(0)
        };

        let fallback_indices: Vec<usize> = self
            .upstreams
            .iter()
            .enumerate()
            .filter(|(idx, u)| *idx != chosen_index && u.role == HybridUpstreamRole::Fallback)
            .map(|(idx, _)| idx)
            .collect();

        if self.upstreams[chosen_index].try_consume_budget(utc_day) {
            return Some(HybridSelection {
                primary_index: chosen_index,
                primary: &self.upstreams[chosen_index],
                fallbacks: fallback_indices
                    .into_iter()
                    .map(|idx| &self.upstreams[idx])
                    .collect(),
                skipped_budget_upstream: None,
                budget_fallback_reason: None,
            });
        }

        let skipped = &self.upstreams[chosen_index];
        for (pos, &fb_idx) in fallback_indices.iter().enumerate() {
            if self.upstreams[fb_idx].try_consume_budget(utc_day) {
                let remaining = fallback_indices[pos + 1..]
                    .iter()
                    .map(|&idx| &self.upstreams[idx])
                    .collect();
                return Some(HybridSelection {
                    primary_index: fb_idx,
                    primary: &self.upstreams[fb_idx],
                    fallbacks: remaining,
                    skipped_budget_upstream: Some(skipped),
                    budget_fallback_reason: Some("daily_budget"),
                });
            }
        }

        // If every configured upstream exhausted its daily_budget, degrade to the last
        // fallback (or the chosen upstream) so service stays available instead of hard-failing.
        let last_idx = fallback_indices.last().copied().unwrap_or(chosen_index);
        Some(HybridSelection {
            primary_index: last_idx,
            primary: &self.upstreams[last_idx],
            fallbacks: Vec::new(),
            skipped_budget_upstream: Some(skipped),
            budget_fallback_reason: Some("daily_budget"),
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

    fn sample_pool(cf_weight: u32, go_weight: u32) -> CompiledHybridPool {
        let cfg = HybridProxyConfig {
            mode: HybridMode::WeightedFailover,
            sticky_key: Some(StickyKeySpec::Header("Authorization".to_string())),
            retry_safe_methods: Vec::new(),
            upstreams: vec![
                HybridUpstreamConfig {
                    name: "cf_worker".to_string(),
                    target: UpstreamTarget::Https {
                        addr: "edge.example.workers.dev:443".to_string(),
                        sni: "edge.example.workers.dev".to_string(),
                        rewrite_host: Some("edge.example.workers.dev".to_string()),
                    },
                    weight: cf_weight,
                    role: HybridUpstreamRole::Primary,
                    connect_timeout_ms: 800,
                    read_timeout_ms: 2000,
                    daily_budget: Some(85_000),
                    fallback_on_status: vec![429, 501, 502, 503, 504],
                    fallback_on_headers: vec![(
                        "X-XConnect-Fallback".to_string(),
                        "origin-go".to_string(),
                    )],
                    headers_up: Vec::new(),
                    flush_interval: -1,
                    transport: TransportConfig::default(),
                    rewrite_host: None,
                },
                HybridUpstreamConfig {
                    name: "go_origin".to_string(),
                    target: UpstreamTarget::Tcp("127.0.0.1:8080".to_string()),
                    weight: go_weight,
                    role: HybridUpstreamRole::Fallback,
                    connect_timeout_ms: 2000,
                    read_timeout_ms: 15000,
                    daily_budget: None,
                    fallback_on_status: Vec::new(),
                    fallback_on_headers: Vec::new(),
                    headers_up: Vec::new(),
                    flush_interval: -1,
                    transport: TransportConfig::default(),
                    rewrite_host: None,
                },
            ],
        };
        CompiledHybridPool::compile(&cfg)
    }

    fn sample_three_tier_pool(worker_budget: Option<u64>) -> CompiledHybridPool {
        let cfg = HybridProxyConfig {
            mode: HybridMode::WeightedFailover,
            sticky_key: None,
            retry_safe_methods: Vec::new(),
            upstreams: vec![
                HybridUpstreamConfig {
                    name: "cf_content_edge".to_string(),
                    target: UpstreamTarget::Https {
                        addr: "content-service-edge.example.workers.dev:443".to_string(),
                        sni: "content-service-edge.example.workers.dev".to_string(),
                        rewrite_host: Some("content-service-edge.example.workers.dev".to_string()),
                    },
                    weight: 100,
                    role: HybridUpstreamRole::Primary,
                    connect_timeout_ms: 1200,
                    read_timeout_ms: 3000,
                    daily_budget: worker_budget,
                    fallback_on_status: vec![429, 500, 501, 502, 503, 504],
                    fallback_on_headers: Vec::new(),
                    headers_up: Vec::new(),
                    flush_interval: -1,
                    transport: TransportConfig::default(),
                    rewrite_host: None,
                },
                HybridUpstreamConfig {
                    name: "cf_pages_direct".to_string(),
                    target: UpstreamTarget::Https {
                        addr: "xworktech-content-pages.pages.dev:443".to_string(),
                        sni: "xworktech-content-pages.pages.dev".to_string(),
                        rewrite_host: Some("xworktech-content-pages.pages.dev".to_string()),
                    },
                    weight: 0,
                    role: HybridUpstreamRole::Fallback,
                    connect_timeout_ms: 1200,
                    read_timeout_ms: 3000,
                    daily_budget: None,
                    fallback_on_status: vec![429, 500, 501, 502, 503, 504],
                    fallback_on_headers: Vec::new(),
                    headers_up: Vec::new(),
                    flush_interval: -1,
                    transport: TransportConfig::default(),
                    rewrite_host: None,
                },
                HybridUpstreamConfig {
                    name: "vps_content_static".to_string(),
                    target: UpstreamTarget::Tcp("127.0.0.1:8080".to_string()),
                    weight: 0,
                    role: HybridUpstreamRole::Fallback,
                    connect_timeout_ms: 300,
                    read_timeout_ms: 3000,
                    daily_budget: None,
                    fallback_on_status: Vec::new(),
                    fallback_on_headers: Vec::new(),
                    headers_up: Vec::new(),
                    flush_interval: -1,
                    transport: TransportConfig::default(),
                    rewrite_host: None,
                },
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
            s3.skipped_budget_upstream.map(|u| u.name.as_str()),
            Some("cf_content_edge")
        );
        let fb_names: Vec<&str> = s3.fallbacks.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(fb_names, vec!["vps_content_static"]);

        // Next UTC day resets budget counter cleanly
        let s4 = pool.select_at_utc_day(None, 20_001).unwrap();
        assert_eq!(s4.primary.name, "cf_content_edge");
        assert!(s4.budget_fallback_reason.is_none());
    }
}
