use crate::config::ast::{RateLimitConfig, RateLimitKey};
use crate::filters::{collapse_slashes, normalize_prefix, path_matches_prefix};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::time::Instant;

pub const DEFAULT_RATE_LIMIT_MAX_ENTRIES: usize = 10_000;
const MAX_SHARDS: usize = 16;
const MILLITOKENS_PER_TOKEN: u128 = 1_000;
const MAX_IDLE_EVICT_PROBES: usize = 8;
const MAX_KEY_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allow,
    Deny { retry_after_secs: u64 },
}

#[derive(Debug, Clone)]
struct BucketEntry {
    tokens_milli: u64,
    last_refill_ms: u64,
    seq: u64,
}

struct Shard {
    cap: usize,
    next_seq: u64,
    entries: HashMap<String, BucketEntry>,
    order: VecDeque<(String, u64)>,
}

impl Shard {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            next_seq: 1,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn refill(entry: &mut BucketEntry, now_ms: u64, rps_milli: u64, burst_milli: u64) {
        let elapsed_ms = now_ms.saturating_sub(entry.last_refill_ms);
        if elapsed_ms == 0 {
            return;
        }
        let added = (elapsed_ms as u128).saturating_mul(rps_milli as u128) / 1_000u128;
        if added > 0 {
            let next_tokens = (entry.tokens_milli as u128 + added).min(burst_milli as u128);
            entry.tokens_milli = next_tokens as u64;
            if next_tokens >= burst_milli as u128 {
                entry.last_refill_ms = now_ms;
            } else {
                // Preserve sub-token elapsed milliseconds so high-RPS traffic stays accurate.
                let consumed_ms = (added.saturating_mul(1_000u128)) / (rps_milli as u128);
                entry.last_refill_ms = entry.last_refill_ms.saturating_add(consumed_ms as u64);
            }
        }
    }

    fn evict_one(&mut self, now_ms: u64, rps_milli: u64, burst_milli: u64) {
        // First pass: check a tiny FIFO window for an entry whose bucket has already refilled.
        let mut scanned = 0usize;

        while let Some((front_key, front_seq)) = self.order.front() {
            let is_live = self
                .entries
                .get(front_key)
                .is_some_and(|e| e.seq == *front_seq);
            if !is_live {
                self.order.pop_front();
                continue;
            }
            let idle_full = self.entries.get_mut(front_key).is_some_and(|entry| {
                Self::refill(entry, now_ms, rps_milli, burst_milli);
                entry.tokens_milli >= burst_milli
            });
            if idle_full {
                if let Some((k, _)) = self.order.pop_front() {
                    self.entries.remove(&k);
                }
                return;
            }
            scanned += 1;
            if scanned >= MAX_IDLE_EVICT_PROBES {
                break;
            }
            // Rotate non-idle live entry to avoid scanning it repeatedly on next eviction.
            if let Some(item) = self.order.pop_front() {
                self.order.push_back(item);
            }
        }

        // Fallback: evict the oldest live entry in O(1) amortized time.
        while let Some((k, seq)) = self.order.pop_front() {
            let is_live = self.entries.get(&k).is_some_and(|e| e.seq == seq);
            if is_live {
                self.entries.remove(&k);
                return;
            }
        }
    }

    fn check_and_consume(
        &mut self,
        key: &str,
        now_ms: u64,
        rps_milli: u64,
        burst_milli: u64,
    ) -> RateLimitDecision {
        if let Some(entry) = self.entries.get_mut(key) {
            Self::refill(entry, now_ms, rps_milli, burst_milli);
            if entry.tokens_milli as u128 >= MILLITOKENS_PER_TOKEN {
                entry.tokens_milli -= MILLITOKENS_PER_TOKEN as u64;
                return RateLimitDecision::Allow;
            }
            let deficit = MILLITOKENS_PER_TOKEN.saturating_sub(entry.tokens_milli as u128);
            let retry_after_ms = deficit
                .saturating_mul(1_000u128)
                .div_ceil(rps_milli as u128);
            let retry_after_secs = retry_after_ms.div_ceil(1_000u128).max(1) as u64;
            return RateLimitDecision::Deny { retry_after_secs };
        }

        while self.entries.len() >= self.cap && self.cap > 0 {
            self.evict_one(now_ms, rps_milli, burst_milli);
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let initial_tokens = burst_milli;
        let decision = if initial_tokens as u128 >= MILLITOKENS_PER_TOKEN {
            RateLimitDecision::Allow
        } else {
            let deficit = MILLITOKENS_PER_TOKEN.saturating_sub(initial_tokens as u128);
            let retry_after_ms = deficit
                .saturating_mul(1_000u128)
                .div_ceil(rps_milli as u128);
            RateLimitDecision::Deny {
                retry_after_secs: retry_after_ms.div_ceil(1_000u128).max(1) as u64,
            }
        };
        let remaining = if matches!(decision, RateLimitDecision::Allow) {
            initial_tokens - MILLITOKENS_PER_TOKEN as u64
        } else {
            initial_tokens
        };

        let owned_key = key.to_string();
        self.order.push_back((owned_key.clone(), seq));
        self.entries.insert(
            owned_key,
            BucketEntry {
                tokens_milli: remaining,
                last_refill_ms: now_ms,
                seq,
            },
        );

        // Compact dead FIFO tombstones if order ever grows past 2x cap.
        if self.order.len() > self.cap.saturating_mul(2).max(16) {
            self.order
                .retain(|(k, s)| self.entries.get(k).is_some_and(|e| e.seq == *s));
        }

        decision
    }
}

pub struct CompiledRateLimiter {
    key_kind: RateLimitKey,
    rps_milli: u64,
    burst_milli: u64,
    max_entries: usize,
    prefixes: Vec<String>,
    origin: Instant,
    shards: Vec<Mutex<Shard>>,
}

impl fmt::Debug for CompiledRateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledRateLimiter")
            .field("key_kind", &self.key_kind)
            .field("rps_milli", &self.rps_milli)
            .field("burst_milli", &self.burst_milli)
            .field("max_entries", &self.max_entries)
            .field("prefixes", &self.prefixes)
            .field("shards", &self.shards.len())
            .finish()
    }
}

impl CompiledRateLimiter {
    pub fn compile(cfg: &RateLimitConfig) -> Self {
        let max_entries = cfg.max_entries.max(1);
        let num_shards = max_entries.clamp(1, MAX_SHARDS);
        let base_cap = max_entries / num_shards;
        let rem = max_entries % num_shards;

        let shards = (0..num_shards)
            .map(|idx| {
                let cap = base_cap + usize::from(idx < rem);
                Mutex::new(Shard::new(cap))
            })
            .collect();

        let rps_milli = (cfg.rps * 1_000.0).round().max(1.0) as u64;
        let burst = cfg.burst.max(1);
        let burst_milli = burst.saturating_mul(MILLITOKENS_PER_TOKEN as u64);

        let mut prefixes = Vec::new();
        for raw in &cfg.prefixes {
            let norm = normalize_prefix(raw);
            if !norm.is_empty() && !prefixes.contains(&norm) {
                prefixes.push(norm);
            }
        }

        Self {
            key_kind: cfg.key,
            rps_milli,
            burst_milli,
            max_entries,
            prefixes,
            origin: Instant::now(),
            shards,
        }
    }

    pub fn key_kind(&self) -> RateLimitKey {
        self.key_kind
    }

    pub fn key_label(&self) -> &'static str {
        self.key_kind.as_str()
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn prefixes(&self) -> &[String] {
        &self.prefixes
    }

    pub fn applies_to_path(&self, req_path: &str) -> bool {
        if self.prefixes.is_empty() {
            return true;
        }
        let collapsed = collapse_slashes(req_path);
        self.prefixes.iter().any(|prefix| {
            path_matches_prefix(req_path, prefix) || path_matches_prefix(&collapsed, prefix)
        })
    }

    /// Derive the rate-limit bucket key.
    /// For `tenant` / `tenant_route`, ONLY uses the verified tenant claim from `oidc_jwks`
    /// and falls back to client IP when unauthenticated. Never trusts client `X-Tenant-Id`.
    pub fn derive_key(
        &self,
        client_ip: &str,
        verified_tenant: Option<&str>,
        route_key: &str,
    ) -> String {
        let ip = if client_ip.is_empty() {
            "unknown"
        } else {
            client_ip
        };
        let raw = match self.key_kind {
            RateLimitKey::Ip => format!("ip:{ip}"),
            RateLimitKey::Tenant => match verified_tenant.filter(|t| !t.is_empty()) {
                Some(t) => format!("tenant:{t}"),
                None => format!("ip:{ip}"),
            },
            RateLimitKey::IpRoute => format!("ip:{ip}|route:{route_key}"),
            RateLimitKey::TenantRoute => match verified_tenant.filter(|t| !t.is_empty()) {
                Some(t) => format!("tenant:{t}|route:{route_key}"),
                None => format!("ip:{ip}|route:{route_key}"),
            },
        };
        if raw.len() > MAX_KEY_BYTES {
            // Hash oversized keys deterministically so unbounded tenant/route strings can't bloat RAM.
            let h = hash_str(&raw);
            format!("h:{h:016x}")
        } else {
            raw
        }
    }

    /// Check and consume one token for the request.
    /// Returns `None` if `req_path` does not match the configured `prefix` filter.
    pub fn check_request(
        &self,
        req_path: &str,
        client_ip: &str,
        verified_tenant: Option<&str>,
        route_key: &str,
    ) -> Option<RateLimitDecision> {
        if !self.applies_to_path(req_path) {
            return None;
        }
        let key = self.derive_key(client_ip, verified_tenant, route_key);
        let now_ms = self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
        Some(self.check_key_at(&key, now_ms))
    }

    /// Deterministic check helper for unit tests.
    pub fn check_key_at(&self, key: &str, now_ms: u64) -> RateLimitDecision {
        let idx = (hash_str(key) as usize) % self.shards.len();
        let mut shard = self.shards[idx]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        shard.check_and_consume(key, now_ms, self.rps_milli, self.burst_milli)
    }

    /// Total number of currently tracked buckets across all shards.
    pub fn tracked_entries(&self) -> usize {
        self.shards
            .iter()
            .map(|s| {
                s.lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .entries
                    .len()
            })
            .sum()
    }
}

fn hash_str(s: &str) -> u64 {
    // Fast deterministic non-allocating hash for shard routing and oversized key folding.
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_token_bucket_burst_exhaustion_and_refill() {
        let limiter = CompiledRateLimiter::compile(&RateLimitConfig {
            key: RateLimitKey::Ip,
            rps: 2.0,
            burst: 3,
            prefixes: vec!["/v1/".to_string()],
            max_entries: 100,
        });

        assert_eq!(
            limiter.check_key_at("ip:1.2.3.4", 0),
            RateLimitDecision::Allow
        );
        assert_eq!(
            limiter.check_key_at("ip:1.2.3.4", 0),
            RateLimitDecision::Allow
        );
        assert_eq!(
            limiter.check_key_at("ip:1.2.3.4", 0),
            RateLimitDecision::Allow
        );
        assert!(matches!(
            limiter.check_key_at("ip:1.2.3.4", 0),
            RateLimitDecision::Deny {
                retry_after_secs: 1
            }
        ));

        // After 500ms at 2 RPS, exactly 1 token is refilled.
        assert_eq!(
            limiter.check_key_at("ip:1.2.3.4", 500),
            RateLimitDecision::Allow
        );
        assert!(matches!(
            limiter.check_key_at("ip:1.2.3.4", 500),
            RateLimitDecision::Deny { .. }
        ));
    }

    #[test]
    fn test_max_entries_strictly_bounds_cardinality() {
        let limiter = CompiledRateLimiter::compile(&RateLimitConfig {
            key: RateLimitKey::Ip,
            rps: 10.0,
            burst: 10,
            prefixes: Vec::new(),
            max_entries: 25,
        });

        for i in 0..500 {
            let key = format!("ip:10.0.{}.{}", i / 256, i % 256);
            let _ = limiter.check_key_at(&key, i as u64);
        }

        assert!(
            limiter.tracked_entries() <= 25,
            "tracked_entries={} exceeded max_entries=25",
            limiter.tracked_entries()
        );
    }

    #[test]
    fn test_tenant_key_isolation_and_ip_fallback() {
        let limiter = CompiledRateLimiter::compile(&RateLimitConfig {
            key: RateLimitKey::TenantRoute,
            rps: 1.0,
            burst: 1,
            prefixes: vec!["/v1/".to_string()],
            max_entries: 100,
        });

        assert_eq!(
            limiter.derive_key("1.1.1.1", Some("tenant-a"), "/v1/*"),
            "tenant:tenant-a|route:/v1/*"
        );
        assert_eq!(
            limiter.derive_key("1.1.1.1", None, "/v1/*"),
            "ip:1.1.1.1|route:/v1/*"
        );
        assert!(limiter.applies_to_path("/v1/principal"));
        assert!(!limiter.applies_to_path("/healthz"));
    }
}
