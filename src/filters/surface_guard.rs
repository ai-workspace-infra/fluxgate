use crate::config::ast::SurfaceGuardConfig;
use crate::filters::{collapse_slashes, normalize_prefix, path_matches_prefix};

/// Built-in denied path prefixes for the `core_v1` preset.
pub const CORE_V1_DENY_PREFIXES: &[&str] = &["/v1/internal", "/v1/introspect"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceGuardDecision {
    pub matched_prefix: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledSurfaceGuard {
    deny_prefixes: Vec<String>,
}

impl CompiledSurfaceGuard {
    pub fn compile(cfg: &SurfaceGuardConfig) -> Self {
        let mut prefixes = Vec::new();
        if let Some(preset) = cfg.preset.as_deref() {
            for p in preset_deny_prefixes(preset) {
                let norm = normalize_prefix(p);
                if !norm.is_empty() && !prefixes.contains(&norm) {
                    prefixes.push(norm);
                }
            }
        }
        for raw in &cfg.deny_prefixes {
            let norm = normalize_prefix(raw);
            if !norm.is_empty() && !prefixes.contains(&norm) {
                prefixes.push(norm);
            }
        }
        Self {
            deny_prefixes: prefixes,
        }
    }

    pub fn deny_prefixes(&self) -> &[String] {
        &self.deny_prefixes
    }

    /// Evaluate `req_path` against configured denied prefixes.
    /// Returns `Some(SurfaceGuardDecision)` if blocked, or `None` if allowed.
    pub fn check_path(&self, req_path: &str) -> Option<SurfaceGuardDecision> {
        let collapsed = collapse_slashes(req_path);
        for prefix in &self.deny_prefixes {
            if path_matches_prefix(req_path, prefix) || path_matches_prefix(&collapsed, prefix) {
                return Some(SurfaceGuardDecision {
                    matched_prefix: prefix.clone(),
                    path: req_path.to_string(),
                });
            }
        }
        None
    }
}

pub fn preset_deny_prefixes(preset: &str) -> &'static [&'static str] {
    match preset {
        "core_v1" => CORE_V1_DENY_PREFIXES,
        _ => &[],
    }
}

pub fn is_supported_preset(preset: &str) -> bool {
    matches!(preset, "core_v1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_core_v1_preset_blocks_internal_and_introspect() {
        let guard = CompiledSurfaceGuard::compile(&SurfaceGuardConfig {
            preset: Some("core_v1".to_string()),
            deny_prefixes: Vec::new(),
        });
        assert!(guard.check_path("/v1/internal").is_some());
        assert!(guard.check_path("/v1/internal/").is_some());
        assert!(guard
            .check_path("/v1/internal/entitlements/grants")
            .is_some());
        assert!(guard.check_path("/v1//internal/grants").is_some());
        assert!(guard.check_path("/v1/introspect").is_some());
        assert!(guard.check_path("/v1/introspect/session").is_some());

        assert!(guard.check_path("/v1/principal").is_none());
        assert!(guard.check_path("/v1/internalized").is_none());
        assert!(guard.check_path("/healthz").is_none());
    }

    #[test]
    fn test_preset_merges_and_dedups_custom_prefixes() {
        let guard = CompiledSurfaceGuard::compile(&SurfaceGuardConfig {
            preset: Some("core_v1".to_string()),
            deny_prefixes: vec!["/v1/internal/".to_string(), "/v1/admin".to_string()],
        });
        assert_eq!(
            guard.deny_prefixes(),
            &["/v1/internal", "/v1/introspect", "/v1/admin"]
        );
        assert_eq!(
            guard
                .check_path("/v1/admin/users")
                .map(|d| d.matched_prefix),
            Some("/v1/admin".to_string())
        );
    }
}
