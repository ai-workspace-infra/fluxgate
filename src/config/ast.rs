use std::fmt;
use std::path::PathBuf;

pub const LETSENCRYPT_PROD_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETSENCRYPT_STAGING_DIRECTORY: &str =
    "https://acme-staging-v02.api.letsencrypt.org/directory";
pub const DEFAULT_ACME_STORAGE_DIR: &str = "/var/lib/fluxgate/certs";

#[derive(Debug, Clone, PartialEq)]
pub struct FluxgateConfig {
    pub global: GlobalConfig,
    pub sites: Vec<SiteConfig>,
}

#[derive(Clone, PartialEq)]
pub struct GlobalConfig {
    pub grace_period_secs: u64,
    pub log_level: String,
    pub http_port: u16,
    pub https_port: u16,
    pub metrics_addr: Option<String>,
    pub vault: Option<VaultConfig>,
    /// Optional L4 SNI split on a shared public TCP port (typically 443).
    /// When set, FluxGate peeks ClientHello SNI and either byte-passthroughs
    /// to a local REALITY inbound or hands the connection to HTTPS termination.
    pub l4: Option<L4Config>,
}

impl fmt::Debug for GlobalConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut fields = f.debug_struct("GlobalConfig");
        fields
            .field("grace_period_secs", &self.grace_period_secs)
            .field("log_level", &self.log_level)
            .field("http_port", &self.http_port)
            .field("https_port", &self.https_port)
            .field("metrics_addr", &self.metrics_addr)
            .field("vault", &self.vault);
        // The config fingerprint hashes this output. Keep legacy configs stable.
        if self.l4.is_some() {
            fields.field("l4", &self.l4);
        }
        fields.finish()
    }
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            grace_period_secs: 15,
            log_level: "INFO".to_string(),
            http_port: 80,
            https_port: 443,
            metrics_addr: None,
            vault: None,
            l4: None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum SecretRef {
    Literal(String),
    Vault { alias: String, key: String },
    Env(String),
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretRef::Literal(_) => f.write_str("SecretRef::Literal([REDACTED])"),
            SecretRef::Vault { alias, key } => f
                .debug_struct("SecretRef::Vault")
                .field("alias", alias)
                .field("key", key)
                .finish(),
            SecretRef::Env(var) => f.debug_tuple("SecretRef::Env").field(var).finish(),
        }
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretRef::Literal(_) => f.write_str("[REDACTED]"),
            SecretRef::Vault { alias, key } => write!(f, "{{vault.{}.{}}}", alias, key),
            SecretRef::Env(var) => write!(f, "env({})", var),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultAuthMode {
    Token,
    AppRole,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSyncSpec {
    pub alias: String,
    pub kv_path: String,
    pub interval_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultConfig {
    pub addr: SecretRef,
    pub namespace: Option<SecretRef>,
    pub auth: VaultAuthMode,
    pub ca_cert: Option<PathBuf>,
    pub syncs: Vec<VaultSyncSpec>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SiteConfig {
    pub hosts: Vec<String>,
    pub tls: Option<TlsConfig>,
    pub matchers: Vec<NamedMatcher>,
    pub directives: Vec<Directive>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TlsConfig {
    Static {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
    Acme(AcmeTlsConfig),
}

#[derive(Debug, Clone, PartialEq)]
pub struct AcmeTlsConfig {
    pub email: String,
    pub ca_url: String,
    pub dns_provider: DnsProviderConfig,
    pub renew_before_days: u64,
    pub storage_dir: PathBuf,
    pub vault_storage_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsProviderConfig {
    Cloudflare {
        api_token: SecretRef,
    },
    AliDns {
        access_key_id: SecretRef,
        access_key_secret: SecretRef,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderMatcher {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieMatcher {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct NamedMatcher {
    pub name: String,
    pub paths: Vec<String>,
    pub headers: Vec<HeaderMatcher>,
    pub cookies: Vec<CookieMatcher>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Directive {
    HandlePath {
        prefix: String,
        directives: Vec<Directive>,
    },
    Handle {
        matcher: Option<String>,
        directives: Vec<Directive>,
    },
    Rewrite {
        matcher: Option<String>,
        target: String,
    },
    UriQueryRemove {
        param: String,
    },
    ReverseProxy(ReverseProxyConfig),
    HybridProxy(HybridProxyConfig),
    Respond(RespondConfig),
    SurfaceGuard(SurfaceGuardConfig),
    OidcJwks(OidcJwksConfig),
    RateLimit(RateLimitConfig),
    ErrorEnvelope(ErrorEnvelopeConfig),
    OtelTrace(OtelTraceConfig),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RateLimitKey {
    #[default]
    Ip,
    Tenant,
    IpRoute,
    TenantRoute,
}

impl RateLimitKey {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Tenant => "tenant",
            Self::IpRoute => "ip_route",
            Self::TenantRoute => "tenant_route",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RateLimitConfig {
    pub key: RateLimitKey,
    pub rps: f64,
    pub burst: u64,
    pub prefixes: Vec<String>,
    pub max_entries: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            key: RateLimitKey::Ip,
            rps: 0.0,
            burst: 0,
            prefixes: Vec::new(),
            max_entries: 10_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorEnvelopeConfig {
    pub enabled: bool,
    pub format: String,
    pub statuses: Vec<u16>,
}

impl Default for ErrorEnvelopeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            format: "core_v1".to_string(),
            statuses: vec![429, 502, 503, 504],
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct OtelTraceConfig {
    pub enabled: bool,
    pub sample_ratio: f64,
    pub exclude_prefixes: Vec<String>,
}

impl Default for OtelTraceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            sample_ratio: 1.0,
            exclude_prefixes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SurfaceGuardConfig {
    pub preset: Option<String>,
    pub deny_prefixes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcJwksConfig {
    pub jwks_url: String,
    pub issuer: String,
    pub audiences: Vec<String>,
    pub cache_ttl_secs: u64,
    pub clock_skew_secs: u64,
    pub include_prefixes: Vec<String>,
    pub exclude_prefixes: Vec<String>,
}

impl Default for OidcJwksConfig {
    fn default() -> Self {
        Self {
            jwks_url: String::new(),
            issuer: String::new(),
            audiences: Vec::new(),
            cache_ttl_secs: 300,
            clock_skew_secs: 30,
            include_prefixes: Vec::new(),
            exclude_prefixes: Vec::new(),
        }
    }
}

pub const DEFAULT_H2_STREAM_WINDOW_SIZE: u32 = 4 * 1024 * 1024;
pub const DEFAULT_H2_CONNECTION_WINDOW_SIZE: u32 = 16 * 1024 * 1024;
pub const DEFAULT_H2_PING_INTERVAL_SECS: u64 = 15;
pub const DEFAULT_MAX_H2_STREAMS: usize = 256;
pub const DEFAULT_READ_TIMEOUT_SECS: u64 = 3600;
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 3600;
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 5000;

#[derive(Debug, Clone, PartialEq)]
pub struct ReverseProxyConfig {
    pub upstream: UpstreamTarget,
    pub flush_interval: i32,
    pub transport: TransportConfig,
    pub rewrite_host: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum UpstreamTarget {
    Tcp(String),
    Uds(PathBuf),
    Https {
        addr: String,
        sni: String,
        rewrite_host: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HybridMode {
    #[default]
    WeightedFailover,
    DynamicWeighted,
    P2cEwma,
}

impl HybridMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WeightedFailover => "weighted_failover",
            Self::DynamicWeighted => "dynamic_weighted",
            Self::P2cEwma => "p2c_ewma",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StickyKeySpec {
    Header(String),
    Cookie(String),
    ClientIp,
    Path,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HealthCheckMethod {
    #[default]
    Get,
    Head,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridHealthCheckConfig {
    pub enabled: bool,
    pub path: Option<String>,
    pub method: HealthCheckMethod,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub unhealthy_threshold: u32,
    pub healthy_threshold: u32,
    pub expected_status: Vec<u16>,
    pub passive_fail_threshold: u32,
    pub slow_start_ms: u64,
}

impl Default for HybridHealthCheckConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: None,
            method: HealthCheckMethod::Get,
            interval_ms: 10_000,
            timeout_ms: 2_000,
            unhealthy_threshold: 3,
            healthy_threshold: 2,
            expected_status: Vec::new(),
            passive_fail_threshold: 0,
            slow_start_ms: 0,
        }
    }
}

impl HybridHealthCheckConfig {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HybridUpstreamRole {
    #[default]
    Primary,
    Fallback,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HybridUpstreamConfig {
    pub name: String,
    pub target: UpstreamTarget,
    pub weight: u32,
    pub role: HybridUpstreamRole,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
    pub daily_budget: Option<u64>,
    pub fallback_on_status: Vec<u16>,
    pub fallback_on_headers: Vec<(String, String)>,
    pub headers_up: Vec<(String, SecretRef)>,
    pub flush_interval: i32,
    pub transport: TransportConfig,
    pub rewrite_host: Option<String>,
    pub health_check: Option<HybridHealthCheckConfig>,
}

pub const DEFAULT_HYBRID_LATENCY_TARGET_MS: u64 = 200;

#[derive(Debug, Clone, PartialEq)]
pub struct HybridProxyConfig {
    pub pool_name: Option<String>,
    pub mode: HybridMode,
    pub sticky_key: Option<StickyKeySpec>,
    pub retry_safe_methods: Vec<String>,
    pub latency_target_ms: u64,
    pub health_check: Option<HybridHealthCheckConfig>,
    pub upstreams: Vec<HybridUpstreamConfig>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TransportConfig {
    pub versions: Vec<String>, // e.g. ["h2c", "2"] or ["1.1"]
    pub h2c: bool,
    pub h2_stream_window_size: u32,
    pub h2_connection_window_size: u32,
    pub h2_ping_interval_secs: u64,
    pub max_h2_streams: usize,
    pub read_timeout_secs: u64,
    pub idle_timeout_secs: u64,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            versions: vec!["1.1".to_string()],
            h2c: false,
            h2_stream_window_size: DEFAULT_H2_STREAM_WINDOW_SIZE,
            h2_connection_window_size: DEFAULT_H2_CONNECTION_WINDOW_SIZE,
            h2_ping_interval_secs: DEFAULT_H2_PING_INTERVAL_SECS,
            max_h2_streams: DEFAULT_MAX_H2_STREAMS,
            read_timeout_secs: DEFAULT_READ_TIMEOUT_SECS,
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RespondConfig {
    pub body: String,
    pub status: u16,
}

// --- L4 SNI split (shared 443 passthrough) ---------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum L4HttpsHandoff {
    /// Forward the raw TCP stream to a loopback HTTPS listener (Pingora).
    #[default]
    Loopback,
    /// Reserved: in-process TLS termination via Pingora callbacks.
    /// Not implemented in this release; rejected at validate time.
    InProcess,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum L4DefaultAction {
    #[default]
    Https,
    Reality(String),
    Close,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum L4NonTlsAction {
    #[default]
    Close,
    Https,
}

#[derive(Debug, Clone, PartialEq)]
pub struct L4HealthConfig {
    pub tcp_interval_secs: u64,
    pub tcp_timeout_secs: u64,
    pub xray_probe_socks5: Option<String>,
    pub xray_probe_url: Option<String>,
    pub xray_probe_interval_secs: u64,
    pub xray_probe_timeout_secs: u64,
    pub fail_threshold: u32,
}

impl Default for L4HealthConfig {
    fn default() -> Self {
        Self {
            tcp_interval_secs: 10,
            tcp_timeout_secs: 3,
            xray_probe_socks5: None,
            xray_probe_url: None,
            xray_probe_interval_secs: 30,
            xray_probe_timeout_secs: 5,
            fail_threshold: 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct L4SwarmIngressConfig {
    pub listen: String,
    pub allow_peers: Vec<String>,
    pub proxy_protocol: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct L4SwarmSpilloverConfig {
    pub enabled: bool,
    pub peer_port: u16,
    pub retry_other_peer: u32,
}

impl Default for L4SwarmSpilloverConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            peer_port: 9443,
            retry_other_peer: 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct L4SniPassthroughRule {
    pub name: String,
    pub server_names: Vec<String>,
    pub local: String,
    pub connect_timeout_secs: u64,
    pub idle_timeout_secs: u64,
    pub health: Option<L4HealthConfig>,
    pub swarm_ingress: Option<L4SwarmIngressConfig>,
    pub swarm_spillover: Option<L4SwarmSpilloverConfig>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct L4Config {
    /// Public listen address for the L4 accept loop, e.g. ":443" or "0.0.0.0:443".
    pub listen: String,
    pub hello_timeout_secs: u64,
    pub max_client_hello: usize,
    pub https_handoff: L4HttpsHandoff,
    /// Loopback address where Pingora HTTPS listens when handoff is Loopback.
    pub https_loopback: String,
    pub https_connect_timeout_secs: u64,
    pub https_idle_timeout_secs: u64,
    pub default_action: L4DefaultAction,
    pub non_tls: L4NonTlsAction,
    pub max_connections: u32,
    pub rules: Vec<L4SniPassthroughRule>,
}

impl Default for L4Config {
    fn default() -> Self {
        Self {
            listen: ":443".to_string(),
            hello_timeout_secs: 3,
            max_client_hello: 16 * 1024,
            https_handoff: L4HttpsHandoff::Loopback,
            https_loopback: "127.0.0.1:8444".to_string(),
            https_connect_timeout_secs: 2,
            https_idle_timeout_secs: 3600,
            default_action: L4DefaultAction::Https,
            non_tls: L4NonTlsAction::Close,
            max_connections: 20000,
            rules: Vec::new(),
        }
    }
}
