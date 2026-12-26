# Changelog

All notable changes to **Fluxgate** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Application Git tags (for example `v0.2.1`) and the Helm chart version are maintained independently. The latest published chart on GHCR is **0.3.1** (`appVersion` `0.3.0`) and is not bound to the `v0.2.1` application/binary tag.

## [0.2.2] - Unreleased

### Added
- **Active upstream health checking and dynamic scheduling (`hybrid_proxy`)**:
  - Added `health_check { path, method, interval, timeout, unhealthy_threshold, healthy_threshold, expected_status, passive_fail_threshold, slow_start }` and `health_check off` at pool or upstream scope, backed by a single deduplicating `HybridHealthCheckService` supporting HTTP/HTTPS (with SNI), TCP, and UDS probes and zero task leaks across `ArcSwap` hot reloads.
  - Added `mode dynamic_weighted` (EWMA latency + in-flight load-adjusted weighting) and `mode p2c_ewma` (Power of Two Choices minimizing latency/in-flight cost), plus `sticky_key cookie(<Name>)`, `pool_name`, and `latency_target`.
  - Added passive circuit-breaker ejection (only for `connect_error`, `upstream_error`, and `429`/`5xx`, never `404`/`3xx`/`403` or header fallback) and linear `slow_start` recovery ramp.
  - Exposed `/status/upstreams` JSON on the metrics listener and Prometheus metrics: `fluxgate_upstream_health_status`, `fluxgate_upstream_health_probes_total`, `fluxgate_upstream_health_probe_latency_seconds`, `fluxgate_upstream_ewma_latency_seconds`, `fluxgate_upstream_effective_weight`, `fluxgate_upstream_in_flight`, and `fluxgate_hybrid_scheduling_total`.
  - Bumped Helm chart version to `0.3.2` and aligned default `image.repository` to `ghcr.io/shipyard-platform/fluxgate`.
- **API Gateway filters (Stage G1)**: declarative `surface_guard` (explicit `deny_prefix`
  list plus `preset core_v1` = `/v1/internal*`, `/v1/introspect*`) answering `403` and
  offline `oidc_jwks` (RS256/ES256 Bearer verification against an `ArcSwap`-cached JWKS with
  ETag conditional refresh, TTL expiry and rate-limited unknown-`kid` refresh) answering
  `401` + `WWW-Authenticate: Bearer`. Both return the Core API v1 Unified Error Envelope with
  `X-Request-Id` before any upstream is selected, work at site or `handle`/`handle_path`
  level, hot-reload via the router `ArcSwap`, never log bearer tokens, and
  `validate --strict-gitops --offline` performs no network I/O. New Prometheus counters:
  `fluxgate_surface_guard_denied_total`, `fluxgate_oidc_jwks_requests_total`,
  `fluxgate_oidc_jwks_refresh_total`. Example: `examples/conf.d/api-gateway-filters.example.conf`.
- **L4 SNI split on a shared public TCP port (typically 443)** via global `l4_split { ... }`.
  Peeks TLS ClientHello SNI without modifying bytes; REALITY `server_names` are
  byte-passthrough'd to a local Xray inbound; other SNIs are loopback-forwarded to
  the existing Pingora HTTPS listener (Way B), preserving HTTP/2, ACME/dynamic
  certs, 308 redirects, and `/split` XHTTP.
- Modules: `src/l4/{client_hello,router,listener,pipe,https_handoff}.rs`.
- Example drop-in: `examples/conf.d/l4-sni-split.example.conf`.
- Docs: `docs/l4-sni-split.md`, `docs/l4-sni-split.zh-CN.md`.
- Tests: ClientHello unit tests, config/routing tests, TCP peek integration test.

### Notes
- Swarm spillover / peer ingress / REALITY health probes are parsed but not active.
- `https_handoff in_process` is rejected until Pingora in-process handoff is viable.
- Without `l4_split`, behavior matches 0.2.1.

## [Unreleased]

Changes merged to `main` after `[0.2.1]`. This section is not a formal `v0.3.0` application release; `Cargo.toml` on `main` remains `0.2.1`.

### Added
- **Phase H1 `hybrid_proxy`, strict Vault KV boundary, and standalone Helm chart** (#9):
  - Added `https://` upstream target resolution with TLS SNI + ALPN `H2H1`, automatic `Host` rewrite, and `X-Forwarded-Host`.
  - Added `hybrid_proxy` proportional routing with lock-free round-robin and deterministic FNV-1a `sticky_key` bucketing (`header(...)`, `client_ip`, `path`), plus single-hop connection failover on safe methods to `role fallback`.
  - Enforced a strict Vault KV boundary: Vault KV is used only for sensitive credentials; routing rules and proportional weights stay in GitOps (`Fluxgatefile` / Helm `ConfigMap`). Weight changes are picked up by the existing 5-second file-hash watcher and applied via `ArcSwap` without a process restart. `{vault.*}` placeholders are rejected in `weight`.
  - Added a standalone Helm chart under `charts/fluxgate/` (chart version `0.3.0`, `appVersion` `0.3.0`) for an independent `HelmRelease` alongside `traefik-ingress`, including an opt-in `traefikExtension` (`TraefikService` failover and `IngressRoute`).
  - Added a multi-stage `Dockerfile` and extended CI to lint/render the chart and publish the container image plus OCI Helm chart to GHCR on `main`.

### Changed
- **CI multi-arch image assembly and ESO API default** (#10):
  - Added `Dockerfile.release` so multi-arch (`linux/amd64`, `linux/arm64`) images are assembled from native `build` artifacts instead of compiling under QEMU.
  - Defaulted `externalSecret.apiVersion` in the Helm chart to `external-secrets.io/v1`.

### Fixed
- **Helm chart 0.3.1 TraefikService healthCheck on ClusterIP services** (#11):
  - Traefik v3 KubernetesCRD rejects `spec.failover.service.healthCheck` on ClusterIP services. `healthCheck` is now gated behind `traefikExtension.healthCheck.enabled` and defaults to `false` (pod readiness already removes unready endpoints; Traefik still fails over on 502-504 / connection errors). Chart version bumped to `0.3.1` (`appVersion` remains `0.3.0`).

### Documentation
- Added the Fluxgate v0.3.0 Swarm Grouping Mode architecture plan and follow-on roadmap design docs: Vault KV DNS GTM and `conf.d/Swarm-Grouping-Mode.conf` drop-in (#6), ExternalDNS auto-registration (#7), and `admin.sock` runtime weight scheduling (#8), starting from #5.
- Planned Phase H2 (`daily_budget`, `fallback_on_status`, and related semantic fallback) and Phase H3 items described in those docs are **not** implemented or running on `main`.

## [0.2.1] - 2026-11-25

### Changed & Added
- **Low-Latency H2 / XHTTP Media Streaming & Configurability (`transport http {}`)**:
  - Raised default HTTP/2 cleartext (`h2c`) upstream flow-control and multiplexing parameters for voice/photo streaming: `h2_stream_window_size` (`4 MiB`), `h2_connection_window_size` (`16 MiB`), `h2_ping_interval_secs` (`15s`), and `max_h2_streams` (`256`).
  - Extended `TransportConfig` and the `transport http { ... }` DSL block to support explicit `h2_stream_window_size`, `h2_connection_window_size`, `h2_ping_interval` / `h2_ping_interval_secs`, `max_h2_streams`, `read_timeout` / `read_timeout_secs`, and `idle_timeout` / `idle_timeout_secs` (with `validate_config` bounds checking).
  - Configured Pingora downstream `H2Options` (`4 MiB` stream window, `16 MiB` connection window, `256` max concurrent streams) and `HttpServerOptions::h2_idle_timeout` (`3600s`).
  - Enabled `tcp_fast_open = true` and `TcpKeepalive` (`60s` idle, `15s` interval, `4` probes) on upstream peers and listening TCP/TLS sockets (`tcp_fastopen: Some(256)`).
  - Aligned downstream `Session` read/write/keepalive timeouts with route transport config, disabled buffering compression when `flush_immediately` (`flush_interval -1`) is active, and allowed safe pre-header retries for idempotent requests hitting stale reused/GOAWAY/`REFUSED_STREAM` upstream H2 connections while blocking unsafe retries on streaming uploads.

## [0.2.0] - 2026-11-22

### Added
- **Vault KV v2 Secret Sync (`vault {}`)**:
  - Global `vault` configuration block supporting `addr`, optional `namespace`, `ca_cert`, `auth approle|token`, and periodic `sync <alias> <kv/data/...> <interval>` declarations.
  - Supports AppRole (`VAULT_ROLE_ID`/`VAULT_SECRET_ID`), Token (`VAULT_TOKEN`), and systemd `LoadCredential` (`$CREDENTIALS_DIRECTORY`), with automatic lease renewal and KV v2 metadata version change detection.
  - Memory-protected `SecretStore` using `zeroize::Zeroizing<String>` and redacted `Debug`/`Display` formatting; preserves cached snapshots with exponential backoff when Vault is temporarily unreachable.
  - Inline `{vault.<alias>.<key>}` and `{env.<VAR>}` / `env(<VAR>)` configuration placeholder parsing and runtime injection.
- **GitOps Non-Sensitive Integration & Zero-Downtime Hot Reload**:
  - Lock-free `ArcSwap<CompiledRouter>` routing table replacement on `SIGHUP` or `fluxgate reload`, leaving existing long-lived streaming connections uninterrupted.
  - `fluxgate validate --strict-gitops` and `--offline` flags to catch accidental plaintext private keys or API tokens in GitOps-managed configurations.
  - `fluxgate reload` and `fluxgate doctor` CLI subcommands for operational reload and configuration/Vault/certificate health checks.
- **Ansible Pull Playbook & Systemd Integration**:
  - Enhanced `deploy/fluxgate.service` with `ExecReload=/usr/local/bin/fluxgate reload`, `EnvironmentFile=-/etc/fluxgate/fluxgate.env`, and `StateDirectory=fluxgate` (`0700`).
  - Added reference Ansible Pull convergence playbook and systemd units under `deploy/ansible-pull/` (`pull_fluxgate.yml`, `ansible-pull-fluxgate.service`, `ansible-pull-fluxgate.timer`) with architecture detection and mandatory `SHA256SUMS` verification.
- **ACME DNS-01 Automated TLS & Multi-Node Vault Certificate Sharing**:
  - Caddy-style block `tls { issuer acme { email ...; ca ... }; dns cloudflare|alidns ...; renew_before ...; storage vault ... }` alongside full backward compatibility with static `tls <cert> <key>`.
  - Dynamic SNI certificate lookup and zero-downtime hot swapping via Pingora `TlsAccept` callbacks (`DynamicCertStore`), supporting exact and wildcard hostnames.
  - Pure-Rust ACME v2 client (`instant-acme` + `rcgen` + `x509-parser`) with built-in **Cloudflare** and **AliDNS** (`HMAC-SHA1`) DNS-01 providers.
  - Multi-node certificate coordination via Vault KV v2 CAS optimistic locking (`renew_owner` / `renew_lock_until`) and `0700`/`0600` local fallback storage to prevent ACME rate-limit contention across edge nodes.
- **Prometheus Metrics & Multi-Arch Release Automation**:
  - Added `fluxgate_vault_sync_success`, `fluxgate_vault_last_sync_timestamp_seconds`, `fluxgate_vault_sync_version`, `fluxgate_config_reload_success`, `fluxgate_config_last_reload_timestamp_seconds`, `fluxgate_config_info`, `fluxgate_tls_cert_expiry_timestamp_seconds`, `fluxgate_tls_cert_days_remaining`, and `fluxgate_acme_renew_total`.
  - Updated GitHub Actions release workflow to publish `fluxgate`, `fluxgate-linux-amd64`, `fluxgate-linux-arm64`, and `SHA256SUMS` automatically on `v*` tags.

## [0.1.0] - 2026-11-20

### Added
- Initial release of **Fluxgate** built on Rust + Cloudflare Pingora (`0.9.1`).
- Caddyfile-compatible DSL lexer, parser, validator, and sorted `import` glob loader with cycle/depth checks.
- Dual-stack IPv4/IPv6 HTTP & HTTPS listeners with OpenSSL TLS (H2/H1.1 ALPN) and HTTP-to-HTTPS 308 auto-redirect.
- Native `h2c` over Unix Domain Sockets (`unix//...` with `versions h2c 2` and `unix+h2c//...` shorthand) with streaming zero-buffer forwarding (`flush_interval -1`).
- Downstream HTTP/2 cancellation (`RST_STREAM` / `Client closed H2`) log noise suppression mapped cleanly to HTTP 499.
- Built-in Prometheus `/metrics` endpoint and `/healthz` probe.
- CLI subcommands `validate`, `run`, `version`, and reference `deploy/fluxgate.service`.
