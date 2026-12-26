use arc_swap::ArcSwap;
use fluxgate::config::{
    load_config_with_options, HealthCheckMethod, HybridMode, StickyKeySpec, ValidateOptions,
};
use fluxgate::hybrid::{build_upstreams_status_json, HybridHealthCheckService};
use fluxgate::metrics::MetricsRegistry;
use fluxgate::proxy::CompiledRouter;
use fluxgate::vault::SecretStore;
use std::io::Write;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn load_str(cfg: &str, strict: bool) -> fluxgate::error::Result<fluxgate::config::FluxgateConfig> {
    let mut tmp = NamedTempFile::new().unwrap();
    tmp.write_all(cfg.as_bytes()).unwrap();
    load_config_with_options(
        tmp.path(),
        ValidateOptions {
            offline: true,
            strict_gitops: strict,
        },
    )
}

#[test]
fn test_parse_and_validate_dynamic_weighted_p2c_and_cookie_sticky() {
    let cfg_text = r#"
app.svc.plus {
    handle_path /a/* {
        hybrid_proxy {
            pool_name pool-a
            mode dynamic_weighted
            latency_target 150ms
            sticky_key cookie(xc_session)
            health_check {
                path /healthz
                method HEAD
                interval 30s
                timeout 2s
                unhealthy_threshold 3
                healthy_threshold 2
                expected_status 200 204
                passive_fail_threshold 4
                slow_start 20s
            }
            upstream primary_a http://127.0.0.1:9101 {
                weight 80
            }
            upstream fallback_b http://127.0.0.1:9102 {
                weight 0
                role fallback
                health_check off
            }
        }
    }
    handle_path /b/* {
        hybrid_proxy {
            mode p2c_ewma
            upstream p1 http://127.0.0.1:9201 {
                weight 50
            }
            upstream p2 http://127.0.0.1:9202 {
                weight 50
            }
        }
    }
}
"#;
    let cfg = load_str(cfg_text, true).expect("valid config should pass --strict-gitops");
    let router = CompiledRouter::compile(&cfg);
    let pools = router.hybrid_pools();
    assert_eq!(pools.len(), 2);

    let p0 = &pools[0];
    assert_eq!(p0.pool_id, "pool-a");
    assert_eq!(p0.mode, HybridMode::DynamicWeighted);
    assert_eq!(p0.latency_target_ms, 150);
    assert_eq!(
        p0.sticky_key,
        Some(StickyKeySpec::Cookie("xc_session".to_string()))
    );

    let hc_a = p0.upstreams[0]
        .health_check
        .as_ref()
        .expect("primary_a inherits pool hc");
    assert!(hc_a.enabled);
    assert_eq!(hc_a.path.as_deref(), Some("/healthz"));
    assert_eq!(hc_a.method, HealthCheckMethod::Head);
    assert_eq!(hc_a.interval_ms, 30_000);
    assert_eq!(hc_a.timeout_ms, 2_000);
    assert_eq!(hc_a.unhealthy_threshold, 3);
    assert_eq!(hc_a.healthy_threshold, 2);
    assert_eq!(hc_a.expected_status, vec![200, 204]);
    assert_eq!(hc_a.passive_fail_threshold, 4);
    assert_eq!(hc_a.slow_start_ms, 20_000);
    assert!(
        p0.upstreams[1].health_check.is_none(),
        "fallback_b disabled hc"
    );

    let p1 = &pools[1];
    assert_eq!(p1.pool_id, "app.svc.plus:/b");
    assert_eq!(p1.mode, HybridMode::P2cEwma);
}

#[test]
fn test_rejects_invalid_health_check_configs() {
    let cases = [
        // interval < 1s
        r#"
a.svc.plus {
    hybrid_proxy {
        health_check {
            interval 500ms
            timeout 200ms
        }
        upstream u http://127.0.0.1:8080 { weight 100 }
    }
}
"#,
        // timeout > interval
        r#"
a.svc.plus {
    hybrid_proxy {
        health_check {
            interval 2s
            timeout 3s
        }
        upstream u http://127.0.0.1:8080 { weight 100 }
    }
}
"#,
        // unhealthy_threshold 0
        r#"
a.svc.plus {
    hybrid_proxy {
        health_check {
            unhealthy_threshold 0
        }
        upstream u http://127.0.0.1:8080 { weight 100 }
    }
}
"#,
        // path without leading slash
        r#"
a.svc.plus {
    hybrid_proxy {
        health_check {
            path healthz
        }
        upstream u http://127.0.0.1:8080 { weight 100 }
    }
}
"#,
        // invalid expected_status
        r#"
a.svc.plus {
    hybrid_proxy {
        health_check {
            expected_status 999
        }
        upstream u http://127.0.0.1:8080 { weight 100 }
    }
}
"#,
        // empty cookie name
        r#"
a.svc.plus {
    hybrid_proxy {
        sticky_key cookie()
        upstream u http://127.0.0.1:8080 { weight 100 }
    }
}
"#,
    ];

    for (idx, bad) in cases.iter().enumerate() {
        assert!(
            load_str(bad, true).is_err(),
            "case {idx} should fail validation:\n{bad}"
        );
    }
}

async fn spawn_mock_http_server(
    status: Arc<AtomicU16>,
    hits: Arc<AtomicU64>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let status = status.clone();
            let hits = hits.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                hits.fetch_add(1, Ordering::AcqRel);
                let code = status.load(Ordering::Acquire);
                let reason = if code == 200 {
                    "OK"
                } else {
                    "Service Unavailable"
                };
                let resp = format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn test_live_active_probes_eject_recover_and_deduplicate() {
    let status_a = Arc::new(AtomicU16::new(200));
    let hits_a = Arc::new(AtomicU64::new(0));
    let (addr_a, h_a) = spawn_mock_http_server(status_a.clone(), hits_a.clone()).await;

    let status_b = Arc::new(AtomicU16::new(200));
    let hits_b = Arc::new(AtomicU64::new(0));
    let (addr_b, h_b) = spawn_mock_http_server(status_b.clone(), hits_b.clone()).await;

    // Pool 1 uses A (weight 50) + B (weight 50); Pool 2 ALSO references B with identical probe
    // signature to verify cross-site/route probe deduplication.
    let cfg_text = format!(
        r#"
site1.svc.plus {{
    hybrid_proxy {{
        pool_name main-pool
        mode dynamic_weighted
        latency_target 200ms
        health_check {{
            path /healthz
            method GET
            interval 5s
            timeout 1s
            unhealthy_threshold 2
            healthy_threshold 2
            expected_status 200
            slow_start 10s
        }}
        upstream up_a http://{addr_a} {{
            weight 50
        }}
        upstream up_b http://{addr_b} {{
            weight 50
        }}
    }}
}}
site2.svc.plus {{
    hybrid_proxy {{
        pool_name second-pool
        mode weighted_failover
        health_check {{
            path /healthz
            method GET
            interval 5s
            timeout 1s
            unhealthy_threshold 2
            healthy_threshold 2
            expected_status 200
            slow_start 10s
        }}
        upstream shared_b http://{addr_b} {{
            weight 100
        }}
    }}
}}
"#
    );

    let cfg = load_str(&cfg_text, true).unwrap();
    let router = Arc::new(ArcSwap::from_pointee(CompiledRouter::compile(&cfg)));
    let metrics = Arc::new(MetricsRegistry::new());
    let hc_svc = HybridHealthCheckService::new(
        router.clone(),
        Arc::new(SecretStore::new()),
        Some(metrics.clone()),
    );

    let collect_all_targets = || {
        let snap = router.load();
        let mut out = Vec::new();
        for pool in snap.hybrid_pools() {
            for up in &pool.upstreams {
                out.push((pool.pool_id.clone(), up.clone()));
            }
        }
        out
    };

    // Initial probe round: 3 upstream entries, only 2 unique signatures (A and B) -> B hit ONCE.
    hc_svc.probe_once(collect_all_targets()).await;
    assert_eq!(hits_a.load(Ordering::Acquire), 1);
    assert_eq!(
        hits_b.load(Ordering::Acquire),
        1,
        "B probe must be deduplicated across pools"
    );

    // Flip B to 503 and probe twice -> both up_b and shared_b transition to unhealthy
    status_b.store(503, Ordering::Release);
    hc_svc.probe_once(collect_all_targets()).await;
    assert!(router.load().hybrid_pools()[0].upstreams[1].is_healthy());
    hc_svc.probe_once(collect_all_targets()).await;
    assert!(!router.load().hybrid_pools()[0].upstreams[1].is_healthy());
    assert!(!router.load().hybrid_pools()[1].upstreams[0].is_healthy());
    assert_eq!(
        hits_b.load(Ordering::Acquire),
        3,
        "dedup must hold across rounds"
    );

    // While B is unhealthy, main-pool must send 100% of selections to up_a
    {
        let snap = router.load();
        let main_pool = &snap.hybrid_pools()[0];
        for _ in 0..20 {
            assert_eq!(main_pool.select(None).unwrap().primary.name, "up_a");
        }
    }

    // Flip B back to 200 and probe twice -> recovers to healthy
    status_b.store(200, Ordering::Release);
    hc_svc.probe_once(collect_all_targets()).await;
    assert!(!router.load().hybrid_pools()[0].upstreams[1].is_healthy());
    hc_svc.probe_once(collect_all_targets()).await;
    assert!(router.load().hybrid_pools()[0].upstreams[1].is_healthy());
    assert!(router.load().hybrid_pools()[1].upstreams[0].is_healthy());

    // Verify /status/upstreams JSON shape
    let json = build_upstreams_status_json(&router.load());
    let pools_arr = json["pools"].as_array().unwrap();
    assert_eq!(pools_arr.len(), 2);
    assert_eq!(pools_arr[0]["pool_id"], "main-pool");
    assert_eq!(pools_arr[0]["mode"], "dynamic_weighted");
    assert_eq!(pools_arr[0]["upstreams"][0]["healthy"], true);
    assert_eq!(pools_arr[0]["upstreams"][1]["probes_ok"], 3);
    assert_eq!(pools_arr[0]["upstreams"][1]["probes_fail"], 2);

    // Verify Prometheus metrics rendering
    metrics.update_upstream_runtime_metrics("main-pool", "up_b", true, 0.002, 50, 0);
    let prom = metrics.render_prometheus();
    assert!(prom.contains("fluxgate_upstream_health_probes_total{pool=\"main-pool\",upstream=\"up_b\",result=\"ok\"} 3"));
    assert!(prom.contains("fluxgate_upstream_health_probes_total{pool=\"main-pool\",upstream=\"up_b\",result=\"fail\"} 2"));
    assert!(
        prom.contains("fluxgate_upstream_health_status{pool=\"main-pool\",upstream=\"up_b\"} 1")
    );
    assert!(prom
        .contains("fluxgate_upstream_effective_weight{pool=\"main-pool\",upstream=\"up_b\"} 50"));

    h_a.abort();
    h_b.abort();
}
