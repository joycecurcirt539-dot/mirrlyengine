#![cfg(feature = "bench-runner")]

use mirrlyengine::bench::{run_blocking, BenchConfig};
use mirrlyengine::config::STATS;
use std::sync::atomic::Ordering;
use tokio_util::sync::CancellationToken;

#[test]
fn isolated_benchmark_never_mutates_global_stats() {
    assert_eq!(STATS.connections_total.load(Ordering::Relaxed), 0);
    assert_eq!(STATS.socks5_connections_total.load(Ordering::Relaxed), 0);
    assert_eq!(STATS.mtproto_connections_total.load(Ordering::Relaxed), 0);
    assert_eq!(STATS.bytes_up.load(Ordering::Relaxed), 0);
    assert_eq!(STATS.bytes_down.load(Ordering::Relaxed), 0);

    let cfg = BenchConfig {
        mode: "ab_compare".to_string(),
        duration_secs: Some(1),
        concurrency: Some(2),
        worker_threads: Some(2),
        inject_rtt_ms: 0,
        include_micro: true,
        include_live_probe: false,
        live_probe_domain: None,
        device_label: Some("isolation-test".to_string()),
        device_offline_confirmed: false,
    };

    let report = run_blocking(cfg, CancellationToken::new(), None).expect("isolated bench");
    assert_eq!(report.schema_version, 3);
    assert!(report.summary.sustained_mbps > 0.0);
    assert!(report.summary.chat_rps > 0.0);

    assert_eq!(
        STATS.connections_total.load(Ordering::Relaxed),
        0,
        "global STATS.connections_total mutated"
    );
    assert_eq!(
        STATS.socks5_connections_total.load(Ordering::Relaxed),
        0,
        "global STATS.socks5_connections_total mutated"
    );
    assert_eq!(
        STATS.mtproto_connections_total.load(Ordering::Relaxed),
        0,
        "global STATS.mtproto_connections_total mutated"
    );
    assert_eq!(
        STATS.connections_ws.load(Ordering::Relaxed),
        0,
        "global STATS.connections_ws mutated"
    );
    assert_eq!(
        STATS.bytes_up.load(Ordering::Relaxed),
        0,
        "global STATS.bytes_up mutated"
    );
    assert_eq!(
        STATS.bytes_down.load(Ordering::Relaxed),
        0,
        "global STATS.bytes_down mutated"
    );
}
