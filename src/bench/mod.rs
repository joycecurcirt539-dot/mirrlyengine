pub mod metrics;
pub mod mock_upstream;
pub mod scenarios;
pub mod tls_cert;

use crate::bench::metrics::{process_rss_bytes, EngineCpuTracker};
use crate::bench::mock_upstream::build_io_runtime;
use crate::bench::scenarios::{
    build_ab_comparison, compute_dial_budget_concurrency, run_chaos_recovery_scenario,
    run_chat_burst_scenario, run_cold_start_stampede, run_dirty_cellular_scenario,
    run_generation_churn_scenario, run_idle_wakeup_scenario, run_live_probes,
    run_media_flood_scenario, run_micro_suite, run_mixed_stampede_scenario,
    run_offline_battery_scenario, run_tspu_torture_scenario, IsolatedPipelineSpec, ProgressSink,
};
use crate::bench::tls_cert::IsolatedTlsMaterial;
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BenchConfig {
    /// "quick" | "ab_compare" | "energy_soak" | "gauntlet" | "offline_battery" | "full"
    pub mode: String,
    pub duration_secs: Option<u64>,
    pub concurrency: Option<usize>,
    pub worker_threads: Option<usize>,
    pub inject_rtt_ms: u64,
    pub include_micro: bool,
    pub include_live_probe: bool,
    pub live_probe_domain: Option<String>,
    pub device_label: Option<String>,
    #[serde(default)]
    pub device_offline_confirmed: bool,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            mode: "quick".to_string(),
            duration_secs: None,
            concurrency: None,
            worker_threads: None,
            inject_rtt_ms: 4,
            include_micro: true,
            include_live_probe: false,
            live_probe_domain: None,
            device_label: None,
            device_offline_confirmed: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformInfo {
    pub os: String,
    pub arch: String,
    pub cpu_cores: usize,
    pub worker_threads: usize,
    pub is_android: bool,
    pub device_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TimePoint {
    pub t_ms: u64,
    pub mbps: f64,
    pub rps: f64,
    pub cpu_pct: f64,
    pub rss_mb: f64,
    pub p99_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MicroBenchResult {
    pub name: String,
    pub category: String,
    pub iters: u64,
    pub ns_per_op: f64,
    pub p50_ns: f64,
    pub p99_ns: f64,
    pub throughput_mbps: f64,
    pub ops_per_sec: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioResult {
    pub id: String,
    pub label: String,
    pub transport: String,
    pub uplink: String,
    pub tls_enabled: bool,
    pub padding_enabled: bool,
    pub split_enabled: bool,
    pub optimistic: bool,
    pub duration_ms: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub throughput_mbps: f64,
    pub rps: f64,
    pub latency_p50_ms: f64,
    pub latency_p95_ms: f64,
    pub latency_p99_ms: f64,
    pub latency_p999_ms: f64,
    pub latency_max_ms: f64,
    pub engine_cpu_ms: f64,
    pub engine_cpu_pct: f64,
    pub cpu_ms_per_mb: f64,
    pub wakeups: u64,
    pub errors: u64,
    pub recovery_ttr_ms: Option<f64>,
    pub pool_hits: u64,
    pub pool_misses: u64,
    pub rss_mb: f64,
    #[serde(default)]
    pub rss_delta_mb: f64,
    #[serde(default)]
    pub active_tasks_leaked: u64,
    #[serde(default)]
    pub wakeup_rate_per_sec: f64,
    pub timeseries: Vec<TimePoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbComparison {
    pub title: String,
    pub baseline_id: String,
    pub variant_id: String,
    pub speed_delta_pct: f64,
    pub p99_delta_pct: f64,
    pub cpu_per_mb_delta_pct: f64,
    pub verdict: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveProbeSnapshot {
    pub mode: i32,
    pub domain: String,
    pub alive: bool,
    pub rtt_ms: i64,
    pub colo: String,
    pub stage: String,
    pub failure: String,
    #[serde(default)]
    pub sample_count: usize,
    #[serde(default)]
    pub success_count: usize,
    #[serde(default)]
    pub min_rtt_ms: i64,
    #[serde(default)]
    pub max_rtt_ms: i64,
    #[serde(default)]
    pub jitter_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeakSpotDiagnostic {
    pub id: String,
    /// "pass" | "warn" | "fail"
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub metric_value: f64,
    pub threshold: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BenchSummary {
    pub score: u32,
    pub peak_mbps: f64,
    pub sustained_mbps: f64,
    pub chat_rps: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub avg_engine_cpu_pct: f64,
    pub cpu_ms_per_mb: f64,
    pub cpu_ms_per_1k_rpc: f64,
    pub peak_rss_mb: f64,
    pub recovery_ttr_ms: f64,
    pub pool_hit_ratio: f64,
    pub throttling_ratio: f64,
    pub total_errors: u64,
    pub total_wakeups: u64,
    #[serde(default)]
    pub offline_wakeups_per_sec: f64,
    #[serde(default)]
    pub chat_starvation_ratio: f64,
    #[serde(default)]
    pub max_rss_delta_mb: f64,
    #[serde(default)]
    pub zombie_sockets_total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub schema_version: u32,
    pub engine_version: String,
    pub platform: PlatformInfo,
    pub config: BenchConfig,
    pub started_at_unix_ms: u64,
    pub total_duration_ms: u64,
    pub summary: BenchSummary,
    pub micro_results: Vec<MicroBenchResult>,
    pub scenarios: Vec<ScenarioResult>,
    pub ab_comparisons: Vec<AbComparison>,
    pub live_probes: Vec<LiveProbeSnapshot>,
    #[serde(default)]
    pub diagnostics: Vec<WeakSpotDiagnostic>,
    #[serde(default)]
    pub hardware_offline_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchStatus {
    pub state: String,
    pub run_id: u64,
    pub mode: String,
    pub phase: String,
    pub phase_index: usize,
    pub phase_total: usize,
    pub progress_percent: f64,
    pub elapsed_ms: u64,
    pub live_throughput_mbps: f64,
    pub live_rps: f64,
    pub live_p50_ms: f64,
    pub live_p99_ms: f64,
    pub live_engine_cpu_pct: f64,
    pub live_rss_mb: f64,
    pub error: Option<String>,
    pub report: Option<BenchReport>,
}

impl Default for BenchStatus {
    fn default() -> Self {
        Self {
            state: "idle".to_string(),
            run_id: 0,
            mode: "quick".to_string(),
            phase: "idle".to_string(),
            phase_index: 0,
            phase_total: 0,
            progress_percent: 0.0,
            elapsed_ms: 0,
            live_throughput_mbps: 0.0,
            live_rps: 0.0,
            live_p50_ms: 0.0,
            live_p99_ms: 0.0,
            live_engine_cpu_pct: 0.0,
            live_rss_mb: 0.0,
            error: None,
            report: None,
        }
    }
}

struct ActiveBenchControl {
    run_id: u64,
    cancel: CancellationToken,
}

static BENCH_STATUS: Lazy<Mutex<BenchStatus>> = Lazy::new(|| Mutex::new(BenchStatus::default()));
static ACTIVE_CONTROL: Lazy<Mutex<Option<ActiveBenchControl>>> = Lazy::new(|| Mutex::new(None));
static NEXT_RUN_ID: AtomicU64 = AtomicU64::new(1);

pub fn get_status_snapshot() -> BenchStatus {
    BENCH_STATUS.lock().clone()
}

pub fn get_status_json() -> String {
    serde_json::to_string(&get_status_snapshot()).unwrap_or_else(|_| "{}".to_string())
}

pub fn stop_benchmark() -> i32 {
    let mut ctrl = ACTIVE_CONTROL.lock();
    if let Some(active) = ctrl.take() {
        active.cancel.cancel();
        let mut st = BENCH_STATUS.lock();
        if st.run_id == active.run_id && st.state == "running" {
            st.state = "cancelled".to_string();
        }
        return 0;
    }
    0
}

pub fn start_benchmark_from_json(config_json: &str) -> i32 {
    let cfg: BenchConfig = if config_json.trim().is_empty() {
        BenchConfig::default()
    } else {
        match serde_json::from_str(config_json) {
            Ok(c) => c,
            Err(e) => {
                let mut st = BENCH_STATUS.lock();
                st.state = "error".to_string();
                st.error = Some(format!("invalid bench config: {e}"));
                return -1;
            }
        }
    };

    // Cancel any existing run before launching a new one
    stop_benchmark();

    let run_id = NEXT_RUN_ID.fetch_add(1, Ordering::Relaxed);
    let cancel = CancellationToken::new();
    {
        let mut ctrl = ACTIVE_CONTROL.lock();
        *ctrl = Some(ActiveBenchControl {
            run_id,
            cancel: cancel.clone(),
        });
    }
    {
        let mut st = BENCH_STATUS.lock();
        *st = BenchStatus {
            state: "running".to_string(),
            run_id,
            mode: cfg.mode.clone(),
            phase: "initializing".to_string(),
            phase_index: 0,
            phase_total: 1,
            progress_percent: 0.0,
            elapsed_ms: 0,
            live_throughput_mbps: 0.0,
            live_rps: 0.0,
            live_p50_ms: 0.0,
            live_p99_ms: 0.0,
            live_engine_cpu_pct: 0.0,
            live_rss_mb: process_rss_bytes() as f64 / (1024.0 * 1024.0),
            error: None,
            report: None,
        };
    }

    let started = Instant::now();
    std::thread::Builder::new()
        .name("mirrly-bench-ctrl".to_string())
        .spawn(move || {
            let sink: ProgressSink = Arc::new(
                move |phase, idx, total, pct, mbps, rps, p50, p99, cpu_pct| {
                    let mut st = BENCH_STATUS.lock();
                    if st.run_id != run_id || st.state != "running" {
                        return;
                    }
                    st.phase = phase.to_string();
                    st.phase_index = idx;
                    st.phase_total = total;
                    st.progress_percent = pct.clamp(0.0, 99.5);
                    st.elapsed_ms = started.elapsed().as_millis() as u64;
                    st.live_throughput_mbps = mbps;
                    st.live_rps = rps;
                    st.live_p50_ms = p50;
                    st.live_p99_ms = p99;
                    st.live_engine_cpu_pct = cpu_pct;
                    st.live_rss_mb = process_rss_bytes() as f64 / (1024.0 * 1024.0);
                },
            );

            let res = run_blocking(cfg, cancel.clone(), Some(sink));
            {
                let mut ctrl = ACTIVE_CONTROL.lock();
                if ctrl.as_ref().is_some_and(|a| a.run_id == run_id) {
                    *ctrl = None;
                }
            }
            let mut st = BENCH_STATUS.lock();
            if st.run_id != run_id {
                return;
            }
            match res {
                Ok(report) => {
                    st.state = if cancel.is_cancelled() {
                        "cancelled".to_string()
                    } else {
                        "completed".to_string()
                    };
                    st.phase = "done".to_string();
                    st.progress_percent = 100.0;
                    st.elapsed_ms = report.total_duration_ms;
                    st.live_throughput_mbps = report.summary.sustained_mbps;
                    st.live_rps = report.summary.chat_rps;
                    st.live_p50_ms = report.summary.p50_ms;
                    st.live_p99_ms = report.summary.p99_ms;
                    st.live_engine_cpu_pct = report.summary.avg_engine_cpu_pct;
                    st.live_rss_mb = report.summary.peak_rss_mb;
                    st.report = Some(report);
                }
                Err(e) => {
                    st.state = "error".to_string();
                    st.error = Some(e);
                }
            }
        })
        .map_err(|e| {
            let mut st = BENCH_STATUS.lock();
            st.state = "error".to_string();
            st.error = Some(format!("failed to spawn bench controller: {e}"));
        })
        .ok();

    0
}

fn spec_socks5_worker_chat(optimistic: bool) -> IsolatedPipelineSpec {
    IsolatedPipelineSpec {
        id: if optimistic {
            "chat_socks5_opt"
        } else {
            "chat_socks5_safe"
        },
        label: if optimistic {
            "SOCKS5 Chat (Opt)"
        } else {
            "SOCKS5 Chat (Safe)"
        },
        is_socks5: true,
        is_flowseal: false,
        is_faketls: false,
        optimistic_socks5: optimistic,
        use_tls: true,
        tls_padding: true,
        tls_split: false,
        warm_pool: true,
        is_media: false,
    }
}

fn spec_mtproto_faketls_chat(padding: bool, split: bool, id: &'static str, label: &'static str) -> IsolatedPipelineSpec {
    IsolatedPipelineSpec {
        id,
        label,
        is_socks5: false,
        is_flowseal: true,
        is_faketls: true,
        optimistic_socks5: false,
        use_tls: true,
        tls_padding: padding,
        tls_split: split,
        warm_pool: true,
        is_media: false,
    }
}

fn evaluate_weak_spots(
    cfg: &BenchConfig,
    summary: &BenchSummary,
    scenarios: &[ScenarioResult],
) -> Vec<WeakSpotDiagnostic> {
    let mut diags = Vec::new();

    // 1. Offline / Dead-Net Spin-Loop check
    if let Some(off) = scenarios.iter().find(|s| s.id == "offline_battery") {
        let wu_s = off.wakeup_rate_per_sec;
        let sev = if wu_s > 25.0 || off.engine_cpu_pct > 2.5 {
            "fail"
        } else if wu_s > 8.0 || off.engine_cpu_pct > 1.0 {
            "warn"
        } else {
            "pass"
        };
        let detail = format!(
            "{:.1}/s wakeups, {:.2}% CPU, cooldown blocked {} dials, tunnel TTR {:.0} ms",
            wu_s, off.engine_cpu_pct, off.pool_hits, off.recovery_ttr_ms.unwrap_or(0.0)
        );
        diags.push(WeakSpotDiagnostic {
            id: "offline_spin_loop".to_string(),
            severity: sev.to_string(),
            title: "Offline Spin-Loop".to_string(),
            detail,
            metric_value: wu_s,
            threshold: 25.0,
        });

        let ttr = off.recovery_ttr_ms.unwrap_or(0.0);
        let ttr_sev = if ttr > 1500.0 {
            "fail"
        } else if ttr > 600.0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "tunnel_recovery".to_string(),
            severity: ttr_sev.to_string(),
            title: "Tunnel Exit Recovery".to_string(),
            detail: format!("First byte after offline: {:.1} ms (target < 600 ms)", ttr),
            metric_value: ttr,
            threshold: 600.0,
        });
    }

    // 2. Chat Starvation under Mixed Media + Cancel Storm
    if scenarios.iter().any(|s| s.id == "mixed_stampede") {
        let ratio = summary.chat_starvation_ratio;
        let sev = if ratio > 6.0 {
            "fail"
        } else if ratio > 3.0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "chat_starvation".to_string(),
            severity: sev.to_string(),
            title: "Chat Priority / DialBudget".to_string(),
            detail: format!("Chat p99 multiplier under storm: {:.2}x (limit < 3.0x)", ratio),
            metric_value: ratio,
            threshold: 3.0,
        });
    }

    // 3. TSPU / DPI Resilience & Bounded Failover
    if let Some(tspu) = scenarios.iter().find(|s| s.id == "tspu_torture") {
        let ttr = tspu.recovery_ttr_ms.unwrap_or(0.0);
        let sev = if tspu.active_tasks_leaked > 2 || ttr > 1500.0 {
            "fail"
        } else if tspu.active_tasks_leaked > 0 || ttr > 750.0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "tspu_failover".to_string(),
            severity: sev.to_string(),
            title: "TSPU RST & Blackhole".to_string(),
            detail: format!(
                "Failover TTR {:.0} ms, leaked sockets: {}, handled faults: {}",
                ttr, tspu.active_tasks_leaked, tspu.errors
            ),
            metric_value: ttr,
            threshold: 750.0,
        });
    }

    // 4. Dirty Cellular Micro-Chunk Overhead (13B fragments + jitter)
    if let Some(dirty) = scenarios.iter().find(|s| s.id == "dirty_cellular") {
        let sev = if dirty.cpu_ms_per_mb > 2500.0 || dirty.errors > 2 || dirty.latency_p99_ms > 1500.0 {
            "fail"
        } else if dirty.cpu_ms_per_mb > 750.0 || dirty.latency_p99_ms > 800.0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "dirty_cellular_frag".to_string(),
            severity: sev.to_string(),
            title: "13B Fragment Overhead".to_string(),
            detail: format!(
                "{:.1} ms CPU/MB under 13B fragments, p99 {:.1} ms",
                dirty.cpu_ms_per_mb, dirty.latency_p99_ms
            ),
            metric_value: dirty.cpu_ms_per_mb,
            threshold: 750.0,
        });
    }

    // 5. Cold Start Stampede
    if let Some(cold) = scenarios.iter().find(|s| s.id == "cold_start_stampede") {
        let sev = if cold.errors > 1 || cold.latency_p99_ms > 1000.0 {
            "fail"
        } else if cold.latency_p99_ms > 450.0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "cold_start_stampede".to_string(),
            severity: sev.to_string(),
            title: "Cold TLS Stampede".to_string(),
            detail: format!(
                "12-16 concurrent cold handshakes: p99 {:.1} ms, errors {}",
                cold.latency_p99_ms, cold.errors
            ),
            metric_value: cold.latency_p99_ms,
            threshold: 450.0,
        });
    }

    // 6. RSS Memory Bloat & Zombie Socket Leak
    if summary.zombie_sockets_total > 0 || summary.max_rss_delta_mb > 1.0 {
        let z = summary.zombie_sockets_total;
        let rss_d = summary.max_rss_delta_mb;
        let sev = if z > 3 || rss_d > 40.0 {
            "fail"
        } else if z > 0 || rss_d > 20.0 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "memory_and_zombies".to_string(),
            severity: sev.to_string(),
            title: "Memory & Zombie Sockets".to_string(),
            detail: format!("Max RSS growth +{:.1} MB, lingering sockets: {}", rss_d, z),
            metric_value: rss_d,
            threshold: 20.0,
        });
    }

    // 7. Thermal Throttling & Stability (when media/soak ran)
    if scenarios.iter().any(|s| s.id.contains("media") || s.id.contains("soak") || s.id == "mixed_stampede") {
        let tr = summary.throttling_ratio;
        let sev = if tr < 0.55 {
            "fail"
        } else if tr < 0.80 {
            "warn"
        } else {
            "pass"
        };
        diags.push(WeakSpotDiagnostic {
            id: "thermal_stability".to_string(),
            severity: sev.to_string(),
            title: "Throughput Stability".to_string(),
            detail: format!("Tail/head ratio {:.0}%, sustained {:.1} Mbps", tr * 100.0, summary.sustained_mbps),
            metric_value: tr * 100.0,
            threshold: 80.0,
        });
    }

    if cfg.mode.eq_ignore_ascii_case("offline_battery") && !cfg.device_offline_confirmed {
        diags.push(WeakSpotDiagnostic {
            id: "os_network_online_warning".to_string(),
            severity: "warn".to_string(),
            title: "OS Network Still Online".to_string(),
            detail: "Used software blackhole; disable Wi-Fi/LTE for pure radio drain audit".to_string(),
            metric_value: 0.0,
            threshold: 1.0,
        });
    }

    diags
}

fn compute_summary(
    micro: &[MicroBenchResult],
    scenarios: &[ScenarioResult],
    chat_starvation_ratio: f64,
) -> BenchSummary {
    let mut peak_mbps: f64 = 0.0;
    let mut media_mbps_sum = 0.0;
    let mut media_cnt = 0usize;
    let mut chat_rps_sum = 0.0;
    let mut chat_cnt = 0usize;
    let mut chat_p50_sum = 0.0;
    let mut chat_p95_sum = 0.0;
    let mut chat_p99_sum = 0.0;
    let mut chat_lat_cnt = 0usize;
    let mut any_p50_sum = 0.0;
    let mut any_p95_sum = 0.0;
    let mut any_p99_sum = 0.0;
    let mut any_lat_cnt = 0usize;
    let mut cpu_pct_sum = 0.0;
    let mut cpu_ms_total = 0.0;
    let mut mb_total = 0.0;
    let mut media_cpu_ms = 0.0;
    let mut media_mb_total = 0.0;
    let mut rpc_total = 0u64;
    let mut chat_cpu_ms = 0.0;
    let mut peak_rss_mb: f64 = 0.0;
    let mut max_rss_delta_mb: f64 = 0.0;
    let mut zombie_sockets_total: u64 = 0;
    let mut recovery_ttr_ms = 0.0;
    let mut hits = 0u64;
    let mut misses = 0u64;
    let mut errors = 0u64;
    let mut wakeups = 0u64;
    let mut throttling_ratio = 1.0f64;

    for s in scenarios {
        for tp in &s.timeseries {
            if tp.mbps > peak_mbps {
                peak_mbps = tp.mbps;
            }
            if tp.rss_mb > peak_rss_mb {
                peak_rss_mb = tp.rss_mb;
            }
        }
        if s.throughput_mbps > peak_mbps {
            peak_mbps = s.throughput_mbps;
        }
        if s.rss_mb > peak_rss_mb {
            peak_rss_mb = s.rss_mb;
        }
        if s.rss_delta_mb > max_rss_delta_mb {
            max_rss_delta_mb = s.rss_delta_mb;
        }
        zombie_sockets_total = zombie_sockets_total.saturating_add(s.active_tasks_leaked);
        let s_mb = (s.bytes_rx + s.bytes_tx) as f64 / (1024.0 * 1024.0);
        if s.id.contains("media") || s.id.contains("soak") || s.id == "mixed_stampede" {
            media_mbps_sum += s.throughput_mbps;
            media_cnt += 1;
            media_cpu_ms += s.engine_cpu_ms;
            media_mb_total += s_mb;
            if s.timeseries.len() >= 4 {
                let q = s.timeseries.len() / 4;
                let head: f64 = s.timeseries[..q].iter().map(|t| t.mbps).sum::<f64>() / q as f64;
                let tail: f64 = s.timeseries[s.timeseries.len() - q..]
                    .iter()
                    .map(|t| t.mbps)
                    .sum::<f64>()
                    / q as f64;
                if head > 1.0 {
                    throttling_ratio = (tail / head).clamp(0.05, 2.0);
                }
            }
        }
        if s.id.contains("chat") || s.id == "cold_start_stampede" || s.id == "mixed_stampede" {
            chat_rps_sum += s.rps;
            chat_cnt += 1;
            rpc_total += (s.rps * (s.duration_ms as f64 / 1000.0)).round() as u64;
            chat_cpu_ms += s.engine_cpu_ms;
            if s.latency_p50_ms > 0.0 {
                chat_p50_sum += s.latency_p50_ms;
                chat_p95_sum += s.latency_p95_ms;
                chat_p99_sum += s.latency_p99_ms;
                chat_lat_cnt += 1;
            }
        }
        if s.latency_p50_ms > 0.0 {
            any_p50_sum += s.latency_p50_ms;
            any_p95_sum += s.latency_p95_ms;
            any_p99_sum += s.latency_p99_ms;
            any_lat_cnt += 1;
        }
        if let Some(ttr) = s.recovery_ttr_ms {
            recovery_ttr_ms = ttr;
        }
        cpu_pct_sum += s.engine_cpu_pct;
        cpu_ms_total += s.engine_cpu_ms;
        mb_total += s_mb;
        hits += s.pool_hits;
        misses += s.pool_misses;
        errors += s.errors;
        wakeups += s.wakeups;
    }

    let sustained_mbps = if media_cnt > 0 {
        media_mbps_sum / media_cnt as f64
    } else if !scenarios.is_empty() {
        scenarios.iter().map(|s| s.throughput_mbps).sum::<f64>() / scenarios.len() as f64
    } else {
        0.0
    };
    let chat_rps = if chat_cnt > 0 {
        chat_rps_sum / chat_cnt as f64
    } else {
        0.0
    };
    let (p50_ms, p95_ms, p99_ms) = if chat_lat_cnt > 0 {
        (
            chat_p50_sum / chat_lat_cnt as f64,
            chat_p95_sum / chat_lat_cnt as f64,
            chat_p99_sum / chat_lat_cnt as f64,
        )
    } else if any_lat_cnt > 0 {
        (
            any_p50_sum / any_lat_cnt as f64,
            any_p95_sum / any_lat_cnt as f64,
            any_p99_sum / any_lat_cnt as f64,
        )
    } else {
        (0.0, 0.0, 0.0)
    };
    let avg_engine_cpu_pct = if !scenarios.is_empty() {
        cpu_pct_sum / scenarios.len() as f64
    } else {
        0.0
    };
    let cpu_ms_per_mb = if media_mb_total > 0.1 {
        media_cpu_ms / media_mb_total
    } else if mb_total > 0.01 {
        cpu_ms_total / mb_total
    } else {
        0.0
    };
    let cpu_ms_per_1k_rpc = if rpc_total > 0 {
        (chat_cpu_ms * 1000.0) / rpc_total as f64
    } else {
        0.0
    };
    let pool_hit_ratio = if hits + misses > 0 {
        (hits as f64 / (hits + misses) as f64) * 100.0
    } else {
        0.0
    };

    // Composite engineering score (calibrated across ARM64 mobile and desktop):
    // Throughput (up to 450) + Chat RPS (up to 220) + Chat Latency (up to 160)
    // + Thermal Stability (up to 110) + Crypto micro-kernel speed (up to 120)
    let throughput_pts = (sustained_mbps * 0.85).min(450.0);
    let chat_pts = (chat_rps * 0.15).min(220.0);
    let latency_pts = if p99_ms > 0.0 {
        160.0 / (1.0 + p99_ms * 0.05)
    } else {
        100.0
    };
    let stability_pts = (throttling_ratio * 100.0).clamp(0.0, 110.0);
    let micro_bonus = micro
        .first()
        .map(|m| (m.throughput_mbps / 150.0).min(120.0))
        .unwrap_or(0.0);
    let score_f = throughput_pts + chat_pts + latency_pts + stability_pts + micro_bonus;

    let offline_wakeups_per_sec = scenarios
        .iter()
        .find(|s| s.id == "offline_battery")
        .map(|s| s.wakeup_rate_per_sec)
        .unwrap_or(0.0);

    BenchSummary {
        score: score_f.round().max(0.0) as u32,
        peak_mbps,
        sustained_mbps,
        chat_rps,
        p50_ms,
        p95_ms,
        p99_ms,
        avg_engine_cpu_pct,
        cpu_ms_per_mb,
        cpu_ms_per_1k_rpc,
        peak_rss_mb,
        recovery_ttr_ms,
        pool_hit_ratio,
        throttling_ratio,
        total_errors: errors,
        total_wakeups: wakeups,
        offline_wakeups_per_sec,
        chat_starvation_ratio,
        max_rss_delta_mb,
        zombie_sockets_total,
    }
}

pub fn run_blocking(
    cfg: BenchConfig,
    cancel: CancellationToken,
    progress: Option<ProgressSink>,
) -> Result<BenchReport, String> {
    let started_at_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let t_start = Instant::now();

    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let worker_threads = cfg
        .worker_threads
        .unwrap_or_else(|| {
            let (min_t, max_t) = crate::platform::default_runtime_thread_bounds();
            cpu_cores.clamp(min_t, max_t)
        })
        .clamp(1, 16);

    let cpu_tracker = EngineCpuTracker::new();
    let eng_rt = cpu_tracker.build_engine_runtime(worker_threads)?;
    let io_rt = build_io_runtime(worker_threads.min(4))?;
    let tls_mat = Arc::new(IsolatedTlsMaterial::generate()?);
    let conc = compute_dial_budget_concurrency(&cfg);

    let mode = cfg.mode.trim().to_ascii_lowercase();
    let quick = mode == "quick";
    let is_ab = mode == "ab_compare" || mode == "full";
    let is_soak = mode == "energy_soak";
    let is_gauntlet = mode == "gauntlet";
    let is_offline_battery = mode == "offline_battery";

    let total_phases = match mode.as_str() {
        "ab_compare" | "full" => 8,
        "energy_soak" => 3,
        "gauntlet" => {
            if cfg.include_live_probe {
                8
            } else {
                7
            }
        }
        "offline_battery" => {
            if cfg.include_live_probe && !cfg.device_offline_confirmed {
                3
            } else {
                2
            }
        }
        _ => 6,
    };

    let report_phase = |phase: &str, idx: usize| {
        if let Some(ref cb) = progress {
            cb(
                phase,
                idx,
                total_phases,
                (idx as f64 / total_phases as f64) * 100.0,
                0.0,
                0.0,
                0.0,
                0.0,
                0.0,
            );
        }
    };

    let micro_results = if cfg.include_micro && !cancel.is_cancelled() {
        report_phase("micro_crypto", 0);
        run_micro_suite(quick)
    } else {
        Vec::new()
    };

    let mut scenarios = Vec::new();
    let mut ab_comparisons = Vec::new();
    let mut chat_starvation_ratio = 1.0_f64;

    if is_offline_battery {
        let offline_secs = cfg.duration_secs.unwrap_or(90).clamp(2, 300);
        if !cancel.is_cancelled() {
            scenarios.push(run_offline_battery_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                Duration::from_secs(offline_secs),
                cfg.device_offline_confirmed,
                &cancel,
                1,
                total_phases,
                progress.as_ref(),
            ));
        }
    } else if is_gauntlet {
        let dirty_secs = cfg
            .duration_secs
            .map(|d| if d <= 3 { d } else { d.clamp(4, 45) })
            .unwrap_or(14);
        let mixed_secs = cfg
            .duration_secs
            .map(|d| if d <= 3 { d } else { ((d * 5) / 4).clamp(4, 60) })
            .unwrap_or(18);
        let churn_rounds = cfg
            .duration_secs
            .map(|d| if d <= 3 { 2 } else { (d / 3).clamp(3, 12) as usize })
            .unwrap_or(6);
        let offline_secs = cfg
            .duration_secs
            .map(|d| if d <= 3 { d } else { d.clamp(4, 60) })
            .unwrap_or(16);

        if !cancel.is_cancelled() {
            scenarios.push(run_cold_start_stampede(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                &cancel,
                1,
                total_phases,
                progress.as_ref(),
            ));
        }
        if !cancel.is_cancelled() {
            scenarios.push(run_tspu_torture_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                &cancel,
                2,
                total_phases,
                progress.as_ref(),
            ));
        }
        if !cancel.is_cancelled() {
            scenarios.push(run_dirty_cellular_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                Duration::from_secs(dirty_secs),
                &cancel,
                3,
                total_phases,
                progress.as_ref(),
            ));
        }
        if !cancel.is_cancelled() {
            let (mixed_res, starvation) = run_mixed_stampede_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                Duration::from_secs(mixed_secs),
                &cancel,
                4,
                total_phases,
                progress.as_ref(),
            );
            chat_starvation_ratio = starvation;
            scenarios.push(mixed_res);
        }
        if !cancel.is_cancelled() {
            scenarios.push(run_generation_churn_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                churn_rounds,
                &cancel,
                5,
                total_phases,
                progress.as_ref(),
            ));
        }
        if !cancel.is_cancelled() {
            scenarios.push(run_offline_battery_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                Duration::from_secs(offline_secs),
                cfg.device_offline_confirmed,
                &cancel,
                6,
                total_phases,
                progress.as_ref(),
            ));
        }
    } else if is_soak {
        let soak_secs = cfg.duration_secs.unwrap_or(45).clamp(10, 300);
        let chat_soak_secs = ((soak_secs * 2) / 5).clamp(4, 15);
        let media_soak_secs = ((soak_secs * 3) / 5).clamp(5, 22);
        if !cancel.is_cancelled() {
            scenarios.push(run_chat_burst_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                spec_socks5_worker_chat(true),
                Duration::from_secs(chat_soak_secs),
                conc,
                cfg.inject_rtt_ms,
                &cancel,
                1,
                total_phases,
                progress.as_ref(),
            ));
        }
        if !cancel.is_cancelled() {
            let media_mb = if cfg!(target_os = "android") { 4 } else { 8 };
            scenarios.push(run_media_flood_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                IsolatedPipelineSpec {
                    id: "soak_media_mtproto",
                    label: "Soak Media (MTProto)",
                    is_socks5: false,
                    is_flowseal: true,
                    is_faketls: true,
                    optimistic_socks5: false,
                    use_tls: true,
                    tls_padding: true,
                    tls_split: true,
                    warm_pool: true,
                    is_media: true,
                },
                4,
                media_mb * 1024 * 1024,
                Some(Duration::from_secs(media_soak_secs)),
                &cancel,
                2,
                total_phases,
                progress.as_ref(),
            ));
        }
    } else {
        let step_secs = cfg
            .duration_secs
            .unwrap_or(if quick { 2 } else { 4 })
            .clamp(1, 30);
        let media_mb = if cfg!(debug_assertions) {
            (step_secs as usize * 2).clamp(2, 4)
        } else {
            (step_secs as usize * 2).clamp(4, 10)
        };
        let media_streams = if cfg!(target_os = "android") { 4 } else { 6 };

        // 1. SOCKS5 Worker Chat Burst
        if !cancel.is_cancelled() {
            let s5 = run_chat_burst_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                spec_socks5_worker_chat(true),
                Duration::from_secs(step_secs),
                conc,
                cfg.inject_rtt_ms,
                &cancel,
                1,
                total_phases,
                progress.as_ref(),
            );
            scenarios.push(s5);
        }

        // 2. MTProto FakeTLS + Padding + Split Chat Burst
        if !cancel.is_cancelled() {
            let mtp = run_chat_burst_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                spec_mtproto_faketls_chat(
                    true,
                    true,
                    "chat_mtproto_faketls",
                    "MTProto FakeTLS + Pad",
                ),
                Duration::from_secs(step_secs),
                conc,
                cfg.inject_rtt_ms,
                &cancel,
                2,
                total_phases,
                progress.as_ref(),
            );
            scenarios.push(mtp);
        }

        // 3. SOCKS5 Worker Media Flood
        if !cancel.is_cancelled() {
            scenarios.push(run_media_flood_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                IsolatedPipelineSpec {
                    id: "media_socks5",
                    label: "SOCKS5 Media (L4)",
                    is_socks5: true,
                    is_flowseal: false,
                    is_faketls: false,
                    optimistic_socks5: true,
                    use_tls: true,
                    tls_padding: true,
                    tls_split: false,
                    warm_pool: true,
                    is_media: true,
                },
                media_streams,
                media_mb * 1024 * 1024,
                None,
                &cancel,
                3,
                total_phases,
                progress.as_ref(),
            ));
        }

        // 4. MTProto Flowseal Media Flood
        if !cancel.is_cancelled() {
            scenarios.push(run_media_flood_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                IsolatedPipelineSpec {
                    id: "media_mtproto",
                    label: "MTProto Flowseal Media",
                    is_socks5: false,
                    is_flowseal: true,
                    is_faketls: true,
                    optimistic_socks5: false,
                    use_tls: true,
                    tls_padding: true,
                    tls_split: true,
                    warm_pool: true,
                    is_media: true,
                },
                media_streams,
                media_mb * 1024 * 1024,
                None,
                &cancel,
                4,
                total_phases,
                progress.as_ref(),
            ));
        }

        // 5. Chaos / TSPU Recovery + Idle Wakeup
        if !cancel.is_cancelled() {
            report_phase("chaos_recovery", 4);
            scenarios.push(run_chaos_recovery_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                &cancel,
            ));
        }
        if !cancel.is_cancelled() {
            report_phase("idle_wakeup", 5);
            scenarios.push(run_idle_wakeup_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                Duration::from_millis(800),
                &cancel,
            ));
        }

        // 6. Optional A/B feature duels (Padding/Split cost, Optimistic SOCKS5 impact)
        if is_ab && !cancel.is_cancelled() {
            let plain_mtp = run_chat_burst_scenario(
                &eng_rt,
                &io_rt,
                &tls_mat,
                &cpu_tracker,
                spec_mtproto_faketls_chat(
                    false,
                    false,
                    "chat_mtproto_unpadded",
                    "MTProto FakeTLS (Plain)",
                ),
                Duration::from_secs(step_secs),
                conc,
                cfg.inject_rtt_ms,
                &cancel,
                6,
                total_phases,
                progress.as_ref(),
            );
            if let Some(padded) = scenarios.iter().find(|s| s.id == "chat_mtproto_faketls") {
                ab_comparisons.push(build_ab_comparison(
                    "TLS Pad+Split vs Plain",
                    &plain_mtp,
                    padded,
                ));
            }
            scenarios.push(plain_mtp);

            if !cancel.is_cancelled() {
                let s5_safe = run_chat_burst_scenario(
                    &eng_rt,
                    &io_rt,
                    &tls_mat,
                    &cpu_tracker,
                    spec_socks5_worker_chat(false),
                    Duration::from_secs(step_secs),
                    conc,
                    cfg.inject_rtt_ms,
                    &cancel,
                    7,
                    total_phases,
                    progress.as_ref(),
                );
                if let Some(opt) = scenarios.iter().find(|s| s.id == "chat_socks5_opt") {
                    ab_comparisons.push(build_ab_comparison(
                        "SOCKS5 Opt ON vs OFF",
                        &s5_safe,
                        opt,
                    ));
                }
                scenarios.push(s5_safe);
            }
        }
    }

    // Always emit SOCKS5 vs MTProto comparison if both ran
    if let (Some(s5), Some(mtp)) = (
        scenarios.iter().find(|s| s.id == "media_socks5"),
        scenarios.iter().find(|s| s.id == "media_mtproto"),
    ) {
        ab_comparisons.push(build_ab_comparison(
            "Media: MTProto vs SOCKS5",
            s5,
            mtp,
        ));
    }

    let live_probes = if cfg.include_live_probe
        && !(is_offline_battery && cfg.device_offline_confirmed)
        && !cancel.is_cancelled()
    {
        report_phase("live_probe", total_phases.saturating_sub(1));
        run_live_probes(&io_rt, &cfg)
    } else {
        Vec::new()
    };

    let summary = compute_summary(&micro_results, &scenarios, chat_starvation_ratio);
    let diagnostics = evaluate_weak_spots(&cfg, &summary, &scenarios);
    let total_duration_ms = t_start.elapsed().as_millis() as u64;
    let hardware_offline_verified = cfg.device_offline_confirmed;

    let device_label = cfg
        .device_label
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{} {}", std::env::consts::OS, std::env::consts::ARCH));

    Ok(BenchReport {
        schema_version: 3,
        engine_version: env!("CARGO_PKG_VERSION").to_string(),
        platform: PlatformInfo {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            cpu_cores,
            worker_threads,
            is_android: cfg!(target_os = "android"),
            device_label,
        },
        config: cfg,
        started_at_unix_ms,
        total_duration_ms,
        summary,
        micro_results,
        scenarios,
        ab_comparisons,
        live_probes,
        diagnostics,
        hardware_offline_verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_isolated_benchmark_runs_cleanly_in_isolation() {
        let cfg = BenchConfig {
            mode: "ab_compare".to_string(),
            duration_secs: Some(1),
            concurrency: Some(2),
            worker_threads: Some(2),
            inject_rtt_ms: 0,
            include_micro: true,
            include_live_probe: false,
            live_probe_domain: None,
            device_label: Some("unit-test-pc".to_string()),
            device_offline_confirmed: false,
        };

        let report = run_blocking(cfg, CancellationToken::new(), None).expect("bench succeeds");
        assert_eq!(report.schema_version, 3);
        assert!(!report.micro_results.is_empty());
        assert!(report.scenarios.len() >= 6);
        assert!(!report.ab_comparisons.is_empty());
        assert!(report.summary.sustained_mbps > 0.0);
        assert!(report.summary.chat_rps > 0.0);
    }

    #[test]
    fn gauntlet_and_offline_battery_produce_diagnostics() {
        let g_cfg = BenchConfig {
            mode: "gauntlet".to_string(),
            duration_secs: Some(2),
            concurrency: Some(4),
            worker_threads: Some(2),
            inject_rtt_ms: 2,
            include_micro: false,
            include_live_probe: false,
            live_probe_domain: None,
            device_label: Some("unit-test-gauntlet".to_string()),
            device_offline_confirmed: false,
        };
        let g_report = run_blocking(g_cfg, CancellationToken::new(), None).expect("gauntlet succeeds");
        assert_eq!(g_report.schema_version, 3);
        assert_eq!(g_report.scenarios.len(), 6);
        assert!(
            g_report.diagnostics.iter().any(|d| d.id == "chat_starvation")
                && g_report.diagnostics.iter().any(|d| d.id == "tspu_failover")
                && g_report.diagnostics.iter().any(|d| d.id == "dirty_cellular_frag")
                && g_report.diagnostics.iter().any(|d| d.id == "cold_start_stampede")
                && g_report.diagnostics.iter().any(|d| d.id == "offline_spin_loop"),
            "missing expected gauntlet diagnostics: {:?}",
            g_report.diagnostics
        );

        let o_cfg = BenchConfig {
            mode: "offline_battery".to_string(),
            duration_secs: Some(2),
            concurrency: Some(2),
            worker_threads: Some(2),
            inject_rtt_ms: 0,
            include_micro: false,
            include_live_probe: false,
            live_probe_domain: None,
            device_label: Some("unit-test-offline".to_string()),
            device_offline_confirmed: true,
        };
        let o_report = run_blocking(o_cfg, CancellationToken::new(), None).expect("offline succeeds");
        assert!(o_report.hardware_offline_verified);
        assert_eq!(o_report.scenarios.len(), 1);
        assert_eq!(o_report.scenarios[0].id, "offline_battery");
        assert!(o_report.diagnostics.iter().any(|d| d.id == "offline_spin_loop"));
        assert!(o_report.diagnostics.iter().any(|d| d.id == "tunnel_recovery"));
    }
}
