use mirrlyengine::bench::{run_blocking, BenchConfig};
use mirrlyengine::bench::scenarios::ProgressSink;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

const VIEWER_HTML: &str = include_str!("../../tools/bench_viewer.html");

fn print_help() {
    println!(
        "mirrlybench - Isolated Cross-Platform Benchmark for mirrlyengine\n\
         \n\
         USAGE:\n\
           mirrlybench [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           --mode <quick|ab_compare|energy_soak|gauntlet|offline_battery|full>\n\
                                                       Benchmark profile (default: quick)\n\
           --duration <secs>                           Duration override per phase\n\
           --concurrency <n>                           Concurrent client streams\n\
           --threads <n>                               Tokio worker threads (1..16)\n\
           --rtt <ms>                                  Simulated upstream RTT ms (default: 4)\n\
           --offline                                   Mark OS network as physically offline\n\
           --no-micro                                  Skip zero-I/O microbenchmarks\n\
           --live                                      Also run real-network transport probe\n\
           --domain <host>                             Optional Cloudflare Worker domain for --live\n\
           --label <name>                              Device label saved in report\n\
           --out <path>                                Output JSON report path\n\
           --viewer <path>                             Write self-contained HTML report\n\
           --serve [port]                              Start local HTTP dashboard server\n\
           -h, --help                                  Show this help"
    );
}

fn build_embedded_html(report_json: &str) -> String {
    let escaped = report_json.replace("</", "<\\/");
    let inject = format!(
        "<script id=\"embedded-report\" type=\"application/json\">{}</script>",
        escaped
    );
    VIEWER_HTML.replace("<!--EMBEDDED_REPORT_SLOT-->", &inject)
}

fn serve_dashboard(port: u16, report_json: String) {
    let addr = format!("127.0.0.1:{port}");
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind dashboard server on {addr}: {e}");
            return;
        }
    };
    let bound = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    println!("Dashboard listening at http://127.0.0.1:{bound}/ (Ctrl+C to exit)");
    let html = build_embedded_html(&report_json);
    for stream in listener.incoming().flatten() {
        let mut s = stream;
        let mut req_buf = [0u8; 2048];
        let n = s.read(&mut req_buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&req_buf[..n]);
        let path = req
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/");
        if path == "/report.json" {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                report_json.len()
            );
            let _ = s.write_all(hdr.as_bytes());
            let _ = s.write_all(report_json.as_bytes());
        } else {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                html.len()
            );
            let _ = s.write_all(hdr.as_bytes());
            let _ = s.write_all(html.as_bytes());
        }
    }
}

fn main() {
    let mut cfg = BenchConfig::default();
    let mut out_path: Option<PathBuf> = None;
    let mut viewer_path: Option<PathBuf> = None;
    let mut serve_port: Option<u16> = None;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return;
            }
            "--mode" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.mode = v.clone();
                }
            }
            "--duration" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse().ok()) {
                    cfg.duration_secs = Some(v);
                }
            }
            "--concurrency" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse().ok()) {
                    cfg.concurrency = Some(v);
                }
            }
            "--threads" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse().ok()) {
                    cfg.worker_threads = Some(v);
                }
            }
            "--rtt" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse().ok()) {
                    cfg.inject_rtt_ms = v;
                }
            }
            "--offline" => cfg.device_offline_confirmed = true,
            "--no-micro" => cfg.include_micro = false,
            "--live" => cfg.include_live_probe = true,
            "--domain" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.live_probe_domain = Some(v.clone());
                }
            }
            "--label" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.device_label = Some(v.clone());
                }
            }
            "--out" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    out_path = Some(PathBuf::from(v));
                }
            }
            "--viewer" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    viewer_path = Some(PathBuf::from(v));
                }
            }
            "--serve" => {
                let next_port = args
                    .get(i + 1)
                    .filter(|s| !s.starts_with('-'))
                    .and_then(|s| s.parse::<u16>().ok());
                if let Some(p) = next_port {
                    i += 1;
                    serve_port = Some(p);
                } else {
                    serve_port = Some(18080);
                }
            }
            other => {
                eprintln!("Unknown argument: {other}");
                print_help();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    println!(
        "mirrlybench: mode={} os={} arch={} rtt={}ms",
        cfg.mode,
        std::env::consts::OS,
        std::env::consts::ARCH,
        cfg.inject_rtt_ms
    );

    let progress: ProgressSink = Arc::new(|phase, idx, total, pct, mbps, rps, p50, p99, cpu| {
        eprint!(
            "\r[{}/{} {:5.1}%] {:<24} {:6.1} Mbps | {:6.0} rps | p50={:5.2}ms p99={:5.2}ms | eng_cpu={:5.1}%   ",
            idx + 1,
            total,
            pct,
            phase,
            mbps,
            rps,
            p50,
            p99,
            cpu
        );
    });

    let report = match run_blocking(cfg, CancellationToken::new(), Some(progress)) {
        Ok(r) => {
            eprintln!();
            r
        }
        Err(e) => {
            eprintln!("\nBenchmark failed: {e}");
            std::process::exit(1);
        }
    };

    println!(
        "\n=== Summary (Score: {}) ===",
        report.summary.score
    );
    println!(
        "Sustained: {:.1} Mbps (Peak: {:.1} Mbps) | Chat: {:.0} rps | p50: {:.2} ms | p99: {:.2} ms",
        report.summary.sustained_mbps,
        report.summary.peak_mbps,
        report.summary.chat_rps,
        report.summary.p50_ms,
        report.summary.p99_ms
    );
    println!(
        "Engine CPU: {:.1}% ({:.2} ms/MB, {:.2} ms/1k RPC) | RSS: {:.1} MB (+{:.1} MB) | TTR: {:.2} ms | Throttle: {:.2}",
        report.summary.avg_engine_cpu_pct,
        report.summary.cpu_ms_per_mb,
        report.summary.cpu_ms_per_1k_rpc,
        report.summary.peak_rss_mb,
        report.summary.max_rss_delta_mb,
        report.summary.recovery_ttr_ms,
        report.summary.throttling_ratio
    );
    if report.summary.offline_wakeups_per_sec > 0.0
        || report.summary.chat_starvation_ratio > 1.01
        || report.summary.zombie_sockets_total > 0
        || report.hardware_offline_verified
    {
        println!(
            "Resilience: offline={:.1} wakeups/s | chat_starvation={:.2}x | zombies={} | os_offline_verified={}",
            report.summary.offline_wakeups_per_sec,
            report.summary.chat_starvation_ratio,
            report.summary.zombie_sockets_total,
            report.hardware_offline_verified
        );
    }

    if !report.diagnostics.is_empty() {
        println!("\n=== Weak Spots & Diagnostics ===");
        for d in &report.diagnostics {
            let tag = match d.severity.as_str() {
                "fail" => "[FAIL]",
                "warn" => "[WARN]",
                _ => "[PASS]",
            };
            println!("  {:<6} {:<26} {}", tag, d.title, d.detail);
        }
    }

    if !report.micro_results.is_empty() {
        println!("\n--- Microbenchmarks ---");
        for m in &report.micro_results {
            println!(
                "  {:<36} {:>9.1} ns/op  (p99={:>8.1} ns) | {:>8.1} Mbps | {:>10.0} op/s",
                m.name, m.ns_per_op, m.p99_ns, m.throughput_mbps, m.ops_per_sec
            );
        }
    }

    println!("\n--- Scenarios ---");
    for s in &report.scenarios {
        println!(
            "  {:<34} {:>7.1} Mbps | {:>7.0} rps | p50={:>5.2}ms p99={:>6.2}ms | CPU={:>5.1}% ({:>5.2} ms/MB) | wakeups={}",
            s.label,
            s.throughput_mbps,
            s.rps,
            s.latency_p50_ms,
            s.latency_p99_ms,
            s.engine_cpu_pct,
            s.cpu_ms_per_mb,
            s.wakeups
        );
    }

    if !report.ab_comparisons.is_empty() {
        println!("\n--- A/B Comparisons ---");
        for ab in &report.ab_comparisons {
            println!("  {}: {}", ab.title, ab.verdict);
        }
    }

    if !report.live_probes.is_empty() {
        println!("\n--- Live Probes ---");
        for p in &report.live_probes {
            let status = if p.alive { "ALIVE" } else { "FAIL" };
            println!(
                "  {:<28} {} avg={}ms (min={} max={} jitter={}ms {}/{}) colo={} stage={}",
                p.domain,
                status,
                p.rtt_ms,
                p.min_rtt_ms,
                p.max_rtt_ms,
                p.jitter_ms,
                p.success_count,
                p.sample_count,
                p.colo,
                if p.alive { &p.stage } else { &p.failure }
            );
        }
    }

    let json = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
    if let Some(ref p) = out_path {
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(e) = std::fs::write(p, &json) {
            eprintln!("Failed to write report JSON to {}: {e}", p.display());
        } else {
            println!("\nSaved JSON report: {}", p.display());
        }
    }

    if let Some(ref vp) = viewer_path {
        if let Some(parent) = vp.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let html = build_embedded_html(&json);
        if let Err(e) = std::fs::write(vp, html) {
            eprintln!("Failed to write HTML viewer to {}: {e}", vp.display());
        } else {
            println!("Saved interactive HTML viewer: {}", vp.display());
        }
    }

    if let Some(port) = serve_port {
        serve_dashboard(port, json);
    }
}
