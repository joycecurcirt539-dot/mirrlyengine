use crate::balancer::Balancer;
use crate::bench::metrics::{
    logical_cpu_cores, process_rss_bytes, EngineCpuTracker, LatencyRecorder, PhaseCpuWindow,
};
use crate::bench::mock_upstream::{
    bench_dial_upstream_ws, build_faketls_client_hello, build_obfuscated2_client_handshake,
    client_socks5_connect, encode_intermediate_frame, spawn_mock_upstream, FaultInjection,
    UpstreamBehavior, BENCH_SECRET_BYTES,
};
use crate::bench::tls_cert::IsolatedTlsMaterial;
use crate::bench::{
    AbComparison, BenchConfig, LiveProbeSnapshot, MicroBenchResult, ScenarioResult, TimePoint,
};
use crate::budget::{DialBudgetManager, FlowCategory};
use crate::config::Stats;
use crate::crypto::{new_aes_ctr, MsgSplitter};
use crate::faketls::{handle_fake_tls_handshake, read_tls_app_data, verify_fake_tls_client_hello_at, build_fake_tls_server_hello, write_tls_app_data};
use crate::proxy::{bridge_ws_isolated, WsPool};
use crate::recovery::{RecoveryCause, RecoveryController};
use crate::socks5::bridge_socks5_ws_isolated;
use crate::ws::RawWebSocket;
use byteorder::{ByteOrder, LittleEndian};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

pub type ProgressSink = Arc<dyn Fn(&str, usize, usize, f64, f64, f64, f64, f64, f64) + Send + Sync>;

fn measure_micro<F: FnMut()>(
    name: &str,
    category: &str,
    bytes_per_op: usize,
    budget_ms: u64,
    mut f: F,
) -> MicroBenchResult {
    for _ in 0..8 {
        f();
    }
    let mut rec = LatencyRecorder::new(4096);
    let budget = Duration::from_millis(budget_ms.max(20));
    let t_total = Instant::now();
    let mut iters: usize = 0;
    while (iters < 25 || t_total.elapsed() < budget) && iters < 8000 {
        let t0 = Instant::now();
        f();
        rec.record(t0.elapsed());
        iters += 1;
    }
    let elapsed = t_total.elapsed();
    let lat = rec.summary();
    let total_ns = elapsed.as_nanos().max(1) as f64;
    let ns_per_op = total_ns / iters.max(1) as f64;
    let ops_per_sec = (iters as f64) / elapsed.as_secs_f64().max(1e-9);
    let throughput_mbps = if bytes_per_op > 0 {
        ((iters as f64 * bytes_per_op as f64 * 8.0) / elapsed.as_secs_f64().max(1e-9)) / 1_000_000.0
    } else {
        0.0
    };
    MicroBenchResult {
        name: name.to_string(),
        category: category.to_string(),
        iters: iters as u64,
        ns_per_op,
        p50_ns: lat.p50_ms * 1_000_000.0,
        p99_ns: lat.p99_ms * 1_000_000.0,
        throughput_mbps,
        ops_per_sec,
    }
}

pub fn run_micro_suite(quick: bool) -> Vec<MicroBenchResult> {
    let budget_ms = if quick { 60 } else { 120 };
    let mut out = Vec::with_capacity(6);

    // 1. AES-256-CTR 64 KiB encryption/decryption
    let key = [0x42u8; 32];
    let iv = [0x24u8; 16];
    let mut ctr = new_aes_ctr(&key, &iv);
    let mut buf64k = vec![0xABu8; 64 * 1024];
    out.push(measure_micro(
        "AES-256-CTR 64 KiB",
        "crypto",
        buf64k.len(),
        budget_ms,
        || {
            ctr.xor(black_box(&mut buf64k));
        },
    ));

    // 2. MsgSplitter Intermediate frame coalescing (8x 512B frames)
    let mut raw_frames = Vec::with_capacity(8 * 516);
    for i in 0..8 {
        let mut p = Vec::new();
        let payload = vec![(i as u8) ^ 0x55; 512];
        encode_intermediate_frame(&payload, &mut p);
        raw_frames.extend_from_slice(&p);
    }
    let mut dec = new_aes_ctr(&key, &iv);
    let mut enc = new_aes_ctr(&key, &iv);
    enc.xor(&mut raw_frames);
    let mut splitter = MsgSplitter::new(0xEEEE_EEEE);
    let mut scratch = Vec::with_capacity(8192);
    let mut ranges = Vec::with_capacity(16);
    out.push(measure_micro(
        "MsgSplitter 8x512B Intermediate",
        "framing",
        raw_frames.len(),
        budget_ms,
        || {
            let mut work = raw_frames.clone();
            splitter.process_in_place_into(&mut work, &mut dec, &mut enc, &mut scratch, &mut ranges);
            black_box(ranges.len());
        },
    ));

    // 3. FakeTLS ClientHello HMAC verify + ServerHello synthesis
    let hello = build_faketls_client_hello(&BENCH_SECRET_BYTES, "www.google.com");
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    out.push(measure_micro(
        "FakeTLS HMAC Verify + ServerHello",
        "faketls",
        hello.len(),
        budget_ms,
        || {
            let (cr, sid) = verify_fake_tls_client_hello_at(
                &hello[..5],
                &hello[5..],
                &BENCH_SECRET_BYTES,
                now_secs,
                false,
            )
            .expect("valid bench FakeTLS hello");
            let sh = build_fake_tls_server_hello(&sid, &cr, &BENCH_SECRET_BYTES);
            black_box(sh.len());
        },
    ));

    // 4. Ring AEAD TLS 1.3 record seal (unpadded vs 128B inner padding)
    let unbound_plain = ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &[0x11u8; 16]).unwrap();
    let key_plain = ring::aead::LessSafeKey::new(unbound_plain);
    let unbound_pad = ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &[0x11u8; 16]).unwrap();
    let key_pad = ring::aead::LessSafeKey::new(unbound_pad);
    let mut seq = 0u64;
    let mut plain_buf = Vec::with_capacity(1536);
    out.push(measure_micro(
        "TLS 1.3 AEAD Seal (1024B Plain)",
        "tls",
        1024,
        budget_ms,
        || {
            plain_buf.clear();
            plain_buf.extend_from_slice(&[0x33u8; 1025]);
            seq += 1;
            let mut nonce_bytes = [0u8; 12];
            nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());
            let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
            let _ = key_plain.seal_in_place_append_tag(nonce, ring::aead::Aad::empty(), &mut plain_buf);
            black_box(plain_buf.len());
        },
    ));
    out.push(measure_micro(
        "TLS 1.3 AEAD Seal (+128B Pad)",
        "tls",
        1024,
        budget_ms,
        || {
            plain_buf.clear();
            plain_buf.extend_from_slice(&[0x33u8; 1025]);
            plain_buf.extend_from_slice(&[0u8; 128]);
            seq += 1;
            let mut nonce_bytes = [0u8; 12];
            nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());
            let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
            let _ = key_pad.seal_in_place_append_tag(nonce, ring::aead::Aad::empty(), &mut plain_buf);
            black_box(plain_buf.len());
        },
    ));

    // 5. Balancer per-DC isolated scoring + candidate selection
    let mut bal = Balancer::new();
    let fallback_domains = vec![
        "cakeisalie.co.uk".to_string(),
        "pclead.co.uk".to_string(),
        "offshor.co.uk".to_string(),
        "cdn4.co.uk".to_string(),
    ];
    bal.update_domains_list(&fallback_domains);
    let reserved_domains = std::collections::HashSet::new();
    out.push(measure_micro(
        "Balancer per-DC Isolated Select",
        "control",
        0,
        budget_ms,
        || {
            bal.record_useful_success(1, 2, false, "pclead.co.uk");
            let cands = bal.get_domains_for_dc_isolated(
                2,
                false,
                &fallback_domains,
                None,
                &reserved_domains,
            );
            black_box(cands.len());
        },
    ));

    out
}

#[derive(Clone, Copy)]
pub struct IsolatedPipelineSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub is_socks5: bool,
    pub is_flowseal: bool,
    pub is_faketls: bool,
    pub optimistic_socks5: bool,
    pub use_tls: bool,
    pub tls_padding: bool,
    pub tls_split: bool,
    pub warm_pool: bool,
    pub is_media: bool,
}

struct IsolatedPool {
    q: Mutex<VecDeque<Arc<RawWebSocket>>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl IsolatedPool {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            q: Mutex::new(VecDeque::with_capacity(16)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        })
    }

    fn try_pop(&self) -> Option<Arc<RawWebSocket>> {
        let mut guard = self.q.lock();
        while let Some(ws) = guard.pop_front() {
            if !ws.is_closed() {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Some(ws);
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    fn push(&self, ws: Arc<RawWebSocket>) {
        if !ws.is_closed() {
            self.q.lock().push_back(ws);
        }
    }
}

async fn prewarm_pool(
    pool: &IsolatedPool,
    target_count: usize,
    upstream_addr: SocketAddr,
    tls_mat: Option<&IsolatedTlsMaterial>,
    spec: IsolatedPipelineSpec,
) {
    for _ in 0..target_count {
        if let Ok(ws) = bench_dial_upstream_ws(
            upstream_addr,
            if spec.use_tls { tls_mat } else { None },
            spec.tls_padding,
            spec.tls_split,
            spec.tls_split,
            None,
        )
        .await
        {
            pool.push(Arc::new(ws));
        }
    }
}

fn spawn_isolated_proxy_listener(
    eng_rt: &tokio::runtime::Handle,
    upstream_addr: SocketAddr,
    tls_mat: Option<Arc<IsolatedTlsMaterial>>,
    spec: IsolatedPipelineSpec,
    stats: Arc<Stats>,
    pool: Arc<IsolatedPool>,
    cancel: CancellationToken,
) -> Result<SocketAddr, String> {
    let std_listener =
        std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("proxy bind err: {e}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("proxy nonblocking err: {e}"))?;
    let addr = std_listener
        .local_addr()
        .map_err(|e| format!("proxy local_addr err: {e}"))?;

    eng_rt.spawn(async move {
        let listener = match TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(_) => return,
        };
        let dummy_ws_pool = Arc::new(WsPool::new(cancel.clone()));
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => {
                    let (conn, _) = match res {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    let _ = conn.set_nodelay(true);
                    let stats_c = stats.clone();
                    let pool_c = pool.clone();
                    let dummy_pool_c = dummy_ws_pool.clone();
                    let tls_c = tls_mat.clone();
                    let c_conn = cancel.child_token();
                    tokio::spawn(async move {
                        if spec.is_socks5 {
                            handle_isolated_socks5_conn(
                                conn,
                                upstream_addr,
                                tls_c,
                                spec,
                                stats_c,
                                pool_c,
                                c_conn,
                            )
                            .await;
                        } else {
                            handle_isolated_mtproto_conn(
                                conn,
                                upstream_addr,
                                tls_c,
                                spec,
                                stats_c,
                                pool_c,
                                dummy_pool_c,
                                c_conn,
                            )
                            .await;
                        }
                    });
                }
            }
        }
    });

    Ok(addr)
}

async fn handle_isolated_socks5_conn(
    mut client: TcpStream,
    upstream_addr: SocketAddr,
    tls_mat: Option<Arc<IsolatedTlsMaterial>>,
    spec: IsolatedPipelineSpec,
    stats: Arc<Stats>,
    pool: Arc<IsolatedPool>,
    cancel: CancellationToken,
) {
    let mut greet = [0u8; 2];
    if client.read_exact(&mut greet).await.is_err() || greet[0] != 0x05 {
        return;
    }
    let nmethods = greet[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if client.read_exact(&mut methods).await.is_err() {
        return;
    }
    if client.write_all(&[0x05, 0x00]).await.is_err() {
        return;
    }

    let mut req_hdr = [0u8; 4];
    if client.read_exact(&mut req_hdr).await.is_err() || req_hdr[0] != 0x05 {
        return;
    }
    match req_hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            if client.read_exact(&mut rest).await.is_err() {
                return;
            }
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            if client.read_exact(&mut dlen).await.is_err() {
                return;
            }
            let mut rest = vec![0u8; dlen[0] as usize + 2];
            if client.read_exact(&mut rest).await.is_err() {
                return;
            }
        }
        0x04 => {
            let mut rest = [0u8; 18];
            if client.read_exact(&mut rest).await.is_err() {
                return;
            }
        }
        _ => return,
    }

    let ws = if spec.optimistic_socks5 {
        if client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .is_err()
        {
            return;
        }
        if spec.warm_pool {
            if let Some(w) = pool.try_pop() {
                w
            } else {
                match bench_dial_upstream_ws(
                    upstream_addr,
                    if spec.use_tls { tls_mat.as_deref() } else { None },
                    spec.tls_padding,
                    spec.tls_split,
                    spec.tls_split,
                    None,
                )
                .await
                {
                    Ok(w) => Arc::new(w),
                    Err(_) => return,
                }
            }
        } else {
            pool.misses.fetch_add(1, Ordering::Relaxed);
            match bench_dial_upstream_ws(
                upstream_addr,
                if spec.use_tls { tls_mat.as_deref() } else { None },
                spec.tls_padding,
                spec.tls_split,
                spec.tls_split,
                None,
            )
            .await
            {
                Ok(w) => Arc::new(w),
                Err(_) => return,
            }
        }
    } else {
        let w_opt = if spec.warm_pool {
            pool.try_pop()
        } else {
            pool.misses.fetch_add(1, Ordering::Relaxed);
            None
        };
        let ws = match w_opt {
            Some(w) => w,
            None => match bench_dial_upstream_ws(
                upstream_addr,
                if spec.use_tls { tls_mat.as_deref() } else { None },
                spec.tls_padding,
                spec.tls_split,
                spec.tls_split,
                None,
            )
            .await
            {
                Ok(w) => Arc::new(w),
                Err(_) => {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                }
            },
        };
        if client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .is_err()
        {
            return;
        }
        ws
    };

    let mut init = [0u8; 64];
    if client.read_exact(&mut init).await.is_err() {
        return;
    }

    if ws.send(&init).await.is_err() {
        return;
    }

    let mut dec = new_aes_ctr(&init[8..40], &init[40..56]);
    let mut dec_peek = init;
    dec.xor(&mut dec_peek);
    let proto = LittleEndian::read_u32(&dec_peek[56..60]);

    bridge_socks5_ws_isolated(
        client,
        ws,
        if spec.is_media { 4 } else { 2 },
        spec.is_media,
        "",
        cancel,
        Some(proto),
        Vec::new(),
        Some(init),
        spec.is_flowseal,
        &stats,
        false,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_isolated_mtproto_conn(
    mut conn: TcpStream,
    upstream_addr: SocketAddr,
    tls_mat: Option<Arc<IsolatedTlsMaterial>>,
    spec: IsolatedPipelineSpec,
    stats: Arc<Stats>,
    pool: Arc<IsolatedPool>,
    dummy_pool: Arc<WsPool>,
    cancel: CancellationToken,
) {
    let mut initial_5 = [0u8; 5];
    if conn.read_exact(&mut initial_5).await.is_err() {
        return;
    }

    let mut handshake = [0u8; 64];
    let mut initial_clt_data = Vec::new();
    let is_faketls = spec.is_faketls && crate::faketls::is_tls_handshake(&initial_5);
    if is_faketls {
        if handle_fake_tls_handshake(&mut conn, &initial_5, &BENCH_SECRET_BYTES)
            .await
            .is_err()
        {
            return;
        }
        let mut app_buf = Vec::new();
        while app_buf.len() < 64 {
            match read_tls_app_data(&mut conn).await {
                Ok(d) if !d.is_empty() => app_buf.extend_from_slice(&d),
                _ => return,
            }
        }
        handshake.copy_from_slice(&app_buf[..64]);
        if app_buf.len() > 64 {
            initial_clt_data = app_buf[64..].to_vec();
        }
    } else {
        handshake[..5].copy_from_slice(&initial_5);
        if conn.read_exact(&mut handshake[5..64]).await.is_err() {
            return;
        }
    }

    use sha2::{Digest, Sha256};
    let mut h_dec = Sha256::new();
    h_dec.update(&handshake[8..40]);
    h_dec.update(BENCH_SECRET_BYTES);
    let mut clt_dec = new_aes_ctr(&h_dec.finalize(), &handshake[40..56]);
    let mut decrypted = handshake;
    clt_dec.xor(&mut decrypted);
    let proto = LittleEndian::read_u32(&decrypted[56..60]);
    let dc_raw = LittleEndian::read_u16(&decrypted[60..62]) as i16;
    let dc = (dc_raw as i32).abs().max(1);
    let is_media = dc_raw < 0;

    let mut rev = [0u8; 48];
    for i in 0..48 {
        rev[i] = handshake[8 + 47 - i];
    }
    let mut h_enc = Sha256::new();
    h_enc.update(&rev[..32]);
    h_enc.update(BENCH_SECRET_BYTES);
    let clt_enc = new_aes_ctr(&h_enc.finalize(), &rev[32..]);

    let (relay_init, tg_enc, tg_dec) = build_obfuscated2_client_handshake(
        &[],
        proto,
        dc_raw,
        false,
    );
    // Align tg_enc/tg_dec to proxy::handle_client convention (tg_dec uses reversed key/iv at offset 0)
    let _ = tg_dec;
    let mut tg_rev = [0u8; 48];
    for i in 0..48 {
        tg_rev[i] = relay_init[8 + 47 - i];
    }
    let tg_dec_aligned = new_aes_ctr(&tg_rev[..32], &tg_rev[32..]);

    let ws = if spec.warm_pool {
        if let Some(w) = pool.try_pop() {
            w
        } else {
            match bench_dial_upstream_ws(
                upstream_addr,
                if spec.use_tls { tls_mat.as_deref() } else { None },
                spec.tls_padding,
                spec.tls_split,
                spec.tls_split,
                None,
            )
            .await
            {
                Ok(w) => Arc::new(w),
                Err(_) => return,
            }
        }
    } else {
        pool.misses.fetch_add(1, Ordering::Relaxed);
        match bench_dial_upstream_ws(
            upstream_addr,
            if spec.use_tls { tls_mat.as_deref() } else { None },
            spec.tls_padding,
            spec.tls_split,
            spec.tls_split,
            None,
        )
        .await
        {
            Ok(w) => Arc::new(w),
            Err(_) => return,
        }
    };

    if ws.send(&relay_init).await.is_err() {
        return;
    }

    bridge_ws_isolated(
        conn,
        ws,
        "bench".to_string(),
        dc,
        "".to_string(),
        443,
        is_media,
        MsgSplitter::new(proto),
        clt_dec,
        clt_enc,
        tg_enc,
        tg_dec_aligned,
        is_faketls,
        initial_clt_data,
        cancel,
        dummy_pool,
        !spec.is_flowseal,
        &stats,
        false,
    )
    .await;
}

async fn connect_bench_client(
    proxy_addr: SocketAddr,
    spec: IsolatedPipelineSpec,
) -> Result<(TcpStream, crate::crypto::TrackedStream, crate::crypto::TrackedStream), String> {
    let mut tcp = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| format!("client connect err: {e}"))?;
    let _ = tcp.set_nodelay(true);

    if spec.is_socks5 {
        client_socks5_connect(&mut tcp, spec.is_media)
            .await
            .map_err(|e| format!("socks5 handshake err: {e}"))?;
        let (init, clt_enc, clt_dec) = build_obfuscated2_client_handshake(
            &[],
            0xEEEE_EEEE,
            if spec.is_media { -4 } else { 2 },
            false,
        );
        tcp.write_all(&init)
            .await
            .map_err(|e| format!("socks5 init write err: {e}"))?;
        Ok((tcp, clt_enc, clt_dec))
    } else {
        if spec.is_faketls {
            let ch = build_faketls_client_hello(&BENCH_SECRET_BYTES, "www.google.com");
            tcp.write_all(&ch)
                .await
                .map_err(|e| format!("faketls write err: {e}"))?;
            // Read ServerHello (127B) + CCS (6B) + AppData (58B) = 191B (dynamic record read)
            for expected_records in 0..3 {
                let mut hdr = [0u8; 5];
                tcp.read_exact(&mut hdr)
                    .await
                    .map_err(|e| format!("faketls read hdr {expected_records} err: {e}"))?;
                let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut skip = vec![0u8; rlen];
                tcp.read_exact(&mut skip)
                    .await
                    .map_err(|e| format!("faketls read body err: {e}"))?;
            }
        }
        let (init, clt_enc, clt_dec) = build_obfuscated2_client_handshake(
            &BENCH_SECRET_BYTES,
            0xEEEE_EEEE,
            if spec.is_media { -4 } else { 2 },
            true,
        );
        if spec.is_faketls {
            write_tls_app_data(&mut tcp, &init)
                .await
                .map_err(|e| format!("faketls init record err: {e}"))?;
        } else {
            tcp.write_all(&init)
                .await
                .map_err(|e| format!("mtproto init write err: {e}"))?;
        }
        Ok((tcp, clt_enc, clt_dec))
    }
}

#[inline]
fn current_rss_mb() -> f64 {
    process_rss_bytes() as f64 / (1024.0 * 1024.0)
}

#[inline]
fn finalize_scenario(mut res: ScenarioResult, rss_start_mb: f64, leaked: u64) -> ScenarioResult {
    let wall_secs = (res.duration_ms.max(1) as f64) / 1000.0;
    res.rss_delta_mb = (res.rss_mb - rss_start_mb).max(0.0);
    res.active_tasks_leaked = leaked;
    res.wakeup_rate_per_sec = res.wakeups as f64 / wall_secs;
    res
}

#[allow(clippy::too_many_arguments)]
pub fn run_chat_burst_scenario(
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    spec: IsolatedPipelineSpec,
    duration: Duration,
    concurrency: usize,
    rtt_delay_ms: u64,
    cancel_global: &CancellationToken,
    phase_idx: usize,
    phase_total: usize,
    progress: Option<&ProgressSink>,
) -> ScenarioResult {
    let local_cancel = cancel_global.child_token();
    let stats = Arc::new(Stats::default());
    let pool = IsolatedPool::new();
    let acceptor = if spec.use_tls {
        Some(TlsAcceptor::from(tls_mat.server_config.clone()))
    } else {
        None
    };
    let behavior = if spec.is_socks5 {
        UpstreamBehavior::Socks5Echo { skip_init_64: true }
    } else {
        UpstreamBehavior::MtprotoEcho
    };
    let upstream = spawn_mock_upstream(
        io_rt.handle(),
        acceptor,
        behavior,
        FaultInjection {
            rtt_delay_ms,
            ..Default::default()
        },
    )
    .expect("spawn chat mock upstream");

    if spec.warm_pool {
        eng_rt.block_on(prewarm_pool(
            &pool,
            concurrency.clamp(2, 12),
            upstream.addr,
            Some(tls_mat),
            spec,
        ));
    }

    let proxy_addr = spawn_isolated_proxy_listener(
        eng_rt.handle(),
        upstream.addr,
        Some(Arc::clone(tls_mat)),
        spec,
        Arc::clone(&stats),
        Arc::clone(&pool),
        local_cancel.clone(),
    )
    .expect("spawn isolated proxy listener");

    let stop_flag = Arc::new(AtomicBool::new(false));
    let tx_bytes = Arc::new(AtomicU64::new(0));
    let rx_bytes = Arc::new(AtomicU64::new(0));
    let err_count = Arc::new(AtomicU64::new(0));
    let total_rec = Arc::new(Mutex::new(LatencyRecorder::new(8192)));

    // Brief warmup before recording CPU / latency window
    let warmup_stop = Arc::clone(&stop_flag);
    io_rt.block_on(async {
        if let Ok((mut tcp, mut enc, mut dec)) = connect_bench_client(proxy_addr, spec).await {
            let mut pkt = Vec::new();
            encode_intermediate_frame(&[0x77u8; 256], &mut pkt);
            let mut wire = pkt.clone();
            if !spec.is_socks5 || spec.is_flowseal {
                enc.xor(&mut wire);
            }
            if spec.is_faketls && !spec.is_socks5 {
                let _ = write_tls_app_data(&mut tcp, &wire).await;
                if let Ok(mut r) = read_tls_app_data(&mut tcp).await {
                    dec.xor(&mut r);
                }
            } else {
                let _ = tcp.write_all(&wire).await;
                let mut r = vec![0u8; wire.len()];
                let _ = tcp.read_exact(&mut r).await;
                if !spec.is_socks5 || spec.is_flowseal {
                    dec.xor(&mut r);
                }
            }
            let _ = tcp.shutdown().await;
        }
        let _ = warmup_stop;
    });

    let cpu_win = PhaseCpuWindow::begin(cpu_tracker);
    let mut client_handles = Vec::with_capacity(concurrency);
    for worker_id in 0..concurrency {
        let sf = Arc::clone(&stop_flag);
        let txb = Arc::clone(&tx_bytes);
        let rxb = Arc::clone(&rx_bytes);
        let errc = Arc::clone(&err_count);
        let rec_shared = Arc::clone(&total_rec);
        let c_tok = local_cancel.clone();
        client_handles.push(io_rt.spawn(async move {
            let mut local_rec = LatencyRecorder::new(2048);
            let mut payload = vec![0u8; 512];
            for (i, b) in payload.iter_mut().enumerate() {
                *b = ((i + worker_id) & 0xff) as u8;
            }
            let mut plain_pkt = Vec::with_capacity(520);
            encode_intermediate_frame(&payload, &mut plain_pkt);

            let Ok((mut tcp, mut enc, mut dec)) = connect_bench_client(proxy_addr, spec).await else {
                errc.fetch_add(1, Ordering::Relaxed);
                return;
            };

            let mut tls_rx_buf: Vec<u8> = Vec::with_capacity(2048);
            let mut flush_counter = 0usize;
            while !sf.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                let mut wire = plain_pkt.clone();
                if !spec.is_socks5 || spec.is_flowseal {
                    enc.xor(&mut wire);
                }
                let t0 = Instant::now();
                let write_ok = if spec.is_faketls && !spec.is_socks5 {
                    write_tls_app_data(&mut tcp, &wire).await.is_ok()
                } else {
                    tcp.write_all(&wire).await.is_ok()
                };
                if !write_ok {
                    errc.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                txb.fetch_add(plain_pkt.len() as u64, Ordering::Relaxed);

                if spec.is_faketls && !spec.is_socks5 {
                    while tls_rx_buf.len() < plain_pkt.len() {
                        match read_tls_app_data(&mut tcp).await {
                            Ok(chunk) if !chunk.is_empty() => tls_rx_buf.extend_from_slice(&chunk),
                            _ => {
                                errc.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                        }
                    }
                    if tls_rx_buf.len() < plain_pkt.len() {
                        break;
                    }
                    let mut reply: Vec<u8> = tls_rx_buf.drain(..plain_pkt.len()).collect();
                    dec.xor(&mut reply);
                    if reply != plain_pkt {
                        errc.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    let mut reply = vec![0u8; plain_pkt.len()];
                    if tcp.read_exact(&mut reply).await.is_err() {
                        errc.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    if !spec.is_socks5 || spec.is_flowseal {
                        dec.xor(&mut reply);
                    }
                    if reply != plain_pkt {
                        errc.fetch_add(1, Ordering::Relaxed);
                    }
                }
                local_rec.record(t0.elapsed());
                rxb.fetch_add(plain_pkt.len() as u64, Ordering::Relaxed);
                flush_counter += 1;
                if flush_counter >= 64 {
                    flush_counter = 0;
                    rec_shared.lock().merge_from(&local_rec);
                    local_rec = LatencyRecorder::new(2048);
                }
            }
            let _ = tcp.shutdown().await;
            rec_shared.lock().merge_from(&local_rec);
        }));
    }

    let mut timeseries = Vec::new();
    let sample_step = Duration::from_millis(250);
    let mut prev_rx = 0u64;
    let mut prev_cpu_ns = cpu_tracker.snapshot().0;
    let mut prev_t = Instant::now();
    let end_at = Instant::now() + duration;

    while Instant::now() < end_at && !cancel_global.is_cancelled() {
        std::thread::sleep(sample_step.min(end_at.saturating_duration_since(Instant::now())));
        let dt = prev_t.elapsed().as_secs_f64().max(1e-6);
        let now_rx = rx_bytes.load(Ordering::Relaxed);
        let d_rx = now_rx.saturating_sub(prev_rx);
        prev_rx = now_rx;

        let (now_cpu_ns, _) = cpu_tracker.snapshot();
        let d_cpu_ns = now_cpu_ns.saturating_sub(prev_cpu_ns);
        prev_cpu_ns = now_cpu_ns;
        prev_t = Instant::now();

        let mbps = (d_rx as f64 * 8.0) / dt / 1_000_000.0;
        let cpu_pct = (((d_cpu_ns as f64 / 1e9) / dt) / logical_cpu_cores()) * 100.0;
        let lat_snap = total_rec.lock().summary();
        let rss_mb = process_rss_bytes() as f64 / (1024.0 * 1024.0);
        let elapsed_ms = cpu_win.elapsed().as_millis() as u64;

        timeseries.push(TimePoint {
            t_ms: elapsed_ms,
            mbps,
            rps: (d_rx as f64 / 516.0) / dt,
            cpu_pct,
            rss_mb,
            p99_ms: lat_snap.p99_ms,
        });

        if let Some(cb) = progress {
            let pct = ((phase_idx as f64
                + (cpu_win.elapsed().as_secs_f64() / duration.as_secs_f64().max(0.1)).min(1.0))
                / phase_total.max(1) as f64)
                * 100.0;
            cb(
                spec.id,
                phase_idx,
                phase_total,
                pct,
                mbps,
                (d_rx as f64 / 516.0) / dt,
                lat_snap.p50_ms,
                lat_snap.p99_ms,
                cpu_pct,
            );
        }
    }

    stop_flag.store(true, Ordering::Release);
    io_rt.block_on(async {
        for h in client_handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
    });
    local_cancel.cancel();

    let (cpu_ms, cpu_pct, wakeups) = cpu_win.finish();
    let wall_ms = cpu_win.elapsed().as_millis().max(1) as u64;
    let total_tx = tx_bytes.load(Ordering::Relaxed);
    let total_rx = rx_bytes.load(Ordering::Relaxed);
    let wall_secs = wall_ms as f64 / 1000.0;
    let throughput_mbps = (total_rx as f64 * 8.0) / wall_secs / 1_000_000.0;
    let lat = total_rec.lock().summary();
    let rps = lat.count as f64 / wall_secs.max(1e-6);
    let total_mb = (total_rx as f64) / (1024.0 * 1024.0);
    let cpu_ms_per_mb = if total_mb > 0.01 { cpu_ms / total_mb } else { 0.0 };
    std::thread::sleep(Duration::from_millis(25));
    let leaked = upstream.active_conns.load(Ordering::Relaxed) as u64;

    finalize_scenario(
        ScenarioResult {
            id: spec.id.to_string(),
            label: spec.label.to_string(),
            transport: if spec.is_socks5 { "SOCKS5" } else { "MTProto" }.to_string(),
            uplink: if spec.is_flowseal { "Flowseal" } else { "Worker" }.to_string(),
            tls_enabled: spec.use_tls,
            padding_enabled: spec.tls_padding,
            split_enabled: spec.tls_split,
            optimistic: spec.optimistic_socks5,
            duration_ms: wall_ms,
            bytes_tx: total_tx,
            bytes_rx: total_rx,
            throughput_mbps,
            rps,
            latency_p50_ms: lat.p50_ms,
            latency_p95_ms: lat.p95_ms,
            latency_p99_ms: lat.p99_ms,
            latency_p999_ms: lat.p999_ms,
            latency_max_ms: lat.max_ms,
            engine_cpu_ms: cpu_ms,
            engine_cpu_pct: cpu_pct,
            cpu_ms_per_mb,
            wakeups,
            errors: err_count.load(Ordering::Relaxed),
            recovery_ttr_ms: None,
            pool_hits: pool.hits.load(Ordering::Relaxed),
            pool_misses: pool.misses.load(Ordering::Relaxed),
            rss_mb: current_rss_mb(),
            rss_delta_mb: 0.0,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: 0.0,
            timeseries,
        },
        0.0,
        leaked,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_media_flood_scenario(
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    spec: IsolatedPipelineSpec,
    streams: usize,
    bytes_per_stream: usize,
    min_duration: Option<Duration>,
    cancel_global: &CancellationToken,
    phase_idx: usize,
    phase_total: usize,
    progress: Option<&ProgressSink>,
) -> ScenarioResult {
    let local_cancel = cancel_global.child_token();
    let stats = Arc::new(Stats::default());
    let pool = IsolatedPool::new();
    let acceptor = if spec.use_tls {
        Some(TlsAcceptor::from(tls_mat.server_config.clone()))
    } else {
        None
    };

    let upstream = spawn_mock_upstream(
        io_rt.handle(),
        acceptor,
        UpstreamBehavior::MediaStream {
            total_bytes: bytes_per_stream,
            chunk_size: 32 * 1024,
            mtproto_encrypt: !spec.is_socks5,
        },
        FaultInjection::default(),
    )
    .expect("spawn media mock upstream");

    if spec.warm_pool {
        eng_rt.block_on(prewarm_pool(
            &pool,
            streams.clamp(2, 8),
            upstream.addr,
            Some(tls_mat),
            spec,
        ));
    }

    let proxy_addr = spawn_isolated_proxy_listener(
        eng_rt.handle(),
        upstream.addr,
        Some(Arc::clone(tls_mat)),
        spec,
        Arc::clone(&stats),
        Arc::clone(&pool),
        local_cancel.clone(),
    )
    .expect("spawn media proxy listener");

    let rx_bytes = Arc::new(AtomicU64::new(0));
    let stream_iters = Arc::new(AtomicU64::new(0));
    let err_count = Arc::new(AtomicU64::new(0));
    let ttfb_rec = Arc::new(Mutex::new(LatencyRecorder::new(128)));

    let cpu_win = PhaseCpuWindow::begin(cpu_tracker);
    let deadline = min_duration.map(|d| Instant::now() + d);
    let done_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(streams);
    for _ in 0..streams {
        let rxb = Arc::clone(&rx_bytes);
        let siters = Arc::clone(&stream_iters);
        let errc = Arc::clone(&err_count);
        let ttfb = Arc::clone(&ttfb_rec);
        let dc = Arc::clone(&done_count);
        let c_tok = local_cancel.clone();
        handles.push(io_rt.spawn(async move {
            loop {
                if c_tok.is_cancelled() || deadline.is_some_and(|dl| Instant::now() >= dl) {
                    break;
                }
                let t0 = Instant::now();
                let Ok((mut tcp, mut enc, mut dec)) = connect_bench_client(proxy_addr, spec).await else {
                    errc.fetch_add(1, Ordering::Relaxed);
                    if min_duration.is_none() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                };
                siters.fetch_add(1, Ordering::Relaxed);
                // Send 64B trigger request
                let mut trig = Vec::new();
                encode_intermediate_frame(&[0x11u8; 60], &mut trig);
                if !spec.is_socks5 || spec.is_flowseal {
                    enc.xor(&mut trig);
                }
                let write_ok = if spec.is_faketls && !spec.is_socks5 {
                    write_tls_app_data(&mut tcp, &trig).await.is_ok()
                } else {
                    tcp.write_all(&trig).await.is_ok()
                };
                if !write_ok {
                    errc.fetch_add(1, Ordering::Relaxed);
                    if min_duration.is_none() {
                        break;
                    }
                    continue;
                }

                let mut first = true;
                let mut buf = vec![0u8; 64 * 1024];
                let mut got = 0usize;
                while got < bytes_per_stream
                    && !c_tok.is_cancelled()
                    && !deadline.is_some_and(|dl| Instant::now() >= dl)
                {
                    if spec.is_faketls && !spec.is_socks5 {
                        match read_tls_app_data(&mut tcp).await {
                            Ok(mut chunk) if !chunk.is_empty() => {
                                if first {
                                    first = false;
                                    ttfb.lock().record(t0.elapsed());
                                }
                                dec.xor(&mut chunk);
                                got += chunk.len();
                                rxb.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                            }
                            Ok(_) => break,
                            Err(_) => {
                                errc.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                        }
                    } else {
                        match tcp.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => {
                                if first {
                                    first = false;
                                    ttfb.lock().record(t0.elapsed());
                                }
                                if !spec.is_socks5 || spec.is_flowseal {
                                    dec.xor(&mut buf[..n]);
                                }
                                got += n;
                                rxb.fetch_add(n as u64, Ordering::Relaxed);
                            }
                            Err(_) => {
                                errc.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                        }
                    }
                }
                let _ = tcp.shutdown().await;
                if min_duration.is_none() {
                    break;
                }
            }
            dc.fetch_add(1, Ordering::Relaxed);
        }));
    }

    let mut timeseries = Vec::new();
    let mut prev_rx = 0u64;
    let mut prev_cpu_ns = cpu_tracker.snapshot().0;
    let mut prev_t = Instant::now();
    let max_wait = Instant::now()
        + min_duration
            .map(|d| d + Duration::from_secs(10))
            .unwrap_or_else(|| Duration::from_secs(30));

    while done_count.load(Ordering::Relaxed) < streams
        && Instant::now() < max_wait
        && !cancel_global.is_cancelled()
    {
        std::thread::sleep(Duration::from_millis(200));
        let dt = prev_t.elapsed().as_secs_f64().max(1e-6);
        let now_rx = rx_bytes.load(Ordering::Relaxed);
        let d_rx = now_rx.saturating_sub(prev_rx);
        prev_rx = now_rx;
        let (now_cpu_ns, _) = cpu_tracker.snapshot();
        let d_cpu_ns = now_cpu_ns.saturating_sub(prev_cpu_ns);
        prev_cpu_ns = now_cpu_ns;
        prev_t = Instant::now();

        let mbps = (d_rx as f64 * 8.0) / dt / 1_000_000.0;
        let cpu_pct = (((d_cpu_ns as f64 / 1e9) / dt) / logical_cpu_cores()) * 100.0;
        let ttfb_snap = ttfb_rec.lock().summary();
        let elapsed_ms = cpu_win.elapsed().as_millis() as u64;
        timeseries.push(TimePoint {
            t_ms: elapsed_ms,
            mbps,
            rps: 0.0,
            cpu_pct,
            rss_mb: process_rss_bytes() as f64 / (1024.0 * 1024.0),
            p99_ms: ttfb_snap.p99_ms,
        });

        if let Some(cb) = progress {
            let frac = if let Some(dur) = min_duration {
                (cpu_win.elapsed().as_secs_f64() / dur.as_secs_f64().max(0.1)).min(1.0)
            } else {
                ((now_rx as f64) / ((streams * bytes_per_stream).max(1) as f64)).min(1.0)
            };
            let pct = ((phase_idx as f64 + frac) / phase_total.max(1) as f64) * 100.0;
            cb(
                spec.id,
                phase_idx,
                phase_total,
                pct,
                mbps,
                0.0,
                ttfb_snap.p50_ms,
                ttfb_snap.p99_ms,
                cpu_pct,
            );
        }
    }

    io_rt.block_on(async {
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
    });
    local_cancel.cancel();

    let (cpu_ms, cpu_pct, wakeups) = cpu_win.finish();
    let wall_ms = cpu_win.elapsed().as_millis().max(1) as u64;
    let total_rx = rx_bytes.load(Ordering::Relaxed);
    let total_iters = stream_iters.load(Ordering::Relaxed).max(1);
    let wall_secs = wall_ms as f64 / 1000.0;
    let throughput_mbps = (total_rx as f64 * 8.0) / wall_secs / 1_000_000.0;
    let lat = ttfb_rec.lock().summary();
    let total_mb = (total_rx as f64) / (1024.0 * 1024.0);
    let cpu_ms_per_mb = if total_mb > 0.01 { cpu_ms / total_mb } else { 0.0 };

    std::thread::sleep(Duration::from_millis(25));
    let leaked = upstream.active_conns.load(Ordering::Relaxed) as u64;
    let wall_secs_f = (wall_ms.max(1) as f64) / 1000.0;

    ScenarioResult {
        id: spec.id.to_string(),
        label: spec.label.to_string(),
        transport: if spec.is_socks5 { "SOCKS5" } else { "MTProto" }.to_string(),
        uplink: if spec.is_flowseal { "Flowseal" } else { "Worker" }.to_string(),
        tls_enabled: spec.use_tls,
        padding_enabled: spec.tls_padding,
        split_enabled: spec.tls_split,
        optimistic: spec.optimistic_socks5,
        duration_ms: wall_ms,
        bytes_tx: total_iters * 64,
        bytes_rx: total_rx,
        throughput_mbps,
        rps: total_iters as f64 / wall_secs.max(1e-6),
        latency_p50_ms: lat.p50_ms,
        latency_p95_ms: lat.p95_ms,
        latency_p99_ms: lat.p99_ms,
        latency_p999_ms: lat.p999_ms,
        latency_max_ms: lat.max_ms,
        engine_cpu_ms: cpu_ms,
        engine_cpu_pct: cpu_pct,
        cpu_ms_per_mb,
        wakeups,
        errors: err_count.load(Ordering::Relaxed),
        recovery_ttr_ms: None,
        pool_hits: pool.hits.load(Ordering::Relaxed),
        pool_misses: pool.misses.load(Ordering::Relaxed),
        rss_mb: current_rss_mb(),
        rss_delta_mb: 0.0,
        active_tasks_leaked: leaked,
        wakeup_rate_per_sec: wakeups as f64 / wall_secs_f,
        timeseries,
    }
}

pub fn run_chaos_recovery_scenario(
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    cancel_global: &CancellationToken,
) -> ScenarioResult {
    let bad_upstream = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection {
            rtt_delay_ms: 10,
            reject_429_count: 2,
            rst_count: 2,
            blackhole_count: 1,
            ..Default::default()
        },
    )
    .expect("spawn chaos bad upstream");

    let good_upstream = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::Socks5Echo { skip_init_64: false },
        FaultInjection {
            rtt_delay_ms: 5,
            ..Default::default()
        },
    )
    .expect("spawn chaos good upstream");

    let mut local_bal = Balancer::new();
    local_bal.update_domains_list(&["bad-node.co.uk".to_string(), "good-node.co.uk".to_string()]);
    let local_rec = RecoveryController::new(Duration::from_millis(10), 3);

    let cpu_win = PhaseCpuWindow::begin(cpu_tracker);
    let mut ttr_rec = LatencyRecorder::new(128);
    let mut errors = 0u64;
    let mut rx_total = 0u64;

    eng_rt.block_on(async {
        for round in 0..6u64 {
            if cancel_global.is_cancelled() {
                break;
            }
            let t0 = Instant::now();
            // Simulate hitting impaired node (RST/429/blackhole bounded to 150ms) then failing over
            let bad_res = tokio::time::timeout(
                Duration::from_millis(120),
                bench_dial_upstream_ws(bad_upstream.addr, Some(tls_mat), true, true, true, None),
            )
            .await;

            match bad_res {
                Ok(Ok(ws)) => {
                    let _ = ws.send(b"probe-ok").await;
                    let _ = ws.close().await;
                }
                _ => {
                    errors += 1;
                    local_bal.record_failure(1, 2, false, "bad-node.co.uk");
                    let _ = local_rec.decide_at("bad-node.co.uk", RecoveryCause::RateLimited429, round * 25 + 1);
                }
            }

            // Failover to healthy node
            if let Ok(ws) = bench_dial_upstream_ws(
                good_upstream.addr,
                Some(tls_mat),
                true,
                true,
                true,
                None,
            )
            .await
            {
                let msg = b"recovery-verify-frame";
                if ws.send(msg).await.is_ok() {
                    if let Ok(reply) = ws.recv_with_timeout(Duration::from_secs(2)).await {
                        rx_total += reply.len() as u64;
                        local_bal.record_useful_success(1, 2, false, "good-node.co.uk");
                        local_rec.mark_success("good-node.co.uk");
                        ttr_rec.record(t0.elapsed());
                    }
                }
                let _ = ws.close().await;
            }
        }
    });

    // Wait briefly for upstream blackhole cancellation cleanup verification
    bad_upstream.cancel.cancel();
    good_upstream.cancel.cancel();
    let (cpu_ms, cpu_pct, wakeups) = cpu_win.finish();
    let wall_ms = cpu_win.elapsed().as_millis().max(1) as u64;
    let lat = ttr_rec.summary();

    ScenarioResult {
        id: "chaos_recovery".to_string(),
        label: "Chaos / TSPU Recovery".to_string(),
        transport: "SOCKS5+MTProto".to_string(),
        uplink: "Failover".to_string(),
        tls_enabled: true,
        padding_enabled: true,
        split_enabled: true,
        optimistic: true,
        duration_ms: wall_ms,
        bytes_tx: rx_total,
        bytes_rx: rx_total,
        throughput_mbps: (rx_total as f64 * 8.0) / (wall_ms as f64 / 1000.0) / 1_000_000.0,
        rps: lat.count as f64 / (wall_ms as f64 / 1000.0),
        latency_p50_ms: lat.p50_ms,
        latency_p95_ms: lat.p95_ms,
        latency_p99_ms: lat.p99_ms,
        latency_p999_ms: lat.p999_ms,
        latency_max_ms: lat.max_ms,
        engine_cpu_ms: cpu_ms,
        engine_cpu_pct: cpu_pct,
        cpu_ms_per_mb: if rx_total > 0 {
            cpu_ms / (rx_total as f64 / (1024.0 * 1024.0))
        } else {
            0.0
        },
        wakeups,
        errors,
        recovery_ttr_ms: Some(lat.p95_ms),
        pool_hits: 0,
        pool_misses: errors,
        rss_mb: current_rss_mb(),
        rss_delta_mb: 0.0,
        active_tasks_leaked: 0,
        wakeup_rate_per_sec: wakeups as f64 / (wall_ms.max(1) as f64 / 1000.0),
        timeseries: Vec::new(),
    }
}

pub fn run_idle_wakeup_scenario(
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    duration: Duration,
    cancel_global: &CancellationToken,
) -> ScenarioResult {
    let upstream = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection::default(),
    )
    .expect("spawn idle mock upstream");

    // Hold 4 warm TLS WebSockets in isolated pool and verify minimal CPU / wakeups during idle
    let pool = IsolatedPool::new();
    eng_rt.block_on(prewarm_pool(
        &pool,
        4,
        upstream.addr,
        Some(tls_mat),
        IsolatedPipelineSpec {
            id: "idle_wakeup",
            label: "Idle Pool",
            is_socks5: true,
            is_flowseal: false,
            is_faketls: false,
            optimistic_socks5: true,
            use_tls: true,
            tls_padding: true,
            tls_split: false,
            warm_pool: true,
            is_media: false,
        },
    ));

    let cpu_win = PhaseCpuWindow::begin(cpu_tracker);
    let end_at = Instant::now() + duration;
    while Instant::now() < end_at && !cancel_global.is_cancelled() {
        std::thread::sleep(Duration::from_millis(100));
    }
    let (cpu_ms, cpu_pct, wakeups) = cpu_win.finish();
    let wall_ms = cpu_win.elapsed().as_millis().max(1) as u64;

    eng_rt.block_on(async {
        while let Some(ws) = pool.try_pop() {
            ws.close().await;
        }
    });
    upstream.cancel.cancel();

    ScenarioResult {
        id: "idle_wakeup".to_string(),
        label: "Idle Standby Cost".to_string(),
        transport: "WarmPool".to_string(),
        uplink: "TLS-WS".to_string(),
        tls_enabled: true,
        padding_enabled: true,
        split_enabled: false,
        optimistic: true,
        duration_ms: wall_ms,
        bytes_tx: 0,
        bytes_rx: 0,
        throughput_mbps: 0.0,
        rps: wakeups as f64 / (wall_ms as f64 / 1000.0),
        latency_p50_ms: 0.0,
        latency_p95_ms: 0.0,
        latency_p99_ms: 0.0,
        latency_p999_ms: 0.0,
        latency_max_ms: 0.0,
        engine_cpu_ms: cpu_ms,
        engine_cpu_pct: cpu_pct,
        cpu_ms_per_mb: 0.0,
        wakeups,
        errors: 0,
        recovery_ttr_ms: None,
        pool_hits: 4,
        pool_misses: 0,
        rss_mb: current_rss_mb(),
        rss_delta_mb: 0.0,
        active_tasks_leaked: 0,
        wakeup_rate_per_sec: wakeups as f64 / (wall_ms.max(1) as f64 / 1000.0),
        timeseries: Vec::new(),
    }
}

pub fn build_ab_comparison(
    title: &str,
    baseline: &ScenarioResult,
    variant: &ScenarioResult,
) -> AbComparison {
    let pct_delta = |base: f64, var: f64| -> f64 {
        if base.abs() < 1e-6 {
            0.0
        } else {
            ((var - base) / base) * 100.0
        }
    };
    let speed_delta_pct = pct_delta(baseline.throughput_mbps, variant.throughput_mbps);
    let p99_delta_pct = pct_delta(baseline.latency_p99_ms, variant.latency_p99_ms);
    let cpu_per_mb_delta_pct = pct_delta(baseline.cpu_ms_per_mb, variant.cpu_ms_per_mb);

    let verdict = format!(
        "{:+.1}% throughput, {:+.1}% p99 latency, {:+.1}% CPU/MB",
        speed_delta_pct, p99_delta_pct, cpu_per_mb_delta_pct
    );

    AbComparison {
        title: title.to_string(),
        baseline_id: baseline.id.clone(),
        variant_id: variant.id.clone(),
        speed_delta_pct,
        p99_delta_pct,
        cpu_per_mb_delta_pct,
        verdict,
    }
}

pub fn run_live_probes(io_rt: &tokio::runtime::Runtime, cfg: &BenchConfig) -> Vec<LiveProbeSnapshot> {
    let samples = if cfg.mode.eq_ignore_ascii_case("gauntlet") {
        3usize
    } else {
        1usize
    };
    io_rt.block_on(async {
        let mut targets: Vec<(i32, String)> = vec![
            (1, "pclead.co.uk".to_string()),
            (3, "149.154.167.51".to_string()),
        ];
        if let Some(ref custom) = cfg.live_probe_domain {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                targets.push((0, trimmed.to_string()));
            }
        }
        let mut out = Vec::with_capacity(targets.len());
        for (mode, domain) in targets {
            let mut rtts: Vec<i64> = Vec::with_capacity(samples);
            let mut last_res = None;
            for idx in 0..samples {
                if idx > 0 {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                }
                let res = crate::prober::probe_transport_health(mode, &domain, 2500).await;
                if res.alive && res.rtt_ms >= 0 {
                    rtts.push(res.rtt_ms);
                }
                last_res = Some(res);
            }
            if let Some(res) = last_res {
                let success_count = rtts.len();
                let min_rtt_ms = rtts.iter().copied().min().unwrap_or(res.rtt_ms.max(0));
                let max_rtt_ms = rtts.iter().copied().max().unwrap_or(res.rtt_ms.max(0));
                let avg_rtt = if success_count > 0 {
                    (rtts.iter().sum::<i64>() as f64 / success_count as f64).round() as i64
                } else {
                    res.rtt_ms
                };
                let jitter_ms = if success_count >= 2 {
                    (max_rtt_ms - min_rtt_ms) as f64
                } else {
                    0.0
                };
                out.push(LiveProbeSnapshot {
                    mode,
                    domain: res.domain,
                    alive: success_count > 0 || res.alive,
                    rtt_ms: avg_rtt,
                    colo: res.colo,
                    stage: res.stage,
                    failure: res.failure,
                    sample_count: samples,
                    success_count,
                    min_rtt_ms,
                    max_rtt_ms,
                    jitter_ms,
                });
            }
        }
        out
    })
}

/// Helper: single echo round-trip on an already dialed proxy connection.
async fn send_receive_echo_once(
    tcp: &mut TcpStream,
    enc: &mut crate::crypto::TrackedStream,
    dec: &mut crate::crypto::TrackedStream,
    spec: IsolatedPipelineSpec,
    payload: &[u8],
) -> Result<(), String> {
    let mut frame = Vec::with_capacity(payload.len() + 8);
    encode_intermediate_frame(payload, &mut frame);
    let mut wire = frame.clone();
    if !spec.is_socks5 || spec.is_flowseal {
        enc.xor(&mut wire);
    }
    if spec.is_faketls && !spec.is_socks5 {
        write_tls_app_data(tcp, &wire)
            .await
            .map_err(|e| format!("faketls echo write err: {e}"))?;
        let mut rx_buf = Vec::with_capacity(frame.len());
        while rx_buf.len() < frame.len() {
            let chunk = read_tls_app_data(tcp)
                .await
                .map_err(|e| format!("faketls echo read err: {e}"))?;
            if chunk.is_empty() {
                return Err("faketls echo eof".to_string());
            }
            rx_buf.extend_from_slice(&chunk);
        }
        let mut reply = rx_buf[..frame.len()].to_vec();
        dec.xor(&mut reply);
        if reply != frame {
            return Err("faketls echo payload mismatch".to_string());
        }
        Ok(())
    } else {
        tcp.write_all(&wire)
            .await
            .map_err(|e| format!("echo write err: {e}"))?;
        let mut rbuf = vec![0u8; frame.len()];
        tcp.read_exact(&mut rbuf)
            .await
            .map_err(|e| format!("echo read err: {e}"))?;
        if !spec.is_socks5 || spec.is_flowseal {
            dec.xor(&mut rbuf);
        }
        if rbuf != frame {
            return Err("echo payload mismatch".to_string());
        }
        Ok(())
    }
}

/// Gauntlet Stage 1: Simultaneous cold-start stampede with empty warm pool.
#[allow(clippy::too_many_arguments)]
pub fn run_cold_start_stampede(
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    cancel_global: &CancellationToken,
    phase_idx: usize,
    phase_total: usize,
    progress: Option<&ProgressSink>,
) -> ScenarioResult {
    let rss_start = current_rss_mb();
    let local_cancel = cancel_global.child_token();
    let stats = Arc::new(Stats::default());
    let pool = IsolatedPool::new();
    let spec = IsolatedPipelineSpec {
        id: "cold_start_stampede",
        label: "Cold Start Stampede",
        is_socks5: false,
        is_flowseal: true,
        is_faketls: true,
        optimistic_socks5: false,
        use_tls: true,
        tls_padding: true,
        tls_split: true,
        warm_pool: false,
        is_media: false,
    };
    let upstream = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::MtprotoEcho,
        FaultInjection {
            rtt_delay_ms: 8,
            ..Default::default()
        },
    )
    .expect("spawn cold start upstream");
    let proxy_addr = spawn_isolated_proxy_listener(
        eng_rt.handle(),
        upstream.addr,
        Some(Arc::clone(tls_mat)),
        spec,
        Arc::clone(&stats),
        Arc::clone(&pool),
        local_cancel.clone(),
    )
    .expect("spawn cold start proxy");

    let tasks_n = if cfg!(target_os = "android") { 12usize } else { 16usize };
    let barrier = Arc::new(tokio::sync::Barrier::new(tasks_n));
    let rec = Arc::new(Mutex::new(LatencyRecorder::new(64)));
    let err_count = Arc::new(AtomicU64::new(0));
    let tx_bytes = Arc::new(AtomicU64::new(0));
    let rx_bytes = Arc::new(AtomicU64::new(0));
    let cpu_win = PhaseCpuWindow::begin(cpu_tracker);

    io_rt.block_on(async {
        let mut handles = Vec::with_capacity(tasks_n);
        for _ in 0..tasks_n {
            let b = barrier.clone();
            let rec_c = rec.clone();
            let err_c = err_count.clone();
            let tx_c = tx_bytes.clone();
            let rx_c = rx_bytes.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let t0 = Instant::now();
                let res = tokio::time::timeout(Duration::from_secs(6), async {
                    let (mut tcp, mut enc, mut dec) = connect_bench_client(proxy_addr, spec).await?;
                    send_receive_echo_once(&mut tcp, &mut enc, &mut dec, spec, &[0x2Au8; 256]).await?;
                    let _ = tcp.shutdown().await;
                    Ok::<(), String>(())
                })
                .await;
                match res {
                    Ok(Ok(())) => {
                        rec_c.lock().record(t0.elapsed());
                        tx_c.fetch_add(512, Ordering::Relaxed);
                        rx_c.fetch_add(512, Ordering::Relaxed);
                    }
                    _ => {
                        err_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }
        for h in handles {
            let _ = h.await;
        }
    });

    local_cancel.cancel();
    std::thread::sleep(Duration::from_millis(80));
    let leaked = upstream.active_conns.load(Ordering::Relaxed) as u64;
    let (cpu_ms, cpu_pct, wakeups) = cpu_win.finish();
    let wall_ms = cpu_win.elapsed().as_millis().max(1) as u64;
    let wall_secs = wall_ms as f64 / 1000.0;
    let lat = rec.lock().summary();
    let total_rx = rx_bytes.load(Ordering::Relaxed);
    let total_mb = (total_rx as f64) / (1024.0 * 1024.0);
    let mbps = (total_rx as f64 * 8.0) / wall_secs / 1_000_000.0;
    let rps = lat.count as f64 / wall_secs;

    if let Some(cb) = progress {
        let pct = ((phase_idx as f64 + 1.0) / phase_total.max(1) as f64) * 100.0;
        cb(spec.id, phase_idx, phase_total, pct, mbps, rps, lat.p50_ms, lat.p99_ms, cpu_pct);
    }

    finalize_scenario(
        ScenarioResult {
            id: spec.id.to_string(),
            label: spec.label.to_string(),
            transport: "MTProto".to_string(),
            uplink: "ColdPool".to_string(),
            tls_enabled: true,
            padding_enabled: true,
            split_enabled: true,
            optimistic: false,
            duration_ms: wall_ms,
            bytes_tx: tx_bytes.load(Ordering::Relaxed),
            bytes_rx: total_rx,
            throughput_mbps: mbps,
            rps,
            latency_p50_ms: lat.p50_ms,
            latency_p95_ms: lat.p95_ms,
            latency_p99_ms: lat.p99_ms,
            latency_p999_ms: lat.p999_ms,
            latency_max_ms: lat.max_ms,
            engine_cpu_ms: cpu_ms,
            engine_cpu_pct: cpu_pct,
            cpu_ms_per_mb: if total_mb > 0.001 { cpu_ms / total_mb } else { 0.0 },
            wakeups,
            errors: err_count.load(Ordering::Relaxed),
            recovery_ttr_ms: None,
            pool_hits: 0,
            pool_misses: tasks_n as u64,
            rss_mb: current_rss_mb(),
            rss_delta_mb: 0.0,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: 0.0,
            timeseries: vec![TimePoint {
                t_ms: wall_ms,
                mbps,
                rps,
                cpu_pct,
                rss_mb: current_rss_mb(),
                p99_ms: lat.p99_ms,
            }],
        },
        rss_start,
        leaked,
    )
}

/// Gauntlet Stage 2: TSPU / DPI Torture (Fake post-Hello RST, Blackhole, 429 storm + 80kbps throttle, bounded failover).
#[allow(clippy::too_many_arguments)]
pub fn run_tspu_torture_scenario(
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    cancel_global: &CancellationToken,
    phase_idx: usize,
    phase_total: usize,
    progress: Option<&ProgressSink>,
) -> ScenarioResult {
    let rss_start = current_rss_mb();
    let local_cancel = cancel_global.child_token();
    let rst_up = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection {
            post_handshake_rst_count: usize::MAX,
            ..Default::default()
        },
    )
    .expect("spawn tspu rst upstream");

    let bh_up = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection {
            blackhole_count: usize::MAX,
            ..Default::default()
        },
    )
    .expect("spawn tspu bh upstream");

    let throttle_up = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::MediaStream {
            total_bytes: 64 * 1024,
            chunk_size: 8 * 1024,
            mtproto_encrypt: false,
        },
        FaultInjection {
            rtt_delay_ms: 10,
            reject_429_count: 2,
            tspu_throttle_kbps_after_kb: Some((16, 80)),
            ..Default::default()
        },
    )
    .expect("spawn tspu throttle upstream");

    let healthy_up = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::Socks5Echo { skip_init_64: false },
        FaultInjection {
            rtt_delay_ms: 5,
            ..Default::default()
        },
    )
    .expect("spawn tspu healthy upstream");

    let mut local_bal = Balancer::new();
    local_bal.update_domains_list(&[
        "tspu-rst.co.uk".to_string(),
        "tspu-bh.co.uk".to_string(),
        "tspu-slow.co.uk".to_string(),
        "tspu-clean.co.uk".to_string(),
    ]);
    let local_rec = RecoveryController::new(Duration::from_millis(5), 3);

    let cpu_win = PhaseCpuWindow::begin(cpu_tracker);
    let mut rec = LatencyRecorder::new(64);
    let mut errors = 0u64;
    let mut rx_total = 0u64;

    eng_rt.block_on(async {
        for round in 0..5u64 {
            if local_cancel.is_cancelled() {
                break;
            }
            let t0 = Instant::now();
            // 1) Post-Hello Fake RST probe
            if let Err(err) = tokio::time::timeout(
                Duration::from_millis(300),
                bench_dial_upstream_ws(rst_up.addr, Some(tls_mat), true, true, true, None),
            )
            .await
            .unwrap_or(Err(crate::ws::WsError::Other("rst timeout".into())))
            {
                if !matches!(err, crate::ws::WsError::Canceled) {
                    errors += 1;
                    local_bal.record_failure(1, 2, false, "tspu-rst.co.uk");
                    let _ = local_rec.decide_at("tspu-rst.co.uk", RecoveryCause::TlsReset, round * 50 + 10);
                }
            }

            // 2) Blackhole bounded timeout test
            if tokio::time::timeout(
                Duration::from_millis(250),
                bench_dial_upstream_ws(bh_up.addr, Some(tls_mat), true, true, true, None),
            )
            .await
            .is_err()
            {
                errors += 1;
                local_bal.record_failure(1, 2, false, "tspu-bh.co.uk");
                let _ = local_rec.decide_at("tspu-bh.co.uk", RecoveryCause::TcpTimeout, round * 50 + 20);
            }

            // 3) 429 storm -> failover to clean upstream
            if round < 2 {
                if let Err(err) = tokio::time::timeout(
                    Duration::from_millis(250),
                    bench_dial_upstream_ws(throttle_up.addr, Some(tls_mat), true, true, true, None),
                )
                .await
                .unwrap_or(Err(crate::ws::WsError::Other("429 timeout".into())))
                {
                    if crate::ws::is_http_status_error(&err, 429) || !matches!(err, crate::ws::WsError::Canceled) {
                        errors += 1;
                        local_bal.record_failure(1, 2, false, "tspu-slow.co.uk");
                        let _ = local_rec.decide_at("tspu-slow.co.uk", RecoveryCause::RateLimited429, round * 50 + 30);
                    }
                }
            }

            // 4) Switch to clean fallback
            if let Ok(Ok(ws)) = tokio::time::timeout(
                Duration::from_millis(1200),
                bench_dial_upstream_ws(healthy_up.addr, Some(tls_mat), true, true, true, None),
            )
            .await
            {
                let mut probe = Vec::new();
                encode_intermediate_frame(b"tspu-ok", &mut probe);
                if ws.send(&probe).await.is_ok() {
                    if let Ok(reply) = ws.recv_with_timeout(Duration::from_secs(2)).await {
                        rx_total += reply.len() as u64;
                        local_bal.record_useful_success(1, 2, false, "tspu-clean.co.uk");
                        local_rec.mark_success("tspu-clean.co.uk");
                        rec.record(t0.elapsed());
                    }
                }
                let _ = ws.close().await;
            }
        }
    });

    rst_up.cancel.cancel();
    bh_up.cancel.cancel();
    throttle_up.cancel.cancel();
    healthy_up.cancel.cancel();
    local_cancel.cancel();
    std::thread::sleep(Duration::from_millis(90));
    let leaked = (rst_up.active_conns.load(Ordering::Relaxed)
        + bh_up.active_conns.load(Ordering::Relaxed)
        + healthy_up.active_conns.load(Ordering::Relaxed)) as u64;

    let (cpu_ms, cpu_pct, wakeups) = cpu_win.finish();
    let wall_ms = cpu_win.elapsed().as_millis().max(1) as u64;
    let wall_secs = wall_ms as f64 / 1000.0;
    let lat = rec.summary();
    let mbps = (rx_total as f64 * 8.0) / wall_secs / 1_000_000.0;
    let rps = lat.count as f64 / wall_secs;

    if let Some(cb) = progress {
        let pct = ((phase_idx as f64 + 1.0) / phase_total.max(1) as f64) * 100.0;
        cb("tspu_torture", phase_idx, phase_total, pct, mbps, rps, lat.p50_ms, lat.p99_ms, cpu_pct);
    }

    finalize_scenario(
        ScenarioResult {
            id: "tspu_torture".to_string(),
            label: "TSPU / DPI Torture".to_string(),
            transport: "TLS-Split".to_string(),
            uplink: "Impaired+429".to_string(),
            tls_enabled: true,
            padding_enabled: true,
            split_enabled: true,
            optimistic: true,
            duration_ms: wall_ms,
            bytes_tx: rx_total,
            bytes_rx: rx_total,
            throughput_mbps: mbps,
            rps,
            latency_p50_ms: lat.p50_ms,
            latency_p95_ms: lat.p95_ms,
            latency_p99_ms: lat.p99_ms,
            latency_p999_ms: lat.p999_ms,
            latency_max_ms: lat.max_ms,
            engine_cpu_ms: cpu_ms,
            engine_cpu_pct: cpu_pct,
            cpu_ms_per_mb: if rx_total > 0 { cpu_ms / (rx_total as f64 / (1024.0 * 1024.0)) } else { 0.0 },
            wakeups,
            errors,
            recovery_ttr_ms: Some(lat.p95_ms),
            pool_hits: 0,
            pool_misses: errors,
            rss_mb: current_rss_mb(),
            rss_delta_mb: 0.0,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: 0.0,
            timeseries: vec![TimePoint {
                t_ms: wall_ms,
                mbps,
                rps,
                cpu_pct,
                rss_mb: current_rss_mb(),
                p99_ms: lat.p99_ms,
            }],
        },
        rss_start,
        leaked,
    )
}

/// Gauntlet Stage 3: Dirty Cellular simulation (high jitter + 13-byte fragmented writes + stalls).
#[allow(clippy::too_many_arguments)]
pub fn run_dirty_cellular_scenario(
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    duration: Duration,
    cancel_global: &CancellationToken,
    phase_idx: usize,
    phase_total: usize,
    progress: Option<&ProgressSink>,
) -> ScenarioResult {
    let rss_start = current_rss_mb();
    let local_cancel = cancel_global.child_token();
    let stats = Arc::new(Stats::default());
    let pool = IsolatedPool::new();
    let spec = IsolatedPipelineSpec {
        id: "dirty_cellular",
        label: "Dirty Cellular (13B)",
        is_socks5: true,
        is_flowseal: false,
        is_faketls: false,
        optimistic_socks5: true,
        use_tls: true,
        tls_padding: true,
        tls_split: false,
        warm_pool: true,
        is_media: false,
    };

    let upstream = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection {
            rtt_delay_ms: 14,
            jitter_ms: 48,
            max_write_fragment: 13,
            chunk_stall_ms: 60,
            ..Default::default()
        },
    )
    .expect("spawn dirty cellular upstream");

    eng_rt.block_on(prewarm_pool(&pool, 4, upstream.addr, Some(tls_mat), spec));
    let proxy_addr = spawn_isolated_proxy_listener(
        eng_rt.handle(),
        upstream.addr,
        Some(Arc::clone(tls_mat)),
        spec,
        Arc::clone(&stats),
        Arc::clone(&pool),
        local_cancel.clone(),
    )
    .expect("spawn dirty cellular proxy");

    let stop_flag = Arc::new(AtomicBool::new(false));
    let total_rec = Arc::new(Mutex::new(LatencyRecorder::new(1024)));
    let err_count = Arc::new(AtomicU64::new(0));
    let tx_bytes = Arc::new(AtomicU64::new(0));
    let rx_bytes = Arc::new(AtomicU64::new(0));

    let cpu_win = PhaseCpuWindow::begin(cpu_tracker);
    let mut handles = Vec::with_capacity(4);
    for _ in 0..4usize {
        let stop = Arc::clone(&stop_flag);
        let rec_c = Arc::clone(&total_rec);
        let err_c = Arc::clone(&err_count);
        let tx_c = Arc::clone(&tx_bytes);
        let rx_c = Arc::clone(&rx_bytes);
        let c_tok = local_cancel.clone();
        handles.push(io_rt.spawn(async move {
            let Ok((mut tcp, mut enc, mut dec)) = connect_bench_client(proxy_addr, spec).await else {
                err_c.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let payload = vec![0x3Cu8; 1024];
            let mut local_rtts = Vec::with_capacity(32);
            while !stop.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                let t0 = Instant::now();
                if send_receive_echo_once(&mut tcp, &mut enc, &mut dec, spec, &payload).await.is_err() {
                    err_c.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                local_rtts.push(t0.elapsed());
                tx_c.fetch_add(1024, Ordering::Relaxed);
                rx_c.fetch_add(1024, Ordering::Relaxed);
                if local_rtts.len() >= 16 {
                    let mut guard = rec_c.lock();
                    for d in local_rtts.drain(..) {
                        guard.record(d);
                    }
                }
            }
            if !local_rtts.is_empty() {
                let mut guard = rec_c.lock();
                for d in local_rtts {
                    guard.record(d);
                }
            }
            let _ = tcp.shutdown().await;
        }));
    }

    let mut timeseries = Vec::new();
    let mut prev_rx = 0u64;
    let mut prev_cpu_ns = cpu_tracker.snapshot().0;
    let mut prev_t = Instant::now();
    let end_at = Instant::now() + duration;
    while Instant::now() < end_at && !cancel_global.is_cancelled() {
        std::thread::sleep(Duration::from_millis(250).min(end_at.saturating_duration_since(Instant::now())));
        let dt = prev_t.elapsed().as_secs_f64().max(1e-6);
        let now_rx = rx_bytes.load(Ordering::Relaxed);
        let d_rx = now_rx.saturating_sub(prev_rx);
        prev_rx = now_rx;
        let (now_cpu_ns, _) = cpu_tracker.snapshot();
        let d_cpu_ns = now_cpu_ns.saturating_sub(prev_cpu_ns);
        prev_cpu_ns = now_cpu_ns;
        prev_t = Instant::now();
        let mbps = (d_rx as f64 * 8.0) / dt / 1_000_000.0;
        let cpu_pct = (((d_cpu_ns as f64 / 1e9) / dt) / logical_cpu_cores()) * 100.0;
        let lat_snap = total_rec.lock().summary();
        let elapsed_ms = cpu_win.elapsed().as_millis() as u64;
        timeseries.push(TimePoint {
            t_ms: elapsed_ms,
            mbps,
            rps: (d_rx as f64 / 1024.0) / dt,
            cpu_pct,
            rss_mb: current_rss_mb(),
            p99_ms: lat_snap.p99_ms,
        });
        if let Some(cb) = progress {
            let frac = (cpu_win.elapsed().as_secs_f64() / duration.as_secs_f64().max(0.1)).min(1.0);
            let pct = ((phase_idx as f64 + frac) / phase_total.max(1) as f64) * 100.0;
            cb(spec.id, phase_idx, phase_total, pct, mbps, (d_rx as f64 / 1024.0) / dt, lat_snap.p50_ms, lat_snap.p99_ms, cpu_pct);
        }
    }

    stop_flag.store(true, Ordering::Release);
    io_rt.block_on(async {
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
    });
    local_cancel.cancel();
    std::thread::sleep(Duration::from_millis(60));
    let leaked = upstream.active_conns.load(Ordering::Relaxed) as u64;

    let (cpu_ms, cpu_pct, wakeups) = cpu_win.finish();
    let wall_ms = cpu_win.elapsed().as_millis().max(1) as u64;
    let total_rx = rx_bytes.load(Ordering::Relaxed);
    let wall_secs = wall_ms as f64 / 1000.0;
    let total_mb = total_rx as f64 / (1024.0 * 1024.0);
    let lat = total_rec.lock().summary();

    finalize_scenario(
        ScenarioResult {
            id: spec.id.to_string(),
            label: spec.label.to_string(),
            transport: "SOCKS5".to_string(),
            uplink: "13B-Frag+Jitter".to_string(),
            tls_enabled: true,
            padding_enabled: true,
            split_enabled: false,
            optimistic: true,
            duration_ms: wall_ms,
            bytes_tx: tx_bytes.load(Ordering::Relaxed),
            bytes_rx: total_rx,
            throughput_mbps: (total_rx as f64 * 8.0) / wall_secs / 1_000_000.0,
            rps: lat.count as f64 / wall_secs.max(1e-6),
            latency_p50_ms: lat.p50_ms,
            latency_p95_ms: lat.p95_ms,
            latency_p99_ms: lat.p99_ms,
            latency_p999_ms: lat.p999_ms,
            latency_max_ms: lat.max_ms,
            engine_cpu_ms: cpu_ms,
            engine_cpu_pct: cpu_pct,
            cpu_ms_per_mb: if total_mb > 0.005 { cpu_ms / total_mb } else { 0.0 },
            wakeups,
            errors: err_count.load(Ordering::Relaxed),
            recovery_ttr_ms: None,
            pool_hits: pool.hits.load(Ordering::Relaxed),
            pool_misses: pool.misses.load(Ordering::Relaxed),
            rss_mb: current_rss_mb(),
            rss_delta_mb: 0.0,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: 0.0,
            timeseries,
        },
        rss_start,
        leaked,
    )
}

/// Gauntlet Stage 4: Mixed Chat + Heavy Media Flood + Abrupt Cancel Storm (detects chat starvation & memory/task leaks).
#[allow(clippy::too_many_arguments)]
pub fn run_mixed_stampede_scenario(
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    duration: Duration,
    cancel_global: &CancellationToken,
    phase_idx: usize,
    phase_total: usize,
    progress: Option<&ProgressSink>,
) -> (ScenarioResult, f64) {
    let rss_start = current_rss_mb();
    let local_cancel = cancel_global.child_token();
    let stats = Arc::new(Stats::default());
    let chat_pool = IsolatedPool::new();
    let media_pool = IsolatedPool::new();
    let budget = DialBudgetManager::new_with_limits(4, 1);

    let chat_spec = IsolatedPipelineSpec {
        id: "mixed_chat",
        label: "Mixed Chat",
        is_socks5: true,
        is_flowseal: false,
        is_faketls: false,
        optimistic_socks5: true,
        use_tls: true,
        tls_padding: true,
        tls_split: false,
        warm_pool: true,
        is_media: false,
    };
    let media_spec = IsolatedPipelineSpec {
        id: "mixed_media",
        label: "Mixed Media",
        is_socks5: true,
        is_flowseal: false,
        is_faketls: false,
        optimistic_socks5: true,
        use_tls: true,
        tls_padding: true,
        tls_split: false,
        warm_pool: true,
        is_media: true,
    };

    let chat_up = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection {
            rtt_delay_ms: 4,
            ..Default::default()
        },
    )
    .expect("spawn mixed chat upstream");
    let media_up = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::MediaStream {
            total_bytes: 2 * 1024 * 1024,
            chunk_size: 32 * 1024,
            mtproto_encrypt: false,
        },
        FaultInjection::default(),
    )
    .expect("spawn mixed media upstream");

    eng_rt.block_on(prewarm_pool(&chat_pool, 4, chat_up.addr, Some(tls_mat), chat_spec));
    eng_rt.block_on(prewarm_pool(&media_pool, 6, media_up.addr, Some(tls_mat), media_spec));

    let chat_proxy = spawn_isolated_proxy_listener(
        eng_rt.handle(),
        chat_up.addr,
        Some(Arc::clone(tls_mat)),
        chat_spec,
        Arc::clone(&stats),
        Arc::clone(&chat_pool),
        local_cancel.clone(),
    )
    .expect("spawn mixed chat proxy");
    let media_proxy = spawn_isolated_proxy_listener(
        eng_rt.handle(),
        media_up.addr,
        Some(Arc::clone(tls_mat)),
        media_spec,
        Arc::clone(&stats),
        Arc::clone(&media_pool),
        local_cancel.clone(),
    )
    .expect("spawn mixed media proxy");

    // Step A: Baseline Chat p99 under DialBudget UserFlow
    let base_rec = Arc::new(Mutex::new(LatencyRecorder::new(256)));
    io_rt.block_on(async {
        if let Ok((mut tcp, mut enc, mut dec)) = connect_bench_client(chat_proxy, chat_spec).await {
            for _ in 0..40 {
                let t0 = Instant::now();
                let _permit = budget.acquire(FlowCategory::UserFlow, Some(&local_cancel)).await;
                if send_receive_echo_once(&mut tcp, &mut enc, &mut dec, chat_spec, &[0x44u8; 256]).await.is_ok() {
                    base_rec.lock().record(t0.elapsed());
                }
            }
            let _ = tcp.shutdown().await;
        }
    });
    let base_p99 = base_rec.lock().summary().p99_ms.max(0.5);

    // Step B: Mixed Storm (Chat + 6x Media Flood + Abrupt Cancel Storm)
    let stop_flag = Arc::new(AtomicBool::new(false));
    let chat_loaded_rec = Arc::new(Mutex::new(LatencyRecorder::new(1024)));
    let err_count = Arc::new(AtomicU64::new(0));
    let rx_bytes = Arc::new(AtomicU64::new(0));
    let tx_bytes = Arc::new(AtomicU64::new(0));
    let cpu_win = PhaseCpuWindow::begin(cpu_tracker);
    let mut handles = Vec::new();

    // 4 chat priority workers
    for _ in 0..4usize {
        let stop = Arc::clone(&stop_flag);
        let rec_c = Arc::clone(&chat_loaded_rec);
        let err_c = Arc::clone(&err_count);
        let rx_c = Arc::clone(&rx_bytes);
        let tx_c = Arc::clone(&tx_bytes);
        let b_c = budget.clone();
        let c_tok = local_cancel.clone();
        handles.push(io_rt.spawn(async move {
            let Ok((mut tcp, mut enc, mut dec)) = connect_bench_client(chat_proxy, chat_spec).await else {
                err_c.fetch_add(1, Ordering::Relaxed);
                return;
            };
            while !stop.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                let t0 = Instant::now();
                let permit = b_c.acquire(FlowCategory::UserFlow, Some(&c_tok)).await;
                let ok = send_receive_echo_once(&mut tcp, &mut enc, &mut dec, chat_spec, &[0x55u8; 512]).await.is_ok();
                drop(permit);
                if ok {
                    rec_c.lock().record(t0.elapsed());
                    tx_c.fetch_add(512, Ordering::Relaxed);
                    rx_c.fetch_add(512, Ordering::Relaxed);
                } else {
                    err_c.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let _ = tcp.shutdown().await;
        }));
    }

    // 4 heavy background media workers
    for _ in 0..4usize {
        let stop = Arc::clone(&stop_flag);
        let rx_c = Arc::clone(&rx_bytes);
        let b_c = budget.clone();
        let c_tok = local_cancel.clone();
        handles.push(io_rt.spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            while !stop.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                let Ok(_permit) = b_c.acquire(FlowCategory::Background, Some(&c_tok)).await else {
                    break;
                };
                if let Ok((mut tcp, mut _enc, mut _dec)) = connect_bench_client(media_proxy, media_spec).await {
                    let mut trig = Vec::new();
                    encode_intermediate_frame(&[0x11u8; 60], &mut trig);
                    if tcp.write_all(&trig).await.is_ok() {
                        while !stop.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                            match tcp.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    rx_c.fetch_add(n as u64, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                    let _ = tcp.shutdown().await;
                }
            }
        }));
    }

    // 2 abrupt cancellation storm tasks (connect -> read partial -> drop mid-flight)
    for _ in 0..2usize {
        let stop = Arc::clone(&stop_flag);
        let rx_c = Arc::clone(&rx_bytes);
        let c_tok = local_cancel.clone();
        handles.push(io_rt.spawn(async move {
            let mut buf = vec![0u8; 32 * 1024];
            while !stop.load(Ordering::Relaxed) && !c_tok.is_cancelled() {
                if let Ok((mut tcp, _enc, _dec)) = connect_bench_client(media_proxy, media_spec).await {
                    let mut trig = Vec::new();
                    encode_intermediate_frame(&[0x19u8; 60], &mut trig);
                    let _ = tcp.write_all(&trig).await;
                    let mut read_acc = 0usize;
                    while read_acc < 96 * 1024 {
                        match tcp.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                read_acc += n;
                                rx_c.fetch_add(n as u64, Ordering::Relaxed);
                            }
                        }
                    }
                    drop(tcp); // abrupt socket reset mid-stream!
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        }));
    }

    let mut timeseries = Vec::new();
    let mut prev_rx = 0u64;
    let mut prev_cpu_ns = cpu_tracker.snapshot().0;
    let mut prev_t = Instant::now();
    let end_at = Instant::now() + duration;
    while Instant::now() < end_at && !cancel_global.is_cancelled() {
        std::thread::sleep(Duration::from_millis(250).min(end_at.saturating_duration_since(Instant::now())));
        let dt = prev_t.elapsed().as_secs_f64().max(1e-6);
        let now_rx = rx_bytes.load(Ordering::Relaxed);
        let d_rx = now_rx.saturating_sub(prev_rx);
        prev_rx = now_rx;
        let (now_cpu_ns, _) = cpu_tracker.snapshot();
        let d_cpu_ns = now_cpu_ns.saturating_sub(prev_cpu_ns);
        prev_cpu_ns = now_cpu_ns;
        prev_t = Instant::now();
        let mbps = (d_rx as f64 * 8.0) / dt / 1_000_000.0;
        let cpu_pct = (((d_cpu_ns as f64 / 1e9) / dt) / logical_cpu_cores()) * 100.0;
        let chat_snap = chat_loaded_rec.lock().summary();
        let elapsed_ms = cpu_win.elapsed().as_millis() as u64;
        timeseries.push(TimePoint {
            t_ms: elapsed_ms,
            mbps,
            rps: chat_snap.count as f64 / cpu_win.elapsed().as_secs_f64().max(0.1),
            cpu_pct,
            rss_mb: current_rss_mb(),
            p99_ms: chat_snap.p99_ms,
        });
        if let Some(cb) = progress {
            let frac = (cpu_win.elapsed().as_secs_f64() / duration.as_secs_f64().max(0.1)).min(1.0);
            let pct = ((phase_idx as f64 + frac) / phase_total.max(1) as f64) * 100.0;
            cb("mixed_stampede", phase_idx, phase_total, pct, mbps, chat_snap.count as f64 / cpu_win.elapsed().as_secs_f64().max(0.1), chat_snap.p50_ms, chat_snap.p99_ms, cpu_pct);
        }
    }

    stop_flag.store(true, Ordering::Release);
    io_rt.block_on(async {
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
    });
    local_cancel.cancel();
    std::thread::sleep(Duration::from_millis(180));
    let leaked = (chat_up.active_conns.load(Ordering::Relaxed) + media_up.active_conns.load(Ordering::Relaxed)) as u64;

    let (cpu_ms, cpu_pct, wakeups) = cpu_win.finish();
    let wall_ms = cpu_win.elapsed().as_millis().max(1) as u64;
    let wall_secs = wall_ms as f64 / 1000.0;
    let total_rx = rx_bytes.load(Ordering::Relaxed);
    let total_mb = total_rx as f64 / (1024.0 * 1024.0);
    let chat_lat = chat_loaded_rec.lock().summary();
    let starvation_ratio = (chat_lat.p99_ms / base_p99).max(0.1);

    (
        finalize_scenario(
            ScenarioResult {
                id: "mixed_stampede".to_string(),
                label: "Mixed + Cancel Storm".to_string(),
                transport: "SOCKS5".to_string(),
                uplink: "Mixed+Cancels".to_string(),
                tls_enabled: true,
                padding_enabled: true,
                split_enabled: false,
                optimistic: true,
                duration_ms: wall_ms,
                bytes_tx: tx_bytes.load(Ordering::Relaxed),
                bytes_rx: total_rx,
                throughput_mbps: (total_rx as f64 * 8.0) / wall_secs / 1_000_000.0,
                rps: chat_lat.count as f64 / wall_secs.max(1e-6),
                latency_p50_ms: chat_lat.p50_ms,
                latency_p95_ms: chat_lat.p95_ms,
                latency_p99_ms: chat_lat.p99_ms,
                latency_p999_ms: chat_lat.p999_ms,
                latency_max_ms: chat_lat.max_ms,
                engine_cpu_ms: cpu_ms,
                engine_cpu_pct: cpu_pct,
                cpu_ms_per_mb: if total_mb > 0.01 { cpu_ms / total_mb } else { 0.0 },
                wakeups,
                errors: err_count.load(Ordering::Relaxed),
                recovery_ttr_ms: None,
                pool_hits: media_pool.hits.load(Ordering::Relaxed) + chat_pool.hits.load(Ordering::Relaxed),
                pool_misses: media_pool.misses.load(Ordering::Relaxed) + chat_pool.misses.load(Ordering::Relaxed),
                rss_mb: current_rss_mb(),
                rss_delta_mb: 0.0,
                active_tasks_leaked: 0,
                wakeup_rate_per_sec: 0.0,
                timeseries,
            },
            rss_start,
            leaked,
        ),
        starvation_ratio,
    )
}

/// Gauntlet Stage 5: Rapid Wi-Fi <-> LTE <-> Offline network generation churn.
#[allow(clippy::too_many_arguments)]
pub fn run_generation_churn_scenario(
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    rounds: usize,
    cancel_global: &CancellationToken,
    phase_idx: usize,
    phase_total: usize,
    progress: Option<&ProgressSink>,
) -> ScenarioResult {
    let rss_start = current_rss_mb();
    let local_cancel = cancel_global.child_token();
    let stats = Arc::new(Stats::default());
    let budget = DialBudgetManager::new_with_limits(4, 2);
    let mut bal = Balancer::new();
    bal.update_domains_list(&["node1.co.uk".to_string(), "node2.co.uk".to_string()]);
    let upstream = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection {
            rtt_delay_ms: 4,
            ..Default::default()
        },
    )
    .expect("spawn gen churn upstream");

    let spec = IsolatedPipelineSpec {
        id: "generation_churn",
        label: "Net Generation Churn",
        is_socks5: true,
        is_flowseal: false,
        is_faketls: false,
        optimistic_socks5: true,
        use_tls: true,
        tls_padding: true,
        tls_split: false,
        warm_pool: true,
        is_media: false,
    };

    let cpu_win = PhaseCpuWindow::begin(cpu_tracker);
    let mut rec = LatencyRecorder::new(128);
    let mut errors = 0u64;
    let mut total_rx = 0u64;

    for r in 1..=rounds.max(3) {
        if local_cancel.is_cancelled() {
            break;
        }
        let gen_id = r as u64 + 100;
        budget.notify_generation_change(gen_id);
        bal.notify_generation_change(gen_id);

        let pool = IsolatedPool::new();
        let gen_cancel = local_cancel.child_token();
        let proxy_addr = spawn_isolated_proxy_listener(
            eng_rt.handle(),
            upstream.addr,
            Some(Arc::clone(tls_mat)),
            spec,
            Arc::clone(&stats),
            Arc::clone(&pool),
            gen_cancel.clone(),
        )
        .expect("spawn churn proxy");

        eng_rt.block_on(prewarm_pool(&pool, 2, upstream.addr, Some(tls_mat), spec));
        let t0 = Instant::now();
        let ok = io_rt.block_on(async {
            let _permit = budget.acquire(FlowCategory::UserFlow, Some(&gen_cancel)).await;
            if let Ok((mut tcp, mut enc, mut dec)) = connect_bench_client(proxy_addr, spec).await {
                if send_receive_echo_once(&mut tcp, &mut enc, &mut dec, spec, &[0x66u8; 512]).await.is_ok() {
                    let _ = tcp.shutdown().await;
                    return true;
                }
            }
            false
        });
        if ok {
            rec.record(t0.elapsed());
            total_rx += 512;
        } else {
            errors += 1;
        }
        eng_rt.block_on(async {
            while let Some(ws) = pool.try_pop() {
                ws.close().await;
            }
        });
        gen_cancel.cancel();

        if let Some(cb) = progress {
            let pct = ((phase_idx as f64 + (r as f64 / rounds.max(3) as f64)) / phase_total.max(1) as f64) * 100.0;
            let lat_s = rec.summary();
            cb("generation_churn", phase_idx, phase_total, pct, 0.0, r as f64, lat_s.p50_ms, lat_s.p99_ms, 0.0);
        }
    }

    local_cancel.cancel();
    std::thread::sleep(Duration::from_millis(120));
    let leaked = upstream.active_conns.load(Ordering::Relaxed) as u64;
    let (cpu_ms, cpu_pct, wakeups) = cpu_win.finish();
    let wall_ms = cpu_win.elapsed().as_millis().max(1) as u64;
    let wall_secs = wall_ms as f64 / 1000.0;
    let lat = rec.summary();

    finalize_scenario(
        ScenarioResult {
            id: "generation_churn".to_string(),
            label: "Net Generation Churn".to_string(),
            transport: "SOCKS5".to_string(),
            uplink: "Handover".to_string(),
            tls_enabled: true,
            padding_enabled: true,
            split_enabled: false,
            optimistic: true,
            duration_ms: wall_ms,
            bytes_tx: total_rx,
            bytes_rx: total_rx,
            throughput_mbps: (total_rx as f64 * 8.0) / wall_secs / 1_000_000.0,
            rps: lat.count as f64 / wall_secs.max(1e-6),
            latency_p50_ms: lat.p50_ms,
            latency_p95_ms: lat.p95_ms,
            latency_p99_ms: lat.p99_ms,
            latency_p999_ms: lat.p999_ms,
            latency_max_ms: lat.max_ms,
            engine_cpu_ms: cpu_ms,
            engine_cpu_pct: cpu_pct,
            cpu_ms_per_mb: if total_rx > 0 { cpu_ms / (total_rx as f64 / (1024.0 * 1024.0)) } else { 0.0 },
            wakeups,
            errors,
            recovery_ttr_ms: Some(lat.p95_ms),
            pool_hits: 0,
            pool_misses: errors,
            rss_mb: current_rss_mb(),
            rss_delta_mb: 0.0,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: 0.0,
            timeseries: Vec::new(),
        },
        rss_start,
        leaked,
    )
}

/// Stage 6 & Dedicated Offline Battery Torture: stresses dead-network reconnect behavior,
/// RecoveryController cooldowns, wakeup rate, CPU drain, and instant first-byte recovery once online.
#[allow(clippy::too_many_arguments)]
pub fn run_offline_battery_scenario(
    eng_rt: &tokio::runtime::Runtime,
    io_rt: &tokio::runtime::Runtime,
    tls_mat: &Arc<IsolatedTlsMaterial>,
    cpu_tracker: &Arc<EngineCpuTracker>,
    duration: Duration,
    device_offline_confirmed: bool,
    cancel_global: &CancellationToken,
    phase_idx: usize,
    phase_total: usize,
    progress: Option<&ProgressSink>,
) -> ScenarioResult {
    let rss_start = current_rss_mb();
    let local_cancel = cancel_global.child_token();

    // Closed dead port for immediate ECONNREFUSED + perpetual blackhole upstream
    let dead_port_addr = {
        let tmp = std::net::TcpListener::bind("127.0.0.1:0").expect("bind temp dead port");
        tmp.local_addr().expect("dead local addr")
    };
    let bh_upstream = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::Socks5Echo { skip_init_64: true },
        FaultInjection {
            blackhole_count: usize::MAX,
            ..Default::default()
        },
    )
    .expect("spawn offline blackhole upstream");

    let local_rec = RecoveryController::new(Duration::from_secs(15), 3);
    let mut local_bal = Balancer::new();
    local_bal.update_domains_list(&["offline-node.co.uk".to_string()]);
    let attempts_total = Arc::new(AtomicU64::new(0));
    let actual_dials = Arc::new(AtomicU64::new(0));
    let suppressed_dials = Arc::new(AtomicU64::new(0));

    let cpu_win = PhaseCpuWindow::begin(cpu_tracker);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let c_loop = local_cancel.clone();
    let s_flag = Arc::clone(&stop_flag);
    let att_c = Arc::clone(&attempts_total);
    let dial_c = Arc::clone(&actual_dials);
    let sup_c = Arc::clone(&suppressed_dials);
    let tls_c = Arc::clone(tls_mat);
    let bh_addr = bh_upstream.addr;

    // Run client + engine dial loop across the offline window
    let loop_handle = eng_rt.spawn(async move {
        let mut iter = 0u64;
        while !s_flag.load(Ordering::Relaxed) && !c_loop.is_cancelled() {
            iter += 1;
            att_c.fetch_add(1, Ordering::Relaxed);
            let now_ms = iter * 350;
            let decision = local_rec.decide_at("offline-node.co.uk", RecoveryCause::TcpTimeout, now_ms);
            if decision.suppressed_by_cooldown {
                sup_c.fetch_add(1, Ordering::Relaxed);
            } else {
                dial_c.fetch_add(1, Ordering::Relaxed);
                if iter.is_multiple_of(2) {
                    // ECONNREFUSED attempt
                    let _ = tokio::net::TcpStream::connect(dead_port_addr).await;
                } else {
                    // Blackhole bounded dial
                    let _ = tokio::time::timeout(
                        Duration::from_millis(200),
                        bench_dial_upstream_ws(bh_addr, Some(&tls_c), true, true, true, None),
                    )
                    .await;
                }
                if device_offline_confirmed && !cfg!(test) && iter % 10 == 1 {
                    let _ = crate::prober::probe_transport_health(3, "149.154.167.51", 500).await;
                }
            }
            tokio::select! {
                _ = c_loop.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(350)) => {}
            }
        }
    });

    let mut timeseries = Vec::new();
    let mut prev_cpu_ns = cpu_tracker.snapshot().0;
    let mut prev_t = Instant::now();
    let end_at = Instant::now() + duration;
    while Instant::now() < end_at && !cancel_global.is_cancelled() {
        std::thread::sleep(Duration::from_millis(500).min(end_at.saturating_duration_since(Instant::now())));
        let dt = prev_t.elapsed().as_secs_f64().max(1e-6);
        let (now_cpu_ns, _) = cpu_tracker.snapshot();
        let d_cpu_ns = now_cpu_ns.saturating_sub(prev_cpu_ns);
        prev_cpu_ns = now_cpu_ns;
        prev_t = Instant::now();
        let cpu_pct = (((d_cpu_ns as f64 / 1e9) / dt) / logical_cpu_cores()) * 100.0;
        let elapsed_ms = cpu_win.elapsed().as_millis() as u64;
        let dials_val = actual_dials.load(Ordering::Relaxed) as f64;
        timeseries.push(TimePoint {
            t_ms: elapsed_ms,
            mbps: 0.0,
            rps: dials_val / cpu_win.elapsed().as_secs_f64().max(0.5),
            cpu_pct,
            rss_mb: current_rss_mb(),
            p99_ms: 0.0,
        });
        if let Some(cb) = progress {
            let frac = (cpu_win.elapsed().as_secs_f64() / duration.as_secs_f64().max(0.1)).min(1.0);
            let pct = ((phase_idx as f64 + frac) / phase_total.max(1) as f64) * 100.0;
            cb("offline_battery", phase_idx, phase_total, pct, 0.0, dials_val / cpu_win.elapsed().as_secs_f64().max(0.5), 0.0, 0.0, cpu_pct);
        }
    }

    stop_flag.store(true, Ordering::Release);
    eng_rt.block_on(async {
        let _ = tokio::time::timeout(Duration::from_secs(2), loop_handle).await;
    });
    bh_upstream.cancel.cancel();

    // Network comes back online: measure First-Successful-Byte Recovery TTR
    let good_upstream = spawn_mock_upstream(
        io_rt.handle(),
        Some(TlsAcceptor::from(tls_mat.server_config.clone())),
        UpstreamBehavior::Socks5Echo { skip_init_64: false },
        FaultInjection {
            rtt_delay_ms: 4,
            ..Default::default()
        },
    )
    .expect("spawn post-offline recovery upstream");
    let t_recover = Instant::now();
    let recovered_ok = eng_rt.block_on(async {
        if let Ok(Ok(ws)) = tokio::time::timeout(
            Duration::from_secs(3),
            bench_dial_upstream_ws(good_upstream.addr, Some(tls_mat), true, true, true, None),
        )
        .await
        {
            let mut probe = Vec::new();
            encode_intermediate_frame(b"wake", &mut probe);
            if ws.send(&probe).await.is_ok()
                && ws.recv_with_timeout(Duration::from_secs(2)).await.is_ok()
            {
                let _ = ws.close().await;
                return true;
            }
        }
        false
    });
    let recovery_ttr_ms = if recovered_ok {
        t_recover.elapsed().as_secs_f64() * 1000.0
    } else {
        3000.0
    };
    good_upstream.cancel.cancel();
    local_cancel.cancel();
    std::thread::sleep(Duration::from_millis(80));
    let leaked = (bh_upstream.active_conns.load(Ordering::Relaxed) + good_upstream.active_conns.load(Ordering::Relaxed)) as u64;

    let (cpu_ms, cpu_pct, wakeups) = cpu_win.finish();
    let wall_ms = cpu_win.elapsed().as_millis().max(1) as u64;
    let wall_secs = wall_ms as f64 / 1000.0;
    let dials_done = actual_dials.load(Ordering::Relaxed);

    finalize_scenario(
        ScenarioResult {
            id: "offline_battery".to_string(),
            label: "Offline Battery Spin".to_string(),
            transport: "DeadNet".to_string(),
            uplink: if device_offline_confirmed { "OS-Offline" } else { "Blackhole" }.to_string(),
            tls_enabled: true,
            padding_enabled: true,
            split_enabled: false,
            optimistic: true,
            duration_ms: wall_ms,
            bytes_tx: 0,
            bytes_rx: 0,
            throughput_mbps: 0.0,
            rps: dials_done as f64 / wall_secs.max(1e-6),
            latency_p50_ms: recovery_ttr_ms,
            latency_p95_ms: recovery_ttr_ms,
            latency_p99_ms: recovery_ttr_ms,
            latency_p999_ms: recovery_ttr_ms,
            latency_max_ms: recovery_ttr_ms,
            engine_cpu_ms: cpu_ms,
            engine_cpu_pct: cpu_pct,
            cpu_ms_per_mb: 0.0,
            wakeups,
            errors: dials_done,
            recovery_ttr_ms: Some(recovery_ttr_ms),
            pool_hits: suppressed_dials.load(Ordering::Relaxed),
            pool_misses: dials_done,
            rss_mb: current_rss_mb(),
            rss_delta_mb: 0.0,
            active_tasks_leaked: 0,
            wakeup_rate_per_sec: 0.0,
            timeseries,
        },
        rss_start,
        leaked,
    )
}

pub fn compute_dial_budget_concurrency(cfg: &BenchConfig) -> usize {
    if let Some(c) = cfg.concurrency {
        return c.clamp(1, 32);
    }
    let _budget_check = std::mem::size_of::<DialBudgetManager>();
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    if cfg!(target_os = "android") {
        (cores / 2).clamp(4, 8)
    } else {
        cores.clamp(4, 16)
    }
}
