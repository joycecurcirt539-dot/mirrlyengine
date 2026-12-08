#![cfg(feature = "heartbeat-test-utils")]

use mirrlyengine::bridge::BridgeActivity;
use mirrlyengine::cfproxy::{
    cached_resolved_ips, cf_connect_domain_with_category, clear_doh_cache,
    is_uplink_temporarily_blocked, record_uplink_failure, record_uplink_success,
    reset_global_uplink_backoff, resolve_dual_stack_ips, try_acquire_uplink_dial,
};
use mirrlyengine::config::{CFPROXY, CFPROXY_ENABLED};
use mirrlyengine::crypto::{new_aes_ctr, MsgSplitter};
use mirrlyengine::network_profile::{apply_profile, get_profile, is_network_offline, NetworkProfile};
use mirrlyengine::ws::{
    compute_sec_websocket_accept, ws_connect_happy_eyeballs_split_with_tls,
    ws_handshake_plain_ext, HeartbeatPolicy, WsError,
};
use mirrlyengine::{
    OnScreenWakeup, SetNetworkProfileJson, SetScreenState, SetSecret, SetSocks5Optimistic,
    SetTlsEnabled, SetWsHttpFallbackEnabled, StartProxy, StartSocks5Proxy, StopProxy,
    WarmupWsPool, GetMtprotoListenPort, GetSocks5ListenPort,
};
use std::ffi::CString;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

static TEST_LOCK: AsyncMutex<()> = AsyncMutex::const_new(());

struct EnvRestoreGuard {
    prev_profile: NetworkProfile,
    prev_user_domain: String,
    prev_domains: Vec<String>,
    prev_cf_enabled: bool,
    prev_tls: i32,
    prev_http_fallback: i32,
    prev_optimistic: i32,
}

impl EnvRestoreGuard {
    fn new() -> Self {
        let cfg = CFPROXY.read();
        Self {
            prev_profile: get_profile(),
            prev_user_domain: cfg.user_domain.clone(),
            prev_domains: cfg.domains.clone(),
            prev_cf_enabled: CFPROXY_ENABLED.load(Ordering::Relaxed),
            prev_tls: mirrlyengine::IsTlsEnabled(),
            prev_http_fallback: mirrlyengine::IsWsHttpFallbackEnabled(),
            prev_optimistic: mirrlyengine::IsSocks5Optimistic(),
        }
    }
}

impl Drop for EnvRestoreGuard {
    fn drop(&mut self) {
        StopProxy();
        let mut restored = self.prev_profile.clone();
        let cur_gen = get_profile().generation;
        if restored.generation < cur_gen {
            restored.generation = cur_gen + 1;
        }
        apply_profile(restored);
        {
            let mut cfg = CFPROXY.write();
            cfg.user_domain = self.prev_user_domain.clone();
            cfg.domains = self.prev_domains.clone();
        }
        CFPROXY_ENABLED.store(self.prev_cf_enabled, Ordering::Relaxed);
        SetTlsEnabled(self.prev_tls);
        SetWsHttpFallbackEnabled(self.prev_http_fallback);
        SetSocks5Optimistic(self.prev_optimistic);
        reset_global_uplink_backoff();
        clear_doh_cache();
    }
}

fn set_offline_profile() {
    let mut offline = get_profile();
    offline.generation += 1;
    offline.validated = false;
    offline.suspended = true;
    offline.transport = "NONE".to_string();
    offline.cellular = false;
    offline.wifi = false;
    offline.screen_on = true;
    apply_profile(offline);
}

#[tokio::test]
async fn offline_gate_short_circuits_dns_dials_and_wakeups_without_io() {
    let _lock = TEST_LOCK.lock().await;
    let _restore = EnvRestoreGuard::new();

    clear_doh_cache();
    reset_global_uplink_backoff();
    set_offline_profile();
    assert!(is_network_offline());

    // Calling screen wake / warmup hooks while offline must be a no-op with zero sockets or DNS.
    SetScreenState(0, 0);
    SetScreenState(1, 0);
    OnScreenWakeup();
    WarmupWsPool();

    let host = "offline-test.workers.dev";
    let t0 = Instant::now();
    let ips = resolve_dual_stack_ips(host).await;
    assert!(ips.is_empty(), "offline DNS resolution must return empty");
    assert!(cached_resolved_ips(host).is_none(), "offline must not populate DOH_CACHE");
    assert!(t0.elapsed() < Duration::from_millis(100));

    SetWsHttpFallbackEnabled(1);
    let t1 = Instant::now();
    let (ws, ip, err) = cf_connect_domain_with_category(
        host,
        "/apiws",
        None,
        5.0,
        mirrlyengine::budget::FlowCategory::UserFlow,
        None,
    )
    .await;
    assert!(ws.is_none());
    assert!(ip.is_empty());
    assert!(
        matches!(err, Some(WsError::Io(ref e)) if e.kind() == std::io::ErrorKind::NetworkUnreachable),
        "expected immediate NetworkUnreachable, got {:?}",
        err
    );
    assert!(t1.elapsed() < Duration::from_millis(50));

    let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let he_res = ws_connect_happy_eyeballs_split_with_tls(
        host,
        host,
        "/apiws",
        None,
        &[addr],
        Duration::from_secs(2),
        true,
    )
    .await;
    assert!(
        matches!(he_res, Err(WsError::Io(ref e)) if e.kind() == std::io::ErrorKind::NetworkUnreachable),
        "expected immediate NetworkUnreachable from Happy Eyeballs while offline"
    );
}

#[test]
fn offline_socks5_rejects_with_network_unreachable_instead_of_optimistic_success() {
    let _lock = TEST_LOCK.blocking_lock();
    let _restore = EnvRestoreGuard::new();

    let host = CString::new("127.0.0.1").unwrap();
    SetSocks5Optimistic(1);
    assert_eq!(unsafe { StartSocks5Proxy(host.as_ptr(), 0, 0) }, 0);
    let port = GetSocks5ListenPort();
    assert!(port > 0);

    let next_gen = get_profile().generation + 1;
    let offline_json = CString::new(format!(
        r#"{{"generation":{next_gen},"transport":"NONE","validated":false,"suspended":true,"screen_on":true}}"#,
    ))
    .unwrap();
    assert_eq!(unsafe { SetNetworkProfileJson(offline_json.as_ptr()) }, 0);
    assert!(is_network_offline());

    // 1. Telegram destination must immediately receive 0x03 (Network unreachable), NOT optimistic 0x00.
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).unwrap();
    assert_eq!(method, [0x05, 0x00]);

    // CONNECT 149.154.167.51:443
    s.write_all(&[0x05, 0x01, 0x00, 0x01, 149, 154, 167, 51, 0x01, 0xbb])
        .unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 0x05);
    assert_eq!(reply[1], 0x03, "expected RFC 1928 Network Unreachable (0x03), got {reply:?}");

    // 2. Non-Telegram passthrough must also receive 0x03 immediately when offline.
    let mut s2 = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    s2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    s2.write_all(&[0x05, 0x01, 0x00]).unwrap();
    s2.read_exact(&mut method).unwrap();
    s2.write_all(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb])
        .unwrap();
    s2.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 0x03);
}

#[test]
fn offline_mtproto_closes_before_faketls_handshake() {
    let _lock = TEST_LOCK.blocking_lock();
    let _restore = EnvRestoreGuard::new();

    let host = CString::new("127.0.0.1").unwrap();
    let empty = CString::new("").unwrap();
    let secret = CString::new("ee0123456789abcdef0123456789abcdef7777772e676f6f676c652e636f6d").unwrap();
    unsafe { SetSecret(secret.as_ptr()) };
    SetTlsEnabled(1);
    assert_eq!(unsafe { StartProxy(host.as_ptr(), 0, empty.as_ptr(), secret.as_ptr(), 0) }, 0);
    let port = GetMtprotoListenPort();
    assert!(port > 0);

    set_offline_profile();

    let mut client = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    // Send FakeTLS header prefix; offline gate must abort before writing ServerHello.
    let _ = client.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00]);
    let mut buf = [0u8; 64];
    let n = client.read(&mut buf).unwrap_or(0);
    assert_eq!(n, 0, "MTProto must close without performing FakeTLS handshake while offline");
}

#[test]
fn global_uplink_backoff_trips_fast_on_unreachable_and_resets_on_recovery() {
    let _lock = TEST_LOCK.blocking_lock();
    let _restore = EnvRestoreGuard::new();

    let mut online = get_profile();
    online.generation += 1;
    online.validated = true;
    online.suspended = false;
    online.transport = "WIFI".to_string();
    online.wifi = true;
    online.cellular = false;
    apply_profile(online);
    reset_global_uplink_backoff();

    assert!(!is_uplink_temporarily_blocked());
    let lease = try_acquire_uplink_dial().expect("online dial allowed");
    let net_gen = mirrlyengine::generation_guard::current_network();

    // Non-unreachable transient failure does not trip global backoff on 1st failure.
    lease.finish_failure(net_gen, false);
    assert!(!is_uplink_temporarily_blocked());

    // Unreachable failure immediately opens global backoff.
    let lease2 = try_acquire_uplink_dial().expect("still allowed after 1 normal fail");
    lease2.finish_failure(net_gen, true);
    assert!(is_uplink_temporarily_blocked());
    assert!(try_acquire_uplink_dial().is_none(), "dials must be suppressed while backoff open");

    // Success or reset immediately clears global backoff.
    record_uplink_success();
    assert!(!is_uplink_temporarily_blocked());
    assert!(try_acquire_uplink_dial().is_some());

    // Network generation change clears backoff automatically.
    record_uplink_failure(net_gen, true);
    assert!(is_uplink_temporarily_blocked());
    let mut next_net = get_profile();
    next_net.generation += 1;
    apply_profile(next_net);
    assert!(!is_uplink_temporarily_blocked());
}

#[test]
fn online_heartbeat_policy_relaxes_mobile_and_wifi_intervals() {
    let _lock = TEST_LOCK.blocking_lock();
    let _restore = EnvRestoreGuard::new();

    let cell_on = NetworkProfile {
        generation: get_profile().generation + 1,
        transport: "CELLULAR".to_string(),
        cellular: true,
        wifi: false,
        screen_on: true,
        power_save_mode: false,
        websocket_keep_alive_seconds: 0,
        ..Default::default()
    };
    apply_profile(cell_on);
    let mobile_policy = HeartbeatPolicy::effective();
    assert_eq!(mobile_policy.idle_before_ping, Duration::from_secs(45));
    assert_eq!(mobile_policy.pong_deadline, Duration::from_secs(20));

    let mut wifi_on = get_profile();
    wifi_on.transport = "WIFI".to_string();
    wifi_on.cellular = false;
    wifi_on.wifi = true;
    wifi_on.screen_on = true;
    wifi_on.power_save_mode = false;
    apply_profile(wifi_on);
    let wifi_policy = HeartbeatPolicy::effective();
    assert_eq!(wifi_policy.idle_before_ping, Duration::from_secs(60));
    assert_eq!(wifi_policy.pong_deadline, Duration::from_secs(20));
}

#[tokio::test]
async fn zero_alloc_splitter_send_ranges_and_recv_into_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let key_clt = [0x11u8; 32];
    let iv_clt = [0x22u8; 16];
    let key_tg = [0x33u8; 32];
    let iv_tg = [0x44u8; 16];

    let mut clt_enc = new_aes_ctr(&key_clt, &iv_clt);
    let mut clt_dec = new_aes_ctr(&key_clt, &iv_clt);
    let mut tg_enc = new_aes_ctr(&key_tg, &iv_tg);
    let mut tg_dec = new_aes_ctr(&key_tg, &iv_tg);

    let mut pkt1 = vec![8u8];
    pkt1.extend_from_slice(&[0xAA; 32]);
    let mut pkt2 = vec![12u8];
    pkt2.extend_from_slice(&[0xBB; 48]);
    let pkt1_len = pkt1.len();
    let pkt2_len = pkt2.len();
    let mut raw_stream = Vec::new();
    raw_stream.extend_from_slice(&pkt1);
    raw_stream.extend_from_slice(&pkt2);
    clt_enc.xor(&mut raw_stream);

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut req = String::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            req.push_str(&line);
            if line == "\r\n" {
                break;
            }
        }
        let key = req
            .lines()
            .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap();
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            compute_sec_websocket_accept(key)
        );
        reader.get_mut().write_all(resp.as_bytes()).await.unwrap();

        let mut out_frames = Vec::new();
        for expected_len in [pkt1_len, pkt2_len] {
            let mut hdr = [0u8; 2];
            reader.read_exact(&mut hdr).await.unwrap();
            let len = (hdr[1] & 0x7F) as usize;
            assert_eq!(len, expected_len);
            let mut mask = [0u8; 4];
            reader.read_exact(&mut mask).await.unwrap();
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).await.unwrap();
            mirrlyengine::crypto::xor_mask_in_place(&mut body, &mask);
            out_frames.push(body);
        }

        // Echo back unmasked binary frames for recv_into verification.
        for frame_payload in &out_frames {
            let frame = mirrlyengine::ws::build_frame(mirrlyengine::ws::OP_BINARY, frame_payload, false);
            reader.get_mut().write_all(&frame).await.unwrap();
        }
        out_frames
    });

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let ws = ws_handshake_plain_ext(stream, "test.local", "/apiws", None, Duration::from_secs(2))
        .await
        .unwrap();

    let mut splitter = MsgSplitter::new(0xEFEFEFEF);
    let mut scratch = Vec::new();
    let mut ranges = Vec::new();
    // Feed fragmented first half + remaining bytes to exercise both slow and fast splitter paths.
    let split_at = 20;
    let mut part_a = raw_stream[..split_at].to_vec();
    splitter.process_in_place_into(&mut part_a, &mut clt_dec, &mut tg_enc, &mut scratch, &mut ranges);
    assert!(ranges.is_empty());
    let mut part_b = raw_stream[split_at..].to_vec();
    splitter.process_in_place_into(&mut part_b, &mut clt_dec, &mut tg_enc, &mut scratch, &mut ranges);
    assert_eq!(ranges.len(), 2);

    ws.send_ranges(&part_b, &scratch, &ranges).await.unwrap();

    let mut rx_buf = Vec::with_capacity(1024);
    ws.recv_into(&mut rx_buf).await.unwrap();
    tg_dec.xor(&mut rx_buf);
    assert_eq!(rx_buf, pkt1);

    ws.recv_into(&mut rx_buf).await.unwrap();
    tg_dec.xor(&mut rx_buf);
    assert_eq!(rx_buf, pkt2);

    let echoed = server.await.unwrap();
    assert_eq!(echoed.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn bridge_waiter_reuses_timer_and_tracks_upload_eof_progress() {
    let activity = BridgeActivity::new();
    let observed = activity.clone();
    let task = tokio::spawn(async move {
        let mut waiter = observed.waiter();
        waiter
            .wait(std::future::pending::<()>(), &CancellationToken::new())
            .await
    });

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(25)).await;
    activity.upload_eof();
    activity.touch();
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_secs(250)).await;
    tokio::task::yield_now().await;
    assert!(!task.is_finished());

    let res = task.await.unwrap();
    assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
}

#[cfg(unix)]
#[tokio::test]
async fn protect_socket_failure_aborts_immediately_without_port_80_rescue() {
    use std::os::raw::c_int;
    use std::sync::atomic::AtomicUsize;

    let _lock = TEST_LOCK.lock().await;
    let _restore = EnvRestoreGuard::new();

    static CALLS: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn count_and_deny(_fd: c_int) -> c_int {
        CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }
    struct ProtectGuard;
    impl Drop for ProtectGuard {
        fn drop(&mut self) {
            unsafe { mirrlyengine::SetProtectSocketCallback(None) };
        }
    }

    CALLS.store(0, Ordering::SeqCst);
    unsafe { mirrlyengine::SetProtectSocketCallback(Some(count_and_deny)) };
    let _pg = ProtectGuard;

    SetTlsEnabled(1);
    SetWsHttpFallbackEnabled(1);
    let addrs = vec![
        "1.1.1.1:443".parse::<SocketAddr>().unwrap(),
        "1.0.0.1:443".parse::<SocketAddr>().unwrap(),
        "162.159.192.1:443".parse::<SocketAddr>().unwrap(),
        "104.16.249.249:443".parse::<SocketAddr>().unwrap(),
    ];
    let res = ws_connect_happy_eyeballs_split_with_tls(
        "cloudflare.com",
        "cloudflare.com",
        "/apiws",
        None,
        &addrs,
        Duration::from_secs(2),
        true,
    )
    .await;
    assert!(res.is_err());
    assert_eq!(
        CALLS.load(Ordering::SeqCst),
        1,
        "PermissionDenied/unreachable must abort after 1 socket, not try all 4 candidates"
    );
}
