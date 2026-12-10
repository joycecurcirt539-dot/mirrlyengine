use crate::cfproxy::*;
use crate::config::*;
use crate::crypto::{new_aes_ctr, MsgSplitter};
use crate::ws::*;
use byteorder::{ByteOrder, LittleEndian};
use once_cell::sync::Lazy;
use sha2::Digest;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

pub(crate) fn spawn_task<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(future)
    } else {
        crate::runtime().spawn(future)
    }
}

#[inline]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[inline]
fn constant_time_auth_verify(user_in: &[u8], user_exp: &[u8], pass_in: &[u8], pass_exp: &[u8]) -> bool {
    let u_hash_in = sha2::Sha256::digest(user_in);
    let u_hash_exp = sha2::Sha256::digest(user_exp);
    let p_hash_in = sha2::Sha256::digest(pass_in);
    let p_hash_exp = sha2::Sha256::digest(pass_exp);

    constant_time_eq(&u_hash_in, &u_hash_exp) & constant_time_eq(&p_hash_in, &p_hash_exp)
}

async fn read_exact_bounded(
    client: &mut TcpStream,
    buf: &mut [u8],
    cancel: &CancellationToken,
    timeout: Duration,
) -> bool {
    tokio::select! {
        _ = cancel.cancelled() => false,
        result = tokio::time::timeout(timeout, client.read_exact(buf)) =>
            matches!(result, Ok(Ok(_))),
    }
}

async fn dial_direct_tcp(target: &str, timeout: Duration) -> Option<TcpStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let addrs: Vec<std::net::SocketAddr> = if let Ok(sa) = target.parse() {
        vec![sa]
    } else {
        match tokio::time::timeout(timeout, tokio::net::lookup_host(target)).await {
            Ok(Ok(iter)) => iter.collect(),
            _ => return None,
        }
    };
    if addrs.is_empty() {
        return None;
    }
    let filtered_ips = crate::network_profile::filter_ip_family(
        addrs.iter().map(|a| a.ip()).collect(),
    );
    let candidate_ips = if filtered_ips.is_empty() {
        addrs.iter().map(|a| a.ip()).collect()
    } else {
        filtered_ips
    };
    let port = addrs[0].port();
    for ip in candidate_ips {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let addr = std::net::SocketAddr::new(ip, port);
        if let Ok(stream) = crate::ws::connect_outbound_tcp(&addr, remaining).await {
            return Some(stream);
        }
    }
    None
}

pub async fn run_socks5_server(
    host: String,
    port: u16,
    cancel_root: CancellationToken,
    cancel_sessions: Arc<parking_lot::RwLock<CancellationToken>>,
    listener: TcpListener,
) -> std::io::Result<()> {
    linfo!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    linfo!("  SOCKS5 Proxy started");
    linfo!("  Address: {}:{}", host, port);

    // Prime at most 1 standby DC2 chat socket when CFPROXY is active and screen is on
    if CFPROXY_ENABLED.load(Ordering::Relaxed) && crate::config::is_screen_on() {
        let initial_user_domain = CFPROXY.read().user_domain.clone();
        trigger_warm_socks5_pool_prime(initial_user_domain, cancel_root.clone());
    }
    ensure_warm_pool_housekeeper(cancel_root.clone());

    crate::platform::run_accept_loop(
        listener,
        cancel_root,
        crate::platform::DEFAULT_MAX_INCOMING_SESSIONS,
        "SOCKS5",
        |conn| {
            let cancel = cancel_sessions.read().child_token();
            async move {
                handle_socks5_client(conn, cancel).await;
            }
        },
    )
    .await;

    Ok(())
}

async fn handle_socks5_client(
    mut client: TcpStream,
    cancel: CancellationToken,
) {
    STATS.connections_total.fetch_add(1, Ordering::Relaxed);
    STATS.connections_active.fetch_add(1, Ordering::Relaxed);
    STATS.socks5_connections_total.fetch_add(1, Ordering::Relaxed);
    STATS.socks5_connections_active.fetch_add(1, Ordering::Relaxed);
    struct ActiveGuard;
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            STATS.dec_connections_active();
            STATS.dec_socks5_connections_active();
        }
    }
    let _guard = ActiveGuard;

    set_client_sock_opts(&client);

    // 1. Handshake: Auth methods (RFC 1928 / RFC 1929)
    let mut header = [0u8; 2];
    if !read_exact_bounded(&mut client, &mut header, &cancel, Duration::from_secs(5)).await {
        return;
    }
    if header[0] != 0x05 {
        return;
    }
    let num_methods = header[1] as usize;
    if num_methods == 0 || num_methods > 255 {
        return;
    }
    let mut methods = vec![0u8; num_methods];
    if !read_exact_bounded(&mut client, &mut methods, &cancel, Duration::from_secs(5)).await {
        return;
    }

    let (auth_required, expected_user, expected_pass) = {
        let auth = SOCKS5_AUTH.read();
        let has_user = !auth.username.is_empty();
        let has_pass = !auth.password.is_empty();
        (
            has_user || has_pass,
            auth.username.clone(),
            auth.password.clone(),
        )
    };

    if auth_required {
        if !methods.contains(&0x02) {
            lwarn!(
                "SOCKS5 client did not offer Username/Password auth (methods: {:?})",
                methods
            );
            let _ = client.write_all(&[0x05, 0xFF]).await;
            return;
        }

        if client.write_all(&[0x05, 0x02]).await.is_err() {
            return;
        }

        let mut auth_ver_ulen = [0u8; 2];
        if !read_exact_bounded(&mut client, &mut auth_ver_ulen, &cancel, Duration::from_secs(5)).await {
            return;
        }
        if auth_ver_ulen[0] != 0x01 {
            let _ = client.write_all(&[0x01, 0xFF]).await;
            return;
        }
        let ulen = auth_ver_ulen[1] as usize;
        let mut uname_buf = vec![0u8; ulen];
        if !read_exact_bounded(&mut client, &mut uname_buf, &cancel, Duration::from_secs(5)).await {
            return;
        }

        let mut plen_buf = [0u8; 1];
        if !read_exact_bounded(&mut client, &mut plen_buf, &cancel, Duration::from_secs(5)).await {
            return;
        }
        let plen = plen_buf[0] as usize;
        let mut pass_buf = vec![0u8; plen];
        if !read_exact_bounded(&mut client, &mut pass_buf, &cancel, Duration::from_secs(5)).await {
            return;
        }

        if constant_time_auth_verify(&uname_buf, expected_user.as_bytes(), &pass_buf, expected_pass.as_bytes()) {
            if client.write_all(&[0x01, 0x00]).await.is_err() {
                return;
            }
        } else {
            let auth_failures = STATS.socks5_auth_failures.fetch_add(1, Ordering::Relaxed) + 1;
            STATS.socks5_errors.fetch_add(1, Ordering::Relaxed);
            lwarn!(
                "SOCKS5 auth rejected: credentials mismatch (failures={})",
                auth_failures
            );
            let _ = client.write_all(&[0x01, 0xFF]).await;
            return;
        }
    } else {
        if methods.contains(&0x00) {
            if client.write_all(&[0x05, 0x00]).await.is_err() {
                return;
            }
        } else if methods.contains(&0x02) {
            if client.write_all(&[0x05, 0x02]).await.is_err() {
                return;
            }
            let mut auth_ver_ulen = [0u8; 2];
            if !read_exact_bounded(&mut client, &mut auth_ver_ulen, &cancel, Duration::from_secs(5)).await {
                return;
            }
            let ulen = auth_ver_ulen[1] as usize;
            let mut uname_buf = vec![0u8; ulen];
            if !read_exact_bounded(&mut client, &mut uname_buf, &cancel, Duration::from_secs(5)).await { return; }
            let mut plen_buf = [0u8; 1];
            if !read_exact_bounded(&mut client, &mut plen_buf, &cancel, Duration::from_secs(5)).await { return; }
            let plen = plen_buf[0] as usize;
            let mut pass_buf = vec![0u8; plen];
            if !read_exact_bounded(&mut client, &mut pass_buf, &cancel, Duration::from_secs(5)).await { return; }
            if client.write_all(&[0x01, 0x00]).await.is_err() {
                return;
            }
        } else {
            let _ = client.write_all(&[0x05, 0xFF]).await;
            return;
        }
    }

    // 2. Request details
    let mut req_hdr = [0u8; 4];
    if !read_exact_bounded(&mut client, &mut req_hdr, &cancel, Duration::from_secs(5)).await {
        return;
    }
    if req_hdr[0] != 0x05 {
        return;
    }
    if req_hdr[1] == 0x03 {
        // CMD 0x03 = UDP ASSOCIATE (RFC 1928): not relayed, prompt Telegram VoIP TCP TURN fallback
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    }
    if req_hdr[1] != 0x01 {
        // CMD 0x01 = CONNECT
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    }

    let target_host = match req_hdr[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            if !read_exact_bounded(&mut client, &mut ip, &cancel, Duration::from_secs(5)).await {
                return;
            }
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            if !read_exact_bounded(&mut client, &mut len, &cancel, Duration::from_secs(5)).await {
                return;
            }
            let mut domain = vec![0u8; len[0] as usize];
            if !read_exact_bounded(&mut client, &mut domain, &cancel, Duration::from_secs(5)).await {
                return;
            }
            String::from_utf8_lossy(&domain).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            if !read_exact_bounded(&mut client, &mut ip, &cancel, Duration::from_secs(5)).await {
                return;
            }
            Ipv6Addr::from(ip).to_string()
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        }
    };

    let mut port_buf = [0u8; 2];
    if !read_exact_bounded(&mut client, &mut port_buf, &cancel, Duration::from_secs(5)).await {
        return;
    }
    let target_port = u16::from_be_bytes(port_buf);
    let target_addr = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{}]:{}", target_host, target_port)
    } else {
        format!("{}:{}", target_host, target_port)
    };

    let is_tg = is_telegram_host(&target_host);

    // -- Non-Telegram Host: Direct TCP passthrough --
    if !is_tg {
        if crate::network_profile::is_network_offline() {
            let _ = client.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return;
        }
        ldebug!("SOCKS5 passthrough for non-Telegram target {}", target_addr);
        let dial_res = dial_direct_tcp(&target_addr, Duration::from_millis(3000)).await;
        let remote = match dial_res {
            Some(stream) => {
                set_sock_opts(&stream);
                stream
            }
            None => {
                lwarn!("SOCKS5 passthrough connection failed for {}", target_addr);
                let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return;
            }
        };

        if client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.is_err() {
            return;
        }

        bridge_socks5_stream(client, remote, vec![], cancel).await;
        return;
    }

    // Apply configured TCP_NODELAY option (default false = Nagle enabled)
    let _ = client.set_nodelay(TCP_NODELAY.load(Ordering::Relaxed));

    handle_socks5_telegram_client(
        client,
        target_host,
        target_port,
        cancel,
        |dc, is_media, worker_dst, effective_port, init_buf, cancel_tok| {
            let worker_dst = worker_dst.to_string();
            let init_vec = init_buf.to_vec();
            let cancel_tok = cancel_tok.clone();
            async move {
                socks5_acquire_upstream_ws(
                    dc,
                    is_media,
                    &worker_dst,
                    effective_port,
                    &init_vec,
                    &cancel_tok,
                )
                .await
            }
        },
    )
    .await;
}

async fn read_socks5_telegram_init(
    client: &mut TcpStream,
    cancel: &CancellationToken,
) -> Option<Vec<u8>> {
    let mut init_buf = vec![0u8; 4096];
    let mut total_read = 0;
    while total_read < 64 {
        let read_res = tokio::select! {
            _ = cancel.cancelled() => return None,
            res = tokio::time::timeout(Duration::from_secs(15), client.read(&mut init_buf[total_read..])) => res,
        };
        match read_res {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => {
                ldebug!("SOCKS5 Telegram client disconnected before 64-byte init packet");
                return None;
            }
            Ok(Ok(n)) => {
                total_read += n;
            }
        }
    }

    // Opportunistically consume any additional pipelined RPC payload already in kernel buffer
    if total_read < init_buf.len() {
        if let Ok(n) = client.try_read(&mut init_buf[total_read..]) {
            if n > 0 {
                total_read += n;
            }
        }
    }
    // If exactly 64 bytes were read, micro-poll for up to 5 ms for pipelined ping frame
    if total_read == 64 {
        let _ = tokio::select! {
            _ = cancel.cancelled() => Ok(()),
            res = tokio::time::timeout(Duration::from_millis(5), async {
                if let Ok(n) = client.read(&mut init_buf[total_read..]).await {
                    if n > 0 {
                        total_read += n;
                    }
                }
            }) => res,
        };
    }
    init_buf.truncate(total_read);
    Some(init_buf)
}

async fn handle_socks5_telegram_client<F, Fut>(
    mut client: TcpStream,
    target_host: String,
    target_port: u16,
    cancel: CancellationToken,
    acquire_ws: F,
) where
    F: FnOnce(i32, bool, &str, u16, &[u8], &CancellationToken) -> Fut,
    Fut: std::future::Future<Output = Option<(RawWebSocket, String)>>,
{
    let optimistic = SOCKS5_OPTIMISTIC_RESPONSE.load(Ordering::Relaxed);
    let worker_enabled = CFPROXY_ENABLED.load(Ordering::Relaxed);
    let uplink_mode = crate::config::get_socks5_uplink_mode();
    let uplink_name = if uplink_mode == crate::config::SOCKS5_UPLINK_FLOWSEAL {
        "Anycast CDN Flowseal"
    } else {
        "Cloudflare Worker"
    };
    let is_flowseal = uplink_mode == crate::config::SOCKS5_UPLINK_FLOWSEAL
        || CFPROXY.read().user_domain.is_empty();
    let is_early_media = lookup_telegram_dc(&target_host)
        .map(|(d, m)| d == 4 || m)
        .unwrap_or(false);
    let effective_optimistic = optimistic
        && !(is_early_media && crate::config::is_socks5_safe_media_handshake_enabled());

    if crate::cfproxy::is_uplink_temporarily_blocked() {
        let _ = client
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    }

    if effective_optimistic {
        // -- Telegram Host: Immediate SOCKS5 0x00 success reply --
        if client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .is_err()
        {
            return;
        }

        let Some(init_buf) = read_socks5_telegram_init(&mut client, &cancel).await else {
            return;
        };

        // Reject HTTP transport attempts
        if crate::proxy::is_http_transport(&init_buf[..64]) {
            STATS.connections_http_reject.fetch_add(1, Ordering::Relaxed);
            STATS.socks5_errors.fetch_add(1, Ordering::Relaxed);
            ldebug!("SOCKS5 rejected HTTP transport on port {}", target_port);
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return;
        }

        let host_dc = lookup_telegram_dc(&target_host);
        let init_dc = dc_from_init(&init_buf[..64]);
        let (dc, mut is_media, detected_proto) = match (host_dc, init_dc) {
            (Some((hdc, hmedia)), Some((_idc, imedia, proto))) => {
                (hdc, hmedia || imedia, Some(proto))
            }
            (Some((hdc, hmedia)), None) => (hdc, hmedia, None),
            (None, Some((idc, imedia, proto))) => (idc, imedia, Some(proto)),
            (None, None) => (2, false, None),
        };
        if dc == 4 {
            is_media = true;
        }

        let (worker_dst, effective_port) =
            resolve_socks5_telegram_destination(&target_host, target_port, Some(dc), is_media);

        let mut init_head = [0u8; 64];
        init_head.copy_from_slice(&init_buf[..64]);
        let initial_payload = if init_buf.len() > 64 {
            init_buf[64..].to_vec()
        } else {
            Vec::new()
        };

        if worker_enabled {
            if is_flowseal && is_media && crate::ws::is_tls_enabled() {
                if let Some(proto) = detected_proto {
                    if let Some((lane, winner_domain)) =
                        crate::cf_h2::try_open_media_lane(dc, ProtoScope::Socks5, &cancel).await
                    {
                        STATS.connections_cfproxy.fetch_add(1, Ordering::Relaxed);
                        ldebug!(
                            "SOCKS5 optimistic routing to H2 /api for DC{} (media): {}",
                            dc,
                            winner_domain
                        );
                        crate::cf_h2::bridge_socks5(
                            client,
                            lane,
                            &winner_domain,
                            dc,
                            proto,
                            init_head,
                            initial_payload,
                            cancel,
                            &STATS,
                        )
                        .await;
                        return;
                    }
                }
            }

            ldebug!(
                "SOCKS5 routing to {} for DC{}{}: {}:{} (coalesced: {} bytes)",
                uplink_name,
                dc,
                if is_media { " (media)" } else { "" },
                worker_dst,
                effective_port,
                init_buf.len()
            );

            let ws_opt =
                acquire_ws(dc, is_media, &worker_dst, effective_port, &init_buf, &cancel).await;
            if let Some((ws, winner_domain)) = ws_opt {
                STATS.connections_cfproxy.fetch_add(1, Ordering::Relaxed);
                STATS.connections_ws.fetch_add(1, Ordering::Relaxed);
                let pending_payload = if is_flowseal {
                    initial_payload
                } else {
                    Vec::new()
                };
                bridge_socks5_ws(
                    client,
                    Arc::new(ws),
                    dc,
                    is_media,
                    &winner_domain,
                    cancel,
                    detected_proto,
                    pending_payload,
                    Some(init_head),
                    is_flowseal,
                )
                .await;
                return;
            }
            lwarn!(
                "SOCKS5 Worker upstream unavailable for DC{}; suppressing direct unproxied TCP fallback to protect connection",
                dc
            );
            return;
        }

        lwarn!(
            "SOCKS5 Worker disabled; direct TCP connection to Telegram DC{} {}:{} suppressed to prevent stalls",
            dc,
            worker_dst,
            effective_port
        );
    } else {
        // Non-optimistic mode: establish upstream WebSocket BEFORE sending SOCKS5 CONNECT reply
        let host_dc = lookup_telegram_dc(&target_host);
        let (ws_dc, mut ws_is_media) = host_dc.unwrap_or((2, false));
        if ws_dc == 4 {
            ws_is_media = true;
        }

        let (worker_dst, effective_port) =
            resolve_socks5_telegram_destination(&target_host, target_port, Some(ws_dc), ws_is_media);

        if worker_enabled && is_flowseal && ws_is_media && crate::ws::is_tls_enabled() {
            if let Some((lane, winner_domain)) =
                crate::cf_h2::try_open_media_lane(ws_dc, ProtoScope::Socks5, &cancel).await
            {
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let Some(init_buf) = read_socks5_telegram_init(&mut client, &cancel).await else {
                    return;
                };
                if crate::proxy::is_http_transport(&init_buf[..64]) {
                    STATS.connections_http_reject.fetch_add(1, Ordering::Relaxed);
                    STATS.socks5_errors.fetch_add(1, Ordering::Relaxed);
                    ldebug!("SOCKS5 rejected HTTP transport on port {}", target_port);
                    let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                    return;
                }

                let init_dc = dc_from_init(&init_buf[..64]);
                let mut init_head = [0u8; 64];
                init_head.copy_from_slice(&init_buf[..64]);
                let initial_payload = if init_buf.len() > 64 {
                    init_buf[64..].to_vec()
                } else {
                    Vec::new()
                };

                if let Some((idc, imedia, proto)) = init_dc {
                    let effective_ws_dc = DC_OVERRIDES.get(&ws_dc).copied().unwrap_or(ws_dc);
                    let effective_idc = DC_OVERRIDES.get(&idc).copied().unwrap_or(idc);
                    if effective_idc == effective_ws_dc {
                        STATS.connections_cfproxy.fetch_add(1, Ordering::Relaxed);
                        ldebug!(
                            "SOCKS5 non-optimistic DC{} (media) via H2 /api: {}",
                            idc,
                            winner_domain
                        );
                        crate::cf_h2::bridge_socks5(
                            client,
                            lane,
                            &winner_domain,
                            idc,
                            proto,
                            init_head,
                            initial_payload,
                            cancel,
                            &STATS,
                        )
                        .await;
                        return;
                    }
                    // Client handshake targeted a different DC than the pre-mapped IP: dial matching WS.
                    let final_media = ws_is_media || imedia || idc == 4;
                    let (dst, port) = resolve_socks5_telegram_destination(
                        &target_host,
                        target_port,
                        Some(idc),
                        final_media,
                    );
                    if let Some((ws, ws_dom)) =
                        acquire_ws(idc, final_media, &dst, port, &init_buf, &cancel).await
                    {
                        STATS.connections_cfproxy.fetch_add(1, Ordering::Relaxed);
                        STATS.connections_ws.fetch_add(1, Ordering::Relaxed);
                        bridge_socks5_ws(
                            client,
                            Arc::new(ws),
                            idc,
                            final_media,
                            &ws_dom,
                            cancel,
                            Some(proto),
                            initial_payload,
                            Some(init_head),
                            is_flowseal,
                        )
                        .await;
                    }
                    return;
                } else {
                    let (dst, port) = resolve_socks5_telegram_destination(
                        &target_host,
                        target_port,
                        Some(ws_dc),
                        ws_is_media,
                    );
                    if let Some((ws, ws_dom)) =
                        acquire_ws(ws_dc, ws_is_media, &dst, port, &init_buf, &cancel).await
                    {
                        STATS.connections_cfproxy.fetch_add(1, Ordering::Relaxed);
                        STATS.connections_ws.fetch_add(1, Ordering::Relaxed);
                        bridge_socks5_ws(
                            client,
                            Arc::new(ws),
                            ws_dc,
                            ws_is_media,
                            &ws_dom,
                            cancel,
                            None,
                            initial_payload,
                            Some(init_head),
                            is_flowseal,
                        )
                        .await;
                    }
                    return;
                }
            }
        }

        let ws_opt = if worker_enabled {
            ldebug!(
                "SOCKS5 non-optimistic pre-connecting to {} for DC{}{}: {}:{}",
                uplink_name,
                ws_dc,
                if ws_is_media { " (media)" } else { "" },
                worker_dst,
                effective_port
            );
            acquire_ws(ws_dc, ws_is_media, &worker_dst, effective_port, &[], &cancel).await
        } else {
            lwarn!(
                "SOCKS5 Worker disabled; direct TCP connection to Telegram DC{} {}:{} suppressed to prevent stalls",
                ws_dc,
                worker_dst,
                effective_port
            );
            None
        };

        let (ws, winner_domain) = match ws_opt {
            Some(pair) => pair,
            None => {
                if !cancel.is_cancelled() {
                    lwarn!(
                        "SOCKS5 upstream unavailable for DC{}; sending 0x05 connection refused",
                        ws_dc
                    );
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                }
                return;
            }
        };

        if client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .is_err()
        {
            let _ = ws.close().await;
            return;
        }

        let Some(init_buf) = read_socks5_telegram_init(&mut client, &cancel).await else {
            let _ = ws.close().await;
            return;
        };

        if crate::proxy::is_http_transport(&init_buf[..64]) {
            STATS.connections_http_reject.fetch_add(1, Ordering::Relaxed);
            STATS.socks5_errors.fetch_add(1, Ordering::Relaxed);
            ldebug!("SOCKS5 rejected HTTP transport on port {}", target_port);
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            let _ = ws.close().await;
            return;
        }

        let init_dc = dc_from_init(&init_buf[..64]);
        let (is_media, detected_proto) = match init_dc {
            Some((_idc, imedia, proto)) => (ws_is_media || imedia || ws_dc == 4, Some(proto)),
            None => (ws_is_media || ws_dc == 4, None),
        };

        let mut init_head = [0u8; 64];
        init_head.copy_from_slice(&init_buf[..64]);
        let initial_payload = if init_buf.len() > 64 {
            init_buf[64..].to_vec()
        } else {
            Vec::new()
        };

        let pending_payload = if is_flowseal {
            let effective_dc = DC_OVERRIDES.get(&ws_dc).copied().unwrap_or(ws_dc);
            let target_dc = if is_media { -effective_dc } else { effective_dc };
            let patched_init_head = patch_init_dc(&init_buf[..64], target_dc);
            if let Err(e) = ws.send(&patched_init_head).await {
                let _ = ws.close().await;
                lwarn!("SOCKS5 Flowseal first 64-byte handshake write failed: {:?}", e);
                return;
            }
            initial_payload
        } else {
            if let Err(e) = ws.send(&init_buf).await {
                let _ = ws.close().await;
                lwarn!("SOCKS5 custom worker first packet write failed: {:?}", e);
                return;
            }
            Vec::new()
        };

        STATS.connections_cfproxy.fetch_add(1, Ordering::Relaxed);
        STATS.connections_ws.fetch_add(1, Ordering::Relaxed);

        bridge_socks5_ws(
            client,
            Arc::new(ws),
            ws_dc,
            is_media,
            &winner_domain,
            cancel,
            detected_proto,
            pending_payload,
            Some(init_head),
            is_flowseal,
        )
        .await;
    }
}




pub fn is_telegram_host(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if crate::config::lookup_telegram_dc_ip(ip).is_some() {
            return true;
        }
        return match ip {
            IpAddr::V4(v4) => {
                let octets = v4.octets();
                // 149.154.160.0/20: 149.154.(160..=175).*
                if octets[0] == 149 && octets[1] == 154 && (octets[2] >= 160 && octets[2] <= 175) {
                    return true;
                }
                // 91.108.0.0/16: 91.108.*.*
                if octets[0] == 91 && octets[1] == 108 {
                    return true;
                }
                // 91.105.192.0/23: 91.105.(192..=193).*
                if octets[0] == 91 && octets[1] == 105 && (octets[2] == 192 || octets[2] == 193) {
                    return true;
                }
                // 185.76.151.0/24: 185.76.151.*
                if octets[0] == 185 && octets[1] == 76 && octets[2] == 151 {
                    return true;
                }
                // 95.161.64.0/20: 95.161.(64..=79).*
                if octets[0] == 95 && octets[1] == 161 && (octets[2] >= 64 && octets[2] <= 79) {
                    return true;
                }
                // 194.221.248.0/21: 194.221.(248..=255).*
                if octets[0] == 194 && octets[1] == 221 && octets[2] >= 248 {
                    return true;
                }
                false
            }
            IpAddr::V6(v6) => {
                let seg = v6.segments();
                (seg[0] == 0x2001 && seg[1] == 0x067c && seg[2] == 0x04e8)
                    || (seg[0] == 0x2001 && seg[1] == 0x0b28 && (0xf23c..=0xf23f).contains(&seg[2]))
                    || (seg[0] == 0x2a0a && (0xf280..=0xf287).contains(&seg[1]))
            }
        };
    }

    trimmed == "telegram.org"
        || trimmed.ends_with(".telegram.org")
        || trimmed == "t.me"
        || trimmed.ends_with(".t.me")
        || trimmed == "telesco.pe"
        || trimmed.ends_with(".telesco.pe")
        || trimmed == "telegram.dog"
        || trimmed.ends_with(".telegram.dog")
        || trimmed == "telegra.ph"
        || trimmed.ends_with(".telegra.ph")
        || trimmed == "cdn-telegram.org"
        || trimmed.ends_with(".cdn-telegram.org")
        || trimmed == "telegram-cdn.org"
        || trimmed.ends_with(".telegram-cdn.org")
}

pub fn canonical_ipv4_for_dc(dc: i32) -> &'static str {
    crate::config::canonical_ipv4_for_dc(dc)
}

pub fn lookup_telegram_dc(host: &str) -> Option<(i32, bool)> {
    crate::config::lookup_telegram_dc(host)
}

pub fn resolve_socks5_telegram_destination(
    host: &str,
    port: u16,
    dc: Option<i32>,
    is_media: bool,
) -> (String, u16) {
    let host_trimmed = host.trim().trim_matches(['[', ']']);
    let (detected_dc, detected_media) = lookup_telegram_dc(host_trimmed)
        .map(|(d, m)| (Some(d), m))
        .unwrap_or((None, false));
    let effective_dc = dc.or(detected_dc);
    let effective_media = is_media || detected_media;

    if effective_media {
        let gw_mode = crate::config::get_media_gateway_mode();
        if gw_mode == crate::config::MEDIA_GATEWAY_FLOWSEAL_220 {
            if let Some(d) = effective_dc {
                if d == 2 || d == 4 {
                    return ("149.154.167.220".to_string(), port);
                }
                return (crate::config::canonical_media_ipv4_for_dc(d).to_string(), port);
            }
        } else if gw_mode == crate::config::MEDIA_GATEWAY_PASSTHROUGH {
            if let Ok(ip) = host_trimmed.parse::<std::net::IpAddr>() {
                if ip.is_ipv4() {
                    return (host_trimmed.to_string(), port);
                }
                if let Some(d) = effective_dc {
                    let v4_media = if d == 2 || d == 4 {
                        "149.154.167.220"
                    } else {
                        crate::config::canonical_media_ipv4_for_dc(d)
                    };
                    return (v4_media.to_string(), port);
                }
            }
        }

        // Default mode: if target host is already an explicit media IP, preserve it
        if host_trimmed.parse::<std::net::IpAddr>().is_ok() && detected_media {
            return (host_trimmed.to_string(), port);
        }
        // Canonical media endpoints
        if let Some(d) = effective_dc {
            return (crate::config::canonical_media_ipv4_for_dc(d).to_string(), port);
        }
    } else if let Some(d) = effective_dc {
        if crate::config::get_media_gateway_mode() == crate::config::MEDIA_GATEWAY_PASSTHROUGH {
            if let Ok(ip) = host_trimmed.parse::<std::net::IpAddr>() {
                if ip.is_ipv4() {
                    return (host_trimmed.to_string(), port);
                }
            }
        }
        return (canonical_ipv4_for_dc(d).to_string(), port);
    }

    (host_trimmed.to_string(), port)
}

pub fn dc_from_init(data: &[u8]) -> Option<(i32, bool, u32)> {
    if data.len() < 64 {
        return None;
    }

    let mut stream = crate::crypto::new_aes_ctr(&data[8..40], &data[40..56]);
    let mut ks = [0u8; 64];
    stream.xor(&mut ks);

    let proto = LittleEndian::read_u32(&[
        data[56] ^ ks[56],
        data[57] ^ ks[57],
        data[58] ^ ks[58],
        data[59] ^ ks[59],
    ]);
    let dc_raw = LittleEndian::read_i16(&[
        data[60] ^ ks[60],
        data[61] ^ ks[61],
    ]);

    if !matches!(proto, 0xEFEFEFEF | 0xEEEEEEEE | 0xDDDDDDDD) {
        return None;
    }

    let dc_abs = (dc_raw as i32).abs();
    let is_media = dc_raw < 0;

    if (1..=5).contains(&dc_abs) || dc_abs == 203 {
        Some((dc_abs, is_media, proto))
    } else {
        None
    }
}

pub fn patch_init_dc(data: &[u8], dc: i32) -> Vec<u8> {
    if data.len() < 64 {
        return data.to_vec();
    }
    let mut new_dc = [0u8; 2];
    LittleEndian::write_i16(&mut new_dc, dc as i16);

    let mut stream = crate::crypto::new_aes_ctr(&data[8..40], &data[40..56]);
    let mut ks = [0u8; 64];
    stream.xor(&mut ks);

    let mut patched = data.to_vec();
    patched[60] = ks[60] ^ new_dc[0];
    patched[61] = ks[61] ^ new_dc[1];
    patched
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Socks5WarmKey {
    pub dc: i32,
    pub is_media: bool,
}

pub struct Socks5WarmEntry {
    pub ws: RawWebSocket,
    pub domain: String,
    pub created: Instant,
}

pub struct Socks5Slot {
    queue: parking_lot::Mutex<VecDeque<Socks5WarmEntry>>,
    in_flight: AtomicUsize,
}

impl Default for Socks5Slot {
    fn default() -> Self {
        Self::new()
    }
}

impl Socks5Slot {
    pub fn new() -> Self {
        Self {
            queue: parking_lot::Mutex::new(VecDeque::new()),
            in_flight: AtomicUsize::new(0),
        }
    }

    /// Instant non-blocking pop for Flowseal Anycast nodes where any fresh entry is valid.
    pub fn try_pop_fresh_any(&self, max_age: Duration) -> Option<(RawWebSocket, String)> {
        let mut q = self.queue.lock();
        while let Some(entry) = q.pop_front() {
            if entry.created.elapsed() < max_age && entry.ws.is_idle_alive() {
                return Some((entry.ws, entry.domain));
            } else {
                spawn_task(async move {
                    let _ = entry.ws.close().await;
                });
            }
        }
        None
    }

    /// Instant non-blocking pop (<1 us). If empty, returns None immediately without waiting.
    pub fn try_pop_fresh(&self, user_domain: &str, max_age: Duration) -> Option<RawWebSocket> {
        let mut q = self.queue.lock();
        while let Some(entry) = q.pop_front() {
            if entry.created.elapsed() < max_age
                && entry.domain == user_domain
                && entry.ws.is_idle_alive()
            {
                return Some(entry.ws);
            } else {
                spawn_task(async move {
                    let _ = entry.ws.close().await;
                });
            }
        }
        None
    }

    pub fn push_if_below(&self, entry: Socks5WarmEntry, target: usize) -> Result<(), Box<Socks5WarmEntry>> {
        let mut q = self.queue.lock();
        if q.len() < target {
            q.push_back(entry);
            drop(q);
            SOCKS5_POOL_NOTIFY.notify_waiters();
            Ok(())
        } else {
            Err(Box::new(entry))
        }
    }

    pub fn ready_count(&self) -> usize {
        self.queue.lock().len()
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    pub fn dec_in_flight(&self, count: usize) {
        let _ = self.in_flight.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |val| {
            Some(val.saturating_sub(count))
        });
    }

    pub fn drain_all(&self) -> Vec<Socks5WarmEntry> {
        let mut q = self.queue.lock();
        self.in_flight.store(0, Ordering::Relaxed);
        q.drain(..).collect()
    }
}

static SOCKS5_WARM_SLOTS: Lazy<parking_lot::RwLock<HashMap<Socks5WarmKey, Arc<Socks5Slot>>>> =
    Lazy::new(|| {
        let mut m = HashMap::new();
        m.insert(Socks5WarmKey { dc: 2, is_media: false }, Arc::new(Socks5Slot::new()));
        m.insert(Socks5WarmKey { dc: 2, is_media: true }, Arc::new(Socks5Slot::new()));
        m.insert(Socks5WarmKey { dc: 4, is_media: true }, Arc::new(Socks5Slot::new()));
        m.insert(Socks5WarmKey { dc: 1, is_media: false }, Arc::new(Socks5Slot::new()));
        parking_lot::RwLock::new(m)
    });

static SOCKS5_DEMAND_ANCHOR: Lazy<Instant> = Lazy::new(Instant::now);
static LAST_SOCKS5_DEMAND_MS: AtomicU64 = AtomicU64::new(0);
static SOCKS5_EVER_DEMANDED: AtomicBool = AtomicBool::new(false);
static LAST_SOCKS5_TRAFFIC_MS: AtomicU64 = AtomicU64::new(0);
static SOCKS5_TRAFFIC_SEEN: AtomicBool = AtomicBool::new(false);
static SOCKS5_POOL_GENERATION: AtomicU64 = AtomicU64::new(0);
static SOCKS5_POOL_NOTIFY: Lazy<tokio::sync::Notify> = Lazy::new(tokio::sync::Notify::new);

#[inline]
pub fn record_socks5_demand() {
    let elapsed_ms = SOCKS5_DEMAND_ANCHOR.elapsed().as_millis() as u64;
    LAST_SOCKS5_DEMAND_MS.store(elapsed_ms, Ordering::Relaxed);
    SOCKS5_EVER_DEMANDED.store(true, Ordering::Relaxed);
}

#[inline]
fn record_socks5_traffic() {
    let elapsed_ms = SOCKS5_DEMAND_ANCHOR.elapsed().as_millis() as u64;
    LAST_SOCKS5_DEMAND_MS.store(elapsed_ms, Ordering::Relaxed);
    LAST_SOCKS5_TRAFFIC_MS.store(elapsed_ms, Ordering::Relaxed);
    SOCKS5_EVER_DEMANDED.store(true, Ordering::Relaxed);
    SOCKS5_TRAFFIC_SEEN.store(true, Ordering::Relaxed);
}

#[inline]
pub fn clear_socks5_demand() {
    SOCKS5_TRAFFIC_SEEN.store(false, Ordering::Relaxed);
    SOCKS5_EVER_DEMANDED.store(false, Ordering::Relaxed);
    LAST_SOCKS5_DEMAND_MS.store(0, Ordering::Relaxed);
    LAST_SOCKS5_TRAFFIC_MS.store(0, Ordering::Relaxed);
}

#[inline]
fn socks5_demand_idle_for() -> Duration {
    let now_ms = SOCKS5_DEMAND_ANCHOR.elapsed().as_millis() as u64;
    let last_ms = LAST_SOCKS5_DEMAND_MS.load(Ordering::Relaxed);
    Duration::from_millis(now_ms.saturating_sub(last_ms))
}

#[inline]
pub fn has_recent_socks5_demand() -> bool {
    if !SOCKS5_TRAFFIC_SEEN.load(Ordering::Relaxed) {
        return false;
    }
    let now_ms = SOCKS5_DEMAND_ANCHOR.elapsed().as_millis() as u64;
    let last_ms = LAST_SOCKS5_TRAFFIC_MS.load(Ordering::Relaxed);
    Duration::from_millis(now_ms.saturating_sub(last_ms)) < Duration::from_secs(120)
}

pub fn get_warm_slot(key: Socks5WarmKey) -> Arc<Socks5Slot> {
    {
        let r = SOCKS5_WARM_SLOTS.read();
        if let Some(slot) = r.get(&key) {
            return slot.clone();
        }
    }
    let mut w = SOCKS5_WARM_SLOTS.write();
    w.entry(key).or_insert_with(|| Arc::new(Socks5Slot::new())).clone()
}

pub fn target_warm_capacity(key: Socks5WarmKey) -> usize {
    if !crate::config::is_screen_on()
        || !CFPROXY_ENABLED.load(Ordering::Relaxed)
        || crate::cfproxy::is_uplink_temporarily_blocked()
    {
        return 0;
    }
    let is_mobile = MOBILE_NETWORK.load(Ordering::Relaxed);
    let active_traffic = has_recent_socks5_demand();
    let prime_recent =
        SOCKS5_EVER_DEMANDED.load(Ordering::Relaxed) && socks5_demand_idle_for() < Duration::from_secs(60);
    match (key.dc, key.is_media) {
        // DC2 chat: 1 standby socket on mobile / startup prime, up to 2 on active Wi-Fi
        (2, false) => {
            if active_traffic && !is_mobile {
                2
            } else if active_traffic || prime_recent {
                1
            } else {
                0
            }
        }
        // Media slots stay warm only while real SOCKS5 traffic is recently active
        (2, true) | (4, true) if active_traffic => 1,
        _ => 0,
    }
}

pub fn trigger_warm_socks5_refill(user_domain: String, dc: i32, is_media: bool, cancel: CancellationToken) {
    if !crate::config::is_screen_on()
        || !CFPROXY_ENABLED.load(Ordering::Relaxed)
        || crate::cfproxy::is_uplink_temporarily_blocked()
    {
        return;
    }
    let uplink_mode = crate::config::get_socks5_uplink_mode();
    let is_flowseal = uplink_mode == crate::config::SOCKS5_UPLINK_FLOWSEAL || user_domain.is_empty();
    let key = Socks5WarmKey { dc, is_media };
    let target = target_warm_capacity(key);
    if target == 0 {
        return;
    }
    let slot = get_warm_slot(key);
    let gen = SOCKS5_POOL_GENERATION.load(Ordering::SeqCst);

    spawn_task(async move {
        if SOCKS5_POOL_GENERATION.load(Ordering::SeqCst) != gen || cancel.is_cancelled() {
            return;
        }
        // Atomic batch deficit calculation under slot-level sync lock (<1 us)
        let needed = {
            let current = slot.ready_count();
            let inflight = slot.in_flight.load(Ordering::Relaxed);
            if current + inflight >= target {
                0
            } else {
                let n = target - (current + inflight);
                slot.in_flight.fetch_add(n, Ordering::Relaxed);
                n
            }
        };

        if needed == 0 {
            return;
        }

        // Spawn 'needed' concurrent connection tasks simultaneously (0 sequential delay)
        for _ in 0..needed {
            let user_domain = user_domain.clone();
            let cancel = cancel.clone();
            let slot = slot.clone();
            spawn_task(async move {
                struct SlotInFlightGuard {
                    slot: Arc<Socks5Slot>,
                }
                impl Drop for SlotInFlightGuard {
                    fn drop(&mut self) {
                        self.slot.dec_in_flight(1);
                    }
                }
                let _guard = SlotInFlightGuard { slot: slot.clone() };
                if SOCKS5_POOL_GENERATION.load(Ordering::SeqCst) != gen || cancel.is_cancelled() {
                    return;
                }

                let timeout = crate::config::adaptive_ws_connect_timeout().max(8.0);
                let (ws_opt, domain_tag) = if is_flowseal {
                    let effective_dc = DC_OVERRIDES.get(&dc).copied().unwrap_or(dc);
                    let per_dc = crate::config::is_flowseal_per_dc_enabled();
                    let domain_base = if per_dc {
                        let candidates = crate::cfproxy::select_flowseal_candidates_for_dc(
                            effective_dc,
                            is_media,
                            ProtoScope::Socks5,
                            None,
                        );
                        if candidates.is_empty() {
                            return;
                        }
                        candidates[0].clone()
                    } else {
                        let (_enabled, mut domains) = {
                            let cfg = CFPROXY.read();
                            (CFPROXY_ENABLED.load(Ordering::Relaxed), cfg.domains.clone())
                        };
                        if domains.is_empty() {
                            domains = crate::cfproxy::default_cfproxy_domains();
                        }
                        let ordered = crate::balancer::BALANCER
                            .read()
                            .get_domains_for_dc(effective_dc, is_media);
                        let mut candidates = Vec::new();
                        for d in ordered {
                            let norm = crate::balancer::normalize_domain(&d);
                            if !norm.is_empty()
                                && cfproxy_429_cooldown_remaining_scoped(&norm, ProtoScope::Socks5)
                                    == Duration::ZERO
                            {
                                candidates.push(norm);
                            }
                        }
                        for d in &domains {
                            let norm = crate::balancer::normalize_domain(d);
                            if !norm.is_empty()
                                && !candidates.contains(&norm)
                                && cfproxy_429_cooldown_remaining_scoped(&norm, ProtoScope::Socks5)
                                    == Duration::ZERO
                            {
                                candidates.push(norm);
                            }
                        }
                        if candidates.is_empty() {
                            return;
                        }
                        if is_media && crate::config::is_media_cdn_stripe_enabled() {
                            let win = candidates.len().min(4);
                            let idx = crate::config::next_media_stripe_index(win);
                            candidates[idx].clone()
                        } else {
                            candidates[rand::random::<usize>() % candidates.len()].clone()
                        }
                    };

                    let target_host = format!("kws{}.{}", effective_dc, domain_base);
                    let dial_t0 = Instant::now();
                    let (ws, _, err_opt) = cf_connect_domain_with_category(
                        &target_host,
                        "/apiws",
                        None,
                        timeout,
                        crate::budget::FlowCategory::Background,
                        Some(&cancel),
                    )
                    .await;
                    if ws.is_some() {
                        let rtt_ms = dial_t0.elapsed().as_millis().max(1) as u64;
                        let cur_gen = crate::network_profile::current_generation();
                        let mut bal = crate::balancer::BALANCER.write();
                        bal.record_probe_rtt(
                            cur_gen,
                            effective_dc,
                            is_media,
                            &domain_base,
                            rtt_ms,
                        );
                        bal.ensure_active_domain_if_unset(effective_dc, is_media, &domain_base);
                    } else if let Some(e) = err_opt {
                        if crate::ws::is_cooldown_error(&e) {
                            mark_cfproxy_429_cooldown_scoped(&target_host, ProtoScope::Socks5, &e);
                        }
                    }
                    (ws, domain_base)
                } else {
                    let worker_dst = crate::config::canonical_worker_dst_for_slot(dc, is_media);
                    let sid = format!("{:016x}", rand::random::<u64>());
                    let media_flag = if is_media { "1" } else { "0" };
                    let path = format!(
                        "/apiws?dst={}&dc={}&media={}&sid={}",
                        worker_dst, dc, media_flag, sid
                    );

                    let (ws, _, _) = cf_connect_domain_with_category(
                        &user_domain,
                        &path,
                        None,
                        timeout,
                        crate::budget::FlowCategory::Background,
                        Some(&cancel),
                    )
                    .await;
                    (ws, user_domain)
                };

                if let Some(ws) = ws_opt {
                    if SOCKS5_POOL_GENERATION.load(Ordering::SeqCst) != gen || cancel.is_cancelled() {
                        tokio::spawn(async move {
                            let _ = ws.close().await;
                        });
                        return;
                    }
                    if let Err(entry) = slot.push_if_below(
                        Socks5WarmEntry {
                            ws,
                            domain: domain_tag,
                            created: Instant::now(),
                        },
                        target,
                    ) {
                        tokio::spawn(async move {
                            let _ = entry.ws.close().await;
                        });
                    } else {
                        ldebug!(
                            "SOCKS5 warm pool: buffered standby socket for DC{}{} (pool size: {})",
                            dc,
                            if is_media { "m" } else { "" },
                            slot.ready_count()
                        );
                    }
                }
            });
        }
    });
}

pub fn trigger_warm_socks5_pool_prime(user_domain: String, cancel: CancellationToken) {
    if !crate::config::is_screen_on()
        || !CFPROXY_ENABLED.load(Ordering::Relaxed)
        || crate::cfproxy::is_uplink_temporarily_blocked()
    {
        return;
    }
    let has_traffic = has_recent_socks5_demand();
    record_socks5_demand();
    trigger_warm_socks5_refill(user_domain.clone(), 2, false, cancel.clone());
    if has_traffic {
        spawn_task(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            if cancel.is_cancelled()
                || !crate::config::is_screen_on()
                || crate::cfproxy::is_uplink_temporarily_blocked()
            {
                return;
            }
            trigger_warm_socks5_refill(user_domain, 2, true, cancel);
        });
    }
}

pub fn clear_socks5_warm_pool() {
    SOCKS5_POOL_GENERATION.fetch_add(1, Ordering::SeqCst);
    let slots: Vec<Arc<Socks5Slot>> = {
        let r = SOCKS5_WARM_SLOTS.read();
        r.values().cloned().collect()
    };
    for slot in slots {
        let dead = slot.drain_all();
        if !dead.is_empty() {
            spawn_task(async move {
                for entry in dead {
                    let _ = entry.ws.close().await;
                }
            });
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Socks5WarmPoolStatus {
    pub ready_total: usize,
    pub target_total: usize,
    pub in_flight_total: usize,
    pub dc2_chat_ready: usize,
    pub dc2_chat_target: usize,
    pub dc2_media_ready: usize,
    pub dc2_media_target: usize,
    pub dc4_media_ready: usize,
    pub dc4_media_target: usize,
}

pub fn get_socks5_warm_pool_status() -> Socks5WarmPoolStatus {
    let (enabled, _user_domain) = {
        let cfg = CFPROXY.read();
        (CFPROXY_ENABLED.load(Ordering::Relaxed), cfg.user_domain.trim().to_string())
    };
    if !enabled || !crate::SOCKS5_RUNNING.load(Ordering::Acquire) {
        return Socks5WarmPoolStatus {
            ready_total: 0,
            target_total: 0,
            in_flight_total: 0,
            dc2_chat_ready: 0,
            dc2_chat_target: 0,
            dc2_media_ready: 0,
            dc2_media_target: 0,
            dc4_media_ready: 0,
            dc4_media_target: 0,
        };
    }

    let slot_dc2_chat = get_warm_slot(Socks5WarmKey { dc: 2, is_media: false });
    let slot_dc2_media = get_warm_slot(Socks5WarmKey { dc: 2, is_media: true });
    let slot_dc4_media = get_warm_slot(Socks5WarmKey { dc: 4, is_media: true });
    let _slot_dc1_chat = get_warm_slot(Socks5WarmKey { dc: 1, is_media: false });

    let dc2_chat_ready = slot_dc2_chat.ready_count();
    let dc2_media_ready = slot_dc2_media.ready_count();
    let dc4_media_ready = slot_dc4_media.ready_count();

    let all_slots: Vec<Arc<Socks5Slot>> = {
        let r = SOCKS5_WARM_SLOTS.read();
        r.values().cloned().collect()
    };
    let ready_total: usize = all_slots.iter().map(|s| s.ready_count()).sum();
    let in_flight_total: usize = all_slots.iter().map(|s| s.in_flight_count()).sum();

    let dc2_chat_target = target_warm_capacity(Socks5WarmKey { dc: 2, is_media: false });
    let dc2_media_target = target_warm_capacity(Socks5WarmKey { dc: 2, is_media: true });
    let dc4_media_target = target_warm_capacity(Socks5WarmKey { dc: 4, is_media: true });
    let dc1_chat_target = target_warm_capacity(Socks5WarmKey { dc: 1, is_media: false });
    let target_total = dc2_chat_target + dc2_media_target + dc4_media_target + dc1_chat_target;

    Socks5WarmPoolStatus {
        ready_total,
        target_total,
        in_flight_total,
        dc2_chat_ready,
        dc2_chat_target,
        dc2_media_ready,
        dc2_media_target,
        dc4_media_ready,
        dc4_media_target,
    }
}

pub fn ensure_warm_pool_housekeeper(cancel: CancellationToken) {
    spawn_task(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            let pairs: Vec<(Socks5WarmKey, Arc<Socks5Slot>)> = {
                let r = SOCKS5_WARM_SLOTS.read();
                r.iter().map(|(k, v)| (*k, v.clone())).collect()
            };
            let pool_notified = SOCKS5_POOL_NOTIFY.notified();
            tokio::pin!(pool_notified);
            pool_notified.as_mut().enable();
            if pairs
                .iter()
                .all(|(_, s)| s.ready_count() == 0 && s.in_flight_count() == 0)
            {
                // Park completely whenever no warm sockets exist (0 periodic CPU wakeups
                // whether screen is on or off).
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = &mut pool_notified => {
                        interval.reset();
                        continue;
                    }
                }
            }

            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = interval.tick() => {
                    let is_mobile = MOBILE_NETWORK.load(Ordering::Relaxed);
                    // Evict expired idle sockets without spawning background replacement dials;
                    // refills happen strictly on real client traffic demand.
                    let base_idle_secs = if !crate::config::is_screen_on() || is_mobile {
                        55u64
                    } else {
                        90u64
                    };
                    let zombie_cap = crate::config::effective_pool_reuse_max_age_secs().max(10) as u64;
                    let max_idle = Duration::from_secs(base_idle_secs.min(zombie_cap));

                    let pairs: Vec<(Socks5WarmKey, Arc<Socks5Slot>)> = {
                        let r = SOCKS5_WARM_SLOTS.read();
                        r.iter().map(|(k, v)| (*k, v.clone())).collect()
                    };

                    for (_key, slot) in &pairs {
                        let dead_entries = {
                            let mut q = slot.queue.lock();
                            let mut alive = VecDeque::new();
                            let mut dead = Vec::new();
                            while let Some(entry) = q.pop_front() {
                                if entry.created.elapsed() > max_idle || !entry.ws.is_idle_alive() {
                                    dead.push(entry);
                                } else {
                                    alive.push_back(entry);
                                }
                            }
                            *q = alive;
                            dead
                        };

                        for dead in dead_entries {
                            spawn_task(async move {
                                let _ = dead.ws.close().await;
                            });
                        }
                    }
                }
            }
        }
    });
}

/// Immediately drains idle pre-warmed SOCKS5 sockets without cancelling active sessions.
/// Invoked on mobile screen-off / zombie cleanup so CGNAT-evicted pipes are never handed out.
pub fn scrub_idle_warm_pool() {
    let pairs: Vec<(Socks5WarmKey, Arc<Socks5Slot>)> = {
        let r = SOCKS5_WARM_SLOTS.read();
        r.iter().map(|(k, v)| (*k, v.clone())).collect()
    };
    for (_key, slot) in pairs {
        let drained: Vec<Socks5WarmEntry> = {
            let mut q = slot.queue.lock();
            q.drain(..).collect()
        };
        for entry in drained {
            spawn_task(async move {
                let _ = entry.ws.close().await;
            });
        }
    }
}

pub async fn socks5_acquire_upstream_ws(
    dc: i32,
    is_media: bool,
    worker_dst: &str,
    target_port: u16,
    init: &[u8],
    cancel_token: &CancellationToken,
) -> Option<(RawWebSocket, String)> {
    record_socks5_traffic();
    let expected = crate::generation_guard::snapshot();
    let (enabled, user_domain) = {
        let cfg = CFPROXY.read();
        (
            CFPROXY_ENABLED.load(Ordering::Relaxed),
            cfg.user_domain.clone(),
        )
    };

    if !enabled {
        return None;
    }

    let uplink_mode = crate::config::get_socks5_uplink_mode();
    let is_flowseal = uplink_mode == crate::config::SOCKS5_UPLINK_FLOWSEAL || user_domain.is_empty();

    // ── Anycast CDN Flowseal Uplink ──
    if is_flowseal {
        if crate::network_profile::is_network_offline() {
            return None;
        }
        let effective_dc = DC_OVERRIDES.get(&dc).copied().unwrap_or(dc);
        let key = Socks5WarmKey { dc: effective_dc, is_media };
        let slot = get_warm_slot(key);

        let is_mobile = MOBILE_NETWORK.load(Ordering::Relaxed);
        let max_age = if is_mobile { Duration::from_secs(55) } else { Duration::from_secs(90) };
        async fn write_flowseal_init(
            ws: &RawWebSocket,
            init: &[u8],
            effective_dc: i32,
            is_media: bool,
        ) -> Result<(), WsError> {
            if init.is_empty() {
                return Ok(());
            }
            if init.len() >= 64 {
                // Frame 1: Exactly 64 bytes of Obfuscated2 handshake
                // In Flowseal Anycast CDN, negative DC is strictly required to route to Media servers.
                let target_dc = if is_media { -effective_dc } else { effective_dc };
                let patched_init_head = patch_init_dc(&init[..64], target_dc);
                ws.send(&patched_init_head).await
            } else {
                ws.send(init).await
            }
        }

        let dial_fresh_flowseal = || async {
            let uplink_lease = crate::cfproxy::try_acquire_uplink_dial()?;
            ldebug!(
                "SOCKS5 Flowseal Anycast race attempt -> DC{}{}",
                effective_dc,
                if is_media { " (media)" } else { "" }
            );
            let (race_res, any_unreachable) = crate::proxy::cfproxy_acquire_raw_ws_race_with_status(
                effective_dc,
                is_media,
                ProtoScope::Socks5,
                cancel_token,
            )
            .await;
            match race_res {
                Some(r) => {
                    uplink_lease.finish_success();
                    Some(r)
                }
                None => {
                    if !cancel_token.is_cancelled() {
                        uplink_lease.finish_failure(expected.network, any_unreachable);
                    }
                    None
                }
            }
        };

        let warm_opt = slot.try_pop_fresh_any(max_age);
        let (mut ws, mut winner_domain, from_warm) = if let Some((ws, domain)) = warm_opt {
            ldebug!(
                "SOCKS5 Flowseal warm pool ok {} (DC{}{}) (0 ms)",
                domain,
                effective_dc,
                if is_media { "m" } else { "" }
            );
            (ws, domain, true)
        } else {
            let Some((ws, domain)) = dial_fresh_flowseal().await else {
                lwarn!(
                    "SOCKS5 Flowseal upstream unavailable for DC{}{}; suppressing unproxied TCP fallback",
                    effective_dc,
                    if is_media { "m" } else { "" }
                );
                return None;
            };
            (ws, domain, false)
        };

        if !crate::generation_guard::is_current(expected) {
            ldebug!("SOCKS5 Flowseal dial completed but network generation changed; dropping stale socket");
            let _ = ws.close().await;
            return None;
        }

        if let Err(e) = write_flowseal_init(&ws, init, effective_dc, is_media).await {
            let _ = ws.close().await;
            if from_warm && crate::generation_guard::is_current(expected) && !cancel_token.is_cancelled() {
                ldebug!(
                    "SOCKS5 Flowseal warm socket initial handshake write failed ({:?}); dialing fresh upstream",
                    e
                );
                let Some((fresh_ws, fresh_domain)) = dial_fresh_flowseal().await else {
                    return None;
                };
                if !crate::generation_guard::is_current(expected) {
                    let _ = fresh_ws.close().await;
                    return None;
                }
                if let Err(e2) = write_flowseal_init(&fresh_ws, init, effective_dc, is_media).await {
                    let _ = fresh_ws.close().await;
                    lwarn!("SOCKS5 Flowseal retry handshake write failed: {:?}", e2);
                    return None;
                }
                ws = fresh_ws;
                winner_domain = fresh_domain;
            } else {
                lwarn!("SOCKS5 Flowseal initial handshake write failed: {:?}", e);
                return None;
            }
        }

        // Replenish warm pool slot in background for subsequent parallel requests
        trigger_warm_socks5_refill(user_domain.clone(), effective_dc, is_media, cancel_token.clone());

        clear_cfproxy_429_cooldown_scoped(&winner_domain, ProtoScope::Socks5);
        clear_cfproxy_recovery_cooldown(&winner_domain);
        let base_domain = crate::balancer::normalize_domain(&winner_domain);
        if !base_domain.is_empty() {
            crate::balancer::BALANCER.write().record_useful_success(
                crate::network_profile::current_generation(),
                effective_dc,
                is_media,
                &base_domain,
            );
        }
        *LAST_SOCKS5_WORKER.write() = winner_domain.clone();
        STATS.socks5_fastpath_hits.fetch_add(1, Ordering::Relaxed);
        return Some((ws, winner_domain));
    }

    // ── Cloudflare Worker Uplink ──
    if user_domain.is_empty() {
        lwarn!("SOCKS5 requires configured Cloudflare Worker; none configured");
        return None;
    }

    let sid = format!("{:016x}", rand::random::<u64>());
    let media_flag = if is_media { "1" } else { "0" };
    let path = if target_port == 443 {
        format!(
            "/apiws?dst={}&dc={}&media={}&sid={}",
            worker_dst, dc, media_flag, sid
        )
    } else {
        format!(
            "/apiws?dst={}&dc={}&media={}&sid={}&port={}",
            worker_dst, dc, media_flag, sid, target_port
        )
    };

    let remaining = cfproxy_429_cooldown_remaining_scoped(&user_domain, ProtoScope::Socks5);
    if remaining > Duration::ZERO {
        ldebug!(
            "SOCKS5 custom worker {} is cooling down ({:.0}s)",
            user_domain,
            remaining.as_secs_f64()
        );
        return None;
    }

    // Fast-path: Check if we have a warm pre-connected socket for target (DC, media) (0 ms acquisition)
    if crate::network_profile::is_network_offline() {
        return None;
    }
    let warm_key = Socks5WarmKey { dc, is_media };
    let is_mobile = MOBILE_NETWORK.load(Ordering::Relaxed);
    let max_age = if is_mobile { Duration::from_secs(55) } else { Duration::from_secs(90) };
    let slot = get_warm_slot(warm_key);
    let warm_opt = if worker_dst == crate::config::canonical_worker_dst_for_slot(dc, is_media) {
        slot.try_pop_fresh(&user_domain, max_age)
    } else {
        None
    };

    if let Some(ws) = warm_opt {
        if !init.is_empty() {
            if ws.send(init).await.is_ok() {
                ldebug!(
                    "SOCKS5 DC{}{} acquired from warm pre-connect pool (0 ms)",
                    dc,
                    if is_media { "m" } else { "" }
                );
                STATS.socks5_fastpath_hits.fetch_add(1, Ordering::Relaxed);
                trigger_warm_socks5_refill(user_domain.clone(), dc, is_media, cancel_token.clone());
                return Some((ws, user_domain.clone()));
            } else {
                let _ = ws.close().await;
            }
        } else {
            ldebug!(
                "SOCKS5 DC{}{} acquired from warm pre-connect pool (0 ms)",
                dc,
                if is_media { "m" } else { "" }
            );
            STATS.socks5_fastpath_hits.fetch_add(1, Ordering::Relaxed);
            trigger_warm_socks5_refill(user_domain.clone(), dc, is_media, cancel_token.clone());
            return Some((ws, user_domain.clone()));
        }
    }

    let uplink_lease = crate::cfproxy::try_acquire_uplink_dial()?;

    ldebug!(
        "SOCKS5 custom worker {} attempt -> DC{}{} (dst={})",
        user_domain,
        dc,
        if is_media { "m" } else { "" },
        worker_dst
    );
    let init_buf = init.to_vec();
    let fp_worker = user_domain.clone();
    let fp_path = path.clone();
    let child_cancel = cancel_token.child_token();

    let is_mobile = MOBILE_NETWORK.load(Ordering::Relaxed);
    let worker_timeout = if is_mobile {
        crate::config::adaptive_ws_connect_timeout().clamp(3.0, 4.0)
    } else {
        crate::config::adaptive_ws_connect_timeout().clamp(3.2, 4.5)
    };
    let dial_res = tokio::select! {
        _ = cancel_token.cancelled() => return None,
        res = cf_connect_domain_with_category(
            &fp_worker,
            &fp_path,
            None,
            worker_timeout,
            crate::budget::FlowCategory::UserFlow,
            Some(&child_cancel),
        ) => res,
    };

    let (mut ws_opt, mut resolved_ip, mut err_opt) = dial_res;

    // Fast local retry on transient connection failure (never when 429, cancelled, offline, or unreachable)
    if ws_opt.is_none() && !cancel_token.is_cancelled() {
        let is_429 = err_opt.as_ref().map(|e| is_http_status_error(e, 429)).unwrap_or(false);
        let is_unreachable = crate::network_profile::is_network_offline()
            || err_opt
                .as_ref()
                .is_some_and(crate::ws::is_network_unreachable_error);
        if !is_429 && !is_unreachable {
            ldebug!("SOCKS5 custom worker {} initial dial failed; retrying once...", user_domain);
            tokio::time::sleep(Duration::from_millis(50)).await;
            if !cancel_token.is_cancelled() && !crate::network_profile::is_network_offline() {
                let retry_res = cf_connect_domain_with_category(
                    &fp_worker,
                    &fp_path,
                    None,
                    2.5,
                    crate::budget::FlowCategory::UserFlow,
                    Some(&child_cancel),
                ).await;
                ws_opt = retry_res.0;
                resolved_ip = retry_res.1;
                err_opt = retry_res.2;
            }
        }
    }

    if let Some(ws) = ws_opt {
        uplink_lease.finish_success();
        if !crate::generation_guard::is_current(expected) {
            ldebug!("SOCKS5 dial completed but network generation changed; dropping stale socket");
            let _ = ws.close().await;
            return None;
        }

        if !init_buf.is_empty() {
            if let Err(e) = ws.send(&init_buf).await {
                let _ = ws.close().await;
                lwarn!("SOCKS5 custom worker first packet write failed: {:?}", e);
            } else {
                if !resolved_ip.is_empty() {
                    ldebug!("SOCKS5 custom worker ok {} via {}", user_domain, resolved_ip);
                } else {
                    ldebug!("SOCKS5 custom worker ok {}", user_domain);
                }
                clear_cfproxy_429_cooldown_scoped(&user_domain, ProtoScope::Socks5);
                clear_cfproxy_recovery_cooldown(&user_domain);
                *LAST_SOCKS5_WORKER.write() = user_domain.clone();
                STATS.socks5_fastpath_hits.fetch_add(1, Ordering::Relaxed);
                trigger_warm_socks5_refill(user_domain.clone(), dc, is_media, cancel_token.clone());
                return Some((ws, user_domain.clone()));
            }
        } else {
            if !resolved_ip.is_empty() {
                ldebug!("SOCKS5 custom worker ok {} via {}", user_domain, resolved_ip);
            } else {
                ldebug!("SOCKS5 custom worker ok {}", user_domain);
            }
            clear_cfproxy_429_cooldown_scoped(&user_domain, ProtoScope::Socks5);
            clear_cfproxy_recovery_cooldown(&user_domain);
            *LAST_SOCKS5_WORKER.write() = user_domain.clone();
            STATS.socks5_fastpath_hits.fetch_add(1, Ordering::Relaxed);
            trigger_warm_socks5_refill(user_domain.clone(), dc, is_media, cancel_token.clone());
            return Some((ws, user_domain.clone()));
        }
    } else if !cancel_token.is_cancelled() {
        let is_unreachable = err_opt
            .as_ref()
            .is_some_and(crate::ws::is_network_unreachable_error);
        uplink_lease.finish_failure(expected.network, is_unreachable);
    }

    if let Some(e) = err_opt {
        if is_http_status_error(&e, 429) {
            mark_cfproxy_429_cooldown_scoped(&user_domain, ProtoScope::Socks5, &e);
        }
        lwarn!(
            "SOCKS5 custom worker {} fail: {}",
            user_domain,
            e.compact()
        );
    }
    None
}



/// Bounded async write that strictly honors the cancellation token and applies a write deadline.
pub async fn bounded_write<W: tokio::io::AsyncWriteExt + Unpin>(
    writer: &mut W,
    data: &[u8],
    cancel: &CancellationToken,
    timeout_dur: Duration,
) -> Result<(), std::io::Error> {
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let mut written = 0;
    while written < data.len() {
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(std::io::ErrorKind::Interrupted.into()),
            _ = tokio::time::sleep_until(deadline) => Err(std::io::ErrorKind::TimedOut.into()),
            result = writer.write(&data[written..]) => result,
        };
        match result {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => written += n,
            Err(error) => {
                return Err(std::io::Error::new(
                    error.kind(),
                    format!(
                        "bridge write stopped after {written}/{} bytes: {error}",
                        data.len()
                    ),
                ))
            }
        }
    }
    Ok(())
}

/// Bounded async shutdown that emits a FIN segment to half-close the writer direction.
pub async fn bounded_shutdown<W: tokio::io::AsyncWriteExt + Unpin>(
    writer: &mut W,
    cancel: &CancellationToken,
    timeout_dur: Duration,
) -> Result<(), std::io::Error> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "operation cancelled"
        )),
        res = tokio::time::timeout(timeout_dur, writer.shutdown()) => match res {
            Ok(shutdown_res) => shutdown_res,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "shutdown timeout"
            )),
        }
    }
}

pub async fn bridge_socks5_ws(
    client: TcpStream,
    ws: Arc<RawWebSocket>,
    dc: i32,
    is_media: bool,
    winner_domain: &str,
    cancel_token: CancellationToken,
    proto: Option<u32>,
    initial_clt_data: Vec<u8>,
    init_head: Option<[u8; 64]>,
    is_flowseal: bool,
) {
    bridge_socks5_ws_isolated(
        client,
        ws,
        dc,
        is_media,
        winner_domain,
        cancel_token,
        proto,
        initial_clt_data,
        init_head,
        is_flowseal,
        &STATS,
        true,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub async fn bridge_socks5_ws_isolated(
    client: TcpStream,
    ws: Arc<RawWebSocket>,
    dc: i32,
    is_media: bool,
    winner_domain: &str,
    cancel_token: CancellationToken,
    proto: Option<u32>,
    initial_clt_data: Vec<u8>,
    init_head: Option<[u8; 64]>,
    is_flowseal: bool,
    stats: &Stats,
    record_global_telemetry: bool,
) {
    let session_start = Instant::now();
    let total_up = Arc::new(AtomicU64::new(0));
    let total_down = Arc::new(AtomicU64::new(0));
    let close_reason = Arc::new(parking_lot::Mutex::new("Normal".to_string()));

    let (mut c_read, mut c_write) = client.into_split();
    let bridge_cancel = cancel_token.child_token();
    let _bridge_guard = bridge_cancel.clone().drop_guard();
    let activity = crate::bridge::BridgeActivity::with_ws(ws.clone());

    let ws_ping = ws.clone();
    let cancel_ping = bridge_cancel.clone();
    let reason_ping = close_reason.clone();
    let heartbeat = async move {
        if ws_ping.run_heartbeat(cancel_ping.clone()).await.is_err() {
            *reason_ping.lock() = "HeartbeatTimeout".to_string();
            cancel_ping.cancel();
        }
    };

    let (mut splitter, mut clt_dec, mut tg_enc) = match (is_flowseal, init_head) {
        (true, Some(head)) => {
            let p = proto.unwrap_or(0xEFEFEFEF);
            let s = MsgSplitter::new(p);
            let mut d = new_aes_ctr(&head[8..40], &head[40..56]);
            let mut dummy = [0u8; 64];
            d.xor(&mut dummy);
            let e = d.clone();
            (Some(s), Some(d), Some(e))
        }
        _ => (None, None, None),
    };

    // Up: Client -> WS
    let ws_up = ws.clone();
    let bridge_cancel_up = bridge_cancel.clone();
    let activity_up = activity.clone();
    let total_up_clone = total_up.clone();
    let reason_up = close_reason.clone();
    let up = async move {
        // 1. Process initial coalesced application data (if any) through splitter
        if !initial_clt_data.is_empty() {
            let n = initial_clt_data.len();
            total_up_clone.fetch_add(n as u64, Ordering::Relaxed);
            stats.bytes_up.fetch_add(n as i64, Ordering::Relaxed);
            stats.socks5_bytes_up.fetch_add(n as i64, Ordering::Relaxed);
            if let (Some(ref mut s), Some(ref mut d), Some(ref mut e)) = (&mut splitter, &mut clt_dec, &mut tg_enc) {
                let frames = s.process(&initial_clt_data, d, e);
                if !frames.is_empty() {
                    if let Err(err) = ws_up.send_batch(&frames).await {
                        ldebug!("Bridge WS upstream send_batch initial error: {:?}", err);
                        bridge_cancel_up.cancel();
                        return;
                    }
                }
            } else {
                if let Err(err) = ws_up.send_chunked(&initial_clt_data, WS_BRIDGE_CHUNK_SIZE).await {
                    ldebug!("Bridge WS upstream send initial error: {:?}", err);
                    bridge_cancel_up.cancel();
                    return;
                }
            }
        }

        let mut buf = vec![0u8; WS_BRIDGE_CHUNK_SIZE];
        let mut split_scratch = Vec::with_capacity(4096);
        let mut split_ranges: Vec<(bool, usize, usize)> = Vec::with_capacity(16);
        let mut waiter_up = activity_up.waiter();
        loop {
            let res = waiter_up.wait(c_read.read(&mut buf), &bridge_cancel_up).await;
            match res {
                Ok(Ok(0)) => {
                    if let (Some(ref mut s), _, Some(ref mut e)) = (&mut splitter, &mut clt_dec, &mut tg_enc) {
                        let tail = s.flush(e);
                        if !tail.is_empty() {
                            let _ = ws_up.send_batch(&tail).await;
                        }
                    }
                    let _ = crate::bridge::bounded_io(
                        ws_up.send_close_frame(),
                        &bridge_cancel_up,
                        Duration::from_secs(5),
                    )
                    .await;
                    activity_up.upload_eof();
                    let mut r = reason_up.lock();
                    if *r == "Normal" {
                        *r = "ClientEof".to_string();
                    }
                    break;
                }
                Ok(Err(e)) => {
                    ldebug!("Bridge WS client read error: {}", e);
                    let mut r = reason_up.lock();
                    if *r == "Normal" {
                        *r = format!("ClientReadErr({})", e);
                    }
                    bridge_cancel_up.cancel();
                    break;
                }
                Err(wait_err) => {
                    if wait_err.kind() == std::io::ErrorKind::TimedOut {
                        let idle = ws_up.heartbeat_idle_for();
                        ldebug!("Bridge WS overall idle timeout exceeded ({}s)", idle.as_secs());
                        let mut r = reason_up.lock();
                        if *r == "Normal" {
                            *r = format!("IdleTimeout({}s)", idle.as_secs());
                        }
                    }
                    bridge_cancel_up.cancel();
                    break;
                }
                Ok(Ok(n)) => {
                    activity_up.touch();
                    total_up_clone.fetch_add(n as u64, Ordering::Relaxed);
                    stats.bytes_up.fetch_add(n as i64, Ordering::Relaxed);
                    stats.socks5_bytes_up.fetch_add(n as i64, Ordering::Relaxed);

                    if let (Some(ref mut s), Some(ref mut d), Some(ref mut e)) = (&mut splitter, &mut clt_dec, &mut tg_enc) {
                        s.process_in_place_into(&mut buf[..n], d, e, &mut split_scratch, &mut split_ranges);
                        if !split_ranges.is_empty() {
                            let send_res = tokio::select! {
                                _ = bridge_cancel_up.cancelled() => Err(WsError::Other("cancelled".to_string())),
                                r = ws_up.send_ranges(&buf[..n], &split_scratch, &split_ranges) => r,
                            };
                            if let Err(e) = send_res {
                                ldebug!("Bridge WS upstream send_batch error: {:?}", e);
                                let mut r = reason_up.lock();
                                if *r == "Normal" {
                                    *r = format!("WsSendBatchErr({:?})", e);
                                }
                                bridge_cancel_up.cancel();
                                break;
                            }
                        }
                    } else {
                        let send_res = tokio::select! {
                            _ = bridge_cancel_up.cancelled() => Err(WsError::Other("cancelled".to_string())),
                            r = ws_up.send_chunked(&buf[..n], WS_BRIDGE_CHUNK_SIZE) => r,
                        };
                        if let Err(e) = send_res {
                            ldebug!("Bridge WS upstream send error: {:?}", e);
                            let mut r = reason_up.lock();
                            if *r == "Normal" {
                                *r = format!("WsSendErr({:?})", e);
                            }
                            bridge_cancel_up.cancel();
                            break;
                        }
                    }
                }
            }
        }
    };

    // Down: WS -> Client
    let ws_down = ws.clone();
    let bridge_cancel_down = bridge_cancel.clone();
    let total_down_clone = total_down.clone();
    let reason_down = close_reason.clone();
    let down_dst = winner_domain.to_string();
    let down = async move {
        let mut bytes_before_stall: u64 = 0;
        let mut last_progress_log = Instant::now();
        let mut last_progress_bytes: u64 = 0;
        let mut first_rx = true;
        let base_domain = crate::balancer::normalize_domain(&down_dst);
        let cur_gen = crate::network_profile::current_generation();
        let mut waiter_down = activity.waiter();
        let mut data = Vec::with_capacity(64 * 1024);

        loop {
            let res = waiter_down
                .wait(ws_down.recv_into(&mut data), &bridge_cancel_down)
                .await
                .unwrap_or_else(|error| Err(WsError::Io(error)));
            match res {
                Ok(()) => {
                    if data.is_empty() {
                        continue;
                    }
                    activity.touch();
                    let n = data.len();
                    bytes_before_stall = bytes_before_stall.saturating_add(n as u64);
                    total_down_clone.fetch_add(n as u64, Ordering::Relaxed);
                    stats.bytes_down.fetch_add(n as i64, Ordering::Relaxed);
                    stats.socks5_bytes_down.fetch_add(n as i64, Ordering::Relaxed);

                    if first_rx && n > 0 {
                        first_rx = false;
                        if record_global_telemetry && !base_domain.is_empty() {
                            crate::balancer::BALANCER.write().record_useful_success(
                                cur_gen,
                                dc,
                                is_media,
                                &base_domain,
                            );
                        }
                    }

                    let current_total = total_down_clone.load(Ordering::Relaxed);
                    if current_total >= 64 * 1024 {
                        let now = Instant::now();
                        let elapsed = now.duration_since(last_progress_log);
                        if elapsed >= Duration::from_secs(5) {
                            let delta_b = current_total.saturating_sub(last_progress_bytes);
                            let speed = (delta_b as f64 / 1024.0) / elapsed.as_secs_f64();
                            crate::ldebug!(
                                "SOCKS5 DC{}{} transfer: rx={:.1} KB ({:.1} KB/s)",
                                dc,
                                if is_media { " (media)" } else { "" },
                                current_total as f64 / 1024.0,
                                speed
                            );
                            last_progress_log = now;
                            last_progress_bytes = current_total;
                        }
                    }

                    if let Err(e) =
                        bounded_write(&mut c_write, &data, &bridge_cancel_down, BRIDGE_WRITE_TIMEOUT)
                            .await
                    {
                        ldebug!("Bridge WS client write error: {}", e);
                        *reason_down.lock() = format!("ClientWriteErr({})", e);
                        bridge_cancel_down.cancel();
                        break;
                    }
                    if data.capacity() > 512 * 1024 {
                        data = Vec::with_capacity(64 * 1024);
                    }
                }
                Err(WsError::Timeout) => {
                    let idle = ws_down.heartbeat_idle_for();
                    if idle >= crate::config::profile_aware_absolute_idle_timeout() {
                        ldebug!("Bridge WS download idle timeout exceeded ({}s)", idle.as_secs());
                        let mut r = reason_down.lock();
                        if *r == "Normal" {
                            *r = format!("DownloadIdleTimeout({}s)", idle.as_secs());
                        }
                        bridge_cancel_down.cancel();
                        break;
                    }
                    continue;
                }
                Err(e) => {
                    ldebug!("Bridge WS downstream recv closed/error: {:?}", e);
                    {
                        let mut r = reason_down.lock();
                        if *r == "Normal" {
                            *r = format!("WsRecvErr({:?})", e);
                        }
                    }
                    let _ =
                        bounded_shutdown(&mut c_write, &bridge_cancel_down, BRIDGE_WRITE_TIMEOUT).await;
                    bridge_cancel_down.cancel();
                    break;
                }
            }
        }

        if record_global_telemetry {
            if first_rx && !base_domain.is_empty() {
                crate::balancer::BALANCER.write().record_failure(
                    cur_gen,
                    dc,
                    is_media,
                    &base_domain,
                );
            }

            let domain = ws_down.recovery_scope().to_string();
            let tracker_domain = if !base_domain.is_empty() { &base_domain } else { &domain };
            if bytes_before_stall == 0 && !bridge_cancel_down.is_cancelled() {
                crate::node_independence::NODE_INDEPENDENCE_TRACKER
                    .write()
                    .record_node_stall(tracker_domain, 0);
            } else if bytes_before_stall > 0 {
                crate::node_independence::NODE_INDEPENDENCE_TRACKER
                    .write()
                    .record_node_bytes_transferred(tracker_domain, bytes_before_stall);
                if !bridge_cancel_down.is_cancelled()
                    && (8 * 1024..=24 * 1024).contains(&bytes_before_stall)
                {
                    crate::autopilot::record_runtime_stall(bytes_before_stall);
                }
            }
        }
        let _ =
            bounded_shutdown(&mut c_write, &bridge_cancel_down, Duration::from_secs(2)).await;
    };

    let transfer = async {
        tokio::join!(up, down);
        bridge_cancel.cancel();
    };
    tokio::join!(transfer, heartbeat);
    ws.close().await;

    let duration = session_start.elapsed();
    let dur_sec = duration.as_secs_f64();
    let rx_kb = total_down.load(Ordering::Relaxed) as f64 / 1024.0;
    let tx_kb = total_up.load(Ordering::Relaxed) as f64 / 1024.0;
    let avg_speed_kb = if dur_sec > 0.05 { rx_kb / dur_sec } else { 0.0 };
    let reason = close_reason.lock().clone();
    crate::ldebug!(
        "SOCKS5 session ended: DC{}{} (dst={}), dur={:.1}s, rx={:.1} KB, tx={:.1} KB, avg={:.1} KB/s, reason={}",
        dc,
        if is_media { " (media)" } else { "" },
        winner_domain,
        dur_sec,
        rx_kb,
        tx_kb,
        avg_speed_kb,
        reason
    );
}



pub async fn bridge_socks5_stream<S>(
    mut client: TcpStream,
    mut upstream: S,
    initial_downlink: Vec<u8>,
    cancel_token: CancellationToken,
) where
    S: tokio::io::AsyncReadExt + tokio::io::AsyncWriteExt + Send + Unpin + 'static,
{
    if !initial_downlink.is_empty() {
        let init_len = initial_downlink.len() as i64;
        if bounded_write(&mut client, &initial_downlink, &cancel_token, BRIDGE_WRITE_TIMEOUT)
            .await
            .is_err()
        {
            return;
        }
        STATS.bytes_down.fetch_add(init_len, Ordering::Relaxed);
        STATS.socks5_bytes_down.fetch_add(init_len, Ordering::Relaxed);
    }
    let copy_res = tokio::select! {
        _ = cancel_token.cancelled() => Ok((0, 0)),
        res = tokio::io::copy_bidirectional(&mut client, &mut upstream) => res,
    };
    if let Ok((up_b, down_b)) = copy_res {
        if up_b > 0 {
            STATS.bytes_up.fetch_add(up_b as i64, Ordering::Relaxed);
            STATS.socks5_bytes_up.fetch_add(up_b as i64, Ordering::Relaxed);
        }
        if down_b > 0 {
            STATS.bytes_down.fetch_add(down_b as i64, Ordering::Relaxed);
            STATS.socks5_bytes_down.fetch_add(down_b as i64, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_bounded_write_success_and_cancellation() {
        let (mut client_reader, mut server_writer) = tokio::io::duplex(1024);
        let cancel = CancellationToken::new();

        let write_res = bounded_write(
            &mut server_writer,
            b"hello-bounded-write",
            &cancel,
            Duration::from_secs(2),
        )
        .await;
        assert!(write_res.is_ok());

        let mut read_buf = [0u8; 19];
        client_reader.read_exact(&mut read_buf).await.unwrap();
        assert_eq!(&read_buf, b"hello-bounded-write");

        cancel.cancel();
        let cancelled_res = bounded_write(
            &mut server_writer,
            b"should-not-be-written",
            &cancel,
            Duration::from_secs(2),
        )
        .await;
        assert!(cancelled_res.is_err());
        assert_eq!(
            cancelled_res.unwrap_err().kind(),
            std::io::ErrorKind::Interrupted
        );
    }

    #[tokio::test]
    async fn test_bounded_write_timeout_on_blocked_reader() {
        let (_client_reader, mut server_writer) = tokio::io::duplex(16);
        let cancel = CancellationToken::new();

        let _ = server_writer.write_all(&[1u8; 16]).await;

        let timeout_res = bounded_write(
            &mut server_writer,
            &[2u8; 32],
            &cancel,
            Duration::from_millis(50),
        )
        .await;

        assert!(timeout_res.is_err());
        assert_eq!(
            timeout_res.unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn test_is_telegram_host_classification() {
        assert!(is_telegram_host("149.154.167.50"));
        assert!(is_telegram_host("91.108.56.100"));
        assert!(is_telegram_host("91.105.192.100"));
        assert!(is_telegram_host("185.76.151.10"));
        assert!(is_telegram_host("95.161.76.100"));
        assert!(is_telegram_host("2001:b28:f23d:f001::a"));
        assert!(is_telegram_host("2001:67c:4e8:f002::a"));
        assert!(is_telegram_host("telegram.org"));
        assert!(is_telegram_host("api.telegram.org"));
        assert!(is_telegram_host("t.me"));

        assert!(!is_telegram_host("google.com"));
        assert!(!is_telegram_host("1.1.1.1"));
        assert!(!is_telegram_host("8.8.8.8"));
        assert!(!is_telegram_host("192.168.1.1"));
    }

    #[test]
    fn test_dc_from_init_and_patch() {
        // Build a mock 64-byte MTProto init for DC2 (chat)
        let mut init = [0u8; 64];
        for i in 0..64 {
            init[i] = (i * 7 + 13) as u8;
        }

        // Apply CTR keystream to inject valid proto (0xEEEEEEEE) and dc (2)
        let mut stream = crate::crypto::new_aes_ctr(&init[8..40], &init[40..56]);
        let mut ks = [0u8; 64];
        stream.xor(&mut ks);

        LittleEndian::write_u32(&mut init[56..60], 0xEEEEEEEE ^ LittleEndian::read_u32(&ks[56..60]));
        LittleEndian::write_i16(&mut init[60..62], 2 ^ LittleEndian::read_i16(&ks[60..62]));

        let res = dc_from_init(&init);
        assert_eq!(res, Some((2, false, 0xEEEEEEEE)));

        // Patch to DC4
        let patched = patch_init_dc(&init, 4);
        let res_patched = dc_from_init(&patched);
        assert_eq!(res_patched, Some((4, false, 0xEEEEEEEE)));

        // Patch to DC4 Media (negative DC)
        let patched_media = patch_init_dc(&init, -4);
        let res_patched_media = dc_from_init(&patched_media);
        assert_eq!(res_patched_media, Some((4, true, 0xEEEEEEEE)));
    }

    #[test]
    fn test_lookup_telegram_dc_ipv6_and_ipv4() {
        // Expanded IPv6 used by Telegram Android client
        assert_eq!(
            lookup_telegram_dc("2001:067c:04e8:f004:0000:0000:0000:0007"),
            Some((4, false))
        );
        // Shortened IPv6
        assert_eq!(lookup_telegram_dc("2001:67c:4e8:f004::7"), Some((4, false)));
        assert_eq!(lookup_telegram_dc("[2001:67c:4e8:f004::7]"), Some((4, false)));
        assert_eq!(lookup_telegram_dc("2001:67c:4e8:f002::a"), Some((2, false)));
        assert_eq!(lookup_telegram_dc("2001:b28:f23d:f001::a"), Some((1, false)));
        assert_eq!(lookup_telegram_dc("2001:b28:f23f:f005::a"), Some((5, false)));

        // IPv4
        assert_eq!(lookup_telegram_dc("149.154.167.91"), Some((4, false)));
        assert_eq!(lookup_telegram_dc("149.154.167.50"), Some((2, false)));
        assert_eq!(lookup_telegram_dc("149.154.167.118"), Some((4, true)));
        assert_eq!(lookup_telegram_dc("91.108.56.100"), Some((5, false)));
        assert_eq!(lookup_telegram_dc("91.105.192.100"), Some((203, false)));
    }

    #[test]
    fn test_resolve_socks5_telegram_destination_canonical() {
        // DC4 IPv6 maps to canonical DC4 IPv4
        let (dst, port) = resolve_socks5_telegram_destination(
            "2001:067c:04e8:f004:0000:0000:0000:0007",
            443,
            Some(4),
            false,
        );
        assert_eq!(dst, "149.154.167.91");
        assert_eq!(port, 443);

        // Explicit DC4 media IP is preserved verbatim
        let (dst, port) =
            resolve_socks5_telegram_destination("149.154.167.118", 443, Some(4), true);
        assert_eq!(dst, "149.154.167.118");
        assert_eq!(port, 443);

        // Non-explicit DC4 media IPv6 resolves to canonical DC4 media IPv4
        let (dst, port) = resolve_socks5_telegram_destination(
            "2001:067c:04e8:f004:0000:0000:0000:0007",
            443,
            Some(4),
            true,
        );
        assert_eq!(dst, "149.154.167.93");
        assert_eq!(port, 443);

        // DC2 maps to canonical DC2 IPv4
        let (dst, port) =
            resolve_socks5_telegram_destination("149.154.167.50", 443, Some(2), false);
        assert_eq!(dst, "149.154.167.51");
        assert_eq!(port, 443);
    }

    static SOCKS5_OPT_TEST_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    struct RestoreSocks5Opt {
        optimistic: bool,
        cf_enabled: bool,
        cf_domain: String,
        uplink_mode: i32,
    }
    impl Drop for RestoreSocks5Opt {
        fn drop(&mut self) {
            SOCKS5_OPTIMISTIC_RESPONSE.store(self.optimistic, Ordering::Relaxed);
            CFPROXY_ENABLED.store(self.cf_enabled, Ordering::Relaxed);
            CFPROXY.write().user_domain = self.cf_domain.clone();
            set_socks5_uplink_mode(self.uplink_mode);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn socks5_optimistic_vs_non_optimistic_reply_ordering_and_failure() {
        let _lock = SOCKS5_OPT_TEST_LOCK.lock();
        let _restore = RestoreSocks5Opt {
            optimistic: SOCKS5_OPTIMISTIC_RESPONSE.load(Ordering::Relaxed),
            cf_enabled: CFPROXY_ENABLED.load(Ordering::Relaxed),
            cf_domain: CFPROXY.read().user_domain.clone(),
            uplink_mode: get_socks5_uplink_mode(),
        };

        CFPROXY_ENABLED.store(true, Ordering::Relaxed);
        CFPROXY.write().user_domain = "worker.example.com".to_string();
        set_socks5_uplink_mode(SOCKS5_UPLINK_WORKER);

        // 1. Non-optimistic mode (false): does NOT send 0x05 0x00 before acquire_ws finishes,
        //    and sends 0x05 0x05 when upstream fails.
        SOCKS5_OPTIMISTIC_RESPONSE.store(false, Ordering::Relaxed);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server_side, _) = listener.accept().await.unwrap();

        let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
        let cancel = CancellationToken::new();
        let server_task = tokio::spawn(async move {
            handle_socks5_telegram_client(
                server_side,
                "149.154.167.51".to_string(),
                443,
                cancel,
                |_dc, _media, _dst, _port, _init, _cancel| async move {
                    let _ = gate_rx.await;
                    None
                },
            )
            .await;
        });

        let mut reply = [0u8; 10];
        let early_read =
            tokio::time::timeout(Duration::from_millis(60), client.read_exact(&mut reply)).await;
        assert!(
            early_read.is_err(),
            "non-optimistic SOCKS5 must not reply before upstream acquire completes"
        );

        let _ = gate_tx.send(());
        client
            .read_exact(&mut reply)
            .await
            .expect("read 0x05 0x05 failure reply");
        assert_eq!(reply, [0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        server_task.await.unwrap();

        // 2. Optimistic mode (true): sends 0x05 0x00 immediately before reading 64-byte init
        //    or calling acquire_ws.
        SOCKS5_OPTIMISTIC_RESPONSE.store(true, Ordering::Relaxed);
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let mut client2 = TcpStream::connect(addr2).await.unwrap();
        let (server_side2, _) = listener2.accept().await.unwrap();

        let cancel2 = CancellationToken::new();
        let server_task2 = tokio::spawn(async move {
            handle_socks5_telegram_client(
                server_side2,
                "149.154.167.51".to_string(),
                443,
                cancel2,
                |_dc, _media, _dst, _port, _init, _cancel| async move { None },
            )
            .await;
        });

        let mut reply2 = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(1), client2.read_exact(&mut reply2))
            .await
            .expect("optimistic reply timeout")
            .expect("optimistic reply read");
        assert_eq!(reply2, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        drop(client2);
        server_task2.await.unwrap();
    }

    #[test]
    fn test_socks5_slot_dec_in_flight_underflow_guard() {
        let slot = Socks5Slot::new();
        slot.in_flight.store(2, Ordering::Relaxed);
        slot.dec_in_flight(1);
        assert_eq!(slot.in_flight_count(), 1);
        let _ = slot.drain_all();
        assert_eq!(slot.in_flight_count(), 0);
        slot.dec_in_flight(5);
        assert_eq!(slot.in_flight_count(), 0);
    }
}
