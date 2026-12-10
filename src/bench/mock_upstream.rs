use crate::bench::tls_cert::IsolatedTlsMaterial;
use crate::crypto::{new_aes_ctr, xor_mask_in_place, TrackedStream};
use crate::ws::{build_frame, compute_sec_websocket_accept, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG};
use byteorder::{ByteOrder, LittleEndian};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

pub const BENCH_SECRET_HEX: &str = "00112233445566778899aabbccddeeff";
pub const BENCH_SECRET_BYTES: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

#[derive(Clone, Copy, Debug)]
pub enum UpstreamBehavior {
    /// Reads 64-byte MTProto/Obfuscated2 init, decrypts/re-encrypts frames like TG DC.
    MtprotoEcho,
    /// Skips initial 64-byte Obfuscated2 header in first frame, echoes subsequent bytes.
    Socks5Echo { skip_init_64: bool },
    /// Streams `total_bytes` in `chunk_size` binary WS frames once the client sends 64B init.
    MediaStream {
        total_bytes: usize,
        chunk_size: usize,
        mtproto_encrypt: bool,
    },
}

#[derive(Clone, Copy, Debug, Default)]
pub struct FaultInjection {
    pub rtt_delay_ms: u64,
    pub jitter_ms: u64,
    pub reject_429_count: usize,
    pub rst_count: usize,
    pub blackhole_count: usize,
    /// Reads client's initial bytes (e.g. TLS ClientHello) then abruptly drops TCP socket.
    pub post_handshake_rst_count: usize,
    /// When > 0, splits server TCP writes into tiny fragments (e.g. 1..17 bytes) to stress deframers.
    pub max_write_fragment: usize,
    /// Optional TSPU-style rate cap `(after_kb, limit_kbps)` in MediaStream.
    pub tspu_throttle_kbps_after_kb: Option<(usize, u64)>,
    /// Periodic head-of-line stall injected in MediaStream / echo writes.
    pub chunk_stall_ms: u64,
}

#[inline]
async fn maybe_sleep_rtt_and_jitter(base_ms: u64, jitter_ms: u64, seq: u64) {
    let jitter = if jitter_ms > 0 {
        (seq.wrapping_mul(6364136223846793005).wrapping_add(1) >> 32) % (jitter_ms + 1)
    } else {
        0
    };
    let total = base_ms.saturating_add(jitter);
    if total > 0 {
        tokio::time::sleep(Duration::from_millis(total)).await;
    }
}

async fn write_frame_with_faults<S: AsyncWrite + Unpin>(
    stream: &mut S,
    data: &[u8],
    faults: &FaultInjection,
    seq: u64,
) -> std::io::Result<()> {
    if faults.chunk_stall_ms > 0 && seq % 7 == 3 {
        tokio::time::sleep(Duration::from_millis(faults.chunk_stall_ms)).await;
    }
    if faults.max_write_fragment == 0 || data.len() <= faults.max_write_fragment {
        return stream.write_all(data).await;
    }
    let step = faults.max_write_fragment.max(1);
    for (idx, chunk) in data.chunks(step).enumerate() {
        stream.write_all(chunk).await?;
        let _ = stream.flush().await;
        if idx % 4 == 3 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    Ok(())
}

pub struct MockUpstreamHandle {
    pub addr: SocketAddr,
    pub cancel: CancellationToken,
    pub accepted_conns: Arc<AtomicU64>,
    pub active_conns: Arc<AtomicUsize>,
    pub bytes_rx: Arc<AtomicU64>,
    pub bytes_tx: Arc<AtomicU64>,
}

impl Drop for MockUpstreamHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

pub fn build_io_runtime(threads: usize) -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads.clamp(1, 8))
        .thread_name("mirrly-bench-io")
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build mirrly-bench-io runtime: {e}"))
}

/// Spawns an isolated local Mock Cloudflare WSS / Flowseal / TG DC server on the `io_rt` runtime.
pub fn spawn_mock_upstream(
    io_rt: &tokio::runtime::Handle,
    tls_acceptor: Option<TlsAcceptor>,
    behavior: UpstreamBehavior,
    faults: FaultInjection,
) -> Result<MockUpstreamHandle, String> {
    let std_listener =
        std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("mock bind failed: {e}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("mock set_nonblocking failed: {e}"))?;
    let addr = std_listener
        .local_addr()
        .map_err(|e| format!("mock local_addr failed: {e}"))?;

    let cancel = CancellationToken::new();
    let accepted_conns = Arc::new(AtomicU64::new(0));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let bytes_rx = Arc::new(AtomicU64::new(0));
    let bytes_tx = Arc::new(AtomicU64::new(0));

    let c_loop = cancel.clone();
    let acc_clone = accepted_conns.clone();
    let act_clone = active_conns.clone();
    let rx_clone = bytes_rx.clone();
    let tx_clone = bytes_tx.clone();
    let fault_seq = Arc::new(AtomicUsize::new(0));

    io_rt.spawn(async move {
        let listener = match TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(_) => return,
        };
        loop {
            tokio::select! {
                _ = c_loop.cancelled() => break,
                res = listener.accept() => {
                    let (tcp, _) = match res {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    let _ = tcp.set_nodelay(true);
                    let seq = fault_seq.fetch_add(1, Ordering::Relaxed);
                    acc_clone.fetch_add(1, Ordering::Relaxed);
                    let act = act_clone.clone();
                    let rx = rx_clone.clone();
                    let tx = tx_clone.clone();
                    let acceptor = tls_acceptor.clone();
                    let c_conn = c_loop.child_token();
                    tokio::spawn(async move {
                        act.fetch_add(1, Ordering::Relaxed);
                        if seq < faults.rst_count {
                            drop(tcp);
                            act.fetch_sub(1, Ordering::Relaxed);
                            return;
                        }
                        let after_rst = faults.rst_count;
                        let after_bh = after_rst.saturating_add(faults.blackhole_count);
                        if seq >= after_rst && seq < after_bh {
                            let _hold = tcp;
                            c_conn.cancelled().await;
                            act.fetch_sub(1, Ordering::Relaxed);
                            return;
                        }
                        let after_post_rst = after_bh.saturating_add(faults.post_handshake_rst_count);
                        if seq >= after_bh && seq < after_post_rst {
                            let mut tcp = tcp;
                            let mut peek = [0u8; 256];
                            let _ = tokio::time::timeout(Duration::from_millis(150), tcp.read(&mut peek)).await;
                            drop(tcp);
                            act.fetch_sub(1, Ordering::Relaxed);
                            return;
                        }
                        let after_429 = after_post_rst.saturating_add(faults.reject_429_count);
                        let force_429 = seq >= after_post_rst && seq < after_429;
                        if let Some(acc) = acceptor {
                            if let Ok(tls) = acc.accept(tcp).await {
                                handle_ws_conn(tls, behavior, faults, force_429, rx, tx, c_conn).await;
                            }
                        } else {
                            handle_ws_conn(tcp, behavior, faults, force_429, rx, tx, c_conn).await;
                        }
                        act.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            }
        }
    });

    Ok(MockUpstreamHandle {
        addr,
        cancel,
        accepted_conns,
        active_conns,
        bytes_rx,
        bytes_tx,
    })
}

async fn read_ws_frame<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 2];
    if reader.read_exact(&mut hdr).await.is_err() {
        return Ok(None);
    }
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let mut len = (hdr[1] & 0x7f) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        reader.read_exact(&mut ext).await?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        reader.read_exact(&mut ext).await?;
        len = u64::from_be_bytes(ext) as usize;
    }
    if len > 4 * 1024 * 1024 {
        return Ok(None);
    }
    let mut mask = [0u8; 4];
    if masked {
        reader.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    if masked {
        xor_mask_in_place(&mut payload, &mask);
    }
    Ok(Some((opcode, payload)))
}

async fn handle_ws_conn<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    behavior: UpstreamBehavior,
    faults: FaultInjection,
    force_429: bool,
    bytes_rx: Arc<AtomicU64>,
    bytes_tx: Arc<AtomicU64>,
    cancel: CancellationToken,
) {
    let mut reader = BufReader::with_capacity(64 * 1024, stream);
    let mut req_lines = Vec::new();
    let mut op_seq = 0u64;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                if line == "\r\n" || line == "\n" {
                    break;
                }
                req_lines.push(line);
                if req_lines.len() > 64 {
                    return;
                }
            }
        }
    }

    maybe_sleep_rtt_and_jitter(faults.rtt_delay_ms, faults.jitter_ms, op_seq).await;
    op_seq = op_seq.wrapping_add(1);

    if force_429 {
        let _ = reader
            .get_mut()
            .write_all(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n")
            .await;
        return;
    }

    let ws_key = req_lines
        .iter()
        .find_map(|l| {
            let t = l.trim();
            if t.len() > 19 && t[..19].eq_ignore_ascii_case("sec-websocket-key: ") {
                Some(t[19..].trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_default();
    if ws_key.is_empty() {
        return;
    }

    let early_data = req_lines.iter().find_map(|l| {
        let t = l.trim();
        if t.len() > 24 && t[..24].eq_ignore_ascii_case("sec-websocket-protocol: ") {
            let val = t[24..].trim();
            if val.eq_ignore_ascii_case("binary") {
                None
            } else {
                use base64::Engine;
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(val)
                    .or_else(|_| base64::engine::general_purpose::STANDARD.decode(val))
                    .ok()
            }
        } else {
            None
        }
    });

    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nCF-RAY: bench-DFW\r\n\r\n",
        compute_sec_websocket_accept(&ws_key)
    );
    if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
        return;
    }

    let mut init_buf = Vec::new();
    if let Some(ed) = early_data {
        init_buf.extend_from_slice(&ed);
    }

    match behavior {
        UpstreamBehavior::MtprotoEcho => {
            while init_buf.len() < 64 {
                match read_ws_frame(&mut reader).await {
                    Ok(Some((OP_BINARY, p))) => {
                        bytes_rx.fetch_add(p.len() as u64, Ordering::Relaxed);
                        init_buf.extend_from_slice(&p);
                    }
                    Ok(Some((OP_PING, p))) => {
                        let _ = reader.get_mut().write_all(&build_frame(OP_PONG, &p, false)).await;
                    }
                    _ => return,
                }
            }
            let (mut up_dec, mut up_enc) = derive_upstream_ciphers(&init_buf[..64]);
            let mut remainder = init_buf[64..].to_vec();
            if !remainder.is_empty() {
                up_dec.xor(&mut remainder);
                up_enc.xor(&mut remainder);
                bytes_tx.fetch_add(remainder.len() as u64, Ordering::Relaxed);
                if reader
                    .get_mut()
                    .write_all(&build_frame(OP_BINARY, &remainder, false))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = read_ws_frame(&mut reader) => {
                        match res {
                            Ok(Some((OP_BINARY, mut payload))) => {
                                bytes_rx.fetch_add(payload.len() as u64, Ordering::Relaxed);
                                op_seq = op_seq.wrapping_add(1);
                                maybe_sleep_rtt_and_jitter(faults.rtt_delay_ms, faults.jitter_ms, op_seq).await;
                                up_dec.xor(&mut payload);
                                up_enc.xor(&mut payload);
                                bytes_tx.fetch_add(payload.len() as u64, Ordering::Relaxed);
                                if write_frame_with_faults(reader.get_mut(), &build_frame(OP_BINARY, &payload, false), &faults, op_seq).await.is_err() {
                                    break;
                                }
                            }
                            Ok(Some((OP_PING, p))) => {
                                if reader.get_mut().write_all(&build_frame(OP_PONG, &p, false)).await.is_err() {
                                    break;
                                }
                            }
                            Ok(Some((OP_CLOSE, _))) | Ok(None) | Err(_) => break,
                            _ => {}
                        }
                    }
                }
            }
        }
        UpstreamBehavior::Socks5Echo { skip_init_64 } => {
            let mut skipped = !skip_init_64;
            if !skipped && init_buf.len() >= 64 {
                skipped = true;
                let rest = &init_buf[64..];
                if !rest.is_empty() {
                    bytes_tx.fetch_add(rest.len() as u64, Ordering::Relaxed);
                    if reader
                        .get_mut()
                        .write_all(&build_frame(OP_BINARY, rest, false))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = read_ws_frame(&mut reader) => {
                        match res {
                            Ok(Some((OP_BINARY, payload))) => {
                                bytes_rx.fetch_add(payload.len() as u64, Ordering::Relaxed);
                                if !skipped {
                                    init_buf.extend_from_slice(&payload);
                                    if init_buf.len() >= 64 {
                                        skipped = true;
                                        let rest = &init_buf[64..];
                                        if !rest.is_empty() {
                                            bytes_tx.fetch_add(rest.len() as u64, Ordering::Relaxed);
                                            if reader.get_mut().write_all(&build_frame(OP_BINARY, rest, false)).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    continue;
                                }
                                op_seq = op_seq.wrapping_add(1);
                                maybe_sleep_rtt_and_jitter(faults.rtt_delay_ms, faults.jitter_ms, op_seq).await;
                                bytes_tx.fetch_add(payload.len() as u64, Ordering::Relaxed);
                                if write_frame_with_faults(reader.get_mut(), &build_frame(OP_BINARY, &payload, false), &faults, op_seq).await.is_err() {
                                    break;
                                }
                            }
                            Ok(Some((OP_PING, p))) => {
                                if reader.get_mut().write_all(&build_frame(OP_PONG, &p, false)).await.is_err() {
                                    break;
                                }
                            }
                            Ok(Some((OP_CLOSE, _))) | Ok(None) | Err(_) => break,
                            _ => {}
                        }
                    }
                }
            }
        }
        UpstreamBehavior::MediaStream {
            total_bytes,
            chunk_size,
            mtproto_encrypt,
        } => {
            while init_buf.len() < 64 {
                match read_ws_frame(&mut reader).await {
                    Ok(Some((OP_BINARY, p))) => {
                        bytes_rx.fetch_add(p.len() as u64, Ordering::Relaxed);
                        init_buf.extend_from_slice(&p);
                    }
                    Ok(Some((OP_PING, p))) => {
                        let _ = reader.get_mut().write_all(&build_frame(OP_PONG, &p, false)).await;
                    }
                    _ => return,
                }
            }
            let mut up_enc = if mtproto_encrypt {
                let (_, enc) = derive_upstream_ciphers(&init_buf[..64]);
                Some(enc)
            } else {
                None
            };
            let chunk_sz = chunk_size.clamp(1024, 64 * 1024);
            let mut pattern = vec![0x5Au8; chunk_sz];
            for (idx, b) in pattern.iter_mut().enumerate() {
                *b = (idx & 0xff) as u8;
            }
            let mut sent = 0usize;
            let mut send_buf = Vec::with_capacity(chunk_sz);
            while sent < total_bytes && !cancel.is_cancelled() {
                let cap_step = if let Some((after_kb, _)) = faults.tspu_throttle_kbps_after_kb {
                    if sent >= after_kb * 1024 {
                        chunk_sz.min(8 * 1024)
                    } else {
                        chunk_sz
                    }
                } else {
                    chunk_sz
                };
                let take = (total_bytes - sent).min(cap_step);
                send_buf.clear();
                send_buf.extend_from_slice(&pattern[..take]);
                if let Some(ref mut enc) = up_enc {
                    enc.xor(&mut send_buf);
                }
                op_seq = op_seq.wrapping_add(1);
                if write_frame_with_faults(
                    reader.get_mut(),
                    &build_frame(OP_BINARY, &send_buf, false),
                    &faults,
                    op_seq,
                )
                .await
                .is_err()
                {
                    break;
                }
                bytes_tx.fetch_add(take as u64, Ordering::Relaxed);
                sent += take;
                if let Some((after_kb, limit_kbps)) = faults.tspu_throttle_kbps_after_kb {
                    if sent >= after_kb * 1024 && limit_kbps > 0 {
                        let bits = (take as f64) * 8.0;
                        let sleep_ms = ((bits / (limit_kbps as f64 * 1000.0)) * 1000.0)
                            .round()
                            .clamp(1.0, 2000.0) as u64;
                        tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                    }
                }
            }
            let _ = reader
                .get_mut()
                .write_all(&build_frame(OP_CLOSE, &[], false))
                .await;
            let _ = reader.get_mut().flush().await;
        }
    }
}

/// Derives upstream TG DC `up_dec` / `up_enc` from a 64-byte `relay_init` envelope.
pub fn derive_upstream_ciphers(relay_init: &[u8]) -> (TrackedStream, TrackedStream) {
    let mut rev = [0u8; 48];
    for i in 0..48 {
        rev[i] = relay_init[8 + 47 - i];
    }
    let mut up_dec = new_aes_ctr(&relay_init[8..40], &relay_init[40..56]);
    let up_enc = new_aes_ctr(&rev[..32], &rev[32..]);
    let mut skip = [0u8; 64];
    up_dec.xor(&mut skip);
    (up_dec, up_enc)
}

/// Builds a valid Obfuscated2 64-byte envelope + returns `(encrypted_64, clt_enc, clt_dec)`
/// matching `proxy::handle_client` and `socks5` key derivation.
pub fn build_obfuscated2_client_handshake(
    secret: &[u8],
    proto_tag: u32,
    dc_id: i16,
    use_secret_hash: bool,
) -> ([u8; 64], TrackedStream, TrackedStream) {
    let mut init = [0u8; 64];
    let mut rng = rand::thread_rng();
    loop {
        rng.fill_bytes(&mut init);
        if init[0] == 0xef || (init[0] == 0x16 && init[1] == 0x03) {
            continue;
        }
        let s = &init[..4];
        if s == b"GET " || s == b"POST" || s == b"HEAD" || s == b"OPTI" {
            continue;
        }
        if init[4] == 0 && init[5] == 0 && init[6] == 0 && init[7] == 0 {
            continue;
        }
        break;
    }

    LittleEndian::write_u32(&mut init[56..60], proto_tag);
    LittleEndian::write_u16(&mut init[60..62], dc_id as u16);

    let (mut clt_enc, clt_dec) = if use_secret_hash {
        let mut h_enc = Sha256::new();
        h_enc.update(&init[8..40]);
        h_enc.update(secret);
        let enc = new_aes_ctr(&h_enc.finalize(), &init[40..56]);

        let mut rev = [0u8; 48];
        for i in 0..48 {
            rev[i] = init[8 + 47 - i];
        }
        let mut h_dec = Sha256::new();
        h_dec.update(&rev[..32]);
        h_dec.update(secret);
        let dec = new_aes_ctr(&h_dec.finalize(), &rev[32..]);
        (enc, dec)
    } else {
        let mut enc = new_aes_ctr(&init[8..40], &init[40..56]);
        let mut dec_peek = enc.clone_state();
        let mut skip = [0u8; 64];
        dec_peek.xor(&mut skip);
        let mut encrypted = init;
        enc.xor(&mut encrypted);
        encrypted[..56].copy_from_slice(&init[..56]);
        return (encrypted, enc, dec_peek);
    };

    let mut encrypted = init;
    clt_enc.xor(&mut encrypted);
    encrypted[..56].copy_from_slice(&init[..56]);
    (encrypted, clt_enc, clt_dec)
}

/// Builds a valid FakeTLS ClientHello record passing `faketls::verify_fake_tls_client_hello_at`.
pub fn build_faketls_client_hello(secret: &[u8], sni: &str) -> Vec<u8> {
    type HmacSha256 = Hmac<Sha256>;
    let mut rng = rand::thread_rng();
    let mut session_id = [0u8; 32];
    rng.fill_bytes(&mut session_id);

    // Minimal ClientHello body with SNI extension
    let sni_bytes = sni.as_bytes();
    let sni_list_len = (3 + sni_bytes.len()) as u16;
    let sni_ext_len = 2 + sni_list_len;
    let exts_total = 4 + sni_ext_len;

    let mut body = Vec::with_capacity(128 + sni_bytes.len());
    body.push(0x01); // ClientHello
    body.extend_from_slice(&[0x00, 0x00, 0x00]); // handshake_len placeholder
    body.extend_from_slice(&[0x03, 0x03]); // legacy TLS 1.2
    let random_offset_in_body = body.len();
    body.extend_from_slice(&[0u8; 32]); // client_random placeholder
    body.push(0x20);
    body.extend_from_slice(&session_id);
    // cipher_suites (2 bytes len = 2, TLS_AES_128_GCM_SHA256)
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    // compression (len = 1, null)
    body.extend_from_slice(&[0x01, 0x00]);
    // extensions total len
    body.extend_from_slice(&exts_total.to_be_bytes());
    // server_name ext (0x0000)
    body.extend_from_slice(&[0x00, 0x00]);
    body.extend_from_slice(&sni_ext_len.to_be_bytes());
    body.extend_from_slice(&sni_list_len.to_be_bytes());
    body.push(0x00); // host_name
    body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(sni_bytes);

    let hs_len = body.len() - 4;
    body[1] = ((hs_len >> 16) & 0xff) as u8;
    body[2] = ((hs_len >> 8) & 0xff) as u8;
    body[3] = (hs_len & 0xff) as u8;

    let mut record = Vec::with_capacity(5 + body.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(body.len() as u16).to_be_bytes());
    record.extend_from_slice(&body);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let mut mac = HmacSha256::new_from_slice(secret).expect("valid HMAC key");
    mac.update(&record);
    let digest = mac.finalize().into_bytes();

    let rand_start = 5 + random_offset_in_body;
    record[rand_start..rand_start + 28].copy_from_slice(&digest[..28]);
    let ts_bytes = now_secs.to_le_bytes();
    for i in 0..4 {
        record[rand_start + 28 + i] = digest[28 + i] ^ ts_bytes[i];
    }
    record
}

/// Connects to an isolated benchmark upstream using optional TLS (`PaddedTls13AeadAlgorithm`
/// + `TlsClientHelloSplitStream`) and real `ws_upgrade_stream` RFC 6455 handshake.
pub async fn bench_dial_upstream_ws(
    addr: SocketAddr,
    tls_mat: Option<&IsolatedTlsMaterial>,
    padding_enabled: bool,
    split_sni: bool,
    record_split: bool,
    early_data: Option<&[u8]>,
) -> Result<crate::ws::RawWebSocket, crate::ws::WsError> {
    let tcp = TcpStream::connect(addr).await.map_err(crate::ws::WsError::Io)?;
    let _ = tcp.set_nodelay(true);
    let ws_stream = if let Some(mat) = tls_mat {
        let cfg = if padding_enabled {
            mat.client_config_padded.clone()
        } else {
            mat.client_config_plain.clone()
        };
        let connector = tokio_rustls::TlsConnector::from(cfg);
        let sni = crate::ws::server_name("bench.mirrly.local");
        let split_stream = crate::ws::TlsClientHelloSplitStream::new_with_options(
            tcp,
            split_sni,
            Duration::ZERO,
            record_split,
        );
        let tls = connector
            .connect(sni, split_stream)
            .await
            .map_err(crate::ws::WsError::Io)?;
        crate::ws::WsStream::Tls(tls)
    } else {
        crate::ws::WsStream::Plain(tcp)
    };
    crate::ws::ws_upgrade_stream(
        ws_stream,
        "bench.mirrly.local",
        "/apiws",
        early_data,
        Duration::from_secs(5),
    )
    .await
}

/// Performs an authentic client-side RFC 1928 SOCKS5 `CONNECT 149.154.167.51:443` handshake.
pub async fn client_socks5_connect(
    stream: &mut TcpStream,
    is_media: bool,
) -> std::io::Result<()> {
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method != [0x05, 0x00] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unexpected SOCKS5 method reply",
        ));
    }
    let ip = if is_media {
        [149, 154, 167, 91] // DC4 media
    } else {
        [149, 154, 167, 51] // DC2 chat
    };
    stream
        .write_all(&[0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], 0x01, 0xbb])
        .await?;
    let mut rep = [0u8; 10];
    stream.read_exact(&mut rep).await?;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 connect rejected: rep={}", rep[1]),
        ));
    }
    Ok(())
}

/// Builds an Intermediate-framed MTProto packet (`[4B len][payload]`) for `MsgSplitter` testing.
pub fn encode_intermediate_frame(payload: &[u8], out: &mut Vec<u8>) {
    let len = (payload.len() as u32).to_le_bytes();
    out.extend_from_slice(&len);
    out.extend_from_slice(payload);
}

#[allow(dead_code)]
fn _keep_atomic_bool(_: &AtomicBool) {}
