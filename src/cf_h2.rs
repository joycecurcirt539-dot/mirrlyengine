//! HTTP/2 `/api` multiplexing transport for Flowseal Cloudflare media flows.
//!
//! Sends discrete plain MTProto RPC packets as HTTP/2 `POST /api` requests over a shared
//! TLS ALPN `h2` connection per `(effective_dc, domain, network_generation)` instead of keeping
//! long-lived WebSocket tunnels open for heavy downloads/uploads. Each local connection caps its
//! in-flight streams and memory budget while transparently falling back to WebSocket if HTTP/2
//! ALPN or `/api` is unavailable.

use crate::balancer::BALANCER;
use crate::cfproxy::{
    cfproxy_429_cooldown_remaining_scoped, clear_cfproxy_429_cooldown_scoped,
    clear_cfproxy_recovery_cooldown, get_cached_winner, invalidate_winner_host,
    mark_cfproxy_429_cooldown_scoped, resolve_dual_stack_ips, select_flowseal_candidates_for_dc,
    set_cached_winner, try_acquire_uplink_dial, ProtoScope,
};
use crate::config::{
    adaptive_ws_connect_timeout, Stats, DC_OVERRIDES,
};
use crate::crypto::{TrackedStream, PROTO_ABRIDGED, PROTO_INTERMEDIATE, PROTO_PADDED_INTERMEDIATE};
use crate::faketls::{read_tls_app_data, write_tls_app_data};
use crate::generation_guard::{is_current, snapshot, GenerationStamp};
use crate::network_profile::{current_generation, is_network_offline};
use crate::proxy::WsPool;
use crate::recovery::{
    effective_tls_fingerprint, order_socket_addrs_for_host, record_if_current,
    record_stage_failure, record_stage_success, EstablishmentStage, RecoveryCause,
};
use crate::tls_observability::TLS_TRACKER;
use crate::ws::{
    connect_outbound_tcp, get_h2_tls_config_for_fingerprint, is_tls_enabled,
    is_tls_record_padding_enabled, server_name, should_split_tls_sni, ws_handshake_timeout,
    TlsClientHelloSplitStream, WsError, WsHandshakeError,
};
use byteorder::{ByteOrder, LittleEndian};
use bytes::Bytes;
use h2::client::SendRequest;
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify, Semaphore};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

/// Hard upper bound on a single HTTP/2 `/api` request or response MTProto payload.
pub const MAX_H2_PACKET_LEN: usize = 4 * 1024 * 1024;
/// Maximum payload size buffered for automatic idempotent RPC replay.
const MAX_REPLAY_PAYLOAD_LEN: usize = 64 * 1024;
const MAX_REPLAY_ATTEMPTS: usize = 3;
const REPLAY_DEADLINE: Duration = Duration::from_secs(30);
/// Concurrency cap across a single pooled HTTP/2 connection (`H2Lane`).
const MAX_CONCURRENT_LANE_REQS: usize = 16;
/// Per-client-connection concurrency cap so one stream cannot starve sibling channels.
const MAX_CHANNEL_INFLIGHT_REQS: usize = 4;
/// Per-client-connection buffered RPC byte budget before backpressuring socket reads.
const MAX_CHANNEL_INFLIGHT_BYTES: usize = 16 * 1024 * 1024;
const CLIENT_READ_BUF_SIZE: usize = 64 * 1024;
const H2_LANE_IDLE_TTL: Duration = Duration::from_secs(55);
const H2_UNSUPPORTED_TTL: Duration = Duration::from_secs(300);
const RPC_POST_TIMEOUT: Duration = Duration::from_secs(35);
const MAX_LANES_PER_SLOT: usize = 2;

const CHROME_ORIGIN: &str = "https://web.telegram.org";
const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

static PROCESS_START: Lazy<Instant> = Lazy::new(Instant::now);

#[inline]
fn now_ms() -> u64 {
    PROCESS_START.elapsed().as_millis() as u64
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct LaneKey {
    dc: i32,
    domain: String,
    generation: u64,
}

/// Shared HTTP/2 connection multiplexer towards `https://kws{dc}.{domain}/api`.
pub struct H2Lane {
    pub dc: i32,
    pub domain: String,
    pub target_host: String,
    pub peer_ip: IpAddr,
    pub generation: u64,
    sender: SendRequest<Bytes>,
    permits: Arc<Semaphore>,
    dead: Arc<AtomicBool>,
    last_used_ms: AtomicU64,
    rpc_success_once: AtomicBool,
}

impl H2Lane {
    /// Returns true while the background `h2` connection driver has not closed or GOAWAY'd.
    #[inline]
    pub fn is_alive(&self) -> bool {
        !self.dead.load(Ordering::Acquire)
    }

    #[inline]
    fn touch(&self) {
        self.last_used_ms.store(now_ms(), Ordering::Relaxed);
    }

    #[inline]
    fn is_idle_expired(&self) -> bool {
        let last = self.last_used_ms.load(Ordering::Relaxed);
        now_ms().saturating_sub(last) > H2_LANE_IDLE_TTL.as_millis() as u64
    }

    #[inline]
    fn mark_dead(&self) {
        self.dead.store(true, Ordering::Release);
    }
}

static H2_POOL: Lazy<parking_lot::Mutex<HashMap<LaneKey, Vec<Arc<H2Lane>>>>> =
    Lazy::new(|| parking_lot::Mutex::new(HashMap::new()));

/// Domains whose `/api` HTTP/2 endpoint recently returned non-H2 ALPN or HTTP 400/403/404/405/501.
static H2_UNSUPPORTED: Lazy<parking_lot::Mutex<HashMap<String, (Instant, u64)>>> =
    Lazy::new(|| parking_lot::Mutex::new(HashMap::new()));

/// Drops all pooled HTTP/2 lanes and clears transient `/api` incompatibility flags.
pub fn clear_pool() {
    let drained: Vec<Arc<H2Lane>> = {
        let mut guard = H2_POOL.lock();
        guard.drain().flat_map(|(_, lanes)| lanes).collect()
    };
    for lane in drained {
        lane.mark_dead();
    }
    H2_UNSUPPORTED.lock().clear();
}

fn is_domain_h2_unsupported(domain: &str, net_gen: u64) -> bool {
    let now = Instant::now();
    let mut map = H2_UNSUPPORTED.lock();
    map.retain(|_, (until, g)| *g == net_gen && *until > now);
    map.contains_key(domain)
}

fn mark_domain_h2_unsupported(domain: &str, net_gen: u64) {
    H2_UNSUPPORTED
        .lock()
        .insert(domain.to_string(), (Instant::now() + H2_UNSUPPORTED_TTL, net_gen));
}

fn evict_lane_from_pool(lane: &H2Lane) {
    let key = LaneKey {
        dc: lane.dc,
        domain: lane.domain.clone(),
        generation: lane.generation,
    };
    let mut guard = H2_POOL.lock();
    if let Some(list) = guard.get_mut(&key) {
        list.retain(|item| !std::ptr::eq(Arc::as_ptr(item), lane as *const H2Lane) && item.is_alive());
        if list.is_empty() {
            guard.remove(&key);
        }
    }
}

fn take_cached_lane(dc: i32, domain: &str, generation: u64) -> Option<Arc<H2Lane>> {
    let key = LaneKey {
        dc,
        domain: domain.to_string(),
        generation,
    };
    let mut guard = H2_POOL.lock();
    guard.retain(|k, lanes| {
        if k.generation != generation {
            for l in lanes.iter() {
                l.mark_dead();
            }
            return false;
        }
        lanes.retain(|l| l.is_alive() && !l.is_idle_expired());
        !lanes.is_empty()
    });
    let lanes = guard.get(&key)?;
    // Prefer the lane with the most free stream permits that still has room.
    lanes
        .iter()
        .filter(|l| l.is_alive() && l.permits.available_permits() > 0)
        .max_by_key(|l| l.permits.available_permits())
        .cloned()
}

fn store_cached_lane(lane: &Arc<H2Lane>) {
    if !lane.is_alive() {
        return;
    }
    let key = LaneKey {
        dc: lane.dc,
        domain: lane.domain.clone(),
        generation: lane.generation,
    };
    let mut guard = H2_POOL.lock();
    let list = guard.entry(key).or_default();
    list.retain(|l| l.is_alive() && !l.is_idle_expired());
    if list.len() < MAX_LANES_PER_SLOT {
        list.push(lane.clone());
    }
}

/// Runs the HTTP/2 client handshake over an already-encrypted stream (TLS with ALPN `h2` in prod,
/// plain loopback stream in unit tests) and spawns the background H2 driver task.
pub(crate) async fn handshake_h2_transport<S>(
    io: S,
    dc: i32,
    domain: &str,
    target_host: &str,
    peer_ip: IpAddr,
    generation: u64,
) -> Result<Arc<H2Lane>, h2::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(1024 * 1024)
        .initial_connection_window_size(4 * 1024 * 1024)
        .enable_push(false);

    let (sender, conn) = builder.handshake::<S, Bytes>(io).await?;
    let dead = Arc::new(AtomicBool::new(false));
    let dead_driver = dead.clone();
    let host_log = target_host.to_string();

    tokio::spawn(async move {
        if let Err(err) = conn.await {
            crate::ldebug!("H2 lane {} closed: {}", host_log, err);
        }
        dead_driver.store(true, Ordering::Release);
    });

    Ok(Arc::new(H2Lane {
        dc,
        domain: domain.to_string(),
        target_host: target_host.to_string(),
        peer_ip,
        generation,
        sender,
        permits: Arc::new(Semaphore::new(MAX_CONCURRENT_LANE_REQS)),
        dead,
        last_used_ms: AtomicU64::new(now_ms()),
        rpc_success_once: AtomicBool::new(false),
    }))
}

async fn dial_h2_lane_for_domain(
    dc: i32,
    domain: &str,
    expected: GenerationStamp,
    cancel: &CancellationToken,
) -> Option<Arc<H2Lane>> {
    if is_network_offline() || !is_tls_enabled() || cancel.is_cancelled() {
        return None;
    }
    let effective_dc = DC_OVERRIDES.get(&dc).copied().unwrap_or(dc);
    let target_host = format!("kws{}.{}", effective_dc, domain);
    let default_port = crate::ws::default_ws_port();

    let candidate_ips = resolve_dual_stack_ips(&target_host).await;
    if candidate_ips.is_empty() || cancel.is_cancelled() || !is_current(expected) {
        return None;
    }

    let raw_addrs: Vec<SocketAddr> = candidate_ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, default_port))
        .collect();
    let mut addrs = order_socket_addrs_for_host(expected.network, &target_host, &raw_addrs);
    if let Some(sticky) = get_cached_winner(&target_host) {
        if let Some(pos) = addrs.iter().position(|&a| a == sticky) {
            if pos > 0 {
                addrs.swap(0, pos);
            }
        }
    }

    let connect_timeout = Duration::from_secs_f64(adaptive_ws_connect_timeout().max(1.0));
    let dial_t0 = Instant::now();

    for addr in addrs.into_iter().take(4) {
        if cancel.is_cancelled() || !is_current(expected) || is_network_offline() {
            return None;
        }
        let tcp_start = Instant::now();
        let tcp_res = tokio::select! {
            _ = cancel.cancelled() => return None,
            r = connect_outbound_tcp(&addr, connect_timeout) => r,
        };
        let stream: TcpStream = match tcp_res {
            Ok(s) => {
                let tcp_ms = tcp_start.elapsed().as_millis().max(1) as u64;
                record_stage_success(
                    expected.network,
                    &target_host,
                    addr.ip(),
                    EstablishmentStage::Tcp,
                    tcp_ms,
                );
                s
            }
            Err(err) => {
                record_stage_failure(
                    expected.network,
                    &target_host,
                    addr.ip(),
                    EstablishmentStage::Tcp,
                );
                if !crate::ws::is_network_unreachable_error(&err) {
                    record_if_current(expected, &target_host, RecoveryCause::TcpTimeout);
                }
                continue;
            }
        };

        let fp = effective_tls_fingerprint();
        let tls_cfg = get_h2_tls_config_for_fingerprint(fp);
        let connector = TlsConnector::from(tls_cfg);
        let sni = server_name(&target_host);
        let split_stream = TlsClientHelloSplitStream::new_with_strategy(
            stream,
            should_split_tls_sni(&target_host),
            crate::config::get_tls_split_mode_str(),
            Duration::from_millis(crate::config::get_tls_split_delay_ms()),
            crate::config::is_tls_record_fragment_enabled() || is_tls_record_padding_enabled(),
        );
        let tls_start = Instant::now();
        let tls_timeout = ws_handshake_timeout(connect_timeout);
        let tls_res = tokio::select! {
            _ = cancel.cancelled() => return None,
            r = tokio::time::timeout(tls_timeout, connector.connect(sni, split_stream)) => r,
        };
        let tls_stream = match tls_res {
            Ok(Ok(s)) => {
                let dur = tls_start.elapsed().as_millis() as u64;
                let kind = s.get_ref().1.handshake_kind();
                TLS_TRACKER
                    .write()
                    .record_success(&target_host, expected.network, kind, dur);
                s
            }
            Ok(Err(e)) => {
                let dur = tls_start.elapsed().as_millis() as u64;
                TLS_TRACKER
                    .write()
                    .record_failure(&target_host, expected.network, dur, &e.to_string());
                record_stage_failure(
                    expected.network,
                    &target_host,
                    addr.ip(),
                    EstablishmentStage::Tls,
                );
                record_if_current(expected, &target_host, RecoveryCause::TlsReset);
                continue;
            }
            Err(_) => {
                let dur = tls_start.elapsed().as_millis() as u64;
                TLS_TRACKER
                    .write()
                    .record_failure(&target_host, expected.network, dur, "tls_timeout");
                record_stage_failure(
                    expected.network,
                    &target_host,
                    addr.ip(),
                    EstablishmentStage::Tls,
                );
                record_if_current(expected, &target_host, RecoveryCause::TcpTimeout);
                continue;
            }
        };

        let negotiated_h2 = tls_stream
            .get_ref()
            .1
            .alpn_protocol()
            .map(|p| p == b"h2")
            .unwrap_or(false);
        if !negotiated_h2 {
            crate::ldebug!(
                "H2 ALPN not negotiated on {} ({}); falling back",
                target_host,
                addr
            );
            mark_domain_h2_unsupported(domain, expected.network);
            return None;
        }

        match handshake_h2_transport(
            tls_stream,
            effective_dc,
            domain,
            &target_host,
            addr.ip(),
            expected.network,
        )
        .await
        {
            Ok(lane) => {
                let rtt_ms = dial_t0.elapsed().as_millis().max(1) as u64;
                set_cached_winner(expected, &target_host, addr);
                BALANCER.write().record_probe_rtt(
                    expected.network,
                    effective_dc,
                    true,
                    domain,
                    rtt_ms,
                );
                store_cached_lane(&lane);
                return Some(lane);
            }
            Err(err) => {
                invalidate_winner_host(&target_host);
                crate::ldebug!("H2 handshake error on {} ({}): {}", target_host, addr, err);
                continue;
            }
        }
    }

    None
}

/// Acquires an existing live HTTP/2 lane or dials one for Flowseal media routing.
///
/// Returns `None` when TLS is disabled, the device is offline, global dial backoff is active,
/// or no eligible Flowseal candidate negotiates HTTP/2 `h2` ALPN — allowing callers to seamlessly
/// fall back to WebSocket transport without losing any client bytes.
pub async fn try_open_media_lane(
    dc: i32,
    scope: ProtoScope,
    cancel: &CancellationToken,
) -> Option<(Arc<H2Lane>, String)> {
    if is_network_offline() || !is_tls_enabled() || cancel.is_cancelled() {
        return None;
    }

    let expected = snapshot();
    let effective_dc = DC_OVERRIDES.get(&dc).copied().unwrap_or(dc);
    let candidates = select_flowseal_candidates_for_dc(effective_dc, true, scope, Some(3));
    if candidates.is_empty() {
        return None;
    }

    // First look for a warm live H2 lane among cooled-down & H2-capable candidates.
    for domain in &candidates {
        let host = format!("kws{}.{}", effective_dc, domain);
        if cfproxy_429_cooldown_remaining_scoped(&host, scope) > Duration::ZERO
            || is_domain_h2_unsupported(domain, expected.network)
        {
            continue;
        }
        if let Some(lane) = take_cached_lane(effective_dc, domain, expected.network) {
            lane.touch();
            return Some((lane, host));
        }
    }

    let uplink_lease = try_acquire_uplink_dial()?;
    for domain in candidates {
        let host = format!("kws{}.{}", effective_dc, domain);
        if cfproxy_429_cooldown_remaining_scoped(&host, scope) > Duration::ZERO
            || is_domain_h2_unsupported(&domain, expected.network)
        {
            continue;
        }
        if let Some(lane) = dial_h2_lane_for_domain(effective_dc, &domain, expected, cancel).await {
            uplink_lease.finish_success();
            let host = lane.target_host.clone();
            return Some((lane, host));
        }
        BALANCER
            .write()
            .record_failure(expected.network, effective_dc, true, &domain);
    }

    if !cancel.is_cancelled() {
        uplink_lease.finish_failure(expected.network, is_network_offline());
    }
    None
}

#[derive(Debug)]
enum RpcPostError {
    Retryable(String),
    RateLimited(u16, Option<String>),
    EndpointUnsupported(u16),
    Fatal(String),
}

async fn send_single_post(lane: &H2Lane, payload: &[u8]) -> Result<Vec<u8>, RpcPostError> {
    let _permit = lane
        .permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| RpcPostError::Retryable("lane semaphore closed".to_string()))?;

    if !lane.is_alive() {
        return Err(RpcPostError::Retryable("h2 lane closed".to_string()));
    }

    let mut sender = lane
        .sender
        .clone()
        .ready()
        .await
        .map_err(|e| {
            lane.mark_dead();
            RpcPostError::Retryable(format!("h2 ready failed: {}", e))
        })?;

    let uri = format!("https://{}/api", lane.target_host);
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header(http::header::CONTENT_TYPE, "application/octet-stream")
        .header(http::header::CONTENT_LENGTH, payload.len().to_string())
        .header(http::header::ORIGIN, CHROME_ORIGIN)
        .header(http::header::USER_AGENT, CHROME_UA)
        .body(())
        .map_err(|e| RpcPostError::Fatal(format!("http request build error: {}", e)))?;

    let (resp_fut, mut body_send) = sender.send_request(req, false).map_err(|e| {
        if e.is_io() || e.is_go_away() || e.is_reset() {
            lane.mark_dead();
            RpcPostError::Retryable(format!("h2 send_request failed: {}", e))
        } else {
            RpcPostError::Fatal(format!("h2 send_request fatal: {}", e))
        }
    })?;

    body_send
        .send_data(Bytes::copy_from_slice(payload), true)
        .map_err(|e| {
            lane.mark_dead();
            RpcPostError::Retryable(format!("h2 send_data failed: {}", e))
        })?;

    let resp = tokio::time::timeout(RPC_POST_TIMEOUT, resp_fut)
        .await
        .map_err(|_| RpcPostError::Retryable("h2 response timeout".to_string()))?
        .map_err(|e| {
            if e.is_io() || e.is_go_away() || e.is_reset() {
                lane.mark_dead();
            }
            RpcPostError::Retryable(format!("h2 response error: {}", e))
        })?;

    let status = resp.status().as_u16();
    if status == 429 || (500..=599).contains(&status) {
        let retry_after = resp
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        return Err(RpcPostError::RateLimited(status, retry_after));
    }
    if matches!(status, 400 | 403 | 404 | 405 | 501) {
        return Err(RpcPostError::EndpointUnsupported(status));
    }
    if status != 200 {
        return Err(RpcPostError::Fatal(format!("unexpected HTTP status {}", status)));
    }

    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(chunk_res) = body.data().await {
        let chunk = chunk_res.map_err(|e| {
            if e.is_io() || e.is_go_away() || e.is_reset() {
                lane.mark_dead();
            }
            RpcPostError::Retryable(format!("h2 body read error: {}", e))
        })?;
        let _ = body.flow_control().release_capacity(chunk.len());
        if out.len().saturating_add(chunk.len()) > MAX_H2_PACKET_LEN {
            return Err(RpcPostError::Fatal(
                "H2 response exceeds 4 MiB packet bound".to_string(),
            ));
        }
        out.extend_from_slice(&chunk);
    }

    // Guard against HTML error/challenge pages served with HTTP 200.
    if out.len() >= 5 && (out.starts_with(b"<html") || out.starts_with(b"<!DOC") || out.starts_with(b"<HTML")) {
        return Err(RpcPostError::EndpointUnsupported(200));
    }

    lane.touch();
    Ok(out)
}

async fn send_rpc_with_replay(
    initial_lane: &mut Arc<H2Lane>,
    payload: &[u8],
    scope: ProtoScope,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, String> {
    let can_replay = payload.len() <= MAX_REPLAY_PAYLOAD_LEN && payload != [0u8; 8];
    let max_attempts = if can_replay { MAX_REPLAY_ATTEMPTS } else { 1 };
    let deadline = Instant::now() + REPLAY_DEADLINE;

    for attempt in 0..max_attempts {
        if cancel.is_cancelled() {
            return Err("canceled".to_string());
        }
        match send_single_post(initial_lane, payload).await {
            Ok(resp) => {
                if !initial_lane.rpc_success_once.swap(true, Ordering::Relaxed) {
                    clear_cfproxy_429_cooldown_scoped(&initial_lane.target_host, scope);
                    clear_cfproxy_recovery_cooldown(&initial_lane.target_host);
                }
                return Ok(resp);
            }
            Err(RpcPostError::EndpointUnsupported(code)) => {
                mark_domain_h2_unsupported(&initial_lane.domain, initial_lane.generation);
                evict_lane_from_pool(initial_lane);
                return Err(format!("HTTP {} on /api", code));
            }
            Err(RpcPostError::RateLimited(code, retry_after)) => {
                let mut headers = HashMap::new();
                if let Some(ra) = retry_after {
                    headers.insert("retry-after".to_string(), ra);
                }
                let ws_err = WsError::Handshake(WsHandshakeError {
                    status_code: code as i32,
                    status_line: format!("HTTP {}", code),
                    headers,
                    location: String::new(),
                });
                mark_cfproxy_429_cooldown_scoped(&initial_lane.target_host, scope, &ws_err);
                evict_lane_from_pool(initial_lane);
                if attempt + 1 >= max_attempts || Instant::now() >= deadline {
                    return Err(format!("HTTP {} rate limited", code));
                }
            }
            Err(RpcPostError::Retryable(reason)) => {
                evict_lane_from_pool(initial_lane);
                if attempt + 1 >= max_attempts || Instant::now() >= deadline {
                    return Err(reason);
                }
            }
            Err(RpcPostError::Fatal(reason)) => {
                evict_lane_from_pool(initial_lane);
                return Err(reason);
            }
        }

        // Replace failed lane before replaying an idempotent RPC.
        let dc = initial_lane.dc;
        match try_open_media_lane(dc, scope, cancel).await {
            Some((fresh_lane, _)) => *initial_lane = fresh_lane,
            None => return Err("failed to reopen H2 media lane for replay".to_string()),
        }
    }

    Err("H2 replay attempts exhausted".to_string())
}

// ---------------------------------------------------------------------------
// MTProto Frame Parser & Reply Serializer for HTTP/2 /api
// ---------------------------------------------------------------------------

/// Strips outer PaddedIntermediate (`0xDDDDDDDD`) random padding before POSTing to `/api`.
///
/// MTProto v2 encrypted payloads are `8 (auth_key_id) + 16 (msg_key) + 16*k (ciphertext)` bytes,
/// so `(unpadded_len % 16) == 8`. Unencrypted DH payloads start with `8` zero bytes followed at
/// offset `16..20` by exact little-endian `message_data_length`, giving exact unpadded length
/// `20 + message_data_length`. This recovers exact length for any random padding in `0..=15`.
pub(crate) fn strip_padded_intermediate_padding(payload: &[u8]) -> &[u8] {
    if payload.len() >= 20 && payload[..8] == [0u8; 8] {
        let msg_len = LittleEndian::read_u32(&payload[16..20]) as usize;
        if let Some(exact) = 20usize.checked_add(msg_len) {
            if exact <= payload.len() && payload.len() - exact < 16 {
                return &payload[..exact];
            }
        }
    }
    if payload.len() >= 24 {
        let pad = (payload.len() - 8) % 16;
        let trimmed = payload.len() - pad;
        if trimmed >= 24 {
            return &payload[..trimmed];
        }
    }
    let rem = payload.len() % 4;
    &payload[..payload.len() - rem]
}

/// Incremental MTProto frame extractor that strips transport framing headers and yields raw RPC
/// payloads capped at [`MAX_H2_PACKET_LEN`].
pub(crate) struct PacketReader {
    proto_type: i32,
    buf: Vec<u8>,
    pos: usize,
}

impl PacketReader {
    pub fn new(proto_type: i32) -> Self {
        Self {
            proto_type,
            buf: Vec::with_capacity(8192),
            pos: 0,
        }
    }

    pub fn push(&mut self, plain_chunk: &[u8]) {
        if !plain_chunk.is_empty() {
            self.buf.extend_from_slice(plain_chunk);
        }
    }

    /// Extracts all currently complete plain MTProto RPC payloads in FIFO order.
    pub fn drain_packets(&mut self) -> Result<Vec<Vec<u8>>, &'static str> {
        let mut out = Vec::new();
        while self.pos < self.buf.len() {
            let rem = &self.buf[self.pos..];
            match self.proto_type {
                PROTO_ABRIDGED => {
                    let first = rem[0];
                    let (hdr_len, payload_len) = if (first & 0x7F) == 0x7F {
                        if rem.len() < 4 {
                            break;
                        }
                        let words = (rem[1] as usize)
                            | ((rem[2] as usize) << 8)
                            | ((rem[3] as usize) << 16);
                        (4usize, words * 4)
                    } else {
                        (1usize, ((first & 0x7F) as usize) * 4)
                    };
                    if payload_len == 0 || payload_len > MAX_H2_PACKET_LEN {
                        return Err("invalid abridged MTProto packet length");
                    }
                    if rem.len() < hdr_len + payload_len {
                        break;
                    }
                    out.push(rem[hdr_len..hdr_len + payload_len].to_vec());
                    self.pos += hdr_len + payload_len;
                }
                PROTO_INTERMEDIATE | PROTO_PADDED_INTERMEDIATE => {
                    if rem.len() < 4 {
                        break;
                    }
                    let raw_len = LittleEndian::read_u32(&rem[..4]) & 0x7FFF_FFFF;
                    let payload_len = raw_len as usize;
                    if payload_len == 0 || payload_len > MAX_H2_PACKET_LEN {
                        return Err("invalid intermediate MTProto packet length");
                    }
                    if rem.len() < 4 + payload_len {
                        break;
                    }
                    let raw_payload = &rem[4..4 + payload_len];
                    let stripped = if self.proto_type == PROTO_PADDED_INTERMEDIATE {
                        strip_padded_intermediate_padding(raw_payload)
                    } else {
                        raw_payload
                    };
                    if stripped.is_empty() {
                        return Err("empty MTProto payload after padding strip");
                    }
                    out.push(stripped.to_vec());
                    self.pos += 4 + payload_len;
                }
                _ => return Err("unsupported MTProto transport protocol"),
            }
        }

        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 32 * 1024 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }

        Ok(out)
    }
}

/// Wraps a raw MTProto response payload returned by HTTP/2 `/api` into client transport framing.
pub(crate) fn build_reply_frame(proto_type: i32, payload: &[u8]) -> Result<Vec<u8>, &'static str> {
    if payload.is_empty() || payload.len() > MAX_H2_PACKET_LEN {
        return Err("reply payload out of range");
    }
    match proto_type {
        PROTO_ABRIDGED => {
            if !payload.len().is_multiple_of(4) {
                return Err("abridged reply length not aligned to 4 bytes");
            }
            let words = payload.len() / 4;
            let mut framed = Vec::with_capacity(4 + payload.len());
            if words < 0x7F {
                framed.push(words as u8);
            } else {
                framed.push(0x7F);
                framed.push((words & 0xFF) as u8);
                framed.push(((words >> 8) & 0xFF) as u8);
                framed.push(((words >> 16) & 0xFF) as u8);
            }
            framed.extend_from_slice(payload);
            Ok(framed)
        }
        PROTO_INTERMEDIATE | PROTO_PADDED_INTERMEDIATE => {
            let mut framed = Vec::with_capacity(4 + payload.len());
            framed.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            framed.extend_from_slice(payload);
            Ok(framed)
        }
        _ => Err("unsupported MTProto reply protocol"),
    }
}

// ---------------------------------------------------------------------------
// Unified Bidirectional H2 /api Bridge
// ---------------------------------------------------------------------------

struct BridgeMetrics {
    scope: ProtoScope,
    bytes_up: &'static AtomicI64,
    bytes_down: &'static AtomicI64,
    pool: Option<Arc<WsPool>>,
}

#[allow(clippy::too_many_arguments)]
async fn bridge_h2_core(
    client: TcpStream,
    lane: Arc<H2Lane>,
    chosen_domain: &str,
    dc: i32,
    proto_type: i32,
    mut clt_dec: TrackedStream,
    mut clt_enc: TrackedStream,
    is_faketls: bool,
    initial_clt_data: Vec<u8>,
    cancel: CancellationToken,
    stats: &'static Stats,
    metrics: BridgeMetrics,
) {
    crate::ws::set_client_sock_opts(&client);
    let effective_dc = DC_OVERRIDES.get(&dc).copied().unwrap_or(dc);
    let session_cancel = cancel.child_token();
    let _drop_guard = session_cancel.clone().drop_guard();

    let (mut c_read, mut c_write) = client.into_split();
    let (reply_tx, mut reply_rx) = mpsc::channel::<Vec<u8>>(64);
    let channel_permits = Arc::new(Semaphore::new(MAX_CHANNEL_INFLIGHT_REQS));
    let byte_budget = Arc::new(Semaphore::new(MAX_CHANNEL_INFLIGHT_BYTES));
    let inflight_done = Arc::new(Notify::new());
    let inflight_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let lane_slot = Arc::new(tokio::sync::Mutex::new(lane));
    let useful_rx_seen = Arc::new(AtomicBool::new(false));
    let domain_owned = chosen_domain.to_string();
    let base_domain = crate::balancer::normalize_domain(chosen_domain);
    let net_gen = current_generation();

    // Downstream task: serializes clt_enc AES-CTR encryption and socket writes.
    let cancel_down = session_cancel.clone();
    let bytes_down_stat = metrics.bytes_down;
    let down_task = async move {
        while let Some(resp_bytes) = tokio::select! {
            _ = cancel_down.cancelled() => None,
            msg = reply_rx.recv() => msg,
        } {
            if resp_bytes.is_empty() {
                continue;
            }
            let Ok(mut framed) = build_reply_frame(proto_type, &resp_bytes) else {
                cancel_down.cancel();
                break;
            };
            clt_enc.xor(&mut framed);
            let n = framed.len() as i64;
            let write_res = if is_faketls {
                tokio::time::timeout(
                    crate::config::BRIDGE_WRITE_TIMEOUT,
                    write_tls_app_data(&mut c_write, &framed),
                )
                .await
            } else {
                tokio::time::timeout(
                    crate::config::BRIDGE_WRITE_TIMEOUT,
                    c_write.write_all(&framed),
                )
                .await
            };
            match write_res {
                Ok(Ok(())) => {
                    stats.bytes_down.fetch_add(n, Ordering::Relaxed);
                    bytes_down_stat.fetch_add(n, Ordering::Relaxed);
                }
                _ => {
                    cancel_down.cancel();
                    break;
                }
            }
        }
    };

    let bytes_up_stat = metrics.bytes_up;
    let scope = metrics.scope;
    let pool_opt = metrics.pool;

    let up_task = async move {
        let mut reader = PacketReader::new(proto_type);
        let mut read_buf = vec![0u8; CLIENT_READ_BUF_SIZE];
        let mut pending_initial = Some(initial_clt_data);
        let mut read_eof = false;

        while !session_cancel.is_cancelled() {
            if let Some(mut initial) = pending_initial.take() {
                if !initial.is_empty() {
                    let n = initial.len() as i64;
                    stats.bytes_up.fetch_add(n, Ordering::Relaxed);
                    bytes_up_stat.fetch_add(n, Ordering::Relaxed);
                    clt_dec.xor(&mut initial);
                    reader.push(&initial);
                }
            } else if is_faketls {
                let res = tokio::select! {
                    _ = session_cancel.cancelled() => break,
                    r = read_tls_app_data(&mut c_read) => r,
                };
                match res {
                    Ok(mut d) if !d.is_empty() => {
                        let n = d.len() as i64;
                        stats.bytes_up.fetch_add(n, Ordering::Relaxed);
                        bytes_up_stat.fetch_add(n, Ordering::Relaxed);
                        clt_dec.xor(&mut d);
                        reader.push(&d);
                    }
                    Ok(_) => {
                        read_eof = true;
                    }
                    Err(_) => break,
                }
            } else {
                let res = tokio::select! {
                    _ = session_cancel.cancelled() => break,
                    r = c_read.read(&mut read_buf) => r,
                };
                match res {
                    Ok(0) => {
                        read_eof = true;
                    }
                    Ok(n) => {
                        stats.bytes_up.fetch_add(n as i64, Ordering::Relaxed);
                        bytes_up_stat.fetch_add(n as i64, Ordering::Relaxed);
                        clt_dec.xor(&mut read_buf[..n]);
                        reader.push(&read_buf[..n]);
                    }
                    Err(_) => break,
                }
            }

            match reader.drain_packets() {
                Ok(packets) => {
                    for pkt in packets {
                        let cost = pkt.len().clamp(1, MAX_CHANNEL_INFLIGHT_BYTES) as u32;
                        let Ok(byte_permit) = byte_budget.clone().acquire_many_owned(cost).await else {
                            session_cancel.cancel();
                            break;
                        };
                        let Ok(req_permit) = channel_permits.clone().acquire_owned().await else {
                            session_cancel.cancel();
                            break;
                        };

                        inflight_count.fetch_add(1, Ordering::AcqRel);
                        let lane_slot_c = lane_slot.clone();
                        let reply_tx_c = reply_tx.clone();
                        let cancel_c = session_cancel.clone();
                        let done_c = inflight_done.clone();
                        let count_c = inflight_count.clone();
                        let rx_seen_c = useful_rx_seen.clone();
                        let pool_c = pool_opt.clone();
                        let base_dom_c = base_domain.clone();

                        tokio::spawn(async move {
                            let _req_permit = req_permit;
                            let _byte_permit = byte_permit;

                            let mut lane_cur = { lane_slot_c.lock().await.clone() };
                            let rpc_res = send_rpc_with_replay(&mut lane_cur, &pkt, scope, &cancel_c).await;
                            {
                                let mut slot = lane_slot_c.lock().await;
                                if !Arc::ptr_eq(&*slot, &lane_cur) && lane_cur.is_alive() {
                                    *slot = lane_cur.clone();
                                }
                            }

                            match rpc_res {
                                Ok(resp) => {
                                    if !resp.is_empty() {
                                        if !rx_seen_c.swap(true, Ordering::Relaxed) {
                                            if let Some(ref pool) = pool_c {
                                                pool.record_useful_rx(effective_dc, true);
                                            }
                                            if !base_dom_c.is_empty() {
                                                BALANCER.write().record_useful_success(
                                                    net_gen,
                                                    effective_dc,
                                                    true,
                                                    &base_dom_c,
                                                );
                                            }
                                        }
                                        if reply_tx_c.send(resp).await.is_err() {
                                            cancel_c.cancel();
                                        }
                                    }
                                }
                                Err(err) => {
                                    crate::ldebug!("H2 /api RPC failed: {}", err);
                                    stats.ws_errors.fetch_add(1, Ordering::Relaxed);
                                    if !base_dom_c.is_empty() {
                                        BALANCER.write().record_failure(
                                            net_gen,
                                            effective_dc,
                                            true,
                                            &base_dom_c,
                                        );
                                    }
                                    cancel_c.cancel();
                                }
                            }

                            if count_c.fetch_sub(1, Ordering::AcqRel) == 1 {
                                done_c.notify_waiters();
                            }
                        });
                    }
                }
                Err(reason) => {
                    crate::ldebug!("H2 bridge PacketReader rejected {}: {}", domain_owned, reason);
                    session_cancel.cancel();
                    break;
                }
            }

            if read_eof {
                // Drain in-flight H2 POST responses before closing client reply writer.
                while inflight_count.load(Ordering::Acquire) > 0 && !session_cancel.is_cancelled() {
                    tokio::select! {
                        _ = session_cancel.cancelled() => break,
                        _ = inflight_done.notified() => {}
                    }
                }
                break;
            }
        }

        drop(reply_tx);
    };

    tokio::join!(up_task, down_task);
}

/// Bridges an incoming MTProto client connection over an HTTP/2 `/api` media lane.
#[allow(clippy::too_many_arguments)]
pub async fn bridge_mtproto(
    conn: TcpStream,
    lane: Arc<H2Lane>,
    chosen_domain: &str,
    dc: i32,
    proto_type: i32,
    clt_dec: TrackedStream,
    clt_enc: TrackedStream,
    is_faketls: bool,
    initial_clt_data: Vec<u8>,
    cancel: CancellationToken,
    stats: &'static Stats,
    pool: Arc<WsPool>,
) {
    let metrics = BridgeMetrics {
        scope: ProtoScope::Mtproto,
        bytes_up: &stats.mtproto_bytes_up,
        bytes_down: &stats.mtproto_bytes_down,
        pool: Some(pool),
    };
    bridge_h2_core(
        conn,
        lane,
        chosen_domain,
        dc,
        proto_type,
        clt_dec,
        clt_enc,
        is_faketls,
        initial_clt_data,
        cancel,
        stats,
        metrics,
    )
    .await;
}

/// Bridges a SOCKS5 Flowseal client connection over an HTTP/2 `/api` media lane.
#[allow(clippy::too_many_arguments)]
pub async fn bridge_socks5(
    client: TcpStream,
    lane: Arc<H2Lane>,
    chosen_domain: &str,
    dc: i32,
    proto: u32,
    init_head: [u8; 64],
    initial_payload: Vec<u8>,
    cancel: CancellationToken,
    stats: &'static Stats,
) {
    let proto_type = crate::crypto::proto_tag_to_type(proto);
    let mut clt_dec = crate::crypto::new_aes_ctr(&init_head[8..40], &init_head[40..56]);
    let mut skip = [0u8; 64];
    clt_dec.xor(&mut skip);

    let mut enc_key_iv = [0u8; 48];
    for i in 0..48 {
        enc_key_iv[i] = init_head[8 + 47 - i];
    }
    let clt_enc = crate::crypto::new_aes_ctr(&enc_key_iv[..32], &enc_key_iv[32..]);

    let metrics = BridgeMetrics {
        scope: ProtoScope::Socks5,
        bytes_up: &stats.socks5_bytes_up,
        bytes_down: &stats.socks5_bytes_down,
        pool: None,
    };
    bridge_h2_core(
        client,
        lane,
        chosen_domain,
        dc,
        proto_type,
        clt_dec,
        clt_enc,
        false,
        initial_payload,
        cancel,
        stats,
        metrics,
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{new_aes_ctr, proto_tag_to_type};
    use tokio::net::TcpListener;

    #[test]
    fn strip_padding_handles_encrypted_and_unencrypted_padded_intermediate() {
        // Encrypted MTProto v2 message: 8-byte nonzero auth_key_id + 16-byte msg_key + 32-byte AES blocks = 56 bytes (56 % 16 == 8).
        for pad_len in 0..16usize {
            let mut pkt = vec![0xAAu8; 56];
            pkt.extend(vec![0x55u8; pad_len]);
            let stripped = strip_padded_intermediate_padding(&pkt);
            assert_eq!(stripped.len(), 56, "failed for pad_len={}", pad_len);
        }

        // Unencrypted DH message: 8 zero bytes + 8 byte msg_id + 4 byte len(=36) -> exact len 56 + 0..15 padding.
        for pad_len in 0..16usize {
            let mut dh = vec![0u8; 56 + pad_len];
            dh[8..16].copy_from_slice(&[0x11u8; 8]);
            dh[16..20].copy_from_slice(&(36u32).to_le_bytes());
            let stripped = strip_padded_intermediate_padding(&dh);
            assert_eq!(stripped.len(), 56, "dh failed for pad_len={}", pad_len);
        }
    }

    #[test]
    fn packet_reader_and_reply_frame_roundtrip_all_transports() {
        let small = vec![0x12u8; 24];
        let large = vec![0x34u8; 600];

        // Abridged (short < 0x7F and extended 0x7F)
        let mut r_ab = PacketReader::new(PROTO_ABRIDGED);
        let f1 = build_reply_frame(PROTO_ABRIDGED, &small).unwrap();
        assert_eq!(f1[0], 6);
        let f2 = build_reply_frame(PROTO_ABRIDGED, &large).unwrap();
        assert_eq!(f2[0], 0x7F);
        r_ab.push(&f1[..3]);
        assert!(r_ab.drain_packets().unwrap().is_empty());
        r_ab.push(&f1[3..]);
        r_ab.push(&f2);
        let drained = r_ab.drain_packets().unwrap();
        assert_eq!(drained, vec![small.clone(), large.clone()]);

        // Intermediate
        let mut r_int = PacketReader::new(PROTO_INTERMEDIATE);
        let fi = build_reply_frame(PROTO_INTERMEDIATE, &large).unwrap();
        r_int.push(&fi);
        assert_eq!(r_int.drain_packets().unwrap(), vec![large.clone()]);

        // PaddedIntermediate with 7 bytes random trailing padding
        let mut r_pad = PacketReader::new(PROTO_PADDED_INTERMEDIATE);
        let mut padded_inner = vec![0x77u8; 40]; // 40 % 16 == 8
        padded_inner.extend_from_slice(&[0xEEu8; 7]);
        let mut wire = Vec::with_capacity(4 + padded_inner.len());
        wire.extend_from_slice(&(padded_inner.len() as u32).to_le_bytes());
        wire.extend_from_slice(&padded_inner);
        r_pad.push(&wire);
        let stripped = r_pad.drain_packets().unwrap();
        assert_eq!(stripped, vec![vec![0x77u8; 40]]);
    }

    #[test]
    fn packet_reader_rejects_oversized_packet_above_4mib() {
        let mut r = PacketReader::new(PROTO_INTERMEDIATE);
        let over = (MAX_H2_PACKET_LEN as u32) + 4;
        r.push(&over.to_le_bytes());
        assert!(r.drain_packets().is_err());
    }

    #[tokio::test]
    async fn h2_loopback_socks5_bridge_streams_rpc_roundtrip() {
        let h2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2_addr = h2_listener.local_addr().unwrap();

        let attempts = Arc::new(AtomicU64::new(0));
        let attempts_srv = attempts.clone();

        // Spawn mock HTTP/2 `/api` server that echoes POST payload XOR 0xAA, rejecting the very
        // first stream with RST_STREAM on attempt 0? Better: returns HTTP 200 after reading body.
        let srv_task = tokio::spawn(async move {
            let (sock, _) = h2_listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(sock).await.unwrap();
            while let Some(Ok((mut req, mut respond))) = conn.accept().await {
                assert_eq!(req.method(), http::Method::POST);
                assert_eq!(req.uri().path(), "/api");
                attempts_srv.fetch_add(1, Ordering::Relaxed);
                let mut body_bytes = Vec::new();
                while let Some(Ok(chunk)) = req.body_mut().data().await {
                    let _ = req.body_mut().flow_control().release_capacity(chunk.len());
                    body_bytes.extend_from_slice(&chunk);
                }
                let reply: Vec<u8> = body_bytes.iter().map(|b| b ^ 0xAA).collect();
                let resp = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                send.send_data(Bytes::from(reply), true).unwrap();
            }
        });

        let client_tcp = TcpStream::connect(h2_addr).await.unwrap();
        let lane = handshake_h2_transport(
            client_tcp,
            4,
            "example.com",
            "kws4.example.com",
            h2_addr.ip(),
            current_generation(),
        )
        .await
        .unwrap();

        // Build SOCKS5 client <-> bridge TCP pair with Obfuscated2 Intermediate (0xEEEEEEEE).
        let cli_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cli_addr = cli_listener.local_addr().unwrap();
        let (cli_res, bridge_res) = tokio::join!(
            TcpStream::connect(cli_addr),
            cli_listener.accept()
        );
        let mut client_sock = cli_res.unwrap();
        let (bridge_sock, _) = bridge_res.unwrap();

        let mut init_head = [0x11u8; 64];
        init_head[8..56].copy_from_slice(&(0..48u8).collect::<Vec<u8>>());

        let mut cli_tx_enc = new_aes_ctr(&init_head[8..40], &init_head[40..56]);
        let mut skip = [0u8; 64];
        cli_tx_enc.xor(&mut skip);

        let mut rev = [0u8; 48];
        for i in 0..48 {
            rev[i] = init_head[8 + 47 - i];
        }
        let mut cli_rx_dec = new_aes_ctr(&rev[..32], &rev[32..]);

        let cancel = CancellationToken::new();
        let cancel_bridge = cancel.clone();
        let bridge_handle = tokio::spawn(async move {
            bridge_socks5(
                bridge_sock,
                lane,
                "kws4.example.com",
                4,
                0xEEEEEEEE,
                init_head,
                Vec::new(),
                cancel_bridge,
                &crate::config::STATS,
            )
            .await;
        });

        // Send a 56-byte MTProto RPC over Intermediate framing encrypted with Obfuscated2.
        let rpc_plain = vec![0x5Au8; 56];
        let mut wire = Vec::with_capacity(60);
        wire.extend_from_slice(&(rpc_plain.len() as u32).to_le_bytes());
        wire.extend_from_slice(&rpc_plain);
        cli_tx_enc.xor(&mut wire);
        client_sock.write_all(&wire).await.unwrap();

        let mut resp_wire = vec![0u8; 60];
        client_sock.read_exact(&mut resp_wire).await.unwrap();
        cli_rx_dec.xor(&mut resp_wire);
        assert_eq!(u32::from_le_bytes(resp_wire[..4].try_into().unwrap()), 56);
        let expected_reply: Vec<u8> = rpc_plain.iter().map(|b| b ^ 0xAA).collect();
        assert_eq!(&resp_wire[4..], expected_reply.as_slice());

        // Also check send_rpc_with_replay handles empty 0..16 padding & proto_tag helper
        assert_eq!(proto_tag_to_type(0xDDDDDDDD), PROTO_PADDED_INTERMEDIATE);

        drop(client_sock);
        let _ = tokio::time::timeout(Duration::from_secs(3), bridge_handle)
            .await
            .unwrap();
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        srv_task.abort();
    }

    #[tokio::test]
    async fn h2_send_single_post_classifies_http_404_and_429_and_empty_200() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(sock).await.unwrap();
            let mut idx = 0u8;
            while let Some(Ok((_req, mut respond))) = conn.accept().await {
                idx += 1;
                let (status, retry_after) = match idx {
                    1 => (404, None),
                    2 => (429, Some("12")),
                    _ => (200, None),
                };
                let mut builder = http::Response::builder().status(status);
                if let Some(ra) = retry_after {
                    builder = builder.header(http::header::RETRY_AFTER, ra);
                }
                let resp = builder.body(()).unwrap();
                let _ = respond.send_response(resp, true);
            }
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let lane = handshake_h2_transport(
            tcp,
            2,
            "example.com",
            "kws2.example.com",
            addr.ip(),
            current_generation(),
        )
        .await
        .unwrap();

        let r1 = send_single_post(&lane, &[1u8; 24]).await;
        assert!(matches!(r1, Err(RpcPostError::EndpointUnsupported(404))));

        let r2 = send_single_post(&lane, &[1u8; 24]).await;
        assert!(matches!(r2, Err(RpcPostError::RateLimited(429, Some(ref s))) if s == "12"));

        let r3 = send_single_post(&lane, &[1u8; 24]).await;
        assert_eq!(r3.unwrap(), Vec::<u8>::new());

        srv.abort();
    }
}
