use crate::cfproxy::*;
use crate::config::*;
use crate::crypto::*;
use crate::ws::*;

use byteorder::{ByteOrder, LittleEndian};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------------
// Target resolution
// ---------------------------------------------------------------------------


pub fn media_tag(is_media: bool) -> &'static str {
    if is_media {
        "m"
    } else {
        ""
    }
}

pub fn is_media_int(b: bool) -> i32 {
    if b {
        1
    } else {
        0
    }
}

// ---------------------------------------------------------------------------
// WsPool
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DcSlot {
    pub dc: i32,
    pub is_media: i32,
}

pub struct PoolEntry {
    pub ws: Arc<RawWebSocket>,
    pub domain: String,
    pub created: i64,
}

pub struct SlotState {
    pub queue: parking_lot::Mutex<VecDeque<PoolEntry>>,
    pub in_flight: AtomicUsize,
}

impl Default for SlotState {
    fn default() -> Self {
        Self::new()
    }
}

impl SlotState {
    pub fn new() -> Self {
        Self {
            queue: parking_lot::Mutex::new(VecDeque::with_capacity(16)),
            in_flight: AtomicUsize::new(0),
        }
    }

    /// Instant non-blocking pop (< 1 us) under synchronized spinlock.
    /// Discarded or stale sockets are moved to background tokio::spawn for non-blocking close.
    pub fn try_pop_fresh_matching(&self, max_age: Duration, expected_domain: Option<&str>) -> Option<(Arc<RawWebSocket>, String)> {
        let now = now_unix();
        let max_age_secs = max_age.as_secs() as i64;
        let mut q = self.queue.lock();
        while let Some(entry) = q.pop_front() {
            let domain_match = match expected_domain {
                Some(d) if !d.is_empty() => entry.domain == d,
                _ => true,
            };
            let age = now - entry.created;
            if age >= 0 && age < max_age_secs && domain_match && entry.ws.is_idle_alive() {
                return Some((entry.ws, entry.domain));
            } else {
                let ws = entry.ws;
                tokio::spawn(async move {
                    let _ = ws.close().await;
                });
            }
        }
        None
    }

    pub fn try_pop_fresh(&self, max_age: Duration) -> Option<(Arc<RawWebSocket>, String)> {
        self.try_pop_fresh_matching(max_age, None)
    }

    pub fn push_if_below(&self, entry: PoolEntry, target: usize) -> Result<(), PoolEntry> {
        let mut q = self.queue.lock();
        if q.len() < target {
            q.push_back(entry);
            Ok(())
        } else {
            Err(entry)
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

    pub fn drain_all(&self) -> Vec<PoolEntry> {
        let mut q = self.queue.lock();
        self.in_flight.store(0, Ordering::Relaxed);
        q.drain(..).collect()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SlotDemand {
    pub last_requested: Instant,
    pub request_count: u64,
    pub useful_rx_count: u64,
}

/// Snapshot of MTProto standby WebSocket warm pool readiness across active DC slots.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct MtprotoWarmPoolStatus {
    pub ready_total: usize,
    pub target_total: usize,
    pub in_flight_total: usize,
    pub dc2_chat_ready: usize,
    pub dc2_chat_target: usize,
    pub dc2_media_ready: usize,
    pub dc2_media_target: usize,
}

pub struct WsPool {
    slots: parking_lot::RwLock<HashMap<DcSlot, Arc<SlotState>>>,
    demand: Arc<parking_lot::RwLock<HashMap<DcSlot, SlotDemand>>>,
    cancel_token: CancellationToken,
    cancel_refill: Arc<parking_lot::RwLock<CancellationToken>>,
    generation: AtomicU64,
    pool_notify: Arc<tokio::sync::Notify>,
}

impl WsPool {
    pub fn new(cancel_token: CancellationToken) -> WsPool {
        let cancel_refill = Arc::new(parking_lot::RwLock::new(cancel_token.child_token()));
        WsPool {
            slots: parking_lot::RwLock::new(HashMap::new()),
            demand: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            cancel_token,
            cancel_refill,
            generation: AtomicU64::new(0),
            pool_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    pub fn record_demand(&self, dc: i32, is_media: bool) {
        let slot = DcSlot {
            dc,
            is_media: is_media_int(is_media),
        };
        let mut map = self.demand.write();
        let entry = map.entry(slot).or_insert(SlotDemand {
            last_requested: Instant::now(),
            request_count: 0,
            useful_rx_count: 0,
        });
        entry.last_requested = Instant::now();
        entry.request_count += 1;
        ldebug!(
            "WsPool: demand recorded for DC{}{} (count={})",
            dc,
            media_tag(is_media),
            entry.request_count
        );
    }

    pub fn record_useful_rx(&self, dc: i32, is_media: bool) {
        let slot = DcSlot {
            dc,
            is_media: is_media_int(is_media),
        };
        let mut map = self.demand.write();
        if let Some(entry) = map.get_mut(&slot) {
            entry.useful_rx_count += 1;
        }
    }

    pub fn is_slot_demanded(&self, slot: DcSlot) -> bool {
        let map = self.demand.read();
        if let Some(entry) = map.get(&slot) {
            entry.last_requested.elapsed() < Duration::from_secs(600)
        } else {
            false
        }
    }

    pub fn target_size(&self, slot: DcSlot) -> usize {
        let qos = crate::config::get_battery_qos_level();
        let is_mobile = MOBILE_NETWORK.load(Ordering::Relaxed);
        let is_dc2_chat = slot.dc == 2 && slot.is_media == 0;
        let is_dc2_media = slot.dc == 2 && slot.is_media == 1;
        if qos >= 2 {
            // Severe thermal/battery QoS: eliminate background warm sockets for undemanded/media slots
            if self.is_slot_demanded(slot) || is_dc2_chat {
                1
            } else {
                0
            }
        } else if is_mobile {
            // Cellular profile:
            // DC2 chat has baseline target 1 for 0 ms pre-warm before first Telegram request.
            // DC2 media also gets 1 standby socket to eliminate cold dials when sending photos/voice/stickers.
            if self.is_slot_demanded(slot) || (qos == 0 && (is_dc2_chat || is_dc2_media)) || (qos == 1 && is_dc2_chat) {
                1
            } else {
                0
            }
        } else {
            // Wi-Fi profile:
            let requested = MTPROTO_STANDBY_PER_ACTIVE_SLOT_REQUESTED.load(Ordering::Relaxed);
            let configured = effective_mtproto_standby(requested, false);
            if self.is_slot_demanded(slot) {
                let map = self.demand.read();
                let useful = map.get(&slot).map(|d| d.useful_rx_count).unwrap_or(0);
                if useful >= 2 {
                    configured
                } else {
                    configured.clamp(1, 2)
                }
            } else if is_dc2_chat || is_dc2_media {
                // Baseline pre-warm for DC2 chat and media on Wi-Fi: 1–2 ready sockets (up to configured)
                configured.clamp(1, 2)
            } else {
                0
            }
        }
    }

    #[inline]
    pub fn get_slot_sync(&self, slot: DcSlot) -> Arc<SlotState> {
        {
            let r = self.slots.read();
            if let Some(state) = r.get(&slot) {
                return state.clone();
            }
        }
        let mut w = self.slots.write();
        w.entry(slot)
            .or_insert_with(|| Arc::new(SlotState::new()))
            .clone()
    }

    pub fn has_any_ready(&self) -> bool {
        let map = self.slots.read();
        map.values().any(|s| s.ready_count() > 0)
    }

    pub async fn get(
        self: &Arc<Self>,
        dc: i32,
        is_media: bool,
    ) -> Option<(Arc<RawWebSocket>, String)> {
        if crate::network_profile::is_network_offline() {
            return None;
        }
        let slot = DcSlot {
            dc,
            is_media: is_media_int(is_media),
        };
        let expected_domain = {
            let cfg = CFPROXY.read();
            let ud = cfg.user_domain.trim();
            if !ud.is_empty() {
                Some(ud.to_string())
            } else {
                None
            }
        };
        let state = self.get_slot_sync(slot);
        let max_age = if MOBILE_NETWORK.load(Ordering::Relaxed) {
            Duration::from_secs(55)
        } else {
            Duration::from_secs(90)
        };
        let res = state.try_pop_fresh_matching(max_age, expected_domain.as_deref());
        if res.is_some() {
            STATS.pool_hits.fetch_add(1, Ordering::Relaxed);
            self.trigger_refill(slot, &state);
        } else {
            STATS.pool_misses.fetch_add(1, Ordering::Relaxed);
        }

        res
    }

    /// Aggregates standby pool counts across active slots and baseline DC2 chat/media slots.
    pub fn warm_pool_status(&self) -> MtprotoWarmPoolStatus {
        let slots_vec: Vec<(DcSlot, Arc<SlotState>)> = {
            let r = self.slots.read();
            r.iter().map(|(k, v)| (*k, v.clone())).collect()
        };

        let mut seen_dc2_chat = false;
        let mut seen_dc2_media = false;
        let mut ready_total = 0usize;
        let mut target_total = 0usize;
        let mut in_flight_total = 0usize;
        let mut dc2_chat_ready = 0usize;
        let mut dc2_chat_target = 0usize;
        let mut dc2_media_ready = 0usize;
        let mut dc2_media_target = 0usize;

        for (slot, state) in slots_vec {
            let ready = state.ready_count();
            let in_flight = state.in_flight.load(Ordering::Relaxed);
            let target = self.target_size(slot);
            ready_total += ready;
            in_flight_total += in_flight;
            target_total += target;
            if slot.dc == 2 && slot.is_media == 0 {
                seen_dc2_chat = true;
                dc2_chat_ready = ready;
                dc2_chat_target = target;
            } else if slot.dc == 2 && slot.is_media != 0 {
                seen_dc2_media = true;
                dc2_media_ready = ready;
                dc2_media_target = target;
            }
        }
        if !seen_dc2_chat {
            dc2_chat_target = self.target_size(DcSlot { dc: 2, is_media: 0 });
            target_total += dc2_chat_target;
        }
        if !seen_dc2_media {
            dc2_media_target = self.target_size(DcSlot { dc: 2, is_media: 1 });
            target_total += dc2_media_target;
        }

        MtprotoWarmPoolStatus {
            ready_total,
            target_total,
            in_flight_total,
            dc2_chat_ready,
            dc2_chat_target,
            dc2_media_ready,
            dc2_media_target,
        }
    }

    pub fn trigger_refill(self: &Arc<Self>, slot: DcSlot, state: &Arc<SlotState>) {
        if !crate::config::is_screen_on() || crate::cfproxy::is_uplink_temporarily_blocked() {
            return;
        }
        let target = self.target_size(slot);
        if target == 0 {
            return;
        }

        let (enabled, domains, user_domain) = {
            let cfg = CFPROXY.read();
            (
                CFPROXY_ENABLED.load(Ordering::Relaxed),
                cfg.domains.clone(),
                cfg.user_domain.trim().to_string(),
            )
        };
        if !enabled || (user_domain.is_empty() && domains.is_empty()) {
            return;
        }

        if !user_domain.is_empty() && cfproxy_429_cooldown_remaining_scoped(&user_domain, ProtoScope::Mtproto) != Duration::ZERO {
            return;
        }

        let needed = {
            let current = state.ready_count();
            let inflight = state.in_flight.load(Ordering::Relaxed);
            if current + inflight >= target {
                0
            } else {
                let n = target - (current + inflight);
                state.in_flight.fetch_add(n, Ordering::Relaxed);
                n
            }
        };

        if needed == 0 {
            return;
        }

        let pool = self.clone();
        let state = state.clone();
        let gen = self.generation.load(Ordering::SeqCst);
        let cancel = self.cancel_refill.read().clone();

        tokio::spawn(async move {
            pool.refill_needed(slot, state, needed, gen, cancel).await;
        });
    }

    async fn refill_needed(
        self: Arc<Self>,
        slot: DcSlot,
        state: Arc<SlotState>,
        needed: usize,
        gen: u64,
        cancel: CancellationToken,
    ) {
        struct SlotInFlightGuard {
            state: Arc<SlotState>,
            active: bool,
        }
        impl Drop for SlotInFlightGuard {
            fn drop(&mut self) {
                if self.active {
                    self.state.dec_in_flight(1);
                }
            }
        }

        if self.generation.load(Ordering::SeqCst) != gen || cancel.is_cancelled() {
            state.dec_in_flight(needed);
            return;
        }

        let dc = slot.dc;
        let effective_dc = DC_OVERRIDES.get(&dc).copied().unwrap_or(dc);

        let (enabled, domains, user_domain) = {
            let cfg = CFPROXY.read();
            (
                CFPROXY_ENABLED.load(Ordering::Relaxed),
                cfg.domains.clone(),
                cfg.user_domain.trim().to_string(),
            )
        };
        if !enabled || (user_domain.is_empty() && domains.is_empty()) {
            state.dec_in_flight(needed);
            return;
        }

        let is_mobile = MOBILE_NETWORK.load(Ordering::Relaxed);

        if !user_domain.is_empty() {
            if cfproxy_429_cooldown_remaining_scoped(&user_domain, ProtoScope::Mtproto) != Duration::ZERO {
                state.dec_in_flight(needed);
                return;
            }

            let target_dst = crate::config::canonical_worker_dst_for_slot(
                effective_dc,
                slot.is_media != 0,
            );
            let timeout = if is_mobile {
                crate::config::adaptive_ws_connect_timeout().clamp(3.2, 4.2)
            } else {
                crate::config::adaptive_ws_connect_timeout().clamp(3.5, 5.0)
            };

            for _ in 0..needed {
                let sid = format!("{:016x}", rand::random::<u64>());
                let path = format!(
                    "/apiws?dst={}&dc={}&media={}&sid={}",
                    target_dst,
                    effective_dc,
                    slot.is_media,
                    sid
                );
                let target_domain = user_domain.clone();
                let cancel_h = cancel.clone();
                let state_h = state.clone();
                let pool_h = self.clone();

                tokio::spawn(async move {
                    let _guard = SlotInFlightGuard {
                        state: state_h.clone(),
                        active: true,
                    };

                    let res = tokio::select! {
                        _ = cancel_h.cancelled() => None,
                        r = cf_connect_domain_with_category(
                            &target_domain,
                            &path,
                            None,
                            timeout,
                            crate::budget::FlowCategory::Background,
                            Some(&cancel_h),
                        ) => {
                            let (ws_opt, _ip, err_opt) = r;
                            if let Some(ws) = ws_opt {
                                clear_cfproxy_429_cooldown_scoped(&target_domain, ProtoScope::Mtproto);
                                Some((ws, target_domain))
                            } else {
                                if let Some(e) = err_opt {
                                    if crate::ws::is_cooldown_error(&e) || is_http_status_error(&e, 429) {
                                        mark_cfproxy_429_cooldown_scoped(&target_domain, ProtoScope::Mtproto, &e);
                                    }
                                }
                                None
                            }
                        }
                    };

                    if let Some((ws, dom)) = res {
                        if pool_h.generation.load(Ordering::SeqCst) != gen || cancel_h.is_cancelled() {
                            tokio::spawn(async move {
                                let _ = ws.close().await;
                            });
                            return;
                        }

                        let ws_arc = Arc::new(ws);
                        let entry = PoolEntry {
                            ws: ws_arc.clone(),
                            domain: dom,
                            created: now_unix(),
                        };

                        if pool_h.generation.load(Ordering::SeqCst) == gen && !cancel_h.is_cancelled() {
                            if let Err(unpushed) = state_h.push_if_below(entry, 8) {
                                tokio::spawn(async move {
                                    let _ = unpushed.ws.close().await;
                                });
                            } else {
                                pool_h.pool_notify.notify_waiters();
                            }
                        } else {
                            tokio::spawn(async move {
                                let _ = ws_arc.close().await;
                            });
                        }
                    }
                });
            }
        } else {
            let is_media = slot.is_media != 0;
            let per_dc = crate::config::is_flowseal_per_dc_enabled();
            let candidates = if per_dc {
                crate::cfproxy::select_flowseal_candidates_for_dc(
                    effective_dc,
                    is_media,
                    ProtoScope::Mtproto,
                    None,
                )
            } else {
                let ordered = crate::balancer::BALANCER
                    .read()
                    .get_domains_for_dc(effective_dc, is_media);
                let mut list = Vec::new();
                for d in ordered {
                    if cfproxy_429_cooldown_remaining_scoped(&d, ProtoScope::Mtproto)
                        == Duration::ZERO
                    {
                        list.push(d);
                    }
                }
                list
            };
            if candidates.is_empty() {
                state.dec_in_flight(needed);
                return;
            }

            let has_pin = per_dc
                && crate::config::get_flowseal_pinned_domain(effective_dc, is_media).is_some();
            let stripe_media =
                is_media && !has_pin && crate::config::is_media_cdn_stripe_enabled();

            for i in 0..needed {
                let domain_base = if stripe_media {
                    let win = candidates.len().min(4);
                    let idx = crate::config::next_media_stripe_index(win);
                    candidates[idx].clone()
                } else if per_dc {
                    candidates[0].clone()
                } else {
                    candidates[i % candidates.len()].clone()
                };
                let target_domain = format!("kws{}.{}", effective_dc, domain_base);
                let path = "/apiws".to_string();
                let cancel_h = cancel.clone();
                let state_h = state.clone();
                let pool_h = self.clone();

                tokio::spawn(async move {
                    let _guard = SlotInFlightGuard {
                        state: state_h.clone(),
                        active: true,
                    };

                    let dial_t0 = Instant::now();
                    let res = tokio::select! {
                        _ = cancel_h.cancelled() => None,
                        r = cf_connect_domain_with_category(
                            &target_domain,
                            &path,
                            None,
                            3.5,
                            crate::budget::FlowCategory::Background,
                            Some(&cancel_h),
                        ) => {
                            let (ws_opt, _ip, err_opt) = r;
                            if let Some(ws) = ws_opt {
                                let rtt_ms = dial_t0.elapsed().as_millis().max(1) as u64;
                                let cur_gen = crate::network_profile::current_generation();
                                {
                                    let mut bal = crate::balancer::BALANCER.write();
                                    bal.record_probe_rtt(
                                        cur_gen,
                                        effective_dc,
                                        is_media,
                                        &domain_base,
                                        rtt_ms,
                                    );
                                    bal.ensure_active_domain_if_unset(
                                        effective_dc,
                                        is_media,
                                        &domain_base,
                                    );
                                }
                                Some((ws, target_domain))
                            } else {
                                if let Some(e) = err_opt {
                                    if crate::ws::is_cooldown_error(&e) {
                                        mark_cfproxy_429_cooldown_scoped(&target_domain, ProtoScope::Mtproto, &e);
                                    }
                                }
                                None
                            }
                        }
                    };

                    if let Some((ws, dom)) = res {
                        if pool_h.generation.load(Ordering::SeqCst) != gen || cancel_h.is_cancelled() {
                            tokio::spawn(async move {
                                let _ = ws.close().await;
                            });
                            return;
                        }

                        let ws_arc = Arc::new(ws);
                        let entry = PoolEntry {
                            ws: ws_arc.clone(),
                            domain: dom,
                            created: now_unix(),
                        };

                        if pool_h.generation.load(Ordering::SeqCst) == gen && !cancel_h.is_cancelled() {
                            if let Err(unpushed) = state_h.push_if_below(entry, 8) {
                                tokio::spawn(async move {
                                    let _ = unpushed.ws.close().await;
                                });
                            } else {
                                pool_h.pool_notify.notify_waiters();
                            }
                        } else {
                            tokio::spawn(async move {
                                let _ = ws_arc.close().await;
                            });
                        }
                    }
                });
            }
        }
    }

    pub async fn refill(
        self: Arc<Self>,
        slot: DcSlot,
        state: Arc<SlotState>,
        gen: u64,
        cancel: CancellationToken,
    ) {
        let target = self.target_size(slot);
        let needed = {
            let current = state.ready_count();
            let inflight = state.in_flight.load(Ordering::Relaxed);
            if current + inflight >= target {
                0
            } else {
                let n = target - (current + inflight);
                state.in_flight.fetch_add(n, Ordering::Relaxed);
                n
            }
        };
        if needed == 0 {
            return;
        }
        self.refill_needed(slot, state, needed, gen, cancel).await;
    }

    pub fn start_housekeeper(self: &Arc<Self>) {
        let pool = Arc::downgrade(self);
        let cancel = self.cancel_token.clone();
        let notify = self.pool_notify.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(WS_POOL_HOUSEKEEP_INTERVAL);
            interval.tick().await;
            loop {
                if let Some(pool_strong) = pool.upgrade() {
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if pool_strong.is_drained() {
                        drop(pool_strong);
                        // Park completely when all pool slots are empty (0 CPU wakeups
                        // whether screen is on or off).
                        tokio::select! {
                            _ = cancel.cancelled() => return,
                            _ = &mut notified => {
                                interval.reset();
                                continue;
                            }
                        }
                    }
                    drop(pool_strong);
                } else {
                    return;
                }

                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = interval.tick() => {
                        if let Some(pool_strong) = pool.upgrade() {
                            pool_strong.clean_idle_sockets().await;
                        } else {
                            return;
                        }
                    }
                }
            }
        });
    }

    fn is_drained(&self) -> bool {
        let map = self.slots.read();
        map.values()
            .all(|s| s.ready_count() == 0 && s.in_flight_count() == 0)
    }

    async fn clean_idle_sockets(&self) {
        let now = now_unix();

        let slot_states: Vec<Arc<SlotState>> = {
            let map = self.slots.read();
            map.values().cloned().collect()
        };

        for state in slot_states {
            let mut to_close = Vec::new();
            {
                let mut q = state.queue.lock();
                let mut active = VecDeque::with_capacity(q.len());
                while let Some(entry) = q.pop_front() {
                    if !is_pool_entry_usable(&entry, now) {
                        to_close.push(entry.ws);
                    } else {
                        active.push_back(entry);
                    }
                }
                *q = active;
            }
            for ws in to_close {
                tokio::spawn(async move {
                    let _ = ws.close().await;
                });
            }
        }
    }

    pub async fn warmup(self: &Arc<Self>, dc_opt_map: &HashMap<i32, String>) {
        self.prewarm(dc_opt_map).await;
    }

    /// Predictive non-destructive prewarm on startup and screen/power event.
    /// Never alters generation of existing flows, never drops active bridges,
    /// and pre-warms 1–2 standby sockets for DC2 / demanded slots if dial budget allows.
    pub async fn prewarm(self: &Arc<Self>, _dc_opt_map: &HashMap<i32, String>) {
        if !crate::config::is_screen_on() || crate::cfproxy::is_uplink_temporarily_blocked() {
            return;
        }
        let (enabled, has_user_worker, domains_empty, user_domain) = {
            let cfg = CFPROXY.read();
            (
                CFPROXY_ENABLED.load(Ordering::Relaxed),
                !cfg.user_domain.trim().is_empty(),
                cfg.domains.is_empty(),
                cfg.user_domain.trim().to_string(),
            )
        };
        if !enabled || (!has_user_worker && domains_empty) {
            return;
        }
        if has_user_worker && cfproxy_429_cooldown_remaining_scoped(&user_domain, ProtoScope::Mtproto) != Duration::ZERO {
            crate::ldebug!("WsPool::prewarm: skipped (user worker is in cooldown)");
            return;
        }
        if !crate::budget::DIAL_BUDGET
            .has_free_budget_for(crate::budget::FlowCategory::Background)
            .await
        {
            crate::ldebug!("WsPool::prewarm: skipped (dial budget busy or queued user flow)");
            return;
        }

        let mut candidate_slots: Vec<DcSlot> = {
            let map = self.demand.read();
            map.iter()
                .filter(|(_, d)| {
                    d.last_requested.elapsed() < Duration::from_secs(120)
                })
                .map(|(slot, _)| *slot)
                .collect()
        };

        // Prewarm baseline DC2 chat only when no other slots were recently demanded,
        // avoiding unneeded DC2 media dials while idle.
        let default_dc2_chat = DcSlot { dc: 2, is_media: 0 };
        if !candidate_slots.contains(&default_dc2_chat) {
            candidate_slots.push(default_dc2_chat);
        }

        for slot in candidate_slots {
            let state = self.get_slot_sync(slot);
            self.trigger_refill(slot, &state);
        }
    }

    pub async fn reset(&self) {
        // 1. Атомарно увеличиваем номер эпохи
        self.generation.fetch_add(1, Ordering::SeqCst);

        // 2. Отменяем старый токен refill и создаем новый дочерний
        let old_token = {
            let mut lock = self.cancel_refill.write();
            let old = lock.clone();
            *lock = self.cancel_token.child_token();
            old
        };
        old_token.cancel();

        // 3. Синхронно очищаем очереди всех слотов и сбрасываем счетчик in_flight
        let slot_states: Vec<Arc<SlotState>> = {
            let map = self.slots.read();
            map.values().cloned().collect()
        };
        for s in slot_states {
            let entries = s.drain_all();
            for e in entries {
                let ws = e.ws;
                tokio::spawn(async move {
                    let _ = ws.close().await;
                });
            }
        }
    }

    pub async fn reset_and_warmup(self: &Arc<Self>, dc_opt_map: &HashMap<i32, String>) {
        self.reset().await;
        self.warmup(dc_opt_map).await;
    }

    pub async fn close_all(&self) {
        self.reset().await;
    }
}

fn is_pool_entry_usable(e: &PoolEntry, now: i64) -> bool {
    if now - e.created > crate::config::effective_pool_reuse_max_age_secs() {
        return false;
    }
    e.ws.is_idle_alive()
}

// ---------------------------------------------------------------------------
// HTTP transport detection
// ---------------------------------------------------------------------------

pub fn is_http_transport(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    &data[..4] == b"POST"
        || &data[..3] == b"GET"
        || &data[..4] == b"HEAD"
        || (data.len() >= 7 && &data[..7] == b"OPTIONS")
}

// ---------------------------------------------------------------------------
// Bridge WS
// ---------------------------------------------------------------------------

pub async fn bridge_ws(
    conn: TcpStream,
    ws: Arc<RawWebSocket>,
    label: String,
    dc: i32,
    dst: String,
    port: u16,
    is_media: bool,
    splitter: MsgSplitter,
    clt_dec: TrackedStream,
    clt_enc: TrackedStream,
    tg_enc: TrackedStream,
    tg_dec: TrackedStream,
    is_faketls: bool,
    initial_clt_data: Vec<u8>,
    cancel_token: CancellationToken,
    pool: Arc<WsPool>,
    is_worker: bool,
) {
    bridge_ws_isolated(
        conn,
        ws,
        label,
        dc,
        dst,
        port,
        is_media,
        splitter,
        clt_dec,
        clt_enc,
        tg_enc,
        tg_dec,
        is_faketls,
        initial_clt_data,
        cancel_token,
        pool,
        is_worker,
        &STATS,
        true,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub async fn bridge_ws_isolated(
    conn: TcpStream,
    ws: Arc<RawWebSocket>,
    _label: String,
    dc: i32,
    dst: String,
    _port: u16,
    is_media: bool,
    mut splitter: MsgSplitter,
    mut clt_dec: TrackedStream,
    mut clt_enc: TrackedStream,
    mut tg_enc: TrackedStream,
    mut tg_dec: TrackedStream,
    is_faketls: bool,
    initial_clt_data: Vec<u8>,
    cancel_token: CancellationToken,
    pool: Arc<WsPool>,
    is_worker: bool,
    stats: &Stats,
    record_global_telemetry: bool,
) {
    let cancel = cancel_token.child_token();
    let _bridge_guard = cancel.clone().drop_guard();
    let activity = crate::bridge::BridgeActivity::with_ws(ws.clone());

    let (mut conn_read, mut conn_write) = conn.into_split();

    // One native heartbeat for this exact WebSocket connection.
    let ws_ping = ws.clone();
    let cancel_ping = cancel.clone();
    let heartbeat = async move {
        if ws_ping.run_heartbeat(cancel_ping.clone()).await.is_err() {
            cancel_ping.cancel();
        }
    };

    // up: client -> ws
    let ws_up = ws.clone();
    let cancel_up = cancel.clone();
    let activity_up = activity.clone();
    let up = async move {
        let mut clean_eof = false;
        // 1. If there were extra bytes in the initial TLS application record, process them first
        if !initial_clt_data.is_empty() {
            let n = initial_clt_data.len();
            stats.bytes_up.fetch_add(n as i64, Ordering::Relaxed);
            stats.mtproto_bytes_up.fetch_add(n as i64, Ordering::Relaxed);

            if is_worker {
                let mut chunk = initial_clt_data;
                clt_dec.xor(&mut chunk);
                tg_enc.xor(&mut chunk);
                if !matches!(crate::bridge::bounded_io(ws_up.send_chunked(&chunk, WS_BRIDGE_CHUNK_SIZE), &cancel_up, BRIDGE_WRITE_TIMEOUT).await, Ok(Ok(()))) {
                    cancel_up.cancel();
                    return;
                }
            } else {
                let frames = splitter.process(&initial_clt_data, &mut clt_dec, &mut tg_enc);
                if !frames.is_empty()
                    && !matches!(crate::bridge::bounded_io(ws_up.send_batch(&frames), &cancel_up, BRIDGE_WRITE_TIMEOUT).await, Ok(Ok(())))
                {
                    cancel_up.cancel();
                    return;
                }
            }
        }

        let mut buf = vec![0u8; WS_BRIDGE_CHUNK_SIZE];
        let mut split_scratch = Vec::with_capacity(4096);
        let mut split_ranges: Vec<(bool, usize, usize)> = Vec::with_capacity(16);
        let mut waiter_up = activity_up.waiter();
        loop {
            if !is_faketls && is_worker {
                let read_res = waiter_up.wait(conn_read.read(&mut buf), &cancel_up).await;
                let n = match read_res {
                    Ok(Ok(0)) => { clean_eof = true; break; },
                    Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => n,
                };
                activity_up.touch();
                stats.bytes_up.fetch_add(n as i64, Ordering::Relaxed);
                stats.mtproto_bytes_up.fetch_add(n as i64, Ordering::Relaxed);
                clt_dec.xor(&mut buf[..n]);
                tg_enc.xor(&mut buf[..n]);
                if !matches!(crate::bridge::bounded_io(ws_up.send(&buf[..n]), &cancel_up, BRIDGE_WRITE_TIMEOUT).await, Ok(Ok(()))) {
                    break;
                }
                continue;
            }

            if is_faketls {
                let read_res = waiter_up.wait(crate::faketls::read_tls_app_data(&mut conn_read), &cancel_up).await;
                let mut chunk_data = match read_res {
                    Ok(Ok(d)) if !d.is_empty() => d,
                    Ok(Ok(_)) => { clean_eof = true; break; },
                    _ => break,
                };
                activity_up.touch();
                let n = chunk_data.len();
                stats.bytes_up.fetch_add(n as i64, Ordering::Relaxed);
                stats.mtproto_bytes_up.fetch_add(n as i64, Ordering::Relaxed);
                if is_worker {
                    // WsFraming::Tunnel: Cloudflare Worker is a streaming TCP tunnel, not an MTProto packet parser.
                    clt_dec.xor(&mut chunk_data);
                    tg_enc.xor(&mut chunk_data);
                    if !matches!(crate::bridge::bounded_io(ws_up.send_chunked(&chunk_data, WS_BRIDGE_CHUNK_SIZE), &cancel_up, BRIDGE_WRITE_TIMEOUT).await, Ok(Ok(()))) {
                        break;
                    }
                } else {
                    splitter.process_in_place_into(
                        &mut chunk_data,
                        &mut clt_dec,
                        &mut tg_enc,
                        &mut split_scratch,
                        &mut split_ranges,
                    );
                    if !split_ranges.is_empty()
                        && !matches!(crate::bridge::bounded_io(ws_up.send_ranges(&chunk_data, &split_scratch, &split_ranges), &cancel_up, BRIDGE_WRITE_TIMEOUT).await, Ok(Ok(())))
                    {
                        break;
                    }
                }
            } else {
                let read_res = waiter_up.wait(conn_read.read(&mut buf), &cancel_up).await;
                let n = match read_res {
                    Ok(Ok(0)) => { clean_eof = true; break; },
                    Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => n,
                };
                activity_up.touch();
                stats.bytes_up.fetch_add(n as i64, Ordering::Relaxed);
                stats.mtproto_bytes_up.fetch_add(n as i64, Ordering::Relaxed);
                splitter.process_in_place_into(
                    &mut buf[..n],
                    &mut clt_dec,
                    &mut tg_enc,
                    &mut split_scratch,
                    &mut split_ranges,
                );
                if !split_ranges.is_empty()
                    && !matches!(crate::bridge::bounded_io(ws_up.send_ranges(&buf[..n], &split_scratch, &split_ranges), &cancel_up, BRIDGE_WRITE_TIMEOUT).await, Ok(Ok(())))
                {
                    break;
                }
            }
        }

        if !clean_eof { cancel_up.cancel(); return; }
        if !is_worker {
            let tail = splitter.flush(&mut tg_enc);
            if !tail.is_empty()
                && !matches!(crate::bridge::bounded_io(ws_up.send_batch(&tail), &cancel_up, BRIDGE_WRITE_TIMEOUT).await, Ok(Ok(())))
            {
                cancel_up.cancel(); return;
            }
        }

        let _ = crate::bridge::bounded_io(ws_up.send_close_frame(), &cancel_up, Duration::from_secs(5)).await;
        activity_up.upload_eof();
    };

    // down: ws -> client
    let ws_down = ws.clone();
    let cancel_down = cancel.clone();

    let pool_down = pool.clone();
    let down_dst = dst.clone();
    let down = async move {
        let mut first_rx = true;
        let mut bytes_before_stall: u64 = 0;
        let base_domain = crate::balancer::normalize_domain(&down_dst);
        let cur_gen = crate::network_profile::current_generation();
        let mut waiter_down = activity.waiter();
        let mut data = Vec::with_capacity(64 * 1024);
        loop {
            let recv_res = waiter_down.wait(ws_down.recv_into(&mut data), &cancel_down).await;
            match recv_res {
                Ok(Ok(())) => {}
                _ => break,
            }
            activity.touch();
            let n = data.len();
            bytes_before_stall = bytes_before_stall.saturating_add(n as u64);
            stats.bytes_down.fetch_add(n as i64, Ordering::Relaxed);
            stats.mtproto_bytes_down.fetch_add(n as i64, Ordering::Relaxed);
            if first_rx && n > 0 {
                first_rx = false;
                if record_global_telemetry {
                    pool_down.record_useful_rx(dc, is_media);
                    crate::balancer::BALANCER.write().record_useful_success(
                        cur_gen,
                        dc,
                        is_media,
                        &base_domain,
                    );
                }
            }

            tg_dec.xor(&mut data);
            clt_enc.xor(&mut data);

            if is_faketls {
                if !matches!(crate::bridge::bounded_io(
                    crate::faketls::write_tls_app_data(&mut conn_write, &data),
                    &cancel_down, BRIDGE_WRITE_TIMEOUT).await, Ok(Ok(())))
                {
                    break;
                }
            } else {
                if crate::socks5::bounded_write(&mut conn_write, &data, &cancel_down, BRIDGE_WRITE_TIMEOUT).await.is_err() {
                    break;
                }
            }
            if data.capacity() > 512 * 1024 {
                data = Vec::with_capacity(64 * 1024);
            }
        }
        if record_global_telemetry {
            if first_rx {
                crate::balancer::BALANCER.write().record_failure(
                    cur_gen,
                    dc,
                    is_media,
                    &base_domain,
                );
                crate::node_independence::NODE_INDEPENDENCE_TRACKER
                    .write()
                    .record_node_stall(&base_domain, 0);
            } else if !cancel_down.is_cancelled() && bytes_before_stall < 65536 {
                crate::node_independence::NODE_INDEPENDENCE_TRACKER
                    .write()
                    .record_node_stall(&base_domain, bytes_before_stall);
                if (8 * 1024..=24 * 1024).contains(&bytes_before_stall) {
                    crate::autopilot::record_runtime_stall(bytes_before_stall);
                }
            } else {
                crate::node_independence::NODE_INDEPENDENCE_TRACKER
                    .write()
                    .record_node_bytes_transferred(&base_domain, bytes_before_stall);
            }
        }
        cancel_down.cancel();
    };

    let transfer = async {
        tokio::join!(up, down);
        cancel.cancel();
    };
    tokio::join!(transfer, heartbeat);

    ws.close().await;
}


async fn cfproxy_acquire_ws(
    pool: &Arc<WsPool>,
    dc: i32,
    is_media: bool,
    cancel_token: &CancellationToken,
) -> Option<(Arc<RawWebSocket>, String, bool)> {
    pool.record_demand(dc, is_media);

    let (use_cf, user_domain) = {
        let cfg = CFPROXY.read();
        (
            CFPROXY_ENABLED.load(Ordering::Relaxed),
            cfg.user_domain.trim().to_string(),
        )
    };
    if !use_cf {
        return None;
    }

    let effective_dc = DC_OVERRIDES.get(&dc).copied().unwrap_or(dc);

    // Tier 1: User's Cloudflare Worker (WSS /apiws with Flowseal Media DC4 Fix)
    if !user_domain.is_empty() {
        let remaining = cfproxy_429_cooldown_remaining_scoped(&user_domain, ProtoScope::Mtproto);
        if remaining == Duration::ZERO {
            // Tier 1a: Instant capture from pre-warmed WsPool socket pool (0 ms)
            if let Some((ws, domain)) = pool.get(dc, is_media).await {
                ldebug!(
                    " DC{}{} acquired from WsPool Worker socket pool (0 ms): {}",
                    dc,
                    media_tag(is_media),
                    domain
                );
                return Some((ws, domain, true));
            }

            let uplink_lease = crate::cfproxy::try_acquire_uplink_dial()?;
            let net_gen = crate::generation_guard::current_network();
            let target_dst = crate::config::canonical_worker_dst_for_slot(effective_dc, is_media);
            let session_id = format!("{:016x}", rand::random::<u64>());
            let path = format!(
                "/apiws?dst={}&dc={}&media={}&sid={}",
                target_dst,
                effective_dc,
                if is_media { "1" } else { "0" },
                session_id
            );
            ldebug!(
                "MTProto Worker attempt {} -> DC{}{} (dst={})",
                user_domain, effective_dc, media_tag(is_media), target_dst
            );
            let is_mobile = MOBILE_NETWORK.load(Ordering::Relaxed);
            let worker_timeout = if is_mobile {
                crate::config::adaptive_ws_connect_timeout().clamp(3.2, 4.2)
            } else {
                crate::config::adaptive_ws_connect_timeout().clamp(3.5, 5.0)
            };
            let dial_res = tokio::select! {
                _ = cancel_token.cancelled() => return None,
                res = cf_connect_domain_with_category(
                    &user_domain,
                    &path,
                    None,
                    worker_timeout,
                    crate::budget::FlowCategory::UserFlow,
                    Some(cancel_token),
                ) => res,
            };
            let (ws_opt, resolved_ip, err_opt) = dial_res;
            if let Some(ws) = ws_opt {
                uplink_lease.finish_success();
                if !resolved_ip.is_empty() {
                    ldebug!("MTProto Worker ok {} via {}", user_domain, resolved_ip);
                } else {
                    ldebug!("MTProto Worker ok {}", user_domain);
                }
                clear_cfproxy_429_cooldown_scoped(&user_domain, ProtoScope::Mtproto);
                let slot = DcSlot { dc, is_media: is_media_int(is_media) };
                let state = pool.get_slot_sync(slot);
                pool.trigger_refill(slot, &state);
                return Some((Arc::new(ws), user_domain, true));
            }
            let is_unreachable = err_opt
                .as_ref()
                .is_some_and(crate::ws::is_network_unreachable_error);
            uplink_lease.finish_failure(net_gen, is_unreachable);
            if let Some(e) = err_opt {
                if is_http_status_error(&e, 429) {
                    mark_cfproxy_429_cooldown_scoped(&user_domain, ProtoScope::Mtproto, &e);
                }
                lwarn!(
                    "MTProto Worker fail {}: {}, Flowseal Anycast SDN is disabled in worker mode",
                    user_domain, e.compact()
                );
            }
        } else {
            ldebug!(
                "MTProto Worker {} is cooling down ({:.0}s)",
                user_domain, remaining.as_secs_f64()
            );
        }
        // In Worker mode, Flowseal SDN is strictly NOT used as requested
        return None;
    }

    // Tier 2a: Instant capture from pre-warmed WsPool socket pool (0 ms)
    if let Some((ws, domain)) = pool.get(dc, is_media).await {
        ldebug!(
            " DC{}{} acquired from WsPool socket pool (0 ms): {}",
            dc,
            media_tag(is_media),
            domain
        );
        return Some((ws, domain, false));
    }

    let uplink_lease = crate::cfproxy::try_acquire_uplink_dial()?;
    let net_gen = crate::generation_guard::current_network();

    // Tier 2b: Sticky-First Happy Eyeballs Anycast CDN race
    let (race_res, any_unreachable) = cfproxy_acquire_raw_ws_race_with_status(
        dc,
        is_media,
        ProtoScope::Mtproto,
        cancel_token,
    )
    .await;
    if let Some((ws, d)) = race_res {
        uplink_lease.finish_success();
        // Replenish slot in background for next request
        let slot = DcSlot {
            dc,
            is_media: is_media_int(is_media),
        };
        let state = pool.get_slot_sync(slot);
        pool.trigger_refill(slot, &state);
        return Some((Arc::new(ws), d, false));
    }
    if !cancel_token.is_cancelled() {
        uplink_lease.finish_failure(net_gen, any_unreachable);
    }

    // Direct web.telegram.org fallback is omitted: it is blocked by TSPU in Russia and causes 3.5s stalls.
    None
}

pub(crate) async fn cfproxy_acquire_raw_ws_race_with_status(
    dc: i32,
    is_media: bool,
    scope: ProtoScope,
    cancel_token: &CancellationToken,
) -> (Option<(RawWebSocket, String)>, bool) {
    if crate::network_profile::is_network_offline() {
        return (None, true);
    }
    let expected = crate::generation_guard::snapshot();
    let (enabled, mut domains) = {
        let cfg = CFPROXY.read();
        (CFPROXY_ENABLED.load(Ordering::Relaxed), cfg.domains.clone())
    };
    if !enabled {
        return (None, false);
    }
    if domains.is_empty() {
        domains = crate::cfproxy::default_cfproxy_domains();
    }

    let effective_dc = DC_OVERRIDES.get(&dc).copied().unwrap_or(dc);

    let is_mobile = MOBILE_NETWORK.load(Ordering::Relaxed);
    let max_race_targets = if is_mobile { 3 } else { 4 };

    // Parallel Anycast CDN targets (kws{effective_dc}.{domain}/apiws)
    let mut candidate_targets: Vec<(String, String)> = Vec::new();

    if crate::config::is_flowseal_per_dc_enabled() {
        candidate_targets = crate::cfproxy::select_flowseal_candidates_for_dc(
            effective_dc,
            is_media,
            scope,
            Some(max_race_targets),
        )
        .into_iter()
        .map(|d| (format!("kws{}.{}", effective_dc, d), "/apiws".to_string()))
        .collect();
    } else if !domains.is_empty() {
        let ordered = crate::balancer::BALANCER
            .read()
            .get_domains_for_dc(effective_dc, is_media);
        let candidate_list = if !ordered.is_empty() {
            ordered
        } else {
            domains.clone()
        };
        let diverse_ordered = crate::node_independence::NODE_INDEPENDENCE_TRACKER
            .read()
            .select_diverse_race_candidates(&candidate_list, max_race_targets);
        let mut base_targets: Vec<String> = Vec::new();
        for d in &diverse_ordered {
            let remaining = cfproxy_429_cooldown_remaining_scoped(d, scope);
            if remaining == Duration::ZERO {
                base_targets.push(d.clone());
                if base_targets.len() >= max_race_targets {
                    break;
                }
            }
        }
        if base_targets.len() < max_race_targets {
            for d in &candidate_list {
                if !diverse_ordered.contains(d)
                    && cfproxy_429_cooldown_remaining_scoped(d, scope) == Duration::ZERO
                {
                    base_targets.push(d.clone());
                    if base_targets.len() >= max_race_targets {
                        break;
                    }
                }
            }
        }
        crate::cfproxy::stripe_rotate_candidates(&mut base_targets, is_media, false);
        for d in base_targets {
            candidate_targets.push((format!("kws{}.{}", effective_dc, d), "/apiws".to_string()));
        }
    }

    if candidate_targets.is_empty() {
        lwarn!(
            "[{}] CF fallback DC{}{}: all Anycast CDN domains unreachable",
            scope,
            dc,
            media_tag(is_media)
        );
        return (None, false);
    }

    let m_tag = media_tag(is_media);
    let has_sticky_winner = crate::cfproxy::get_cached_winner(&candidate_targets[0].0).is_some()
        || crate::balancer::BALANCER
            .read()
            .get_active_domain_for_dc(effective_dc, is_media)
            .is_some();
    ldebug!(
        "[{}] Happy Eyeballs Race: {} targets for DC{}{} (sticky_first={})",
        scope,
        candidate_targets.len(),
        dc,
        m_tag,
        has_sticky_winner
    );

    let (tx, mut rx) =
        tokio::sync::mpsc::channel::<(RawWebSocket, String, u64)>(candidate_targets.len());
    let stagger_step = if is_mobile {
        Duration::from_millis(160)
    } else {
        Duration::from_millis(65)
    };

    let child_cancel = cancel_token.child_token();
    let fast_failover = Arc::new(tokio::sync::Notify::new());
    let any_unreachable = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut handles = Vec::with_capacity(candidate_targets.len());

    for (i, (dom, path)) in candidate_targets.into_iter().enumerate() {
        let tx = tx.clone();
        let cancel = child_cancel.clone();
        let fast_failover_w = fast_failover.clone();
        let any_unreachable_w = any_unreachable.clone();
        let delay = if i == 0 {
            Duration::ZERO
        } else if has_sticky_winner {
            Duration::from_millis(200) + stagger_step * ((i - 1) as u32)
        } else {
            stagger_step * (i as u32)
        };

        handles.push(tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {}
                res = async {
                    if delay > Duration::ZERO {
                        tokio::select! {
                            _ = cancel.cancelled() => return None,
                            _ = tokio::time::sleep(delay) => {}
                            _ = fast_failover_w.notified() => {}
                        }
                    }
                    if cancel.is_cancelled() {
                        return None;
                    }
                    let candidate_timeout = crate::config::adaptive_ws_connect_timeout().clamp(5.0, 8.0);
                    let dial_t0 = Instant::now();
                    let (ws, resolved_ip, err) = cf_connect_domain_with_category(
                        &dom,
                        &path,
                        None,
                        candidate_timeout,
                        crate::budget::FlowCategory::UserFlow,
                        Some(&cancel),
                    ).await;

                    if let Some(w) = ws {
                        let dial_rtt_ms = dial_t0.elapsed().as_millis().max(1) as u64;
                        if cancel.is_cancelled() {
                            ldebug!("[{}] race runner-up late 101 gracefully closing for {}", scope, dom);
                            let _ = w.close().await;
                            return None;
                        }
                        if !resolved_ip.is_empty() {
                            ldebug!("[{}] race ok {} via {}", scope, dom, resolved_ip);
                        } else {
                            ldebug!("[{}] race ok {}", scope, dom);
                        }
                        Some((w, dom, dial_rtt_ms))
                    } else {
                        if let Some(ref e) = err {
                            if crate::ws::is_network_unreachable_error(e) {
                                any_unreachable_w.store(true, Ordering::Release);
                                cancel.cancel();
                                return None;
                            }
                            let base = crate::balancer::normalize_domain(&dom);
                            let resolved_ip_opt = resolved_ip.parse::<std::net::IpAddr>().ok();
                            crate::node_independence::NODE_INDEPENDENCE_TRACKER
                                .write()
                                .record_node_failure(&base, resolved_ip_opt, None);
                            crate::balancer::BALANCER.write().record_failure(
                                crate::network_profile::current_generation(),
                                effective_dc,
                                is_media,
                                &base,
                            );
                            if crate::ws::is_cooldown_error(e) {
                                let _ = crate::generation_guard::apply_if_current(expected, || {
                                    mark_cfproxy_429_cooldown_scoped(&dom, scope, e);
                                });
                            }
                            if !resolved_ip.is_empty() {
                                log_cf_conn_error(
                                    &format!("[{}] race fail {} via {}: {}", scope, dom, resolved_ip, e.compact()),
                                    e,
                                );
                            } else {
                                log_cf_conn_error(
                                    &format!("[{}] race fail {}: {}", scope, dom, e.compact()),
                                    e,
                                );
                            }
                        }
                        fast_failover_w.notify_one();
                        None
                    }
                } => {
                    if let Some((w, dom, rtt_ms)) = res {
                        if cancel.is_cancelled() {
                            let _ = w.close().await;
                        } else {
                            let _ = tx.send((w, dom, rtt_ms)).await;
                        }
                    }
                }
            }
        }));
    }

    drop(tx);

    let mut winning_res: Option<(RawWebSocket, String)> = None;

    tokio::select! {
        _ = cancel_token.cancelled() => {
            ldebug!("[{}] connection race cancelled by parent", scope);
            child_cancel.cancel();
        }
        msg = rx.recv() => {
            child_cancel.cancel();
            if let Some((ws, winner_domain, dial_rtt_ms)) = msg {
                if !crate::generation_guard::is_current(expected) {
                    let _ = ws.close().await;
                } else {
                    let accepted = crate::generation_guard::apply_if_current(expected, || {
                        clear_cfproxy_429_cooldown_scoped(&winner_domain, scope);
                        let base_domain = crate::balancer::normalize_domain(&winner_domain);
                        if let Some(ip) = ws.peer_ip() {
                            let colo = ws.colo().to_string();
                            crate::node_independence::NODE_INDEPENDENCE_TRACKER
                                .write()
                                .record_node_handshake_success(&base_domain, ip, &colo);
                        }
                        let cur_gen = crate::network_profile::current_generation();
                        let mut bal = crate::balancer::BALANCER.write();
                        bal.record_probe_rtt(
                            cur_gen,
                            effective_dc,
                            is_media,
                            &base_domain,
                            dial_rtt_ms,
                        );
                        bal.update_domain_for_dc(
                            effective_dc,
                            is_media,
                            &base_domain,
                        );
                    }).is_some();
                    if accepted {
                        ldebug!("[{}] endpoint selected: {}", scope, winner_domain);
                        winning_res = Some((ws, winner_domain));
                    } else {
                        let _ = ws.close().await;
                    }
                }
            }
        }
    }

    // A winner (or caller cancellation) makes all remaining attempts obsolete.
    // Abort and await each handle within a bounded timeout so the number of active racer tasks
    // becomes 0 and all TCP/TLS/DNS resources are freed.
    for handle in &handles {
        handle.abort();
    }
    for handle in handles {
        let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
    }

    // Drain and gracefully close any runner-up connections that arrived in rx
    while let Ok((extra_ws, extra_dom, _)) = rx.try_recv() {
        ldebug!("[{}] closing runner-up connection to {}", scope, extra_dom);
        let _ = extra_ws.close().await;
    }

    if !crate::generation_guard::is_current(expected) {
        if let Some((ws, _)) = winning_res {
            let _ = ws.close().await;
        }
        return (None, false);
    }
    let was_unreachable = any_unreachable.load(Ordering::Acquire);
    (winning_res, was_unreachable)
}

// ---------------------------------------------------------------------------
// dispatch_mtproto_uplink — основной диспетчер MTProto сессий в WSS туннель
// ---------------------------------------------------------------------------

/// Основной диспетчер MTProto соединений в распределенный Anycast CDN / Cloudflare Worker WSS туннель.
///
/// Прямой TCP fallback на публичные IP дата-центров Telegram категорически заблокирован ТСПУ
/// на территории РФ, поэтому маршрутизация пакетов выполняется исключительно через защищенный
/// WebSocket (WSS) транспорт с пулом предварительно прогретых соединений (WsPool).
/// В случае недоступности WSS аплинка сессия прерывается для предотвращения раскрытия прямого TCP трафика.
pub async fn dispatch_mtproto_uplink(
    pool: &Arc<WsPool>,
    conn: TcpStream,
    relay_init: &[u8],
    label: String,
    dc: i32,
    is_media: bool,
    splitter: MsgSplitter,
    clt_dec: &TrackedStream,
    clt_enc: &TrackedStream,
    tg_enc: &TrackedStream,
    tg_dec: &TrackedStream,
    is_faketls: bool,
    initial_clt_data: Vec<u8>,
    cancel_token: CancellationToken,
) -> bool {
    let clt_dec = clt_dec.clone_state();
    let clt_enc = clt_enc.clone_state();
    let tg_enc = tg_enc.clone_state();
    let tg_dec = tg_dec.clone_state();

    let use_cf = CFPROXY_ENABLED.load(Ordering::Relaxed);

    if use_cf {
        let is_flowseal = CFPROXY.read().user_domain.trim().is_empty();
        if is_flowseal && is_media && crate::ws::is_tls_enabled() {
            if let Some((lane, chosen_domain)) =
                crate::cf_h2::try_open_media_lane(dc, ProtoScope::Mtproto, &cancel_token).await
            {
                STATS.connections_cfproxy.fetch_add(1, Ordering::Relaxed);
                ldebug!(
                    " DC{}{} connected via H2 /api: {}",
                    dc,
                    media_tag(is_media),
                    chosen_domain
                );
                crate::cf_h2::bridge_mtproto(
                    conn,
                    lane,
                    &chosen_domain,
                    dc,
                    splitter.proto_type(),
                    clt_dec,
                    clt_enc,
                    is_faketls,
                    initial_clt_data,
                    cancel_token,
                    &STATS,
                    pool.clone(),
                )
                .await;
                return true;
            }
        }

        if let Some((ws, chosen_domain, is_worker)) =
            cfproxy_acquire_ws(pool, dc, is_media, &cancel_token).await
        {
            STATS.connections_cfproxy.fetch_add(1, Ordering::Relaxed);
            ldebug!(
                " DC{}{} connected via {}: {}",
                dc,
                media_tag(is_media),
                if is_worker { "Worker WSS" } else { "CDN" },
                chosen_domain
            );

            if ws.send(relay_init).await.is_err() {
                let _ = ws.close().await;
                return false;
            }

            bridge_ws(
                conn,
                ws,
                label,
                dc,
                chosen_domain,
                crate::ws::default_ws_port(),
                is_media,
                splitter,
                clt_dec,
                clt_enc,
                tg_enc,
                tg_dec,
                is_faketls,
                initial_clt_data,
                cancel_token,
                pool.clone(),
                is_worker,
            )
            .await;
            return true;
        }
    }

    // Direct TCP Fallback категорически запрещен (заблокирован ТСПУ в РФ): сессия прерывается
    false
}

// ---------------------------------------------------------------------------
// Client connection handler
// ---------------------------------------------------------------------------

pub async fn handle_client(
    pool: Arc<WsPool>,
    mut conn: TcpStream,
    cancel_token: CancellationToken,
) {
    STATS.connections_total.fetch_add(1, Ordering::Relaxed);
    STATS.connections_active.fetch_add(1, Ordering::Relaxed);
    STATS.mtproto_connections_total.fetch_add(1, Ordering::Relaxed);
    STATS.mtproto_connections_active.fetch_add(1, Ordering::Relaxed);
    struct ActiveGuard;
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            STATS.dec_connections_active();
            STATS.dec_mtproto_connections_active();
        }
    }
    let _guard = ActiveGuard;

    let peer = conn
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let label = peer;

    set_client_sock_opts(&conn);

    if crate::cfproxy::is_uplink_temporarily_blocked() && !pool.has_any_ready() {
        tokio::select! {
            _ = cancel_token.cancelled() => return,
            _ = crate::config::NETWORK_ONLINE_NOTIFY.notified() => {}
            _ = tokio::time::sleep(Duration::from_millis(150)) => {}
        }
        if crate::cfproxy::is_uplink_temporarily_blocked() && !pool.has_any_ready() {
            return;
        }
    }

    let current_secret = PROXY_SECRET.read().clone();
    let raw_secret_bytes = hex::decode(&current_secret).unwrap_or_default();
    // Telegram Fake-TLS/DD secret derivation contract:
    // If secret starts with 0xee or 0xdd, Telegram hashes exactly 16 bytes starting at index 1: raw_secret_bytes[1..17].
    // If it's a standard 16-byte hex secret, Telegram hashes raw_secret_bytes[0..16].
    let secret_bytes: Vec<u8> = if raw_secret_bytes.len() >= 17 && (raw_secret_bytes[0] == 0xee || raw_secret_bytes[0] == 0xdd) {
        raw_secret_bytes[1..17].to_vec()
    } else if raw_secret_bytes.len() >= 16 {
        raw_secret_bytes[..16].to_vec()
    } else {
        raw_secret_bytes
    };
    if secret_bytes.len() != 16 {
        lwarn!("{}: MTProto secret is not configured; rejecting client", label);
        STATS.mtproto_errors.fetch_add(1, Ordering::Relaxed);
        return;
    }

    // 1. Read initial 5 bytes to detect FakeTLS vs plain MTProto
    let mut initial_5 = [0u8; 5];
    let init_res = tokio::select! {
        _ = cancel_token.cancelled() => return,
        res = tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut initial_5)) => res,
    };
    match init_res {
        Ok(Ok(_)) => {}
        _ => return,
    }

    let mut handshake = [0u8; 64];
    let mut initial_clt_data: Vec<u8> = Vec::new();
    let mut is_faketls = false;

    if crate::ws::is_tls_enabled() && crate::faketls::is_tls_handshake(&initial_5) {
        is_faketls = true;
        ldebug!(
            "{}: FakeTLS handshake detected (0x16 0x03 0x01/0x03)",
            label
        );
        if let Err(e) = tokio::time::timeout(
            Duration::from_secs(10),
            crate::faketls::handle_fake_tls_handshake(&mut conn, &initial_5, &secret_bytes),
        ).await.unwrap_or_else(|_| Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "FakeTLS handshake timeout"))) {
            ldebug!("{}: FakeTLS handshake failed: {}", label, e);
            STATS.connections_bad.fetch_add(1, Ordering::Relaxed);
            STATS.mtproto_errors.fetch_add(1, Ordering::Relaxed);
            return;
        }

        // Read client's first TLS ApplicationData record containing the 64-byte MTProto handshake
        let mut app_buf = Vec::new();
        while app_buf.len() < 64 {
            let record = match tokio::time::timeout(
                Duration::from_secs(10),
                crate::faketls::read_tls_app_data(&mut conn),
            )
            .await
            {
                Ok(Ok(d)) if !d.is_empty() => d,
                _ => {
                    STATS.connections_bad.fetch_add(1, Ordering::Relaxed);
                    STATS.mtproto_errors.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            };
            app_buf.extend_from_slice(&record);
        }

        handshake.copy_from_slice(&app_buf[..64]);
        if app_buf.len() > 64 {
            initial_clt_data = app_buf[64..].to_vec();
        }
    } else {
        handshake[..5].copy_from_slice(&initial_5);
        let rem_res = tokio::select! {
            _ = cancel_token.cancelled() => return,
            res = tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut handshake[5..64])) => res,
        };
        match rem_res {
            Ok(Ok(_)) => {}
            _ => return,
        }
    }

    if is_http_transport(&handshake) {
        STATS
            .connections_http_reject
            .fetch_add(1, Ordering::Relaxed);
        let _ = conn
            .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }

    let clt_dec_prekey = &handshake[8..40];
    let clt_dec_iv = &handshake[40..56];
    let mut hash_dec = Sha256::new();
    hash_dec.update(clt_dec_prekey);
    hash_dec.update(&secret_bytes);
    let mut clt_decryptor = new_aes_ctr(&hash_dec.finalize(), clt_dec_iv);

    let mut decrypted = handshake;
    clt_decryptor.xor(&mut decrypted);

    let proto_tag = &decrypted[56..60];
    let proto = LittleEndian::read_u32(proto_tag);
    if !valid_proto(proto) {
        STATS.connections_bad.fetch_add(1, Ordering::Relaxed);
        STATS.mtproto_errors.fetch_add(1, Ordering::Relaxed);
        return;
    }

    let dc_raw = LittleEndian::read_u16(&decrypted[60..62]) as i16;
    let mut dc = dc_raw as i32;
    if dc < 0 {
        dc = -dc;
    }
    let is_media = dc_raw < 0;

    let effective_dc = DC_OVERRIDES.get(&dc).copied().unwrap_or(dc);

    pool.record_demand(dc, is_media);

    let mut clt_enc_prekey_and_iv = [0u8; 48];
    for i in 0..48 {
        clt_enc_prekey_and_iv[i] = handshake[8 + 47 - i];
    }
    let mut hash_enc = Sha256::new();
    hash_enc.update(&clt_enc_prekey_and_iv[..32]);
    hash_enc.update(&secret_bytes);
    let clt_encryptor = new_aes_ctr(&hash_enc.finalize(), &clt_enc_prekey_and_iv[32..]);

    let mut relay_init = [0u8; 64];
    loop {
        rand::thread_rng().fill_bytes(&mut relay_init);
        if relay_init[0] == 0xEF {
            continue;
        }
        let s = &relay_init[..4];
        if s == b"HEAD"
            || s == b"POST"
            || s == b"GET "
            || s == [0xee, 0xee, 0xee, 0xee]
            || s == [0xdd, 0xdd, 0xdd, 0xdd]
        {
            continue;
        }
        if relay_init[0] == 0x16
            && relay_init[1] == 0x03
            && relay_init[2] == 0x01
            && relay_init[3] == 0x02
        {
            continue;
        }
        if relay_init[4] == 0 && relay_init[5] == 0 && relay_init[6] == 0 && relay_init[7] == 0 {
            continue;
        }
        break;
    }

    let mut tg_dec_prekey_and_iv = [0u8; 48];
    for i in 0..48 {
        tg_dec_prekey_and_iv[i] = relay_init[8 + 47 - i];
    }

    let mut tg_encryptor = new_aes_ctr(&relay_init[8..40], &relay_init[40..56]);
    let tg_decryptor = new_aes_ctr(&tg_dec_prekey_and_iv[..32], &tg_dec_prekey_and_iv[32..]);

    let mut dc_bytes = [0u8; 2];
    let dc_idx = if is_media { -effective_dc } else { effective_dc };
    LittleEndian::write_u16(&mut dc_bytes, (dc_idx as i16) as u16);

    let mut tail_plain = [0u8; 8];
    tail_plain[0..4].copy_from_slice(proto_tag);
    tail_plain[4..6].copy_from_slice(&dc_bytes);
    rand::thread_rng().fill_bytes(&mut tail_plain[6..8]);

    let mut encrypted_full = relay_init;
    tg_encryptor.xor(&mut encrypted_full);

    let mut keystream_tail = [0u8; 8];
    for i in 0..8 {
        keystream_tail[i] = encrypted_full[56 + i] ^ relay_init[56 + i];
        relay_init[56 + i] = tail_plain[i] ^ keystream_tail[i];
    }

    let splitter = MsgSplitter::new(proto);

    // MTProto маршрутизируется исключительно через распределенные узлы Flowseal Anycast CDN
    // с предварительно прогретым пулом сокетов WsPool (0 ms захват).
    // Прямой Fallback на IP Telegram (149.154.175.50) категорически исключен из-за блокировки ТСПУ в РФ.
    dispatch_mtproto_uplink(
        &pool,
        conn,
        &relay_init,
        label,
        dc,
        is_media,
        splitter,
        &clt_decryptor,
        &clt_encryptor,
        &tg_encryptor,
        &tg_decryptor,
        is_faketls,
        initial_clt_data,
        cancel_token,
    )
    .await;
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

pub async fn run_proxy(
    pool: Arc<WsPool>,
    host: String,
    port: u16,
    dc_opt_map: HashMap<i32, String>,
    cancel_root: CancellationToken,
    cancel_sessions: Arc<parking_lot::RwLock<CancellationToken>>,
    listener: TcpListener,
) -> std::io::Result<()> {
    {
        let mut m = DC_OPT.write();
        *m = dc_opt_map.clone();
    }

    start_cfproxy_refresh();

    pool.start_housekeeper();
    {
        let p = pool.clone();
        let map = dc_opt_map.clone();
        tokio::spawn(async move {
            p.warmup(&map).await;
        });
    }

    linfo!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    linfo!("  TG WS Proxy started");
    linfo!("  Address: {}:{}", host, port);

    if LOG_VERBOSE.load(Ordering::Relaxed) {
        let cancel_stats = cancel_root.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.tick().await;
            loop {
                let wake_notified = crate::config::SCREEN_WAKE_NOTIFY.notified();
                if !crate::config::is_screen_on() {
                    tokio::select! {
                        _ = cancel_stats.cancelled() => return,
                        _ = wake_notified => {
                            interval.reset();
                            continue;
                        }
                    }
                }
                tokio::select! {
                    _ = cancel_stats.cancelled() => return,
                    _ = interval.tick() => {
                        if LOG_VERBOSE.load(Ordering::Relaxed) && crate::config::is_screen_on() {
                            linfo!(" {}", STATS.summary_ru());
                        }
                    }
                }
            }
        });
    }

    crate::platform::run_accept_loop(
        listener,
        cancel_root.clone(),
        crate::platform::DEFAULT_MAX_INCOMING_SESSIONS,
        "MTProto",
        |conn| {
            let p = pool.clone();
            let cancel = cancel_sessions.read().child_token();
            async move {
                handle_client(p, conn, cancel).await;
            }
        },
    )
    .await;

    cancel_root.cancel();
    pool.close_all().await;
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn test_mtproto_media_dc_negation() {
        let dc = 2;
        let is_media = true;
        let effective_dc = DC_OVERRIDES.get(&dc).copied().unwrap_or(dc);
        let dc_idx = if is_media { -effective_dc } else { effective_dc };
        let mut dc_bytes = [0u8; 2];
        LittleEndian::write_u16(&mut dc_bytes, (dc_idx as i16) as u16);
        let decoded = LittleEndian::read_u16(&dc_bytes) as i16;
        assert_eq!(decoded, -2);
        assert!(decoded < 0);

        let is_chat = false;
        let dc_idx_chat = if is_chat { -effective_dc } else { effective_dc };
        LittleEndian::write_u16(&mut dc_bytes, (dc_idx_chat as i16) as u16);
        let decoded_chat = LittleEndian::read_u16(&dc_bytes) as i16;
        assert_eq!(decoded_chat, 2);
        assert!(decoded_chat > 0);
    }


    #[tokio::test]
    async fn test_ws_pool_demand_driven_sizing() {
        let cancel = CancellationToken::new();
        let pool = Arc::new(WsPool::new(cancel));

        let slot_dc2_chat = DcSlot { dc: 2, is_media: 0 };
        let slot_dc4_chat = DcSlot { dc: 4, is_media: 0 };
        let slot_dc2_media = DcSlot { dc: 2, is_media: 1 };
        let slot_dc4_media = DcSlot { dc: 4, is_media: 1 };

        // 1. Mobile profile: DC2 chat and media have baseline target 1 for 0 ms pre-warm, DC4 slots are 0 without demand
        let _mobile_guard = crate::config::MobileNetworkTestGuard::set(true);
        assert_eq!(pool.target_size(slot_dc2_chat), 1);
        assert_eq!(pool.target_size(slot_dc4_chat), 0);
        assert_eq!(pool.target_size(slot_dc2_media), 1);
        assert_eq!(pool.target_size(slot_dc4_media), 0);

        // 2. Client demands DC4 chat -> target size becomes 1 (standby)
        pool.record_demand(4, false);
        assert_eq!(pool.target_size(slot_dc4_chat), 1);

        // 3. Client demands DC2 media -> target size becomes 1
        pool.record_demand(2, true);
        assert_eq!(pool.target_size(slot_dc2_media), 1);

        // 4. Wi-Fi profile: baseline 2 for DC2 chat (configured.min(2).max(1)), expands with useful RX
        MOBILE_NETWORK.store(false, Ordering::SeqCst);
        MTPROTO_STANDBY_PER_ACTIVE_SLOT_REQUESTED.store(4, Ordering::Relaxed);
        assert_eq!(pool.target_size(slot_dc2_chat), 2); // Baseline 2 on Wi-Fi until sustained useful RX

        pool.record_demand(2, false);
        pool.record_useful_rx(2, false);
        pool.record_useful_rx(2, false);
        assert_eq!(pool.target_size(slot_dc2_chat), 4); // Expands to 4 after sustained useful traffic
    }

    #[tokio::test]
    async fn test_mtproto_race_child_cancellation_structure() {
        let parent_cancel = CancellationToken::new();
        let child_cancel = parent_cancel.child_token();

        let active_tasks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handles = Vec::new();

        for i in 0..4 {
            let cancel = child_cancel.clone();
            let active = active_tasks.clone();
            handles.push(tokio::spawn(async move {
                active.fetch_add(1, Ordering::SeqCst);
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        active.fetch_sub(1, Ordering::SeqCst);
                    }
                    _ = tokio::time::sleep(Duration::from_millis(500 * (i + 1))) => {
                        active.fetch_sub(1, Ordering::SeqCst);
                    }
                }
            }));
        }

        // Initially all 4 tasks are active
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(active_tasks.load(Ordering::SeqCst), 4);

        // Cancel child token (as happens when a winner is chosen)
        child_cancel.cancel();

        for handle in handles {
            let _ = tokio::time::timeout(Duration::from_millis(200), handle).await;
        }

        // Active racer tasks must become 0 within bounded time
        assert_eq!(active_tasks.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_is_pool_entry_usable_cellular_and_wifi() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect_fut = tokio::net::TcpStream::connect(addr);
        let accept_fut = listener.accept();
        let (client, server_res) = tokio::join!(connect_fut, accept_fut);
        let client = client.unwrap();
        let (server, _) = server_res.unwrap();
        drop(server);

        let raw_ws = Arc::new(RawWebSocket::from_plain_stream_for_heartbeat_test(client));
        let now = 1000i64;

        let max_age = WS_POOL_REUSE_MAX_AGE as i64;
        let entry_fresh = PoolEntry {
            ws: raw_ws.clone(),
            domain: "test.worker.dev".to_string(),
            created: now - 10,
        };

        let entry_boundary = PoolEntry {
            ws: raw_ws.clone(),
            domain: "test.worker.dev".to_string(),
            created: now - max_age,
        };

        let entry_stale = PoolEntry {
            ws: raw_ws.clone(),
            domain: "test.worker.dev".to_string(),
            created: now - (max_age + 1),
        };

        // 1. Mobile profile uses WS_POOL_REUSE_MAX_AGE
        let _mobile_guard = crate::config::MobileNetworkTestGuard::set(true);
        assert!(is_pool_entry_usable(&entry_fresh, now));
        assert!(is_pool_entry_usable(&entry_boundary, now));
        assert!(!is_pool_entry_usable(&entry_stale, now));

        // 2. Wi-Fi profile uses WS_POOL_REUSE_MAX_AGE
        MOBILE_NETWORK.store(false, Ordering::SeqCst);
        assert!(is_pool_entry_usable(&entry_fresh, now));
        assert!(is_pool_entry_usable(&entry_boundary, now));
        assert!(!is_pool_entry_usable(&entry_stale, now));

        // 3. Closed socket is never usable
        raw_ws.closed.store(true, Ordering::Relaxed);
        assert!(!is_pool_entry_usable(&entry_fresh, now));
    }

    #[tokio::test]
    async fn test_ws_pool_nonblocking_sharded_slots_and_in_flight() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect_fut = tokio::net::TcpStream::connect(addr);
        let accept_fut = listener.accept();
        let (client, server_res) = tokio::join!(connect_fut, accept_fut);
        let client = client.unwrap();
        let (server, _) = server_res.unwrap();
        drop(server);

        let raw_ws = Arc::new(RawWebSocket::from_plain_stream_for_heartbeat_test(client));
        let state = SlotState::new();
        assert_eq!(state.ready_count(), 0);
        assert_eq!(state.in_flight_count(), 0);

        // 1. in_flight increment and saturating decrement
        state.in_flight.fetch_add(2, Ordering::Relaxed);
        assert_eq!(state.in_flight_count(), 2);
        state.dec_in_flight(1);
        assert_eq!(state.in_flight_count(), 1);
        state.dec_in_flight(5); // underflow guard saturating_sub
        assert_eq!(state.in_flight_count(), 0);

        // 2. push_if_below and instant non-blocking try_pop_fresh (< 1 us)
        let entry = PoolEntry {
            ws: raw_ws.clone(),
            domain: "my-worker.example.com".to_string(),
            created: now_unix(),
        };
        assert!(state.push_if_below(entry, 2).is_ok());
        assert_eq!(state.ready_count(), 1);

        let start = Instant::now();
        let popped = state.try_pop_fresh(Duration::from_secs(30));
        let elapsed = start.elapsed();
        assert!(popped.is_some());
        assert!(elapsed < Duration::from_millis(50));
        assert_eq!(state.ready_count(), 0);

        // 3. Sharded WsPool slot retrieval under concurrent read locks
        let cancel = CancellationToken::new();
        let pool = Arc::new(WsPool::new(cancel));
        let slot1 = DcSlot { dc: 2, is_media: 0 };
        let slot2 = DcSlot { dc: 4, is_media: 1 };
        let s1 = pool.get_slot_sync(slot1);
        let s2 = pool.get_slot_sync(slot2);
        assert!(!Arc::ptr_eq(&s1, &s2));
        assert!(Arc::ptr_eq(&s1, &pool.get_slot_sync(slot1)));

        // 4. Reset and drain
        s1.in_flight.store(3, Ordering::Relaxed);
        let drained = s1.drain_all();
        assert_eq!(drained.len(), 0);
        assert_eq!(s1.in_flight_count(), 0);
    }
}
