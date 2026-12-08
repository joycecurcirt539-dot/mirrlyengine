//! Bridge policy: graceful stream EOF drains the opposite direction. Explicit stop,
//! I/O error or deadline is an abort (an unwritable peer cannot be drained reliably).
//! Framed reads are retained across idle checks; cancellation always ends the stream.
use std::{
    future::Future,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// Cancel/timeout is terminal: callers must drop the transport, never restart a
/// partially completed framed write or read on the same connection.
pub async fn bounded_io<F: Future>(
    future: F,
    cancel: &CancellationToken,
    timeout: Duration,
) -> std::io::Result<F::Output> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(std::io::ErrorKind::Interrupted.into()),
        result = tokio::time::timeout(timeout, future) => result.map_err(|_| std::io::ErrorKind::TimedOut.into()),
    }
}

#[derive(Clone)]
pub struct BridgeActivity {
    inner: Arc<BridgeActivityInner>,
}

struct BridgeActivityInner {
    anchor: tokio::time::Instant,
    last_data_ms: AtomicU64,
    last_transport_ms: AtomicU64,
    half_closed: AtomicBool,
    state_notify: Notify,
    closed_token: Option<CancellationToken>,
    polled_checker: Option<Arc<dyn Fn() -> (Duration, bool) + Send + Sync>>,
}

impl Default for BridgeActivity {
    fn default() -> Self {
        Self::new()
    }
}

impl BridgeActivity {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(BridgeActivityInner {
                anchor: tokio::time::Instant::now(),
                last_data_ms: AtomicU64::new(0),
                last_transport_ms: AtomicU64::new(0),
                half_closed: AtomicBool::new(false),
                state_notify: Notify::new(),
                closed_token: None,
                polled_checker: None,
            }),
        }
    }

    pub fn with_transport_health<F>(checker: F) -> Self
    where
        F: Fn() -> (Duration, bool) + Send + Sync + 'static,
    {
        Self {
            inner: Arc::new(BridgeActivityInner {
                anchor: tokio::time::Instant::now(),
                last_data_ms: AtomicU64::new(0),
                last_transport_ms: AtomicU64::new(0),
                half_closed: AtomicBool::new(false),
                state_notify: Notify::new(),
                closed_token: None,
                polled_checker: Some(Arc::new(checker)),
            }),
        }
    }

    pub fn with_ws(ws: Arc<crate::ws::RawWebSocket>) -> Self {
        Self {
            inner: Arc::new(BridgeActivityInner {
                anchor: tokio::time::Instant::now(),
                last_data_ms: AtomicU64::new(0),
                last_transport_ms: AtomicU64::new(0),
                half_closed: AtomicBool::new(false),
                state_notify: Notify::new(),
                closed_token: Some(ws.closed_token()),
                polled_checker: None,
            }),
        }
    }

    #[inline]
    fn now_offset_ms(&self) -> u64 {
        tokio::time::Instant::now()
            .saturating_duration_since(self.inner.anchor)
            .as_millis() as u64
    }

    #[inline]
    pub fn touch(&self) {
        let now_ms = self.now_offset_ms();
        self.inner.last_data_ms.store(now_ms, Ordering::Relaxed);
        self.inner.last_transport_ms.store(now_ms, Ordering::Relaxed);
    }

    /// WS cannot carry a TCP FIN. Drain responses until peer close or data-idle timeout.
    /// Pongs do not keep a half-closed application session alive indefinitely.
    pub fn upload_eof(&self) {
        let now_ms = self.now_offset_ms();
        self.inner.last_data_ms.store(now_ms, Ordering::Relaxed);
        if !self.inner.half_closed.swap(true, Ordering::AcqRel) {
            self.inner.state_notify.notify_waiters();
        }
    }

    /// Creates a reusable session-scoped waiter that keeps one pinned `Sleep` timer
    /// across all reads/writes instead of inserting/removing a timer-wheel node per packet.
    pub fn waiter(&self) -> BridgeWaiter<'_> {
        let is_half_closed = self.inner.half_closed.load(Ordering::Acquire);
        let last_ms = self.inner.last_data_ms.load(Ordering::Relaxed);
        let timeout_dur = if is_half_closed {
            Duration::from_secs(300)
        } else {
            crate::config::profile_aware_absolute_idle_timeout()
        };
        let deadline = self.inner.anchor + Duration::from_millis(last_ms) + timeout_dur;
        BridgeWaiter {
            activity: self,
            sleep: Box::pin(tokio::time::sleep_until(deadline)),
            armed_deadline: deadline,
            armed_half_closed: is_half_closed,
        }
    }

    pub async fn wait<F: Future>(
        &self,
        future: F,
        cancel: &CancellationToken,
    ) -> std::io::Result<F::Output> {
        tokio::pin!(future);

        // Event-driven zero-polling fast path for all production bridges (`with_ws` and `new`).
        // Eliminates 1 Hz CPU epoll wakeups across idle persistent connections.
        if self.inner.polled_checker.is_none() {
            loop {
                if cancel.is_cancelled() {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                if let Some(ref closed_tok) = self.inner.closed_token {
                    if closed_tok.is_cancelled() {
                        return Err(std::io::ErrorKind::ConnectionReset.into());
                    }
                }

                let is_half_closed = self.inner.half_closed.load(Ordering::Acquire);
                let last_ms = self.inner.last_data_ms.load(Ordering::Relaxed);
                let timeout_dur = if is_half_closed {
                    // 5 minutes: enough for Telegram to process and acknowledge
                    // large video or photo uploads before sending the media_id back.
                    Duration::from_secs(300)
                } else {
                    crate::config::profile_aware_absolute_idle_timeout()
                };
                let deadline = self.inner.anchor + Duration::from_millis(last_ms) + timeout_dur;
                if tokio::time::Instant::now() >= deadline {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }

                // Register notification interest before re-checking `half_closed` to avoid a race.
                let notified = self.inner.state_notify.notified();
                if !is_half_closed && self.inner.half_closed.load(Ordering::Acquire) {
                    continue;
                }

                match &self.inner.closed_token {
                    Some(closed_tok) => {
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return Err(std::io::ErrorKind::Interrupted.into()),
                            _ = closed_tok.cancelled() => return Err(std::io::ErrorKind::ConnectionReset.into()),
                            result = &mut future => return Ok(result),
                            _ = notified => continue,
                            _ = tokio::time::sleep_until(deadline) => {
                                let refreshed_ms = self.inner.last_data_ms.load(Ordering::Relaxed);
                                let refreshed_timeout = if self.inner.half_closed.load(Ordering::Acquire) {
                                    Duration::from_secs(300)
                                } else {
                                    crate::config::profile_aware_absolute_idle_timeout()
                                };
                                let refreshed_deadline = self.inner.anchor + Duration::from_millis(refreshed_ms) + refreshed_timeout;
                                if tokio::time::Instant::now() >= refreshed_deadline {
                                    return Err(std::io::ErrorKind::TimedOut.into());
                                }
                            }
                        }
                    }
                    None => {
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return Err(std::io::ErrorKind::Interrupted.into()),
                            result = &mut future => return Ok(result),
                            _ = notified => continue,
                            _ = tokio::time::sleep_until(deadline) => {
                                let refreshed_ms = self.inner.last_data_ms.load(Ordering::Relaxed);
                                let refreshed_timeout = if self.inner.half_closed.load(Ordering::Acquire) {
                                    Duration::from_secs(300)
                                } else {
                                    crate::config::profile_aware_absolute_idle_timeout()
                                };
                                let refreshed_deadline = self.inner.anchor + Duration::from_millis(refreshed_ms) + refreshed_timeout;
                                if tokio::time::Instant::now() >= refreshed_deadline {
                                    return Err(std::io::ErrorKind::TimedOut.into());
                                }
                            }
                        }
                    }
                }
            }
        }

        // Fallback path exclusively for custom closure-based unit test harnesses (`with_transport_health`).
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(std::io::ErrorKind::Interrupted.into()),
                result = &mut future => return Ok(result),
                _ = tick.tick() => {
                    let now_ms = self.now_offset_ms();
                    let last_data_elapsed = Duration::from_millis(
                        now_ms.saturating_sub(self.inner.last_data_ms.load(Ordering::Relaxed)),
                    );
                    let outcome = if self.inner.half_closed.load(Ordering::Acquire) {
                        if last_data_elapsed >= Duration::from_secs(300) {
                            Some(std::io::ErrorKind::TimedOut)
                        } else {
                            None
                        }
                    } else if let Some(ref checker) = self.inner.polled_checker {
                        let (_, closed) = checker();
                        if closed {
                            Some(std::io::ErrorKind::ConnectionReset)
                        } else if last_data_elapsed >= crate::config::profile_aware_absolute_idle_timeout() {
                            Some(std::io::ErrorKind::TimedOut)
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    if let Some(err_kind) = outcome {
                        return Err(err_kind.into());
                    }
                }
            }
        }
    }
}

pub struct BridgeWaiter<'a> {
    activity: &'a BridgeActivity,
    sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
    armed_deadline: tokio::time::Instant,
    armed_half_closed: bool,
}

impl<'a> BridgeWaiter<'a> {
    pub async fn wait<F: Future>(
        &mut self,
        future: F,
        cancel: &CancellationToken,
    ) -> std::io::Result<F::Output> {
        if self.activity.inner.polled_checker.is_some() {
            return self.activity.wait(future, cancel).await;
        }
        tokio::pin!(future);
        loop {
            if cancel.is_cancelled() {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            if let Some(ref closed_tok) = self.activity.inner.closed_token {
                if closed_tok.is_cancelled() {
                    return Err(std::io::ErrorKind::ConnectionReset.into());
                }
            }

            let is_half_closed = self.activity.inner.half_closed.load(Ordering::Acquire);
            if is_half_closed != self.armed_half_closed
                || tokio::time::Instant::now() >= self.armed_deadline
            {
                let last_ms = self.activity.inner.last_data_ms.load(Ordering::Relaxed);
                let timeout_dur = if is_half_closed {
                    Duration::from_secs(300)
                } else {
                    crate::config::profile_aware_absolute_idle_timeout()
                };
                let deadline =
                    self.activity.inner.anchor + Duration::from_millis(last_ms) + timeout_dur;
                if tokio::time::Instant::now() >= deadline {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                self.armed_half_closed = is_half_closed;
                self.armed_deadline = deadline;
                self.sleep.as_mut().reset(deadline);
            }

            let notified = self.activity.inner.state_notify.notified();
            if !is_half_closed && self.activity.inner.half_closed.load(Ordering::Acquire) {
                continue;
            }

            match &self.activity.inner.closed_token {
                Some(closed_tok) => {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Err(std::io::ErrorKind::Interrupted.into()),
                        _ = closed_tok.cancelled() => return Err(std::io::ErrorKind::ConnectionReset.into()),
                        result = &mut future => return Ok(result),
                        _ = notified => continue,
                        _ = &mut self.sleep => {}
                    }
                }
                None => {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Err(std::io::ErrorKind::Interrupted.into()),
                        result = &mut future => return Ok(result),
                        _ = notified => continue,
                        _ = &mut self.sleep => {}
                    }
                }
            }
        }
    }
}
