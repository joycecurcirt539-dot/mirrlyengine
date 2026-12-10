use std::cell::Cell;
use std::ffi::CString;
use std::future::Future;
use std::net::SocketAddr;
use std::os::raw::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use parking_lot::RwLock;
use tokio_util::sync::CancellationToken;

/// Log severity levels passed to [`SetLogCallback`](crate::SetLogCallback).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info = 0,
    Warn = 1,
    Error = 2,
    Debug = 3,
}

pub type LogCallbackFn =
    unsafe extern "C" fn(level: c_int, message: *const c_char, user_data: *mut c_void);

static LOG_CALLBACK: RwLock<Option<(LogCallbackFn, usize)>> = RwLock::new(None);
static IN_FLIGHT_CALLBACKS: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static IN_LOG_CALLBACK: Cell<bool> = const { Cell::new(false) };
}

struct CallbackReentrancyGuard;
impl Drop for CallbackReentrancyGuard {
    fn drop(&mut self) {
        IN_FLIGHT_CALLBACKS.fetch_sub(1, Ordering::AcqRel);
        IN_LOG_CALLBACK.with(|flag| flag.set(false));
    }
}

/// Registers or clears the C-FFI log sink callback.
///
/// Passing `None` restores default stderr/OS logging without forwarding to a host callback.
/// Waits for any in-flight invocations on other threads to finish before returning so callers
/// can safely release `user_data` right after unregistering.
pub fn set_log_callback(callback: Option<LogCallbackFn>, user_data: *mut c_void) {
    let entry = callback.map(|cb| (cb, user_data as usize));
    {
        *LOG_CALLBACK.write() = entry;
    }
    if !IN_LOG_CALLBACK.with(|flag| flag.get()) {
        while IN_FLIGHT_CALLBACKS.load(Ordering::Acquire) > 0 {
            std::thread::yield_now();
        }
    }
}

#[cfg(target_os = "android")]
fn android_log_line(level: LogLevel, line: &str) {
    unsafe extern "C" {
        fn __android_log_print(prio: i32, tag: *const i8, fmt: *const i8, ...) -> i32;
    }
    const TAG: &[u8] = b"MirrlyEngine\0";
    const FMT: &[u8] = b"%s\0";
    let prio = match level {
        LogLevel::Debug => 3, // ANDROID_LOG_DEBUG
        LogLevel::Info => 4,  // ANDROID_LOG_INFO
        LogLevel::Warn => 5,  // ANDROID_LOG_WARN
        LogLevel::Error => 6, // ANDROID_LOG_ERROR
    };
    let c_msg = if line.as_bytes().contains(&0) {
        CString::new(line.replace('\0', " "))
    } else {
        CString::new(line)
    };
    if let Ok(msg) = c_msg {
        unsafe {
            __android_log_print(
                prio,
                TAG.as_ptr() as *const i8,
                FMT.as_ptr() as *const i8,
                msg.as_ptr() as *const i8,
            );
        }
    }
}

#[cfg(not(target_os = "android"))]
#[inline]
fn android_log_line(_level: LogLevel, _line: &str) {}

/// Emits a formatted engine log line to `stderr` (non-Android), Android logcat (on Android),
/// and any registered C-FFI host callback without holding locks across the call.
pub fn emit_log(level: LogLevel, line: &str) {
    #[cfg(not(target_os = "android"))]
    eprintln!("{}", line);
    android_log_line(level, line);

    let callback_target = {
        let guard = LOG_CALLBACK.read();
        if let Some((cb, user_data_addr)) = *guard {
            let already_inside = IN_LOG_CALLBACK.with(|flag| {
                if flag.get() {
                    true
                } else {
                    flag.set(true);
                    false
                }
            });
            if already_inside {
                None
            } else {
                IN_FLIGHT_CALLBACKS.fetch_add(1, Ordering::AcqRel);
                Some((cb, user_data_addr))
            }
        } else {
            None
        }
    };
    if let Some((cb, user_data_addr)) = callback_target {
        let _guard = CallbackReentrancyGuard;
        let c_msg = if line.as_bytes().contains(&0) {
            CString::new(line.replace('\0', " "))
        } else {
            CString::new(line)
        };
        if let Ok(c_line) = c_msg {
            unsafe {
                cb(level as c_int, c_line.as_ptr(), user_data_addr as *mut c_void);
            }
        }
    }
}

/// Applies platform-specific socket protections (such as `SO_NOSIGPIPE` on Darwin).
///
/// Embedded `cdylib`/`staticlib` builds on macOS and iOS do not inherit Rust's
/// binary `SIGPIPE` ignore handler, so every TCP socket must opt out of `SIGPIPE`.
#[inline]
pub(crate) fn configure_socket_platform(socket: &socket2::Socket) {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let _ = socket.set_nosigpipe(true);
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        let _ = socket;
    }
}

/// Clamps TCP MSS to 1240 bytes (or explicit Auto-Pilot `TCP_MSS_BYTES`) on Unix/Android targets.
/// Desktop broadband links remain unclamped unless explicitly requested via `set_tcp_mss_bytes`.
#[inline]
pub(crate) fn apply_mobile_mss_clamp(socket: &socket2::Socket) {
    #[cfg(all(unix, not(target_os = "redox")))]
    {
        use std::sync::atomic::Ordering;
        let mss = crate::config::get_tcp_mss_bytes();
        if mss > 0 {
            let _ = socket.set_mss(mss as u32);
        } else if mss == 0 && crate::config::MOBILE_NETWORK.load(Ordering::Relaxed) {
            let _ = socket.set_mss(1240);
        }
    }
    #[cfg(not(all(unix, not(target_os = "redox"))))]
    {
        let _ = socket;
    }
}

/// Binds a local proxy TCP listener with platform-correct reuse semantics:
/// - Unix (`Linux`, `macOS`, `iOS`, `Android`): enables `SO_REUSEADDR` for fast restarts
///   across `TIME_WAIT`, without `SO_REUSEPORT` so duplicate listeners fail with `AddrInUse`.
/// - Windows: keeps `SO_REUSEADDR` disabled so Winsock returns `WSAEADDRINUSE` instead of
///   silently binding over another active listener.
pub(crate) fn bind_local_tcp(addr: &str) -> std::io::Result<(tokio::net::TcpListener, u16)> {
    let sock_addr: SocketAddr = addr
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let domain = if sock_addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let socket =
        socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    configure_socket_platform(&socket);

    #[cfg(unix)]
    {
        let _ = socket.set_reuse_address(true);
    }
    #[cfg(windows)]
    {
        let _ = socket.set_reuse_address(false);
    }

    socket.set_nonblocking(true)?;
    socket.bind(&sock_addr.into())?;
    socket.listen(1024)?;
    let std_listener: std::net::TcpListener = socket.into();
    let listener = tokio::net::TcpListener::from_std(std_listener)?;
    let bound_port = listener.local_addr()?.port();
    Ok((listener, bound_port))
}

/// Returns the default `NetworkProfile.transport` for the host OS.
pub(crate) fn default_transport() -> &'static str {
    #[cfg(target_os = "android")]
    {
        "CELLULAR"
    }
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    {
        "ETHERNET"
    }
    #[cfg(not(any(
        target_os = "android",
        target_os = "windows",
        target_os = "linux",
        target_os = "macos"
    )))]
    {
        "OTHER"
    }
}

/// Returns the default `NetworkProfile.ip_family_preference` for the host OS.
///
/// All platforms default to `DUAL_STACK` (supporting IPv6-only/NAT64 networks
/// while still prioritizing IPv4/Happy Eyeballs via `interleave_dual_stack_ips`).
pub(crate) fn default_ip_family_preference() -> &'static str {
    "DUAL_STACK"
}

/// Returns the default `(min_threads, max_threads)` bounds for the Tokio runtime.
///
/// Mobile SoCs (Android big.LITTLE / iOS) cap worker threads to `2..4` to avoid
/// waking high-power Prime cores and unnecessary cross-cluster task migrations,
/// while easily sustaining multi-hundred-Mbps L4/WSS throughput.
pub(crate) fn default_runtime_thread_bounds() -> (usize, usize) {
    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        (2, 4)
    }
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        (4, 8)
    }
}

pub(crate) const DEFAULT_MAX_INCOMING_SESSIONS: usize = 512;
const ACCEPT_ERR_BACKOFF_INITIAL: Duration = Duration::from_millis(5);
const ACCEPT_ERR_BACKOFF_MAX: Duration = Duration::from_millis(250);

#[inline]
pub(crate) fn next_accept_backoff(current: Duration) -> Duration {
    current.saturating_mul(2).clamp(ACCEPT_ERR_BACKOFF_INITIAL, ACCEPT_ERR_BACKOFF_MAX)
}

/// Shared bounded TCP accept loop for local MTProto and SOCKS5 listeners.
///
/// Caps concurrent session tasks at `max_sessions` (disabling `accept` polling until an
/// active session finishes) and applies bounded exponential backoff on `accept()` errors
/// so transient resource exhaustion (`EMFILE`/`ENFILE`) cannot spin CPU at 100%.
pub(crate) async fn run_accept_loop<F, Fut>(
    listener: tokio::net::TcpListener,
    cancel_root: CancellationToken,
    max_sessions: usize,
    label: &str,
    mut on_accept: F,
) where
    F: FnMut(tokio::net::TcpStream) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let max_sessions = max_sessions.max(1);
    let mut sessions = tokio::task::JoinSet::new();
    let mut accept_backoff = ACCEPT_ERR_BACKOFF_INITIAL;
    let mut accept_err_count: u64 = 0;

    loop {
        tokio::select! {
            _ = cancel_root.cancelled() => {
                break;
            }
            _ = sessions.join_next(), if !sessions.is_empty() => {
                while sessions.try_join_next().is_some() {}
            }
            accept = listener.accept(), if sessions.len() < max_sessions => {
                match accept {
                    Ok((conn, _)) => {
                        accept_backoff = ACCEPT_ERR_BACKOFF_INITIAL;
                        accept_err_count = 0;
                        sessions.spawn(on_accept(conn));
                    }
                    Err(err) => {
                        accept_err_count = accept_err_count.saturating_add(1);
                        let delay = accept_backoff;
                        accept_backoff = next_accept_backoff(accept_backoff);
                        if accept_err_count == 1 || accept_err_count.is_power_of_two() {
                            crate::lwarn!(
                                "{} listener accept error (count={}, backoff_ms={}): {}",
                                label,
                                accept_err_count,
                                delay.as_millis(),
                                err
                            );
                        }
                        tokio::select! {
                            _ = cancel_root.cancelled() => break,
                            _ = sessions.join_next(), if !sessions.is_empty() => {
                                while sessions.try_join_next().is_some() {}
                            }
                            _ = tokio::time::sleep(delay) => {}
                        }
                    }
                }
            }
        }
    }

    drop(listener);
    if tokio::time::timeout(Duration::from_secs(2), async {
        while sessions.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        crate::lwarn!(
            "{} shutdown: aborting sessions that did not drain in time",
            label
        );
        sessions.abort_all();
        while sessions.join_next().await.is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use tokio::io::AsyncReadExt;

    #[test]
    fn accept_backoff_grows_and_caps() {
        let mut d = ACCEPT_ERR_BACKOFF_INITIAL;
        assert_eq!(d, Duration::from_millis(5));
        d = next_accept_backoff(d);
        assert_eq!(d, Duration::from_millis(10));
        for _ in 0..10 {
            d = next_accept_backoff(d);
        }
        assert_eq!(d, ACCEPT_ERR_BACKOFF_MAX);
    }

    #[tokio::test]
    async fn accept_loop_caps_concurrent_sessions_and_drains_queued() {
        let (listener, port) = bind_local_tcp("127.0.0.1:0").unwrap();
        let addr = format!("127.0.0.1:{}", port);
        let cancel = CancellationToken::new();
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Notify::new());

        let loop_cancel = cancel.clone();
        let loop_active = active.clone();
        let loop_peak = peak.clone();
        let loop_completed = completed.clone();
        let loop_release = release.clone();

        let server = tokio::spawn(async move {
            run_accept_loop(listener, loop_cancel, 2, "Test", move |_conn| {
                let active = loop_active.clone();
                let peak = loop_peak.clone();
                let completed = loop_completed.clone();
                let release = loop_release.clone();
                async move {
                    let now_active = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now_active, Ordering::SeqCst);
                    release.notified().await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    completed.fetch_add(1, Ordering::SeqCst);
                }
            })
            .await;
        });

        let mut c1 = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let _c2 = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let _c3 = tokio::net::TcpStream::connect(&addr).await.unwrap();

        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(active.load(Ordering::SeqCst), 2);
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        assert_eq!(completed.load(Ordering::SeqCst), 0);

        // Release active sessions one by one so queued c3 enters and finishes.
        release.notify_waiters();
        tokio::time::sleep(Duration::from_millis(40)).await;
        release.notify_waiters();
        tokio::time::sleep(Duration::from_millis(40)).await;

        assert_eq!(peak.load(Ordering::SeqCst), 2);
        assert_eq!(completed.load(Ordering::SeqCst), 3);

        let mut buf = [0u8; 1];
        let _ = tokio::time::timeout(Duration::from_millis(50), c1.read(&mut buf)).await;
        drop((c1, _c2, _c3));
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
    }
}
