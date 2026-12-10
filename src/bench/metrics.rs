use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LatencySummary {
    pub count: u64,
    pub min_ms: f64,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub p999_ms: f64,
    pub max_ms: f64,
}

/// Bounded reservoir-sampling latency recorder with exact min/max/mean and quantile estimates.
pub struct LatencyRecorder {
    cap: usize,
    samples_ns: Vec<u64>,
    seen: u64,
    sum_ns: u128,
    min_ns: u64,
    max_ns: u64,
    rng_state: u64,
}

impl LatencyRecorder {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(64);
        Self {
            cap,
            samples_ns: Vec::with_capacity(cap.min(4096)),
            seen: 0,
            sum_ns: 0,
            min_ns: u64::MAX,
            max_ns: 0,
            rng_state: 0x9e37_79b9_7f4a_7c15,
        }
    }

    #[inline]
    fn next_rand(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        x
    }

    #[inline]
    pub fn record_ns(&mut self, ns: u64) {
        self.seen += 1;
        self.sum_ns += ns as u128;
        if ns < self.min_ns {
            self.min_ns = ns;
        }
        if ns > self.max_ns {
            self.max_ns = ns;
        }
        if self.samples_ns.len() < self.cap {
            self.samples_ns.push(ns);
        } else {
            let idx = (self.next_rand() % self.seen) as usize;
            if idx < self.cap {
                self.samples_ns[idx] = ns;
            }
        }
    }

    #[inline]
    pub fn record(&mut self, d: Duration) {
        self.record_ns(d.as_nanos().min(u64::MAX as u128) as u64);
    }

    pub fn merge_from(&mut self, other: &LatencyRecorder) {
        if other.seen == 0 {
            return;
        }
        self.seen += other.seen;
        self.sum_ns += other.sum_ns;
        self.min_ns = self.min_ns.min(other.min_ns);
        self.max_ns = self.max_ns.max(other.max_ns);
        for &s in &other.samples_ns {
            if self.samples_ns.len() < self.cap {
                self.samples_ns.push(s);
            } else {
                let idx = (self.next_rand() % self.seen) as usize;
                if idx < self.cap {
                    self.samples_ns[idx] = s;
                }
            }
        }
    }

    pub fn summary(&self) -> LatencySummary {
        if self.seen == 0 || self.samples_ns.is_empty() {
            return LatencySummary::default();
        }
        let mut sorted = self.samples_ns.clone();
        sorted.sort_unstable();
        let pct = |q: f64| -> f64 {
            let idx = (((sorted.len() - 1) as f64) * q).round() as usize;
            sorted[idx.min(sorted.len() - 1)] as f64 / 1_000_000.0
        };
        LatencySummary {
            count: self.seen,
            min_ms: self.min_ns as f64 / 1_000_000.0,
            mean_ms: (self.sum_ns as f64 / self.seen as f64) / 1_000_000.0,
            p50_ms: pct(0.50),
            p95_ms: pct(0.95),
            p99_ms: pct(0.99),
            p999_ms: pct(0.999),
            max_ms: self.max_ns as f64 / 1_000_000.0,
        }
    }
}

/// Returns current process resident set size (RSS) in bytes, or 0 if unavailable.
pub fn process_rss_bytes() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(rss_pages_str) = statm.split_whitespace().nth(1) {
                if let Ok(pages) = rss_pages_str.parse::<u64>() {
                    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                    if page_size > 0 {
                        return pages.saturating_mul(page_size as u64);
                    }
                }
            }
        }
        0
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        #[allow(non_snake_case)]
        struct ProcessMemoryCounters {
            cb: u32,
            PageFaultCount: u32,
            PeakWorkingSetSize: usize,
            WorkingSetSize: usize,
            QuotaPeakPagedPoolUsage: usize,
            QuotaPagedPoolUsage: usize,
            QuotaPeakNonPagedPoolUsage: usize,
            QuotaNonPagedPoolUsage: usize,
            PagefileUsage: usize,
            PeakPagefileUsage: usize,
        }
        extern "system" {
            fn GetCurrentProcess() -> *mut core::ffi::c_void;
            fn K32GetProcessMemoryInfo(
                process: *mut core::ffi::c_void,
                ppsmem_counters: *mut ProcessMemoryCounters,
                cb: u32,
            ) -> i32;
        }
        unsafe {
            let mut pmc = std::mem::zeroed::<ProcessMemoryCounters>();
            pmc.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
            if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
                return pmc.WorkingSetSize as u64;
            }
        }
        0
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
    {
        0
    }
}

#[inline]
pub fn logical_cpu_cores() -> f64 {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .max(1) as f64
}

#[inline]
pub fn current_thread_cpu_ns() -> u64 {
    #[cfg(unix)]
    unsafe {
        let mut ts = std::mem::zeroed::<libc::timespec>();
        if libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) == 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec as u64);
        }
        0
    }
    #[cfg(windows)]
    unsafe {
        extern "system" {
            fn GetCurrentThread() -> *mut core::ffi::c_void;
            fn GetThreadTimes(
                h_thread: *mut core::ffi::c_void,
                lp_creation_time: *mut u64,
                lp_exit_time: *mut u64,
                lp_kernel_time: *mut u64,
                lp_user_time: *mut u64,
            ) -> i32;
        }
        let mut c = 0u64;
        let mut e = 0u64;
        let mut k = 0u64;
        let mut u = 0u64;
        if GetThreadTimes(GetCurrentThread(), &mut c, &mut e, &mut k, &mut u) != 0 {
            return k.saturating_add(u).saturating_mul(100);
        }
        0
    }
}

/// Cross-platform per-worker CPU time & Tokio park/unpark wakeup tracker attached
/// strictly to the isolated `mirrly-bench-eng` runtime, avoiding any contamination
/// from the load generator or mock upstream runtime (`mirrly-bench-io`).
pub struct EngineCpuTracker {
    wakeups: AtomicU64,
    exited_cpu_ns: AtomicU64,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    live_threads: Mutex<Vec<usize>>,
    #[cfg(windows)]
    live_handles: Mutex<Vec<usize>>,
    #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
    parked_cpu_ns: AtomicU64,
}

#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
std::thread_local! {
    static THREAD_CPU_ANCHOR_NS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

impl EngineCpuTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            wakeups: AtomicU64::new(0),
            exited_cpu_ns: AtomicU64::new(0),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            live_threads: Mutex::new(Vec::new()),
            #[cfg(windows)]
            live_handles: Mutex::new(Vec::new()),
            #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
            parked_cpu_ns: AtomicU64::new(0),
        })
    }

    pub fn build_engine_runtime(self: &Arc<Self>, threads: usize) -> Result<tokio::runtime::Runtime, String> {
        let t1 = Arc::clone(self);
        let t2 = Arc::clone(self);
        let t3 = Arc::clone(self);
        let t4 = Arc::clone(self);

        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(threads.clamp(1, 16))
            .thread_name("mirrly-bench-eng")
            .event_interval(61)
            .max_blocking_threads(16)
            .enable_all()
            .on_thread_start(move || t1.on_worker_start())
            .on_thread_stop(move || t2.on_worker_stop())
            .on_thread_unpark(move || t3.on_worker_unpark())
            .on_thread_park(move || t4.on_worker_park())
            .build()
            .map_err(|e| format!("failed to build isolated bench engine runtime: {e}"))
    }

    fn on_worker_start(&self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let tid = unsafe { libc::pthread_self() as usize };
            self.live_threads.lock().push(tid);
        }
        #[cfg(windows)]
        {
            extern "system" {
                fn GetCurrentProcess() -> *mut core::ffi::c_void;
                fn GetCurrentThread() -> *mut core::ffi::c_void;
                fn DuplicateHandle(
                    h_source_process: *mut core::ffi::c_void,
                    h_source_handle: *mut core::ffi::c_void,
                    h_target_process: *mut core::ffi::c_void,
                    lp_target_handle: *mut *mut core::ffi::c_void,
                    dw_desired_access: u32,
                    b_inherit_handle: i32,
                    dw_options: u32,
                ) -> i32;
            }
            unsafe {
                let mut dup: *mut core::ffi::c_void = std::ptr::null_mut();
                const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
                if DuplicateHandle(
                    GetCurrentProcess(),
                    GetCurrentThread(),
                    GetCurrentProcess(),
                    &mut dup,
                    THREAD_QUERY_LIMITED_INFORMATION,
                    0,
                    0,
                ) != 0
                    && !dup.is_null()
                {
                    self.live_handles.lock().push(dup as usize);
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
        {
            THREAD_CPU_ANCHOR_NS.with(|c| c.set(current_thread_cpu_ns()));
        }
    }

    fn on_worker_stop(&self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let final_ns = current_thread_cpu_ns();
            let tid = unsafe { libc::pthread_self() as usize };
            let mut list = self.live_threads.lock();
            if let Some(pos) = list.iter().position(|&t| t == tid) {
                list.swap_remove(pos);
            }
            self.exited_cpu_ns.fetch_add(final_ns, Ordering::Relaxed);
        }
        #[cfg(windows)]
        {
            // Keep handle in `live_handles` until Drop so GetThreadTimes still reads
            // lifetime CPU of the exited thread without double-counting.
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
        {
            let final_ns = current_thread_cpu_ns();
            let prev = THREAD_CPU_ANCHOR_NS.with(|c| c.replace(final_ns));
            self.parked_cpu_ns
                .fetch_add(final_ns.saturating_sub(prev), Ordering::Relaxed);
        }
    }

    fn on_worker_unpark(&self) {
        self.wakeups.fetch_add(1, Ordering::Relaxed);
        #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
        {
            let now = current_thread_cpu_ns();
            THREAD_CPU_ANCHOR_NS.with(|c| c.set(now));
        }
    }

    fn on_worker_park(&self) {
        #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
        {
            let now = current_thread_cpu_ns();
            let prev = THREAD_CPU_ANCHOR_NS.with(|c| c.replace(now));
            self.parked_cpu_ns
                .fetch_add(now.saturating_sub(prev), Ordering::Relaxed);
        }
    }

    /// Returns `(total_engine_cpu_ns, total_wakeups)`.
    pub fn snapshot(&self) -> (u64, u64) {
        let wakeups = self.wakeups.load(Ordering::Relaxed);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut total = self.exited_cpu_ns.load(Ordering::Relaxed);
            let list = self.live_threads.lock();
            for &tid_usize in list.iter() {
                unsafe {
                    let mut cid: libc::clockid_t = std::mem::zeroed();
                    if libc::pthread_getcpuclockid(tid_usize as libc::pthread_t, &mut cid) == 0 {
                        let mut ts = std::mem::zeroed::<libc::timespec>();
                        if libc::clock_gettime(cid, &mut ts) == 0 {
                            let ns = (ts.tv_sec as u64)
                                .saturating_mul(1_000_000_000)
                                .saturating_add(ts.tv_nsec as u64);
                            total = total.saturating_add(ns);
                        }
                    }
                }
            }
            (total, wakeups)
        }
        #[cfg(windows)]
        {
            extern "system" {
                fn GetThreadTimes(
                    h_thread: *mut core::ffi::c_void,
                    lp_creation_time: *mut u64,
                    lp_exit_time: *mut u64,
                    lp_kernel_time: *mut u64,
                    lp_user_time: *mut u64,
                ) -> i32;
            }
            let mut total = self.exited_cpu_ns.load(Ordering::Relaxed);
            let list = self.live_handles.lock();
            for &h_usize in list.iter() {
                let mut c = 0u64;
                let mut e = 0u64;
                let mut k = 0u64;
                let mut u = 0u64;
                unsafe {
                    if GetThreadTimes(
                        h_usize as *mut core::ffi::c_void,
                        &mut c,
                        &mut e,
                        &mut k,
                        &mut u,
                    ) != 0
                    {
                        total = total.saturating_add(k.saturating_add(u).saturating_mul(100));
                    }
                }
            }
            (total, wakeups)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
        {
            let total = self.parked_cpu_ns.load(Ordering::Relaxed);
            (total, wakeups)
        }
    }
}

#[cfg(windows)]
impl Drop for EngineCpuTracker {
    fn drop(&mut self) {
        extern "system" {
            fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
        }
        let handles = std::mem::take(&mut *self.live_handles.lock());
        for h in handles {
            unsafe {
                CloseHandle(h as *mut core::ffi::c_void);
            }
        }
    }
}

/// Captures start/end deltas across a single benchmark phase.
pub struct PhaseCpuWindow {
    tracker: Arc<EngineCpuTracker>,
    start_cpu_ns: u64,
    start_wakeups: u64,
    started_at: Instant,
}

impl PhaseCpuWindow {
    pub fn begin(tracker: &Arc<EngineCpuTracker>) -> Self {
        let (start_cpu_ns, start_wakeups) = tracker.snapshot();
        Self {
            tracker: Arc::clone(tracker),
            start_cpu_ns,
            start_wakeups,
            started_at: Instant::now(),
        }
    }

    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }

    /// Returns `(cpu_ms, cpu_pct_of_total_cores, delta_wakeups)`.
    pub fn finish(&self) -> (f64, f64, u64) {
        let wall_ns = self.started_at.elapsed().as_nanos().max(1) as f64;
        let (end_cpu_ns, end_wakeups) = self.tracker.snapshot();
        let delta_cpu_ns = end_cpu_ns.saturating_sub(self.start_cpu_ns) as f64;
        let cpu_ms = delta_cpu_ns / 1_000_000.0;
        let cpu_pct = ((delta_cpu_ns / wall_ns) / logical_cpu_cores()) * 100.0;
        (cpu_ms, cpu_pct, end_wakeups.saturating_sub(self.start_wakeups))
    }
}
