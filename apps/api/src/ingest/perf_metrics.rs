//! Lightweight atomic profiling counters for benchmarking technique execution routes.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

#[derive(Debug, Default)]
pub struct PerfCounters {
    pub enabled: AtomicBool,
    pub selection_ns: AtomicU64,
    pub staging_ns: AtomicU64,
    pub cleanup_ns: AtomicU64,
    pub spawn_ns: AtomicU64,
    pub duckdb_append_ns: AtomicU64,
    pub duckdb_promote_ns: AtomicU64,
    pub sqlite_persist_ns: AtomicU64,
    pub worker_spawns: AtomicU64,
    pub files_staged: AtomicU64,
    pub bytes_staged: AtomicU64,
    pub duckdb_append_calls: AtomicU64,
    pub duckdb_promote_calls: AtomicU64,
    pub sqlite_persist_calls: AtomicU64,
    pub first_artifact_ns: AtomicU64,
}

#[derive(Debug, Clone, Default)]
pub struct PerfSnapshot {
    pub selection_ms: f64,
    pub staging_ms: f64,
    pub cleanup_ms: f64,
    pub spawn_ms: f64,
    pub duckdb_append_ms: f64,
    pub duckdb_promote_ms: f64,
    pub sqlite_persist_ms: f64,
    pub worker_spawns: u64,
    pub files_staged: u64,
    pub bytes_staged: u64,
    pub duckdb_append_calls: u64,
    pub duckdb_promote_calls: u64,
    pub sqlite_persist_calls: u64,
    pub ttfa_ms: Option<f64>,
}

static GLOBAL_COUNTERS: PerfCounters = PerfCounters {
    enabled: AtomicBool::new(false),
    selection_ns: AtomicU64::new(0),
    staging_ns: AtomicU64::new(0),
    cleanup_ns: AtomicU64::new(0),
    spawn_ns: AtomicU64::new(0),
    duckdb_append_ns: AtomicU64::new(0),
    duckdb_promote_ns: AtomicU64::new(0),
    sqlite_persist_ns: AtomicU64::new(0),
    worker_spawns: AtomicU64::new(0),
    files_staged: AtomicU64::new(0),
    bytes_staged: AtomicU64::new(0),
    duckdb_append_calls: AtomicU64::new(0),
    duckdb_promote_calls: AtomicU64::new(0),
    sqlite_persist_calls: AtomicU64::new(0),
    first_artifact_ns: AtomicU64::new(0),
};

static RUN_START: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);

pub fn reset_and_enable() {
    GLOBAL_COUNTERS.selection_ns.store(0, Ordering::Relaxed);
    GLOBAL_COUNTERS.staging_ns.store(0, Ordering::Relaxed);
    GLOBAL_COUNTERS.cleanup_ns.store(0, Ordering::Relaxed);
    GLOBAL_COUNTERS.spawn_ns.store(0, Ordering::Relaxed);
    GLOBAL_COUNTERS.duckdb_append_ns.store(0, Ordering::Relaxed);
    GLOBAL_COUNTERS.duckdb_promote_ns.store(0, Ordering::Relaxed);
    GLOBAL_COUNTERS.sqlite_persist_ns.store(0, Ordering::Relaxed);
    GLOBAL_COUNTERS.worker_spawns.store(0, Ordering::Relaxed);
    GLOBAL_COUNTERS.files_staged.store(0, Ordering::Relaxed);
    GLOBAL_COUNTERS.bytes_staged.store(0, Ordering::Relaxed);
    GLOBAL_COUNTERS.duckdb_append_calls.store(0, Ordering::Relaxed);
    GLOBAL_COUNTERS.duckdb_promote_calls.store(0, Ordering::Relaxed);
    GLOBAL_COUNTERS.sqlite_persist_calls.store(0, Ordering::Relaxed);
    GLOBAL_COUNTERS.first_artifact_ns.store(0, Ordering::Relaxed);
    if let Ok(mut start) = RUN_START.lock() {
        *start = Some(Instant::now());
    }
    GLOBAL_COUNTERS.enabled.store(true, Ordering::Release);
}

pub fn mark_run_start() {
    if !is_enabled() {
        return;
    }
    if let Ok(mut start) = RUN_START.lock() {
        *start = Some(Instant::now());
    }
    GLOBAL_COUNTERS.first_artifact_ns.store(0, Ordering::Relaxed);
}

pub fn record_first_artifact() {
    if !is_enabled() {
        return;
    }
    if GLOBAL_COUNTERS.first_artifact_ns.load(Ordering::Relaxed) != 0 {
        return;
    }
    if let Ok(start) = RUN_START.lock()
        && let Some(t0) = *start
    {
        let elapsed = t0.elapsed().as_nanos().min(u64::MAX as u128).max(1) as u64;
        let _ = GLOBAL_COUNTERS.first_artifact_ns.compare_exchange(
            0,
            elapsed,
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
    }
}

pub fn snapshot() -> PerfSnapshot {
    let first = GLOBAL_COUNTERS.first_artifact_ns.load(Ordering::Acquire);
    PerfSnapshot {
        selection_ms: GLOBAL_COUNTERS.selection_ns.load(Ordering::Relaxed) as f64 / 1e6,
        staging_ms: GLOBAL_COUNTERS.staging_ns.load(Ordering::Relaxed) as f64 / 1e6,
        cleanup_ms: GLOBAL_COUNTERS.cleanup_ns.load(Ordering::Relaxed) as f64 / 1e6,
        spawn_ms: GLOBAL_COUNTERS.spawn_ns.load(Ordering::Relaxed) as f64 / 1e6,
        duckdb_append_ms: GLOBAL_COUNTERS.duckdb_append_ns.load(Ordering::Relaxed) as f64 / 1e6,
        duckdb_promote_ms: GLOBAL_COUNTERS.duckdb_promote_ns.load(Ordering::Relaxed) as f64 / 1e6,
        sqlite_persist_ms: GLOBAL_COUNTERS.sqlite_persist_ns.load(Ordering::Relaxed) as f64 / 1e6,
        worker_spawns: GLOBAL_COUNTERS.worker_spawns.load(Ordering::Relaxed),
        files_staged: GLOBAL_COUNTERS.files_staged.load(Ordering::Relaxed),
        bytes_staged: GLOBAL_COUNTERS.bytes_staged.load(Ordering::Relaxed),
        duckdb_append_calls: GLOBAL_COUNTERS.duckdb_append_calls.load(Ordering::Relaxed),
        duckdb_promote_calls: GLOBAL_COUNTERS.duckdb_promote_calls.load(Ordering::Relaxed),
        sqlite_persist_calls: GLOBAL_COUNTERS.sqlite_persist_calls.load(Ordering::Relaxed),
        ttfa_ms: (first > 0).then(|| first as f64 / 1e6),
    }
}

#[inline]
pub fn is_enabled() -> bool {
    GLOBAL_COUNTERS.enabled.load(Ordering::Relaxed)
}

#[inline]
pub fn add_selection(ns: u64) {
    if is_enabled() {
        GLOBAL_COUNTERS.selection_ns.fetch_add(ns, Ordering::Relaxed);
    }
}

#[inline]
pub fn add_staging(ns: u64, files: u64, bytes: u64) {
    if is_enabled() {
        GLOBAL_COUNTERS.staging_ns.fetch_add(ns, Ordering::Relaxed);
        GLOBAL_COUNTERS.files_staged.fetch_add(files, Ordering::Relaxed);
        GLOBAL_COUNTERS.bytes_staged.fetch_add(bytes, Ordering::Relaxed);
    }
}

#[inline]
pub fn add_cleanup(ns: u64) {
    if is_enabled() {
        GLOBAL_COUNTERS.cleanup_ns.fetch_add(ns, Ordering::Relaxed);
    }
}

#[inline]
pub fn add_spawn(ns: u64) {
    if is_enabled() {
        GLOBAL_COUNTERS.spawn_ns.fetch_add(ns, Ordering::Relaxed);
        GLOBAL_COUNTERS.worker_spawns.fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
pub fn add_duckdb_append(ns: u64) {
    if is_enabled() {
        GLOBAL_COUNTERS
            .duckdb_append_ns
            .fetch_add(ns, Ordering::Relaxed);
        GLOBAL_COUNTERS
            .duckdb_append_calls
            .fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
pub fn add_duckdb_promote(ns: u64) {
    if is_enabled() {
        GLOBAL_COUNTERS
            .duckdb_promote_ns
            .fetch_add(ns, Ordering::Relaxed);
        GLOBAL_COUNTERS
            .duckdb_promote_calls
            .fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
pub fn add_sqlite_persist(ns: u64) {
    if is_enabled() {
        GLOBAL_COUNTERS
            .sqlite_persist_ns
            .fetch_add(ns, Ordering::Relaxed);
        GLOBAL_COUNTERS
            .sqlite_persist_calls
            .fetch_add(1, Ordering::Relaxed);
    }
}
