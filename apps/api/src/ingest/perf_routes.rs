//! Production hybrid streaming execution engine for Martyrdom techniques, plus
//! benchmark route selectors for head-to-head comparison against the legacy
//! batched scheduler.
//!
//! Architecture overview (`ExecutionRoute::Production`, the default):
//! 1. **In-process multi-threaded fast-path** for universal core scanners
//!    (`org.martyrdom.file.type` and `org.martyrdom.extension.mismatch`) using
//!    the exact same library crates as the standalone worker binaries — zero
//!    process spawns, zero JSONL IPC, and inline MIME routing into downstream
//!    MIME-dependent techniques without a global DuckDB catalog re-scan.
//! 2. **Single-pass file-centric fan-out + persistent streaming workers** for
//!    all ordinary file-mode techniques:
//!    - *Directory sources*: verified read-only zero-copy path pass-through via
//!      `EvidenceRoot` (with automatic fallback to shared refcounted staging for
//!      prefix-truncated, derived, or SQLite-companion-bearing files).
//!    - *Disk-image sources*: parallel bounded `icat` / container extraction
//!      (4 concurrent extractors) into a shared refcounted `SharedStagedEntry`
//!      so each matched image file is extracted **once** across all matching
//!      techniques and deleted as soon as the last worker emits `complete`.
//! 3. **Byte-threshold multi-worker sharding** (`k = 4` persistent workers when
//!    total matched bytes >= 16 MiB or inputs >= 5,000) so CPU-heavy broad
//!    scanners saturate multiple cores without adding spawn overhead on small runs.
//! 4. **Decoupled single-writer async coalescing DuckDB sink + bulk promotion**:
//!    workers never block on DuckDB `COMMIT`; artifacts across all concurrent
//!    workers merge into vectorized `append_mixed_artifact_batches` commits and
//!    complete in a single atomic `promote_artifact_runs_bulk` transaction.
//! 5. **Seamless compatibility** for producers (`derived_file`), Keychain
//!    handoff, special companion/group techniques, non-file adapters, and
//!    cooperative cancellation (`AnalysisCancellation`).

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Condvar, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use martyrdom_evidence::{EvidenceDirectory, EvidenceRoot, RootOptions};
use serde_json::json;

use super::inprocess_hash::{
    ComputedInProcessHashes, InProcessHashConfig, InProcessHashError, StreamingMultiHasher,
    build_hash_artifact_frame, hash_file_inprocess,
};
use super::inprocess_malware::{
    InProcessMalwareConfig, build_malware_artifact_frames, scan_file_hashes_and_sample,
};
use super::inprocess_perceptual::{
    PERCEPTUAL_INMEMORY_MAX_BYTES, build_perceptual_artifact_frame, hash_image_bytes,
    hash_image_file,
};
use super::{
    ANALYSIS_CANCELLED, DerivedClaims, EXECUTION_QUANTUM_BYTES, FinishFrame, IngestService,
    InputFrame, LIVE_ARTIFACT_BATCH_AGE, MAX_ARTIFACT_BATCH_BYTES, MAX_PROTOCOL_OUTPUT_BYTES,
    PROTOCOL_QUEUE_FRAMES, PendingArtifacts, ProtocolRead, ScheduledTechnique, StagedInput,
    StartFrame, TechniqueCandidate, TechniqueOutcome, WorkerExecution, api_clients_technique,
    base_input_metadata, chromium_dpapi_consumer_technique, cli_credentials_recovery_technique,
    cloud_vault_recovery_technique, copy_staging_evidence, copy_staging_evidence_prefix_checked,
    db_client_credentials_technique, defers_for_file_type_classification,
    devops_secrets_recovery_technique,
    dropbox_dbx_recovery_technique, electron_secret_technique, encrypted_notes_recovery_technique,
    filezilla_recovery_technique, is_non_firmware_mime, is_registry_hive_candidate,
    jetbrains_technique,
    keepass_recovery_technique, live_chat_caches_technique, macos_unified_logs_technique,
    mail_credentials_recovery_technique, materialization_prefix_bytes, merge_outcome,
    mime_for_candidate, normalize_artifact, onedrive_odl_recovery_technique,
    onepassword_recovery_technique, open_staging_child, open_staging_parent_cached,
    optional_technique_preflight, perf_metrics, rdcman_recovery_technique, read_bounded_stderr,
    read_protocol, safe_basename, set_read_only, skip_ordinary_companions, stage_derived_prefix,
    teams_v2_technique, technique_input_byte_limit, technique_supports_derived_files,
    telegram_tdata_recovery_technique, terminal_sftp_recovery_technique, truncate,
    validate_artifact_payload, validate_derived_content_path, wait_after_protocol,
    wallet_vault_recovery_technique, web_container_logs_technique, whatsapp_crypt_recovery_technique,
    windows_account_secret_technique, windows_credential_recovery_technique,
    windows_cryptnet_cache_technique, windows_powershell_credential_recovery_technique,
    windows_wifi_recovery_technique, windows_wireguard_recovery_technique,
    windows_wmi_repository_technique, worker_pipe, write_frame, zoom_decrypted_technique,
    zoom_native_db_technique,
};
use crate::{
    control::now,
    error::{AppError, AppResult},
    models::{ArtifactBatch, ArtifactRecord, DataSourceRecord, ModuleRunRecord},
    plugins::{PreparedCatalogMatcher, PreparedFileMatch, TechniqueDefinition, TechniqueMode},
};

const SHARD_BYTES_THRESHOLD: u64 = 16 * 1024 * 1024;
const SHARD_INPUTS_THRESHOLD: usize = 5_000;
const DEFAULT_SHARD_WORKERS: usize = 4;
const IMAGE_EXTRACT_CONCURRENCY: usize = 16;
const STREAM_WINDOW_DIRECTORY: usize = 256;
const STREAM_WINDOW_IMAGE: usize = 256;

use crate::image_content::ImageStreamKey;

const HARDLINK_MEM_CACHE_MAX_ENTRIES: usize = 256;
const HARDLINK_MEM_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
const HARDLINK_STAGE_MAP_PRUNE_THRESHOLD: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct InMemoryStreamCacheKey {
    stream: ImageStreamKey,
    max_bytes: Option<u64>,
    capture_prefix_len: usize,
    md5: bool,
    sha1: bool,
    sha256: bool,
}

#[derive(Default)]
struct InMemoryDedupCache {
    map: HashMap<InMemoryStreamCacheKey, Arc<InMemoryStreamData>>,
    order: VecDeque<(InMemoryStreamCacheKey, usize)>,
    total_bytes: usize,
}

impl InMemoryDedupCache {
    fn get(&self, key: &InMemoryStreamCacheKey) -> Option<Arc<InMemoryStreamData>> {
        self.map.get(key).cloned()
    }

    fn insert(&mut self, key: InMemoryStreamCacheKey, value: Arc<InMemoryStreamData>) {
        if self.map.contains_key(&key) {
            return;
        }
        let approx_bytes = value.prefix.len().max(256);
        if approx_bytes > HARDLINK_MEM_CACHE_MAX_BYTES / 4 {
            return;
        }
        while self.order.len() >= HARDLINK_MEM_CACHE_MAX_ENTRIES
            || self.total_bytes.saturating_add(approx_bytes) > HARDLINK_MEM_CACHE_MAX_BYTES
        {
            let Some((old_key, old_bytes)) = self.order.pop_front() else {
                break;
            };
            self.map.remove(&old_key);
            self.total_bytes = self.total_bytes.saturating_sub(old_bytes);
        }
        self.total_bytes = self.total_bytes.saturating_add(approx_bytes);
        self.map.insert(key.clone(), value);
        self.order.push_back((key, approx_bytes));
    }
}

enum StagedStreamSlot {
    InFlight,
    Ready(Weak<SharedStagedEntry>),
}

/// Coordinates physical NTFS stream deduplication across hard links within a
/// single `run_shared_stream_wave`. Never holds strong `Arc<SharedStagedEntry>`
/// references so `StagingWindow` permits can never be retained or exhausted.
#[derive(Default)]
struct HardlinkStreamDeduper {
    in_memory: Mutex<InMemoryDedupCache>,
    staged: Mutex<HashMap<(ImageStreamKey, Option<u64>), StagedStreamSlot>>,
    staged_cv: Condvar,
}

enum StagedDedupClaim<'a> {
    Reuse(Arc<SharedStagedEntry>),
    Extract(StagedFlightGuard<'a>),
}

struct StagedFlightGuard<'a> {
    deduper: &'a HardlinkStreamDeduper,
    key: (ImageStreamKey, Option<u64>),
    finished: bool,
}

impl<'a> StagedFlightGuard<'a> {
    fn finish(mut self, entry: Weak<SharedStagedEntry>) {
        let mut guard = self
            .deduper
            .staged
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.insert(self.key.clone(), StagedStreamSlot::Ready(entry));
        if guard.len() > HARDLINK_STAGE_MAP_PRUNE_THRESHOLD {
            guard.retain(|_, slot| match slot {
                StagedStreamSlot::InFlight => true,
                StagedStreamSlot::Ready(weak) => weak.strong_count() > 0,
            });
        }
        self.finished = true;
        self.deduper.staged_cv.notify_all();
    }
}

impl Drop for StagedFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let mut guard = self
                .deduper
                .staged
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if matches!(guard.get(&self.key), Some(StagedStreamSlot::InFlight)) {
                guard.remove(&self.key);
            }
            self.deduper.staged_cv.notify_all();
        }
    }
}

impl HardlinkStreamDeduper {
    fn get_in_memory(&self, key: &InMemoryStreamCacheKey) -> Option<Arc<InMemoryStreamData>> {
        self.in_memory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
    }

    fn put_in_memory(&self, key: InMemoryStreamCacheKey, value: Arc<InMemoryStreamData>) {
        self.in_memory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, value);
    }

    /// Claim ownership of extracting `(stream, max_prefix)` or wait for an
    /// in-flight extraction of the exact same NTFS hard-linked stream.
    /// Must be called BEFORE acquiring a `StagingWindow` permit.
    fn claim_staged(
        &self,
        stream: ImageStreamKey,
        max_prefix: Option<u64>,
    ) -> StagedDedupClaim<'_> {
        let key = (stream, max_prefix);
        let mut guard = self.staged.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match guard.get(&key) {
                Some(StagedStreamSlot::InFlight) => {
                    guard = self
                        .staged_cv
                        .wait(guard)
                        .unwrap_or_else(|e| e.into_inner());
                }
                Some(StagedStreamSlot::Ready(weak)) => {
                    if let Some(existing) = weak.upgrade() {
                        return StagedDedupClaim::Reuse(existing);
                    }
                    guard.insert(key.clone(), StagedStreamSlot::InFlight);
                    return StagedDedupClaim::Extract(StagedFlightGuard {
                        deduper: self,
                        key,
                        finished: false,
                    });
                }
                None => {
                    guard.insert(key.clone(), StagedStreamSlot::InFlight);
                    return StagedDedupClaim::Extract(StagedFlightGuard {
                        deduper: self,
                        key,
                        finished: false,
                    });
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionRoute {
    /// Production default: Hybrid Streaming Engine + Shared/Zero-Copy Staging +
    /// Async Coalesced DuckDB Sink + Bulk Promotion + Adaptive Sharding + In-Process Fast-Path.
    Production,
    /// Legacy Route A: Original batched `ExecutionGovernor` scheduler.
    Baseline,
    /// Route D: Batched execution with parallel + 4096 + SQLite-throttle fixes.
    FastBatches,
    /// Route B: 1 persistent streaming worker per active technique + rolling per-technique staging.
    PersistentStream,
    /// Route C1: Single-pass file-centric fan-out + shared refcounted staging + persistent streaming workers.
    SharedStageStream,
    /// Route C2: Verified zero-copy direct read-only path pass-through + persistent streaming workers.
    ZeroCopyStream,
    /// Route E1: SharedStageStream + decoupled async coalesced DuckDB writer + bulk promotion.
    FullHybridShared,
    /// Route E2: ZeroCopyStream + decoupled async coalesced DuckDB writer + bulk promotion.
    FullHybridZeroCopy,
    /// Route E3: FullHybridZeroCopy + forced 4x sharding (>= 64 inputs).
    FullHybridSharded,
}

impl ExecutionRoute {
    pub fn from_env() -> Self {
        match std::env::var("MARTYRDOM_EXECUTION_ROUTE")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "baseline" | "legacy" | "a" => Self::Baseline,
            "fast_batches" | "fast-batches" | "d" => Self::FastBatches,
            "persistent_stream" | "persistent-stream" | "b" => Self::PersistentStream,
            "shared_stage_stream" | "shared-stage-stream" | "c1" => Self::SharedStageStream,
            "zero_copy_stream" | "zero-copy-stream" | "c2" => Self::ZeroCopyStream,
            "full_hybrid_shared" | "full-hybrid-shared" | "e1" => Self::FullHybridShared,
            "full_hybrid_zero_copy" | "full-hybrid-zero-copy" | "e2" => Self::FullHybridZeroCopy,
            "full_hybrid_sharded" | "full-hybrid-sharded" | "e3" => Self::FullHybridSharded,
            "production" | "hybrid" | "" => Self::Production,
            _ => Self::Production,
        }
    }

    pub fn explicit_from_env() -> Option<Self> {
        let raw = std::env::var("MARTYRDOM_EXECUTION_ROUTE").ok()?;
        if raw.trim().is_empty() {
            return None;
        }
        Some(Self::from_env())
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Production => "PROD: Hybrid Stream+InProc+AutoShard",
            Self::Baseline => "A: Legacy Baseline (old main batches)",
            Self::FastBatches => "D: Fast Batches (parallel+4096+throttle)",
            Self::PersistentStream => "B: Persistent Streaming (per-tech stage)",
            Self::SharedStageStream => "C1: Shared-Stage Single-Pass Stream",
            Self::ZeroCopyStream => "C2: Zero-Copy Direct Stream",
            Self::FullHybridShared => "E1: Hybrid (SharedStage+AsyncDB+Bulk)",
            Self::FullHybridZeroCopy => "E2: Hybrid (ZeroCopy+AsyncDB+Bulk)",
            Self::FullHybridSharded => "E3: Hybrid (ZeroCopy+AsyncDB+4xShard)",
        }
    }
}

fn fast_slot_count() -> usize {
    let cpus = std::thread::available_parallelism().map_or(2, |n| n.get());
    cpus.saturating_sub(if cpus <= 4 { 1 } else { 2 })
        .clamp(2, 24)
}

fn inprocess_fastpath_enabled() -> bool {
    match std::env::var("MARTYRDOM_INPROCESS_FASTPATH")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "0" | "false" | "off" | "no" => false,
        "1" | "true" | "on" | "yes" => true,
        // Default ON in production; OFF under `cfg!(test)` so unit tests that
        // inject custom mock scripts for `martyrdom-file-type` still exercise them.
        _ => !cfg!(test),
    }
}

/// Returns `true` if a technique uses specialized coordinator-side companion
/// staging, custom directory layout, derived-file production, or a dedicated
/// adapter rather than ordinary single-file streaming.
fn needs_specialized_staging(id: &str) -> bool {
    technique_supports_derived_files(id)
        || id == "org.martyrdom.photorec.carver"
        || id == "org.martyrdom.filesystem.deleted-recovery"
        || id == "org.martyrdom.browser.cache"
        || id == "org.martyrdom.browser.firefox"
        || id == "org.martyrdom.firefox.credential-audit"
        || id == "org.martyrdom.windows.usn"
        || id == "org.martyrdom.windows.efs-recovery"
        || windows_account_secret_technique(id)
        || windows_wifi_recovery_technique(id)
        || windows_wireguard_recovery_technique(id)
        || windows_credential_recovery_technique(id)
        || windows_powershell_credential_recovery_technique(id)
        || chromium_dpapi_consumer_technique(id)
        || electron_secret_technique(id)
        || zoom_native_db_technique(id)
        || dropbox_dbx_recovery_technique(id)
        || telegram_tdata_recovery_technique(id)
        || whatsapp_crypt_recovery_technique(id)
        || keepass_recovery_technique(id)
        || onepassword_recovery_technique(id)
        || wallet_vault_recovery_technique(id)
        || cloud_vault_recovery_technique(id)
        || onedrive_odl_recovery_technique(id)
        || rdcman_recovery_technique(id)
        || filezilla_recovery_technique(id)
        || db_client_credentials_technique(id)
        || jetbrains_technique(id)
        || api_clients_technique(id)
        || live_chat_caches_technique(id)
        || web_container_logs_technique(id)
        || macos_unified_logs_technique(id)
        || cli_credentials_recovery_technique(id)
        || mail_credentials_recovery_technique(id)
        || encrypted_notes_recovery_technique(id)
        || terminal_sftp_recovery_technique(id)
        || devops_secrets_recovery_technique(id)
        || windows_wmi_repository_technique(id)
        || teams_v2_technique(id)
        || zoom_decrypted_technique(id)
        || windows_cryptnet_cache_technique(id)
}

fn size_priority_tier(size: u64) -> u8 {
    if size <= 16 * 1024 * 1024 {
        0
    } else if size <= 128 * 1024 * 1024 {
        1
    } else {
        2
    }
}

fn extension_priority_bucket(candidate: &TechniqueCandidate) -> u8 {
    let path_str = candidate.relative_path.to_string_lossy();
    let lower_name = candidate
        .relative_path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_else(|| path_str.to_ascii_lowercase());
    if lower_name.ends_with(".slack") || lower_name.ends_with("-slack") {
        return 6;
    }
    let ext = lower_name
        .rsplit_once('.')
        .map(|(_, e)| e)
        .unwrap_or("");
    match ext {
        // Bucket 0: Structured forensic artifacts, logs & databases first
        "evtx" | "pf" | "lnk" | "sqlite" | "sqlite3" | "db" | "plist" | "json" | "xml" | "log"
        | "reg" | "dat" | "mdb" | "accdb" | "html" | "htm" | "mhtml" => 0,
        // Bucket 1: Documents & mail
        "pdf" | "doc" | "docx" | "docm" | "xls" | "xlsx" | "xlsm" | "ppt" | "pptx" | "pptm"
        | "odt" | "ods" | "odp" | "rtf" | "txt" | "csv" | "tsv" | "md" | "eml" | "msg"
        | "pst" | "ost" | "mbox" | "one" | "epub" | "pages" | "numbers" | "key" => 1,
        // Bucket 2: Archives
        "zip" | "7z" | "rar" | "tar" | "gz" | "tgz" | "bz2" | "xz" => 2,
        // Bucket 3: Images
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp" | "heic" | "heif" | "tif" | "tiff"
        | "svg" | "ico" | "psd" | "cr2" | "nef" | "dng" => 3,
        // Bucket 4: Extensionless & other allocated files (browser History/Cookies, DPAPI, hives)
        _ if !matches!(
            ext,
            "mp3" | "wav" | "m4a" | "flac" | "ogg" | "aac" | "wma" | "opus" | "amr" | "mp4"
                | "mov" | "mkv" | "avi" | "webm" | "wmv" | "m4v" | "3gp" | "flv"
        ) =>
        {
            4
        }
        // Bucket 5: Audio & Video (heavier media last among allocated files)
        _ => 5,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamingWaveTier {
    /// Small targeted forensic techniques that finish in seconds to ~1 minute.
    FastTargeted,
    /// Prefix-only bulk in-process classifiers (`file.type`, `extension.mismatch`).
    FastClassifier,
    /// Full-file bulk in-process scanners (`hash.lookup`, `malware.scanner`, `image.perceptual`).
    HeavyInProcess,
    /// Slow CPU/ML/multi-GB external workers (`audio.transcription`, `windows.shadow-copies`,
    /// `object.detection`, etc.) or large-volume external workers.
    HeavyExternal,
}

const FAST_WAVE_MAX_FILES: usize = 2_500;
const HEAVY_INPROC_MIN_BYTES: u64 = 256 * 1024 * 1024;
const FAST_WAVE_MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const FAST_WAVE_MAX_SINGLE_FILE_BYTES: u64 = 512 * 1024 * 1024;

fn is_explicit_slow_external_technique(id: &str) -> bool {
    matches!(
        id,
        "org.martyrdom.audio.transcription"
            | "org.martyrdom.windows.shadow-copies"
            | "org.martyrdom.windows.mft"
            | "org.martyrdom.object.detection"
            | "org.martyrdom.yara.analyzer"
            | "org.martyrdom.keyword.search"
            | "org.martyrdom.archive.password-recovery"
            | "org.martyrdom.archive.sevenzip-recovery"
            | "org.martyrdom.archive.backup-container-recovery"
            | "org.martyrdom.document.password-recovery"
            | "org.martyrdom.document.pdf-password-recovery"
            | "org.martyrdom.apple.dmg-recovery"
            | "org.martyrdom.file.binary-filename-triage"
    )
}

fn is_bulk_fullfile_inprocess_technique(id: &str) -> bool {
    matches!(
        id,
        "org.martyrdom.hash.lookup"
            | "org.martyrdom.malware.scanner"
            | "org.martyrdom.image.perceptual"
            | "org.martyrdom.encryption.detection"
            | "org.martyrdom.picture.analyzer"
            | "org.martyrdom.steganography"
    )
}

fn classify_streaming_wave_tier(
    id: &str,
    candidates: &[TechniqueCandidate],
    has_prefix_cap: bool,
) -> StreamingWaveTier {
    if matches!(
        id,
        "org.martyrdom.file.type" | "org.martyrdom.extension.mismatch"
    ) {
        return StreamingWaveTier::FastClassifier;
    }
    let total_bytes: u64 = candidates
        .iter()
        .fold(0u64, |acc, c| acc.saturating_add(c.size));
    if is_bulk_fullfile_inprocess_technique(id) {
        return if candidates.len() > FAST_WAVE_MAX_FILES || total_bytes > HEAVY_INPROC_MIN_BYTES {
            StreamingWaveTier::HeavyInProcess
        } else {
            StreamingWaveTier::FastTargeted
        };
    }
    if is_explicit_slow_external_technique(id) {
        return StreamingWaveTier::HeavyExternal;
    }
    let max_single = candidates.iter().map(|c| c.size).max().unwrap_or(0);
    if candidates.len() > FAST_WAVE_MAX_FILES
        || (!has_prefix_cap && total_bytes > FAST_WAVE_MAX_TOTAL_BYTES)
        || (!has_prefix_cap && max_single > FAST_WAVE_MAX_SINGLE_FILE_BYTES)
    {
        StreamingWaveTier::HeavyExternal
    } else {
        StreamingWaveTier::FastTargeted
    }
}

fn locality_file_id_key(file_id: &str) -> (u64, &str) {
    let numeric = file_id
        .rsplit(':')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(u64::MAX);
    (numeric, file_id)
}

fn is_filename_agnostic_staged_technique(id: &str) -> bool {
    matches!(
        id,
        "org.martyrdom.hash.lookup"
            | "org.martyrdom.keyword.search"
            | "org.martyrdom.file.type"
            | "org.martyrdom.extension.mismatch"
    )
}

fn remove_staged_file(path: &Path) {
    #[cfg(windows)]
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
    let _ = fs::remove_file(path);
}

/// Refcounted staged file (or directory) that automatically deletes itself once
/// every matching technique has completed processing the input.
struct SharedStagedEntry {
    stage_dir: Option<PathBuf>,
    stage_file: Option<PathBuf>,
    staged_path: PathBuf,
    companions: Vec<PathBuf>,
    permit: Option<Arc<StagingWindow>>,
}

impl Drop for SharedStagedEntry {
    fn drop(&mut self) {
        if let Some(file) = self.stage_file.take() {
            let t0 = Instant::now();
            remove_staged_file(&file);
            perf_metrics::add_cleanup(t0.elapsed().as_nanos() as u64);
        }
        if let Some(dir) = self.stage_dir.take() {
            let t0 = Instant::now();
            remove_staged_file(&self.staged_path);
            for comp in &self.companions {
                remove_staged_file(comp);
            }
            let _ = fs::remove_dir_all(&dir);
            perf_metrics::add_cleanup(t0.elapsed().as_nanos() as u64);
        }
        if let Some(permit) = self.permit.take() {
            permit.release();
        }
    }
}

/// Bounds how many files can be simultaneously staged on disk in streaming mode.
struct StagingWindow {
    max_in_flight: usize,
    state: Mutex<usize>,
    cv: Condvar,
}

impl StagingWindow {
    fn new(max_in_flight: usize) -> Arc<Self> {
        Arc::new(Self {
            max_in_flight: max_in_flight.max(1),
            state: Mutex::new(0),
            cv: Condvar::new(),
        })
    }

    fn acquire(&self) {
        let mut count = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while *count >= self.max_in_flight {
            count = self.cv.wait(count).unwrap_or_else(|e| e.into_inner());
        }
        *count += 1;
    }

    fn release(&self) {
        let mut count = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_sub(1);
        self.cv.notify_one();
    }
}

struct SinkSubmission {
    batch: ArtifactBatch,
    job_id: String,
    live_run: ModuleRunRecord,
    completed_file_ids: Vec<String>,
}

enum SinkMessage {
    Submit(SinkSubmission),
    /// Flush all queued batches and checkpoints, returning per-`run_id` errors
    /// accumulated so far without tearing down the background sink thread.
    Barrier(mpsc::SyncSender<HashMap<String, String>>),
}

/// Decoupled single-writer async coalescing DuckDB artifact sink.
/// Workers push batches without waiting for DuckDB `COMMIT`; the sink merges
/// batches across all techniques into large single-transaction Appender commits,
/// marks runs live, publishes `ingest.batchCommitted` events, and then records
/// completed input checkpoints in SQLite (strictly after DuckDB commit for
/// exact-once crash recovery).
///
/// Fault isolation: if a coalesced multi-batch append fails, submissions are
/// retried individually so one bad technique batch never closes the channel for
/// unrelated healthy workers (`async duckdb sink closed`).
struct AsyncArtifactSink {
    sender: Option<mpsc::SyncSender<SinkMessage>>,
    handle: Option<thread::JoinHandle<AppResult<HashMap<String, String>>>>,
}

impl AsyncArtifactSink {
    fn spawn(
        service: IngestService,
        coalesce_rows: usize,
        coalesce_age: Duration,
    ) -> Self {
        let (sender, receiver) = mpsc::sync_channel::<SinkMessage>(64);
        let handle = thread::Builder::new()
            .name("async-duckdb-sink".into())
            .spawn(move || -> AppResult<HashMap<String, String>> {
                let mut pending: Vec<SinkSubmission> = Vec::new();
                let mut pending_rows: usize = 0;
                let mut pending_checkpoints: usize = 0;
                let mut oldest: Option<Instant> = None;
                let mut failed_runs: HashMap<String, String> = HashMap::new();
                // Accumulate trusted `file.type` MIME detections in memory and apply them
                // to `files` in a single bulk DuckDB transaction at wave boundaries (or every
                // 200k detections) instead of rewriting the 700k-row `files` table 50+ times.
                type MimeKey = (String, String, String);
                type MimeVal = (String, i64, String, String);
                let mut pending_mime: HashMap<MimeKey, MimeVal> = HashMap::new();
                let mut mime_run_ids: HashSet<String> = HashSet::new();

                let collect_mime = |batch: &ArtifactBatch,
                                    mime_map: &mut HashMap<MimeKey, MimeVal>,
                                    run_ids: &mut HashSet<String>| {
                    let mut touched = false;
                    for row in &batch.rows {
                        if let Some((mime_type, confidence)) =
                            crate::analytics::trusted_file_type_projection(row)
                            && let Some(file_id) = row.file_id.as_deref()
                        {
                            touched = true;
                            let key = (
                                row.case_id.clone(),
                                row.data_source_id.clone(),
                                file_id.to_owned(),
                            );
                            mime_map
                                .entry(key)
                                .and_modify(|prior| {
                                    if confidence >= prior.1 {
                                        *prior = (
                                            mime_type.to_owned(),
                                            confidence,
                                            row.parser_id.clone(),
                                            row.parser_version.clone(),
                                        );
                                    }
                                })
                                .or_insert_with(|| {
                                    (
                                        mime_type.to_owned(),
                                        confidence,
                                        row.parser_id.clone(),
                                        row.parser_version.clone(),
                                    )
                                });
                        }
                    }
                    if touched && let Some(run_id) = &batch.module_run_id {
                        run_ids.insert(run_id.clone());
                    }
                };

                let flush_mime = |mime_map: &mut HashMap<MimeKey, MimeVal>,
                                  run_ids: &mut HashSet<String>,
                                  failed_runs: &mut HashMap<String, String>| {
                    if mime_map.is_empty() {
                        run_ids.clear();
                        return;
                    }
                    let drained = std::mem::take(mime_map);
                    let touched_runs = std::mem::take(run_ids);
                    let rows: Vec<(String, String, String, String, i64, String, String)> = drained
                        .into_iter()
                        .map(|((c, s, f), (m, conf, p, v))| (c, s, f, m, conf, p, v))
                        .collect();
                    let t0 = Instant::now();
                    if let Err(err) = service.analytics.apply_file_type_projections(&rows) {
                        tracing::error!(
                            count = rows.len(),
                            error = %err,
                            "deferred bulk file.type MIME projection update failed"
                        );
                        let msg = err.to_string();
                        for run_id in touched_runs {
                            failed_runs.entry(run_id).or_insert_with(|| msg.clone());
                        }
                    } else {
                        perf_metrics::add_duckdb_append(t0.elapsed().as_nanos() as u64);
                    }
                };

                let emit_commit = |sub: &SinkSubmission, rows: usize, watermark: u64| {
                    if rows > 0 {
                        perf_metrics::record_first_artifact();
                        service.analytics.set_live_run(&sub.live_run, true);
                        service.publish_nonfatal(
                            &sub.batch.case_id,
                            "ingest.batchCommitted",
                            &json!({
                                "jobId": sub.job_id,
                                "moduleRunId": sub.live_run.id,
                                "techniqueId": sub.live_run.technique_id,
                                "dataSourceId": sub.batch.source_id,
                                "kind": "artifacts",
                                "rows": rows,
                                "watermark": watermark,
                                "batchSequence": sub.batch.batch_sequence,
                            }),
                        );
                    }
                };

                let flush = |pending: &mut Vec<SinkSubmission>,
                             pending_rows: &mut usize,
                             pending_checkpoints: &mut usize,
                             oldest: &mut Option<Instant>,
                             failed_runs: &mut HashMap<String, String>,
                             pending_mime: &mut HashMap<MimeKey, MimeVal>,
                             mime_run_ids: &mut HashSet<String>| {
                    if pending.is_empty() {
                        return;
                    }
                    let submissions = std::mem::take(pending);
                    *pending_rows = 0;
                    *pending_checkpoints = 0;
                    *oldest = None;

                    let mut batch_failed_indices: HashSet<usize> = HashSet::new();
                    let non_empty_indices: Vec<usize> = submissions
                        .iter()
                        .enumerate()
                        .filter_map(|(i, s)| (!s.batch.rows.is_empty()).then_some(i))
                        .collect();
                    if !non_empty_indices.is_empty() {
                        let batches: Vec<ArtifactBatch> = non_empty_indices
                            .iter()
                            .map(|&i| submissions[i].batch.clone())
                            .collect();
                        let t0 = Instant::now();
                        match service
                            .analytics
                            .append_mixed_artifact_batches_deferred_mime(&batches)
                        {
                            Ok(commits) => {
                                perf_metrics::add_duckdb_append(t0.elapsed().as_nanos() as u64);
                                for (&idx, commit) in non_empty_indices.iter().zip(commits.iter()) {
                                    emit_commit(&submissions[idx], commit.rows, commit.watermark);
                                    if !commit.duplicate && commit.rows > 0 {
                                        collect_mime(
                                            &submissions[idx].batch,
                                            pending_mime,
                                            mime_run_ids,
                                        );
                                    }
                                }
                            }
                            Err(coalesced_err) => {
                                if non_empty_indices.len() == 1 {
                                    let idx = non_empty_indices[0];
                                    let sub = &submissions[idx];
                                    tracing::error!(
                                        run_id = %sub.live_run.id,
                                        technique_id = %sub.live_run.technique_id,
                                        error = %coalesced_err,
                                        "async duckdb sink batch append failed"
                                    );
                                    failed_runs
                                        .entry(sub.live_run.id.clone())
                                        .or_insert_with(|| coalesced_err.to_string());
                                    batch_failed_indices.insert(idx);
                                } else {
                                    tracing::warn!(
                                        batches = non_empty_indices.len(),
                                        error = %coalesced_err,
                                        "coalesced duckdb append failed; retrying batches individually"
                                    );
                                    for &idx in &non_empty_indices {
                                        let sub = &submissions[idx];
                                        let single_t0 = Instant::now();
                                        match service
                                            .analytics
                                            .append_mixed_artifact_batches_deferred_mime(
                                                std::slice::from_ref(&sub.batch),
                                            ) {
                                            Ok(commits) => {
                                                perf_metrics::add_duckdb_append(
                                                    single_t0.elapsed().as_nanos() as u64,
                                                );
                                                if let Some(commit) = commits.first() {
                                                    emit_commit(sub, commit.rows, commit.watermark);
                                                    if !commit.duplicate && commit.rows > 0 {
                                                        collect_mime(
                                                            &sub.batch,
                                                            pending_mime,
                                                            mime_run_ids,
                                                        );
                                                    }
                                                }
                                            }
                                            Err(err) => {
                                                tracing::error!(
                                                    run_id = %sub.live_run.id,
                                                    technique_id = %sub.live_run.technique_id,
                                                    error = %err,
                                                    "isolated duckdb batch append failed"
                                                );
                                                failed_runs
                                                    .entry(sub.live_run.id.clone())
                                                    .or_insert_with(|| err.to_string());
                                                batch_failed_indices.insert(idx);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if pending_mime.len() >= 200_000 {
                        flush_mime(pending_mime, mime_run_ids, failed_runs);
                    }

                    // Commit checkpoints strictly AFTER DuckDB commit succeeds so
                    // crash recovery never skips unpersisted artifacts.
                    let mut checkpoints_by_run: HashMap<String, Vec<String>> = HashMap::new();
                    for (idx, sub) in submissions.into_iter().enumerate() {
                        if batch_failed_indices.contains(&idx)
                            || failed_runs.contains_key(&sub.live_run.id)
                        {
                            continue;
                        }
                        if !sub.completed_file_ids.is_empty() {
                            checkpoints_by_run
                                .entry(sub.live_run.id)
                                .or_default()
                                .extend(sub.completed_file_ids);
                        }
                    }
                    for (run_id, file_ids) in checkpoints_by_run {
                        if let Err(err) = service.control.record_completed_inputs(&run_id, &file_ids)
                        {
                            tracing::error!(
                                run_id = %run_id,
                                error = %err,
                                "failed to record completed input checkpoints"
                            );
                            failed_runs
                                .entry(run_id)
                                .or_insert_with(|| err.to_string());
                        }
                    }
                };

                loop {
                    let timeout = oldest
                        .map(|t| coalesce_age.saturating_sub(t.elapsed()))
                        .unwrap_or(Duration::from_millis(100));
                    match receiver.recv_timeout(timeout) {
                        Ok(SinkMessage::Barrier(reply)) => {
                            flush(
                                &mut pending,
                                &mut pending_rows,
                                &mut pending_checkpoints,
                                &mut oldest,
                                &mut failed_runs,
                                &mut pending_mime,
                                &mut mime_run_ids,
                            );
                            flush_mime(&mut pending_mime, &mut mime_run_ids, &mut failed_runs);
                            let _ = reply.send(failed_runs.clone());
                        }
                        Ok(SinkMessage::Submit(sub)) => {
                            if sub.batch.rows.is_empty() && sub.completed_file_ids.is_empty() {
                                continue;
                            }
                            if oldest.is_none() {
                                oldest = Some(Instant::now());
                            }
                            pending_rows += sub.batch.rows.len();
                            pending_checkpoints += sub.completed_file_ids.len();
                            pending.push(sub);
                            let mut pending_barriers = Vec::new();
                            while pending_rows < coalesce_rows && pending_checkpoints < 25_000 {
                                match receiver.try_recv() {
                                    Ok(SinkMessage::Submit(next)) => {
                                        if !next.batch.rows.is_empty()
                                            || !next.completed_file_ids.is_empty()
                                        {
                                            pending_rows += next.batch.rows.len();
                                            pending_checkpoints += next.completed_file_ids.len();
                                            pending.push(next);
                                        }
                                    }
                                    Ok(SinkMessage::Barrier(reply)) => {
                                        pending_barriers.push(reply);
                                        break;
                                    }
                                    Err(_) => break,
                                }
                            }
                            if !pending_barriers.is_empty()
                                || pending_rows >= coalesce_rows
                                || pending_checkpoints >= 25_000
                                || oldest.is_some_and(|t| t.elapsed() >= coalesce_age)
                            {
                                flush(
                                    &mut pending,
                                    &mut pending_rows,
                                    &mut pending_checkpoints,
                                    &mut oldest,
                                    &mut failed_runs,
                                    &mut pending_mime,
                                    &mut mime_run_ids,
                                );
                                if !pending_barriers.is_empty() {
                                    flush_mime(
                                        &mut pending_mime,
                                        &mut mime_run_ids,
                                        &mut failed_runs,
                                    );
                                }
                                for reply in pending_barriers {
                                    let _ = reply.send(failed_runs.clone());
                                }
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if !pending.is_empty()
                                && oldest.is_some_and(|t| t.elapsed() >= coalesce_age)
                            {
                                flush(
                                    &mut pending,
                                    &mut pending_rows,
                                    &mut pending_checkpoints,
                                    &mut oldest,
                                    &mut failed_runs,
                                    &mut pending_mime,
                                    &mut mime_run_ids,
                                );
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            flush(
                                &mut pending,
                                &mut pending_rows,
                                &mut pending_checkpoints,
                                &mut oldest,
                                &mut failed_runs,
                                &mut pending_mime,
                                &mut mime_run_ids,
                            );
                            flush_mime(&mut pending_mime, &mut mime_run_ids, &mut failed_runs);
                            break;
                        }
                    }
                }
                Ok(failed_runs)
            })
            .expect("spawn async-duckdb-sink");
        Self {
            sender: Some(sender),
            handle: Some(handle),
        }
    }

    fn sender(&self) -> mpsc::SyncSender<SinkMessage> {
        self.sender.as_ref().expect("sink open").clone()
    }

    fn flush_barrier(&self) -> AppResult<HashMap<String, String>> {
        let Some(tx) = self.sender.as_ref() else {
            return Ok(HashMap::new());
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(SinkMessage::Barrier(reply_tx))
            .map_err(|_| AppError::Unavailable("async duckdb sink closed".into()))?;
        reply_rx
            .recv()
            .map_err(|_| AppError::Unavailable("async duckdb sink closed".into()))
    }

    fn finish(mut self) -> AppResult<HashMap<String, String>> {
        self.sender.take();
        if let Some(handle) = self.handle.take() {
            return handle
                .join()
                .map_err(|_| AppError::Task("async duckdb sink panicked".into()))?;
        }
        Ok(HashMap::new())
    }
}

/// Pre-read in-memory bytes and/or streaming digests for disk-image files
/// whose matching targets are all in-process scanners (`file.type`,
/// `extension.mismatch`, and default `hash.lookup`). Eliminates temporary
/// `.mstage` files on disk and avoids OS antivirus scanning overhead.
struct InMemoryStreamData {
    prefix: Arc<[u8]>,
    logical_size: u64,
    digests: Option<ComputedInProcessHashes>,
}

struct DirectMemoryCollector {
    prefix: Vec<u8>,
    prefix_limit: usize,
    hasher: Option<StreamingMultiHasher>,
    total_written: u64,
}

impl DirectMemoryCollector {
    fn new(prefix_limit: usize, hash_cfg: Option<&InProcessHashConfig>) -> Self {
        Self {
            prefix: Vec::with_capacity(prefix_limit.min(256 * 1024)),
            prefix_limit,
            hasher: hash_cfg.map(StreamingMultiHasher::new),
            total_written: 0,
        }
    }

    fn finish(self, logical_size: u64) -> InMemoryStreamData {
        InMemoryStreamData {
            prefix: Arc::from(self.prefix.into_boxed_slice()),
            logical_size,
            digests: self.hasher.map(StreamingMultiHasher::finalize),
        }
    }
}

impl Write for DirectMemoryCollector {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.prefix.len() < self.prefix_limit {
            let take = (self.prefix_limit - self.prefix.len()).min(buf.len());
            self.prefix.extend_from_slice(&buf[..take]);
        }
        if let Some(hasher) = &mut self.hasher {
            hasher.update(buf);
        }
        self.total_written = self.total_written.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Shared progress aggregator across all shards of a sharded persistent worker.
/// Prevents individual shards from overwriting SQLite progress with partial
/// 1/N counts and throttles `persist_technique` to at most once per second.
struct SharedWorkerProgress {
    base_processed: u64,
    base_artifacts: u64,
    base_warnings: u64,
    base_elapsed_ms: u64,
    session_started: Instant,
    processed: AtomicU64,
    artifacts: AtomicU64,
    warnings: AtomicU64,
    last_persist: Mutex<Instant>,
    template: ScheduledTechnique,
}

impl SharedWorkerProgress {
    fn new(rec: &ScheduledTechnique, base_elapsed_ms: u64, session_started: Instant) -> Self {
        Self {
            base_processed: rec.job.processed,
            base_artifacts: rec.run.artifact_count,
            base_warnings: rec.job.warning_count,
            base_elapsed_ms,
            session_started,
            processed: AtomicU64::new(0),
            artifacts: AtomicU64::new(0),
            warnings: AtomicU64::new(0),
            last_persist: Mutex::new(Instant::now()),
            template: rec.clone(),
        }
    }

    fn maybe_persist(&self, coord: &IngestService) {
        let Ok(mut guard) = self.last_persist.try_lock() else {
            return;
        };
        if guard.elapsed() < Duration::from_millis(1_000) {
            return;
        }
        *guard = Instant::now();
        drop(guard);

        let mut snap = self.template.clone();
        let proc_now = self
            .base_processed
            .saturating_add(self.processed.load(Ordering::Relaxed));
        let arts_now = self
            .base_artifacts
            .saturating_add(self.artifacts.load(Ordering::Relaxed));
        let warn_now = self
            .base_warnings
            .saturating_add(self.warnings.load(Ordering::Relaxed));
        let elapsed = self
            .base_elapsed_ms
            .saturating_add(self.session_started.elapsed().as_millis() as u64);
        snap.job.processed = proc_now;
        snap.run.processed = proc_now;
        snap.run.artifact_count = arts_now;
        snap.job.warning_count = warn_now;
        snap.run.warning_count = warn_now;
        snap.job.elapsed_ms = elapsed;
        snap.run.elapsed_ms = elapsed;
        if coord.is_technique_defer_requested(&snap.job.id) {
            snap.job.status = "queued".into();
            snap.job.phase = "deferred".into();
            snap.job.message = format!("Moved later in queue ({proc_now} processed so far)");
        } else {
            snap.job.message = format!("Processed {proc_now} technique inputs");
        }
        snap.run.message = snap.job.message.clone();
        coord.persist_technique(&snap);
    }
}

struct StreamEnvelope {
    staged: StagedInput,
    in_memory: Option<Arc<InMemoryStreamData>>,
    _lease: Option<Arc<SharedStagedEntry>>,
}

#[derive(Clone, Copy)]
enum StagingStrategy {
    /// Route B: Each technique copies its own files on a rolling basis.
    PerTechniqueRolling,
    /// Route C1 / E1 / Disk Images: Single-pass fan-out extracts/copies each unique file ONCE with refcount.
    SharedRefcounted,
    /// Route C2 / E2 / E3 / Production Directory: Verified read-only direct path pass-through with fallback to shared staging.
    ZeroCopyDirect,
}

#[derive(Clone, Copy)]
struct StreamingOptions {
    staging: StagingStrategy,
    async_duckdb: bool,
    bulk_promote: bool,
    shard_workers: usize,
    shard_inputs_threshold: usize,
    shard_bytes_threshold: u64,
    allow_inprocess: bool,
}

impl IngestService {
    /// Entrypoint dispatching production hybrid streaming or benchmark routes.
    pub(super) fn run_experimental_route(
        &self,
        route: ExecutionRoute,
        root: Option<&Path>,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
    ) -> TechniqueOutcome {
        struct RouteControlCleanup {
            cancellations: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
            defer_flags: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
            deferrals: Arc<Mutex<HashMap<String, u64>>>,
            job_ids: Vec<String>,
        }
        impl Drop for RouteControlCleanup {
            fn drop(&mut self) {
                if let Ok(mut map) = self.cancellations.lock() {
                    for id in &self.job_ids {
                        map.remove(id);
                    }
                }
                if let Ok(mut map) = self.defer_flags.lock() {
                    for id in &self.job_ids {
                        map.remove(id);
                    }
                }
                if let Ok(mut map) = self.deferrals.lock() {
                    for id in &self.job_ids {
                        map.remove(id);
                    }
                }
            }
        }
        let mut owned_job_ids = Vec::new();
        if route != ExecutionRoute::Baseline
            && let Ok(mut map) = self.technique_cancellations.lock()
        {
            for t in techniques.iter() {
                if !map.contains_key(&t.job.id) {
                    map.insert(t.job.id.clone(), Arc::new(AtomicBool::new(false)));
                    owned_job_ids.push(t.job.id.clone());
                }
            }
        }
        if let Ok(mut flags) = self.technique_defer_flags.lock() {
            for id in &owned_job_ids {
                flags
                    .entry(id.clone())
                    .or_insert_with(|| Arc::new(AtomicBool::new(false)));
            }
        }
        let _route_controls = RouteControlCleanup {
            cancellations: self.technique_cancellations.clone(),
            defer_flags: self.technique_defer_flags.clone(),
            deferrals: self.technique_deferrals.clone(),
            job_ids: owned_job_ids,
        };
        match route {
            ExecutionRoute::Baseline => {
                self.run_selected_techniques_baseline(root, source, techniques, candidates, overflow)
            }
            ExecutionRoute::Production => self.run_production_hybrid(
                root,
                source,
                techniques,
                candidates,
                overflow,
            ),
            ExecutionRoute::FastBatches => {
                self.run_fast_batches_route(root, source, techniques, candidates, overflow)
            }
            ExecutionRoute::PersistentStream => self.run_streaming_route(
                root,
                source,
                techniques,
                candidates,
                overflow,
                StreamingOptions {
                    staging: StagingStrategy::PerTechniqueRolling,
                    async_duckdb: false,
                    bulk_promote: false,
                    shard_workers: 1,
                    shard_inputs_threshold: usize::MAX,
                    shard_bytes_threshold: u64::MAX,
                    allow_inprocess: false,
                },
                None,
            ),
            ExecutionRoute::SharedStageStream => self.run_streaming_route(
                root,
                source,
                techniques,
                candidates,
                overflow,
                StreamingOptions {
                    staging: StagingStrategy::SharedRefcounted,
                    async_duckdb: false,
                    bulk_promote: false,
                    shard_workers: 1,
                    shard_inputs_threshold: usize::MAX,
                    shard_bytes_threshold: u64::MAX,
                    allow_inprocess: false,
                },
                None,
            ),
            ExecutionRoute::ZeroCopyStream => self.run_streaming_route(
                root,
                source,
                techniques,
                candidates,
                overflow,
                StreamingOptions {
                    staging: StagingStrategy::ZeroCopyDirect,
                    async_duckdb: false,
                    bulk_promote: false,
                    shard_workers: 1,
                    shard_inputs_threshold: usize::MAX,
                    shard_bytes_threshold: u64::MAX,
                    allow_inprocess: false,
                },
                None,
            ),
            ExecutionRoute::FullHybridShared => self.run_streaming_route(
                root,
                source,
                techniques,
                candidates,
                overflow,
                StreamingOptions {
                    staging: StagingStrategy::SharedRefcounted,
                    async_duckdb: true,
                    bulk_promote: true,
                    shard_workers: 1,
                    shard_inputs_threshold: usize::MAX,
                    shard_bytes_threshold: u64::MAX,
                    allow_inprocess: false,
                },
                None,
            ),
            ExecutionRoute::FullHybridZeroCopy => self.run_streaming_route(
                root,
                source,
                techniques,
                candidates,
                overflow,
                StreamingOptions {
                    staging: StagingStrategy::ZeroCopyDirect,
                    async_duckdb: true,
                    bulk_promote: true,
                    shard_workers: 1,
                    shard_inputs_threshold: usize::MAX,
                    shard_bytes_threshold: u64::MAX,
                    allow_inprocess: false,
                },
                None,
            ),
            ExecutionRoute::FullHybridSharded => self.run_streaming_route(
                root,
                source,
                techniques,
                candidates,
                overflow,
                StreamingOptions {
                    staging: StagingStrategy::ZeroCopyDirect,
                    async_duckdb: true,
                    bulk_promote: true,
                    shard_workers: DEFAULT_SHARD_WORKERS,
                    shard_inputs_threshold: 64,
                    shard_bytes_threshold: SHARD_BYTES_THRESHOLD,
                    allow_inprocess: false,
                },
                None,
            ),
        }
    }

    /// Production default engine:
    /// - Streams all ordinary file-mode techniques (zero-copy direct for directories,
    ///   parallel 4x single-pass shared staging for disk images), with in-process
    ///   multi-threaded fast-path for `file-type` and `extension-mismatch`, adaptive
    ///   byte/count 4x sharding, coalesced async DuckDB commits, and bulk promotion.
    /// - Delegates specialized companion/producer/Keychain-handoff/adapter techniques
    ///   cleanly to the battle-tested specialized coordinator path, then streams any
    ///   newly derived producer files into downstream techniques!
    fn run_production_hybrid(
        &self,
        root: Option<&Path>,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
    ) -> TechniqueOutcome {
        if techniques.is_empty() {
            return TechniqueOutcome::default();
        }
        let keychain_handoff_active = techniques.iter().any(|t| {
            matches!(
                t.definition.manifest.id.as_str(),
                "org.martyrdom.browser.chromium"
                    if t.run_config.chromium_use_recovered_keychain_secret
            ) || matches!(
                t.definition.manifest.id.as_str(),
                "org.martyrdom.chat.electron-secrets"
                    if t.run_config.electron_use_recovered_keychain_secret
            )
        });

        let mut specialized_indices = Vec::new();
        let mut streamable_indices = Vec::new();

        for (idx, t) in techniques.iter().enumerate() {
            let id = &t.definition.manifest.id;
            let has_registry_hive = !skip_ordinary_companions(id)
                && candidates
                    .get(id)
                    .is_some_and(|list| list.iter().any(|c| is_registry_hive_candidate(&c.relative_path)));
            let is_specialized = t.definition.manifest.mode != TechniqueMode::File
                || needs_specialized_staging(id)
                || has_registry_hive
                || (keychain_handoff_active && id == "org.martyrdom.macos.keychain")
                || t.run_config.firefox_primary_password.is_some();
            if is_specialized {
                specialized_indices.push(idx);
            } else {
                streamable_indices.push(idx);
            }
        }

        // Fast path: if every selected technique is streamable (the common case for
        // broad scans and most multi-technique analyses), run the pure streaming engine!
        let opts = StreamingOptions {
            staging: if root.is_some() {
                StagingStrategy::ZeroCopyDirect
            } else {
                StagingStrategy::SharedRefcounted
            },
            async_duckdb: true,
            bulk_promote: true,
            shard_workers: DEFAULT_SHARD_WORKERS,
            shard_inputs_threshold: SHARD_INPUTS_THRESHOLD,
            shard_bytes_threshold: SHARD_BYTES_THRESHOLD,
            allow_inprocess: true,
        };

        if specialized_indices.is_empty() {
            return self.run_streaming_route(
                root,
                source,
                techniques,
                candidates,
                overflow,
                opts,
                None,
            );
        }

        if streamable_indices.is_empty() {
            return self.run_selected_techniques_baseline(
                root, source, techniques, candidates, overflow,
            );
        }

        // Mixed run (streamable + specialized/producers/Keychain):
        // 1. If any producer exists, run specialized techniques first if they produce
        //    derived files, OR run streamable non-MIME techniques immediately so
        //    `file-type` classifies existing files first, then run specialized techniques,
        //    then feed any derived files into streamable techniques.
        let has_producers = specialized_indices
            .iter()
            .any(|&i| technique_supports_derived_files(&techniques[i].definition.manifest.id));
        let has_classifier_streamable = streamable_indices
            .iter()
            .any(|&i| techniques[i].definition.manifest.id == "org.martyrdom.file.type");

        let mut aggregate = TechniqueOutcome::default();

        // Phase A: Run streamable techniques on all currently indexed files right away
        // (unless producers exist and will emit derived files that streamable techniques
        // also need to process — in which case we still run `file-type` + immediate
        // techniques now, and if derived files are produced we do a clean derived pass!).
        let mut streamable_subset: Vec<ScheduledTechnique> = streamable_indices
            .iter()
            .map(|&i| ScheduledTechnique {
                definition: techniques[i].definition.clone(),
                job: techniques[i].job.clone(),
                run: techniques[i].run.clone(),
                run_config: std::mem::take(&mut techniques[i].run_config),
            })
            .collect();
        let mut streamable_candidates = HashMap::new();
        let mut streamable_overflow = HashMap::new();
        for t in &streamable_subset {
            let id = &t.definition.manifest.id;
            if let Some(c) = candidates.remove(id) {
                streamable_candidates.insert(id.clone(), c);
            }
            if let Some(&ov) = overflow.get(id) {
                streamable_overflow.insert(id.clone(), ov);
            }
        }

        // When producers are present, run them first if no classifier is in streamable,
        // otherwise run classifier/streamable first so MIME projections exist for producers,
        // then run producers + specialized, then run a derived pass if any derived files arrived!
        let _ = (has_producers, has_classifier_streamable);
        let mut phase_a_deferred_local: HashMap<usize, Vec<TechniqueCandidate>> = HashMap::new();
        let phase_a_out = self.run_streaming_route(
            root,
            source,
            &mut streamable_subset,
            &mut streamable_candidates,
            &streamable_overflow,
            opts,
            Some(&mut phase_a_deferred_local),
        );
        merge_outcome(&mut aggregate, phase_a_out);
        let mut phase_a_deferred: HashMap<usize, Vec<TechniqueCandidate>> = HashMap::new();
        for (local_idx, remaining) in phase_a_deferred_local {
            phase_a_deferred.insert(streamable_indices[local_idx], remaining);
        }
        for (&orig_idx, updated) in streamable_indices.iter().zip(streamable_subset.into_iter()) {
            techniques[orig_idx] = updated;
        }
        if self.is_shutting_down()
            || techniques.first().is_some_and(|t| self.technique_cancelled(t))
        {
            return aggregate;
        }

        // Phase B: Run specialized techniques (producers, DPAPI/companion, Keychain handoff, adapters).
        let mut specialized_subset: Vec<ScheduledTechnique> = specialized_indices
            .iter()
            .map(|&i| ScheduledTechnique {
                definition: techniques[i].definition.clone(),
                job: techniques[i].job.clone(),
                run: techniques[i].run.clone(),
                run_config: std::mem::take(&mut techniques[i].run_config),
            })
            .collect();
        let mut specialized_candidates = HashMap::new();
        let mut specialized_overflow = HashMap::new();
        for t in &specialized_subset {
            let id = &t.definition.manifest.id;
            if let Some(c) = candidates.remove(id) {
                specialized_candidates.insert(id.clone(), c);
            }
            if let Some(&ov) = overflow.get(id) {
                specialized_overflow.insert(id.clone(), ov);
            }
        }
        // If `file-type` ran in Phase A and any specialized technique has a MIME selector,
        // refresh its candidates from the newly updated catalog!
        let mime_spec_templates: Vec<ScheduledTechnique> = specialized_subset
            .iter()
            .filter(|t| {
                t.definition
                    .manifest
                    .selectors
                    .iter()
                    .any(|s| s.mime_type.is_some())
            })
            .cloned()
            .collect();
        if !mime_spec_templates.is_empty() {
            if let Ok((refreshed, _)) =
                self.collect_indexed_candidates(source, &mime_spec_templates)
            {
                for (id, list) in refreshed {
                    specialized_candidates.insert(id, list);
                }
            }
        }
        let phase_b_out = self.run_selected_techniques_baseline(
            root,
            source,
            &mut specialized_subset,
            &mut specialized_candidates,
            &specialized_overflow,
        );
        let derived_children = phase_b_out.derived.clone();
        merge_outcome(&mut aggregate, phase_b_out);
        for (&orig_idx, updated) in specialized_indices.iter().zip(specialized_subset.into_iter()) {
            techniques[orig_idx] = updated;
        }
        if self.is_shutting_down()
            || techniques.first().is_some_and(|t| self.technique_cancelled(t))
        {
            return aggregate;
        }

        // Phase C: If producers emitted derived files, route them into matching streamable
        // techniques in a fast follow-up streaming pass (skipping original already-processed files)!
        if !derived_children.is_empty() {
            let mut derived_map: HashMap<String, Vec<TechniqueCandidate>> = HashMap::new();
            let stream_defs: Vec<TechniqueDefinition> = streamable_indices
                .iter()
                .map(|&i| techniques[i].definition.clone())
                .collect();
            let stream_matchers: Vec<_> = stream_defs
                .iter()
                .map(TechniqueDefinition::prepared_matcher)
                .collect();
            let catalog_matcher = PreparedCatalogMatcher::new(&stream_matchers);
            let mut matched_pos = Vec::new();
            for child in &derived_children {
                let prepared = PreparedFileMatch::new(&child.relative_path, &child.relative_path);
                let mime = mime_for_candidate(child);
                catalog_matcher.matching_indices_into(&prepared, &mime, child.size, &mut matched_pos);
                for &pos in &matched_pos {
                    derived_map
                        .entry(stream_defs[pos].manifest.id.clone())
                        .or_default()
                        .push(child.clone());
                }
            }
            let mut rerun_indices = Vec::new();
            for &i in &streamable_indices {
                let id = &techniques[i].definition.manifest.id;
                let has_derived = derived_map.get(id).is_some_and(|v| !v.is_empty());
                if !has_derived {
                    continue;
                }
                if let Some(pending) = phase_a_deferred.get_mut(&i) {
                    if let Some(extra) = derived_map.remove(id) {
                        pending.extend(extra);
                    }
                } else {
                    rerun_indices.push(i);
                }
            }
            if !rerun_indices.is_empty() {
                let mut rerun_subset: Vec<ScheduledTechnique> = rerun_indices
                    .iter()
                    .map(|&i| techniques[i].clone())
                    .collect();
                let phase_c_out = self.run_streaming_route(
                    root,
                    source,
                    &mut rerun_subset,
                    &mut derived_map,
                    &HashMap::new(),
                    opts,
                    None,
                );
                merge_outcome(&mut aggregate, phase_c_out);
                for (&orig_idx, updated) in rerun_indices.iter().zip(rerun_subset.into_iter()) {
                    techniques[orig_idx] = updated;
                }
            }
        }

        // Phase D: Resume any streamable techniques that the examiner deferred
        // earlier during Phase A, now that all non-deferred & specialized work finished.
        if !phase_a_deferred.is_empty() {
            let mut deferred_order: Vec<(usize, Vec<TechniqueCandidate>)> =
                phase_a_deferred.into_iter().collect();
            deferred_order.sort_by_key(|(idx, _)| self.technique_defer_rank(&techniques[*idx].job.id));
            let mut deferred_indices = Vec::with_capacity(deferred_order.len());
            let mut deferred_subset = Vec::with_capacity(deferred_order.len());
            let mut deferred_candidates = HashMap::new();
            for (orig_idx, remaining) in deferred_order {
                self.clear_technique_defer_flag(&techniques[orig_idx].job.id);
                let id = techniques[orig_idx].definition.manifest.id.clone();
                deferred_candidates.insert(id, remaining);
                deferred_indices.push(orig_idx);
                deferred_subset.push(techniques[orig_idx].clone());
            }
            let phase_d_out = self.run_streaming_route(
                root,
                source,
                &mut deferred_subset,
                &mut deferred_candidates,
                &streamable_overflow,
                opts,
                None,
            );
            merge_outcome(&mut aggregate, phase_d_out);
            for (&orig_idx, updated) in deferred_indices.iter().zip(deferred_subset.into_iter()) {
                techniques[orig_idx] = updated;
            }
        }

        aggregate
    }

    /// Route D: Keep batched worker-per-batch execution, but remove:
    /// 1) `heavy_sources` 1-per-source serialization lock
    /// 2) `capacity::slots()` 2 -> +1/s cold ramp
    /// 3) `active_nodes > 1` batch cap shrinking (256 -> 4096)
    /// 4) blocking MIME-independent techniques behind `file-type`
    /// 5) excessive SQLite `persist_technique` writes per batch
    fn run_fast_batches_route(
        &self,
        root: Option<&Path>,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
    ) -> TechniqueOutcome {
        let Some(root) = root else {
            return self.run_selected_techniques_baseline(
                None, source, techniques, candidates, overflow,
            );
        };
        let slots = fast_slot_count();
        let classifier_idx = techniques
            .iter()
            .position(|t| t.definition.manifest.id == "org.martyrdom.file.type");

        let mut mime_dep_indices = Vec::new();
        let mut immediate_indices = Vec::new();
        for (i, t) in techniques.iter().enumerate() {
            let needs_mime = classifier_idx.is_some()
                && Some(i) != classifier_idx
                && defers_for_file_type_classification(&t.definition);
            if needs_mime {
                mime_dep_indices.push(i);
            } else {
                immediate_indices.push(i);
            }
        }

        let mut aggregate = TechniqueOutcome::default();
        self.run_batched_group_parallel(
            root,
            source,
            techniques,
            &immediate_indices,
            candidates,
            overflow,
            slots,
            &mut aggregate,
        );

        if !mime_dep_indices.is_empty() {
            let templates: Vec<ScheduledTechnique> =
                mime_dep_indices.iter().map(|&i| techniques[i].clone()).collect();
            let t0 = Instant::now();
            if let Ok((mut refreshed, _)) = self.collect_indexed_candidates(source, &templates) {
                perf_metrics::add_selection(t0.elapsed().as_nanos() as u64);
                for (k, v) in refreshed.drain() {
                    candidates.insert(k, v);
                }
            }
            self.run_batched_group_parallel(
                root,
                source,
                techniques,
                &mime_dep_indices,
                candidates,
                overflow,
                slots,
                &mut aggregate,
            );
        }

        aggregate
    }

    #[allow(clippy::too_many_arguments)]
    fn run_batched_group_parallel(
        &self,
        root: &Path,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        indices: &[usize],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
        slots: usize,
        aggregate: &mut TechniqueOutcome,
    ) {
        let mut work_queue = VecDeque::new();
        for &idx in indices {
            let id = techniques[idx].definition.manifest.id.clone();
            let matched = candidates.remove(&id).unwrap_or_default();
            let dropped = overflow.get(&id).copied().unwrap_or(0);
            if matched.is_empty() {
                if techniques[idx].definition.manifest.mode == TechniqueMode::File
                    && id != "org.martyrdom.photorec.carver"
                {
                    self.finish_technique(
                        &mut techniques[idx],
                        "skipped",
                        "no-matching-inputs",
                        "No indexed files matched this technique's selectors",
                        None,
                    );
                }
                continue;
            }
            let record = techniques[idx].clone();
            work_queue.push_back((idx, record, matched, dropped));
        }

        if work_queue.is_empty() {
            return;
        }

        let queue = Mutex::new(work_queue);
        let results: Mutex<Vec<(usize, ScheduledTechnique, TechniqueOutcome)>> =
            Mutex::new(Vec::new());
        let worker_count = slots.min(indices.len().max(1));

        thread::scope(|scope| {
            for _ in 0..worker_count {
                let queue_ref = &queue;
                let results_ref = &results;
                let coord = self.clone();
                scope.spawn(move || {
                    loop {
                        let next = { queue_ref.lock().unwrap().pop_front() };
                        let Some((idx, mut record, matched, dropped)) = next else {
                            break;
                        };
                        let outcome = coord.run_single_technique_large_batches(
                            root,
                            source,
                            &mut record,
                            matched,
                            dropped,
                        );
                        results_ref.lock().unwrap().push((idx, record, outcome));
                    }
                });
            }
        });

        for (idx, record, outcome) in results.into_inner().unwrap() {
            techniques[idx] = record;
            aggregate.processed += outcome.processed;
            aggregate.artifacts += outcome.artifacts;
            aggregate.warnings += outcome.warnings;
        }
    }

    fn run_single_technique_large_batches(
        &self,
        root: &Path,
        source: &DataSourceRecord,
        technique: &mut ScheduledTechnique,
        matched: Vec<TechniqueCandidate>,
        dropped: u64,
    ) -> TechniqueOutcome {
        let technique_id = technique.definition.manifest.id.clone();
        match optional_technique_preflight(&technique_id, || {
            self.technique_start_config(
                technique,
                technique_supports_derived_files(&technique_id).then_some(Path::new("")),
            )
        }) {
            Ok(Some(completion)) => {
                self.finish_technique(
                    technique,
                    &completion.status,
                    &completion.phase,
                    &completion.message,
                    completion.error,
                );
                return TechniqueOutcome::default();
            }
            Ok(None) => {}
            Err(error) => {
                let msg = error.to_string();
                self.finish_technique(
                    technique,
                    "failed",
                    "execution-failed",
                    &msg,
                    Some(msg.clone()),
                );
                return TechniqueOutcome {
                    warnings: 1,
                    ..TechniqueOutcome::default()
                };
            }
        }
        let Some(executable) = self.resolve_technique_executable(&technique.definition) else {
            self.finish_technique(
                technique,
                "skipped",
                "runner-unavailable",
                "Technique executable unavailable",
                None,
            );
            return TechniqueOutcome {
                warnings: 1,
                ..TechniqueOutcome::default()
            };
        };
        let prefix_bytes = materialization_prefix_bytes(&technique_id);
        let stage_limit =
            technique_input_byte_limit(technique, self.config.max_technique_stage_bytes)
                .min(EXECUTION_QUANTUM_BYTES);
        let batch_cap = 4_096usize.min(self.config.max_technique_inputs);
        let (batches, oversized) = super::partition_candidates_by_size(
            matched,
            batch_cap,
            stage_limit,
            |c| prefix_bytes.map_or(c.size, |l| c.size.min(l)),
        );

        let total_inputs: u64 = batches.iter().map(|b| b.len() as u64).sum();
        technique.job.status = "running".into();
        technique.job.phase = "parsing".into();
        technique.job.total = Some(total_inputs);
        technique.job.started_at = Some(now());
        technique.job.warning_count += oversized + dropped;
        technique.run.status = "running".into();
        technique.run.started_at = technique.job.started_at.clone();
        technique.run.warning_count = technique.job.warning_count;

        let mut total_outcome = TechniqueOutcome::default();
        let mut successful_batches = 0u64;
        let mut failed: Option<String> = None;

        for (batch_idx, batch) in batches.into_iter().enumerate() {
            if self.technique_cancelled(technique) {
                failed = Some(ANALYSIS_CANCELLED.into());
                break;
            }
            let stage = match self.stage_technique_inputs_execution(
                root,
                source,
                technique,
                &batch,
                batch_idx,
            ) {
                Ok(s) => s,
                Err(err) => {
                    failed = Some(format!("Could not stage worker batch: {err}"));
                    break;
                }
            };
            if stage.staged.is_empty() {
                let _ = fs::remove_dir_all(&stage.stage_root);
                continue;
            }
            let protocol_run_id = format!("{}:batch-{batch_idx:06}", technique.run.id);
            let controlled_output_root =
                technique_supports_derived_files(&technique_id).then(|| stage.stage_root.join("output"));
            match self.execute_technique(
                source,
                technique,
                &executable,
                &protocol_run_id,
                &stage.staged,
                controlled_output_root,
            ) {
                Ok(outcome) => {
                    if outcome.processed > 0 && !outcome.all_rejected() {
                        successful_batches += 1;
                    }
                    total_outcome.processed += outcome.processed;
                    total_outcome.artifacts += outcome.artifacts;
                    total_outcome.warnings += outcome.warnings;
                }
                Err(err) => {
                    failed = Some(format!("Technique worker failed: {err}"));
                }
            }
            let t_clean = Instant::now();
            let _ = fs::remove_dir_all(&stage.stage_root);
            perf_metrics::add_cleanup(t_clean.elapsed().as_nanos() as u64);
            if failed.is_some() {
                break;
            }
        }
        self.remove_technique_stage_root(source, technique);

        if self.technique_cancelled(technique) {
            self.finish_technique(technique, "cancelled", "cancelled", ANALYSIS_CANCELLED, None);
        } else if let Some(msg) = failed {
            self.finish_technique(technique, "failed", "failed", &msg, Some(msg.clone()));
            total_outcome.warnings += 1;
        } else if successful_batches == 0 {
            self.finish_technique(
                technique,
                "skipped",
                "inputs-rejected",
                "No inputs could be parsed",
                None,
            );
        } else {
            let msg = format!(
                "Processed {} inputs in {} fast batches and committed {} artifacts",
                technique.run.processed, successful_batches, technique.run.artifact_count
            );
            self.finish_technique(technique, "complete", "complete", &msg, None);
        }
        total_outcome
    }

    /// Unified streaming engine supporting BOTH directory sources (`Some(root)`)
    /// and disk-image sources (`None`)!
    #[allow(clippy::too_many_arguments)]
    fn run_streaming_route(
        &self,
        root: Option<&Path>,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
        opts: StreamingOptions,
        defer_to_caller: Option<&mut HashMap<usize, Vec<TechniqueCandidate>>>,
    ) -> TechniqueOutcome {
        // For disk images, PerTechniqueRolling falls back to SharedRefcounted so
        // every image file is extracted once rather than redundantly per technique.
        let effective_staging = if root.is_none() {
            StagingStrategy::SharedRefcounted
        } else {
            opts.staging
        };
        let opts = StreamingOptions {
            staging: effective_staging,
            ..opts
        };

        let async_sink = opts.async_duckdb.then(|| {
            AsyncArtifactSink::spawn(
                self.clone(),
                self.config.ingest_batch_rows.max(25_000),
                Duration::from_millis(3_000),
            )
        });
        let sink_tx = async_sink.as_ref().map(|s| s.sender());

        let classifier_idx = techniques
            .iter()
            .position(|t| t.definition.manifest.id == "org.martyrdom.file.type");

        let mut mime_dep_indices = Vec::new();
        let mut active_indices = Vec::new();
        let mut skipped_indices = Vec::new();
        let mut fallback_mime_candidates: HashMap<usize, Vec<TechniqueCandidate>> = HashMap::new();

        for (i, t) in techniques.iter_mut().enumerate() {
            let id = t.definition.manifest.id.clone();
            if self.technique_cancelled(t) {
                self.finish_technique(t, "cancelled", "cancelled", ANALYSIS_CANCELLED, None);
                continue;
            }
            if t.definition.manifest.mode != TechniqueMode::File
                || id == "org.martyrdom.photorec.carver"
            {
                skipped_indices.push((i, "runner-unsupported", "Unsupported in file streaming mode"));
                continue;
            }
            match optional_technique_preflight(&id, || {
                self.technique_start_config(
                    t,
                    technique_supports_derived_files(&id).then_some(Path::new("")),
                )
            }) {
                Ok(Some(completion)) => {
                    self.finish_technique(
                        t,
                        &completion.status,
                        &completion.phase,
                        &completion.message,
                        completion.error,
                    );
                    continue;
                }
                Ok(None) => {}
                Err(error) => {
                    let msg = error.to_string();
                    self.finish_technique(
                        t,
                        "failed",
                        "execution-failed",
                        &msg,
                        Some(msg.clone()),
                    );
                    continue;
                }
            }
            let needs_mime = classifier_idx.is_some()
                && Some(i) != classifier_idx
                && defers_for_file_type_classification(&t.definition);
            if needs_mime {
                if let Some(orig) = candidates.remove(&id) {
                    fallback_mime_candidates.insert(i, orig);
                }
                mime_dep_indices.push(i);
            } else if candidates.get(&id).is_some_and(|v| !v.is_empty())
                || t.run.processed > 0
            {
                active_indices.push(i);
            } else {
                skipped_indices.push((
                    i,
                    "no-matching-inputs",
                    "No indexed files matched this technique's selectors",
                ));
            }
        }

        for (idx, phase, msg) in skipped_indices {
            self.finish_technique(&mut techniques[idx], "skipped", phase, msg, None);
        }

        let mime_dep_defs: Vec<TechniqueDefinition> = mime_dep_indices
            .iter()
            .map(|&i| techniques[i].definition.clone())
            .collect();
        let mime_dep_matchers: Vec<_> = mime_dep_defs
            .iter()
            .map(TechniqueDefinition::prepared_matcher)
            .collect();
        let mime_catalog_matcher = PreparedCatalogMatcher::new(&mime_dep_matchers);

        let mut aggregate = TechniqueOutcome::default();
        let mut discovered_mime_candidates: HashMap<usize, Vec<(TechniqueCandidate, String)>> =
            HashMap::new();
        let mut promoted_runs: Vec<(usize, String, String, String)> = Vec::new();
        let mut deferred_waves: HashMap<usize, Vec<TechniqueCandidate>> = HashMap::new();

        // Partition active non-MIME techniques into execution tiers so small targeted
        // forensic parsers finish in seconds and `file.type` (64 KiB prefix only!)
        // finishes in minutes without waiting on multi-hour tasks (`audio.transcription`,
        // `windows.shadow-copies`, full-disk `hash.lookup` / `malware.scanner`).
        let mut wave0_fast_targeted = Vec::new();
        let mut wave1_classifiers = Vec::new();
        let mut wave3_heavy_inproc = Vec::new();
        let mut wave3_heavy_external = Vec::new();
        for &idx in &active_indices {
            let id = &techniques[idx].definition.manifest.id;
            let list = candidates.get(id).map(Vec::as_slice).unwrap_or(&[]);
            let has_prefix_cap = materialization_prefix_bytes(id).is_some();
            match classify_streaming_wave_tier(id, list, has_prefix_cap) {
                StreamingWaveTier::FastTargeted => wave0_fast_targeted.push(idx),
                StreamingWaveTier::FastClassifier => wave1_classifiers.push(idx),
                StreamingWaveTier::HeavyInProcess => wave3_heavy_inproc.push(idx),
                StreamingWaveTier::HeavyExternal => wave3_heavy_external.push(idx),
            }
        }

        let run_wave = |wave_indices: &[usize],
                        is_classifier_wave: bool,
                        allow_defer: bool,
                        techniques: &mut [ScheduledTechnique],
                        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
                        discovered_mime_candidates: &mut HashMap<usize, Vec<(TechniqueCandidate, String)>>,
                        promoted_runs: &mut Vec<(usize, String, String, String)>,
                        deferred_waves: &mut HashMap<usize, Vec<TechniqueCandidate>>,
                        aggregate: &mut TechniqueOutcome| {
            if wave_indices.is_empty()
                || self.is_shutting_down()
                || techniques.first().is_some_and(|t| self.technique_cancelled(t))
            {
                return;
            }
            let wave_classifier = if is_classifier_wave { classifier_idx } else { None };
            let wave_mime_deps: &[usize] = if is_classifier_wave { &mime_dep_indices } else { &[] };
            let mut unused = HashMap::new();
            let mime_sink = if is_classifier_wave {
                discovered_mime_candidates
            } else {
                &mut unused
            };
            match opts.staging {
                StagingStrategy::PerTechniqueRolling => {
                    if let Some(dir_root) = root {
                        self.run_streaming_per_technique(
                            dir_root,
                            source,
                            techniques,
                            wave_indices,
                            candidates,
                            overflow,
                            &opts,
                            sink_tx.as_ref(),
                            wave_classifier,
                            wave_mime_deps,
                            &mime_catalog_matcher,
                            mime_sink,
                            promoted_runs,
                            aggregate,
                        );
                    }
                }
                StagingStrategy::SharedRefcounted | StagingStrategy::ZeroCopyDirect => {
                    self.run_streaming_single_pass_fanout(
                        root,
                        source,
                        techniques,
                        wave_indices,
                        candidates,
                        overflow,
                        &opts,
                        sink_tx.as_ref(),
                        wave_classifier,
                        wave_mime_deps,
                        &mime_catalog_matcher,
                        mime_sink,
                        promoted_runs,
                        aggregate,
                        allow_defer.then_some(deferred_waves),
                    );
                }
            }
        };

        let flush_and_promote_wave = |techniques: &mut [ScheduledTechnique],
                                      promoted_runs: &mut Vec<(usize, String, String, String)>,
                                      aggregate: &mut TechniqueOutcome| {
            if !opts.bulk_promote || promoted_runs.is_empty() {
                return;
            }
            let failed_runs = match async_sink.as_ref() {
                Some(sink) => match sink.flush_barrier() {
                    Ok(map) => map,
                    Err(err) => {
                        let msg = err.to_string();
                        tracing::error!(error = %msg, "async duckdb sink barrier failed");
                        aggregate.warnings += 1;
                        let drained = std::mem::take(promoted_runs);
                        for (idx, _, _, _) in drained {
                            let t = &mut techniques[idx];
                            self.finish_technique(
                                t,
                                "failed",
                                "artifact-commit-failed",
                                &msg,
                                Some(msg.clone()),
                            );
                        }
                        return;
                    }
                },
                None => HashMap::new(),
            };
            self.promote_completed_streaming_runs(
                source,
                techniques,
                std::mem::take(promoted_runs),
                &failed_runs,
                aggregate,
            );
        };

        let has_later_work = defer_to_caller.is_some()
            || !wave1_classifiers.is_empty()
            || !mime_dep_indices.is_empty()
            || !wave3_heavy_inproc.is_empty()
            || !wave3_heavy_external.is_empty();

        // Wave 0: Fast targeted non-MIME forensic techniques (browsers, prefetch, DPAPI,
        // event logs, Discord, LevelDB, OneDrive, etc.). Completes and promotes immediately!
        run_wave(
            &wave0_fast_targeted,
            false,
            has_later_work || wave0_fast_targeted.len() > 1,
            techniques,
            candidates,
            &mut discovered_mime_candidates,
            &mut promoted_runs,
            &mut deferred_waves,
            &mut aggregate,
        );
        flush_and_promote_wave(techniques, &mut promoted_runs, &mut aggregate);

        // Wave 1: Fast prefix-only classifiers (`file.type`, `extension.mismatch`).
        // Decoupled from full-file hash/malware/audio/VSS so 571k files classify on
        // 64 KiB prefixes alone and unlock Wave 2 MIME techniques in minutes!
        run_wave(
            &wave1_classifiers,
            true,
            defer_to_caller.is_some()
                || !mime_dep_indices.is_empty()
                || !wave3_heavy_inproc.is_empty()
                || !wave3_heavy_external.is_empty()
                || wave1_classifiers.len() > 1,
            techniques,
            candidates,
            &mut discovered_mime_candidates,
            &mut promoted_runs,
            &mut deferred_waves,
            &mut aggregate,
        );
        flush_and_promote_wave(techniques, &mut promoted_runs, &mut aggregate);

        // Wave 2: MIME-dependent techniques unlocked by `file.type`, split into
        // Wave 2A (fast MIME techniques, run immediately), heavy in-process MIME
        // techniques (merged into Wave 3A so they share ONE zero-temp-file pass with
        // hash.lookup / malware.scanner / image.perceptual), and heavy external MIME
        // techniques (deferred to Wave 3B).
        let mut wave2_heavy_mime_inproc = Vec::new();
        let mut wave2_heavy_mime_external = Vec::new();
        if !mime_dep_indices.is_empty()
            && !self.is_shutting_down()
            && !techniques.first().is_some_and(|t| self.technique_cancelled(t))
        {
            let mut wave2_fast_mime = Vec::new();
            for &idx in &mime_dep_indices {
                if self.technique_cancelled(&techniques[idx])
                    || self.is_technique_cancel_requested(&techniques[idx].job.id)
                {
                    self.finish_technique(
                        &mut techniques[idx],
                        "cancelled",
                        "cancelled",
                        ANALYSIS_CANCELLED,
                        None,
                    );
                    continue;
                }
                let id = techniques[idx].definition.manifest.id.clone();
                let is_firmware = id == "org.martyrdom.firmware.layout";
                let mut seen = HashSet::new();
                let mut list = Vec::new();
                for (cand, detected_mime) in
                    discovered_mime_candidates.remove(&idx).unwrap_or_default()
                {
                    if seen.insert(cand.file_id.clone())
                        && (!is_firmware
                            || (cand.size >= 12 && !is_non_firmware_mime(&detected_mime)))
                    {
                        list.push(cand);
                    }
                }
                for cand in fallback_mime_candidates.remove(&idx).unwrap_or_default() {
                    if seen.insert(cand.file_id.clone())
                        && (!is_firmware
                            || (cand.size >= 12
                                && !is_non_firmware_mime(&mime_for_candidate(&cand))))
                    {
                        list.push(cand);
                    }
                }
                if list.is_empty() {
                    self.finish_technique(
                        &mut techniques[idx],
                        "skipped",
                        "no-matching-inputs",
                        "No indexed files matched this technique's MIME selectors",
                        None,
                    );
                } else {
                    let has_prefix_cap = materialization_prefix_bytes(&id).is_some();
                    let tier = classify_streaming_wave_tier(&id, &list, has_prefix_cap);
                    candidates.insert(id, list);
                    match tier {
                        StreamingWaveTier::FastTargeted | StreamingWaveTier::FastClassifier => {
                            wave2_fast_mime.push(idx);
                        }
                        StreamingWaveTier::HeavyInProcess => {
                            wave2_heavy_mime_inproc.push(idx);
                        }
                        StreamingWaveTier::HeavyExternal => {
                            wave2_heavy_mime_external.push(idx);
                        }
                    }
                }
            }
            if !wave2_fast_mime.is_empty() {
                run_wave(
                    &wave2_fast_mime,
                    false,
                    defer_to_caller.is_some()
                        || !wave2_heavy_mime_inproc.is_empty()
                        || !wave2_heavy_mime_external.is_empty()
                        || !wave3_heavy_inproc.is_empty()
                        || !wave3_heavy_external.is_empty()
                        || wave2_fast_mime.len() > 1,
                    techniques,
                    candidates,
                    &mut discovered_mime_candidates,
                    &mut promoted_runs,
                    &mut deferred_waves,
                    &mut aggregate,
                );
                flush_and_promote_wave(techniques, &mut promoted_runs, &mut aggregate);
            }
        }

        // Either hand trailing heavy waves (plus any examiner-deferred techniques) back
        // to `run_production_hybrid` so Phase B specialized techniques (Registry, USN,
        // MFT, DPAPI/Keychain, producers) & Phase C derived files finish BEFORE any
        // multi-hour trailing scan, or execute Wave 3A (bulk in-process) then Wave 3B
        // (heavy external workers) right here.
        if let Some(caller_deferred) = defer_to_caller {
            for idx in wave3_heavy_inproc
                .into_iter()
                .chain(wave2_heavy_mime_inproc.into_iter())
                .chain(wave3_heavy_external.into_iter())
                .chain(wave2_heavy_mime_external.into_iter())
            {
                let id = &techniques[idx].definition.manifest.id;
                if let Some(list) = candidates.remove(id)
                    && !list.is_empty()
                {
                    deferred_waves.entry(idx).or_default().extend(list);
                }
            }
            caller_deferred.extend(deferred_waves);
        } else {
            // Wave 3A: Bulk in-process full-file scanners (`hash.lookup`, `malware.scanner`,
            // `image.perceptual`, `encryption.detection`, `picture.analyzer`) sharing ONE
            // zero-temp-file E01 pass, completely isolated from slow external workers.
            wave3_heavy_inproc.extend(wave2_heavy_mime_inproc);
            if !wave3_heavy_inproc.is_empty()
                && !self.is_shutting_down()
                && !techniques.first().is_some_and(|t| self.technique_cancelled(t))
            {
                run_wave(
                    &wave3_heavy_inproc,
                    false,
                    !wave3_heavy_external.is_empty()
                        || !wave2_heavy_mime_external.is_empty()
                        || !deferred_waves.is_empty()
                        || wave3_heavy_inproc.len() > 1,
                    techniques,
                    candidates,
                    &mut discovered_mime_candidates,
                    &mut promoted_runs,
                    &mut deferred_waves,
                    &mut aggregate,
                );
                flush_and_promote_wave(techniques, &mut promoted_runs, &mut aggregate);
            }

            // Wave 3B: Heavy external workers (`windows.shadow-copies`, `audio.transcription`,
            // `windows.mft`, `object.detection`, etc.) with non-blocking spillover.
            let mut heavy_external_all = wave3_heavy_external;
            heavy_external_all.extend(wave2_heavy_mime_external);
            if !heavy_external_all.is_empty()
                && !self.is_shutting_down()
                && !techniques.first().is_some_and(|t| self.technique_cancelled(t))
            {
                run_wave(
                    &heavy_external_all,
                    false,
                    !deferred_waves.is_empty() || heavy_external_all.len() > 1,
                    techniques,
                    candidates,
                    &mut discovered_mime_candidates,
                    &mut promoted_runs,
                    &mut deferred_waves,
                    &mut aggregate,
                );
                flush_and_promote_wave(techniques, &mut promoted_runs, &mut aggregate);
            }

            while !deferred_waves.is_empty()
                && !self.is_shutting_down()
                && !techniques.first().is_some_and(|t| self.technique_cancelled(t))
            {
                let mut ordered: Vec<(usize, Vec<TechniqueCandidate>)> =
                    std::mem::take(&mut deferred_waves).into_iter().collect();
                ordered.sort_by_key(|(idx, _)| self.technique_defer_rank(&techniques[*idx].job.id));
                let mut resume_indices = Vec::new();
                for (idx, remaining) in ordered {
                    if self.technique_cancelled(&techniques[idx])
                        || self.is_technique_cancel_requested(&techniques[idx].job.id)
                    {
                        self.finish_technique(
                            &mut techniques[idx],
                            "cancelled",
                            "cancelled",
                            ANALYSIS_CANCELLED,
                            None,
                        );
                        continue;
                    }
                    self.clear_technique_defer_flag(&techniques[idx].job.id);
                    let id = techniques[idx].definition.manifest.id.clone();
                    candidates.insert(id, remaining);
                    resume_indices.push(idx);
                }
                if resume_indices.is_empty() {
                    break;
                }
                let mut unused = HashMap::new();
                let allow_redefer = resume_indices.len() > 1;
                self.run_streaming_single_pass_fanout(
                    root,
                    source,
                    techniques,
                    &resume_indices,
                    candidates,
                    &HashMap::new(),
                    &opts,
                    sink_tx.as_ref(),
                    None,
                    &[],
                    &mime_catalog_matcher,
                    &mut unused,
                    &mut promoted_runs,
                    &mut aggregate,
                    allow_redefer.then_some(&mut deferred_waves),
                );
                flush_and_promote_wave(techniques, &mut promoted_runs, &mut aggregate);
            }
        }

        // Drain the async DuckDB sink BEFORE any final promotion so every row is durably committed.
        drop(sink_tx);
        let mut sink_failed_global = None;
        let mut sink_failed_runs = HashMap::new();
        if let Some(sink) = async_sink {
            match sink.finish() {
                Ok(failed_map) => sink_failed_runs = failed_map,
                Err(err) => {
                    tracing::error!(error = %err, "async duckdb sink failed");
                    sink_failed_global = Some(err.to_string());
                    aggregate.warnings += 1;
                }
            }
        }

        // Promote any remaining completed runs (typically already promoted per-wave above).
        if opts.bulk_promote && !promoted_runs.is_empty() {
            if let Some(err_msg) = sink_failed_global {
                for (idx, _, _, _) in promoted_runs {
                    let t = &mut techniques[idx];
                    self.finish_technique(
                        t,
                        "failed",
                        "artifact-commit-failed",
                        &err_msg,
                        Some(err_msg.clone()),
                    );
                }
            } else {
                self.promote_completed_streaming_runs(
                    source,
                    techniques,
                    promoted_runs,
                    &sink_failed_runs,
                    &mut aggregate,
                );
            }
        }

        aggregate
    }

    fn promote_completed_streaming_runs(
        &self,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        promoted_runs: Vec<(usize, String, String, String)>,
        failed_runs: &HashMap<String, String>,
        aggregate: &mut TechniqueOutcome,
    ) {
        if promoted_runs.is_empty() {
            return;
        }
        let mut healthy = Vec::with_capacity(promoted_runs.len());
        for entry in promoted_runs {
            if let Some(err_msg) = failed_runs.get(&entry.3) {
                let t = &mut techniques[entry.0];
                aggregate.warnings += 1;
                self.finish_technique(
                    t,
                    "failed",
                    "artifact-commit-failed",
                    err_msg,
                    Some(err_msg.clone()),
                );
            } else {
                healthy.push(entry);
            }
        }
        if healthy.is_empty() {
            return;
        }
        let bulk_args: Vec<(String, String, String)> = healthy
            .iter()
            .map(|(_, tid, ver, run_id)| (tid.clone(), ver.clone(), run_id.clone()))
            .collect();
        let t0 = Instant::now();
        match self
            .analytics
            .promote_artifact_runs_bulk(&source.case_id, &source.id, &bulk_args)
        {
            Ok(watermark) => {
                perf_metrics::add_duckdb_promote(t0.elapsed().as_nanos() as u64);
                let completed_at = now();
                for (idx, _, _, _) in &healthy {
                    let t = &mut techniques[*idx];
                    t.run_config.clear_secrets();
                    let _ = self.control.clear_completed_inputs(&t.run.id);
                    self.analytics.set_live_run(&t.run, false);
                    self.publish_nonfatal(
                        &t.run.case_id,
                        "ingest.batchCommitted",
                        &json!({
                            "jobId": t.job.id,
                            "moduleRunId": t.run.id,
                            "techniqueId": t.run.technique_id,
                            "dataSourceId": t.run.data_source_id,
                            "kind": "artifacts",
                            "rows": t.run.artifact_count,
                            "watermark": watermark,
                            "currentSet": true,
                        }),
                    );
                    t.job.status = "complete".into();
                    t.job.phase = "complete".into();
                    t.job.completed_at = Some(completed_at.clone());
                    t.run.status = "complete".into();
                    t.run.completed_at = Some(completed_at.clone());
                    self.persist_technique(t);
                }
                let cleanup_pairs: Vec<(String, String)> = healthy
                    .iter()
                    .map(|(_, tid, _, run_id)| (tid.clone(), run_id.clone()))
                    .collect();
                if let Err(err) = self.analytics.prune_superseded_runs_for_techniques(
                    &source.case_id,
                    &source.id,
                    &cleanup_pairs,
                ) {
                    tracing::warn!(
                        error = %err,
                        "could not prune superseded artifact rows after bulk promotion"
                    );
                }
            }
            Err(err) => {
                let msg = err.to_string();
                tracing::error!(error = %msg, "bulk promotion failed");
                aggregate.warnings += 1;
                for (idx, _, _, _) in &healthy {
                    let t = &mut techniques[*idx];
                    self.finish_technique(
                        t,
                        "failed",
                        "artifact-promotion-failed",
                        "Analysis output was retained for audit but could not become the current result set",
                        Some(msg.clone()),
                    );
                }
            }
        }
    }

    /// Route B: Each technique owns a persistent streaming worker + bounded rolling staging thread.
    #[allow(clippy::too_many_arguments)]
    fn run_streaming_per_technique(
        &self,
        root: &Path,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        active_indices: &[usize],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
        opts: &StreamingOptions,
        sink_tx: Option<&mpsc::SyncSender<SinkMessage>>,
        classifier_idx: Option<usize>,
        mime_dep_indices: &[usize],
        mime_catalog_matcher: &PreparedCatalogMatcher<'_, '_>,
        discovered_mime: &mut HashMap<usize, Vec<(TechniqueCandidate, String)>>,
        promoted_runs: &mut Vec<(usize, String, String, String)>,
        aggregate: &mut TechniqueOutcome,
    ) {
        if active_indices.is_empty() {
            return;
        }
        let slots = fast_slot_count();
        let mut work_queue = VecDeque::new();
        for &idx in active_indices {
            let id = techniques[idx].definition.manifest.id.clone();
            let matched = candidates.remove(&id).unwrap_or_default();
            let dropped = overflow.get(&id).copied().unwrap_or(0);
            work_queue.push_back((idx, techniques[idx].clone(), matched, dropped));
        }

        let queue = Mutex::new(work_queue);
        let results: Mutex<Vec<(usize, ScheduledTechnique, TechniqueOutcome, bool)>> =
            Mutex::new(Vec::new());
        let mime_out: Mutex<HashMap<usize, Vec<(TechniqueCandidate, String)>>> =
            Mutex::new(HashMap::new());
        let worker_threads = slots.min(active_indices.len());

        thread::scope(|scope| {
            for _ in 0..worker_threads {
                let queue_ref = &queue;
                let results_ref = &results;
                let mime_out_ref = &mime_out;
                let mut coord = self.clone();
                let sink_cloned = sink_tx.cloned();
                scope.spawn(move || {
                    loop {
                        let next = { queue_ref.lock().unwrap().pop_front() };
                        let Some((idx, mut record, matched, dropped)) = next else {
                            break;
                        };
                        coord.technique_abort = coord.technique_cancel_flag(&record.job.id);
                        let is_classifier =
                            Some(idx) == classifier_idx && !mime_dep_indices.is_empty();
                        let (outcome, succeeded) = coord.run_persistent_worker_rolling_stage(
                            root,
                            source,
                            &mut record,
                            matched,
                            dropped,
                            opts,
                            sink_cloned.as_ref(),
                            is_classifier.then_some((
                                mime_dep_indices,
                                mime_catalog_matcher,
                                mime_out_ref,
                            )),
                        );
                        results_ref
                            .lock()
                            .unwrap()
                            .push((idx, record, outcome, succeeded));
                    }
                });
            }
        });

        for (k, v) in mime_out.into_inner().unwrap() {
            discovered_mime.entry(k).or_default().extend(v);
        }
        for (idx, record, outcome, succeeded) in results.into_inner().unwrap() {
            techniques[idx] = record;
            if succeeded && opts.bulk_promote {
                let t = &techniques[idx];
                promoted_runs.push((
                    idx,
                    t.run.technique_id.clone(),
                    t.run.technique_version.clone(),
                    t.run.id.clone(),
                ));
            }
            aggregate.processed += outcome.processed;
            aggregate.artifacts += outcome.artifacts;
            aggregate.warnings += outcome.warnings;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_persistent_worker_rolling_stage(
        &self,
        root: &Path,
        source: &DataSourceRecord,
        technique: &mut ScheduledTechnique,
        matched: Vec<TechniqueCandidate>,
        dropped: u64,
        opts: &StreamingOptions,
        sink_tx: Option<&mpsc::SyncSender<SinkMessage>>,
        mime_router: Option<(
            &[usize],
            &PreparedCatalogMatcher<'_, '_>,
            &Mutex<HashMap<usize, Vec<(TechniqueCandidate, String)>>>,
        )>,
    ) -> (TechniqueOutcome, bool) {
        let Some(executable) = self.resolve_technique_executable(&technique.definition) else {
            self.finish_technique(
                technique,
                "skipped",
                "runner-unavailable",
                "Technique executable unavailable",
                None,
            );
            return (
                TechniqueOutcome {
                    warnings: 1,
                    ..TechniqueOutcome::default()
                },
                false,
            );
        };

        let technique_id = technique.definition.manifest.id.clone();
        let prior_done = self
            .control
            .list_completed_inputs(&technique.run.id)
            .unwrap_or_default();
        let matched: Vec<TechniqueCandidate> = if prior_done.is_empty() {
            matched
        } else {
            matched
                .into_iter()
                .filter(|c| !prior_done.contains(&c.file_id))
                .collect()
        };
        let total = (technique.job.processed as usize)
            .saturating_add(matched.len())
            .max(technique.job.total.unwrap_or(0) as usize) as u64;
        technique.job.status = "running".into();
        technique.job.phase = "parsing".into();
        technique.job.total = Some(total);
        technique.job.completed_at = None;
        if technique.job.started_at.is_none() {
            technique.job.started_at = Some(now());
        }
        technique.job.warning_count += dropped;
        technique.run.status = "running".into();
        technique.run.completed_at = None;
        if technique.run.started_at.is_none() {
            technique.run.started_at = technique.job.started_at.clone();
        }
        technique.run.warning_count = technique.job.warning_count;
        if matched.is_empty() && !prior_done.is_empty() {
            return self.finalize_streaming_technique(
                technique,
                TechniqueOutcome::default(),
                None,
                opts.bulk_promote,
            );
        }

        let stage_base = self
            .config
            .data_dir
            .join("cases")
            .join(&source.case_id)
            .join("sources")
            .join(&source.id)
            .join("techniques")
            .join(&technique.run.id)
            .join("stream");
        let _ = fs::create_dir_all(&stage_base);

        let window = StagingWindow::new(64);
        let (input_tx, input_rx) = mpsc::sync_channel::<StreamEnvelope>(64);

        let worker_run_id = format!("{}:stream-0", technique.run.id);
        let prefix_bytes = materialization_prefix_bytes(&technique_id);
        let byte_limit =
            technique_input_byte_limit(technique, self.config.max_technique_stage_bytes);
        let skip_comp = skip_ordinary_companions(&technique_id);
        let root_buf = root.to_path_buf();
        let stage_base_clone = stage_base.clone();
        let data_dir = self.config.data_dir.clone();
        let source_clone = source.clone();
        let run_id_clone = worker_run_id.clone();
        let window_clone = window.clone();
        let cancel_check_coord = self.clone();
        let cancel_check_tech = technique.clone();

        let candidate_by_file: HashMap<String, TechniqueCandidate> = if mime_router.is_some() {
            matched
                .iter()
                .map(|c| (c.file_id.clone(), c.clone()))
                .collect()
        } else {
            HashMap::new()
        };

        let mut outcome = TechniqueOutcome::default();
        let mut failed: Option<String> = None;

        thread::scope(|scope| {
            let stager = scope.spawn(move || {
                let Ok(evidence_root) = EvidenceRoot::open(&root_buf, RootOptions::default()) else {
                    return;
                };
                let mut parent_cache = HashMap::<PathBuf, EvidenceDirectory>::new();
                for (seq, candidate) in matched.into_iter().enumerate() {
                    if cancel_check_coord.is_shutting_down()
                        || cancel_check_coord.technique_cancelled(&cancel_check_tech)
                    {
                        break;
                    }
                    let materialized_size =
                        prefix_bytes.map_or(candidate.size, |l| candidate.size.min(l));
                    if materialized_size > byte_limit {
                        continue;
                    }
                    window_clone.acquire();
                    let t0 = Instant::now();
                    let input_dir = stage_base_clone.join(format!("in-{seq:06}"));
                    if fs::create_dir_all(&input_dir).is_err() {
                        window_clone.release();
                        continue;
                    }
                    let staged_name = safe_basename(&candidate.relative_path)
                        .unwrap_or_else(|_| "input.bin".into());
                    let staged_path = input_dir.join(staged_name);
                    let mut companions = Vec::new();
                    let mut copied_bytes = 0u64;
                    let mut copied_files = 0u64;

                    let ok = if let Some(content_path) = &candidate.content_path {
                        if prefix_bytes.is_some() {
                            stage_derived_prefix(
                                &data_dir,
                                &source_clone,
                                content_path,
                                candidate.size,
                                materialized_size,
                                &staged_path,
                            )
                            .is_ok()
                        } else if let Ok((resolved, _)) =
                            validate_derived_content_path(&data_dir, &source_clone, content_path)
                        {
                            fs::copy(&resolved, &staged_path).is_ok()
                        } else {
                            false
                        }
                    } else if let Ok(parent) = open_staging_parent_cached(
                        &evidence_root,
                        &candidate.relative_path,
                        &mut parent_cache,
                    ) && let Ok(original) = open_staging_child(
                        &evidence_root,
                        parent,
                        candidate.relative_path.file_name().unwrap_or_default(),
                    ) {
                        let copy_ok = if prefix_bytes.is_some() {
                            copy_staging_evidence_prefix_checked(
                                &evidence_root,
                                &original,
                                candidate.size,
                                materialized_size,
                                &staged_path,
                                false,
                            )
                            .is_ok()
                        } else {
                            copy_staging_evidence(&evidence_root, &original, &staged_path).is_ok()
                        };
                        if copy_ok && !skip_comp {
                            if let Some(base) = candidate.relative_path.file_name() {
                                for suffix in ["-wal", "-shm", "-journal"] {
                                    let mut cname = base.to_os_string();
                                    cname.push(suffix);
                                    if let Ok(comp) =
                                        open_staging_child(&evidence_root, parent, &cname)
                                    {
                                        let target = input_dir.join(&cname);
                                        if copy_staging_evidence(&evidence_root, &comp, &target)
                                            .is_ok()
                                        {
                                            let _ = set_read_only(&target);
                                            copied_bytes += comp.len();
                                            copied_files += 1;
                                            companions.push(target);
                                        }
                                    }
                                }
                            }
                        }
                        copy_ok
                    } else {
                        false
                    };

                    if !ok {
                        let _ = fs::remove_dir_all(&input_dir);
                        window_clone.release();
                        continue;
                    }
                    let _ = set_read_only(&staged_path);
                    copied_bytes += materialized_size;
                    copied_files += 1;
                    perf_metrics::add_staging(
                        t0.elapsed().as_nanos() as u64,
                        copied_files,
                        copied_bytes,
                    );

                    let mut metadata = base_input_metadata(&candidate);
                    if prefix_bytes.is_some() {
                        metadata.insert(
                            "materialization".into(),
                            json!({
                                "kind": "prefix", "offset": 0, "length": materialized_size,
                                "logical_size": candidate.size,
                            }),
                        );
                    }
                    let staged = StagedInput {
                        input_id: format!("in-{seq:06}"),
                        worker_run_id: run_id_clone.clone(),
                        file_id: candidate.file_id.clone(),
                        source_path: candidate
                            .relative_path
                            .to_string_lossy()
                            .replace('\\', "/"),
                        staged_path: staged_path.clone(),
                        companions: companions.clone(),
                        metadata,
                        derivation_depth: candidate.derivation_depth,
                        content_sha256: candidate.content_sha256.clone(),
                        ancestry_hashes: candidate.ancestry_hashes.clone(),
                    };
                    let lease = Arc::new(SharedStagedEntry {
                        stage_dir: Some(input_dir),
                        stage_file: None,
                        staged_path,
                        companions,
                        permit: Some(window_clone.clone()),
                    });
                    if input_tx
                        .send(StreamEnvelope {
                            staged,
                            in_memory: None,
                            _lease: Some(lease),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            });

            match self.execute_streaming_worker(
                source,
                technique,
                &executable,
                &worker_run_id,
                input_rx,
                sink_tx,
                None,
                mime_router.map(|(indices, matcher, out)| {
                    (Some(root), indices, matcher, out, &candidate_by_file)
                }),
            ) {
                Ok(res) => outcome = res,
                Err(err) => failed = Some(format!("Streaming worker failed: {err}")),
            }
            let _ = stager.join();
        });

        let t_clean = Instant::now();
        let _ = fs::remove_dir_all(&stage_base);
        self.remove_technique_stage_root(source, technique);
        perf_metrics::add_cleanup(t_clean.elapsed().as_nanos() as u64);

        self.finalize_streaming_technique(technique, outcome, failed, opts.bulk_promote)
    }

    /// Single-pass file-centric fan-out supporting:
    /// - Directory zero-copy direct read-only pass-through (with safe fallback to shared staging)
    /// - Disk-image parallel 4x shared-stage extraction (each matched file extracted ONCE!)
    /// - In-process multi-threaded fast-path for `file-type` and `extension-mismatch`
    /// - Adaptive byte/count multi-worker sharding (`k = 4` persistent workers)
    #[allow(clippy::too_many_arguments)]
    fn run_streaming_single_pass_fanout(
        &self,
        root: Option<&Path>,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        active_indices: &[usize],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
        opts: &StreamingOptions,
        sink_tx: Option<&mpsc::SyncSender<SinkMessage>>,
        classifier_idx: Option<usize>,
        mime_dep_indices: &[usize],
        mime_catalog_matcher: &PreparedCatalogMatcher<'_, '_>,
        discovered_mime: &mut HashMap<usize, Vec<(TechniqueCandidate, String)>>,
        promoted_runs: &mut Vec<(usize, String, String, String)>,
        aggregate: &mut TechniqueOutcome,
        mut deferred_out: Option<&mut HashMap<usize, Vec<TechniqueCandidate>>>,
    ) {
        if active_indices.is_empty() {
            return;
        }

        enum SlotBackend {
            InProcess,
            Worker(PathBuf),
        }

        let shared_image_session = if root.is_none() {
            self.image_content
                .open_extract_session(&source.case_id, source)
                .ok()
        } else {
            None
        };

        let mut unique_files: Vec<TechniqueCandidate> = Vec::new();
        let mut file_index_by_id: HashMap<String, usize> = HashMap::new();
        let mut file_targets: Vec<Vec<usize>> = Vec::new();
        let mut per_slot_counts: Vec<usize> = vec![0; active_indices.len()];
        let mut per_slot_bytes: Vec<u64> = vec![0; active_indices.len()];
        let mut runnable_slots: Vec<Option<(SlotBackend, ScheduledTechnique)>> =
            Vec::with_capacity(active_indices.len());

        let mut slot_inprocess_hash_cfg: Vec<Option<InProcessHashConfig>> =
            vec![None; active_indices.len()];
        let mut slot_inprocess_read_bytes: Vec<usize> = vec![0; active_indices.len()];
        let mut slot_inprocess_full_limit: Vec<Option<usize>> = vec![None; active_indices.len()];

        for (slot_pos, &tech_idx) in active_indices.iter().enumerate() {
            let id = techniques[tech_idx].definition.manifest.id.clone();
            let list = candidates.remove(&id).unwrap_or_default();
            let dropped = overflow.get(&id).copied().unwrap_or(0);
            let mut inproc_hash_cfg: Option<InProcessHashConfig> = None;
            let mut inproc_read_bytes: usize = 0;
            let mut inproc_full_limit: Option<usize> = None;
            let manifest_exe = techniques[tech_idx]
                .definition
                .manifest
                .executable
                .first()
                .cloned();
            let backend = if opts.allow_inprocess && inprocess_fastpath_enabled() {
                if id == "org.martyrdom.file.type"
                    && manifest_exe.as_deref() == Some("martyrdom-file-type")
                {
                    let read_bytes = self
                        .technique_start_config(&mut techniques[tech_idx], None)
                        .ok()
                        .and_then(|c| {
                            martyrdom_file_type::ParseConfig::from_json(
                                &serde_json::Value::Object(c.values),
                            )
                            .ok()
                        })
                        .map_or(martyrdom_file_type::DEFAULT_MAX_READ_BYTES, |cfg| {
                            cfg.max_read_bytes
                        });
                    inproc_read_bytes = read_bytes;
                    SlotBackend::InProcess
                } else if id == "org.martyrdom.extension.mismatch"
                    && manifest_exe.as_deref() == Some("martyrdom-extension-mismatch")
                {
                    let read_bytes = self
                        .technique_start_config(&mut techniques[tech_idx], None)
                        .ok()
                        .and_then(|c| {
                            martyrdom_extension_mismatch::ParseConfig::from_json(
                                &serde_json::Value::Object(c.values),
                            )
                            .ok()
                        })
                        .map_or(64 * 1024, |cfg| cfg.max_read_bytes);
                    inproc_read_bytes = read_bytes;
                    SlotBackend::InProcess
                } else if id == "org.martyrdom.hash.lookup"
                    && manifest_exe.as_deref() == Some("martyrdom-hash-lookup")
                    && let Ok(start_cfg) =
                        self.technique_start_config(&mut techniques[tech_idx], None)
                    && let Some(hash_cfg) = InProcessHashConfig::from_start_config(
                        &serde_json::Value::Object(start_cfg.values),
                    )
                {
                    inproc_hash_cfg = Some(hash_cfg);
                    SlotBackend::InProcess
                } else if id == "org.martyrdom.image.perceptual"
                    && manifest_exe.as_deref() == Some("martyrdom-perceptual-hashing")
                {
                    inproc_full_limit = Some(PERCEPTUAL_INMEMORY_MAX_BYTES);
                    SlotBackend::InProcess
                } else if id == "org.martyrdom.encryption.detection"
                    && manifest_exe.as_deref() == Some("martyrdom-encryption-detection")
                {
                    inproc_full_limit = Some(PERCEPTUAL_INMEMORY_MAX_BYTES);
                    SlotBackend::InProcess
                } else if id == "org.martyrdom.picture.analyzer"
                    && manifest_exe.as_deref() == Some("martyrdom-picture-analyzer")
                {
                    inproc_full_limit = Some(PERCEPTUAL_INMEMORY_MAX_BYTES);
                    SlotBackend::InProcess
                } else if id == "org.martyrdom.steganography"
                    && manifest_exe.as_deref() == Some("martyrdom-steganography")
                {
                    inproc_full_limit = Some(PERCEPTUAL_INMEMORY_MAX_BYTES);
                    SlotBackend::InProcess
                } else if id == "org.martyrdom.malware.scanner"
                    && manifest_exe.as_deref() == Some("martyrdom-malware-scanner")
                    && let Ok(start_cfg) =
                        self.technique_start_config(&mut techniques[tech_idx], None)
                    && let Some(malware_cfg) = InProcessMalwareConfig::from_start_config(
                        &serde_json::Value::Object(start_cfg.values),
                    )
                {
                    inproc_hash_cfg = Some(malware_cfg.required_hash_config());
                    inproc_read_bytes = malware_cfg.signature_sample_bytes;
                    SlotBackend::InProcess
                } else if let Some(exe) =
                    self.resolve_technique_executable(&techniques[tech_idx].definition)
                {
                    SlotBackend::Worker(exe)
                } else {
                    self.finish_technique(
                        &mut techniques[tech_idx],
                        "skipped",
                        "runner-unavailable",
                        "Technique executable unavailable",
                        None,
                    );
                    runnable_slots.push(None);
                    continue;
                }
            } else if let Some(exe) =
                self.resolve_technique_executable(&techniques[tech_idx].definition)
            {
                SlotBackend::Worker(exe)
            } else {
                self.finish_technique(
                    &mut techniques[tech_idx],
                    "skipped",
                    "runner-unavailable",
                    "Technique executable unavailable",
                    None,
                );
                runnable_slots.push(None);
                continue;
            };
            slot_inprocess_hash_cfg[slot_pos] = inproc_hash_cfg;
            slot_inprocess_read_bytes[slot_pos] = inproc_read_bytes;
            slot_inprocess_full_limit[slot_pos] = inproc_full_limit;
            let mut rec = techniques[tech_idx].clone();
            let prior_done = self
                .control
                .list_completed_inputs(&rec.run.id)
                .unwrap_or_default();
            let list_len = list.len();
            let mut remaining: Vec<TechniqueCandidate> = if prior_done.is_empty() {
                list
            } else {
                list.into_iter()
                    .filter(|c| !prior_done.contains(&c.file_id))
                    .collect()
            };
            let total_matched = (rec.job.processed as usize)
                .saturating_add(remaining.len())
                .max(list_len)
                .max(rec.job.total.unwrap_or(0) as usize);
            let resuming = rec.job.total.is_some();
            rec.job.status = "running".into();
            rec.job.phase = "parsing".into();
            rec.job.total = Some(total_matched as u64);
            rec.job.completed_at = None;
            if rec.job.started_at.is_none() {
                rec.job.started_at = Some(now());
            }
            if !resuming {
                rec.job.warning_count += dropped;
            }
            rec.job.message = format!("Streaming {} inputs", total_matched);
            rec.run.status = "running".into();
            rec.run.completed_at = None;
            if rec.run.started_at.is_none() {
                rec.run.started_at = rec.job.started_at.clone();
            }
            rec.run.warning_count = rec.job.warning_count;
            rec.run.message = rec.job.message.clone();
            self.persist_technique(&rec);

            // Fast 8 KiB NTFS+VSS header pre-check for `windows.shadow-copies` on disk images:
            // `martyrdom-windows-shadow-copies` returns immediately with 0 artifacts unless the
            // input is >= 16 KiB, starts with an NTFS boot sector (`&buf[3..11] == b"NTFS    "`),
            // and carries the VSS volume header GUID at offset `0x1e00`. Checking the first 8 KiB
            // in-memory avoids extracting tens of gigabytes of non-NTFS `.img`/`.raw` files to disk.
            let mut prechecked_done = 0u64;
            if id == "org.martyrdom.windows.shadow-copies"
                && !remaining.is_empty()
                && let Some(session) = shared_image_session.as_ref()
            {
                const VSS_SIG: [u8; 16] = [
                    0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e, 0xb7, 0xae, 0x04, 0x04, 0x6e,
                    0x6c, 0xc7, 0x52,
                ];
                let mut kept = Vec::with_capacity(remaining.len());
                let mut fast_done_ids = Vec::new();
                let mut hdr_buf = Vec::with_capacity(8192);
                for cand in remaining {
                    if cand.content_path.is_some() {
                        kept.push(cand);
                        continue;
                    }
                    if cand.size < 16_384 {
                        fast_done_ids.push(cand.file_id);
                        continue;
                    }
                    hdr_buf.clear();
                    let ok = self
                        .image_content
                        .try_stream_direct_with_session(
                            &source.case_id,
                            source,
                            session,
                            &cand.file_id,
                            cand.size,
                            Some(8192),
                            &mut hdr_buf,
                        )
                        .unwrap_or(false);
                    if ok
                        && hdr_buf.len() == 8192
                        && (&hdr_buf[3..11] != b"NTFS    " || hdr_buf[0x1e00..0x1e10] != VSS_SIG)
                    {
                        fast_done_ids.push(cand.file_id);
                    } else {
                        kept.push(cand);
                    }
                }
                if !fast_done_ids.is_empty() {
                    prechecked_done = fast_done_ids.len() as u64;
                    let _ = self
                        .control
                        .record_completed_inputs(&rec.run.id, &fast_done_ids);
                    rec.job.processed = rec.job.processed.saturating_add(prechecked_done);
                    rec.run.processed = rec.job.processed;
                    self.persist_technique(&rec);
                }
                remaining = kept;
            }

            if remaining.is_empty() && (!prior_done.is_empty() || prechecked_done > 0) {
                let (final_out, succeeded) = self.finalize_streaming_technique(
                    &mut rec,
                    TechniqueOutcome::default(),
                    None,
                    opts.bulk_promote,
                );
                techniques[tech_idx] = rec;
                if succeeded && opts.bulk_promote {
                    let t = &techniques[tech_idx];
                    promoted_runs.push((
                        tech_idx,
                        t.run.technique_id.clone(),
                        t.run.technique_version.clone(),
                        t.run.id.clone(),
                    ));
                }
                aggregate.processed += final_out.processed;
                aggregate.artifacts += final_out.artifacts;
                aggregate.warnings += final_out.warnings;
                runnable_slots.push(None);
                continue;
            }

            let prefix = materialization_prefix_bytes(&id);
            per_slot_counts[slot_pos] = remaining.len();
            per_slot_bytes[slot_pos] = remaining
                .iter()
                .map(|c| prefix.map_or(c.size, |l| c.size.min(l)))
                .fold(0u64, u64::saturating_add);

            for cand in remaining {
                let fidx = *file_index_by_id.entry(cand.file_id.clone()).or_insert_with(|| {
                    let pos = unique_files.len();
                    unique_files.push(cand.clone());
                    file_targets.push(Vec::new());
                    pos
                });
                file_targets[fidx].push(slot_pos);
            }
            runnable_slots.push(Some((backend, rec)));
        }

        let shared_stage_root = self
            .config
            .data_dir
            .join("cases")
            .join(&source.case_id)
            .join("sources")
            .join(&source.id)
            .join("techniques")
            .join(format!("shared-stream-{}", ulid::Ulid::new()));
        let needs_shared_dir = root.is_none()
            || matches!(opts.staging, StagingStrategy::SharedRefcounted)
            || unique_files.iter().any(|c| c.content_path.is_some())
            || runnable_slots.iter().any(|entry| {
                entry.as_ref().is_some_and(|(_, rec)| {
                    materialization_prefix_bytes(&rec.definition.manifest.id).is_some()
                })
            });
        if needs_shared_dir {
            let _ = fs::create_dir_all(&shared_stage_root);
        }

        let candidate_by_file: HashMap<String, TechniqueCandidate> =
            if classifier_idx.is_some() && !mime_dep_indices.is_empty() {
                unique_files
                    .iter()
                    .map(|c| (c.file_id.clone(), c.clone()))
                    .collect()
            } else {
                HashMap::new()
            };

        let mime_out: Mutex<HashMap<usize, Vec<(TechniqueCandidate, String)>>> =
            Mutex::new(HashMap::new());
        let results: Mutex<Vec<(usize, ScheduledTechnique, TechniqueOutcome, Option<String>)>> =
            Mutex::new(Vec::new());

        let mut slot_senders: Vec<Vec<mpsc::SyncSender<StreamEnvelope>>> = (0..active_indices.len())
            .map(|_| Vec::new())
            .collect();
        let mut slot_receivers: Vec<Vec<mpsc::Receiver<StreamEnvelope>>> =
            (0..active_indices.len()).map(|_| Vec::new()).collect();
        let mut slot_prefix: Vec<Option<u64>> = vec![None; active_indices.len()];
        let mut slot_skip_comp: Vec<bool> = vec![true; active_indices.len()];
        let mut slot_filename_agnostic: Vec<bool> = vec![false; active_indices.len()];
        let mut slot_is_inprocess: Vec<bool> = vec![false; active_indices.len()];
        let mut slot_run_ids: Vec<String> = vec![String::new(); active_indices.len()];
        let mut slot_cancel_flags: Vec<Option<Arc<AtomicBool>>> = vec![None; active_indices.len()];
        let mut slot_defer_flags: Vec<Option<Arc<AtomicBool>>> = vec![None; active_indices.len()];
        let slot_deferred_candidates: Vec<Mutex<Vec<TechniqueCandidate>>> = (0..active_indices.len())
            .map(|_| Mutex::new(Vec::new()))
            .collect();

        for (slot_pos, entry) in runnable_slots.iter().enumerate() {
            let Some((backend, rec)) = entry else { continue };
            let tid = &rec.definition.manifest.id;
            slot_prefix[slot_pos] = materialization_prefix_bytes(tid);
            slot_skip_comp[slot_pos] = skip_ordinary_companions(tid);
            slot_filename_agnostic[slot_pos] = is_filename_agnostic_staged_technique(tid);
            slot_is_inprocess[slot_pos] = matches!(backend, SlotBackend::InProcess);
            slot_run_ids[slot_pos] = rec.run.id.clone();
            slot_cancel_flags[slot_pos] = self.technique_cancel_flag(&rec.job.id);
            slot_defer_flags[slot_pos] = deferred_out
                .as_ref()
                .and_then(|_| self.technique_defer_flag(&rec.job.id));

            let shards = match backend {
                SlotBackend::InProcess => {
                    // In-process scanners scale cheaply with zero process spawn cost!
                    fast_slot_count().min(16).min(per_slot_counts[slot_pos].div_ceil(64).max(1))
                }
                SlotBackend::Worker(_) => {
                    let qualifies = opts.shard_workers > 1
                        && !technique_supports_derived_files(tid)
                        && (per_slot_counts[slot_pos] >= opts.shard_inputs_threshold
                            || per_slot_bytes[slot_pos] >= opts.shard_bytes_threshold);
                    if qualifies { opts.shard_workers } else { 1 }
                }
            };
            let chan_depth = if matches!(backend, SlotBackend::InProcess) { 16 } else { 24 };
            for _ in 0..shards {
                let (tx, rx) = mpsc::sync_channel::<StreamEnvelope>(chan_depth);
                slot_senders[slot_pos].push(tx);
                slot_receivers[slot_pos].push(rx);
            }
        }

        let window = StagingWindow::new(if root.is_some() {
            STREAM_WINDOW_DIRECTORY
        } else {
            STREAM_WINDOW_IMAGE
        });

        // Shared abort flag polled by fan-out threads and in-process workers.
        let cancel_probe = techniques.first().cloned();
        let aborted = Arc::new(AtomicBool::new(false));

        thread::scope(|scope| {
            for (slot_pos, entry) in runnable_slots.into_iter().enumerate() {
                let Some((backend, rec)) = entry else { continue };
                let tech_idx = active_indices[slot_pos];
                let rxs = std::mem::take(&mut slot_receivers[slot_pos]);
                let is_classifier =
                    Some(tech_idx) == classifier_idx && !mime_dep_indices.is_empty();
                let results_ref = &results;
                let mime_out_ref = &mime_out;
                let candidate_map_ref = &candidate_by_file;
                let mut coord = self.clone();
                coord.technique_abort = slot_cancel_flags[slot_pos].clone();
                let sink_cloned = sink_tx.cloned();
                let abort_flag = aborted.clone();

                match backend {
                    SlotBackend::InProcess => {
                        scope.spawn(move || {
                            let mut record = rec;
                            let res = coord.execute_inprocess_technique_sharded(
                                root,
                                source,
                                &mut record,
                                rxs,
                                sink_cloned.as_ref(),
                                &abort_flag,
                                is_classifier.then_some((
                                    mime_dep_indices,
                                    mime_catalog_matcher,
                                    mime_out_ref,
                                    candidate_map_ref,
                                )),
                            );
                            let (outcome, err) = match res {
                                Ok(o) => (o, None),
                                Err(e) => (TechniqueOutcome::default(), Some(e.to_string())),
                            };
                            results_ref
                                .lock()
                                .unwrap()
                                .push((tech_idx, record, outcome, err));
                        });
                    }
                    SlotBackend::Worker(exe) if rxs.len() == 1 => {
                        let rx = rxs.into_iter().next().unwrap();
                        let mut record = rec;
                        let worker_run_id = format!("{}:stream-0", record.run.id);
                        scope.spawn(move || {
                            let res = coord.execute_streaming_worker(
                                source,
                                &mut record,
                                &exe,
                                &worker_run_id,
                                rx,
                                sink_cloned.as_ref(),
                                None,
                                is_classifier.then_some((
                                    root,
                                    mime_dep_indices,
                                    mime_catalog_matcher,
                                    mime_out_ref,
                                    candidate_map_ref,
                                )),
                            );
                            let (outcome, err) = match res {
                                Ok(o) => (o, None),
                                Err(e) => (TechniqueOutcome::default(), Some(e.to_string())),
                            };
                            results_ref
                                .lock()
                                .unwrap()
                                .push((tech_idx, record, outcome, err));
                        });
                    }
                    SlotBackend::Worker(exe) => {
                        scope.spawn(move || {
                            let shard_base_elapsed_ms = rec.run.elapsed_ms.max(rec.job.elapsed_ms);
                            let shard_session_started = Instant::now();
                            let shared_progress = SharedWorkerProgress::new(
                                &rec,
                                shard_base_elapsed_ms,
                                shard_session_started,
                            );
                            let shared_progress_ref = &shared_progress;
                            let shard_results: Mutex<Vec<(TechniqueOutcome, Option<String>)>> =
                                Mutex::new(Vec::new());
                            thread::scope(|inner| {
                                for (shard_id, rx) in rxs.into_iter().enumerate() {
                                    let mut shard_rec = rec.clone();
                                    let exe_c = exe.clone();
                                    let coord_c = coord.clone();
                                    let sink_c = sink_cloned.clone();
                                    let sr_ref = &shard_results;
                                    let worker_run_id =
                                        format!("{}:shard-{shard_id}", shard_rec.run.id);
                                    inner.spawn(move || {
                                        let res = coord_c.execute_streaming_worker(
                                            source,
                                            &mut shard_rec,
                                            &exe_c,
                                            &worker_run_id,
                                            rx,
                                            sink_c.as_ref(),
                                            Some(shared_progress_ref),
                                            is_classifier.then_some((
                                                root,
                                                mime_dep_indices,
                                                mime_catalog_matcher,
                                                mime_out_ref,
                                                candidate_map_ref,
                                            )),
                                        );
                                        let (outcome, err) = match res {
                                            Ok(o) => (o, None),
                                            Err(e) => {
                                                (TechniqueOutcome::default(), Some(e.to_string()))
                                            }
                                        };
                                        sr_ref.lock().unwrap().push((outcome, err));
                                    });
                                }
                            });
                            let mut merged_rec = rec;
                            let mut merged_out = TechniqueOutcome::default();
                            let mut first_err = None;
                            for (o, err) in shard_results.into_inner().unwrap() {
                                merged_out.processed += o.processed;
                                merged_out.rejected += o.rejected;
                                merged_out.artifacts += o.artifacts;
                                merged_out.warnings += o.warnings;
                                if first_err.is_none() {
                                    first_err = err;
                                }
                            }
                            merged_rec.job.processed = merged_rec
                                .job
                                .processed
                                .saturating_add(merged_out.processed);
                            merged_rec.run.processed = merged_rec.job.processed;
                            merged_rec.run.artifact_count = merged_rec
                                .run
                                .artifact_count
                                .saturating_add(merged_out.artifacts);
                            merged_rec.job.warning_count = merged_rec
                                .job
                                .warning_count
                                .saturating_add(merged_out.warnings);
                            merged_rec.run.warning_count = merged_rec.job.warning_count;
                            let elapsed = shard_base_elapsed_ms.saturating_add(
                                shard_session_started.elapsed().as_millis() as u64,
                            );
                            merged_rec.job.elapsed_ms = elapsed;
                            merged_rec.run.elapsed_ms = elapsed;
                            results_ref
                                .lock()
                                .unwrap()
                                .push((tech_idx, merged_rec, merged_out, first_err));
                        });
                    }
                }
            }

            // Single-pass file-centric fan-out producer:
            // - Disk images: 4 parallel `icat` extractor threads extracting each unique file ONCE!
            // - Shared-stage directories: 4 parallel copy threads copying each unique file ONCE!
            // - Zero-copy directories: 2 threads verifying via EvidenceRoot and streaming paths directly!
            let fanout_threads = if root.is_none() {
                IMAGE_EXTRACT_CONCURRENCY.min(fast_slot_count())
            } else if matches!(opts.staging, StagingStrategy::SharedRefcounted) {
                4.min(fast_slot_count())
            } else {
                2.min(fast_slot_count())
            };
            let next_file = AtomicUsize::new(0);
            let rr_counters: Vec<AtomicUsize> = (0..active_indices.len())
                .map(|_| AtomicUsize::new(0))
                .collect();

            let all_prefix_capped_inproc = !active_indices.is_empty()
                && slot_is_inprocess.iter().all(|&b| b)
                && slot_prefix.iter().all(|p| p.is_some());
            let mut fanout_order: Vec<usize> = (0..unique_files.len()).collect();
            let physical_key = |c: &TechniqueCandidate| -> (u64, u64) {
                match shared_image_session.as_ref() {
                    Some(session) => session.locality_sort_key(&source.id, &c.file_id),
                    None => {
                        let (num, _) = locality_file_id_key(&c.file_id);
                        (0, num)
                    }
                }
            };
            if all_prefix_capped_inproc {
                // Pure prefix-only in-process waves (`file.type` + `extension.mismatch`)
                // read at most 64 KiB per file, so sorting by true physical NTFS MFT
                // `(fs_offset, meta_addr)` order keeps 32 consecutive files inside the
                // exact same 32 KiB EWF `$MFT` chunk and maximizes cluster locality.
                let keys: Vec<(u64, u64)> = unique_files.iter().map(physical_key).collect();
                fanout_order.sort_unstable_by_key(|&i| keys[i]);
            } else if !active_indices.is_empty() && slot_is_inprocess.iter().all(|&b| b) {
                // Wave 3A bulk in-process scanners: small/medium files first, then pure
                // physical MFT order within each size tier to maximize E01 chunk reuse.
                let keys: Vec<(u8, (u64, u64))> = unique_files
                    .iter()
                    .map(|c| (size_priority_tier(c.size), physical_key(c)))
                    .collect();
                fanout_order.sort_unstable_by_key(|&i| keys[i]);
            } else {
                let keys: Vec<(u8, u8, (u64, u64))> = unique_files
                    .iter()
                    .map(|c| {
                        (
                            size_priority_tier(c.size),
                            extension_priority_bucket(c),
                            physical_key(c),
                        )
                    })
                    .collect();
                fanout_order.sort_unstable_by_key(|&i| keys[i]);
            }

            let unique_files_ref = &unique_files;
            let file_targets_ref = &file_targets;
            let fanout_order_ref = &fanout_order;
            let slot_prefix_ref = &slot_prefix;
            let slot_skip_comp_ref = &slot_skip_comp;
            let slot_filename_agnostic_ref = &slot_filename_agnostic;
            let slot_is_inprocess_ref = &slot_is_inprocess;
            let slot_inprocess_hash_cfg_ref = &slot_inprocess_hash_cfg;
            let slot_inprocess_read_bytes_ref = &slot_inprocess_read_bytes;
            let slot_inprocess_full_limit_ref = &slot_inprocess_full_limit;
            let slot_run_ids_ref = &slot_run_ids;
            let slot_cancel_flags_ref = &slot_cancel_flags;
            let slot_defer_flags_ref = &slot_defer_flags;
            let slot_deferred_candidates_ref = &slot_deferred_candidates;
            let slot_backpressure_spill: Vec<Mutex<Vec<usize>>> = (0..active_indices.len())
                .map(|_| Mutex::new(Vec::new()))
                .collect();
            let slot_backpressure_spill_ref = &slot_backpressure_spill;
            let allow_backpressure_spill = active_indices.len() > 1;
            let rr_ref = &rr_counters;
            let shared_stage_ref = &shared_stage_root;
            let window_ref = &window;
            let data_dir_ref = &self.config.data_dir;
            let coord_ref = self;
            let cancel_probe_ref = &cancel_probe;
            let aborted_ref = &aborted;
            let shared_image_session_ref = shared_image_session.as_ref();
            let hardlink_deduper = HardlinkStreamDeduper::default();
            let hardlink_deduper_ref = &hardlink_deduper;

            // Shared single-candidate staging + dispatch helper used both by the
            // parallel fan-out pass and by isolated per-slot backpressure drain threads.
            let stage_and_dispatch = |stage_tag: &str,
                                      fidx: usize,
                                      candidate: &TechniqueCandidate,
                                      targets: &[usize],
                                      evidence_root: Option<&EvidenceRoot>,
                                      parent_cache: &mut HashMap<PathBuf, EvidenceDirectory>,
                                      spill_on_full: bool,
                                      all_senders: Option<&[Vec<mpsc::SyncSender<StreamEnvelope>>]>,
                                      single_senders: Option<&[mpsc::SyncSender<StreamEnvelope>]>| {
                let any_needs_companions =
                    targets.iter().any(|&s| !slot_skip_comp_ref[s]);
                let max_prefix = if targets.iter().all(|&s| slot_prefix_ref[s].is_some())
                {
                    targets.iter().filter_map(|&s| slot_prefix_ref[s]).max()
                } else {
                    None
                };

                let stream_dedup_key = if root.is_none()
                    && candidate.content_path.is_none()
                {
                    shared_image_session_ref.and_then(|session| {
                        coord_ref.image_content.stream_dedup_key_with_session(
                            &source.case_id,
                            source,
                            session,
                            &candidate.file_id,
                            candidate.size,
                        )
                    })
                } else {
                    None
                };

                let mut in_memory_entry: Option<Arc<InMemoryStreamData>> = None;
                if root.is_none()
                    && candidate.content_path.is_none()
                    && !any_needs_companions
                    && targets.iter().all(|&s| {
                        slot_is_inprocess_ref[s]
                            && slot_inprocess_full_limit_ref[s]
                                .is_none_or(|lim| candidate.size <= lim as u64)
                    })
                {
                    // Zero-temp-file direct in-memory streaming from EWF/Raw/NTFS!
                    // Streams each file directly from the in-process chunk cache into
                    // memory (computing MD5/SHA-1/SHA-256 on the fly and capturing the
                    // 64 KiB prefix for file.type / extension.mismatch or full image
                    // bytes <= 16 MiB for perceptual hashing) with ZERO temp files on
                    // disk and ZERO OS AV scanner overhead.
                    let t0 = Instant::now();
                    let mut merged_hash_cfg: Option<InProcessHashConfig> = None;
                    for &s in targets {
                        if let Some(cfg) = slot_inprocess_hash_cfg_ref[s].as_ref() {
                            match merged_hash_cfg.as_mut() {
                                None => merged_hash_cfg = Some(cfg.clone()),
                                Some(acc) => {
                                    acc.has_md5 |= cfg.has_md5;
                                    acc.has_sha1 |= cfg.has_sha1;
                                    acc.has_sha256 |= cfg.has_sha256;
                                    acc.max_input_bytes =
                                        acc.max_input_bytes.max(cfg.max_input_bytes);
                                }
                            }
                        }
                    }
                    let hash_cfg = merged_hash_cfg.as_ref();
                    let needs_full_capture = targets
                        .iter()
                        .any(|&s| slot_inprocess_full_limit_ref[s].is_some());
                    let mut capture_prefix_len = targets
                        .iter()
                        .map(|&s| slot_inprocess_read_bytes_ref[s])
                        .max()
                        .unwrap_or(0);
                    if needs_full_capture {
                        capture_prefix_len =
                            capture_prefix_len.max(candidate.size as usize);
                    }
                    let want_hash = hash_cfg
                        .is_some_and(|cfg| candidate.size <= cfg.max_input_bytes);
                    let max_bytes = if want_hash || needs_full_capture {
                        None
                    } else {
                        Some(candidate.size.min(capture_prefix_len as u64))
                    };
                    let mem_cache_key = stream_dedup_key.as_ref().map(|sk| {
                        InMemoryStreamCacheKey {
                            stream: sk.clone(),
                            max_bytes,
                            capture_prefix_len,
                            md5: want_hash && hash_cfg.is_some_and(|c| c.has_md5),
                            sha1: want_hash && hash_cfg.is_some_and(|c| c.has_sha1),
                            sha256: want_hash
                                && hash_cfg.is_some_and(|c| c.has_sha256),
                        }
                    });
                    if let Some(ref mk) = mem_cache_key
                        && let Some(cached) = hardlink_deduper_ref.get_in_memory(mk)
                    {
                        in_memory_entry = Some(cached);
                    } else {
                        let expected_stream_len =
                            max_bytes.map_or(candidate.size, |m| candidate.size.min(m));
                        let mut collector = DirectMemoryCollector::new(
                            capture_prefix_len,
                            want_hash.then_some(hash_cfg).flatten(),
                        );
                        let streamed = match shared_image_session_ref {
                            Some(session) => coord_ref
                                .image_content
                                .try_stream_direct_with_session(
                                    &source.case_id,
                                    source,
                                    session,
                                    &candidate.file_id,
                                    candidate.size,
                                    max_bytes,
                                    &mut collector,
                                ),
                            None => coord_ref.image_content.try_stream_direct_to(
                                &source.case_id,
                                source,
                                &candidate.file_id,
                                candidate.size,
                                max_bytes,
                                &mut collector,
                            ),
                        };
                        if let Ok(true) = streamed
                            && collector.total_written == expected_stream_len
                        {
                            perf_metrics::add_staging(
                                t0.elapsed().as_nanos() as u64,
                                0,
                                collector.total_written,
                            );
                            let entry = Arc::new(collector.finish(candidate.size));
                            if let Some(mk) = mem_cache_key {
                                hardlink_deduper_ref
                                    .put_in_memory(mk, Arc::clone(&entry));
                            }
                            in_memory_entry = Some(entry);
                        }
                    }
                }

                let shared_entry: Option<Arc<SharedStagedEntry>> =
                    if in_memory_entry.is_some() {
                        None
                    } else if let (Some(dir_root), Some(ev_root)) = (root, evidence_root) {
                        // Directory source path!
                        let needs_prefix_copy = targets.iter().any(|&s| {
                            prefix_truncation_needed(slot_prefix_ref[s], candidate.size)
                        });
                        let use_zero_copy = matches!(
                            opts.staging,
                            StagingStrategy::ZeroCopyDirect
                        ) && candidate.content_path.is_none()
                            && !needs_prefix_copy;

                        if use_zero_copy {
                            let t0 = Instant::now();
                            let Ok(parent) = open_staging_parent_cached(
                                ev_root,
                                &candidate.relative_path,
                                parent_cache,
                            ) else {
                                return;
                            };
                            let Some(basename) = candidate.relative_path.file_name() else {
                                return;
                            };
                            let Ok(original) =
                                open_staging_child(ev_root, parent, basename)
                            else {
                                return;
                            };
                            if original.len() != candidate.size {
                                return;
                            }
                            let direct_path = dir_root.join(&candidate.relative_path);
                            let mut companions = Vec::new();
                            if any_needs_companions {
                                for suffix in ["-wal", "-shm", "-journal"] {
                                    let mut cname = basename.to_os_string();
                                    cname.push(suffix);
                                    if open_staging_child(ev_root, parent, &cname).is_ok() {
                                        if let Some(p) = direct_path.parent() {
                                            companions.push(p.join(&cname));
                                        }
                                    }
                                }
                            }
                            perf_metrics::add_staging(
                                t0.elapsed().as_nanos() as u64,
                                0,
                                0,
                            );
                            Some(Arc::new(SharedStagedEntry {
                                stage_dir: None,
                                stage_file: None,
                                staged_path: direct_path,
                                companions,
                                permit: None,
                            }))
                        } else {
                            // Directory shared refcounted staging (copy ONCE!)
                            window_ref.acquire();
                            let t0 = Instant::now();
                            let fdir = shared_stage_ref.join(format!("f-{stage_tag}"));
                            if fs::create_dir_all(&fdir).is_err() {
                                window_ref.release();
                                return;
                            }
                            let sname = safe_basename(&candidate.relative_path)
                                .unwrap_or_else(|_| "input.bin".into());
                            let spath = fdir.join(sname);
                            let mut companions = Vec::new();
                            let mut copied_bytes = 0u64;
                            let mut copied_files = 0u64;
                            let mat_size = max_prefix
                                .map_or(candidate.size, |l| candidate.size.min(l));

                            let ok = if let Some(content_path) = &candidate.content_path {
                                if max_prefix.is_some() {
                                    stage_derived_prefix(
                                        data_dir_ref,
                                        source,
                                        content_path,
                                        candidate.size,
                                        mat_size,
                                        &spath,
                                    )
                                    .is_ok()
                                } else if let Ok((resolved, _)) =
                                    validate_derived_content_path(
                                        data_dir_ref,
                                        source,
                                        content_path,
                                    )
                                {
                                    fs::copy(&resolved, &spath).is_ok()
                                } else {
                                    false
                                }
                            } else if let Ok(parent) = open_staging_parent_cached(
                                ev_root,
                                &candidate.relative_path,
                                parent_cache,
                            ) && let Ok(original) = open_staging_child(
                                ev_root,
                                parent,
                                candidate.relative_path.file_name().unwrap_or_default(),
                            ) {
                                let c_ok = if max_prefix.is_some() {
                                    copy_staging_evidence_prefix_checked(
                                        ev_root,
                                        &original,
                                        candidate.size,
                                        mat_size,
                                        &spath,
                                        false,
                                    )
                                    .is_ok()
                                } else {
                                    copy_staging_evidence(ev_root, &original, &spath).is_ok()
                                };
                                if c_ok && any_needs_companions {
                                    if let Some(base) = candidate.relative_path.file_name() {
                                        for suffix in ["-wal", "-shm", "-journal"] {
                                            let mut cname = base.to_os_string();
                                            cname.push(suffix);
                                            if let Ok(comp) =
                                                open_staging_child(ev_root, parent, &cname)
                                            {
                                                let ctarget = fdir.join(&cname);
                                                if copy_staging_evidence(
                                                    ev_root, &comp, &ctarget,
                                                )
                                                .is_ok()
                                                {
                                                    let _ = set_read_only(&ctarget);
                                                    copied_bytes += comp.len();
                                                    copied_files += 1;
                                                    companions.push(ctarget);
                                                }
                                            }
                                        }
                                    }
                                }
                                c_ok
                            } else {
                                false
                            };

                            if !ok {
                                let _ = fs::remove_dir_all(&fdir);
                                window_ref.release();
                                return;
                            }
                            let _ = set_read_only(&spath);
                            copied_bytes += mat_size;
                            copied_files += 1;
                            perf_metrics::add_staging(
                                t0.elapsed().as_nanos() as u64,
                                copied_files,
                                copied_bytes,
                            );
                            Some(Arc::new(SharedStagedEntry {
                                stage_dir: Some(fdir),
                                stage_file: None,
                                staged_path: spath,
                                companions,
                                permit: Some(window_ref.clone()),
                            }))
                        }
                    } else {
                        // Disk-image source path: parallel shared single-pass extraction
                        // with physical NTFS stream deduplication across hard links!
                        let use_flat_mstage = !any_needs_companions
                            && targets.iter().all(|&s| slot_filename_agnostic_ref[s]);
                        let dedup_claim = stream_dedup_key.as_ref().map(|sk| {
                            hardlink_deduper_ref.claim_staged(sk.clone(), max_prefix)
                        });
                        if let Some(StagedDedupClaim::Reuse(existing)) = dedup_claim {
                            if use_flat_mstage {
                                Some(existing)
                            } else {
                                window_ref.acquire();
                                let fdir = shared_stage_ref.join(format!("img-{stage_tag}"));
                                let sname = safe_basename(&candidate.relative_path)
                                    .unwrap_or_else(|_| "input.bin".into());
                                let spath = fdir.join(sname);
                                let linked = fs::create_dir_all(&fdir).is_ok()
                                    && fs::hard_link(&existing.staged_path, &spath)
                                        .or_else(|_| {
                                            fs::copy(&existing.staged_path, &spath).map(|_| ())
                                        })
                                        .is_ok();
                                if !linked {
                                    let _ = fs::remove_dir_all(&fdir);
                                    window_ref.release();
                                    return;
                                }
                                let mut companions = Vec::new();
                                if any_needs_companions {
                                    if let Ok(img_comps) =
                                        coord_ref.image_content.sqlite_companions(
                                            &source.case_id,
                                            source,
                                            &candidate.file_id,
                                        )
                                    {
                                        for comp in img_comps {
                                            let ctarget = fdir.join(&comp.name);
                                            let comp_res = match shared_image_session_ref {
                                                Some(session) => coord_ref
                                                    .image_content
                                                    .extract_file_with_session(
                                                        &source.case_id,
                                                        source,
                                                        session,
                                                        &comp.file_id,
                                                        comp.size,
                                                        &ctarget,
                                                    ),
                                                None => coord_ref.image_content.extract_file(
                                                    &source.case_id,
                                                    source,
                                                    &comp.file_id,
                                                    comp.size,
                                                    &ctarget,
                                                ),
                                            };
                                            if comp_res.is_ok() {
                                                let _ = set_read_only(&ctarget);
                                                companions.push(ctarget);
                                            }
                                        }
                                    }
                                }
                                Some(Arc::new(SharedStagedEntry {
                                    stage_dir: Some(fdir),
                                    stage_file: None,
                                    staged_path: spath,
                                    companions,
                                    permit: Some(window_ref.clone()),
                                }))
                            }
                        } else {
                            let flight_guard = match dedup_claim {
                                Some(StagedDedupClaim::Extract(g)) => Some(g),
                                _ => None,
                            };
                            window_ref.acquire();
                            let t0 = Instant::now();
                            let (fdir_opt, spath) = if use_flat_mstage {
                                (
                                    None,
                                    shared_stage_ref.join(format!("img-{stage_tag}.mstage")),
                                )
                            } else {
                                let fdir = shared_stage_ref.join(format!("img-{stage_tag}"));
                                if fs::create_dir_all(&fdir).is_err() {
                                    window_ref.release();
                                    return;
                                }
                                let sname = safe_basename(&candidate.relative_path)
                                    .unwrap_or_else(|_| "input.bin".into());
                                let spath = fdir.join(sname);
                                (Some(fdir), spath)
                            };
                            let mut companions = Vec::new();
                            let mut copied_bytes = 0u64;
                            let mut copied_files = 0u64;
                            let mat_size = max_prefix
                                .map_or(candidate.size, |l| candidate.size.min(l));

                            let ok = if let Some(content_path) = &candidate.content_path {
                                if max_prefix.is_some() {
                                    stage_derived_prefix(
                                        data_dir_ref,
                                        source,
                                        content_path,
                                        candidate.size,
                                        mat_size,
                                        &spath,
                                    )
                                    .is_ok()
                                } else if let Ok((resolved, _)) =
                                    validate_derived_content_path(
                                        data_dir_ref,
                                        source,
                                        content_path,
                                    )
                                {
                                    fs::copy(&resolved, &spath).is_ok()
                                } else {
                                    false
                                }
                            } else {
                                let extracted = match (
                                    shared_image_session_ref,
                                    max_prefix.is_some(),
                                ) {
                                    (Some(session), true) => coord_ref
                                        .image_content
                                        .extract_file_prefix_with_session(
                                            &source.case_id,
                                            source,
                                            session,
                                            &candidate.file_id,
                                            candidate.size,
                                            mat_size as usize,
                                            &spath,
                                        ),
                                    (Some(session), false) => coord_ref
                                        .image_content
                                        .extract_file_with_session(
                                            &source.case_id,
                                            source,
                                            session,
                                            &candidate.file_id,
                                            candidate.size,
                                            &spath,
                                        ),
                                    (None, true) => {
                                        coord_ref.image_content.extract_file_prefix(
                                            &source.case_id,
                                            source,
                                            &candidate.file_id,
                                            candidate.size,
                                            mat_size as usize,
                                            &spath,
                                        )
                                    }
                                    (None, false) => {
                                        coord_ref.image_content.extract_file(
                                            &source.case_id,
                                            source,
                                            &candidate.file_id,
                                            candidate.size,
                                            &spath,
                                        )
                                    }
                                };
                                if extracted.is_ok()
                                    && any_needs_companions
                                    && let Some(ref fdir) = fdir_opt
                                {
                                    if let Ok(img_comps) =
                                        coord_ref.image_content.sqlite_companions(
                                            &source.case_id,
                                            source,
                                            &candidate.file_id,
                                        )
                                    {
                                        for comp in img_comps {
                                            let ctarget = fdir.join(&comp.name);
                                            let comp_res = match shared_image_session_ref {
                                                Some(session) => coord_ref
                                                    .image_content
                                                    .extract_file_with_session(
                                                        &source.case_id,
                                                        source,
                                                        session,
                                                        &comp.file_id,
                                                        comp.size,
                                                        &ctarget,
                                                    ),
                                                None => coord_ref.image_content.extract_file(
                                                    &source.case_id,
                                                    source,
                                                    &comp.file_id,
                                                    comp.size,
                                                    &ctarget,
                                                ),
                                            };
                                            if comp_res.is_ok() {
                                                let _ = set_read_only(&ctarget);
                                                copied_bytes += comp.size;
                                                copied_files += 1;
                                                companions.push(ctarget);
                                            }
                                        }
                                    }
                                }
                                extracted.is_ok()
                            };

                            if !ok {
                                if let Some(ref fdir) = fdir_opt {
                                    let _ = fs::remove_dir_all(fdir);
                                } else {
                                    remove_staged_file(&spath);
                                }
                                window_ref.release();
                                return;
                            }
                            if !use_flat_mstage {
                                let _ = set_read_only(&spath);
                            }
                            copied_bytes += mat_size;
                            copied_files += 1;
                            perf_metrics::add_staging(
                                t0.elapsed().as_nanos() as u64,
                                copied_files,
                                copied_bytes,
                            );
                            let (stage_dir, stage_file) = match fdir_opt {
                                Some(fdir) => (Some(fdir), None),
                                None => (None, Some(spath.clone())),
                            };
                            let entry = Arc::new(SharedStagedEntry {
                                stage_dir,
                                stage_file,
                                staged_path: spath,
                                companions,
                                permit: Some(window_ref.clone()),
                            });
                            if let Some(guard) = flight_guard {
                                guard.finish(Arc::downgrade(&entry));
                            }
                            Some(entry)
                        }
                    };

                if in_memory_entry.is_none() && shared_entry.is_none() {
                    return;
                }
                let base_meta = base_input_metadata(candidate);
                let source_path = candidate
                    .relative_path
                    .to_string_lossy()
                    .replace('\\', "/");

                let actual_staged_size = if in_memory_entry.is_some() {
                    candidate.size
                } else {
                    max_prefix.map_or(candidate.size, |l| candidate.size.min(l))
                };
                for &slot_pos in targets {
                    let senders: &[mpsc::SyncSender<StreamEnvelope>] = match (all_senders, single_senders) {
                        (Some(all), _) => &all[slot_pos],
                        (None, Some(one)) => one,
                        (None, None) => &[],
                    };
                    if senders.is_empty() {
                        continue;
                    }
                    let seq = rr_ref[slot_pos].fetch_add(1, Ordering::Relaxed);
                    let shard_tx = &senders[seq % senders.len()];
                    let mut metadata = base_meta.clone();
                    if actual_staged_size < candidate.size
                        && slot_prefix_ref[slot_pos].is_some()
                    {
                        metadata.insert(
                            "materialization".into(),
                            json!({
                                "kind": "prefix", "offset": 0, "length": actual_staged_size,
                                "logical_size": candidate.size,
                            }),
                        );
                    }
                    let staged_path = shared_entry
                        .as_ref()
                        .map(|e| e.staged_path.clone())
                        .unwrap_or_default();
                    let companions = if slot_skip_comp_ref[slot_pos] {
                        Vec::new()
                    } else {
                        shared_entry
                            .as_ref()
                            .map(|e| e.companions.clone())
                            .unwrap_or_default()
                    };
                    let staged = StagedInput {
                        input_id: format!("in-{seq:06}"),
                        worker_run_id: format!(
                            "{}:stream-{}",
                            slot_run_ids_ref[slot_pos],
                            seq % senders.len()
                        ),
                        file_id: candidate.file_id.clone(),
                        source_path: source_path.clone(),
                        staged_path,
                        companions,
                        metadata,
                        derivation_depth: candidate.derivation_depth,
                        content_sha256: candidate.content_sha256.clone(),
                        ancestry_hashes: candidate.ancestry_hashes.clone(),
                    };
                    let mut env = StreamEnvelope {
                        staged,
                        in_memory: in_memory_entry.clone(),
                        _lease: shared_entry.clone(),
                    };
                    let mut full_spins = 0u32;
                    loop {
                        if aborted_ref.load(Ordering::Relaxed)
                            || slot_cancel_flags_ref[slot_pos]
                                .as_ref()
                                .is_some_and(|flag| flag.load(Ordering::Acquire))
                        {
                            break;
                        }
                        if slot_defer_flags_ref[slot_pos]
                            .as_ref()
                            .is_some_and(|flag| flag.load(Ordering::Acquire))
                        {
                            slot_deferred_candidates_ref[slot_pos]
                                .lock()
                                .unwrap()
                                .push(candidate.clone());
                            break;
                        }
                        match shard_tx.try_send(env) {
                            Ok(()) => break,
                            Err(mpsc::TrySendError::Full(returned)) => {
                                if spill_on_full && full_spins >= 5 {
                                    // Never let one slow worker's full channel stall all
                                    // shared fan-out extractor threads for fast techniques!
                                    // Drop `returned` immediately (releasing its staging
                                    // permit once other slots finish) and drain this slow
                                    // slot on its own isolated feeder thread after fan-out.
                                    slot_backpressure_spill_ref[slot_pos]
                                        .lock()
                                        .unwrap()
                                        .push(fidx);
                                    drop(returned);
                                    break;
                                }
                                full_spins = full_spins.saturating_add(1);
                                env = returned;
                                thread::sleep(Duration::from_millis(5));
                            }
                            Err(mpsc::TrySendError::Disconnected(_)) => break,
                        }
                    }
                }
            };
            let stage_and_dispatch_ref = &stage_and_dispatch;
            let slot_senders_ref = &slot_senders;

            thread::scope(|fan_scope| {
                for _ in 0..fanout_threads {
                    let next_ref = &next_file;
                    fan_scope.spawn(move || {
                        let evidence_root = root.and_then(|r| {
                            EvidenceRoot::open(r, RootOptions::default()).ok()
                        });
                        if root.is_some() && evidence_root.is_none() {
                            return;
                        }
                        let mut parent_cache = HashMap::<PathBuf, EvidenceDirectory>::new();
                        loop {
                            if aborted_ref.load(Ordering::Relaxed)
                                || coord_ref.is_shutting_down()
                                || cancel_probe_ref
                                    .as_ref()
                                    .is_some_and(|t| coord_ref.technique_cancelled(t))
                            {
                                aborted_ref.store(true, Ordering::Release);
                                break;
                            }
                            let order_pos = next_ref.fetch_add(1, Ordering::Relaxed);
                            if order_pos >= fanout_order_ref.len() {
                                break;
                            }
                            let fidx = fanout_order_ref[order_pos];
                            let candidate = &unique_files_ref[fidx];
                            let mut active_targets: Vec<usize> = Vec::new();
                            for &s in &file_targets_ref[fidx] {
                                if slot_cancel_flags_ref[s]
                                    .as_ref()
                                    .is_some_and(|flag| flag.load(Ordering::Acquire))
                                {
                                    continue;
                                }
                                if slot_defer_flags_ref[s]
                                    .as_ref()
                                    .is_some_and(|flag| flag.load(Ordering::Acquire))
                                {
                                    slot_deferred_candidates_ref[s]
                                        .lock()
                                        .unwrap()
                                        .push(candidate.clone());
                                    continue;
                                }
                                active_targets.push(s);
                            }
                            if active_targets.is_empty() {
                                continue;
                            }
                            // Feed in-process scanners before external workers so a slow
                            // external channel never delays in-process delivery.
                            active_targets.sort_unstable_by_key(|&s| {
                                if slot_is_inprocess_ref[s] { 0u8 } else { 1u8 }
                            });
                            let stage_tag = format!("{fidx:06}");
                            stage_and_dispatch_ref(
                                &stage_tag,
                                fidx,
                                candidate,
                                &active_targets,
                                evidence_root.as_ref(),
                                &mut parent_cache,
                                allow_backpressure_spill,
                                Some(slot_senders_ref.as_slice()),
                                None,
                            );
                        }
                    });
                }
            });

            // Immediately close channels for every fast slot that had zero spillover so
            // fast workers finish right away, while draining any backpressure-spilled
            // slow slots concurrently on isolated per-slot feeder threads.
            thread::scope(|drain_scope| {
                for (slot_pos, senders) in slot_senders.into_iter().enumerate() {
                    let mut spilled =
                        std::mem::take(&mut *slot_backpressure_spill[slot_pos].lock().unwrap());
                    if spilled.is_empty() || aborted_ref.load(Ordering::Acquire) {
                        drop(senders);
                        continue;
                    }
                    spilled.sort_unstable_by(|&a, &b| {
                        let ca = &unique_files_ref[a];
                        let cb = &unique_files_ref[b];
                        size_priority_tier(ca.size)
                            .cmp(&size_priority_tier(cb.size))
                            .then_with(|| {
                                extension_priority_bucket(ca).cmp(&extension_priority_bucket(cb))
                            })
                            .then_with(|| {
                                locality_file_id_key(&ca.file_id)
                                    .cmp(&locality_file_id_key(&cb.file_id))
                            })
                    });
                    drain_scope.spawn(move || {
                        let evidence_root = root.and_then(|r| {
                            EvidenceRoot::open(r, RootOptions::default()).ok()
                        });
                        if root.is_some() && evidence_root.is_none() {
                            drop(senders);
                            return;
                        }
                        let mut parent_cache = HashMap::<PathBuf, EvidenceDirectory>::new();
                        let one_target = [slot_pos];
                        for fidx in spilled {
                            if aborted_ref.load(Ordering::Relaxed)
                                || coord_ref.is_shutting_down()
                                || slot_cancel_flags_ref[slot_pos]
                                    .as_ref()
                                    .is_some_and(|flag| flag.load(Ordering::Acquire))
                            {
                                break;
                            }
                            let candidate = &unique_files_ref[fidx];
                            if slot_defer_flags_ref[slot_pos]
                                .as_ref()
                                .is_some_and(|flag| flag.load(Ordering::Acquire))
                            {
                                slot_deferred_candidates_ref[slot_pos]
                                    .lock()
                                    .unwrap()
                                    .push(candidate.clone());
                                continue;
                            }
                            let stage_tag = format!("sp{slot_pos}-{fidx:06}");
                            stage_and_dispatch_ref(
                                &stage_tag,
                                fidx,
                                candidate,
                                &one_target,
                                evidence_root.as_ref(),
                                &mut parent_cache,
                                false,
                                None,
                                Some(senders.as_slice()),
                            );
                        }
                        drop(senders);
                    });
                }
            });
        });

        if needs_shared_dir {
            let t_clean = Instant::now();
            let _ = fs::remove_dir_all(&shared_stage_root);
            perf_metrics::add_cleanup(t_clean.elapsed().as_nanos() as u64);
        }

        for (k, v) in mime_out.into_inner().unwrap() {
            discovered_mime.entry(k).or_default().extend(v);
        }
        let mut deferred_by_tech: HashMap<usize, Vec<TechniqueCandidate>> = HashMap::new();
        for (slot_pos, cell) in slot_deferred_candidates.into_iter().enumerate() {
            let list = cell.into_inner().unwrap();
            if !list.is_empty() {
                deferred_by_tech.insert(active_indices[slot_pos], list);
            }
        }
        for (tech_idx, mut record, outcome, err) in results.into_inner().unwrap() {
            let remaining = deferred_by_tech.remove(&tech_idx).unwrap_or_default();
            let cancelled = self.technique_cancelled(&record)
                || self.is_technique_cancel_requested(&record.job.id);
            if !cancelled
                && err.is_none()
                && !remaining.is_empty()
                && let Some(out) = deferred_out.as_deref_mut()
            {
                let total = record.job.total.unwrap_or(record.run.processed + remaining.len() as u64);
                record.job.status = "queued".into();
                record.job.phase = "deferred".into();
                record.job.message = format!(
                    "Moved later in queue ({} / {} processed)",
                    record.run.processed, total
                );
                record.run.message = record.job.message.clone();
                self.persist_technique(&record);
                techniques[tech_idx] = record;
                out.insert(tech_idx, remaining);
                aggregate.processed += outcome.processed;
                aggregate.artifacts += outcome.artifacts;
                aggregate.warnings += outcome.warnings;
                continue;
            }
            let (final_out, succeeded) =
                self.finalize_streaming_technique(&mut record, outcome, err, opts.bulk_promote);
            techniques[tech_idx] = record;
            if succeeded && opts.bulk_promote {
                let t = &techniques[tech_idx];
                promoted_runs.push((
                    tech_idx,
                    t.run.technique_id.clone(),
                    t.run.technique_version.clone(),
                    t.run.id.clone(),
                ));
            }
            aggregate.processed += final_out.processed;
            aggregate.artifacts += final_out.artifacts;
            aggregate.warnings += final_out.warnings;
        }
    }

    /// In-process multi-threaded native fast-path for `org.martyrdom.file.type`
    /// and `org.martyrdom.extension.mismatch`.
    /// Calls the exact same crate functions (`martyrdom_file_type::parse_input_with_buffer`
    /// and `martyrdom_extension_mismatch::analyze_input`) as the standalone worker
    /// binaries with zero process spawn, zero pipes, and zero JSONL IPC!
    #[allow(clippy::too_many_arguments)]
    fn execute_inprocess_technique_sharded(
        &self,
        root: Option<&Path>,
        source: &DataSourceRecord,
        technique: &mut ScheduledTechnique,
        rxs: Vec<mpsc::Receiver<StreamEnvelope>>,
        sink_tx: Option<&mpsc::SyncSender<SinkMessage>>,
        abort: &Arc<AtomicBool>,
        mime_router: Option<(
            &[usize],
            &PreparedCatalogMatcher<'_, '_>,
            &Mutex<HashMap<usize, Vec<(TechniqueCandidate, String)>>>,
            &HashMap<String, TechniqueCandidate>,
        )>,
    ) -> AppResult<TechniqueOutcome> {
        let start_config = self.technique_start_config(technique, None)?;
        let config_json = serde_json::Value::Object(start_config.values.clone());
        let tech_id = technique.definition.manifest.id.clone();
        let base_elapsed_ms = technique.run.elapsed_ms.max(technique.job.elapsed_ms);
        let first_input_at: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let first_input_ref = &first_input_at;
        let base_processed = technique.job.processed;
        let base_artifacts = technique.run.artifact_count;
        let base_warnings = technique.job.warning_count;
        technique.job.message = format!(
            "Running {} in-process",
            technique.definition.manifest.name
        );
        technique.run.message = technique.job.message.clone();
        self.persist_technique(technique);

        let total_processed = AtomicU64::new(0);
        let total_rejected = AtomicU64::new(0);
        let total_artifacts = AtomicU64::new(0);
        let total_warnings = AtomicU64::new(0);
        let first_error: Mutex<Option<String>> = Mutex::new(None);
        let last_persist: Mutex<Instant> = Mutex::new(Instant::now());
        let tech_template = technique.clone();
        let maybe_persist = |coord: &IngestService| {
            let Ok(mut guard) = last_persist.try_lock() else {
                return;
            };
            if guard.elapsed() < Duration::from_millis(1_000) {
                return;
            }
            *guard = Instant::now();
            drop(guard);
            let mut snap = tech_template.clone();
            let proc_now = base_processed.saturating_add(total_processed.load(Ordering::Relaxed));
            let arts_now = base_artifacts.saturating_add(total_artifacts.load(Ordering::Relaxed));
            let warn_now = base_warnings.saturating_add(total_warnings.load(Ordering::Relaxed));
            let session_ms = first_input_ref
                .get()
                .map_or(0, |t| t.elapsed().as_millis() as u64);
            let elapsed = base_elapsed_ms.saturating_add(session_ms);
            snap.job.processed = proc_now;
            snap.run.processed = proc_now;
            snap.run.artifact_count = arts_now;
            snap.job.warning_count = warn_now;
            snap.run.warning_count = warn_now;
            snap.job.elapsed_ms = elapsed;
            snap.run.elapsed_ms = elapsed;
            snap.job.message = format!("Processed {proc_now} technique inputs");
            snap.run.message = snap.job.message.clone();
            coord.persist_technique(&snap);
        };
        let maybe_persist_ref = &maybe_persist;

        match tech_id.as_str() {
            "org.martyrdom.file.type" => {
                let parse_cfg = martyrdom_file_type::ParseConfig::from_json(&config_json)
                    .map_err(|e| AppError::Unavailable(e.to_string()))?;
                let parse_cfg_ref = &parse_cfg;

                thread::scope(|scope| {
                    for rx in rxs {
                        let coord = self.clone();
                        let tech_c = tech_template.clone();
                        let sink_c = sink_tx.cloned();
                        let proc_c = &total_processed;
                        let rej_c = &total_rejected;
                        let arts_c = &total_artifacts;
                        let warn_c = &total_warnings;
                        let err_c = &first_error;
                        let abort_c = abort.clone();
                        scope.spawn(move || {
                            let mut read_buf = Vec::new();
                            let mut pending_rows: Vec<ArtifactRecord> = Vec::new();
                            let mut pending_checkpoints: Vec<String> = Vec::new();
                            let mut pending_oldest: Option<Instant> = None;
                            let mut mime_scratch = Vec::new();

                            let flush_rows = |rows: &mut Vec<ArtifactRecord>,
                                              checkpoints: &mut Vec<String>,
                                              oldest: &mut Option<Instant>|
                             -> AppResult<()> {
                                if rows.is_empty() && checkpoints.is_empty() {
                                    return Ok(());
                                }
                                let count = rows.len() as u64;
                                let seq = coord
                                    .artifact_batch_sequence
                                    .fetch_add(1, Ordering::AcqRel);
                                let batch = ArtifactBatch {
                                    case_id: source.case_id.clone(),
                                    source_id: source.id.clone(),
                                    rows: std::mem::take(rows),
                                    batch_sequence: seq,
                                    module_run_id: Some(tech_c.run.id.clone()),
                                    technique_id: Some(tech_c.run.technique_id.clone()),
                                };
                                let completed_file_ids = std::mem::take(checkpoints);
                                *oldest = None;
                                if let Some(tx) = sink_c.as_ref() {
                                    tx.send(SinkMessage::Submit(SinkSubmission {
                                        batch,
                                        job_id: tech_c.job.id.clone(),
                                        live_run: tech_c.run.clone(),
                                        completed_file_ids,
                                    }))
                                    .map_err(|_| {
                                        AppError::Unavailable("async duckdb sink closed".into())
                                    })?;
                                } else {
                                    if !batch.rows.is_empty() {
                                        let t0 = Instant::now();
                                        let commit = coord.analytics.append_artifact_batch(&batch)?;
                                        perf_metrics::add_duckdb_append(
                                            t0.elapsed().as_nanos() as u64,
                                        );
                                        if commit.rows > 0 {
                                            perf_metrics::record_first_artifact();
                                        }
                                    }
                                    if !completed_file_ids.is_empty() {
                                        coord
                                            .control
                                            .record_completed_inputs(&tech_c.run.id, &completed_file_ids)?;
                                    }
                                }
                                arts_c.fetch_add(count, Ordering::Relaxed);
                                Ok(())
                            };

                            while let Ok(env) = rx.recv() {
                                let _ = first_input_ref.set(Instant::now());
                                if abort_c.load(Ordering::Relaxed)
                                    || coord.is_shutting_down()
                                    || coord.technique_cancelled(&tech_c)
                                {
                                    abort_c.store(true, Ordering::Release);
                                    break;
                                }
                                let staged = &env.staged;
                                let input_msg = martyrdom_file_type::InputMessage {
                                    input_id: staged.input_id.clone(),
                                    object_id: Some(json!(staged.file_id)),
                                    staged_path: staged.staged_path.clone(),
                                    companions: staged.companions.clone(),
                                    metadata: staged.metadata.clone(),
                                };
                                let mut sink = martyrdom_file_type::CollectingSink::default();
                                let parse_result = if let Some(mem) = env.in_memory.as_ref()
                                    && mem.prefix.len() as u64
                                        >= mem
                                            .logical_size
                                            .min(parse_cfg_ref.max_read_bytes as u64)
                                {
                                    martyrdom_file_type::parse_input_bytes(
                                        &input_msg,
                                        &mem.prefix,
                                        mem.logical_size,
                                        parse_cfg_ref,
                                        &abort_c,
                                        &mut sink,
                                    )
                                } else {
                                    martyrdom_file_type::parse_input_with_buffer(
                                        &input_msg,
                                        parse_cfg_ref,
                                        &abort_c,
                                        &mut sink,
                                        &mut read_buf,
                                    )
                                };
                                match parse_result {
                                    Ok(_) => {
                                        warn_c.fetch_add(sink.warnings.len() as u64, Ordering::Relaxed);
                                        for art in sink.artifacts {
                                            let frame = json!({
                                                "type": "artifact",
                                                "input_id": staged.input_id,
                                                "artifact": art,
                                            });
                                            if validate_artifact_payload(
                                                &frame,
                                                &tech_c.definition.manifest.outputs,
                                            )
                                            .is_err()
                                            {
                                                continue;
                                            }
                                            if let Ok(record) =
                                                normalize_artifact(source, &tech_c, staged, &frame)
                                            {
                                                if let Some((
                                                    dep_indices,
                                                    matcher,
                                                    out_map,
                                                    cand_map,
                                                )) = mime_router
                                                    && let Some(detected_mime) =
                                                        extract_trusted_detected_mime(&record)
                                                    && let Some(cand) =
                                                        cand_map.get(&staged.file_id)
                                                {
                                                    let sel_path = match root {
                                                        Some(r) => r.join(&cand.relative_path),
                                                        None => cand.relative_path.clone(),
                                                    };
                                                    let prepared = PreparedFileMatch::new(
                                                        &sel_path,
                                                        &cand.relative_path,
                                                    );
                                                    matcher.matching_indices_into(
                                                        &prepared,
                                                        detected_mime,
                                                        cand.size,
                                                        &mut mime_scratch,
                                                    );
                                                    if !mime_scratch.is_empty() {
                                                        let mime_owned = detected_mime.to_owned();
                                                        let mut guard = out_map.lock().unwrap();
                                                        for &mpos in &mime_scratch {
                                                            guard
                                                                .entry(dep_indices[mpos])
                                                                .or_default()
                                                                .push((
                                                                    cand.clone(),
                                                                    mime_owned.clone(),
                                                                ));
                                                        }
                                                    }
                                                }
                                                if pending_rows.is_empty() {
                                                    pending_oldest = Some(Instant::now());
                                                }
                                                pending_rows.push(record);
                                            }
                                        }
                                        proc_c.fetch_add(1, Ordering::Relaxed);
                                        maybe_persist_ref(&coord);
                                        if pending_checkpoints.is_empty() && pending_oldest.is_none()
                                        {
                                            pending_oldest = Some(Instant::now());
                                        }
                                        pending_checkpoints.push(staged.file_id.clone());
                                    }
                                    Err(err) => {
                                        warn_c.fetch_add(1, Ordering::Relaxed);
                                        if err.recoverable() {
                                            proc_c.fetch_add(1, Ordering::Relaxed);
                                            rej_c.fetch_add(1, Ordering::Relaxed);
                                            if pending_checkpoints.is_empty()
                                                && pending_oldest.is_none()
                                            {
                                                pending_oldest = Some(Instant::now());
                                            }
                                            pending_checkpoints.push(staged.file_id.clone());
                                        } else {
                                            let mut g = err_c.lock().unwrap();
                                            if g.is_none() {
                                                *g = Some(err.to_string());
                                            }
                                            break;
                                        }
                                    }
                                }
                                if pending_rows.len() >= 1_000
                                    || pending_checkpoints.len() >= 500
                                    || pending_oldest
                                        .is_some_and(|t| t.elapsed() >= LIVE_ARTIFACT_BATCH_AGE)
                                {
                                    if let Err(err) = flush_rows(
                                        &mut pending_rows,
                                        &mut pending_checkpoints,
                                        &mut pending_oldest,
                                    ) {
                                        let mut g = err_c.lock().unwrap();
                                        if g.is_none() {
                                            *g = Some(err.to_string());
                                        }
                                        break;
                                    }
                                }
                            }
                            if let Err(err) = flush_rows(
                                &mut pending_rows,
                                &mut pending_checkpoints,
                                &mut pending_oldest,
                            ) {
                                let mut g = err_c.lock().unwrap();
                                if g.is_none() {
                                    *g = Some(err.to_string());
                                }
                            }
                        });
                    }
                });
            }
            "org.martyrdom.extension.mismatch" => {
                let parse_cfg = martyrdom_extension_mismatch::ParseConfig::from_json(&config_json)
                    .map_err(|e| AppError::Unavailable(e.to_string()))?;
                let parse_cfg_ref = &parse_cfg;

                thread::scope(|scope| {
                    for rx in rxs {
                        let coord = self.clone();
                        let tech_c = tech_template.clone();
                        let sink_c = sink_tx.cloned();
                        let proc_c = &total_processed;
                        let rej_c = &total_rejected;
                        let arts_c = &total_artifacts;
                        let warn_c = &total_warnings;
                        let err_c = &first_error;
                        let abort_c = abort.clone();
                        scope.spawn(move || {
                            let mut pending_rows: Vec<ArtifactRecord> = Vec::new();
                            let mut pending_checkpoints: Vec<String> = Vec::new();
                            let mut pending_oldest: Option<Instant> = None;

                            let flush_rows = |rows: &mut Vec<ArtifactRecord>,
                                              checkpoints: &mut Vec<String>,
                                              oldest: &mut Option<Instant>|
                             -> AppResult<()> {
                                if rows.is_empty() && checkpoints.is_empty() {
                                    return Ok(());
                                }
                                let count = rows.len() as u64;
                                let seq = coord
                                    .artifact_batch_sequence
                                    .fetch_add(1, Ordering::AcqRel);
                                let batch = ArtifactBatch {
                                    case_id: source.case_id.clone(),
                                    source_id: source.id.clone(),
                                    rows: std::mem::take(rows),
                                    batch_sequence: seq,
                                    module_run_id: Some(tech_c.run.id.clone()),
                                    technique_id: Some(tech_c.run.technique_id.clone()),
                                };
                                let completed_file_ids = std::mem::take(checkpoints);
                                *oldest = None;
                                if let Some(tx) = sink_c.as_ref() {
                                    tx.send(SinkMessage::Submit(SinkSubmission {
                                        batch,
                                        job_id: tech_c.job.id.clone(),
                                        live_run: tech_c.run.clone(),
                                        completed_file_ids,
                                    }))
                                    .map_err(|_| {
                                        AppError::Unavailable("async duckdb sink closed".into())
                                    })?;
                                } else {
                                    if !batch.rows.is_empty() {
                                        let t0 = Instant::now();
                                        let commit = coord.analytics.append_artifact_batch(&batch)?;
                                        perf_metrics::add_duckdb_append(
                                            t0.elapsed().as_nanos() as u64,
                                        );
                                        if commit.rows > 0 {
                                            perf_metrics::record_first_artifact();
                                        }
                                    }
                                    if !completed_file_ids.is_empty() {
                                        coord
                                            .control
                                            .record_completed_inputs(&tech_c.run.id, &completed_file_ids)?;
                                    }
                                }
                                arts_c.fetch_add(count, Ordering::Relaxed);
                                Ok(())
                            };

                            while let Ok(env) = rx.recv() {
                                let _ = first_input_ref.set(Instant::now());
                                if abort_c.load(Ordering::Relaxed)
                                    || coord.is_shutting_down()
                                    || coord.technique_cancelled(&tech_c)
                                {
                                    abort_c.store(true, Ordering::Release);
                                    break;
                                }
                                let staged = &env.staged;
                                let input_msg = martyrdom_extension_mismatch::InputMessage {
                                    input_id: staged.input_id.clone(),
                                    object_id: Some(json!(staged.file_id)),
                                    staged_path: staged.staged_path.clone(),
                                    companions: staged.companions.clone(),
                                    metadata: staged.metadata.clone(),
                                };
                                let mut sink =
                                    martyrdom_extension_mismatch::CollectingSink::default();
                                let analyze_result = if let Some(mem) = env.in_memory.as_ref()
                                    && mem.prefix.len() as u64
                                        >= mem
                                            .logical_size
                                            .min(parse_cfg_ref.max_read_bytes as u64)
                                {
                                    martyrdom_extension_mismatch::analyze_input_bytes(
                                        &input_msg,
                                        &mem.prefix,
                                        parse_cfg_ref,
                                        &abort_c,
                                        &mut sink,
                                    )
                                } else {
                                    martyrdom_extension_mismatch::analyze_input(
                                        &input_msg,
                                        parse_cfg_ref,
                                        abort_c.clone(),
                                        &mut sink,
                                    )
                                };
                                match analyze_result {
                                    Ok(_) => {
                                        warn_c.fetch_add(
                                            sink.warnings.len() as u64,
                                            Ordering::Relaxed,
                                        );
                                        for art in sink.artifacts {
                                            let frame = json!({
                                                "type": "artifact",
                                                "input_id": staged.input_id,
                                                "artifact": art,
                                            });
                                            if validate_artifact_payload(
                                                &frame,
                                                &tech_c.definition.manifest.outputs,
                                            )
                                            .is_err()
                                            {
                                                continue;
                                            }
                                            if let Ok(record) =
                                                normalize_artifact(source, &tech_c, staged, &frame)
                                            {
                                                if pending_rows.is_empty() {
                                                    pending_oldest = Some(Instant::now());
                                                }
                                                pending_rows.push(record);
                                            }
                                        }
                                        proc_c.fetch_add(1, Ordering::Relaxed);
                                        maybe_persist_ref(&coord);
                                        if pending_checkpoints.is_empty() && pending_oldest.is_none()
                                        {
                                            pending_oldest = Some(Instant::now());
                                        }
                                        pending_checkpoints.push(staged.file_id.clone());
                                    }
                                    Err(err) => {
                                        warn_c.fetch_add(1, Ordering::Relaxed);
                                        if err.recoverable() {
                                            proc_c.fetch_add(1, Ordering::Relaxed);
                                            rej_c.fetch_add(1, Ordering::Relaxed);
                                            if pending_checkpoints.is_empty()
                                                && pending_oldest.is_none()
                                            {
                                                pending_oldest = Some(Instant::now());
                                            }
                                            pending_checkpoints.push(staged.file_id.clone());
                                        } else {
                                            let mut g = err_c.lock().unwrap();
                                            if g.is_none() {
                                                *g = Some(err.to_string());
                                            }
                                            break;
                                        }
                                    }
                                }
                                if pending_rows.len() >= 1_000
                                    || pending_checkpoints.len() >= 500
                                    || pending_oldest
                                        .is_some_and(|t| t.elapsed() >= LIVE_ARTIFACT_BATCH_AGE)
                                {
                                    if let Err(err) = flush_rows(
                                        &mut pending_rows,
                                        &mut pending_checkpoints,
                                        &mut pending_oldest,
                                    ) {
                                        let mut g = err_c.lock().unwrap();
                                        if g.is_none() {
                                            *g = Some(err.to_string());
                                        }
                                        break;
                                    }
                                }
                            }
                            if let Err(err) = flush_rows(
                                &mut pending_rows,
                                &mut pending_checkpoints,
                                &mut pending_oldest,
                            ) {
                                let mut g = err_c.lock().unwrap();
                                if g.is_none() {
                                    *g = Some(err.to_string());
                                }
                            }
                        });
                    }
                });
            }
            "org.martyrdom.hash.lookup" => {
                let hash_cfg = InProcessHashConfig::from_start_config(&config_json).ok_or_else(
                    || {
                        AppError::Unavailable(
                            "hash.lookup configuration requires external worker".into(),
                        )
                    },
                )?;
                let hash_cfg_ref = &hash_cfg;
                let parser_version = technique.definition.manifest.version.clone();
                let parser_version_ref = &parser_version;

                thread::scope(|scope| {
                    for rx in rxs {
                        let coord = self.clone();
                        let tech_c = tech_template.clone();
                        let sink_c = sink_tx.cloned();
                        let proc_c = &total_processed;
                        let rej_c = &total_rejected;
                        let arts_c = &total_artifacts;
                        let warn_c = &total_warnings;
                        let err_c = &first_error;
                        let abort_c = abort.clone();
                        scope.spawn(move || {
                            let mut read_buf = Vec::new();
                            let mut pending_rows: Vec<ArtifactRecord> = Vec::new();
                            let mut pending_checkpoints: Vec<String> = Vec::new();
                            let mut pending_oldest: Option<Instant> = None;

                            let flush_rows = |rows: &mut Vec<ArtifactRecord>,
                                              checkpoints: &mut Vec<String>,
                                              oldest: &mut Option<Instant>|
                             -> AppResult<()> {
                                if rows.is_empty() && checkpoints.is_empty() {
                                    return Ok(());
                                }
                                let count = rows.len() as u64;
                                let seq = coord
                                    .artifact_batch_sequence
                                    .fetch_add(1, Ordering::AcqRel);
                                let batch = ArtifactBatch {
                                    case_id: source.case_id.clone(),
                                    source_id: source.id.clone(),
                                    rows: std::mem::take(rows),
                                    batch_sequence: seq,
                                    module_run_id: Some(tech_c.run.id.clone()),
                                    technique_id: Some(tech_c.run.technique_id.clone()),
                                };
                                let completed_file_ids = std::mem::take(checkpoints);
                                *oldest = None;
                                if let Some(tx) = sink_c.as_ref() {
                                    tx.send(SinkMessage::Submit(SinkSubmission {
                                        batch,
                                        job_id: tech_c.job.id.clone(),
                                        live_run: tech_c.run.clone(),
                                        completed_file_ids,
                                    }))
                                    .map_err(|_| {
                                        AppError::Unavailable("async duckdb sink closed".into())
                                    })?;
                                } else {
                                    if !batch.rows.is_empty() {
                                        let t0 = Instant::now();
                                        let commit = coord.analytics.append_artifact_batch(&batch)?;
                                        perf_metrics::add_duckdb_append(
                                            t0.elapsed().as_nanos() as u64,
                                        );
                                        if commit.rows > 0 {
                                            perf_metrics::record_first_artifact();
                                        }
                                    }
                                    if !completed_file_ids.is_empty() {
                                        coord
                                            .control
                                            .record_completed_inputs(&tech_c.run.id, &completed_file_ids)?;
                                    }
                                }
                                arts_c.fetch_add(count, Ordering::Relaxed);
                                Ok(())
                            };

                            while let Ok(env) = rx.recv() {
                                let _ = first_input_ref.set(Instant::now());
                                if abort_c.load(Ordering::Relaxed)
                                    || coord.is_shutting_down()
                                    || coord.technique_cancelled(&tech_c)
                                {
                                    abort_c.store(true, Ordering::Release);
                                    break;
                                }
                                let staged = &env.staged;
                                let computed_res = if let Some(mem) = env.in_memory.as_ref() {
                                    if mem.logical_size > hash_cfg_ref.max_input_bytes {
                                        Err(InProcessHashError::InputTooLarge {
                                            actual: mem.logical_size,
                                            limit: hash_cfg_ref.max_input_bytes,
                                        })
                                    } else if let Some(digests) = mem.digests.as_ref() {
                                        Ok(digests.clone())
                                    } else {
                                        hash_file_inprocess(
                                            &staged.staged_path,
                                            hash_cfg_ref,
                                            &abort_c,
                                            &mut read_buf,
                                        )
                                    }
                                } else {
                                    hash_file_inprocess(
                                        &staged.staged_path,
                                        hash_cfg_ref,
                                        &abort_c,
                                        &mut read_buf,
                                    )
                                };
                                match computed_res {
                                    Ok(computed) => {
                                        if hash_cfg_ref.emit_hash_artifact {
                                            let frame = build_hash_artifact_frame(
                                                staged,
                                                &computed,
                                                parser_version_ref,
                                            );
                                            if validate_artifact_payload(
                                                &frame,
                                                &tech_c.definition.manifest.outputs,
                                            )
                                            .is_ok()
                                                && let Ok(record) = normalize_artifact(
                                                    source, &tech_c, staged, &frame,
                                                )
                                            {
                                                if pending_rows.is_empty() {
                                                    pending_oldest = Some(Instant::now());
                                                }
                                                pending_rows.push(record);
                                            }
                                        }
                                        proc_c.fetch_add(1, Ordering::Relaxed);
                                        maybe_persist_ref(&coord);
                                        if pending_checkpoints.is_empty()
                                            && pending_oldest.is_none()
                                        {
                                            pending_oldest = Some(Instant::now());
                                        }
                                        pending_checkpoints.push(staged.file_id.clone());
                                    }
                                    Err(InProcessHashError::Cancelled) => {
                                        abort_c.store(true, Ordering::Release);
                                        break;
                                    }
                                    Err(_) => {
                                        warn_c.fetch_add(1, Ordering::Relaxed);
                                        proc_c.fetch_add(1, Ordering::Relaxed);
                                        rej_c.fetch_add(1, Ordering::Relaxed);
                                        if pending_checkpoints.is_empty()
                                            && pending_oldest.is_none()
                                        {
                                            pending_oldest = Some(Instant::now());
                                        }
                                        pending_checkpoints.push(staged.file_id.clone());
                                    }
                                }
                                if pending_rows.len() >= 1_000
                                    || pending_checkpoints.len() >= 500
                                    || pending_oldest
                                        .is_some_and(|t| t.elapsed() >= LIVE_ARTIFACT_BATCH_AGE)
                                {
                                    if let Err(err) = flush_rows(
                                        &mut pending_rows,
                                        &mut pending_checkpoints,
                                        &mut pending_oldest,
                                    ) {
                                        let mut g = err_c.lock().unwrap();
                                        if g.is_none() {
                                            *g = Some(err.to_string());
                                        }
                                        break;
                                    }
                                }
                            }
                            if let Err(err) = flush_rows(
                                &mut pending_rows,
                                &mut pending_checkpoints,
                                &mut pending_oldest,
                            ) {
                                let mut g = err_c.lock().unwrap();
                                if g.is_none() {
                                    *g = Some(err.to_string());
                                }
                            }
                        });
                    }
                });
            }
            "org.martyrdom.image.perceptual" => {
                thread::scope(|scope| {
                    for rx in rxs {
                        let coord = self.clone();
                        let tech_c = tech_template.clone();
                        let sink_c = sink_tx.cloned();
                        let proc_c = &total_processed;
                        let rej_c = &total_rejected;
                        let arts_c = &total_artifacts;
                        let warn_c = &total_warnings;
                        let err_c = &first_error;
                        let abort_c = abort.clone();
                        scope.spawn(move || {
                            let mut pending_rows: Vec<ArtifactRecord> = Vec::new();
                            let mut pending_checkpoints: Vec<String> = Vec::new();
                            let mut pending_oldest: Option<Instant> = None;

                            let flush_rows = |rows: &mut Vec<ArtifactRecord>,
                                              checkpoints: &mut Vec<String>,
                                              oldest: &mut Option<Instant>|
                             -> AppResult<()> {
                                if rows.is_empty() && checkpoints.is_empty() {
                                    return Ok(());
                                }
                                let count = rows.len() as u64;
                                let seq = coord
                                    .artifact_batch_sequence
                                    .fetch_add(1, Ordering::AcqRel);
                                let batch = ArtifactBatch {
                                    case_id: source.case_id.clone(),
                                    source_id: source.id.clone(),
                                    rows: std::mem::take(rows),
                                    batch_sequence: seq,
                                    module_run_id: Some(tech_c.run.id.clone()),
                                    technique_id: Some(tech_c.run.technique_id.clone()),
                                };
                                let completed_file_ids = std::mem::take(checkpoints);
                                *oldest = None;
                                if let Some(tx) = sink_c.as_ref() {
                                    tx.send(SinkMessage::Submit(SinkSubmission {
                                        batch,
                                        job_id: tech_c.job.id.clone(),
                                        live_run: tech_c.run.clone(),
                                        completed_file_ids,
                                    }))
                                    .map_err(|_| {
                                        AppError::Unavailable("async duckdb sink closed".into())
                                    })?;
                                } else {
                                    if !batch.rows.is_empty() {
                                        let t0 = Instant::now();
                                        let commit = coord.analytics.append_artifact_batch(&batch)?;
                                        perf_metrics::add_duckdb_append(
                                            t0.elapsed().as_nanos() as u64,
                                        );
                                        if commit.rows > 0 {
                                            perf_metrics::record_first_artifact();
                                        }
                                    }
                                    if !completed_file_ids.is_empty() {
                                        coord
                                            .control
                                            .record_completed_inputs(&tech_c.run.id, &completed_file_ids)?;
                                    }
                                }
                                arts_c.fetch_add(count, Ordering::Relaxed);
                                Ok(())
                            };

                            while let Ok(env) = rx.recv() {
                                let _ = first_input_ref.set(Instant::now());
                                if abort_c.load(Ordering::Relaxed)
                                    || coord.is_shutting_down()
                                    || coord.technique_cancelled(&tech_c)
                                {
                                    abort_c.store(true, Ordering::Release);
                                    break;
                                }
                                let staged = &env.staged;
                                let computed_res = if let Some(mem) = env.in_memory.as_ref()
                                    && mem.prefix.len() as u64 == mem.logical_size
                                {
                                    hash_image_bytes(&mem.prefix)
                                } else {
                                    hash_image_file(&staged.staged_path)
                                };
                                match computed_res {
                                    Ok(computed) => {
                                        let frame =
                                            build_perceptual_artifact_frame(staged, &computed);
                                        if validate_artifact_payload(
                                            &frame,
                                            &tech_c.definition.manifest.outputs,
                                        )
                                        .is_ok()
                                            && let Ok(record) = normalize_artifact(
                                                source, &tech_c, staged, &frame,
                                            )
                                        {
                                            if pending_rows.is_empty() {
                                                pending_oldest = Some(Instant::now());
                                            }
                                            pending_rows.push(record);
                                        }
                                        proc_c.fetch_add(1, Ordering::Relaxed);
                                        maybe_persist_ref(&coord);
                                    }
                                    Err(_) => {
                                        warn_c.fetch_add(1, Ordering::Relaxed);
                                        proc_c.fetch_add(1, Ordering::Relaxed);
                                        rej_c.fetch_add(1, Ordering::Relaxed);
                                        maybe_persist_ref(&coord);
                                    }
                                }
                                if pending_checkpoints.is_empty() && pending_oldest.is_none() {
                                    pending_oldest = Some(Instant::now());
                                }
                                pending_checkpoints.push(staged.file_id.clone());
                                if pending_rows.len() >= 1_000
                                    || pending_checkpoints.len() >= 500
                                    || pending_oldest
                                        .is_some_and(|t| t.elapsed() >= LIVE_ARTIFACT_BATCH_AGE)
                                {
                                    if let Err(err) = flush_rows(
                                        &mut pending_rows,
                                        &mut pending_checkpoints,
                                        &mut pending_oldest,
                                    ) {
                                        let mut g = err_c.lock().unwrap();
                                        if g.is_none() {
                                            *g = Some(err.to_string());
                                        }
                                        break;
                                    }
                                }
                            }
                            if let Err(err) = flush_rows(
                                &mut pending_rows,
                                &mut pending_checkpoints,
                                &mut pending_oldest,
                            ) {
                                let mut g = err_c.lock().unwrap();
                                if g.is_none() {
                                    *g = Some(err.to_string());
                                }
                            }
                        });
                    }
                });
            }
            "org.martyrdom.malware.scanner" => {
                let start_cfg = self.technique_start_config(technique, None)?;
                let malware_cfg = InProcessMalwareConfig::from_start_config(
                    &serde_json::Value::Object(start_cfg.values),
                )
                .ok_or_else(|| {
                    AppError::Internal(
                        "in-process malware.scanner invoked with unsupported config".into(),
                    )
                })?;
                let malware_cfg = Arc::new(malware_cfg);
                let tech_template = technique.clone();
                let abort = Arc::new(AtomicBool::new(false));
                let first_input_ref = &first_input_at;
                thread::scope(|scope| {
                    for rx in rxs {
                        let coord = self.clone();
                        let tech_c = tech_template.clone();
                        let sink_c = sink_tx.cloned();
                        let cfg_c = malware_cfg.clone();
                        let proc_c = &total_processed;
                        let rej_c = &total_rejected;
                        let arts_c = &total_artifacts;
                        let warn_c = &total_warnings;
                        let err_c = &first_error;
                        let abort_c = abort.clone();
                        scope.spawn(move || {
                            let mut pending_rows: Vec<ArtifactRecord> = Vec::new();
                            let mut pending_checkpoints: Vec<String> = Vec::new();
                            let mut pending_oldest: Option<Instant> = None;

                            let flush_rows = |rows: &mut Vec<ArtifactRecord>,
                                              checkpoints: &mut Vec<String>,
                                              oldest: &mut Option<Instant>|
                             -> AppResult<()> {
                                if rows.is_empty() && checkpoints.is_empty() {
                                    return Ok(());
                                }
                                let count = rows.len() as u64;
                                let seq = coord
                                    .artifact_batch_sequence
                                    .fetch_add(1, Ordering::AcqRel);
                                let batch = ArtifactBatch {
                                    case_id: source.case_id.clone(),
                                    source_id: source.id.clone(),
                                    rows: std::mem::take(rows),
                                    batch_sequence: seq,
                                    module_run_id: Some(tech_c.run.id.clone()),
                                    technique_id: Some(tech_c.run.technique_id.clone()),
                                };
                                let completed_file_ids = std::mem::take(checkpoints);
                                *oldest = None;
                                if let Some(tx) = sink_c.as_ref() {
                                    tx.send(SinkMessage::Submit(SinkSubmission {
                                        batch,
                                        job_id: tech_c.job.id.clone(),
                                        live_run: tech_c.run.clone(),
                                        completed_file_ids,
                                    }))
                                    .map_err(|_| {
                                        AppError::Unavailable("async duckdb sink closed".into())
                                    })?;
                                } else {
                                    if !batch.rows.is_empty() {
                                        let t0 = Instant::now();
                                        let commit = coord.analytics.append_artifact_batch(&batch)?;
                                        perf_metrics::add_duckdb_append(
                                            t0.elapsed().as_nanos() as u64,
                                        );
                                        if commit.rows > 0 {
                                            perf_metrics::record_first_artifact();
                                        }
                                    }
                                    if !completed_file_ids.is_empty() {
                                        coord
                                            .control
                                            .record_completed_inputs(&tech_c.run.id, &completed_file_ids)?;
                                    }
                                }
                                arts_c.fetch_add(count, Ordering::Relaxed);
                                Ok(())
                            };

                            while let Ok(env) = rx.recv() {
                                let _ = first_input_ref.set(Instant::now());
                                if abort_c.load(Ordering::Relaxed)
                                    || coord.is_shutting_down()
                                    || coord.technique_cancelled(&tech_c)
                                {
                                    abort_c.store(true, Ordering::Release);
                                    break;
                                }
                                let staged = &env.staged;
                                let frames_res = if let Some(mem) = env.in_memory.as_ref()
                                    && let Some(hashes) = mem.digests.as_ref()
                                    && hashes.md5.is_some()
                                    && hashes.sha1.is_some()
                                    && hashes.sha256.is_some()
                                    && hashes.bytes <= cfg_c.max_input_bytes
                                {
                                    Ok(build_malware_artifact_frames(
                                        staged,
                                        hashes,
                                        &mem.prefix,
                                        &cfg_c,
                                    ))
                                } else {
                                    scan_file_hashes_and_sample(
                                        &staged.staged_path,
                                        &cfg_c,
                                        &abort_c,
                                    )
                                    .map(|(hashes, sample)| {
                                        build_malware_artifact_frames(
                                            staged, &hashes, &sample, &cfg_c,
                                        )
                                    })
                                };
                                match frames_res {
                                    Ok(frames) => {
                                        for frame in frames {
                                            if validate_artifact_payload(
                                                &frame,
                                                &tech_c.definition.manifest.outputs,
                                            )
                                            .is_ok()
                                                && let Ok(record) = normalize_artifact(
                                                    source, &tech_c, staged, &frame,
                                                )
                                            {
                                                if pending_rows.is_empty() {
                                                    pending_oldest = Some(Instant::now());
                                                }
                                                pending_rows.push(record);
                                            }
                                        }
                                        proc_c.fetch_add(1, Ordering::Relaxed);
                                        maybe_persist_ref(&coord);
                                    }
                                    Err(_) => {
                                        warn_c.fetch_add(1, Ordering::Relaxed);
                                        proc_c.fetch_add(1, Ordering::Relaxed);
                                        rej_c.fetch_add(1, Ordering::Relaxed);
                                        maybe_persist_ref(&coord);
                                    }
                                }
                                if pending_checkpoints.is_empty() && pending_oldest.is_none() {
                                    pending_oldest = Some(Instant::now());
                                }
                                pending_checkpoints.push(staged.file_id.clone());
                                if pending_rows.len() >= 1_000
                                    || pending_checkpoints.len() >= 500
                                    || pending_oldest
                                        .is_some_and(|t| t.elapsed() >= LIVE_ARTIFACT_BATCH_AGE)
                                {
                                    if let Err(err) = flush_rows(
                                        &mut pending_rows,
                                        &mut pending_checkpoints,
                                        &mut pending_oldest,
                                    ) {
                                        let mut g = err_c.lock().unwrap();
                                        if g.is_none() {
                                            *g = Some(err.to_string());
                                        }
                                        break;
                                    }
                                }
                            }
                            if let Err(err) = flush_rows(
                                &mut pending_rows,
                                &mut pending_checkpoints,
                                &mut pending_oldest,
                            ) {
                                let mut g = err_c.lock().unwrap();
                                if g.is_none() {
                                    *g = Some(err.to_string());
                                }
                            }
                        });
                    }
                });
            }
            "org.martyrdom.encryption.detection" => {
                let parse_cfg = martyrdom_encryption_detection::ParseConfig::from_json(&config_json)
                    .map_err(|e| AppError::Unavailable(e.to_string()))?;
                let parse_cfg_ref = &parse_cfg;

                thread::scope(|scope| {
                    for rx in rxs {
                        let coord = self.clone();
                        let tech_c = tech_template.clone();
                        let sink_c = sink_tx.cloned();
                        let proc_c = &total_processed;
                        let rej_c = &total_rejected;
                        let arts_c = &total_artifacts;
                        let warn_c = &total_warnings;
                        let err_c = &first_error;
                        let abort_c = abort.clone();
                        scope.spawn(move || {
                            let mut pending_rows: Vec<ArtifactRecord> = Vec::new();
                            let mut pending_checkpoints: Vec<String> = Vec::new();
                            let mut pending_oldest: Option<Instant> = None;

                            let flush_rows = |rows: &mut Vec<ArtifactRecord>,
                                              checkpoints: &mut Vec<String>,
                                              oldest: &mut Option<Instant>|
                             -> AppResult<()> {
                                if rows.is_empty() && checkpoints.is_empty() {
                                    return Ok(());
                                }
                                let count = rows.len() as u64;
                                let seq = coord
                                    .artifact_batch_sequence
                                    .fetch_add(1, Ordering::AcqRel);
                                let batch = ArtifactBatch {
                                    case_id: source.case_id.clone(),
                                    source_id: source.id.clone(),
                                    rows: std::mem::take(rows),
                                    batch_sequence: seq,
                                    module_run_id: Some(tech_c.run.id.clone()),
                                    technique_id: Some(tech_c.run.technique_id.clone()),
                                };
                                let completed_file_ids = std::mem::take(checkpoints);
                                *oldest = None;
                                if let Some(tx) = sink_c.as_ref() {
                                    tx.send(SinkMessage::Submit(SinkSubmission {
                                        batch,
                                        job_id: tech_c.job.id.clone(),
                                        live_run: tech_c.run.clone(),
                                        completed_file_ids,
                                    }))
                                    .map_err(|_| {
                                        AppError::Unavailable("async duckdb sink closed".into())
                                    })?;
                                } else {
                                    if !batch.rows.is_empty() {
                                        let t0 = Instant::now();
                                        let commit = coord.analytics.append_artifact_batch(&batch)?;
                                        perf_metrics::add_duckdb_append(
                                            t0.elapsed().as_nanos() as u64,
                                        );
                                        if commit.rows > 0 {
                                            perf_metrics::record_first_artifact();
                                        }
                                    }
                                    if !completed_file_ids.is_empty() {
                                        coord
                                            .control
                                            .record_completed_inputs(&tech_c.run.id, &completed_file_ids)?;
                                    }
                                }
                                arts_c.fetch_add(count, Ordering::Relaxed);
                                Ok(())
                            };

                            while let Ok(env) = rx.recv() {
                                let _ = first_input_ref.set(Instant::now());
                                if abort_c.load(Ordering::Relaxed)
                                    || coord.is_shutting_down()
                                    || coord.technique_cancelled(&tech_c)
                                {
                                    abort_c.store(true, Ordering::Release);
                                    break;
                                }
                                let staged = &env.staged;
                                let input_msg = martyrdom_encryption_detection::InputMessage {
                                    input_id: staged.input_id.clone(),
                                    object_id: Some(json!(staged.file_id)),
                                    staged_path: staged.staged_path.clone(),
                                    companions: staged.companions.clone(),
                                    metadata: staged.metadata.clone(),
                                };
                                let mut sink =
                                    martyrdom_encryption_detection::CollectingSink::default();
                                let parse_result = if let Some(mem) = env.in_memory.as_ref()
                                    && mem.prefix.len() as u64 == mem.logical_size
                                {
                                    martyrdom_encryption_detection::analyze_input_bytes(
                                        &input_msg,
                                        &mem.prefix,
                                        parse_cfg_ref,
                                        &abort_c,
                                        &mut sink,
                                    )
                                } else {
                                    martyrdom_encryption_detection::analyze_input(
                                        &input_msg,
                                        parse_cfg_ref,
                                        &abort_c,
                                        &mut sink,
                                    )
                                };
                                match parse_result {
                                    Ok(_) => {
                                        warn_c.fetch_add(
                                            sink.warnings.len() as u64,
                                            Ordering::Relaxed,
                                        );
                                        for art in sink.artifacts {
                                            let frame = json!({
                                                "type": "artifact",
                                                "input_id": staged.input_id,
                                                "artifact": art,
                                            });
                                            if validate_artifact_payload(
                                                &frame,
                                                &tech_c.definition.manifest.outputs,
                                            )
                                            .is_ok()
                                                && let Ok(record) = normalize_artifact(
                                                    source, &tech_c, staged, &frame,
                                                )
                                            {
                                                if pending_rows.is_empty() {
                                                    pending_oldest = Some(Instant::now());
                                                }
                                                pending_rows.push(record);
                                            }
                                        }
                                        proc_c.fetch_add(1, Ordering::Relaxed);
                                        maybe_persist_ref(&coord);
                                    }
                                    Err(_) => {
                                        warn_c.fetch_add(
                                            (sink.warnings.len() as u64).saturating_add(1),
                                            Ordering::Relaxed,
                                        );
                                        proc_c.fetch_add(1, Ordering::Relaxed);
                                        rej_c.fetch_add(1, Ordering::Relaxed);
                                        maybe_persist_ref(&coord);
                                    }
                                }
                                if pending_checkpoints.is_empty() && pending_oldest.is_none() {
                                    pending_oldest = Some(Instant::now());
                                }
                                pending_checkpoints.push(staged.file_id.clone());
                                if pending_rows.len() >= 1_000
                                    || pending_checkpoints.len() >= 1_000
                                    || pending_oldest
                                        .is_some_and(|t| t.elapsed() >= LIVE_ARTIFACT_BATCH_AGE)
                                {
                                    if let Err(err) = flush_rows(
                                        &mut pending_rows,
                                        &mut pending_checkpoints,
                                        &mut pending_oldest,
                                    ) {
                                        let mut g = err_c.lock().unwrap();
                                        if g.is_none() {
                                            *g = Some(err.to_string());
                                        }
                                        break;
                                    }
                                }
                            }
                            if let Err(err) = flush_rows(
                                &mut pending_rows,
                                &mut pending_checkpoints,
                                &mut pending_oldest,
                            ) {
                                let mut g = err_c.lock().unwrap();
                                if g.is_none() {
                                    *g = Some(err.to_string());
                                }
                            }
                        });
                    }
                });
            }
            "org.martyrdom.picture.analyzer" => {
                let parse_cfg = martyrdom_picture_analyzer::ParseConfig::from_json(&config_json)
                    .map_err(|e| AppError::Unavailable(e.to_string()))?;
                let parse_cfg_ref = &parse_cfg;

                thread::scope(|scope| {
                    for rx in rxs {
                        let coord = self.clone();
                        let tech_c = tech_template.clone();
                        let sink_c = sink_tx.cloned();
                        let proc_c = &total_processed;
                        let rej_c = &total_rejected;
                        let arts_c = &total_artifacts;
                        let warn_c = &total_warnings;
                        let err_c = &first_error;
                        let abort_c = abort.clone();
                        scope.spawn(move || {
                            let mut pending_rows: Vec<ArtifactRecord> = Vec::new();
                            let mut pending_checkpoints: Vec<String> = Vec::new();
                            let mut pending_oldest: Option<Instant> = None;

                            let flush_rows = |rows: &mut Vec<ArtifactRecord>,
                                              checkpoints: &mut Vec<String>,
                                              oldest: &mut Option<Instant>|
                             -> AppResult<()> {
                                if rows.is_empty() && checkpoints.is_empty() {
                                    return Ok(());
                                }
                                let count = rows.len() as u64;
                                let seq = coord
                                    .artifact_batch_sequence
                                    .fetch_add(1, Ordering::AcqRel);
                                let batch = ArtifactBatch {
                                    case_id: source.case_id.clone(),
                                    source_id: source.id.clone(),
                                    rows: std::mem::take(rows),
                                    batch_sequence: seq,
                                    module_run_id: Some(tech_c.run.id.clone()),
                                    technique_id: Some(tech_c.run.technique_id.clone()),
                                };
                                let completed_file_ids = std::mem::take(checkpoints);
                                *oldest = None;
                                if let Some(tx) = sink_c.as_ref() {
                                    tx.send(SinkMessage::Submit(SinkSubmission {
                                        batch,
                                        job_id: tech_c.job.id.clone(),
                                        live_run: tech_c.run.clone(),
                                        completed_file_ids,
                                    }))
                                    .map_err(|_| {
                                        AppError::Unavailable("async duckdb sink closed".into())
                                    })?;
                                } else {
                                    if !batch.rows.is_empty() {
                                        let t0 = Instant::now();
                                        let commit = coord.analytics.append_artifact_batch(&batch)?;
                                        perf_metrics::add_duckdb_append(
                                            t0.elapsed().as_nanos() as u64,
                                        );
                                        if commit.rows > 0 {
                                            perf_metrics::record_first_artifact();
                                        }
                                    }
                                    if !completed_file_ids.is_empty() {
                                        coord
                                            .control
                                            .record_completed_inputs(&tech_c.run.id, &completed_file_ids)?;
                                    }
                                }
                                arts_c.fetch_add(count, Ordering::Relaxed);
                                Ok(())
                            };

                            while let Ok(env) = rx.recv() {
                                let _ = first_input_ref.set(Instant::now());
                                if abort_c.load(Ordering::Relaxed)
                                    || coord.is_shutting_down()
                                    || coord.technique_cancelled(&tech_c)
                                {
                                    abort_c.store(true, Ordering::Release);
                                    break;
                                }
                                let staged = &env.staged;
                                let input_msg = martyrdom_picture_analyzer::InputMessage {
                                    input_id: staged.input_id.clone(),
                                    object_id: Some(json!(staged.file_id)),
                                    staged_path: staged.staged_path.clone(),
                                    companions: staged.companions.clone(),
                                    metadata: staged.metadata.clone(),
                                };
                                let mut sink =
                                    martyrdom_picture_analyzer::CollectingSink::default();
                                let parse_result = if let Some(mem) = env.in_memory.as_ref()
                                    && mem.prefix.len() as u64 == mem.logical_size
                                {
                                    martyrdom_picture_analyzer::parse_input_bytes(
                                        &input_msg,
                                        &mem.prefix,
                                        parse_cfg_ref,
                                        abort_c.clone(),
                                        &mut sink,
                                    )
                                } else {
                                    martyrdom_picture_analyzer::parse_input(
                                        &input_msg,
                                        parse_cfg_ref,
                                        abort_c.clone(),
                                        &mut sink,
                                    )
                                };
                                match parse_result {
                                    Ok(_) => {
                                        warn_c.fetch_add(
                                            sink.warnings.len() as u64,
                                            Ordering::Relaxed,
                                        );
                                        for art in sink.artifacts {
                                            let frame = json!({
                                                "type": "artifact",
                                                "input_id": staged.input_id,
                                                "artifact": art,
                                            });
                                            if validate_artifact_payload(
                                                &frame,
                                                &tech_c.definition.manifest.outputs,
                                            )
                                            .is_ok()
                                                && let Ok(record) = normalize_artifact(
                                                    source, &tech_c, staged, &frame,
                                                )
                                            {
                                                if pending_rows.is_empty() {
                                                    pending_oldest = Some(Instant::now());
                                                }
                                                pending_rows.push(record);
                                            }
                                        }
                                        proc_c.fetch_add(1, Ordering::Relaxed);
                                        maybe_persist_ref(&coord);
                                    }
                                    Err(_) => {
                                        warn_c.fetch_add(
                                            (sink.warnings.len() as u64).saturating_add(1),
                                            Ordering::Relaxed,
                                        );
                                        proc_c.fetch_add(1, Ordering::Relaxed);
                                        rej_c.fetch_add(1, Ordering::Relaxed);
                                        maybe_persist_ref(&coord);
                                    }
                                }
                                if pending_checkpoints.is_empty() && pending_oldest.is_none() {
                                    pending_oldest = Some(Instant::now());
                                }
                                pending_checkpoints.push(staged.file_id.clone());
                                if pending_rows.len() >= 1_000
                                    || pending_checkpoints.len() >= 500
                                    || pending_oldest
                                        .is_some_and(|t| t.elapsed() >= LIVE_ARTIFACT_BATCH_AGE)
                                {
                                    if let Err(err) = flush_rows(
                                        &mut pending_rows,
                                        &mut pending_checkpoints,
                                        &mut pending_oldest,
                                    ) {
                                        let mut g = err_c.lock().unwrap();
                                        if g.is_none() {
                                            *g = Some(err.to_string());
                                        }
                                        break;
                                    }
                                }
                            }
                            if let Err(err) = flush_rows(
                                &mut pending_rows,
                                &mut pending_checkpoints,
                                &mut pending_oldest,
                            ) {
                                let mut g = err_c.lock().unwrap();
                                if g.is_none() {
                                    *g = Some(err.to_string());
                                }
                            }
                        });
                    }
                });
            }
            "org.martyrdom.steganography" => {
                thread::scope(|scope| {
                    for rx in rxs {
                        let coord = self.clone();
                        let tech_c = tech_template.clone();
                        let sink_c = sink_tx.cloned();
                        let proc_c = &total_processed;
                        let rej_c = &total_rejected;
                        let arts_c = &total_artifacts;
                        let warn_c = &total_warnings;
                        let err_c = &first_error;
                        let abort_c = abort.clone();
                        scope.spawn(move || {
                            let mut pending_rows: Vec<ArtifactRecord> = Vec::new();
                            let mut pending_checkpoints: Vec<String> = Vec::new();
                            let mut pending_oldest: Option<Instant> = None;

                            let flush_rows = |rows: &mut Vec<ArtifactRecord>,
                                              checkpoints: &mut Vec<String>,
                                              oldest: &mut Option<Instant>|
                             -> AppResult<()> {
                                if rows.is_empty() && checkpoints.is_empty() {
                                    return Ok(());
                                }
                                let count = rows.len() as u64;
                                let seq = coord
                                    .artifact_batch_sequence
                                    .fetch_add(1, Ordering::AcqRel);
                                let batch = ArtifactBatch {
                                    case_id: source.case_id.clone(),
                                    source_id: source.id.clone(),
                                    rows: std::mem::take(rows),
                                    batch_sequence: seq,
                                    module_run_id: Some(tech_c.run.id.clone()),
                                    technique_id: Some(tech_c.run.technique_id.clone()),
                                };
                                let completed_file_ids = std::mem::take(checkpoints);
                                *oldest = None;
                                if let Some(tx) = sink_c.as_ref() {
                                    tx.send(SinkMessage::Submit(SinkSubmission {
                                        batch,
                                        job_id: tech_c.job.id.clone(),
                                        live_run: tech_c.run.clone(),
                                        completed_file_ids,
                                    }))
                                    .map_err(|_| {
                                        AppError::Unavailable("async duckdb sink closed".into())
                                    })?;
                                } else {
                                    if !batch.rows.is_empty() {
                                        let t0 = Instant::now();
                                        let commit = coord.analytics.append_artifact_batch(&batch)?;
                                        perf_metrics::add_duckdb_append(
                                            t0.elapsed().as_nanos() as u64,
                                        );
                                        if commit.rows > 0 {
                                            perf_metrics::record_first_artifact();
                                        }
                                    }
                                    if !completed_file_ids.is_empty() {
                                        coord
                                            .control
                                            .record_completed_inputs(&tech_c.run.id, &completed_file_ids)?;
                                    }
                                }
                                arts_c.fetch_add(count, Ordering::Relaxed);
                                Ok(())
                            };

                            while let Ok(env) = rx.recv() {
                                let _ = first_input_ref.set(Instant::now());
                                if abort_c.load(Ordering::Relaxed)
                                    || coord.is_shutting_down()
                                    || coord.technique_cancelled(&tech_c)
                                {
                                    abort_c.store(true, Ordering::Release);
                                    break;
                                }
                                let staged = &env.staged;
                                let scan_res: Result<(Vec<martyrdom_steganography::Finding>, usize), &'static str> =
                                    if let Some(mem) = env.in_memory.as_ref()
                                        && mem.prefix.len() as u64 == mem.logical_size
                                    {
                                        if mem.logical_size > martyrdom_steganography::MAX_FILE {
                                            Err("File exceeds 64 MiB")
                                        } else {
                                            Ok((
                                                martyrdom_steganography::scan_bytes(&mem.prefix),
                                                mem.prefix.len(),
                                            ))
                                        }
                                    } else {
                                        martyrdom_steganography::read_file(&staged.staged_path)
                                            .map(|bytes| {
                                                let len = bytes.len();
                                                (martyrdom_steganography::scan_bytes(&bytes), len)
                                            })
                                    };
                                match scan_res {
                                    Ok((findings, byte_len)) => {
                                        let source_label = ["source_path", "sourcePath", "path"]
                                            .into_iter()
                                            .find_map(|key| {
                                                staged
                                                    .metadata
                                                    .get(key)
                                                    .and_then(serde_json::Value::as_str)
                                                    .filter(|s| !s.is_empty())
                                            })
                                            .unwrap_or(&staged.input_id);
                                        for finding in findings {
                                            let frame = json!({
                                                "type": "artifact",
                                                "input_id": staged.input_id,
                                                "artifact": {
                                                    "type": "stego.indicator",
                                                    "category": "analysis",
                                                    "sensitivity": "private",
                                                    "attributes": {
                                                        "method": finding.method,
                                                        "confidence": finding.confidence,
                                                        "reason": finding.reason,
                                                        "offset": finding.offset,
                                                        "status": "unresolved"
                                                    },
                                                    "provenance": {
                                                        "source": source_label,
                                                        "sourceObjectId": staged.file_id,
                                                        "fileSize": byte_len,
                                                        "parser": "org.martyrdom.steganography",
                                                        "parserVersion": martyrdom_steganography::VERSION
                                                    }
                                                }
                                            });
                                            if validate_artifact_payload(
                                                &frame,
                                                &tech_c.definition.manifest.outputs,
                                            )
                                            .is_ok()
                                                && let Ok(record) = normalize_artifact(
                                                    source, &tech_c, staged, &frame,
                                                )
                                            {
                                                if pending_rows.is_empty() {
                                                    pending_oldest = Some(Instant::now());
                                                }
                                                pending_rows.push(record);
                                            }
                                        }
                                        proc_c.fetch_add(1, Ordering::Relaxed);
                                        maybe_persist_ref(&coord);
                                    }
                                    Err(_) => {
                                        warn_c.fetch_add(1, Ordering::Relaxed);
                                        proc_c.fetch_add(1, Ordering::Relaxed);
                                        rej_c.fetch_add(1, Ordering::Relaxed);
                                        maybe_persist_ref(&coord);
                                    }
                                }
                                if pending_checkpoints.is_empty() && pending_oldest.is_none() {
                                    pending_oldest = Some(Instant::now());
                                }
                                pending_checkpoints.push(staged.file_id.clone());
                                if pending_rows.len() >= 1_000
                                    || pending_checkpoints.len() >= 500
                                    || pending_oldest
                                        .is_some_and(|t| t.elapsed() >= LIVE_ARTIFACT_BATCH_AGE)
                                {
                                    if let Err(err) = flush_rows(
                                        &mut pending_rows,
                                        &mut pending_checkpoints,
                                        &mut pending_oldest,
                                    ) {
                                        let mut g = err_c.lock().unwrap();
                                        if g.is_none() {
                                            *g = Some(err.to_string());
                                        }
                                        break;
                                    }
                                }
                            }
                            if let Err(err) = flush_rows(
                                &mut pending_rows,
                                &mut pending_checkpoints,
                                &mut pending_oldest,
                            ) {
                                let mut g = err_c.lock().unwrap();
                                if g.is_none() {
                                    *g = Some(err.to_string());
                                }
                            }
                        });
                    }
                });
            }
            _ => {
                return Err(AppError::Internal(format!(
                    "unsupported in-process technique '{tech_id}'"
                )));
            }
        }

        if let Some(msg) = first_error.into_inner().unwrap() {
            return Err(AppError::Unavailable(msg));
        }
        let processed = total_processed.load(Ordering::Relaxed);
        let rejected = total_rejected.load(Ordering::Relaxed);
        let artifacts = total_artifacts.load(Ordering::Relaxed);
        let warnings = total_warnings.load(Ordering::Relaxed);
        let session_ms = first_input_at
            .get()
            .map_or(0, |t| t.elapsed().as_millis() as u64);
        let elapsed = base_elapsed_ms.saturating_add(session_ms);
        technique.job.processed = technique.job.processed.saturating_add(processed);
        technique.run.processed = technique.job.processed;
        technique.run.artifact_count = technique.run.artifact_count.saturating_add(artifacts);
        technique.job.warning_count = technique.job.warning_count.saturating_add(warnings);
        technique.run.warning_count = technique.job.warning_count;
        technique.job.elapsed_ms = elapsed;
        technique.run.elapsed_ms = elapsed;

        Ok(TechniqueOutcome {
            processed,
            rejected,
            artifacts,
            warnings,
            ..TechniqueOutcome::default()
        })
    }

    fn finalize_streaming_technique(
        &self,
        technique: &mut ScheduledTechnique,
        outcome: TechniqueOutcome,
        failed: Option<String>,
        bulk_promote: bool,
    ) -> (TechniqueOutcome, bool) {
        if self.is_shutting_down() {
            technique.job.status = "running".into();
            technique.run.status = "running".into();
            technique.job.phase = "paused".into();
            technique.job.message =
                "Paused for shutdown; will resume on next launch".into();
            technique.run.message = technique.job.message.clone();
            self.persist_technique(technique);
            return (outcome, false);
        }
        if self.technique_cancelled(technique)
            || self.is_technique_cancel_requested(&technique.job.id)
        {
            self.finish_technique(technique, "cancelled", "cancelled", ANALYSIS_CANCELLED, None);
            return (outcome, false);
        }
        if let Some(msg) = failed {
            technique.job.warning_count += 1;
            technique.run.warning_count = technique.job.warning_count;
            self.finish_technique(technique, "failed", "failed", &msg, Some(msg.clone()));
            return (outcome, false);
        }
        if (outcome.processed == 0 && technique.run.processed == 0)
            || (technique.run.artifact_count == 0
                && outcome.processed > 0
                && outcome.all_rejected()
                && technique.run.processed == outcome.processed)
        {
            self.finish_technique(
                technique,
                "skipped",
                "inputs-rejected",
                "No inputs could be parsed",
                None,
            );
            return (outcome, false);
        }
        let msg = format!(
            "Processed {} inputs via streaming pipeline and committed {} artifacts",
            technique.run.processed, technique.run.artifact_count
        );
        if bulk_promote {
            technique.job.message = msg.clone();
            technique.run.message = msg;
            (outcome, true)
        } else {
            self.finish_technique(technique, "complete", "complete", &msg, None);
            (outcome, true)
        }
    }

    /// Core persistent streaming worker loop:
    /// Spawns child ONCE, streams `input` frames continuously as they arrive on `input_rx`,
    /// reads `artifact`/`complete` frames concurrently, drops each input's `SharedStagedEntry`
    /// the instant `complete` arrives, and sends `finish` only after `input_rx` closes!
    #[allow(clippy::too_many_arguments)]
    fn execute_streaming_worker(
        &self,
        source: &DataSourceRecord,
        technique: &mut ScheduledTechnique,
        executable: &Path,
        protocol_run_id: &str,
        input_rx: mpsc::Receiver<StreamEnvelope>,
        sink_tx: Option<&mpsc::SyncSender<SinkMessage>>,
        shared_progress: Option<&SharedWorkerProgress>,
        mime_router: Option<(
            Option<&Path>,
            &[usize],
            &PreparedCatalogMatcher<'_, '_>,
            &Mutex<HashMap<usize, Vec<(TechniqueCandidate, String)>>>,
            &HashMap<String, TechniqueCandidate>,
        )>,
    ) -> AppResult<TechniqueOutcome> {
        let start_config = self.technique_start_config(technique, None)?;
        let timeout = Duration::from_secs(
            technique
                .definition
                .manifest
                .limits
                .timeout_seconds
                .clamp(1, 3_600),
        );

        // Lazy-spawn the worker process on first actual input envelope.
        // Avoids spawning dozens of idle worker processes and stdio threads
        // for techniques/shards waiting behind earlier extension buckets or
        // receiving zero inputs after cancellation/deferral.
        let first_env = loop {
            if self.technique_cancelled(technique) || self.is_shutting_down() {
                return Err(AppError::Unavailable(ANALYSIS_CANCELLED.into()));
            }
            match input_rx.recv_timeout(Duration::from_millis(100)) {
                Ok(env) => break env,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Ok(TechniqueOutcome::default());
                }
            }
        };

        let started = Instant::now();
        let last_activity_ms = Arc::new(AtomicU64::new(0));

        let t_spawn = Instant::now();
        let mut command = crate::background_command(executable);
        command
            .args(technique.definition.manifest.executable.iter().skip(1))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("LANG", "C.UTF-8")
            .env("LC_ALL", "C.UTF-8");
        if technique.definition.manifest.id == "org.martyrdom.audio.transcription"
            && let Some(model) = std::env::var_os("MARTYRDOM_WHISPER_MODEL")
        {
            command.env("MARTYRDOM_WHISPER_MODEL", model);
        }
        #[cfg(windows)]
        for name in ["SystemRoot", "WINDIR"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let process = command.spawn().map_err(|error| {
            AppError::Unavailable(format!(
                "could not start technique executable '{}': {error}",
                executable.display()
            ))
        })?;

        let mut child = WorkerExecution::new_streaming(process);
        let stdin = worker_pipe(
            child
                .stdin
                .take()
                .ok_or_else(|| AppError::Internal("stdin not piped".into()))?,
            child.io.clone(),
        )?;
        let stdout = worker_pipe(
            child
                .stdout
                .take()
                .ok_or_else(|| AppError::Internal("stdout not piped".into()))?,
            child.io.clone(),
        )?;
        let stderr = worker_pipe(
            child
                .stderr
                .take()
                .ok_or_else(|| AppError::Internal("stderr not piped".into()))?,
            child.io.clone(),
        )?;

        let inflight: Arc<Mutex<HashMap<String, StreamEnvelope>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let total_sent = Arc::new(AtomicUsize::new(0));
        let writer_done = Arc::new(AtomicBool::new(false));
        let first_input_at: Arc<std::sync::OnceLock<Instant>> =
            Arc::new(std::sync::OnceLock::new());

        let inflight_writer = inflight.clone();
        let total_sent_writer = total_sent.clone();
        let writer_done_flag = writer_done.clone();
        let last_activity_writer = last_activity_ms.clone();
        let first_input_writer = first_input_at.clone();
        let io_writer = child.io.clone();
        let definition = technique.definition.clone();
        let run_id = protocol_run_id.to_owned();

        child.writer = Some(
            thread::Builder::new()
                .name("stream-stdin".into())
                .spawn(move || -> AppResult<()> {
                    let mut stdin = stdin;
                    serde_json::to_writer(
                        &mut stdin,
                        &StartFrame {
                            frame_type: "start",
                            protocol: &definition.manifest.protocol,
                            run_id: &run_id,
                            config: &start_config,
                        },
                    )?;
                    stdin.write_all(b"\n")?;
                    stdin.flush()?;

                    let mut writer = BufWriter::with_capacity(64 * 1024, stdin);
                    let write_one =
                        |env: StreamEnvelope, writer: &mut BufWriter<_>| -> AppResult<()> {
                            let _ = first_input_writer.get_or_init(Instant::now);
                            let frame_id = env.staged.input_id.clone();
                            let frame_obj = env.staged.file_id.clone();
                            let frame_path = env.staged.staged_path.clone();
                            let frame_comp = env.staged.companions.clone();
                            let frame_meta = env.staged.metadata.clone();
                            {
                                let mut guard = inflight_writer
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                if guard.is_empty() {
                                    last_activity_writer.store(
                                        started.elapsed().as_millis() as u64,
                                        Ordering::Release,
                                    );
                                }
                                guard.insert(frame_id.clone(), env);
                            }
                            total_sent_writer.fetch_add(1, Ordering::Release);
                            write_frame(
                                writer,
                                &InputFrame {
                                    frame_type: "input",
                                    input_id: &frame_id,
                                    object_id: &frame_obj,
                                    staged_path: &frame_path,
                                    companions: &frame_comp,
                                    metadata: &frame_meta,
                                },
                            )
                        };
                    let mut first_pending = Some(first_env);
                    loop {
                        if io_writer.stopped.load(Ordering::Acquire) {
                            return Ok(());
                        }
                        let env = if let Some(first) = first_pending.take() {
                            first
                        } else {
                            match input_rx.recv_timeout(Duration::from_millis(50)) {
                                Ok(env) => env,
                                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                            }
                        };
                        write_one(env, &mut writer)?;
                        let mut burst = 1usize;
                        while burst < 32 {
                            match input_rx.try_recv() {
                                Ok(next) => {
                                    write_one(next, &mut writer)?;
                                    burst += 1;
                                }
                                Err(_) => break,
                            }
                        }
                        writer.flush()?;
                    }
                    last_activity_writer
                        .store(started.elapsed().as_millis() as u64, Ordering::Release);
                    write_frame(&mut writer, &FinishFrame { frame_type: "finish" })?;
                    writer.flush()?;
                    writer_done_flag.store(true, Ordering::Release);
                    Ok(())
                })?,
        );

        // Match baseline worker policy (`apps/api/src/ingest.rs`): streaming JSONL
        // workers flush artifacts incrementally to DuckDB without buffering the full
        // stream in memory, so large Windows `$MFT` / `$UsnJrnl` runs must not fail at 128 MiB.
        let output_limit = MAX_PROTOCOL_OUTPUT_BYTES;
        let (sender, receiver) = mpsc::sync_channel(PROTOCOL_QUEUE_FRAMES);
        child.receiver = Some(receiver);
        child.reader = Some(
            thread::Builder::new()
                .name("stream-stdout".into())
                .spawn(move || read_protocol(stdout, output_limit, sender))?,
        );
        child.stderr_reader = Some(
            thread::Builder::new()
                .name("stream-stderr".into())
                .spawn(move || read_bounded_stderr(stderr))?,
        );

        let worker_base_elapsed_ms = technique.run.elapsed_ms.max(technique.job.elapsed_ms);
        let update_worker_elapsed = |tech: &mut ScheduledTechnique| {
            let session_ms = first_input_at
                .get()
                .map_or(0, |t| t.elapsed().as_millis() as u64);
            let ms = worker_base_elapsed_ms.saturating_add(session_ms);
            tech.job.elapsed_ms = ms;
            tech.run.elapsed_ms = ms;
        };

        let mut ready = false;
        let mut spawn_recorded = false;
        let mut stdout_done = false;
        let mut paused_for_shutdown = false;
        let mut outcome = TechniqueOutcome::default();
        let mut session_artifacts = 0u64;
        let mut sync_artifacts = PendingArtifacts::default();
        let mut async_rows: Vec<ArtifactRecord> = Vec::new();
        let mut pending_checkpoints: Vec<String> = Vec::new();
        let mut async_oldest: Option<Instant> = None;
        let mut completed_count = 0usize;
        let mut fatal_error: Option<String> = None;
        let mut last_persist = Instant::now();
        let mut mime_match_scratch = Vec::new();

        let flush_async = |rows: &mut Vec<ArtifactRecord>,
                           checkpoints: &mut Vec<String>,
                           oldest: &mut Option<Instant>,
                           tech: &mut ScheduledTechnique|
         -> AppResult<()> {
            if rows.is_empty() && checkpoints.is_empty() {
                return Ok(());
            }
            let tx = sink_tx.expect("async sink sender");
            let count = rows.len() as u64;
            let seq = self.artifact_batch_sequence.fetch_add(1, Ordering::AcqRel);
            let batch = ArtifactBatch {
                case_id: source.case_id.clone(),
                source_id: source.id.clone(),
                rows: std::mem::take(rows),
                batch_sequence: seq,
                module_run_id: Some(tech.run.id.clone()),
                technique_id: Some(tech.run.technique_id.clone()),
            };
            let completed_file_ids = std::mem::take(checkpoints);
            *oldest = None;
            tx.send(SinkMessage::Submit(SinkSubmission {
                batch,
                job_id: tech.job.id.clone(),
                live_run: tech.run.clone(),
                completed_file_ids,
            }))
            .map_err(|_| AppError::Unavailable("async duckdb sink closed".into()))?;
            tech.run.artifact_count += count;
            Ok(())
        };

        while !stdout_done {
            if self.is_shutting_down() {
                paused_for_shutdown = true;
                let _ = child.kill();
                child.stop_io();
                break;
            }
            if self.technique_cancelled(technique) {
                let _ = child.kill();
                child.stop_io();
                fatal_error = Some(ANALYSIS_CANCELLED.into());
                break;
            }
            // Enforce per-input stall timeout rather than total process wall-clock
            // lifetime so persistent workers waiting for later extension buckets or
            // steadily processing hundreds of thousands of inputs are never killed
            // prematurely.
            let is_busy = !ready
                || writer_done.load(Ordering::Acquire)
                || !inflight.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
            if is_busy {
                let now_ms = started.elapsed().as_millis() as u64;
                let last_ms = last_activity_ms.load(Ordering::Acquire);
                if now_ms.saturating_sub(last_ms) > timeout.as_millis() as u64 {
                    let _ = child.kill();
                    child.stop_io();
                    fatal_error = Some(format!(
                        "worker exceeded {}s timeout",
                        timeout.as_secs()
                    ));
                    break;
                }
            }
            if sink_tx.is_some() {
                if (!async_rows.is_empty() || !pending_checkpoints.is_empty())
                    && async_oldest.is_some_and(|t| t.elapsed() >= LIVE_ARTIFACT_BATCH_AGE)
                {
                    if let Err(err) = flush_async(
                        &mut async_rows,
                        &mut pending_checkpoints,
                        &mut async_oldest,
                        technique,
                    ) {
                        fatal_error = Some(err.to_string());
                        let _ = child.kill();
                        break;
                    }
                }
            } else if sync_artifacts.due(Instant::now()) {
                if let Err(err) = sync_artifacts.flush(self, source, technique) {
                    fatal_error = Some(err.to_string());
                    let _ = child.kill();
                    break;
                }
                if !pending_checkpoints.is_empty() {
                    let ids = std::mem::take(&mut pending_checkpoints);
                    let _ = self.control.record_completed_inputs(&technique.run.id, &ids);
                }
            }

            match child
                .receiver
                .as_ref()
                .expect("receiver")
                .recv_timeout(Duration::from_millis(50))
            {
                Ok(ProtocolRead::Frame(frame)) => {
                    last_activity_ms
                        .store(started.elapsed().as_millis() as u64, Ordering::Release);
                    let ftype = frame
                        .get("type")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    match ftype {
                        "ready" => {
                            let version = frame
                                .get("plugin_version")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or_default();
                            if version != technique.definition.manifest.version {
                                fatal_error = Some(format!(
                                    "worker version '{version}' does not match selected manifest version '{}'",
                                    technique.definition.manifest.version
                                ));
                                let _ = child.kill();
                                break;
                            }
                            ready = true;
                            if !spawn_recorded {
                                perf_metrics::add_spawn(t_spawn.elapsed().as_nanos() as u64);
                                spawn_recorded = true;
                            }
                        }
                        "progress" => {}
                        "artifact" => {
                            if !ready {
                                fatal_error = Some("artifact before ready".into());
                                let _ = child.kill();
                                break;
                            }
                            let input_id = frame
                                .get("input_id")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("");
                            let staged_opt = inflight
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(input_id)
                                .map(|e| e.staged.clone());
                            let Some(staged_input) = staged_opt else {
                                fatal_error = Some(format!("unknown input_id '{input_id}'"));
                                let _ = child.kill();
                                break;
                            };
                            if let Err(err) = validate_artifact_payload(
                                &frame,
                                &technique.definition.manifest.outputs,
                            ) {
                                fatal_error = Some(err.to_string());
                                let _ = child.kill();
                                break;
                            }
                            let artifact =
                                match normalize_artifact(source, technique, &staged_input, &frame) {
                                    Ok(a) => a,
                                    Err(err) => {
                                        fatal_error = Some(err.to_string());
                                        let _ = child.kill();
                                        break;
                                    }
                                };

                            if let Some((root_opt, dep_indices, matcher, out_map, cand_map)) =
                                mime_router
                                && let Some(detected_mime) =
                                    extract_trusted_detected_mime(&artifact)
                                && let Some(cand) = cand_map.get(&staged_input.file_id)
                            {
                                let sel_path = match root_opt {
                                    Some(r) => r.join(&cand.relative_path),
                                    None => cand.relative_path.clone(),
                                };
                                let prepared =
                                    PreparedFileMatch::new(&sel_path, &cand.relative_path);
                                matcher.matching_indices_into(
                                    &prepared,
                                    detected_mime,
                                    cand.size,
                                    &mut mime_match_scratch,
                                );
                                if !mime_match_scratch.is_empty() {
                                    let mime_owned = detected_mime.to_owned();
                                    let mut guard = out_map.lock().unwrap();
                                    for &mpos in &mime_match_scratch {
                                        guard
                                            .entry(dep_indices[mpos])
                                            .or_default()
                                            .push((cand.clone(), mime_owned.clone()));
                                    }
                                }
                            }

                            if let Some(sp) = shared_progress {
                                sp.artifacts.fetch_add(1, Ordering::Relaxed);
                            }
                            if sink_tx.is_some() {
                                if async_rows.is_empty() && async_oldest.is_none() {
                                    async_oldest = Some(Instant::now());
                                }
                                async_rows.push(artifact);
                                session_artifacts += 1;
                                if async_rows.len() >= 1_000 {
                                    if let Err(err) = flush_async(
                                        &mut async_rows,
                                        &mut pending_checkpoints,
                                        &mut async_oldest,
                                        technique,
                                    ) {
                                        fatal_error = Some(err.to_string());
                                        let _ = child.kill();
                                        break;
                                    }
                                }
                                outcome.artifacts = session_artifacts;
                            } else {
                                let mut counter = super::CountingWriter(0);
                                let _ = serde_json::to_writer(&mut counter, &artifact);
                                let bytes = counter.0;
                                if sync_artifacts.bytes.saturating_add(bytes)
                                    > MAX_ARTIFACT_BATCH_BYTES
                                {
                                    if let Err(err) = sync_artifacts.flush(self, source, technique)
                                    {
                                        fatal_error = Some(err.to_string());
                                        let _ = child.kill();
                                        break;
                                    }
                                    if !pending_checkpoints.is_empty() {
                                        let ids = std::mem::take(&mut pending_checkpoints);
                                        let _ = self
                                            .control
                                            .record_completed_inputs(&technique.run.id, &ids);
                                    }
                                }
                                if sync_artifacts.rows.is_empty() {
                                    sync_artifacts.deadline =
                                        Some(Instant::now() + LIVE_ARTIFACT_BATCH_AGE);
                                }
                                sync_artifacts.rows.push(artifact);
                                sync_artifacts.bytes = sync_artifacts.bytes.saturating_add(bytes);
                                session_artifacts += 1;
                                if sync_artifacts.rows.len() >= self.config.ingest_batch_rows
                                    || sync_artifacts.bytes >= MAX_ARTIFACT_BATCH_BYTES
                                {
                                    if let Err(err) = sync_artifacts.flush(self, source, technique)
                                    {
                                        fatal_error = Some(err.to_string());
                                        let _ = child.kill();
                                        break;
                                    }
                                    if !pending_checkpoints.is_empty() {
                                        let ids = std::mem::take(&mut pending_checkpoints);
                                        let _ = self
                                            .control
                                            .record_completed_inputs(&technique.run.id, &ids);
                                    }
                                }
                                outcome.artifacts = session_artifacts;
                            }
                        }
                        "warning" => {
                            outcome.warnings += 1;
                            if let Some(sp) = shared_progress {
                                sp.warnings.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        "error" => {
                            let recoverable = frame
                                .get("recoverable")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false);
                            let msg = frame
                                .get("message")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("technique error");
                            if recoverable {
                                if let Some(id) =
                                    frame.get("input_id").and_then(serde_json::Value::as_str)
                                {
                                    let removed = inflight
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .remove(id);
                                    if let Some(env) = removed {
                                        completed_count += 1;
                                        outcome.rejected += 1;
                                        outcome.processed += 1;
                                        technique.job.processed += 1;
                                        technique.run.processed = technique.job.processed;
                                        if let Some(sp) = shared_progress {
                                            sp.processed.fetch_add(1, Ordering::Relaxed);
                                        }
                                        if async_oldest.is_none() {
                                            async_oldest = Some(Instant::now());
                                        }
                                        pending_checkpoints.push(env.staged.file_id);
                                    }
                                }
                                outcome.warnings += 1;
                                if let Some(sp) = shared_progress {
                                    sp.warnings.fetch_add(1, Ordering::Relaxed);
                                }
                                outcome.message = truncate(msg, 2_000);
                            } else {
                                fatal_error = Some(truncate(msg, 2_000));
                                let _ = child.kill();
                                break;
                            }
                        }
                        "complete" => {
                            let input_id = frame
                                .get("input_id")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("");
                            let removed = inflight
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(input_id);
                            if let Some(env) = removed {
                                completed_count += 1;
                                outcome.processed += 1;
                                technique.job.processed += 1;
                                technique.run.processed = technique.job.processed;
                                if async_oldest.is_none() {
                                    async_oldest = Some(Instant::now());
                                }
                                pending_checkpoints.push(env.staged.file_id);
                                if sink_tx.is_some() && pending_checkpoints.len() >= 200 {
                                    if let Err(err) = flush_async(
                                        &mut async_rows,
                                        &mut pending_checkpoints,
                                        &mut async_oldest,
                                        technique,
                                    ) {
                                        fatal_error = Some(err.to_string());
                                        let _ = child.kill();
                                        break;
                                    }
                                }
                                if let Some(sp) = shared_progress {
                                    sp.processed.fetch_add(1, Ordering::Relaxed);
                                    sp.maybe_persist(self);
                                } else if last_persist.elapsed() >= Duration::from_millis(1_000) {
                                    update_worker_elapsed(technique);
                                    if self.is_technique_defer_requested(&technique.job.id) {
                                        technique.job.status = "queued".into();
                                        technique.job.phase = "deferred".into();
                                        technique.job.message = format!(
                                            "Moved later in queue ({} processed so far)",
                                            technique.job.processed
                                        );
                                    } else {
                                        technique.job.message = format!(
                                            "Processed {} technique inputs",
                                            technique.job.processed
                                        );
                                    }
                                    technique.run.message = technique.job.message.clone();
                                    self.persist_technique(technique);
                                    last_persist = Instant::now();
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Ok(ProtocolRead::Fatal(msg)) => {
                    fatal_error = Some(msg);
                    let _ = child.kill();
                    break;
                }
                Ok(ProtocolRead::End) => stdout_done = true,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => stdout_done = true,
            }
        }

        child.receiver.take();
        update_worker_elapsed(technique);
        if fatal_error.is_none() && !self.technique_cancelled(technique) {
            if sink_tx.is_some() {
                if let Err(err) = flush_async(
                    &mut async_rows,
                    &mut pending_checkpoints,
                    &mut async_oldest,
                    technique,
                ) {
                    fatal_error = Some(err.to_string());
                    let _ = child.kill();
                }
            } else {
                if let Err(err) = sync_artifacts.flush(self, source, technique) {
                    fatal_error = Some(err.to_string());
                    let _ = child.kill();
                } else if !pending_checkpoints.is_empty() {
                    let ids = std::mem::take(&mut pending_checkpoints);
                    let _ = self.control.record_completed_inputs(&technique.run.id, &ids);
                }
            }
        }

        let exit_deadline = Instant::now() + timeout.min(Duration::from_secs(30));
        let status = wait_after_protocol(&mut child, exit_deadline, || {
            self.is_shutting_down() || self.technique_cancelled(technique)
        });
        child.stop_io();
        let writer_res = child.writer.take().expect("writer").join();
        let reader_res = child.reader.take().expect("reader").join();
        let stderr_text = child
            .stderr_reader
            .take()
            .expect("stderr")
            .join()
            .unwrap_or_default();

        if paused_for_shutdown || self.is_shutting_down() {
            let _ = (status, writer_res, reader_res, stderr_text);
            update_worker_elapsed(technique);
            return Ok(outcome);
        }
        if let Some(msg) = fatal_error {
            return Err(AppError::Unavailable(msg));
        }
        let status = status?;
        writer_res.map_err(|_| AppError::Task("stream writer panicked".into()))??;
        reader_res.map_err(|_| AppError::Task("stream reader panicked".into()))??;
        if !status.success() {
            return Err(AppError::Unavailable(format!(
                "worker exited with {status}: {}",
                stderr_text.trim()
            )));
        }
        if !ready {
            return Err(AppError::Unavailable("worker exited without ready".into()));
        }
        let sent = total_sent.load(Ordering::Acquire);
        if completed_count != sent {
            return Err(AppError::Unavailable(format!(
                "worker completed {completed_count} of {sent} streamed inputs"
            )));
        }
        let _ = (writer_done, DerivedClaims::default());
        Ok(outcome)
    }
}

fn prefix_truncation_needed(prefix_limit: Option<u64>, file_size: u64) -> bool {
    prefix_limit.is_some_and(|limit| file_size > limit)
}

fn extract_trusted_detected_mime(row: &ArtifactRecord) -> Option<&str> {
    if row.parser_id != "org.martyrdom.file.type" || row.artifact_type != "file.type" {
        return None;
    }
    let attributes = row.details.get("attributes")?.as_object()?;
    let mime_type = attributes.get("mime_type")?.as_str()?;
    let confidence = attributes.get("confidence_score")?.as_i64()?;
    if !(80..=100).contains(&confidence)
        || mime_type.is_empty()
        || mime_type == "application/octet-stream"
    {
        return None;
    }
    Some(mime_type)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AppState, Config,
        ingest::TechniqueRunConfig,
        models::{CaseRecord, JobRecord, ModuleRunRecord},
    };

    fn create_test_case_and_source(
        state: &AppState,
        name: &str,
        src_dir: &Path,
    ) -> (CaseRecord, DataSourceRecord) {
        let ts = now();
        let case = CaseRecord {
            id: format!("case-{}", ulid::Ulid::new()),
            name: name.into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
            created_at: ts.clone(),
            updated_at: ts.clone(),
            status: "open".into(),
            data_source_count: 0,
        };
        state.control.create_case(&case).unwrap();
        let path_str = src_dir.to_string_lossy().into_owned();
        let source = DataSourceRecord {
            id: format!("src-{}", ulid::Ulid::new()),
            case_id: case.id.clone(),
            name: "ev".into(),
            path: path_str.clone(),
            canonical_path: path_str,
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 1,
            artifact_count: 0,
            technique_ids: Vec::new(),
            error: None,
            created_at: ts.clone(),
            updated_at: ts,
        };
        state.control.create_source(&source).unwrap();
        (case, source)
    }

    #[test]
    fn direct_memory_collector_matches_file_type_extension_mismatch_and_hash_parity() {
        let dir = tempfile::tempdir().unwrap();
        // 96 KiB PNG-headed payload disguised with a .txt extension (> 64 KiB prefix limit!)
        let mut payload = Vec::with_capacity(96 * 1024);
        payload.extend_from_slice(&[
            0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, b'I', b'H',
            b'D', b'R',
        ]);
        while payload.len() < 96 * 1024 {
            payload.push((payload.len() % 251) as u8);
        }
        let disk_path = dir.path().join("disguised.txt");
        fs::write(&disk_path, &payload).unwrap();

        let hash_cfg = InProcessHashConfig::from_start_config(&json!({})).unwrap();
        let mut collector = DirectMemoryCollector::new(64 * 1024, Some(&hash_cfg));
        for chunk in payload.chunks(4096) {
            collector.write_all(chunk).unwrap();
        }
        assert_eq!(collector.total_written, payload.len() as u64);
        let mem = collector.finish(payload.len() as u64);
        assert_eq!(mem.prefix.len(), 64 * 1024);
        assert_eq!(mem.logical_size, payload.len() as u64);

        // 1. file.type parity: parse_input_bytes vs parse_input_with_buffer (full file, no bogus prefix metadata)
        let ft_cfg = martyrdom_file_type::ParseConfig::from_json(&json!({
            "maxReadBytes": 64 * 1024
        }))
        .unwrap();
        let mut meta = serde_json::Map::new();
        meta.insert("source_path".into(), json!("evidence/disguised.txt"));
        meta.insert("basename".into(), json!("disguised.txt"));
        meta.insert("size".into(), json!(payload.len() as u64));
        let ft_input_disk = martyrdom_file_type::InputMessage {
            input_id: "in-000001".into(),
            object_id: Some(json!("file-1")),
            staged_path: disk_path.clone(),
            companions: Vec::new(),
            metadata: meta.clone(),
        };
        let ft_input_mem = martyrdom_file_type::InputMessage {
            staged_path: PathBuf::new(),
            ..ft_input_disk.clone()
        };
        let cancel = AtomicBool::new(false);
        let mut sink_disk = martyrdom_file_type::CollectingSink::default();
        let mut sink_mem = martyrdom_file_type::CollectingSink::default();
        let mut buf = Vec::new();
        martyrdom_file_type::parse_input_with_buffer(
            &ft_input_disk,
            &ft_cfg,
            &cancel,
            &mut sink_disk,
            &mut buf,
        )
        .unwrap();
        martyrdom_file_type::parse_input_bytes(
            &ft_input_mem,
            &mem.prefix,
            mem.logical_size,
            &ft_cfg,
            &cancel,
            &mut sink_mem,
        )
        .unwrap();
        assert_eq!(sink_mem.artifacts.len(), 1);
        assert_eq!(sink_mem.artifacts[0], sink_disk.artifacts[0]);
        assert_eq!(sink_mem.artifacts[0].attributes["mime_type"], "image/png");

        // 2. extension.mismatch parity: analyze_input_bytes vs analyze_input
        let em_cfg = martyrdom_extension_mismatch::ParseConfig::from_json(&json!({
            "maxReadBytes": 64 * 1024
        }))
        .unwrap();
        let em_input_disk = martyrdom_extension_mismatch::InputMessage {
            input_id: "in-000001".into(),
            object_id: Some(json!("file-1")),
            staged_path: disk_path.clone(),
            companions: Vec::new(),
            metadata: meta.clone(),
        };
        let em_input_mem = martyrdom_extension_mismatch::InputMessage {
            staged_path: PathBuf::new(),
            ..em_input_disk.clone()
        };
        let mut em_sink_disk = martyrdom_extension_mismatch::CollectingSink::default();
        let mut em_sink_mem = martyrdom_extension_mismatch::CollectingSink::default();
        martyrdom_extension_mismatch::analyze_input(
            &em_input_disk,
            &em_cfg,
            Arc::new(AtomicBool::new(false)),
            &mut em_sink_disk,
        )
        .unwrap();
        martyrdom_extension_mismatch::analyze_input_bytes(
            &em_input_mem,
            &mem.prefix,
            &em_cfg,
            &cancel,
            &mut em_sink_mem,
        )
        .unwrap();
        assert_eq!(em_sink_mem.artifacts.len(), 1);
        assert_eq!(em_sink_mem.artifacts[0], em_sink_disk.artifacts[0]);

        // 3. hash.lookup parity: streaming in-memory collector vs file-based inprocess hasher
        let mut hbuf = Vec::new();
        let disk_hashes = hash_file_inprocess(&disk_path, &hash_cfg, &cancel, &mut hbuf).unwrap();
        assert_eq!(mem.digests.as_ref(), Some(&disk_hashes));

        let staged = StagedInput {
            input_id: "in-000001".into(),
            worker_run_id: "run-1:stream-0".into(),
            file_id: "file-1".into(),
            source_path: "evidence/disguised.txt".into(),
            staged_path: PathBuf::new(),
            companions: Vec::new(),
            metadata: meta,
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: Vec::new(),
        };
        let frame = build_hash_artifact_frame(&staged, &disk_hashes, "0.1.0");
        assert_eq!(frame["artifact"]["type"], "file.hash");
        assert_eq!(frame["artifact"]["attributes"]["size"], payload.len() as u64);
        assert_eq!(frame["artifact"]["attributes"]["known_status"], "unknown");
        assert_eq!(
            frame["artifact"]["attributes"]["md5"],
            disk_hashes.md5.as_deref().unwrap()
        );
        assert_eq!(
            frame["artifact"]["attributes"]["sha1"],
            disk_hashes.sha1.as_deref().unwrap()
        );
        assert_eq!(
            frame["artifact"]["attributes"]["sha256"],
            disk_hashes.sha256.as_deref().unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn persistent_worker_idle_past_timeout_succeeds_while_stalled_input_times_out() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let state =
            AppState::bootstrap(Config::for_data_dir(temp.path().join("data"))).unwrap();
        let src_dir = temp.path().join("evidence");
        fs::create_dir_all(&src_dir).unwrap();
        let sample = src_dir.join("sample.txt");
        fs::write(&sample, b"hello").unwrap();
        let (case, source) = create_test_case_and_source(&state, "Timeout Test", &src_dir);
        let base_def = state
            .techniques
            .resolve_selection(Some(&["org.martyrdom.hash.lookup".into()]), "directory")
            .unwrap()
            .remove(0);

        let make_script = |name: &str, body: &str| -> PathBuf {
            let p = temp.path().join(name);
            fs::write(&p, body).unwrap();
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
            p
        };

        let idle_worker = make_script(
            "idle-ok.py",
            r#"#!/usr/bin/env python3
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    t = msg.get("type")
    if t == "start":
        print(json.dumps({"type":"ready","protocol":"martyrdom.technique.v1","plugin_id":"org.martyrdom.test.idle","plugin_version":"0.1.0"}), flush=True)
    elif t == "input":
        print(json.dumps({"type":"complete","input_id":msg["input_id"]}), flush=True)
    elif t == "finish":
        break
"#,
        );

        let stall_worker = make_script(
            "stall.py",
            r#"#!/usr/bin/env python3
import json, sys, time
for line in sys.stdin:
    msg = json.loads(line)
    t = msg.get("type")
    if t == "start":
        print(json.dumps({"type":"ready","protocol":"martyrdom.technique.v1","plugin_id":"org.martyrdom.test.stall","plugin_version":"0.1.0"}), flush=True)
    elif t == "input":
        time.sleep(30)
    elif t == "finish":
        break
"#,
        );

        let make_tech = |id: &str, exe: &Path| -> ScheduledTechnique {
            let mut def = base_def.clone();
            def.manifest.id = id.into();
            def.manifest.name = id.into();
            def.manifest.version = "0.1.0".into();
            def.manifest.executable = vec![exe.to_string_lossy().into_owned()];
            def.manifest.limits.timeout_seconds = 1;
            let parent_job_id = format!("parent-{}", ulid::Ulid::new());
            let parent_job = JobRecord {
                id: parent_job_id.clone(),
                case_id: case.id.clone(),
                data_source_id: source.id.clone(),
                technique_id: None,
                technique_version: None,
                parent_job_id: None,
                status: "running".into(),
                phase: "parsing".into(),
                processed: 0,
                total: Some(1),
                warning_count: 0,
                message: String::new(),
                error: None,
                created_at: now(),
                started_at: Some(now()),
                completed_at: None,
                elapsed_ms: 0,
            };
            let job = JobRecord {
                id: format!("job-{}", ulid::Ulid::new()),
                case_id: case.id.clone(),
                data_source_id: source.id.clone(),
                technique_id: Some(id.into()),
                technique_version: Some("0.1.0".into()),
                parent_job_id: Some(parent_job_id),
                status: "running".into(),
                phase: "parsing".into(),
                processed: 0,
                total: Some(1),
                warning_count: 0,
                message: String::new(),
                error: None,
                created_at: now(),
                started_at: Some(now()),
                completed_at: None,
                elapsed_ms: 0,
            };
            let run = ModuleRunRecord {
                id: format!("run-{}", ulid::Ulid::new()),
                case_id: case.id.clone(),
                data_source_id: source.id.clone(),
                job_id: job.id.clone(),
                technique_id: id.into(),
                technique_version: "0.1.0".into(),
                status: "running".into(),
                processed: 0,
                artifact_count: 0,
                warning_count: 0,
                message: String::new(),
                error: None,
                created_at: now(),
                started_at: Some(now()),
                completed_at: None,
                elapsed_ms: 0,
            };
            let replay = crate::models::AnalysisPlanRecord {
                job_id: parent_job.id.clone(),
                case_id: case.id.clone(),
                data_source_id: source.id.clone(),
                technique_ids: vec![id.into()],
                technique_versions: std::collections::BTreeMap::new(),
                firefox_decrypt_logins: false,
                chromium_decrypt_secrets: false,
                chromium_platform: "auto".into(),
                electron_decrypt_secrets: false,
                electron_platform: "auto".into(),
                zoom_decrypt: false,
                replayable: true,
                replay_block_reason: None,
                created_at: now(),
            };
            state
                .control
                .create_analysis_plan(&parent_job, &[job.clone()], &[run.clone()], &replay)
                .unwrap();
            ScheduledTechnique {
                definition: def,
                job,
                run,
                run_config: TechniqueRunConfig::default(),
            }
        };

        let make_env = || StreamEnvelope {
            staged: StagedInput {
                input_id: "in-000001".into(),
                worker_run_id: "run:stream-0".into(),
                file_id: "file-1".into(),
                source_path: "sample.txt".into(),
                staged_path: sample.clone(),
                companions: Vec::new(),
                metadata: serde_json::Map::new(),
                derivation_depth: 0,
                content_sha256: None,
                ancestry_hashes: Vec::new(),
            },
            in_memory: None,
            _lease: None,
        };

        // Case A: Idle for 1.4s (> 1s timeout) before receiving first input -> MUST succeed!
        let mut idle_tech = make_tech("org.martyrdom.test.idle", &idle_worker);
        let (tx, rx) = mpsc::sync_channel(4);
        let env1 = make_env();
        let feeder = thread::spawn(move || {
            thread::sleep(Duration::from_millis(1_400));
            tx.send(env1).unwrap();
        });
        let ok_res = state
            .ingest
            .execute_streaming_worker(
                &source,
                &mut idle_tech,
                &idle_worker,
                "idle:stream-0",
                rx,
                None,
                None,
                None,
            )
            .unwrap();
        feeder.join().unwrap();
        assert_eq!(ok_res.processed, 1);

        // Case B: Stalls on an in-flight input past 1s timeout -> MUST time out!
        let mut stall_tech = make_tech("org.martyrdom.test.stall", &stall_worker);
        let (tx2, rx2) = mpsc::sync_channel(4);
        tx2.send(make_env()).unwrap();
        let err = state
            .ingest
            .execute_streaming_worker(
                &source,
                &mut stall_tech,
                &stall_worker,
                "stall:stream-0",
                rx2,
                None,
                None,
                None,
            )
            .unwrap_err();
        drop(tx2);
        assert!(
            err.to_string().contains("timeout"),
            "expected timeout error, got: {err}"
        );
    }

    #[test]
    fn shared_worker_progress_persists_true_summed_counts_across_shards() {
        let temp = tempfile::tempdir().unwrap();
        let state =
            AppState::bootstrap(Config::for_data_dir(temp.path().join("data"))).unwrap();
        let src_dir = temp.path().join("ev");
        fs::create_dir_all(&src_dir).unwrap();
        let (case, source) = create_test_case_and_source(&state, "Shard Progress Test", &src_dir);
        let def = state
            .techniques
            .resolve_selection(Some(&["org.martyrdom.hash.lookup".into()]), "directory")
            .unwrap()
            .remove(0);
        let parent_job_id = format!("parent-{}", ulid::Ulid::new());
        let parent_job = JobRecord {
            id: parent_job_id.clone(),
            case_id: case.id.clone(),
            data_source_id: source.id.clone(),
            technique_id: None,
            technique_version: None,
            parent_job_id: None,
            status: "running".into(),
            phase: "parsing".into(),
            processed: 0,
            total: Some(1_000),
            warning_count: 0,
            message: String::new(),
            error: None,
            created_at: now(),
            started_at: Some(now()),
            completed_at: None,
            elapsed_ms: 500,
        };
        let job = JobRecord {
            id: format!("job-{}", ulid::Ulid::new()),
            case_id: case.id.clone(),
            data_source_id: source.id.clone(),
            technique_id: Some("org.martyrdom.hash.lookup".into()),
            technique_version: Some("0.1.0".into()),
            parent_job_id: Some(parent_job_id),
            status: "running".into(),
            phase: "parsing".into(),
            processed: 100,
            total: Some(1_000),
            warning_count: 1,
            message: String::new(),
            error: None,
            created_at: now(),
            started_at: Some(now()),
            completed_at: None,
            elapsed_ms: 500,
        };
        let run = ModuleRunRecord {
            id: format!("run-{}", ulid::Ulid::new()),
            case_id: case.id.clone(),
            data_source_id: source.id.clone(),
            job_id: job.id.clone(),
            technique_id: "org.martyrdom.hash.lookup".into(),
            technique_version: "0.1.0".into(),
            status: "running".into(),
            processed: 100,
            artifact_count: 100,
            warning_count: 1,
            message: String::new(),
            error: None,
            created_at: now(),
            started_at: Some(now()),
            completed_at: None,
            elapsed_ms: 500,
        };
        let replay = crate::models::AnalysisPlanRecord {
            job_id: parent_job.id.clone(),
            case_id: case.id.clone(),
            data_source_id: source.id.clone(),
            technique_ids: vec!["org.martyrdom.hash.lookup".into()],
            technique_versions: std::collections::BTreeMap::new(),
            firefox_decrypt_logins: false,
            chromium_decrypt_secrets: false,
            chromium_platform: "auto".into(),
            electron_decrypt_secrets: false,
            electron_platform: "auto".into(),
            zoom_decrypt: false,
            replayable: true,
            replay_block_reason: None,
            created_at: now(),
        };
        state
            .control
            .create_analysis_plan(&parent_job, &[job.clone()], &[run.clone()], &replay)
            .unwrap();
        let rec = ScheduledTechnique {
            definition: def,
            job: job.clone(),
            run,
            run_config: TechniqueRunConfig::default(),
        };

        let sp = SharedWorkerProgress::new(&rec, 500, Instant::now());
        for _ in 0..4 {
            sp.processed.fetch_add(25, Ordering::Relaxed);
            sp.artifacts.fetch_add(25, Ordering::Relaxed);
        }
        sp.warnings.fetch_add(2, Ordering::Relaxed);
        *sp.last_persist.lock().unwrap() = Instant::now() - Duration::from_secs(2);
        sp.maybe_persist(&state.ingest);

        let jobs = state.control.list_jobs(&case.id).unwrap();
        let persisted = jobs.iter().find(|j| j.id == job.id).unwrap();
        assert_eq!(persisted.processed, 200);
        assert_eq!(persisted.warning_count, 3);
    }

    #[test]
    fn hardlink_stream_deduper_coalesces_concurrent_extractors_and_recovers_on_drop() {
        let deduper = Arc::new(HardlinkStreamDeduper::default());
        let key = ImageStreamKey {
            fs_offset_sectors: 239616,
            address: "300411-128-21".into(),
            slack: false,
            expected_size: 390,
        };
        let temp = tempfile::tempdir().unwrap();
        let staged_path = temp.path().join("img-000001.mstage");
        std::fs::write(&staged_path, b"payload").unwrap();

        // Thread 1 claims extraction; thread 2 waits on the in-flight slot and then reuses the Arc!
        let claim1 = deduper.claim_staged(key.clone(), None);
        let guard1 = match claim1 {
            StagedDedupClaim::Extract(g) => g,
            StagedDedupClaim::Reuse(_) => panic!("first caller must extract"),
        };

        let deduper2 = Arc::clone(&deduper);
        let key2 = key.clone();
        let waiter = thread::spawn(move || match deduper2.claim_staged(key2, None) {
            StagedDedupClaim::Reuse(entry) => entry.staged_path.clone(),
            StagedDedupClaim::Extract(_) => panic!("second caller should reuse in-flight entry"),
        });

        thread::sleep(Duration::from_millis(25));
        let entry = Arc::new(SharedStagedEntry {
            stage_dir: None,
            stage_file: Some(staged_path.clone()),
            staged_path: staged_path.clone(),
            companions: Vec::new(),
            permit: None,
        });
        guard1.finish(Arc::downgrade(&entry));
        assert_eq!(waiter.join().unwrap(), staged_path);

        // Once the Arc drops, Weak cannot upgrade, so a subsequent caller cleanly re-extracts
        // (and dropping an unfinished guard must wake up/clean up the InFlight slot).
        drop(entry);
        let claim3 = deduper.claim_staged(key.clone(), None);
        match claim3 {
            StagedDedupClaim::Extract(g) => drop(g), // simulate failed extraction
            StagedDedupClaim::Reuse(_) => panic!("dropped entry must not stay cached"),
        }
        assert!(matches!(
            deduper.claim_staged(key, None),
            StagedDedupClaim::Extract(_)
        ));
    }

    fn dummy_candidate(id: &str, rel: &str, size: u64) -> TechniqueCandidate {
        TechniqueCandidate {
            file_id: id.into(),
            relative_path: PathBuf::from(rel),
            size,
            content_path: None,
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: Vec::new(),
        }
    }

    #[test]
    fn wave_tier_classification_isolates_fast_forensics_classifiers_and_heavy_scanners() {
        let small_ten: Vec<TechniqueCandidate> = (0..10)
            .map(|i| dummy_candidate(&format!("f:{i}"), &format!("Windows/Prefetch/APP{i}.pf"), 32_768))
            .collect();
        assert_eq!(
            classify_streaming_wave_tier("org.martyrdom.windows.prefetch", &small_ten, false),
            StreamingWaveTier::FastTargeted
        );
        assert_eq!(
            classify_streaming_wave_tier("org.martyrdom.browser.state", &small_ten, false),
            StreamingWaveTier::FastTargeted
        );
        // Tiny hash.lookup runs stay in FastTargeted (zero extra wave overhead on small sources)
        assert_eq!(
            classify_streaming_wave_tier("org.martyrdom.hash.lookup", &small_ten, false),
            StreamingWaveTier::FastTargeted
        );
        // Large hash.lookup / malware.scanner go to HeavyInProcess so they never block file.type
        let large_bulk: Vec<TechniqueCandidate> = (0..3_000)
            .map(|i| dummy_candidate(&format!("b:{i}"), &format!("bin/file{i}.dll"), 65_536))
            .collect();
        assert_eq!(
            classify_streaming_wave_tier("org.martyrdom.file.type", &large_bulk, true),
            StreamingWaveTier::FastClassifier
        );
        assert_eq!(
            classify_streaming_wave_tier("org.martyrdom.extension.mismatch", &large_bulk, true),
            StreamingWaveTier::FastClassifier
        );
        assert_eq!(
            classify_streaming_wave_tier("org.martyrdom.hash.lookup", &large_bulk, false),
            StreamingWaveTier::HeavyInProcess
        );
        assert_eq!(
            classify_streaming_wave_tier("org.martyrdom.malware.scanner", &large_bulk, false),
            StreamingWaveTier::HeavyInProcess
        );
        assert_eq!(
            classify_streaming_wave_tier("org.martyrdom.encryption.detection", &large_bulk, false),
            StreamingWaveTier::HeavyInProcess
        );
        assert_eq!(
            classify_streaming_wave_tier("org.martyrdom.picture.analyzer", &large_bulk, false),
            StreamingWaveTier::HeavyInProcess
        );
        // Explicit slow external workers always isolate into HeavyExternal even with few files
        assert_eq!(
            classify_streaming_wave_tier("org.martyrdom.audio.transcription", &small_ten, false),
            StreamingWaveTier::HeavyExternal
        );
        assert_eq!(
            classify_streaming_wave_tier("org.martyrdom.windows.shadow-copies", &small_ten, false),
            StreamingWaveTier::HeavyExternal
        );
        assert_eq!(
            classify_streaming_wave_tier("org.martyrdom.windows.mft", &small_ten, false),
            StreamingWaveTier::HeavyExternal
        );
        // Uncapped giant single file (> 512 MiB) pushes an otherwise small technique to HeavyExternal
        let giant_file = vec![dummy_candidate("g:1", "System Volume Information/vss.bin", 700 * 1024 * 1024)];
        assert_eq!(
            classify_streaming_wave_tier("org.martyrdom.custom.parser", &giant_file, false),
            StreamingWaveTier::HeavyExternal
        );
    }

    #[test]
    fn fanout_priority_orders_small_forensic_files_before_media_and_giant_files() {
        let evtx = dummy_candidate("img:1:100", "Windows/System32/winevt/Logs/Security.evtx", 2 * 1024 * 1024);
        let history = dummy_candidate("img:1:200", "Users/Alice/AppData/Local/Google/Chrome/History", 512 * 1024);
        let wav = dummy_candidate("img:1:50", "Windows/Media/chimes.wav", 256 * 1024);
        let giant_evtx = dummy_candidate("img:1:10", "Windows/System32/winevt/Logs/Huge.evtx", 300 * 1024 * 1024);

        fn key(c: &TechniqueCandidate) -> (u8, u8, (u64, &str)) {
            (
                size_priority_tier(c.size),
                extension_priority_bucket(c),
                locality_file_id_key(&c.file_id),
            )
        }
        // Small structured forensic artifact beats extensionless, which beats audio/video,
        // and all small files beat multi-hundred-MB giant files regardless of extension/inode.
        assert!(key(&evtx) < key(&history));
        assert!(key(&history) < key(&wav));
        assert!(key(&wav) < key(&giant_evtx));
    }
}
