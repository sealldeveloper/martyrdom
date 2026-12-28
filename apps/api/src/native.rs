//! In-process, transport-free case access for a native desktop frontend.
//!
//! Bootstrapping retains the existing exclusive workspace/database locks and
//! coordinator recovery, but deliberately does not construct a router or bind
//! a socket. Call synchronous queries on a GUI-owned background thread rather
//! than blocking the native event/render thread.

use martyrdom_accounts::{
    AccountAttribute, AccountCredential, AccountCredentialSummary, AccountDetails, AccountQuery,
    AccountSummary, AssociatedObject, AssociationQuery, AttributeQuery, CredentialQuery,
    CursorPage, MAX_PAGE_LIMIT, MAX_SEARCH_BYTES, OpaqueCursor,
};
use martyrdom_registry_view::{
    CancellationToken as RegistryCancellationToken, CursorPage as RegistryCursorPage, HiveLocator,
    HiveOpenResponse, KeyPageRequest, MAX_IDENTIFIER_BYTES, RegistryError, RegistryKeySummary,
    RegistrySearchHit, RegistryValue, SearchRequest, ValuePageRequest,
};
use martyrdom_source_summary::DataSourceSummarySnapshot;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use ulid::Ulid;

use crate::{
    AppState, Config,
    commands::{
        PortableImportResult, analysis_progress_snapshot_command, artifact_facets_command,
        browse_local_filesystem, cancel_analysis_job_command, cancel_technique_job_command,
        create_source_command, defer_technique_job_command,
        email_clients_command, export_portable_case_command, file_type_facets_command,
        health_snapshot_command, import_portable_case_command, list_audit_events_command,
        list_technique_runs_command, probe_bitlocker_source_command, retry_analysis_job_command,
        start_analysis_command, update_case_command,
    },
    content::{ContentOutcome, ContentRequest, ContentSlice, read_content},
    control::now,
    deletion::{DeleteScope, WorkLease},
    error::{AppError, AppResult},
    hierarchy,
    models::{
        AnalysisJobActionResponse, AnalysisProgressSnapshot, AnalysisRunResponse,
        ArtifactFacetsResponse, ArtifactQuery, ArtifactRecord, ArtifactSecretReveal,
        AuditEventRecord, BitlockerProbeResponse, BrowseQuery, BrowseResponse, CaseEvent,
        CaseRecord, CreateAnalysisRun, CreateCase, CreateDataSource, DataSourceRecord,
        EmailClientsResponse, FileHierarchyQuery, FileQuery, FileRecord, FileTypeFacetsResponse,
        HealthCapabilities, JobRecord, ModuleRunRecord, Page, ProbeBitlockerSource,
        TechniqueSummary, UpdateCase, WebArtifactTree,
    },
    registry::map_registry_error,
    strings::{self, StringsPage, StringsQuery},
    windows::{
        AccountAssociationQuery, AccountChildQuery, AccountCredentialQuery, AccountProjectionQuery,
    },
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthSnapshot {
    pub status: String,
    pub service: String,
    pub version: String,
    pub analytics: String,
    #[serde(default)]
    pub capabilities: HealthCapabilities,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileTypeGroup {
    pub label: &'static str,
    /// Opaque detected_mime_family selection, distinct from raw MIME families.
    pub filter: String,
    pub count: u64,
    pub types: Vec<(String, u64)>,
}

/// Indexed results available in a case or a single source, before UI filters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NavigationPresence {
    pub files: bool,
    pub file_types: Vec<FileTypeGroup>,
    pub artifacts: bool,
    pub accounts: bool,
    pub browser: bool,
    pub registry: bool,
    pub geo: bool,
    pub deleted: bool,
    pub notable: bool,
    pub sensitive: bool,
    pub browser_tag: bool,
}

/// A single-owner in-process handle to the existing coordinator and stores.
/// Keeping the state private prevents desktop code from accidentally bypassing
/// case checks through the underlying stores.
#[derive(Clone)]
pub struct NativeCore {
    state: AppState,
    // Keep the scheduler alive for the duration of the GUI process: spawned
    // ingest tasks require a Tokio runtime even though the UI has no server.
    runtime: Arc<tokio::runtime::Runtime>,
}

/// Bounded coordinator projections, not an atomic snapshot. Keep job and run
/// messages, errors and warning counts separate, even when both are present.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeProgress {
    pub jobs: Vec<JobRecord>,
    pub runs: Vec<ModuleRunRecord>,
    pub at_limit: bool,
}

/// Availability probe for optional external forensic/media helper tools.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OptionalToolsDiagnostics {
    pub tesseract: bool,
    pub zbarimg: bool,
    pub pdftoppm: bool,
    pub ffmpeg: bool,
    pub ffprobe: bool,
    pub whisper: bool,
    pub bwrap: bool,
    pub binwalk: bool,
    pub icat: bool,
    pub fls: bool,
}

/// Effective coordinator configuration and host runtime capabilities.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeDiagnostics {
    pub version: String,
    pub data_dir: String,
    pub technique_roots: Vec<String>,
    pub technique_bin_dir: Option<String>,
    pub technique_count: usize,
    pub max_content_bytes: u64,
    pub deletion_capable: bool,
    pub memory_symbol_root: Option<String>,
    pub optional_tools: OptionalToolsDiagnostics,
}

/// Result of polling a pull-based [`NativeEventStream`].
#[derive(Debug, Clone)]
pub enum EventStreamNext {
    Event(crate::events::PublishedEvent),
    Timeout,
    Closed,
}

/// Pull-based bounded live-event stream suitable for host runtimes where
/// background-thread callbacks are inconvenient (e.g. Python GIL, Go cgo, JS).
pub struct NativeEventStream {
    rx: std::sync::Mutex<std::sync::mpsc::Receiver<crate::events::PublishedEvent>>,
    subscription: Option<NativeEventSubscription>,
    dropped_count: Arc<std::sync::atomic::AtomicU64>,
}

impl std::fmt::Debug for NativeEventStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeEventStream")
            .field("dropped_count", &self.dropped_count.load(Ordering::Relaxed))
            .finish()
    }
}

impl NativeEventStream {
    /// Block up to `timeout` waiting for the next event. `None` returns immediately
    /// if no event is buffered (`EventStreamNext::Timeout`).
    pub fn next_timeout(&self, timeout: Option<std::time::Duration>) -> EventStreamNext {
        let Ok(rx) = self.rx.lock() else {
            return EventStreamNext::Closed;
        };
        match timeout {
            None => match rx.try_recv() {
                Ok(ev) => EventStreamNext::Event(ev),
                Err(std::sync::mpsc::TryRecvError::Empty) => EventStreamNext::Timeout,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => EventStreamNext::Closed,
            },
            Some(dur) => match rx.recv_timeout(dur) {
                Ok(ev) => EventStreamNext::Event(ev),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => EventStreamNext::Timeout,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => EventStreamNext::Closed,
            },
        }
    }

    /// Number of events dropped due to bounded-queue overflow.
    pub fn dropped_count(&self) -> u64 {
        self.dropped_count.load(Ordering::Relaxed)
    }

    /// Stop the underlying subscription and wait for its forwarder thread to exit.
    pub fn close(mut self) {
        if let Some(sub) = self.subscription.take() {
            sub.unsubscribe();
        }
    }
}

impl Drop for NativeEventStream {
    fn drop(&mut self) {
        if let Some(sub) = self.subscription.take() {
            sub.unsubscribe();
        }
    }
}

/// Active live-event subscription backed by a dedicated forwarder thread.
///
/// Calling `unsubscribe()` (or dropping the handle) stops delivery and waits
/// until the background forwarder has exited so no callback can run afterward.
/// If dropped or unsubscribed from the callback thread itself, it marks the
/// subscription stopped and returns without joining to avoid self-deadlock.
pub struct NativeEventSubscription {
    stop_flag: Arc<AtomicBool>,
    stop_tx: tokio::sync::watch::Sender<bool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for NativeEventSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeEventSubscription")
            .field("stopped", &self.stop_flag.load(Ordering::Acquire))
            .finish()
    }
}

impl NativeEventSubscription {
    pub fn unsubscribe(mut self) {
        self.stop_and_wait();
    }

    fn stop_and_wait(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let _ = self.stop_tx.send(true);
        if let Some(handle) = self.handle.take()
            && handle.thread().id() != std::thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for NativeEventSubscription {
    fn drop(&mut self) {
        self.stop_and_wait();
    }
}

/// Stable desktop-facing name for the native coordinator handle.
pub type NativeService = NativeCore;

impl NativeCore {
    /// Opens the configured workspace with the same exclusive locks and
    /// recovery rules as the local service, without opening a network port.
    pub fn bootstrap(config: Config) -> AppResult<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_time()
            .thread_name("martyrdom-native-worker")
            .build()
            .map_err(|error| AppError::Task(error.to_string()))?;
        let state = AppState::bootstrap(config)?;
        {
            let _guard = runtime.enter();
            if let Err(error) = state.resume_interrupted_analyses() {
                tracing::warn!(error = %error, "could not auto-resume interrupted analyses");
            }
        }
        Ok(Self {
            state,
            runtime: Arc::new(runtime),
        })
    }

    /// Gracefully pauses any running analysis jobs so they persist their
    /// current elapsed timing and per-input checkpoints before process exit.
    pub fn suspend_for_shutdown(&self) {
        self.state.ingest.suspend_for_shutdown();
    }

    /// Returns the workspace data directory configured for this coordinator.
    pub fn data_dir(&self) -> &std::path::Path {
        &self.state.config.data_dir
    }

    /// Returns the bounded per-read content limit configured for this coordinator.
    pub fn max_content_bytes(&self) -> u64 {
        self.state.config.max_content_bytes
    }

    /// Advisory wakeup only. Keep polling as a fallback for missed broadcasts;
    /// consumers must refresh through the usual scoped queries.
    pub fn on_parent_complete(&self, notify: impl Fn(String, String) + Send + 'static) {
        use tokio::sync::broadcast::error::RecvError;
        let mut events = self.state.events.parent_completions();
        self.runtime.spawn(async move {
            loop {
                match events.recv().await {
                    Ok((case, job)) => notify(case, job),
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                }
            }
        });
    }

    pub fn list_cases(&self) -> AppResult<Vec<CaseRecord>> {
        self.state.control.list_cases()
    }

    pub fn get_case(&self, case_id: &str) -> AppResult<CaseRecord> {
        self.state
            .control
            .get_case(case_id)?
            .ok_or_else(|| AppError::NotFound("case".into()))
    }

    /// Creates a case using the same fields, name validation, and durable
    /// notice as the existing API. The workspace must not contain real user
    /// cases in automated tests; use `Config::for_data_dir` with a temp dir.
    pub fn create_case(&self, input: CreateCase) -> AppResult<CaseRecord> {
        let name = input.name.trim();
        if name.is_empty() || name.chars().count() > 160 {
            return Err(AppError::BadRequest(
                "case name must contain 1-160 characters".into(),
            ));
        }
        let timestamp = now();
        let record = CaseRecord {
            id: Ulid::new().to_string(),
            name: name.into(),
            number: input.number.trim().into(),
            examiner: input.examiner.trim().into(),
            description: input.description,
            created_at: timestamp.clone(),
            updated_at: timestamp,
            status: "open".into(),
            data_source_count: 0,
        };
        self.state.control.create_case(&record)?;
        if let Err(error) = self.state.events.publish(
            &record.id,
            "case.notice",
            &json!({ "level": "info", "message": "Case created" }),
        ) {
            tracing::warn!(case_id = %record.id, error = %error, "case created but its notice could not be journaled");
        }
        Ok(record)
    }

    /// Report coordinator health, analytics engine, and deletion capabilities.
    pub fn health(&self) -> HealthSnapshot {
        health_snapshot_command(&self.state)
    }

    /// Report effective resolved workspace paths, technique counts, and host
    /// optional-tool availability without executing any evidence-touching work.
    pub fn runtime_diagnostics(&self) -> RuntimeDiagnostics {
        let cfg = &self.state.config;
        RuntimeDiagnostics {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            data_dir: cfg.data_dir.to_string_lossy().into_owned(),
            technique_roots: cfg
                .technique_roots()
                .into_iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
            technique_bin_dir: cfg
                .technique_bin_dir
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            technique_count: self.state.techniques.summaries().len(),
            max_content_bytes: cfg.max_content_bytes,
            deletion_capable: self.state.deletion.capable(),
            memory_symbol_root: Self::memory_symbol_root()
                .map(|p| p.to_string_lossy().into_owned()),
            optional_tools: OptionalToolsDiagnostics {
                tesseract: program_available("tesseract"),
                zbarimg: program_available("zbarimg"),
                pdftoppm: program_available("pdftoppm"),
                ffmpeg: program_available("ffmpeg"),
                ffprobe: program_available("ffprobe"),
                whisper: program_available("whisper"),
                bwrap: program_available("bwrap"),
                binwalk: program_available("binwalk"),
                icat: false,
                fls: false,
            },
        }
    }

    /// Report the same fail-closed filesystem capabilities as HTTP health.
    /// On platforms without verified safe owned-tree removal, both are false.
    pub fn deletion_capabilities(&self) -> HealthCapabilities {
        let capable = self.state.deletion.capable();
        HealthCapabilities {
            delete_cases: capable,
            delete_data_sources: capable,
        }
    }

    /// Delete ONLY application-owned case data using the existing recoverable
    /// deletion service. Original evidence is never a removal target. This
    /// synchronous entry point must run on a desktop OS worker, never on the
    /// render thread or within an async Tokio executor. The service itself
    /// acquires deletion admission and transfers both fences to its blocking
    /// cleanup task, so do not acquire admission here or attempt to cancel a
    /// deletion after calling it.
    pub fn delete_case(&self, case_id: &str) -> AppResult<()> {
        let source_ids = self
            .state
            .control
            .list_sources(case_id)?
            .into_iter()
            .map(|source| source.id)
            .collect::<Vec<_>>();
        self.runtime.block_on(self.state.deletion.clone().delete(
            DeleteScope::case(case_id.to_owned()),
            self.state.events.clone(),
        ))?;
        for source_id in source_ids {
            self.state.bitlocker_leases.remove_lease(&source_id);
        }
        Ok(())
    }

    /// Delete one case-scoped source and its application-owned working tree;
    /// sibling sources and original evidence are preserved. The same durable
    /// intent, preflight, and recovery path is shared with HTTP DELETE.
    pub fn delete_source(&self, case_id: &str, source_id: &str) -> AppResult<()> {
        self.runtime.block_on(self.state.deletion.clone().delete(
            DeleteScope::source(case_id.to_owned(), source_id.to_owned()),
            self.state.events.clone(),
        ))?;
        self.state.bitlocker_leases.remove_lease(source_id);
        Ok(())
    }

    /// Update case metadata, close, or reopen through the HTTP-shared optimistic
    /// command. Run on an OS worker (never the GUI render thread or an async
    /// executor thread). Admission covers validation, store commit, and event
    /// publication; pending case or source cleanup blocks the update.
    pub fn update_case(&self, case_id: &str, input: UpdateCase) -> AppResult<CaseRecord> {
        let _admission = self
            .runtime
            .block_on(self.state.deletion.admission.clone().lock_owned());
        update_case_command(&self.state, case_id, input)
    }

    /// Probe a disk image through the same read-only TSK worker used for
    /// BitLocker admission. No worker handle or secret is retained by probing.
    pub fn probe_bitlocker_source(
        &self,
        input: ProbeBitlockerSource,
    ) -> AppResult<BitlockerProbeResponse> {
        probe_bitlocker_source_command(&self.state, input)
    }

    /// Admit a read-only evidence source through the same validated command
    /// used by HTTP. Run this on a desktop worker thread (not an async Tokio
    /// executor thread, and never the render thread). The admission guard
    /// serializes it with any deletion and the runtime runs ingest workers.
    pub fn create_source(
        &self,
        case_id: &str,
        input: CreateDataSource,
    ) -> AppResult<DataSourceRecord> {
        let _admission = self
            .runtime
            .block_on(self.state.deletion.admission.clone().lock_owned());
        let _runtime = self.runtime.enter();
        create_source_command(&self.state, case_id, input)
    }

    pub fn create_memory_source(
        &self,
        case_id: &str,
        input: CreateDataSource,
        config: serde_json::Value,
    ) -> AppResult<DataSourceRecord> {
        let _admission = self
            .runtime
            .block_on(self.state.deletion.admission.clone().lock_owned());
        let _runtime = self.runtime.enter();
        crate::commands::create_configured_source(&self.state, case_id, input, Some(config))
    }

    pub fn open_nested_source(
        &self,
        case_id: &str,
        file_id: &str,
    ) -> AppResult<DataSourceRecord> {
        let _admission = self
            .runtime
            .block_on(self.state.deletion.admission.clone().lock_owned());
        let _runtime = self.runtime.enter();
        crate::commands::open_nested_source_command(&self.state, case_id, file_id)
    }

    fn materialize_indexed_file_to_path(
        &self,
        case_id: &str,
        file_id: &str,
        expected_size: Option<u64>,
        dest: &std::path::Path,
    ) -> AppResult<()> {
        use std::io::Write;
        const CHUNK: u64 = 4 * 1024 * 1024;
        const MAX_INLINE_BYTES: u64 = 512 * 1024 * 1024;
        if let Some(sz) = expected_size
            && sz > MAX_INLINE_BYTES
        {
            return Err(AppError::PayloadTooLarge(
                "archive/container exceeds 512 MiB inline browsing limit; use 'Add as separate data source' instead".into(),
            ));
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = dest.with_extension("part");
        let mut out = std::fs::File::create(&tmp)?;
        let mut offset = 0u64;
        loop {
            let slice = self.read_file_range(case_id, file_id, offset, CHUNK)?;
            if slice.bytes.is_empty() {
                break;
            }
            out.write_all(&slice.bytes)?;
            offset = offset.saturating_add(slice.bytes.len() as u64);
            if offset > MAX_INLINE_BYTES {
                let _ = std::fs::remove_file(&tmp);
                return Err(AppError::PayloadTooLarge(
                    "archive/container exceeds 512 MiB inline browsing limit".into(),
                ));
            }
            if offset >= slice.total {
                break;
            }
        }
        out.flush()?;
        drop(out);
        if dest.exists() {
            let _ = std::fs::remove_file(&tmp);
        } else {
            std::fs::rename(&tmp, dest)?;
        }
        Ok(())
    }

    /// Read-only inline directory listing inside an indexed archive or disk image
    /// (including nested ZIP -> ZIP -> DMG -> APFS) without creating any data source.
    pub fn inline_container_list(
        &self,
        case_id: &str,
        root_file_id: &str,
        chain: &[String],
        dir_path: &str,
    ) -> AppResult<Vec<crate::inline_container::InlineContainerEntry>> {
        let _lease = self.index_read_lease(case_id, None)?;
        let root_file = self
            .state
            .analytics
            .get_file(case_id, root_file_id)?
            .ok_or_else(|| AppError::NotFound("container file".into()))?;
        let key_prefix = format!(
            "{case_id}:{root_file_id}:{}",
            root_file.size.unwrap_or(0)
        );
        self.state.inline_containers.list_dir(
            &key_prefix,
            &root_file.name,
            |dest| self.materialize_indexed_file_to_path(case_id, root_file_id, root_file.size, dest),
            chain,
            dir_path,
        )
    }

    /// Read-only bounded byte read of a member inside an indexed archive or disk image.
    pub fn inline_container_read(
        &self,
        case_id: &str,
        root_file_id: &str,
        chain: &[String],
        entry_path: &str,
        max_bytes: usize,
    ) -> AppResult<(Vec<u8>, u64)> {
        let _lease = self.index_read_lease(case_id, None)?;
        let root_file = self
            .state
            .analytics
            .get_file(case_id, root_file_id)?
            .ok_or_else(|| AppError::NotFound("container file".into()))?;
        let key_prefix = format!(
            "{case_id}:{root_file_id}:{}",
            root_file.size.unwrap_or(0)
        );
        self.state.inline_containers.read_entry(
            &key_prefix,
            &root_file.name,
            |dest| self.materialize_indexed_file_to_path(case_id, root_file_id, root_file.size, dest),
            chain,
            entry_path,
            max_bytes,
        )
    }

    /// Point-in-time verification only. Recheck after any external snapshot operation.
    pub fn verified_memory_path(
        &self,
        case_id: &str,
        source_id: &str,
    ) -> AppResult<std::path::PathBuf> {
        let _lease = self.index_read_lease(case_id, Some(source_id))?;
        let source = self
            .state
            .control
            .get_source(case_id, source_id)?
            .ok_or_else(|| AppError::NotFound("data source".into()))?;
        self.state.ingest.verified_memory_path(&source)
    }

    pub fn start_memory_analysis(
        &self,
        case_id: &str,
        source_id: &str,
        input: CreateAnalysisRun,
        config: serde_json::Value,
    ) -> AppResult<AnalysisRunResponse> {
        let _admission = self
            .runtime
            .block_on(self.state.deletion.admission.clone().lock_owned());
        let _runtime = self.runtime.enter();
        crate::commands::start_configured_analysis(
            &self.state,
            case_id,
            source_id,
            input,
            Some(config),
        )
    }

    /// Schedule a new analysis run through the HTTP-shared plan command. Call
    /// on an OS worker: the guard and runtime enter must outlive the plan write
    /// and scheduling, while ingest itself continues on this owned runtime.
    pub fn start_analysis(
        &self,
        case_id: &str,
        source_id: &str,
        input: CreateAnalysisRun,
    ) -> AppResult<AnalysisRunResponse> {
        let _admission = self
            .runtime
            .block_on(self.state.deletion.admission.clone().lock_owned());
        let _runtime = self.runtime.enter();
        start_analysis_command(&self.state, case_id, source_id, input)
    }

    /// Terminal cancellations are idempotent; active cancellations emit the
    /// same scoped notice and signal the same running coordinator as HTTP.
    pub fn cancel_analysis_job(
        &self,
        case_id: &str,
        source_id: &str,
        job_id: &str,
    ) -> AppResult<AnalysisJobActionResponse> {
        cancel_analysis_job_command(&self.state, case_id, source_id, job_id)
    }

    pub fn cancel_technique_job(
        &self,
        case_id: &str,
        source_id: &str,
        job_id: &str,
    ) -> AppResult<AnalysisJobActionResponse> {
        cancel_technique_job_command(&self.state, case_id, source_id, job_id)
    }

    pub fn defer_technique_job(
        &self,
        case_id: &str,
        source_id: &str,
        job_id: &str,
    ) -> AppResult<AnalysisJobActionResponse> {
        defer_technique_job_command(&self.state, case_id, source_id, job_id)
    }

    /// Retry a replayable root or failed child without double-locking the
    /// admission mutex: both lookup and new plan are inside one guard.
    pub fn retry_analysis_job(
        &self,
        case_id: &str,
        source_id: &str,
        job_id: &str,
    ) -> AppResult<AnalysisRunResponse> {
        let _admission = self
            .runtime
            .block_on(self.state.deletion.admission.clone().lock_owned());
        let _runtime = self.runtime.enter();
        retry_analysis_job_command(&self.state, case_id, source_id, job_id)
    }

    /// Returns a bounded portable JSON package with the existing audited
    /// indexed-case format. Evidence bytes and host paths are excluded and
    /// declared recovered account-secret fields are redacted, but other
    /// artifact values can contain sensitive material. The coordinator keeps
    /// a scoped lease until snapshot and audit completion to prevent deletion
    /// from racing either database; the GUI must save bytes to a path the user
    /// explicitly selects, with an atomic non-destructive writer.
    pub fn export_case(&self, case_id: &str) -> AppResult<Vec<u8>> {
        export_portable_case_command(&self.state, case_id)
    }

    /// Import a bounded portable JSON package through the same validation,
    /// remapping, detached-source, audit and compensating rollback commands
    /// as HTTP. Caller must read no more than MAX_PACKAGE_BYTES + 1 bytes from
    /// a user-selected file on a desktop worker before calling this method.
    /// Admission is held through both SQLite and DuckDB commits.
    pub fn import_case(&self, bytes: &[u8]) -> AppResult<PortableImportResult> {
        let _admission = self
            .runtime
            .block_on(self.state.deletion.admission.clone().lock_owned());
        import_portable_case_command(&self.state, bytes)
    }

    /// The native chooser uses the same discovered, versioned catalog as HTTP.
    /// Compatibility and default selection remain coordinator-enforced.
    pub fn list_techniques(&self) -> Vec<TechniqueSummary> {
        self.state.techniques.summaries()
    }

    /// Check every registered root, including sources outside the UI list limits.
    /// Return the path under the checked canonical parent, not a picker alias.
    pub fn export_destination(&self, path: &std::path::Path) -> AppResult<std::path::PathBuf> {
        let invalid = || AppError::BadRequest("Choose an absolute export file path".into());
        if !path.is_absolute() {
            return Err(invalid());
        }
        let destination = path
            .parent()
            .ok_or_else(invalid)?
            .canonicalize()
            .map_err(|e| AppError::BadRequest(format!("Export directory unavailable: {e}")))?
            .join(path.file_name().ok_or_else(invalid)?);
        for root in self.state.sqlite_control.evidence_roots()? {
            if root.starts_with("portable://detached/") {
                continue;
            }
            let root = std::path::Path::new(&root);
            if !root.is_absolute() || destination.starts_with(root) {
                return Err(AppError::Conflict(
                    "Choose a destination outside registered evidence".into(),
                ));
            }
        }
        Ok(destination)
    }

    pub fn list_sources(&self, case_id: &str) -> AppResult<Vec<DataSourceRecord>> {
        self.get_case(case_id)?;
        self.state.control.list_sources(case_id)
    }

    /// Direct O(1) case-scoped lookup of one data source record.
    pub fn get_source(&self, case_id: &str, source_id: &str) -> AppResult<DataSourceRecord> {
        self.get_case(case_id)?;
        self.state
            .control
            .get_source(case_id, source_id)?
            .filter(|source| source.case_id == case_id && source.id == source_id)
            .ok_or_else(|| AppError::NotFound("data source".into()))
    }

    /// Direct O(1) case-scoped lookup of one indexed file record under a deletion lease.
    pub fn get_file(&self, case_id: &str, file_id: &str) -> AppResult<FileRecord> {
        let _lease = self.index_read_lease(case_id, None)?;
        self.get_case(case_id)?;
        self.state
            .analytics
            .get_file(case_id, file_id)?
            .filter(|file| file.case_id == case_id && file.id == file_id)
            .ok_or_else(|| AppError::NotFound("file".into()))
    }

    /// Direct O(1) case-scoped lookup of one indexed artifact record under a deletion lease.
    pub fn get_artifact(&self, case_id: &str, artifact_id: &str) -> AppResult<ArtifactRecord> {
        let _lease = self.index_read_lease(case_id, None)?;
        self.get_case(case_id)?;
        self.state
            .analytics
            .get_artifact(case_id, artifact_id)?
            .filter(|artifact| artifact.case_id == case_id && artifact.id == artifact_id)
            .ok_or_else(|| AppError::NotFound("artifact".into()))
    }

    /// Latest per-version child status across all plans, without diagnostic payloads.
    pub fn technique_coverage(&self, case_id: &str) -> AppResult<Vec<JobRecord>> {
        self.get_case(case_id)?;
        self.state.control.technique_coverage(case_id)
    }

    pub fn list_jobs(&self, case_id: &str) -> AppResult<Vec<JobRecord>> {
        self.get_case(case_id)?;
        self.state.control.list_jobs(case_id)
    }

    /// Same oldest-first control-store projections and bounds as the progress
    /// endpoint. No analysis plans, original evidence or worker calls required.
    pub fn analysis_progress(
        &self,
        case_id: &str,
        source_id: Option<&str>,
    ) -> AppResult<NativeProgress> {
        const LIMIT: usize = 5_000;
        self.get_case(case_id)?;
        let control = &self.state.control;
        if let Some(id) = source_id {
            control
                .get_source(case_id, id)?
                .ok_or_else(|| AppError::NotFound("data source".into()))?;
        }
        let jobs = control.list_progress_jobs(case_id, source_id, LIMIT)?;
        let runs = control.list_case_module_runs(case_id, source_id, LIMIT)?;
        Ok(NativeProgress {
            at_limit: jobs.len() == LIMIT || runs.len() == LIMIT,
            jobs,
            runs,
        })
    }

    /// Index pages are not metadata reads: a pending case/source deletion
    /// must reject them and a scoped lease must prevent cleanup while DuckDB
    /// materializes the page, just as for hierarchy and evidence-byte reads.
    fn index_read_lease(
        &self,
        case_id: &str,
        source_id: Option<&str>,
    ) -> AppResult<crate::deletion::WorkLease> {
        if self.state.deletion.pending(case_id, source_id)? {
            return Err(AppError::Conflict(
                "deletion cleanup remains pending; retry the same DELETE after resolving the cause"
                    .into(),
            ));
        }
        self.state.deletion.activity.track(case_id, source_id)
    }

    /// Uses exactly the existing analytical query planner: hard page-size
    /// bounds, snapshot watermarks, filter validation, and opaque cursors.
    pub fn run_cypher_query(
        &self,
        case_id: &str,
        data_source_id: Option<&str>,
        query: &str,
    ) -> AppResult<crate::cypher::CypherQueryResult> {
        let _lease = self.index_read_lease(case_id, data_source_id)?;
        self.get_case(case_id)?;
        self.state
            .analytics
            .run_cypher_query(case_id, data_source_id, query)
    }

    pub fn compare_sources(
        &self,
        case_id: &str,
        query: &crate::compare::SourceComparisonQuery,
    ) -> AppResult<crate::compare::SourceComparisonResult> {
        let _lease = self.index_read_lease(case_id, None)?;
        self.get_case(case_id)?;
        self.state.analytics.compare_sources(case_id, query)
    }

    pub fn list_files(&self, case_id: &str, query: FileQuery) -> AppResult<Page<FileRecord>> {
        let _lease = self.index_read_lease(case_id, query.data_source_id.as_deref())?;
        self.get_case(case_id)?;
        self.state.analytics.list_files(case_id, &query)
    }

    /// Resolve an indexed artifact link, never a path supplied by a parser.
    pub fn artifact_source_file(
        &self,
        case: &str,
        source: &str,
        id: &str,
    ) -> AppResult<FileRecord> {
        let _lease = self.index_read_lease(case, Some(source))?;
        self.get_case(case)?;
        let row = self
            .state
            .analytics
            .get_artifact(case, id)?
            .filter(|r| r.case_id == case && r.data_source_id == source && r.id == id)
            .ok_or_else(|| AppError::NotFound("artifact".into()))?;
        let file_id = row
            .file_id
            .ok_or_else(|| AppError::NotFound("linked file".into()))?;
        self.state
            .analytics
            .get_file(case, &file_id)?
            .filter(|f| {
                f.id == file_id
                    && f.case_id == case
                    && f.data_source_id == source
                    && f.kind == "file"
            })
            .ok_or_else(|| AppError::NotFound("linked file".into()))
    }

    /// Resolve the file *mentioned* inside an artifact (e.g. a path referenced
    /// by an `$MFT` record, Linux `recently-used.xbel`, `.lnk`, or Prefetch
    /// entry) against indexed files in the same data source.
    pub fn artifact_mentioned_file(
        &self,
        case: &str,
        source: &str,
        id: &str,
    ) -> AppResult<FileRecord> {
        let _lease = self.index_read_lease(case, Some(source))?;
        self.get_case(case)?;
        let row = self
            .state
            .analytics
            .get_artifact(case, id)?
            .filter(|r| r.case_id == case && r.data_source_id == source && r.id == id)
            .ok_or_else(|| AppError::NotFound("artifact".into()))?;

        let candidates = extract_mentioned_paths(&row);
        if candidates.is_empty() {
            return Err(AppError::NotFound("mentioned file path on artifact".into()));
        }

        let mut best: Option<(i32, FileRecord)> = None;
        let mut searched_basenames = std::collections::HashSet::new();
        for cand in &candidates {
            let norm = normalize_mentioned_path(cand);
            if norm.is_empty() {
                continue;
            }
            let Some(basename) = norm.rsplit('/').next().filter(|b| !b.is_empty()) else {
                continue;
            };
            let base_lower = basename.to_ascii_lowercase();
            if !searched_basenames.insert(base_lower.clone()) {
                continue;
            }
            let page = self.state.analytics.list_files(
                case,
                &FileQuery {
                    data_source_id: Some(source.to_owned()),
                    search: Some(basename.to_owned()),
                    limit: Some(100),
                    ..FileQuery::default()
                },
            )?;
            for file in page.items {
                if file.kind != "file" {
                    continue;
                }
                let f_norm = normalize_mentioned_path(&file.path);
                let f_name_lower = file.name.to_ascii_lowercase();
                let mut score = if f_norm == norm {
                    1000i32
                } else if f_norm.ends_with(&format!("/{norm}"))
                    || norm.ends_with(&format!("/{f_norm}"))
                {
                    let segs = norm.matches('/').count().min(f_norm.matches('/').count()) as i32;
                    500 + segs * 20
                } else if f_name_lower == base_lower {
                    150
                } else {
                    continue;
                };
                if row.file_id.as_deref() == Some(file.id.as_str()) {
                    score -= 2000;
                }
                if file.allocation == "allocated" {
                    score += 10;
                }
                if best.as_ref().is_none_or(|(s, _)| score > *s) {
                    best = Some((score, file));
                }
            }
        }

        // Only return a match that actually beat the artifact's own container file
        // (e.g., never jump to `$MFT` when the user asked to go to `flag.zip`).
        best.filter(|(score, file)| *score > 0 || row.file_id.as_deref() != Some(file.id.as_str()))
            .map(|(_, file)| file)
            .ok_or_else(|| AppError::NotFound("mentioned file in this source".into()))
    }

    pub fn list_artifacts(
        &self,
        case_id: &str,
        query: ArtifactQuery,
    ) -> AppResult<Page<ArtifactRecord>> {
        let _lease = self.index_read_lease(case_id, query.data_source_id.as_deref())?;
        self.get_case(case_id)?;
        self.state.analytics.list_artifacts(case_id, &query)
    }

    /// Reveal one exact classified field from one current artifact. Source is
    /// mandatory so a stale UI selection or cross-source identifier can never
    /// widen the read. Associated credentials should normally use the scoped
    /// account API; this exact field path also covers orphan credentials.
    pub fn reveal_artifact_secret(
        &self,
        case_id: &str,
        source_id: &str,
        artifact_id: &str,
        field_path: &str,
    ) -> AppResult<ArtifactSecretReveal> {
        let _lease = self.index_read_lease(case_id, Some(source_id))?;
        self.get_case(case_id)?;
        self.state
            .control
            .get_source(case_id, source_id)?
            .filter(|source| source.case_id == case_id && source.id == source_id)
            .ok_or_else(|| AppError::NotFound("data source".into()))?;
        self.state
            .analytics
            .reveal_artifact_secret(case_id, source_id, artifact_id, field_path)?
            .ok_or_else(|| AppError::NotFound("artifact".into()))
    }

    /// Read only the index. Keep source validation and the analytical snapshot
    /// under the same deletion lease, even when the selected source is empty.
    pub fn navigation_presence(
        &self,
        case_id: &str,
        source_id: Option<&str>,
    ) -> AppResult<NavigationPresence> {
        let _lease = self.index_read_lease(case_id, source_id)?;
        self.get_case(case_id)?;
        let sources = match source_id {
            Some(id) => vec![
                self.state
                    .control
                    .get_source(case_id, id)?
                    .filter(|source| source.case_id == case_id && source.id == id)
                    .ok_or_else(|| AppError::NotFound("data source".into()))?,
            ],
            None => self.state.control.list_sources(case_id)?,
        };
        self.state
            .analytics
            .navigation_presence(case_id, source_id, &sources)
    }

    /// Page the persisted candidate index without opening any evidence bytes.
    pub fn registry_hive_candidates(
        &self,
        case_id: &str,
        source_id: Option<&str>,
        cursor: Option<&str>,
        limit: u16,
    ) -> AppResult<(
        Vec<crate::registry_catalog::RegistryHiveReference>,
        Option<String>,
    )> {
        let _lease = self.index_read_lease(case_id, source_id)?;
        self.get_case(case_id)?;
        if let Some(id) = source_id {
            self.state
                .control
                .get_source(case_id, id)?
                .filter(|source| source.case_id == case_id && source.id == id)
                .ok_or_else(|| AppError::NotFound("data source".into()))?;
        }
        let (rows, next) = self.state.analytics.registry_hive_candidate_page(
            case_id,
            source_id,
            cursor,
            usize::from(limit),
        )?;
        let items = rows
            .into_iter()
            .map(|row| crate::registry_catalog::reference_from_candidate(case_id, row))
            .collect::<AppResult<Vec<_>>>()?;
        Ok((items, next))
    }

    /// Resolve exactly the indexed file, not a name search or host pathname.
    pub fn registry_file(&self, locator: &HiveLocator) -> AppResult<FileRecord> {
        let (_lease, file) = self.registry_read_scope(locator)?;
        Ok(file)
    }

    /// Hold the source-scoped deletion activity lease across source and indexed
    /// file identity checks, evidence access, parser work, and response creation.
    /// A file ID cannot be used to read another case or a sibling source. The
    /// registry service still independently validates the locator and reparses
    /// pinned evidence on every request; an indexed row is not proof of a hive.
    fn registry_read_scope(&self, locator: &HiveLocator) -> AppResult<(WorkLease, FileRecord)> {
        for (field, value) in [
            ("caseId", locator.case_id.as_str()),
            ("dataSourceId", locator.data_source_id.as_str()),
            ("fileId", locator.file_id.as_str()),
        ] {
            if value.trim().is_empty()
                || value.len() > MAX_IDENTIFIER_BYTES
                || value.chars().any(char::is_control)
            {
                return Err(map_registry_error(RegistryError::InvalidRequest(field)));
            }
        }
        let lease = self.index_read_lease(&locator.case_id, Some(&locator.data_source_id))?;
        self.get_case(&locator.case_id)?;
        let source = self
            .state
            .control
            .get_source(&locator.case_id, &locator.data_source_id)?
            .ok_or_else(|| AppError::NotFound("data source".into()))?;
        if source.case_id != locator.case_id || source.id != locator.data_source_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let file = self
            .state
            .analytics
            .get_file(&locator.case_id, &locator.file_id)?
            .ok_or_else(|| AppError::NotFound("registry hive or key".into()))?;
        if file.case_id != locator.case_id
            || file.data_source_id != source.id
            || file.id != locator.file_id
            || file.kind != "file"
            || !matches!(file.allocation.as_str(), "allocated" | "derived")
        {
            return Err(AppError::NotFound("registry hive or key".into()));
        }
        Ok((lease, file))
    }

    /// Browse a case-owned, indexed registry hive without HTTP or a webview.
    /// Call synchronously on a desktop worker, never the GUI render thread.
    pub fn open_registry_hive(
        &self,
        locator: &HiveLocator,
        cancellation: &RegistryCancellationToken,
    ) -> AppResult<HiveOpenResponse> {
        let _lease = self.registry_read_scope(locator)?;
        self.state
            .registry()
            .open_hive(locator, cancellation)
            .map_err(map_registry_error)
    }

    /// A bounded, cursor-scoped page of child keys from the same parser as HTTP.
    pub fn registry_subkeys(
        &self,
        request: &KeyPageRequest,
        cancellation: &RegistryCancellationToken,
    ) -> AppResult<RegistryCursorPage<RegistryKeySummary>> {
        let _lease = self.registry_read_scope(&request.locator)?;
        self.state
            .registry()
            .list_subkeys(request, cancellation)
            .map_err(map_registry_error)
    }

    /// Inspect bounded, policy-redacted registry values at an exact key path.
    pub fn registry_values(
        &self,
        request: &ValuePageRequest,
        cancellation: &RegistryCancellationToken,
    ) -> AppResult<RegistryCursorPage<RegistryValue>> {
        let _lease = self.registry_read_scope(&request.locator)?;
        self.state
            .registry()
            .list_values(request, cancellation)
            .map_err(map_registry_error)
    }

    /// Search parser-backed keys/values with the service's authenticated cursor.
    pub fn registry_search(
        &self,
        request: &SearchRequest,
        cancellation: &RegistryCancellationToken,
    ) -> AppResult<RegistryCursorPage<RegistrySearchHit>> {
        let _lease = self.registry_read_scope(&request.locator)?;
        self.state
            .registry()
            .search(request, cancellation)
            .map_err(map_registry_error)
    }

    /// Exact declared/observed artifact types, scoped through the same shared
    /// command as HTTP. A deletion activity lease covers both the analytical
    /// count and the declaration projection. Run on a desktop worker, never
    /// the render thread; the watermark is advisory during concurrent ingest.
    pub fn artifact_facets(
        &self,
        case_id: &str,
        source_id: Option<&str>,
    ) -> AppResult<ArtifactFacetsResponse> {
        artifact_facets_command(&self.state, case_id, source_id)
    }

    /// Worker-only: hold a case-wide deletion lease across artifact lookup,
    /// local database staging, raster sanitization and staging cleanup. Expose
    /// only the same bounded PNG as the HTTP preview, never the original blob.
    pub fn favicon_png(&self, case_id: &str, artifact_id: &str) -> AppResult<Vec<u8>> {
        let _lease = self.index_read_lease(case_id, None)?;
        self.get_case(case_id)?;
        let preview = crate::favicon::render_favicon_preview_with_cache(
            self.state.analytics.clone(),
            self.state.control.clone(),
            self.state.image_content.clone(),
            &self.state.config.data_dir,
            case_id,
            artifact_id,
            self.state.config.max_technique_stage_bytes,
            Some(self.state.favicon_cache.as_ref()),
        )?;
        Ok(preview.png)
    }

    /// The same browser profile/category projection as the HTTP case tree,
    /// without constructing a router. Hold a case-scoped deletion lease across
    /// source metadata and both bounded analytical scans. The desktop filters
    /// the returned profiles by the selected source on its worker/UI boundary;
    /// this method never invents a profile from a missing source.
    pub fn web_artifact_tree(&self, case_id: &str) -> AppResult<WebArtifactTree> {
        let _lease = self.index_read_lease(case_id, None)?;
        self.get_case(case_id)?;
        let sources = self.state.control.list_sources(case_id)?;
        self.state.analytics.web_artifact_tree(case_id, &sources)
    }

    /// Keep a deletion activity lease across source validation and projection.
    /// The source list is case-owned; an ID from another case is never silently
    /// treated as a global search. A blank source selects the whole case, like
    /// the corresponding HTTP query parameter.
    fn account_read_scope(
        &self,
        case_id: &str,
        source_id: Option<&str>,
    ) -> AppResult<(WorkLease, Vec<DataSourceRecord>, Option<String>)> {
        let source_id = source_id.filter(|id| !id.trim().is_empty());
        let lease = self.index_read_lease(case_id, source_id)?;
        self.get_case(case_id)?;
        let sources = self.state.control.list_sources(case_id)?;
        if let Some(source_id) = source_id
            && !sources.iter().any(|source| source.id == source_id)
        {
            return Err(AppError::NotFound("data source".into()));
        }
        Ok((lease, sources, source_id.map(str::to_owned)))
    }

    /// Search existing, current account artifacts; no second account store or
    /// HTTP service is constructed. The typed cursor and integer fields remain
    /// lossless until the desktop renders them. Run on an OS worker thread.
    pub fn search_accounts(
        &self,
        case_id: &str,
        source_id: Option<&str>,
        query: AccountQuery,
    ) -> AppResult<CursorPage<AccountSummary>> {
        let (_lease, sources, source_id) = self.account_read_scope(case_id, source_id)?;
        validate_account_filter(&query.search, "search")?;
        for (field, value) in [
            ("realm_id", query.realm_id.as_deref()),
            ("host_id", query.host_id.as_deref()),
        ] {
            if let Some(value) = value {
                validate_account_filter(value, field)?;
            }
        }
        validate_account_cursor(query.cursor.as_ref())?;
        let query = query
            .normalized()
            .map_err(|error| AppError::BadRequest(error.to_string()))?;
        self.state.analytics.search_accounts(
            case_id,
            &sources,
            &AccountProjectionQuery {
                search: query.search,
                data_source_id: source_id,
                realm_id: query.realm_id,
                host_id: query.host_id,
                cursor: query.cursor.map(|cursor| cursor.expose().to_owned()),
                limit: query.limit,
            },
        )
    }

    /// Matches the HTTP detail endpoint: an absent account is `None`, while
    /// an absent case or source is an error. Source IDs are validated first.
    pub fn get_account(
        &self,
        case_id: &str,
        source_id: Option<&str>,
        account_id: &str,
    ) -> AppResult<Option<AccountDetails>> {
        let (_lease, sources, source_id) = self.account_read_scope(case_id, source_id)?;
        self.state
            .analytics
            .get_account(case_id, &sources, account_id, source_id.as_deref())
    }

    /// Like the HTTP child route, a missing account is NotFound (not an empty
    /// page). The independent, opaque child cursor is scoped to account/source.
    pub fn list_account_attributes(
        &self,
        case_id: &str,
        source_id: Option<&str>,
        query: AttributeQuery,
    ) -> AppResult<CursorPage<AccountAttribute>> {
        let (_lease, sources, source_id) = self.account_read_scope(case_id, source_id)?;
        validate_account_cursor(query.cursor.as_ref())?;
        self.state
            .analytics
            .list_account_attributes(
                case_id,
                &sources,
                &query.account_id,
                &AccountChildQuery {
                    data_source_id: source_id,
                    cursor: query.cursor.map(|cursor| cursor.expose().to_owned()),
                    limit: query.limit.clamp(1, MAX_PAGE_LIMIT),
                },
            )?
            .ok_or_else(|| AppError::NotFound("account".into()))
    }

    /// Associations keep their exact artifact, file, host and source
    /// provenance through the production read-only projection.
    pub fn list_account_associations(
        &self,
        case_id: &str,
        source_id: Option<&str>,
        query: AssociationQuery,
    ) -> AppResult<CursorPage<AssociatedObject>> {
        let (_lease, sources, source_id) = self.account_read_scope(case_id, source_id)?;
        validate_account_cursor(query.cursor.as_ref())?;
        self.state
            .analytics
            .list_account_associations(
                case_id,
                &sources,
                &query.account_id,
                &AccountAssociationQuery {
                    data_source_id: source_id,
                    kind: query.kind,
                    cursor: query.cursor.map(|cursor| cursor.expose().to_owned()),
                    limit: query.limit.clamp(1, MAX_PAGE_LIMIT),
                },
            )?
            .ok_or_else(|| AppError::NotFound("account".into()))
    }

    /// Credential values are available only through this explicit selected-
    /// account read. They never pass through account attributes or summaries.
    pub fn list_account_credentials(
        &self,
        case_id: &str,
        source_id: Option<&str>,
        query: CredentialQuery,
    ) -> AppResult<CursorPage<AccountCredentialSummary>> {
        let (_lease, sources, source_id) = self.account_read_scope(case_id, source_id)?;
        validate_account_cursor(query.cursor.as_ref())?;
        self.state
            .analytics
            .list_account_credentials(
                case_id,
                &sources,
                &query.account_id,
                &AccountCredentialQuery {
                    data_source_id: source_id,
                    cursor: query.cursor.map(|cursor| cursor.expose().to_owned()),
                    limit: query.limit.clamp(1, MAX_PAGE_LIMIT),
                },
            )?
            .ok_or_else(|| AppError::NotFound("account".into()))
    }

    /// Reveal one exact credential only after the caller has confirmed the
    /// action. The analytics projection revalidates case/source/account/current
    /// association before returning any secret-bearing fields.
    pub fn get_account_credential(
        &self,
        case_id: &str,
        source_id: Option<&str>,
        account_id: &str,
        credential_id: &str,
    ) -> AppResult<Option<AccountCredential>> {
        let (_lease, sources, source_id) = self.account_read_scope(case_id, source_id)?;
        self.state.analytics.get_account_credential(
            case_id,
            &sources,
            account_id,
            credential_id,
            source_id.as_deref(),
        )
    }

    /// Fetch a bounded root page using the same case/source-scoped hierarchy
    /// planner as HTTP. Pending deletion and activity leases are enforced by
    /// the transport-neutral hierarchy command.
    pub fn source_file_roots(
        &self,
        case_id: &str,
        source_id: &str,
        query: FileHierarchyQuery,
    ) -> AppResult<Page<FileRecord>> {
        hierarchy::source_file_roots(&self.state, case_id, source_id, query)
    }

    /// A TSK slack row is forensic evidence, not a filesystem child to recreate.
    pub fn is_image_slack(&self, entry: &FileRecord) -> AppResult<bool> {
        if !entry
            .id
            .starts_with(&format!("{}:tsk:", entry.data_source_id))
            || !entry.name.ends_with("-slack")
        {
            return Ok(false);
        }
        crate::image_content::is_slack_entry(
            &self.state.config.data_dir,
            &entry.case_id,
            &entry.data_source_id,
            &entry.id,
        )
    }

    pub fn file_children(
        &self,
        case_id: &str,
        source_id: &str,
        parent_id: &str,
        query: FileHierarchyQuery,
    ) -> AppResult<Page<FileRecord>> {
        hierarchy::file_children(&self.state, case_id, source_id, parent_id, query)
    }

    pub fn source_summary(
        &self,
        case_id: &str,
        source_id: &str,
        facet_limit: u16,
    ) -> AppResult<DataSourceSummarySnapshot> {
        hierarchy::source_summary(&self.state, case_id, source_id, facet_limit)
    }

    /// Read an indexed regular file through the same bounded, read-only,
    /// no-atime-aware evidence reader used by the HTTP content endpoint. The
    /// case-scoped pending check and lease match the HTTP content fence: file
    /// source lookup happens inside the leased reader, so even source deletion
    /// cannot race lookup or evidence materialization. Run on a desktop worker,
    /// never the render thread.
    pub fn read_file_range(
        &self,
        case_id: &str,
        file_id: &str,
        offset: u64,
        length: u64,
    ) -> AppResult<ContentSlice> {
        let _lease = self.index_read_lease(case_id, None)?;
        self.get_case(case_id)?;
        let outcome = read_content(
            self.state.analytics.clone(),
            self.state.control.clone(),
            self.state.image_content.clone(),
            &self.state.config.data_dir,
            case_id,
            file_id,
            ContentRequest {
                range: None,
                offset: Some(offset),
                length: Some(length),
            },
            self.state.config.max_content_bytes,
            self.state.config.evidence_no_atime,
        )?;
        match outcome {
            ContentOutcome::Data(slice) => Ok(slice),
            ContentOutcome::Empty { mime_type } => Ok(ContentSlice {
                bytes: Vec::new(),
                total: 0,
                offset: 0,
                mime_type,
                partial: false,
            }),
            ContentOutcome::Unsatisfiable { .. } => Err(AppError::RangeNotSatisfiable(
                "requested range starts beyond the opened evidence file".into(),
            )),
        }
    }

    /// Browse local filesystem directories and supported disk images using the
    /// same bounded, symlink-excluding traversal as HTTP.
    pub fn browse_filesystem(path: Option<&str>, mode: Option<&str>) -> AppResult<BrowseResponse> {
        browse_local_filesystem(BrowseQuery {
            path: path.map(str::to_owned),
            mode: mode.map(str::to_owned),
        })
    }

    pub fn list_audit_events(
        &self,
        case_id: &str,
        limit: usize,
    ) -> AppResult<Vec<AuditEventRecord>> {
        list_audit_events_command(&self.state, case_id, limit)
    }

    pub fn list_technique_runs(
        &self,
        case_id: &str,
        source_id: &str,
    ) -> AppResult<Vec<ModuleRunRecord>> {
        list_technique_runs_command(&self.state, case_id, source_id)
    }

    pub fn analysis_progress_snapshot(
        &self,
        case_id: &str,
        source_id: Option<&str>,
    ) -> AppResult<AnalysisProgressSnapshot> {
        analysis_progress_snapshot_command(&self.state, case_id, source_id)
    }

    pub fn file_type_facets(
        &self,
        case_id: &str,
        source_id: Option<&str>,
        cursor: Option<&str>,
        limit: Option<u16>,
    ) -> AppResult<FileTypeFacetsResponse> {
        file_type_facets_command(&self.state, case_id, source_id, cursor, limit)
    }

    pub fn email_clients(
        &self,
        case_id: &str,
        source_id: Option<&str>,
    ) -> AppResult<EmailClientsResponse> {
        email_clients_command(&self.state, case_id, source_id)
    }

    pub fn list_events_after(
        &self,
        case_id: &str,
        after: u64,
        limit: usize,
    ) -> AppResult<Vec<CaseEvent>> {
        self.get_case(case_id)?;
        let events = self.state.events.backlog(case_id, after, limit)?;
        let mut visible = Vec::with_capacity(events.len());
        for event in events {
            if self.state.deletion.event_visible(case_id, &event)? {
                visible.push(event);
            }
        }
        Ok(visible)
    }

    pub fn recent_events(&self, case_id: &str, limit: usize) -> AppResult<Vec<CaseEvent>> {
        self.get_case(case_id)?;
        let events = self.state.events.recent(case_id, limit)?;
        let mut visible = Vec::with_capacity(events.len());
        for event in events {
            if self.state.deletion.event_visible(case_id, &event)? {
                visible.push(event);
            }
        }
        Ok(visible)
    }

    /// Open a pull-based bounded event stream with deletion visibility filtering.
    /// `capacity` is clamped to `1..=16_384`; excess events increment `dropped_count()`.
    pub fn open_event_stream(
        &self,
        case_id: Option<String>,
        capacity: usize,
    ) -> NativeEventStream {
        let cap = capacity.clamp(1, 16_384);
        let (tx, rx) = std::sync::mpsc::sync_channel(cap);
        let dropped = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let dropped_cb = dropped.clone();
        let subscription = self.subscribe_events(case_id, move |event| {
            if let Err(std::sync::mpsc::TrySendError::Full(_)) = tx.try_send(event) {
                dropped_cb.fetch_add(1, Ordering::Relaxed);
            }
        });
        NativeEventStream {
            rx: std::sync::Mutex::new(rx),
            subscription: Some(subscription),
            dropped_count: dropped,
        }
    }

    pub fn subscribe_events(
        &self,
        case_id: Option<String>,
        callback: impl Fn(crate::events::PublishedEvent) + Send + 'static,
    ) -> NativeEventSubscription {
        use tokio::sync::broadcast::error::RecvError;

        let mut receiver = self.state.events.subscribe();
        let deletion = self.state.deletion.clone();
        let runtime = self.runtime.clone();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let worker_stop = stop_flag.clone();
        let handle = std::thread::Builder::new()
            .name("martyrdom-event-subscription".into())
            .spawn(move || {
                loop {
                    if worker_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let next = runtime.block_on(async {
                        if *stop_rx.borrow() {
                            return None;
                        }
                        tokio::select! {
                            biased;
                            _ = stop_rx.changed() => None,
                            result = receiver.recv() => Some(result),
                        }
                    });
                    if worker_stop.load(Ordering::Acquire) {
                        break;
                    }
                    match next {
                        None => break,
                        Some(Ok(published)) => {
                            if let Some(filter) = case_id.as_deref()
                                && published.case_id != filter
                            {
                                continue;
                            }
                            if !deletion
                                .event_visible(&published.case_id, &published.event)
                                .unwrap_or(false)
                            {
                                continue;
                            }
                            if worker_stop.load(Ordering::Acquire) {
                                break;
                            }
                            callback(published);
                        }
                        Some(Err(RecvError::Lagged(_))) => continue,
                        Some(Err(RecvError::Closed)) => break,
                    }
                }
            })
            .expect("spawn Martyrdom event subscription forwarder");
        NativeEventSubscription {
            stop_flag,
            stop_tx,
            handle: Some(handle),
        }
    }

    /// Scan one bounded evidence window for live strings, preserving absolute
    /// u64 offsets and a case/file/query-bound cursor. Each page goes through
    /// the leased, case-scoped reader; it never searches or exports a whole
    /// file. Call on the desktop worker, not the render thread.
    pub fn read_strings_page(
        &self,
        case_id: &str,
        file_id: &str,
        query: StringsQuery,
        cursor: Option<&str>,
    ) -> AppResult<StringsPage> {
        strings::read_strings_page(case_id, file_id, query, cursor, |offset, length| {
            self.read_file_range(case_id, file_id, offset, length)
        })
    }
}

fn program_available(program: &str) -> bool {
    let path = std::path::Path::new(program);
    if path.is_absolute() || program.contains(std::path::MAIN_SEPARATOR) {
        return path.is_file();
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            if dir.join(format!("{program}.exe")).is_file() {
                return true;
            }
        }
        false
    })
}

fn validate_account_filter(value: &str, field: &str) -> AppResult<()> {
    if value.len() > MAX_SEARCH_BYTES || value.chars().any(char::is_control) {
        return Err(AppError::BadRequest(format!(
            "{field} is too long or contains control characters"
        )));
    }
    Ok(())
}

fn validate_account_cursor(cursor: Option<&OpaqueCursor>) -> AppResult<()> {
    if let Some(cursor) = cursor {
        OpaqueCursor::new(cursor.expose().to_owned())
            .map_err(|error| AppError::BadRequest(error.to_string()))?;
    }
    Ok(())
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalize_mentioned_path(raw: &str) -> String {
    let mut s = raw.trim().trim_matches('"').trim_matches('\'').to_owned();
    if let Some(rest) = s
        .strip_prefix("file://localhost/")
        .or_else(|| s.strip_prefix("file:///"))
        .or_else(|| s.strip_prefix("file://"))
    {
        s = percent_decode_utf8(rest);
    }
    s = s.replace('\\', "/");
    if let Some(rest) = s.strip_prefix("//?/") {
        s = rest.to_owned();
    }
    // Strip Windows drive prefix like `C:/`
    let b = s.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/' {
        s = s[3..].to_owned();
    }
    s.trim_matches('/').to_ascii_lowercase()
}

fn extract_mentioned_paths(row: &ArtifactRecord) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |val: &str| {
        let trimmed = val.trim();
        if !trimmed.is_empty() && trimmed.len() <= 4096 && !out.iter().any(|e| e == trimmed) {
            out.push(trimmed.to_owned());
        }
    };
    const PATH_KEYS: &[&str] = &[
        "path",
        "filePath",
        "file_path",
        "targetPath",
        "target_path",
        "localPath",
        "local_path",
        "fullPath",
        "full_path",
        "uri",
        "fileUri",
        "file_uri",
        "sourcePath",
        "source_path",
        "originalPath",
        "original_path",
        "executablePath",
        "executable_path",
        "target",
        "recentPath",
        "document",
        "fileName",
        "filename",
        "name",
    ];
    for container in [row.details.get("attributes"), Some(&row.details)]
        .into_iter()
        .flatten()
    {
        if let Some(obj) = container.as_object() {
            // Prefer reconstructed full path and Win32/POSIX names on NTFS $MFT records.
            if let Some(full) = obj.get("fullPath").and_then(|v| v.as_str()) {
                push(full);
            }
            if let Some(names) = obj.get("fileNames").and_then(|v| v.as_array()) {
                for pref_non_dos in [true, false] {
                    for entry in names {
                        let is_dos = entry
                            .get("namespace")
                            .and_then(|v| v.as_str())
                            .is_some_and(|ns| ns.eq_ignore_ascii_case("dos"));
                        if pref_non_dos && is_dos {
                            continue;
                        }
                        if let Some(fp) = entry.get("fullPath").and_then(|v| v.as_str()) {
                            push(fp);
                        }
                        if let Some(fnm) = entry.get("filename").and_then(|v| v.as_str()) {
                            push(fnm);
                        }
                    }
                }
            }
            for &key in PATH_KEYS {
                if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
                    push(s);
                }
            }
        }
    }
    if row.title.contains('/') || row.title.contains('\\') || row.title.starts_with("file://") {
        push(&row.title);
    }
    if row.value.contains('/') || row.value.contains('\\') || row.value.starts_with("file://") {
        push(&row.value);
    }
    if !matches!(row.artifact_type.as_str(), "fs.mft_record" | "fs.usn_record")
        && !row.source.is_empty()
    {
        push(&row.source);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ArtifactBatch, DataSourceRecord, FileBatch, JobRecord};
    use serde_json::Value;
    use std::time::{Duration, Instant};
    use tempfile::tempdir;

    #[test]
    fn native_case_lifecycle_is_isolated_and_transport_free() {
        let temp = tempdir().unwrap();
        let config = Config::for_data_dir(temp.path().join("state"));
        let core = NativeCore::bootstrap(config.clone()).unwrap();
        assert!(core.list_cases().unwrap().is_empty());
        assert!(!core.list_techniques().is_empty());
        assert!(
            NativeCore::bootstrap(config).is_err(),
            "a second owner must not open the same workspace"
        );
        assert!(matches!(
            core.list_sources("missing"),
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            core.list_jobs("missing"),
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            core.list_files("missing", FileQuery::default()),
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            core.list_artifacts("missing", ArtifactQuery::default()),
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            core.create_case(CreateCase {
                name: "  ".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            }),
            Err(AppError::BadRequest(_))
        ));
        assert!(core.list_cases().unwrap().is_empty());

        let record = core
            .create_case(CreateCase {
                name: "  Native test  ".into(),
                number: "  CASE-1 ".into(),
                examiner: "  Examiner ".into(),
                description: "Disposable".into(),
            })
            .unwrap();
        assert_eq!(record.name, "Native test");
        assert_eq!(record.number, "CASE-1");
        assert_eq!(record.examiner, "Examiner");
        assert_eq!(core.get_case(&record.id).unwrap().id, record.id);
        assert_eq!(core.list_cases().unwrap().len(), 1);
        assert!(core.list_sources(&record.id).unwrap().is_empty());
        assert!(core.list_jobs(&record.id).unwrap().is_empty());
        assert_eq!(
            core.list_files(&record.id, FileQuery::default())
                .unwrap()
                .total,
            0
        );
        assert_eq!(
            core.list_artifacts(&record.id, ArtifactQuery::default())
                .unwrap()
                .total,
            0
        );
        let audit = core.state.control.list_audit_events(&record.id, 5).unwrap();
        assert!(audit.iter().any(|event| event.action == "case.created"));
    }

    #[test]
    fn native_registry_browses_only_case_owned_indexed_hives_with_deletion_fences() {
        use martyrdom_registry_view::{DecimalU64, PageQuery as RegistryPageQuery, SearchScope};

        const HIVE: &[u8] =
            include_bytes!("../../../crates/martyrdom-registry-view/tests/fixtures/sanitized.regf");
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        std::fs::create_dir(&evidence).unwrap();
        std::fs::write(evidence.join("FIXTURE"), HIVE).unwrap();
        let core = NativeCore::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable registry".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap();
        let other_case = core
            .create_case(CreateCase {
                name: "Unrelated case".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap();
        let source = |id: &str| DataSourceRecord {
            id: id.into(),
            case_id: case.id.clone(),
            name: id.into(),
            path: evidence.display().to_string(),
            canonical_path: evidence.display().to_string(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 1,
            artifact_count: 0,
            technique_ids: vec![],
            error: None,
            created_at: case.created_at.clone(),
            updated_at: case.updated_at.clone(),
        };
        core.state
            .control
            .create_source(&source("hive-source"))
            .unwrap();
        core.state
            .control
            .create_source(&source("other-source"))
            .unwrap();
        assert!(
            core.export_destination(&evidence.join("copy.json"))
                .is_err()
        );
        assert!(
            core.export_destination(std::path::Path::new("relative.json"))
                .is_err()
        );
        assert_eq!(
            core.export_destination(&temp.path().join("export.json"))
                .unwrap(),
            temp.path().canonicalize().unwrap().join("export.json")
        );
        #[cfg(unix)]
        {
            let alias = temp.path().join("alias");
            std::os::unix::fs::symlink(&evidence, &alias).unwrap();
            assert!(core.export_destination(&alias.join("copy.json")).is_err());
        }
        core.state
            .analytics
            .append_file_batch(&FileBatch {
                case_id: case.id.clone(),
                source_id: "hive-source".into(),
                batch_sequence: 1,
                rows: vec![FileRecord {
                    id: "hive-file".into(),
                    case_id: case.id.clone(),
                    data_source_id: "hive-source".into(),
                    parent_id: None,
                    name: "FIXTURE".into(),
                    path: "FIXTURE".into(),
                    extension: String::new(),
                    mime_type: "application/octet-stream".into(),
                    acquisition_mime_type: "application/octet-stream".into(),
                    detected_mime_type: None,
                    detected_mime_confidence: None,
                    detected_mime_parser: None,
                    detected_mime_version: None,
                    size: Some(HIVE.len() as u64),
                    modified_at: None,
                    created_at: None,
                    accessed_at: None,
                    hash: None,
                    kind: "file".into(),
                    allocation: "allocated".into(),
                    artifact_count: 0,
                    tags: vec![],
                    owner: None,
                    permissions: None,
                    preview_text: None,
                    content_path: None,
                    derivation_depth: 0,
                    content_sha256: None,
                    ancestry_hashes: vec![],
                }],
            })
            .unwrap();
        let locator = HiveLocator::new(&case.id, "hive-source", "hive-file");
        assert_eq!(core.registry_file(&locator).unwrap().id, "hive-file");
        assert!(
            core.registry_file(&HiveLocator::new(&case.id, "other-source", "hive-file"))
                .is_err()
        );
        // An arbitrary filename is not a catalog hint, but can still be opened directly.
        assert!(
            core.registry_hive_candidates(&case.id, Some("hive-source"), None, 25)
                .unwrap()
                .0
                .is_empty()
        );
        assert!(
            core.registry_hive_candidates(&case.id, Some("missing"), None, 25)
                .is_err()
        );
        let cancel = RegistryCancellationToken::new();
        let opened = core.open_registry_hive(&locator, &cancel).unwrap();
        assert_eq!(opened.root.path, "ROOT");
        assert_eq!(opened.root.subkey_count, DecimalU64(1));
        assert_eq!(opened.metadata.identity.locator, locator);
        assert_eq!(
            opened.metadata.identity.byte_length,
            DecimalU64(HIVE.len() as u64)
        );
        let root = core
            .registry_subkeys(
                &KeyPageRequest {
                    locator: locator.clone(),
                    parent_path: String::new(),
                    page: RegistryPageQuery::default(),
                },
                &cancel,
            )
            .unwrap();
        assert_eq!(root.items[0].path, "ROOT\\Software");
        let values = core
            .registry_values(
                &ValuePageRequest {
                    locator: locator.clone(),
                    key_path: "ROOT\\Software\\Fixture".into(),
                    page: RegistryPageQuery {
                        limit: 2,
                        ..Default::default()
                    },
                },
                &cancel,
            )
            .unwrap();
        assert_eq!(values.total, DecimalU64(6));
        assert_eq!(values.items.len(), 2);
        let next = core
            .registry_values(
                &ValuePageRequest {
                    locator: locator.clone(),
                    key_path: "ROOT\\Software\\Fixture".into(),
                    page: RegistryPageQuery {
                        cursor: values.next_cursor.clone(),
                        limit: 2,
                    },
                },
                &cancel,
            )
            .unwrap();
        assert_eq!(next.items.len(), 2);
        assert_ne!(values.items[0].name, next.items[0].name);
        let hits = core
            .registry_search(
                &SearchRequest {
                    locator: locator.clone(),
                    query: "Fixture".into(),
                    scope: SearchScope::Keys,
                    page: RegistryPageQuery::default(),
                },
                &cancel,
            )
            .unwrap();
        assert!(
            hits.items
                .iter()
                .any(|hit| hit.key.path == "ROOT\\Software\\Fixture")
        );
        assert!(matches!(
            core.open_registry_hive(
                &HiveLocator::new("missing", "hive-source", "hive-file"),
                &cancel
            ),
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            core.open_registry_hive(
                &HiveLocator::new(&other_case.id, "hive-source", "hive-file"),
                &cancel
            ),
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            core.open_registry_hive(
                &HiveLocator::new(&case.id, "other-source", "hive-file"),
                &cancel
            ),
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            core.open_registry_hive(
                &HiveLocator::new(&case.id, "hive-source", "missing"),
                &cancel
            ),
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            core.open_registry_hive(&HiveLocator::new(&case.id, "", "hive-file"), &cancel),
            Err(AppError::BadRequest(_))
        ));
        let cancelled = RegistryCancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            core.open_registry_hive(&locator, &cancelled),
            Err(AppError::Unavailable(_))
        ));
        let lease = core.registry_read_scope(&locator).unwrap();
        for scope in [
            DeleteScope::case(case.id.clone()),
            DeleteScope::source(case.id.clone(), "hive-source".into()),
        ] {
            assert!(matches!(
                core.state.deletion.activity.reserve(&scope),
                Err(AppError::Conflict(_))
            ));
        }
        drop(lease);
        let db = rusqlite::Connection::open(&core.state.config.control_db).unwrap();
        db.execute(
            "INSERT INTO deletion_intents VALUES('registry-pending',?,?, 'intent')",
            rusqlite::params![&case.id, "hive-source"],
        )
        .unwrap();
        assert!(matches!(
            core.open_registry_hive(&locator, &cancel),
            Err(AppError::Conflict(_))
        ));
        assert!(matches!(
            core.registry_file(&locator),
            Err(AppError::Conflict(_))
        ));
        assert!(matches!(
            core.registry_hive_candidates(&case.id, Some("hive-source"), None, 25),
            Err(AppError::Conflict(_))
        ));
        db.execute(
            "DELETE FROM deletion_intents WHERE id='registry-pending'",
            [],
        )
        .unwrap();
        assert_eq!(std::fs::read(evidence.join("FIXTURE")).unwrap(), HIVE);
    }

    #[test]
    fn native_memory_dump_indexes_one_file_without_disk_parsing() {
        let temp = tempdir().unwrap();
        let dump = temp.path().join("fixture.E01");
        let bytes = b"synthetic non-disk fixture";
        std::fs::write(&dump, bytes).unwrap();
        std::fs::write(temp.path().join("fixture.E02"), b"not a companion").unwrap();
        let mut config = Config::for_data_dir(temp.path().join("state"));
        config.technique_bin_dir = Some(temp.path().join("no-workers"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Memory admission".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap();
        let input = || CreateDataSource {
            name: None,
            path: dump.display().to_string(),
            kind: "memory-dump".into(),
            technique_ids: None,
            bitlocker_unlock: None,
        };
        let mut invalid = input();
        invalid.technique_ids = Some(vec!["org.martyrdom.plaso".into()]);
        assert!(core.create_source(&case.id, invalid).is_err());
        assert!(
            core.create_memory_source(
                &case.id,
                input(),
                serde_json::json!({"volatilityPath":"/tmp/untrusted"})
            )
            .is_err()
        );
        assert!(core.list_sources(&case.id).unwrap().is_empty());
        let source = core
            .create_memory_source(
                &case.id,
                input(),
                serde_json::json!({"volatilityVersion":3}),
            )
            .unwrap();
        let mut ids = source.technique_ids;
        ids.sort();
        assert_eq!(
            ids,
            ["org.martyrdom.memory-overview", "org.martyrdom.volatility"]
        );
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let current = core.list_sources(&case.id).unwrap().pop().unwrap();
            if current.status == "ready" {
                assert_eq!(current.file_count, 1);
                break;
            }
            assert!(
                current.status != "failed" && Instant::now() < deadline,
                "{:?}",
                current.error
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let files = core.list_files(&case.id, FileQuery::default()).unwrap();
        assert_eq!(files.total, 1);
        assert_eq!(files.items[0].path, "fixture.E01");
        assert_eq!(files.items[0].size, Some(bytes.len() as u64));
        assert_eq!(std::fs::read(&dump).unwrap(), bytes);
        let verify = || core.verified_memory_path(&case.id, &source.id);
        assert_eq!(verify().unwrap(), dump.canonicalize().unwrap());
        let original = temp.path().join("original");
        std::fs::rename(&dump, &original).unwrap();
        std::fs::write(&dump, bytes).unwrap();
        assert!(
            verify().is_err(),
            "an equal-size replacement is not the original"
        );
        std::fs::remove_file(&dump).unwrap();
        std::fs::rename(&original, &dump).unwrap();
        std::fs::write(&dump, b"short").unwrap();
        assert!(verify().is_err(), "changed geometry must fail verification");
    }

    #[test]
    fn native_source_admission_uses_safe_shared_plan_and_runs_ingest() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        std::fs::create_dir(&evidence).unwrap();
        let original = b"disposable native source fixture\n";
        std::fs::write(evidence.join("sample.txt"), original).unwrap();
        let workspace = temp.path().join("state");
        let mut config = Config::for_data_dir(workspace.clone());
        config.max_content_bytes = 8;
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Source admission".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap();
        let source_input = |path: &std::path::Path, kind: &str| CreateDataSource {
            name: Some("Native fixture".into()),
            path: path.display().to_string(),
            kind: kind.into(),
            technique_ids: Some(vec![]),
            bitlocker_unlock: None,
        };
        assert!(matches!(
            core.create_source("missing", source_input(&evidence, "directory")),
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            core.create_source(&case.id, source_input(&workspace, "directory")),
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            core.create_source(&case.id, source_input(&evidence, "invalid-kind")),
            Err(AppError::BadRequest(_))
        ));
        assert!(core.list_sources(&case.id).unwrap().is_empty());
        let closed = core
            .create_case(CreateCase {
                name: "Closed fixture".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap();
        core.update_case(
            &closed.id,
            UpdateCase {
                updated_at: closed.updated_at,
                name: None,
                number: None,
                examiner: None,
                description: None,
                status: Some("closed".into()),
            },
        )
        .unwrap();
        assert!(matches!(
            core.create_source(&closed.id, source_input(&evidence, "directory")),
            Err(AppError::Conflict(_))
        ));
        let (tx, rx) = std::sync::mpsc::channel();
        core.on_parent_complete(move |case, job| tx.send((case, job)).unwrap());
        let admitted = core
            .create_source(&case.id, source_input(&evidence, "directory"))
            .unwrap();
        assert_eq!(admitted.name, "Native fixture");
        assert_eq!(
            admitted.canonical_path,
            evidence.canonicalize().unwrap().display().to_string()
        );
        assert_eq!(admitted.technique_ids, Vec::<String>::new());
        assert_eq!(core.list_sources(&case.id).unwrap().len(), 1);
        let jobs = core.list_jobs(&case.id).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].data_source_id, admitted.id);
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let source = core.list_sources(&case.id).unwrap().pop().unwrap();
            if source.status == "ready" {
                assert_eq!(
                    rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                    (case.id.clone(), jobs[0].id.clone())
                );
                // The indexed root directory itself is a file row.
                assert_eq!(source.file_count, 2);
                let files = core.list_files(&case.id, FileQuery::default()).unwrap();
                assert_eq!(files.total, 2);
                let sample = files
                    .items
                    .iter()
                    .find(|row| row.name == "sample.txt")
                    .unwrap();
                let pending_db = rusqlite::Connection::open(&core.state.config.control_db).unwrap();
                pending_db
                    .execute(
                        "INSERT INTO deletion_intents VALUES('content-pending',?,?, 'intent')",
                        rusqlite::params![&case.id, &admitted.id],
                    )
                    .unwrap();
                assert!(matches!(
                    core.read_file_range(&case.id, &sample.id, 0, 8),
                    Err(AppError::Conflict(_))
                ));
                assert!(matches!(
                    core.list_files(&case.id, FileQuery::default()),
                    Err(AppError::Conflict(_))
                ));
                assert!(matches!(
                    core.list_files(
                        &case.id,
                        FileQuery {
                            data_source_id: Some(admitted.id.clone()),
                            ..Default::default()
                        }
                    ),
                    Err(AppError::Conflict(_))
                ));
                assert!(matches!(
                    core.list_artifacts(
                        &case.id,
                        ArtifactQuery {
                            data_source_id: Some(admitted.id.clone()),
                            ..Default::default()
                        }
                    ),
                    Err(AppError::Conflict(_))
                ));
                pending_db
                    .execute(
                        "DELETE FROM deletion_intents WHERE id='content-pending'",
                        [],
                    )
                    .unwrap();
                let first = core
                    .read_file_range(&case.id, &sample.id, 0, u64::MAX)
                    .unwrap();
                assert_eq!(
                    &first.bytes[..],
                    &original[..8],
                    "coordinator max must cap native reads"
                );
                assert_eq!(first.total, original.len() as u64);
                assert_eq!(first.offset, 0);
                assert!(first.partial);
                let middle = core.read_file_range(&case.id, &sample.id, 2, 5).unwrap();
                assert_eq!(&middle.bytes[..], &original[2..7]);
                assert_eq!(middle.offset, 2);
                assert!(matches!(
                    core.read_file_range(&case.id, &sample.id, 0, 0),
                    Err(AppError::RangeNotSatisfiable(_))
                ));
                assert!(matches!(
                    core.read_file_range(&case.id, &sample.id, original.len() as u64, 1),
                    Err(AppError::RangeNotSatisfiable(_))
                ));
                assert!(matches!(
                    core.read_file_range("missing", &sample.id, 0, 1),
                    Err(AppError::NotFound(_))
                ));
                assert!(matches!(
                    core.read_file_range(&closed.id, &sample.id, 0, 1),
                    Err(AppError::NotFound(_))
                ));
                assert!(matches!(
                    core.read_file_range(&case.id, "missing", 0, 1),
                    Err(AppError::NotFound(_))
                ));
                let directory = files
                    .items
                    .iter()
                    .find(|row| row.kind == "directory")
                    .unwrap();
                assert!(matches!(
                    core.read_file_range(&case.id, &directory.id, 0, 1),
                    Err(AppError::BadRequest(_))
                ));
                #[cfg(unix)]
                {
                    use std::os::unix::fs::symlink;
                    let outside = temp.path().join("outside.txt");
                    std::fs::write(&outside, b"must never be read through a symlink").unwrap();
                    std::fs::remove_file(evidence.join("sample.txt")).unwrap();
                    symlink(&outside, evidence.join("sample.txt")).unwrap();
                    assert!(matches!(
                        core.read_file_range(&case.id, &sample.id, 0, 4),
                        Err(AppError::BadRequest(_))
                    ));
                    assert_eq!(
                        std::fs::read(&outside).unwrap(),
                        b"must never be read through a symlink"
                    );
                    std::fs::remove_file(evidence.join("sample.txt")).unwrap();
                    std::fs::write(evidence.join("sample.txt"), original).unwrap();
                }
                break;
            }
            assert_ne!(
                source.status, "failed",
                "unexpected ingest failure: {:?}",
                source.error
            );
            assert!(Instant::now() < deadline, "source ingest did not complete");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            std::fs::read(evidence.join("sample.txt")).unwrap(),
            original
        );
    }

    #[test]
    fn native_portable_case_roundtrip_rejects_tampering_and_excludes_host_paths() {
        let temp = tempdir().unwrap();
        let core = NativeCore::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Native portable".into(),
                number: "N-1".into(),
                examiner: "Examiner".into(),
                description: "Disposable synthetic fixture".into(),
            })
            .unwrap();
        let source = DataSourceRecord {
            id: "synthetic-portable-source".into(),
            case_id: case.id.clone(),
            name: "Synthetic".into(),
            path: "/HOST_SECRET/evidence".into(),
            canonical_path: "/HOST_SECRET/canonical".into(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 1,
            artifact_count: 1,
            technique_ids: vec![],
            error: None,
            created_at: case.created_at.clone(),
            updated_at: case.updated_at.clone(),
        };
        core.state.control.create_source(&source).unwrap();
        core.state
            .analytics
            .append_file_batch(&FileBatch {
                case_id: case.id.clone(),
                source_id: source.id.clone(),
                rows: vec![FileRecord {
                    id: "native-portable-file".into(),
                    case_id: case.id.clone(),
                    data_source_id: source.id.clone(),
                    parent_id: None,
                    name: "sample.txt".into(),
                    path: "sample.txt".into(),
                    extension: "txt".into(),
                    mime_type: "text/plain".into(),
                    acquisition_mime_type: "text/plain".into(),
                    detected_mime_type: None,
                    detected_mime_confidence: None,
                    detected_mime_parser: None,
                    detected_mime_version: None,
                    size: Some(123),
                    modified_at: None,
                    created_at: None,
                    accessed_at: None,
                    hash: None,
                    kind: "file".into(),
                    allocation: "allocated".into(),
                    artifact_count: 1,
                    tags: vec![],
                    owner: None,
                    permissions: None,
                    preview_text: Some("FILE_PREVIEW_SECRET_MUST_NOT_EXPORT".into()),
                    content_path: Some("/HOST_SECRET/derived".into()),
                    derivation_depth: 1,
                    content_sha256: None,
                    ancestry_hashes: vec![],
                }],
                batch_sequence: 1,
            })
            .unwrap();
        core.state
            .analytics
            .append_artifact_batch(&ArtifactBatch {
                case_id: case.id.clone(),
                source_id: source.id.clone(),
                rows: vec![ArtifactRecord {
                    id: "native-portable-artifact".into(),
                    case_id: case.id.clone(),
                    data_source_id: source.id.clone(),
                    file_id: Some("native-portable-file".into()),
                    artifact_type: "browser.history".into(),
                    title: "synthetic".into(),
                    value: "SENSITIVE_INDEXED_VALUE".into(),
                    source: "sample.txt".into(),
                    timestamp: None,
                    domain: None,
                    details: Value::Object(Default::default()),
                    parser_id: "synthetic".into(),
                    parser_version: "1".into(),
                    provenance: Value::Object(Default::default()),
                }],
                batch_sequence: 2,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();

        assert!(matches!(
            core.export_case("missing"),
            Err(AppError::NotFound(_))
        ));
        let bytes = core.export_case(&case.id).unwrap();
        let encoded = String::from_utf8(bytes.clone()).unwrap();
        assert!(!encoded.contains("/HOST_SECRET"));
        assert!(!encoded.contains("FILE_PREVIEW_SECRET_MUST_NOT_EXPORT"));
        assert!(encoded.contains("SENSITIVE_INDEXED_VALUE"));
        let original_audit = core.state.control.list_audit_events(&case.id, 5).unwrap();
        assert_eq!(original_audit[0].action, "case.exported");
        let before_import = core.list_cases().unwrap().len();
        assert!(matches!(
            core.import_case(&[]),
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            core.import_case(b"not-json"),
            Err(AppError::BadRequest(_))
        ));
        let mut tampered: Value = serde_json::from_slice(&bytes).unwrap();
        tampered["payload"]["case"]["name"] = Value::String("tampered".into());
        assert!(matches!(
            core.import_case(&serde_json::to_vec(&tampered).unwrap()),
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            core.import_case(&vec![b'x'; crate::portability::MAX_PACKAGE_BYTES + 1]),
            Err(AppError::PayloadTooLarge(_))
        ));
        assert_eq!(core.list_cases().unwrap().len(), before_import);
        let imported = core.import_case(&bytes).unwrap();
        assert_eq!(
            (
                imported.source_count,
                imported.file_count,
                imported.artifact_count
            ),
            (1, 1, 1)
        );
        assert_ne!(imported.case.id, case.id);
        assert_eq!(imported.case.name, "Native portable (imported)");
        assert_eq!(imported.warnings.len(), 2);
        let sources = core.list_sources(&imported.case.id).unwrap();
        assert_eq!(sources[0].status, "detached");
        assert!(sources[0].path.starts_with("portable://detached/"));
        assert_eq!(
            core.list_files(&imported.case.id, FileQuery::default())
                .unwrap()
                .total,
            1
        );
        assert_eq!(
            core.list_artifacts(&imported.case.id, ArtifactQuery::default())
                .unwrap()
                .total,
            1
        );
        let imported_file = core
            .list_files(&imported.case.id, FileQuery::default())
            .unwrap()
            .items
            .pop()
            .unwrap();
        assert!(matches!(
            core.read_file_range(&imported.case.id, &imported_file.id, 0, 1),
            Err(AppError::Conflict(message)) if message == "portable source has no original evidence bytes"
        ));
        let imported_audit = core
            .state
            .control
            .list_audit_events(&imported.case.id, 5)
            .unwrap();
        assert_eq!(imported_audit[0].action, "case.imported");
        // The activity lease blocks delete reservation throughout an export.
        let reservation = core
            .state
            .deletion
            .activity
            .reserve(&crate::deletion::DeleteScope::case(case.id.clone()))
            .unwrap();
        assert!(matches!(
            core.export_case(&case.id),
            Err(AppError::Conflict(_))
        ));
        drop(reservation);
        assert!(core.export_case(&case.id).is_ok());
    }

    #[test]
    fn native_queries_reuse_case_scoping_and_bounded_cursor_pages() {
        let temp = tempdir().unwrap();
        let core = NativeCore::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let make_case = |name: &str| {
            core.create_case(CreateCase {
                name: name.into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap()
        };
        let populated = make_case("Populated");
        let empty = make_case("Empty");
        let source_id = "synthetic-source";
        core.state
            .control
            .create_source(&DataSourceRecord {
                id: source_id.into(),
                case_id: populated.id.clone(),
                name: "Synthetic".into(),
                path: temp.path().join("evidence").display().to_string(),
                canonical_path: temp.path().join("evidence").display().to_string(),
                kind: "directory".into(),
                status: "ready".into(),
                file_count: 2,
                artifact_count: 2,
                technique_ids: vec![],
                error: None,
                created_at: populated.created_at.clone(),
                updated_at: populated.updated_at.clone(),
            })
            .unwrap();
        let file = |id: &str| FileRecord {
            id: id.into(),
            case_id: populated.id.clone(),
            data_source_id: source_id.into(),
            parent_id: None,
            name: id.into(),
            path: id.into(),
            extension: "txt".into(),
            mime_type: "text/plain".into(),
            acquisition_mime_type: "text/plain".into(),
            detected_mime_type: None,
            detected_mime_confidence: None,
            detected_mime_parser: None,
            detected_mime_version: None,
            size: Some(1),
            modified_at: None,
            created_at: None,
            accessed_at: None,
            hash: None,
            kind: "file".into(),
            allocation: "allocated".into(),
            artifact_count: 1,
            tags: vec![],
            owner: None,
            permissions: None,
            preview_text: None,
            content_path: None,
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: vec![],
        };
        core.state
            .analytics
            .append_file_batch(&FileBatch {
                case_id: populated.id.clone(),
                source_id: source_id.into(),
                batch_sequence: 1,
                rows: vec![file("a"), file("b")],
            })
            .unwrap();
        let artifact = |id: &str| ArtifactRecord {
            id: id.into(),
            case_id: populated.id.clone(),
            data_source_id: source_id.into(),
            file_id: Some("a".into()),
            artifact_type: "web.history".into(),
            title: id.into(),
            value: "synthetic".into(),
            source: "synthetic".into(),
            timestamp: None,
            domain: None,
            details: Value::Object(Default::default()),
            parser_id: "synthetic-test".into(),
            parser_version: "1".into(),
            provenance: Value::Object(Default::default()),
        };
        core.state
            .analytics
            .append_artifact_batch(&ArtifactBatch {
                case_id: populated.id.clone(),
                source_id: source_id.into(),
                batch_sequence: 2,
                module_run_id: None,
                technique_id: None,
                rows: vec![artifact("a1"), artifact("a2")],
            })
            .unwrap();
        core.state
            .control
            .create_job(&JobRecord {
                id: "synthetic-job".into(),
                case_id: populated.id.clone(),
                data_source_id: source_id.into(),
                technique_id: None,
                technique_version: None,
                parent_job_id: None,
                status: "complete".into(),
                phase: "done".into(),
                processed: 2,
                total: Some(2),
                warning_count: 0,
                message: String::new(),
                error: None,
                created_at: populated.created_at.clone(),
                started_at: None,
                completed_at: None,
                elapsed_ms: 0,
            })
            .unwrap();
        assert_eq!(core.list_sources(&populated.id).unwrap().len(), 1);
        assert_eq!(core.list_jobs(&populated.id).unwrap().len(), 1);
        let progress = core
            .analysis_progress(&populated.id, Some(source_id))
            .unwrap();
        assert_eq!(progress.jobs.len(), 1);
        assert_eq!(progress.jobs[0].id, "synthetic-job");
        assert_eq!(progress.jobs[0].processed, 2);
        assert!(progress.runs.is_empty() && !progress.at_limit);
        assert!(
            core.analysis_progress(&empty.id, None)
                .unwrap()
                .jobs
                .is_empty()
        );
        assert!(matches!(
            core.analysis_progress(&empty.id, Some(source_id)),
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            core.analysis_progress("missing", None),
            Err(AppError::NotFound(_))
        ));
        assert!(core.list_sources(&empty.id).unwrap().is_empty());
        assert!(core.list_jobs(&empty.id).unwrap().is_empty());

        let first = core
            .list_files(
                &populated.id,
                FileQuery {
                    limit: Some(1),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(first.items.len(), 1);
        assert_eq!(first.total, 2);
        let next = core
            .list_files(
                &populated.id,
                FileQuery {
                    limit: Some(1),
                    page: Some(2),
                    cursor: first.next_cursor,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(next.items.len(), 1);
        assert_ne!(first.items[0].id, next.items[0].id);
        let artifacts = core
            .list_artifacts(
                &populated.id,
                ArtifactQuery {
                    limit: Some(1),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(artifacts.items.len(), 1);
        assert_eq!(artifacts.total, 2);
        let second = core
            .list_artifacts(
                &populated.id,
                ArtifactQuery {
                    limit: Some(1),
                    page: Some(2),
                    cursor: artifacts.next_cursor,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_ne!(artifacts.items[0].id, second.items[0].id);
        let browser_tree = core.web_artifact_tree(&populated.id).unwrap();
        assert!(
            browser_tree
                .profiles
                .iter()
                .all(|profile| profile.data_source_id == source_id)
        );
        assert!(
            core.web_artifact_tree(&empty.id)
                .unwrap()
                .profiles
                .is_empty()
        );
        assert!(matches!(
            core.web_artifact_tree("missing"),
            Err(AppError::NotFound(_))
        ));
        assert_eq!(
            core.list_files(&empty.id, FileQuery::default())
                .unwrap()
                .total,
            0
        );
        assert_eq!(
            core.list_artifacts(&empty.id, ArtifactQuery::default())
                .unwrap()
                .total,
            0
        );
    }

    #[test]
    fn native_parity_methods_cover_health_audit_progress_facets_email_browse_and_events() {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        std::fs::create_dir_all(evidence.join("subdir")).unwrap();
        std::fs::write(evidence.join("notes.txt"), b"plain text").unwrap();
        std::fs::write(evidence.join("disk.dd"), vec![0u8; 512]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(evidence.join("subdir"), evidence.join("link-dir")).unwrap();

        let core = NativeCore::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();

        // health() and camelCase serialization of native structs
        let health = core.health();
        assert_eq!(health.status, "ok");
        assert_eq!(health.service, "martyrdom-api");
        assert_eq!(health.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(health.analytics, "duckdb");
        let caps = core.deletion_capabilities();
        assert_eq!(health.capabilities.delete_cases, caps.delete_cases);
        assert_eq!(
            health.capabilities.delete_data_sources,
            caps.delete_data_sources
        );
        let health_json = serde_json::to_value(&health).unwrap();
        assert_eq!(health_json["status"], "ok");
        assert_eq!(
            health_json["capabilities"]["deleteCases"],
            caps.delete_cases
        );
        let presence_json = serde_json::to_value(&NavigationPresence {
            files: true,
            file_types: vec![FileTypeGroup {
                label: "Images",
                filter: "image".into(),
                count: 2,
                types: vec![("image/png".into(), 2)],
            }],
            browser_tag: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(presence_json["fileTypes"][0]["label"], "Images");
        assert_eq!(presence_json["browserTag"], true);

        // browse_filesystem()
        let dir_listing =
            NativeCore::browse_filesystem(Some(&evidence.display().to_string()), Some("directory"))
                .unwrap();
        assert_eq!(
            dir_listing.entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            vec!["subdir"]
        );
        let image_listing = NativeCore::browse_filesystem(
            Some(&evidence.display().to_string()),
            Some("disk-image"),
        )
        .unwrap();
        assert_eq!(
            image_listing
                .entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["subdir", "disk.dd"]
        );
        assert!(matches!(
            NativeCore::browse_filesystem(Some(&evidence.display().to_string()), Some("bogus")),
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            NativeCore::browse_filesystem(
                Some(&evidence.join("notes.txt").display().to_string()),
                None
            ),
            Err(AppError::BadRequest(_))
        ));

        let case = core
            .create_case(CreateCase {
                name: "Parity case".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap();

        // list_audit_events()
        let audit = core.list_audit_events(&case.id, 10).unwrap();
        assert!(audit.iter().any(|event| event.action == "case.created"));
        assert!(matches!(
            core.list_audit_events("missing", 10),
            Err(AppError::NotFound(_))
        ));

        let source_id = "parity-source";
        let source = DataSourceRecord {
            id: source_id.into(),
            case_id: case.id.clone(),
            name: "Parity source".into(),
            path: evidence.display().to_string(),
            canonical_path: evidence.display().to_string(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 3,
            artifact_count: 0,
            technique_ids: vec!["org.martyrdom.test".into()],
            error: None,
            created_at: case.created_at.clone(),
            updated_at: case.updated_at.clone(),
        };
        let parent_job = JobRecord {
            id: "job-parent".into(),
            case_id: case.id.clone(),
            data_source_id: source_id.into(),
            technique_id: None,
            technique_version: None,
            parent_job_id: None,
            status: "complete".into(),
            phase: "complete".into(),
            processed: 3,
            total: Some(3),
            warning_count: 0,
            message: "Indexed".into(),
            error: None,
            created_at: case.created_at.clone(),
            started_at: Some(case.created_at.clone()),
            completed_at: Some(case.updated_at.clone()),
            elapsed_ms: 0,
        };
        let child_job = JobRecord {
            id: "job-child".into(),
            case_id: case.id.clone(),
            data_source_id: source_id.into(),
            technique_id: Some("org.martyrdom.test".into()),
            technique_version: Some("1.0.0".into()),
            parent_job_id: Some("job-parent".into()),
            status: "complete".into(),
            phase: "complete".into(),
            processed: 3,
            total: Some(3),
            warning_count: 0,
            message: "Finished".into(),
            error: None,
            created_at: case.created_at.clone(),
            started_at: Some(case.created_at.clone()),
            completed_at: Some(case.updated_at.clone()),
            elapsed_ms: 0,
        };
        let run = ModuleRunRecord {
            id: "run-1".into(),
            case_id: case.id.clone(),
            data_source_id: source_id.into(),
            job_id: "job-child".into(),
            technique_id: "org.martyrdom.test".into(),
            technique_version: "1.0.0".into(),
            status: "complete".into(),
            processed: 3,
            artifact_count: 0,
            warning_count: 0,
            message: "Done".into(),
            error: None,
            created_at: case.created_at.clone(),
            started_at: Some(case.created_at.clone()),
            completed_at: Some(case.updated_at.clone()),
            elapsed_ms: 0,
        };
        core.state
            .control
            .create_source_with_plan(&source, &parent_job, &[child_job], &[run])
            .unwrap();

        // list_technique_runs()
        let runs = core.list_technique_runs(&case.id, source_id).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].id, "run-1");
        assert!(matches!(
            core.list_technique_runs("missing", source_id),
            Err(AppError::NotFound(_))
        ));

        // analysis_progress_snapshot() and NativeProgress serialization
        let snapshot = core
            .analysis_progress_snapshot(&case.id, Some(source_id))
            .unwrap();
        assert_eq!(snapshot.schema_version, "1");
        assert_eq!(snapshot.display, "summary");
        assert_eq!(snapshot.aggregate.state, "complete");
        assert_eq!(snapshot.aggregate.counts.complete, "2");
        assert!(snapshot.items.iter().any(|item| item.id == "source:parity-source"));
        assert!(snapshot.items.iter().any(|item| item.id == "job:job-parent"));
        assert!(snapshot.items.iter().any(|item| item.id == "job:job-child"));
        assert!(snapshot.items.iter().any(|item| item.id == "run:run-1"));
        assert!(matches!(
            core.analysis_progress_snapshot(&case.id, Some("missing-source")),
            Err(AppError::NotFound(_))
        ));
        let native_progress = core.analysis_progress(&case.id, Some(source_id)).unwrap();
        let progress_json = serde_json::to_value(&native_progress).unwrap();
        assert_eq!(progress_json["atLimit"], false);

        // file_type_facets() with pagination and deletion fence
        let make_file = |id: &str, name: &str, detected: &str, size: u64| FileRecord {
            id: id.into(),
            case_id: case.id.clone(),
            data_source_id: source_id.into(),
            parent_id: None,
            name: name.into(),
            path: name.into(),
            extension: String::new(),
            mime_type: detected.into(),
            acquisition_mime_type: detected.into(),
            detected_mime_type: Some(detected.into()),
            detected_mime_confidence: Some(100),
            detected_mime_parser: Some("test".into()),
            detected_mime_version: Some("1".into()),
            size: Some(size),
            modified_at: None,
            created_at: None,
            accessed_at: None,
            hash: None,
            kind: "file".into(),
            allocation: "allocated".into(),
            artifact_count: 0,
            tags: vec![],
            owner: None,
            permissions: None,
            preview_text: None,
            content_path: None,
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: vec![],
        };
        core.state
            .analytics
            .append_file_batch(&FileBatch {
                case_id: case.id.clone(),
                source_id: source_id.into(),
                batch_sequence: 1,
                rows: vec![
                    make_file("f1", "a.png", "image/png", 100),
                    make_file("f2", "b.jpg", "image/jpeg", 200),
                    make_file("f3", "c.txt", "text/plain", 50),
                ],
            })
            .unwrap();
        let page1 = core
            .file_type_facets(&case.id, Some(source_id), None, Some(2))
            .unwrap();
        assert_eq!(page1.total_files, "3");
        // Families: image, text (2) + exact: image/jpeg, image/png, text/plain (3) = 5 items
        assert_eq!(page1.total_items, "5");
        assert_eq!(page1.items.len(), 2);
        assert_eq!(page1.items[0].id, "family:image");
        assert_eq!(page1.items[0].count, "2");
        assert_eq!(page1.items[1].id, "mime:image/jpeg");
        let page2 = core
            .file_type_facets(
                &case.id,
                Some(source_id),
                page1.next_cursor.as_deref(),
                Some(10),
            )
            .unwrap();
        assert_eq!(page2.items.len(), 3);
        assert_eq!(page2.items[0].id, "mime:image/png");
        assert_eq!(page2.items[1].id, "family:text");
        assert_eq!(page2.items[2].id, "mime:text/plain");
        assert!(page2.next_cursor.is_none());
        assert!(matches!(
            core.file_type_facets(&case.id, Some(source_id), Some("not-valid-cursor"), Some(10)),
            Err(AppError::BadRequest(_))
        ));

        // email_clients()
        let email = core.email_clients(&case.id, Some(source_id)).unwrap();
        assert!(email.clients.is_empty());
        assert!(matches!(
            core.email_clients(&case.id, Some("missing-source")),
            Err(AppError::NotFound(_))
        ));

        // Pending deletion fence blocks file_type_facets() and email_clients()
        let db = rusqlite::Connection::open(&core.state.config.control_db).unwrap();
        db.execute(
            "INSERT INTO deletion_intents VALUES('parity-pending', ?, ?, 'intent')",
            rusqlite::params![&case.id, source_id],
        )
        .unwrap();
        assert!(matches!(
            core.file_type_facets(&case.id, Some(source_id), None, None),
            Err(AppError::Conflict(_))
        ));
        assert!(matches!(
            core.email_clients(&case.id, Some(source_id)),
            Err(AppError::Conflict(_))
        ));
        db.execute(
            "DELETE FROM deletion_intents WHERE id='parity-pending'",
            [],
        )
        .unwrap();

        // list_events_after() and recent_events()
        let ev1 = core
            .state
            .events
            .publish(&case.id, "case.notice", &json!({"n": 1}))
            .unwrap();
        let ev2 = core
            .state
            .events
            .publish(&case.id, "case.notice", &json!({"n": 2}))
            .unwrap();
        let after = core.list_events_after(&case.id, ev1.sequence, 10).unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].sequence, ev2.sequence);
        let recent = core.recent_events(&case.id, 2).unwrap();
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].sequence, ev1.sequence);
        assert_eq!(recent[1].sequence, ev2.sequence);
        assert!(matches!(
            core.list_events_after("missing", 0, 10),
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            core.recent_events("missing", 10),
            Err(AppError::NotFound(_))
        ));
    }

    #[test]
    fn native_subscribe_events_filters_and_guarantees_quiet_teardown() {
        use std::sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
            mpsc,
        };

        let temp = tempdir().unwrap();
        let core = NativeCore::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
        let case_a = core
            .create_case(CreateCase {
                name: "Case A".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap();
        let case_b = core
            .create_case(CreateCase {
                name: "Case B".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap();

        // Case-filtered vs all-cases subscription
        let (a_tx, a_rx) = mpsc::channel();
        let (all_tx, all_rx) = mpsc::channel();
        let sub_a = core.subscribe_events(Some(case_a.id.clone()), move |ev| {
            let _ = a_tx.send((ev.case_id, ev.event.sequence));
        });
        let sub_all = core.subscribe_events(None, move |ev| {
            let _ = all_tx.send((ev.case_id, ev.event.sequence));
        });

        let ev_b = core
            .state
            .events
            .publish(&case_b.id, "case.notice", &json!({"which": "b"}))
            .unwrap();
        let ev_a = core
            .state
            .events
            .publish(&case_a.id, "case.notice", &json!({"which": "a"}))
            .unwrap();

        assert_eq!(
            a_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            (case_a.id.clone(), ev_a.sequence)
        );
        assert_eq!(
            all_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            (case_b.id.clone(), ev_b.sequence)
        );
        assert_eq!(
            all_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            (case_a.id.clone(), ev_a.sequence)
        );
        sub_a.unsubscribe();
        sub_all.unsubscribe();

        // Guaranteed quiet teardown: unsubscribe() waits for an in-flight callback
        // and no callback can fire after unsubscribe() returns.
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Arc::new(Mutex::new(Some(release_rx)));
        let callback_count = Arc::new(AtomicUsize::new(0));
        let count_clone = callback_count.clone();
        let sub = core.subscribe_events(Some(case_a.id.clone()), move |_| {
            let n = count_clone.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                let _ = entered_tx.send(());
                if let Some(rx) = release_rx.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
            }
        });
        core.state
            .events
            .publish(&case_a.id, "case.notice", &json!({"phase": "in-flight"}))
            .unwrap();
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        // Queue a second event while callback #0 is blocked, then call unsubscribe()
        // from another thread and verify it waits until callback #0 finishes.
        core.state
            .events
            .publish(&case_a.id, "case.notice", &json!({"phase": "queued"}))
            .unwrap();
        let (unsub_done_tx, unsub_done_rx) = mpsc::channel();
        let unsub_thread = std::thread::spawn(move || {
            sub.unsubscribe();
            let _ = unsub_done_tx.send(());
        });
        // While callback #0 is still running, unsubscribe() must not have returned.
        assert!(
            unsub_done_rx
                .recv_timeout(Duration::from_millis(50))
                .is_err()
        );
        release_tx.send(()).unwrap();
        unsub_done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        unsub_thread.join().unwrap();
        assert_eq!(callback_count.load(Ordering::SeqCst), 1);

        // Publishing further events after unsubscribe() must never invoke the callback.
        for i in 0..5 {
            core.state
                .events
                .publish(&case_a.id, "case.notice", &json!({"after": i}))
                .unwrap();
        }
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(callback_count.load(Ordering::SeqCst), 1);

        // Self-unsubscribe from inside the callback thread must NOT deadlock.
        let slot: Arc<Mutex<Option<NativeEventSubscription>>> = Arc::new(Mutex::new(None));
        let slot_for_cb = slot.clone();
        let (self_done_tx, self_done_rx) = mpsc::channel();
        let self_calls = Arc::new(AtomicUsize::new(0));
        let self_calls_cb = self_calls.clone();
        let sub_self = core.subscribe_events(Some(case_a.id.clone()), move |_| {
            self_calls_cb.fetch_add(1, Ordering::SeqCst);
            if let Some(sub) = slot_for_cb.lock().unwrap().take() {
                sub.unsubscribe();
            }
            let _ = self_done_tx.send(());
        });
        *slot.lock().unwrap() = Some(sub_self);
        core.state
            .events
            .publish(&case_a.id, "case.notice", &json!({"self": 1}))
            .unwrap();
        self_done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        core.state
            .events
            .publish(&case_a.id, "case.notice", &json!({"self": 2}))
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(self_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn failed_multipart_source_can_be_deleted_even_without_workspace_or_with_stale_jobs() {
        let temp = tempfile::tempdir().unwrap();
        let evidence_dir = temp.path().join("evidence");
        std::fs::create_dir_all(&evidence_dir).unwrap();
        let seg1 = evidence_dir.join("broken.E01");
        let seg2 = evidence_dir.join("broken.E02");
        std::fs::write(&seg1, b"not-a-valid-ewf-segment-1").unwrap();
        std::fs::write(&seg2, b"not-a-valid-ewf-segment-2").unwrap();

        let core = NativeCore::bootstrap(Config::for_data_dir(temp.path().join("data"))).unwrap();
        assert!(core.deletion_capabilities().delete_data_sources);
        let case = core
            .create_case(CreateCase {
                name: "Failed Multipart Case".into(),
                number: "CASE-FAIL-1".into(),
                examiner: "tester".into(),
                description: String::new(),
            })
            .unwrap();
        let source = core
            .create_source(
                &case.id,
                CreateDataSource {
                    name: Some("broken.E01".into()),
                    path: seg1.display().to_string(),
                    kind: "disk-image".into(),
                    technique_ids: Some(Vec::new()),
                    bitlocker_unlock: None,
                },
            )
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(15);
        let mut status = source.status.clone();
        while status != "failed" && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
            status = core
                .list_sources(&case.id)
                .unwrap()
                .into_iter()
                .find(|s| s.id == source.id)
                .unwrap()
                .status;
        }
        assert_eq!(status, "failed", "invalid multipart E01 should fail ingest");

        let stale_job = JobRecord {
            id: ulid::Ulid::new().to_string(),
            case_id: case.id.clone(),
            data_source_id: source.id.clone(),
            technique_id: Some("org.martyrdom.test.stale".into()),
            technique_version: Some("1.0.0".into()),
            parent_job_id: None,
            status: "queued".into(),
            phase: "queued".into(),
            processed: 0,
            total: None,
            warning_count: 0,
            message: "stale".into(),
            error: None,
            created_at: crate::control::now(),
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        };
        core.state.control.create_job(&stale_job).unwrap();

        core.delete_source(&case.id, &source.id).unwrap();
        assert!(core.list_sources(&case.id).unwrap().is_empty());
        assert!(seg1.is_file(), "original evidence segment 1 must remain intact");
        assert!(seg2.is_file(), "original evidence segment 2 must remain intact");
    }

    fn write_mock_resume_technique(
        catalog_dir: &std::path::Path,
        dir_name: &str,
        tech_id: &str,
        log_path: &std::path::Path,
        sleep_ms: u64,
    ) {
        let dir = catalog_dir.join(dir_name);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("worker.py");
        let log_str = log_path.to_string_lossy().replace('\\', "/");
        let py = format!(
            r#"#!/usr/bin/env python3
import json, sys, time

log_path = {log_str:?}
sleep_s = {sleep_ms} / 1000.0
for line in sys.stdin:
    frame = json.loads(line)
    t = frame.get("type")
    if t == "start":
        print(json.dumps({{"type": "ready", "plugin_version": "1.0.0"}}), flush=True)
    elif t == "input":
        if sleep_s > 0:
            time.sleep(sleep_s)
        obj_id = frame["object_id"]
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(obj_id + "\n")
        print(json.dumps({{
            "type": "artifact",
            "input_id": frame["input_id"],
            "artifact": {{
                "type": "test.resume_item",
                "category": "file",
                "sensitivity": "standard",
                "title": f"Item {{obj_id}}",
                "summary": f"Parsed {{obj_id}}",
                "attributes": {{"object_id": obj_id}},
                "provenance": {{}}
            }}
        }}), flush=True)
        print(json.dumps({{"type": "complete", "input_id": frame["input_id"]}}), flush=True)
    elif t == "finish":
        break
"#,
        );
        std::fs::write(&script, py).unwrap();
        let manifest = json!({
            "protocol": "martyrdom.plugin/v1",
            "id": tech_id,
            "name": format!("Mock {dir_name}"),
            "version": "1.0.0",
            "license": "GPL-3.0-only",
            "executable": ["python3", script.to_string_lossy()],
            "mode": "file",
            "selectors": [{"extension": "txt"}],
            "outputs": ["test.resume_item"],
            "network": false,
            "limits": {"memoryMb": 64, "timeoutSeconds": 60, "maxOutputMb": 16}
        });
        std::fs::write(
            dir.join("technique.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn resumes_mid_run_analysis_preserving_timing_and_checkpoints() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("state");
        let evidence_dir = temp.path().join("evidence");
        let catalog_dir = temp.path().join("catalog");
        std::fs::create_dir_all(&evidence_dir).unwrap();
        std::fs::create_dir_all(&catalog_dir).unwrap();

        let log_done = temp.path().join("done.log");
        let log_resume = temp.path().join("resume.log");
        write_mock_resume_technique(
            &catalog_dir,
            "tech-done",
            "org.martyrdom.test.done",
            &log_done,
            0,
        );
        write_mock_resume_technique(
            &catalog_dir,
            "tech-resume",
            "org.martyrdom.test.resume",
            &log_resume,
            10,
        );

        let mut file_records = Vec::new();
        for idx in 1..=5 {
            let name = format!("doc{idx}.txt");
            let path = evidence_dir.join(&name);
            let body = format!("evidence file {idx}\n");
            std::fs::write(&path, &body).unwrap();
            file_records.push(FileRecord {
                id: format!("file-{idx}"),
                case_id: "case-resume".into(),
                data_source_id: "src-resume".into(),
                parent_id: None,
                name: name.clone(),
                path: name,
                extension: "txt".into(),
                mime_type: "text/plain".into(),
                acquisition_mime_type: "text/plain".into(),
                detected_mime_type: None,
                detected_mime_confidence: None,
                detected_mime_parser: None,
                detected_mime_version: None,
                size: Some(body.len() as u64),
                modified_at: None,
                created_at: None,
                accessed_at: None,
                hash: None,
                kind: "file".into(),
                allocation: "allocated".into(),
                artifact_count: 0,
                tags: Vec::new(),
                owner: None,
                permissions: None,
                preview_text: None,
                content_path: None,
                derivation_depth: 0,
                content_sha256: None,
                ancestry_hashes: Vec::new(),
            });
        }

        let make_config = || {
            let mut cfg = Config::for_data_dir(data_dir.clone());
            cfg.technique_root = Some(catalog_dir.clone());
            cfg
        };

        let original_started_at = "2026-01-15T10:00:00Z".to_string();
        let done_completed_at = "2026-01-15T10:00:05Z".to_string();

        // Session 1: seed case, source, 5 indexed files, and a mid-run 2-technique plan
        // where `tech-done` finished and `tech-resume` completed 2 of 5 files (plus 1 stray
        // uncheckpointed artifact row for file-3 to verify duplicate-free pruning).
        {
            let core1 = NativeCore::bootstrap(make_config()).unwrap();
            core1
                .state
                .control
                .create_case(&CaseRecord {
                    id: "case-resume".into(),
                    name: "Resume Test".into(),
                    number: "R-1".into(),
                    examiner: "Tester".into(),
                    description: String::new(),
                    created_at: original_started_at.clone(),
                    updated_at: original_started_at.clone(),
                    status: "open".into(),
                    data_source_count: 0,
                })
                .unwrap();
            let canonical = std::fs::canonicalize(&evidence_dir)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            core1
                .state
                .control
                .create_source(&DataSourceRecord {
                    id: "src-resume".into(),
                    case_id: "case-resume".into(),
                    name: "Evidence".into(),
                    path: canonical.clone(),
                    canonical_path: canonical,
                    kind: "directory".into(),
                    status: "ready".into(),
                    file_count: 5,
                    artifact_count: 0,
                    technique_ids: Vec::new(),
                    error: None,
                    created_at: original_started_at.clone(),
                    updated_at: original_started_at.clone(),
                })
                .unwrap();
            core1
                .state
                .analytics
                .append_file_batch(&crate::models::FileBatch {
                    case_id: "case-resume".into(),
                    source_id: "src-resume".into(),
                    rows: file_records,
                    batch_sequence: 1,
                })
                .unwrap();

            let parent_job = JobRecord {
                id: "parent-1".into(),
                case_id: "case-resume".into(),
                data_source_id: "src-resume".into(),
                technique_id: None,
                technique_version: None,
                parent_job_id: None,
                status: "running".into(),
                phase: "paused".into(),
                processed: 1,
                total: Some(2),
                warning_count: 0,
                message: "Paused".into(),
                error: None,
                created_at: original_started_at.clone(),
                started_at: Some(original_started_at.clone()),
                completed_at: None,
                elapsed_ms: 8_200,
            };
            let child_done = JobRecord {
                id: "child-done".into(),
                case_id: "case-resume".into(),
                data_source_id: "src-resume".into(),
                technique_id: Some("org.martyrdom.test.done".into()),
                technique_version: Some("1.0.0".into()),
                parent_job_id: Some("parent-1".into()),
                status: "complete".into(),
                phase: "complete".into(),
                processed: 5,
                total: Some(5),
                warning_count: 0,
                message: "Done in session 1".into(),
                error: None,
                created_at: original_started_at.clone(),
                started_at: Some(original_started_at.clone()),
                completed_at: Some(done_completed_at.clone()),
                elapsed_ms: 5_000,
            };
            let run_done = ModuleRunRecord {
                id: "run-done".into(),
                case_id: "case-resume".into(),
                data_source_id: "src-resume".into(),
                job_id: "child-done".into(),
                technique_id: "org.martyrdom.test.done".into(),
                technique_version: "1.0.0".into(),
                status: "complete".into(),
                processed: 5,
                artifact_count: 0,
                warning_count: 0,
                message: "Done in session 1".into(),
                error: None,
                created_at: original_started_at.clone(),
                started_at: Some(original_started_at.clone()),
                completed_at: Some(done_completed_at.clone()),
                elapsed_ms: 5_000,
            };
            let child_resume = JobRecord {
                id: "child-resume".into(),
                case_id: "case-resume".into(),
                data_source_id: "src-resume".into(),
                technique_id: Some("org.martyrdom.test.resume".into()),
                technique_version: Some("1.0.0".into()),
                parent_job_id: Some("parent-1".into()),
                status: "running".into(),
                phase: "paused".into(),
                processed: 2,
                total: Some(5),
                warning_count: 0,
                message: "Paused at 2/5".into(),
                error: None,
                created_at: original_started_at.clone(),
                started_at: Some(original_started_at.clone()),
                completed_at: None,
                elapsed_ms: 3_200,
            };
            let run_resume = ModuleRunRecord {
                id: "run-resume".into(),
                case_id: "case-resume".into(),
                data_source_id: "src-resume".into(),
                job_id: "child-resume".into(),
                technique_id: "org.martyrdom.test.resume".into(),
                technique_version: "1.0.0".into(),
                status: "running".into(),
                processed: 2,
                artifact_count: 2,
                warning_count: 0,
                message: "Paused at 2/5".into(),
                error: None,
                created_at: original_started_at.clone(),
                started_at: Some(original_started_at.clone()),
                completed_at: None,
                elapsed_ms: 3_200,
            };
            let plan = crate::models::AnalysisPlanRecord {
                job_id: "parent-1".into(),
                case_id: "case-resume".into(),
                data_source_id: "src-resume".into(),
                technique_ids: vec![
                    "org.martyrdom.test.done".into(),
                    "org.martyrdom.test.resume".into(),
                ],
                technique_versions: std::collections::BTreeMap::from([
                    ("org.martyrdom.test.done".into(), "1.0.0".into()),
                    ("org.martyrdom.test.resume".into(), "1.0.0".into()),
                ]),
                firefox_decrypt_logins: false,
                chromium_decrypt_secrets: false,
                chromium_platform: "auto".into(),
                electron_decrypt_secrets: false,
                electron_platform: "auto".into(),
                zoom_decrypt: false,
                replayable: true,
                replay_block_reason: None,
                created_at: original_started_at.clone(),
            };
            core1
                .state
                .control
                .create_analysis_plan(
                    &parent_job,
                    &[child_done, child_resume],
                    &[run_done, run_resume],
                    &plan,
                )
                .unwrap();

            // Commit 3 uncommitted artifact rows for `run-resume` (file-1, file-2, and stray file-3),
            // but only checkpoint file-1 and file-2 in SQLite!
            let make_art = |idx: usize| ArtifactRecord {
                id: format!("art-s1-{idx}"),
                case_id: "case-resume".into(),
                data_source_id: "src-resume".into(),
                file_id: Some(format!("file-{idx}")),
                artifact_type: "test.resume_item".into(),
                title: format!("Item file-{idx}"),
                value: format!("Parsed file-{idx}"),
                source: format!("doc{idx}.txt"),
                timestamp: None,
                domain: None,
                details: json!({"attributes": {"object_id": format!("file-{idx}")}}),
                parser_id: "org.martyrdom.test.resume".into(),
                parser_version: "1.0.0".into(),
                provenance: json!({}),
            };
            core1
                .state
                .analytics
                .append_artifact_batch(&crate::models::ArtifactBatch {
                    case_id: "case-resume".into(),
                    source_id: "src-resume".into(),
                    rows: vec![make_art(1), make_art(2), make_art(3)],
                    batch_sequence: 2,
                    module_run_id: Some("run-resume".into()),
                    technique_id: Some("org.martyrdom.test.resume".into()),
                })
                .unwrap();
            core1
                .state
                .control
                .record_completed_inputs("run-resume", &["file-1".into(), "file-2".into()])
                .unwrap();
        }

        // Session 2: fresh NativeCore should automatically resume ONLY `tech-resume`
        // for remaining files [file-3, file-4, file-5], prune stray file-3 first,
        // and preserve started_at and elapsed_ms!
        let core2 = NativeCore::bootstrap(make_config()).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let jobs = core2.list_jobs("case-resume").unwrap();
            if let Some(parent) = jobs.iter().find(|j| j.id == "parent-1")
                && matches!(parent.status.as_str(), "complete" | "failed" | "cancelled")
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for resumed analysis to finish"
            );
            std::thread::sleep(Duration::from_millis(50));
        }

        let jobs = core2.list_jobs("case-resume").unwrap();
        let parent = jobs.iter().find(|j| j.id == "parent-1").unwrap();
        let child_done = jobs.iter().find(|j| j.id == "child-done").unwrap();
        let child_resume = jobs.iter().find(|j| j.id == "child-resume").unwrap();

        assert_eq!(
            parent.status, "complete",
            "parent: {parent:?}, child_resume: {child_resume:?}"
        );
        assert_eq!(parent.started_at.as_deref(), Some(original_started_at.as_str()));
        assert!(
            parent.elapsed_ms >= 8_200,
            "parent elapsed_ms should preserve prior 8200ms, got {}",
            parent.elapsed_ms
        );
        assert!(
            parent.elapsed_ms < 60_000,
            "parent elapsed_ms must not include offline wall-clock gap, got {}",
            parent.elapsed_ms
        );

        // Already-completed sibling technique was untouched.
        assert!(!log_done.exists(), "completed sibling technique must not re-run");
        assert_eq!(child_done.elapsed_ms, 5_000);
        assert_eq!(child_done.completed_at.as_deref(), Some(done_completed_at.as_str()));

        // Resumed technique processed ONLY file-3, file-4, file-5!
        let resumed_log = std::fs::read_to_string(&log_resume).unwrap();
        let mut processed_in_s2: Vec<&str> = resumed_log.lines().collect();
        processed_in_s2.sort_unstable();
        assert_eq!(processed_in_s2, vec!["file-3", "file-4", "file-5"]);
        assert_eq!(child_resume.status, "complete", "child_resume: {child_resume:?}");
        assert_eq!(
            child_resume.started_at.as_deref(),
            Some(original_started_at.as_str())
        );
        assert!(
            child_resume.elapsed_ms >= 3_200,
            "resumed technique elapsed_ms should preserve prior 3200ms, got {}",
            child_resume.elapsed_ms
        );

        // Exact-once artifacts in DuckDB (2 kept from Session 1 + 3 from Session 2 = 5, no stray duplicate!).
        let count = core2
            .state
            .analytics
            .current_artifact_count("case-resume", "src-resume")
            .unwrap();
        assert_eq!(count, 5, "expected exact-once 5 artifacts after resume");

        // Checkpoints cleared on completion.
        let remaining_cp = core2
            .state
            .control
            .list_completed_inputs("run-resume")
            .unwrap();
        assert!(remaining_cp.is_empty(), "checkpoints should be cleared after completion");
    }

    #[test]
    fn does_not_auto_resume_non_replayable_secret_plan() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("state");
        let evidence_dir = temp.path().join("evidence");
        let catalog_dir = temp.path().join("catalog");
        std::fs::create_dir_all(&evidence_dir).unwrap();
        std::fs::create_dir_all(&catalog_dir).unwrap();
        let log_path = temp.path().join("secret.log");
        write_mock_resume_technique(
            &catalog_dir,
            "tech-secret",
            "org.martyrdom.test.secret",
            &log_path,
            0,
        );
        let make_config = || {
            let mut cfg = Config::for_data_dir(data_dir.clone());
            cfg.technique_root = Some(catalog_dir.clone());
            cfg
        };
        let ts = "2026-01-15T10:00:00Z".to_string();
        {
            let core1 = NativeCore::bootstrap(make_config()).unwrap();
            core1
                .state
                .control
                .create_case(&CaseRecord {
                    id: "case-sec".into(),
                    name: "Secret Test".into(),
                    number: String::new(),
                    examiner: String::new(),
                    description: String::new(),
                    created_at: ts.clone(),
                    updated_at: ts.clone(),
                    status: "open".into(),
                    data_source_count: 0,
                })
                .unwrap();
            let canonical = std::fs::canonicalize(&evidence_dir)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            core1
                .state
                .control
                .create_source(&DataSourceRecord {
                    id: "src-sec".into(),
                    case_id: "case-sec".into(),
                    name: "Evidence".into(),
                    path: canonical.clone(),
                    canonical_path: canonical,
                    kind: "directory".into(),
                    status: "ready".into(),
                    file_count: 0,
                    artifact_count: 0,
                    technique_ids: Vec::new(),
                    error: None,
                    created_at: ts.clone(),
                    updated_at: ts.clone(),
                })
                .unwrap();
            let parent = JobRecord {
                id: "sec-parent".into(),
                case_id: "case-sec".into(),
                data_source_id: "src-sec".into(),
                technique_id: None,
                technique_version: None,
                parent_job_id: None,
                status: "running".into(),
                phase: "techniques".into(),
                processed: 0,
                total: Some(1),
                warning_count: 0,
                message: "Running".into(),
                error: None,
                created_at: ts.clone(),
                started_at: Some(ts.clone()),
                completed_at: None,
                elapsed_ms: 1_500,
            };
            let child = JobRecord {
                id: "sec-child".into(),
                case_id: "case-sec".into(),
                data_source_id: "src-sec".into(),
                technique_id: Some("org.martyrdom.test.secret".into()),
                technique_version: Some("1.0.0".into()),
                parent_job_id: Some("sec-parent".into()),
                status: "running".into(),
                phase: "parsing".into(),
                processed: 0,
                total: Some(1),
                warning_count: 0,
                message: "Running".into(),
                error: None,
                created_at: ts.clone(),
                started_at: Some(ts.clone()),
                completed_at: None,
                elapsed_ms: 1_500,
            };
            let run = ModuleRunRecord {
                id: "sec-run".into(),
                case_id: "case-sec".into(),
                data_source_id: "src-sec".into(),
                job_id: "sec-child".into(),
                technique_id: "org.martyrdom.test.secret".into(),
                technique_version: "1.0.0".into(),
                status: "running".into(),
                processed: 0,
                artifact_count: 0,
                warning_count: 0,
                message: "Running".into(),
                error: None,
                created_at: ts.clone(),
                started_at: Some(ts.clone()),
                completed_at: None,
                elapsed_ms: 1_500,
            };
            let plan = crate::models::AnalysisPlanRecord {
                job_id: "sec-parent".into(),
                case_id: "case-sec".into(),
                data_source_id: "src-sec".into(),
                technique_ids: vec!["org.martyrdom.test.secret".into()],
                technique_versions: std::collections::BTreeMap::from([(
                    "org.martyrdom.test.secret".into(),
                    "1.0.0".into(),
                )]),
                firefox_decrypt_logins: false,
                chromium_decrypt_secrets: false,
                chromium_platform: "auto".into(),
                electron_decrypt_secrets: false,
                electron_platform: "auto".into(),
                zoom_decrypt: false,
                replayable: false,
                replay_block_reason: Some("contains ephemeral password".into()),
                created_at: ts,
            };
            core1
                .state
                .control
                .create_analysis_plan(&parent, &[child], &[run], &plan)
                .unwrap();
        }

        let core2 = NativeCore::bootstrap(make_config()).unwrap();
        let jobs = core2.list_jobs("case-sec").unwrap();
        let parent = jobs.iter().find(|j| j.id == "sec-parent").unwrap();
        assert_eq!(parent.status, "failed");
        assert_eq!(parent.phase, "interrupted");
        assert!(!log_path.exists());
    }

    #[test]
    fn suspend_for_shutdown_pauses_live_run_and_resumes_on_restart() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("state");
        let evidence_dir = temp.path().join("evidence");
        let catalog_dir = temp.path().join("catalog");
        std::fs::create_dir_all(&evidence_dir).unwrap();
        std::fs::create_dir_all(&catalog_dir).unwrap();
        let log_path = temp.path().join("live.log");
        write_mock_resume_technique(
            &catalog_dir,
            "tech-live",
            "org.martyrdom.test.live",
            &log_path,
            120,
        );
        let mut files = Vec::new();
        for idx in 1..=6 {
            let name = format!("item{idx}.txt");
            let body = format!("payload {idx}\n");
            std::fs::write(evidence_dir.join(&name), &body).unwrap();
            files.push(FileRecord {
                id: format!("live-file-{idx}"),
                case_id: "case-live".into(),
                data_source_id: "src-live".into(),
                parent_id: None,
                name: name.clone(),
                path: name,
                extension: "txt".into(),
                mime_type: "text/plain".into(),
                acquisition_mime_type: "text/plain".into(),
                detected_mime_type: None,
                detected_mime_confidence: None,
                detected_mime_parser: None,
                detected_mime_version: None,
                size: Some(body.len() as u64),
                modified_at: None,
                created_at: None,
                accessed_at: None,
                hash: None,
                kind: "file".into(),
                allocation: "allocated".into(),
                artifact_count: 0,
                tags: Vec::new(),
                owner: None,
                permissions: None,
                preview_text: None,
                content_path: None,
                derivation_depth: 0,
                content_sha256: None,
                ancestry_hashes: Vec::new(),
            });
        }
        let make_config = || {
            let mut cfg = Config::for_data_dir(data_dir.clone());
            cfg.technique_root = Some(catalog_dir.clone());
            cfg
        };

        let (parent_id, session1_started_at, session1_elapsed);
        {
            let core1 = NativeCore::bootstrap(make_config()).unwrap();
            let ts = now();
            core1
                .state
                .control
                .create_case(&CaseRecord {
                    id: "case-live".into(),
                    name: "Live Pause".into(),
                    number: String::new(),
                    examiner: String::new(),
                    description: String::new(),
                    created_at: ts.clone(),
                    updated_at: ts.clone(),
                    status: "open".into(),
                    data_source_count: 0,
                })
                .unwrap();
            let canonical = std::fs::canonicalize(&evidence_dir)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            core1
                .state
                .control
                .create_source(&DataSourceRecord {
                    id: "src-live".into(),
                    case_id: "case-live".into(),
                    name: "Evidence".into(),
                    path: canonical.clone(),
                    canonical_path: canonical,
                    kind: "directory".into(),
                    status: "ready".into(),
                    file_count: 6,
                    artifact_count: 0,
                    technique_ids: Vec::new(),
                    error: None,
                    created_at: ts.clone(),
                    updated_at: ts,
                })
                .unwrap();
            core1
                .state
                .analytics
                .append_file_batch(&crate::models::FileBatch {
                    case_id: "case-live".into(),
                    source_id: "src-live".into(),
                    rows: files,
                    batch_sequence: 1,
                })
                .unwrap();
            let started = core1
                .start_analysis(
                    "case-live",
                    "src-live",
                    serde_json::from_value(json!({
                        "techniqueIds": ["org.martyrdom.test.live"]
                    }))
                    .unwrap(),
                )
                .unwrap();
            parent_id = started.job.id.clone();

            // Wait until at least 1 file has been processed by the worker, then gracefully shut down!
            let wait_deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                if let Ok(content) = std::fs::read_to_string(&log_path)
                    && content.lines().count() >= 2
                {
                    break;
                }
                assert!(std::time::Instant::now() < wait_deadline, "worker did not start");
                std::thread::sleep(Duration::from_millis(20));
            }

            core1.suspend_for_shutdown();

            let jobs = core1.list_jobs("case-live").unwrap();
            let parent = jobs.iter().find(|j| j.id == parent_id).unwrap();
            assert_eq!(parent.status, "running", "paused parent should stay running: {parent:?}");
            assert_eq!(parent.phase, "paused", "parent phase should be paused: {parent:?}");
            assert!(parent.elapsed_ms > 0, "parent elapsed_ms should be recorded on pause");
            session1_started_at = parent.started_at.clone().unwrap();
            session1_elapsed = parent.elapsed_ms;
        }

        // Simulate app being closed for 200ms.
        std::thread::sleep(Duration::from_millis(200));

        // Session 2: reopen and verify automatic resume to completion with exact-once artifacts!
        let core2 = NativeCore::bootstrap(make_config()).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let jobs = core2.list_jobs("case-live").unwrap();
            if let Some(parent) = jobs.iter().find(|j| j.id == parent_id)
                && matches!(parent.status.as_str(), "complete" | "failed" | "cancelled")
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for live-paused analysis to complete"
            );
            std::thread::sleep(Duration::from_millis(40));
        }

        let jobs = core2.list_jobs("case-live").unwrap();
        let parent = jobs.iter().find(|j| j.id == parent_id).unwrap();
        assert_eq!(parent.status, "complete", "parent after resume: {parent:?}");
        assert_eq!(parent.started_at.as_deref(), Some(session1_started_at.as_str()));
        assert!(
            parent.elapsed_ms >= session1_elapsed,
            "elapsed_ms must accumulate across pause/resume ({} < {})",
            parent.elapsed_ms,
            session1_elapsed
        );
        let count = core2
            .state
            .analytics
            .current_artifact_count("case-live", "src-live")
            .unwrap();
        assert_eq!(count, 6, "expected exact-once 6 artifacts across pause and resume");
    }
}
