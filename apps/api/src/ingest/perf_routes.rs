//! Experimental execution routes for benchmarking streaming vs batched technique execution
//! and alternative multi-technique speedup architectures.

use std::{
    collections::{HashMap, VecDeque},
    fs,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use martyrdom_evidence::{EvidenceDirectory, EvidenceRoot, RootOptions};
use serde_json::json;

use super::{
    DerivedClaims, EXECUTION_QUANTUM_BYTES, FinishFrame, IngestService, InputFrame,
    LIVE_ARTIFACT_BATCH_AGE, MAX_ARTIFACT_BATCH_BYTES, MAX_PROTOCOL_OUTPUT_BYTES,
    PROTOCOL_QUEUE_FRAMES, PendingArtifacts, ProtocolRead, ScheduledTechnique, StagedInput,
    StartFrame, TechniqueCandidate, TechniqueOutcome, WorkerExecution, base_input_metadata,
    copy_staging_evidence, copy_staging_evidence_prefix_checked, materialization_prefix_bytes,
    normalize_artifact, open_staging_child, open_staging_parent_cached, optional_technique_preflight,
    perf_metrics, read_bounded_stderr, read_protocol, safe_basename, set_read_only,
    skip_ordinary_companions, stage_derived_prefix, technique_input_byte_limit,
    technique_supports_derived_files, truncate, validate_artifact_payload,
    validate_derived_content_path, wait_after_protocol, worker_pipe, write_frame,
};
use crate::{
    control::now,
    error::{AppError, AppResult},
    models::{ArtifactBatch, ArtifactRecord, DataSourceRecord},
    plugins::{PreparedCatalogMatcher, PreparedFileMatch, TechniqueDefinition, TechniqueMode},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionRoute {
    /// Route A: Unmodified production batched execution (`run_selected_techniques`).
    Baseline,
    /// Route D: Batched execution with scheduler/barrier/batch-size/SQLite-throttle fixes.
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
    /// Route E3: FullHybridZeroCopy + multi-worker sharding (k=4) for high-volume techniques.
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
            "fast_batches" | "fast-batches" | "d" => Self::FastBatches,
            "persistent_stream" | "persistent-stream" | "b" => Self::PersistentStream,
            "shared_stage_stream" | "shared-stage-stream" | "c1" => Self::SharedStageStream,
            "zero_copy_stream" | "zero-copy-stream" | "c2" => Self::ZeroCopyStream,
            "full_hybrid_shared" | "full-hybrid-shared" | "e1" => Self::FullHybridShared,
            "full_hybrid_zero_copy" | "full-hybrid-zero-copy" | "e2" => Self::FullHybridZeroCopy,
            "full_hybrid_sharded" | "full-hybrid-sharded" | "e3" => Self::FullHybridSharded,
            _ => Self::Baseline,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Baseline => "A: Baseline (current main batches)",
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
        .clamp(2, 12)
}

/// Refcounted staged file directory that automatically deletes itself once every
/// matching technique has completed processing the input.
struct SharedStagedEntry {
    stage_dir: Option<PathBuf>,
    staged_path: PathBuf,
    companions: Vec<PathBuf>,
    permit: Option<Arc<StagingWindow>>,
}

impl Drop for SharedStagedEntry {
    fn drop(&mut self) {
        if let Some(dir) = self.stage_dir.take() {
            let t0 = Instant::now();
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

/// Decoupled single-writer async coalescing DuckDB artifact sink.
/// Workers push batches without waiting for DuckDB `COMMIT`; the sink merges
/// batches across all techniques into large single-transaction Appender commits.
struct AsyncArtifactSink {
    sender: Option<mpsc::SyncSender<ArtifactBatch>>,
    handle: Option<thread::JoinHandle<AppResult<()>>>,
}

impl AsyncArtifactSink {
    fn spawn(
        analytics: crate::analytics::DynAnalyticsStore,
        coalesce_rows: usize,
        coalesce_age: Duration,
    ) -> Self {
        let (sender, receiver) = mpsc::sync_channel::<ArtifactBatch>(256);
        let handle = thread::Builder::new()
            .name("async-duckdb-sink".into())
            .spawn(move || -> AppResult<()> {
                let mut pending: Vec<ArtifactBatch> = Vec::new();
                let mut pending_rows: usize = 0;
                let mut oldest: Option<Instant> = None;

                let flush = |pending: &mut Vec<ArtifactBatch>,
                             pending_rows: &mut usize,
                             oldest: &mut Option<Instant>|
                 -> AppResult<()> {
                    if pending.is_empty() {
                        return Ok(());
                    }
                    let batch_slice = std::mem::take(pending);
                    *pending_rows = 0;
                    *oldest = None;
                    let t0 = Instant::now();
                    let commits = analytics.append_mixed_artifact_batches(&batch_slice)?;
                    perf_metrics::add_duckdb_append(t0.elapsed().as_nanos() as u64);
                    if commits.iter().any(|c| c.rows > 0) {
                        perf_metrics::record_first_artifact();
                    }
                    Ok(())
                };

                loop {
                    let timeout = oldest
                        .map(|t| coalesce_age.saturating_sub(t.elapsed()))
                        .unwrap_or(Duration::from_millis(100));
                    match receiver.recv_timeout(timeout) {
                        Ok(batch) => {
                            if batch.rows.is_empty() {
                                continue;
                            }
                            if oldest.is_none() {
                                oldest = Some(Instant::now());
                            }
                            pending_rows += batch.rows.len();
                            pending.push(batch);
                            while pending_rows < coalesce_rows {
                                match receiver.try_recv() {
                                    Ok(next) => {
                                        if !next.rows.is_empty() {
                                            pending_rows += next.rows.len();
                                            pending.push(next);
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            if pending_rows >= coalesce_rows
                                || oldest.is_some_and(|t| t.elapsed() >= coalesce_age)
                            {
                                flush(&mut pending, &mut pending_rows, &mut oldest)?;
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if !pending.is_empty()
                                && oldest.is_some_and(|t| t.elapsed() >= coalesce_age)
                            {
                                flush(&mut pending, &mut pending_rows, &mut oldest)?;
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            flush(&mut pending, &mut pending_rows, &mut oldest)?;
                            break;
                        }
                    }
                }
                Ok(())
            })
            .expect("spawn async-duckdb-sink");
        Self {
            sender: Some(sender),
            handle: Some(handle),
        }
    }

    fn sender(&self) -> mpsc::SyncSender<ArtifactBatch> {
        self.sender.as_ref().expect("sink open").clone()
    }

    fn finish(mut self) -> AppResult<()> {
        self.sender.take();
        if let Some(handle) = self.handle.take() {
            handle
                .join()
                .map_err(|_| AppError::Task("async duckdb sink panicked".into()))??;
        }
        Ok(())
    }
}

struct StreamEnvelope {
    staged: StagedInput,
    _lease: Option<Arc<SharedStagedEntry>>,
}

#[derive(Clone, Copy)]
enum StagingStrategy {
    /// Route B: Each technique copies its own files on a rolling basis.
    PerTechniqueRolling,
    /// Route C1 / E1: Single-pass fan-out copies each unique file ONCE with refcount.
    SharedRefcounted,
    /// Route C2 / E2 / E3: Verified read-only direct path pass-through (zero copy for ordinary files).
    ZeroCopyDirect,
}

#[derive(Clone, Copy)]
struct StreamingOptions {
    staging: StagingStrategy,
    async_duckdb: bool,
    bulk_promote: bool,
    shard_workers: usize,
    shard_threshold: usize,
}

impl IngestService {
    /// Entrypoint dispatching experimental routes when `MARTYRDOM_EXECUTION_ROUTE` is set.
    pub(super) fn run_experimental_route(
        &self,
        route: ExecutionRoute,
        root: Option<&Path>,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
    ) -> TechniqueOutcome {
        match route {
            ExecutionRoute::Baseline => {
                self.run_selected_techniques_baseline(root, source, techniques, candidates, overflow)
            }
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
                    shard_threshold: usize::MAX,
                },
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
                    shard_threshold: usize::MAX,
                },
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
                    shard_threshold: usize::MAX,
                },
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
                    shard_threshold: usize::MAX,
                },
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
                    shard_threshold: usize::MAX,
                },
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
                    shard_workers: 4,
                    shard_threshold: 64,
                },
            ),
        }
    }

    /// Route D: Keep batched worker-per-batch execution, but remove:
    /// 1) `heavy_sources` 1-per-source serialization lock
    /// 2) `capacity::slots()` 2 -> +1/s cold ramp (start immediately at `fast_slot_count()`)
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

        // Partition techniques: MIME-independent vs MIME-dependent.
        let mut mime_dep_indices = Vec::new();
        let mut immediate_indices = Vec::new();
        for (i, t) in techniques.iter().enumerate() {
            let needs_mime = classifier_idx.is_some()
                && Some(i) != classifier_idx
                && t.definition
                    .manifest
                    .selectors
                    .iter()
                    .any(|s| s.mime_type.is_some());
            if needs_mime {
                mime_dep_indices.push(i);
            } else {
                immediate_indices.push(i);
            }
        }

        let mut aggregate = TechniqueOutcome::default();

        // Phase 1: Run ALL MIME-independent techniques (including file-type!) in parallel up to `slots`.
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

        // Phase 2: If there are MIME-dependent techniques, refresh selection once and run them in parallel.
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
        // Prepare owned work items for each technique in `indices`.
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
                        let outcome =
                            coord.run_single_technique_large_batches(root, source, &mut record, matched, dropped);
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

    /// Runs one technique using large batches (up to 4096 inputs / 256 MiB) with throttled SQLite updates.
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
            self.technique_start_config(technique, None)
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

        if let Some(msg) = failed {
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

    /// Unified streaming engine supporting Routes B, C1, C2, E1, E2, E3!
    /// Keeps persistent worker processes alive across the entire stream of files.
    fn run_streaming_route(
        &self,
        root: Option<&Path>,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
        opts: StreamingOptions,
    ) -> TechniqueOutcome {
        let Some(root) = root else {
            return self.run_selected_techniques_baseline(
                None, source, techniques, candidates, overflow,
            );
        };

        let async_sink = opts.async_duckdb.then(|| {
            AsyncArtifactSink::spawn(
                self.analytics.clone(),
                self.config.ingest_batch_rows.max(5_000),
                Duration::from_millis(200),
            )
        });
        let sink_tx = async_sink.as_ref().map(|s| s.sender());

        let classifier_idx = techniques
            .iter()
            .position(|t| t.definition.manifest.id == "org.martyrdom.file.type");

        let mut mime_dep_indices = Vec::new();
        let mut active_indices = Vec::new();
        let mut skipped_indices = Vec::new();

        // Preserve original catalog candidates for MIME-dependent techniques so files without
        // a byte-signature MIME override still match via their path/extension/catalog-MIME selectors.
        let mut fallback_mime_candidates: HashMap<usize, Vec<TechniqueCandidate>> = HashMap::new();
        for (i, t) in techniques.iter_mut().enumerate() {
            let id = t.definition.manifest.id.clone();
            if t.definition.manifest.mode != TechniqueMode::File
                || id == "org.martyrdom.photorec.carver"
            {
                skipped_indices.push((i, "runner-unsupported", "Unsupported in file streaming mode"));
                continue;
            }
            match optional_technique_preflight(&id, || self.technique_start_config(t, None)) {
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
                && t.definition
                    .manifest
                    .selectors
                    .iter()
                    .any(|s| s.mime_type.is_some());
            if needs_mime {
                if let Some(orig) = candidates.remove(&id) {
                    fallback_mime_candidates.insert(i, orig);
                }
                mime_dep_indices.push(i);
            } else if candidates.get(&id).is_some_and(|v| !v.is_empty()) {
                active_indices.push(i);
            } else {
                skipped_indices.push((
                    i,
                    "no-matching-inputs",
                    "No indexed files matched this technique's selectors",
                ));
            }
        }

        // Finalize zero-input / unsupported techniques immediately without spawning any worker.
        for (idx, phase, msg) in skipped_indices {
            self.finish_technique(&mut techniques[idx], "skipped", phase, msg, None);
        }

        // Build in-memory matcher for inline streaming fan-out of MIME-dependent techniques
        // directly from `file-type` output (ZERO global barrier, ZERO DuckDB catalog re-scan!).
        let mime_dep_defs: Vec<TechniqueDefinition> = mime_dep_indices
            .iter()
            .map(|&i| techniques[i].definition.clone())
            .collect();
        let mime_dep_matchers: Vec<_> = mime_dep_defs
            .iter()
            .map(TechniqueDefinition::prepared_matcher)
            .collect();
        let mime_catalog_matcher = PreparedCatalogMatcher::new(&mime_dep_matchers);

        // Execute immediate techniques using the chosen streaming + staging strategy.
        let mut aggregate = TechniqueOutcome::default();
        let mut discovered_mime_candidates: HashMap<usize, Vec<TechniqueCandidate>> = HashMap::new();
        let mut promoted_runs: Vec<(usize, String, String, String)> = Vec::new();

        match opts.staging {
            StagingStrategy::PerTechniqueRolling => {
                self.run_streaming_per_technique(
                    root,
                    source,
                    techniques,
                    &active_indices,
                    candidates,
                    overflow,
                    &opts,
                    sink_tx.as_ref(),
                    classifier_idx,
                    &mime_dep_indices,
                    &mime_catalog_matcher,
                    &mut discovered_mime_candidates,
                    &mut promoted_runs,
                    &mut aggregate,
                );
            }
            StagingStrategy::SharedRefcounted | StagingStrategy::ZeroCopyDirect => {
                self.run_streaming_single_pass_fanout(
                    root,
                    source,
                    techniques,
                    &active_indices,
                    candidates,
                    overflow,
                    &opts,
                    sink_tx.as_ref(),
                    classifier_idx,
                    &mime_dep_indices,
                    &mime_catalog_matcher,
                    &mut discovered_mime_candidates,
                    &mut promoted_runs,
                    &mut aggregate,
                );
            }
        }

        // Run any MIME-dependent techniques that received live-discovered inputs from `file-type`
        // merged with any path/extension-matched inputs that had no conflicting MIME override.
        if !mime_dep_indices.is_empty() {
            let mut active_mime_indices = Vec::new();
            for &idx in &mime_dep_indices {
                let id = techniques[idx].definition.manifest.id.clone();
                let mut seen = std::collections::HashSet::new();
                let mut list = Vec::new();
                for cand in discovered_mime_candidates.remove(&idx).unwrap_or_default() {
                    if seen.insert(cand.file_id.clone()) {
                        list.push(cand);
                    }
                }
                for cand in fallback_mime_candidates.remove(&idx).unwrap_or_default() {
                    if seen.insert(cand.file_id.clone()) {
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
                    candidates.insert(id, list);
                    active_mime_indices.push(idx);
                }
            }
            if !active_mime_indices.is_empty() {
                let mut unused = HashMap::new();
                match opts.staging {
                    StagingStrategy::PerTechniqueRolling => {
                        self.run_streaming_per_technique(
                            root,
                            source,
                            techniques,
                            &active_mime_indices,
                            candidates,
                            overflow,
                            &opts,
                            sink_tx.as_ref(),
                            None,
                            &[],
                            &mime_catalog_matcher,
                            &mut unused,
                            &mut promoted_runs,
                            &mut aggregate,
                        );
                    }
                    StagingStrategy::SharedRefcounted | StagingStrategy::ZeroCopyDirect => {
                        self.run_streaming_single_pass_fanout(
                            root,
                            source,
                            techniques,
                            &active_mime_indices,
                            candidates,
                            overflow,
                            &opts,
                            sink_tx.as_ref(),
                            None,
                            &[],
                            &mime_catalog_matcher,
                            &mut unused,
                            &mut promoted_runs,
                            &mut aggregate,
                        );
                    }
                }
            }
        }

        // Drain the async DuckDB sink BEFORE promoting runs so every row is durably committed.
        drop(sink_tx);
        if let Some(sink) = async_sink {
            if let Err(err) = sink.finish() {
                tracing::error!(error = %err, "async duckdb sink failed");
                aggregate.warnings += 1;
            }
        }

        // Perform bulk promotion in ONE DuckDB transaction if enabled!
        if opts.bulk_promote && !promoted_runs.is_empty() {
            let bulk_args: Vec<(String, String, String)> = promoted_runs
                .iter()
                .map(|(_, tid, ver, run_id)| (tid.clone(), ver.clone(), run_id.clone()))
                .collect();
            let t0 = Instant::now();
            match self
                .analytics
                .promote_artifact_runs_bulk(&source.case_id, &source.id, &bulk_args)
            {
                Ok(_) => {
                    perf_metrics::add_duckdb_promote(t0.elapsed().as_nanos() as u64);
                    let completed_at = now();
                    for (idx, _, _, _) in &promoted_runs {
                        let t = &mut techniques[*idx];
                        self.analytics.set_live_run(&t.run, false);
                        t.job.status = "complete".into();
                        t.job.phase = "complete".into();
                        t.job.completed_at = Some(completed_at.clone());
                        t.run.status = "complete".into();
                        t.run.completed_at = Some(completed_at.clone());
                        self.persist_technique(t);
                    }
                }
                Err(err) => {
                    tracing::error!(error = %err, "bulk promotion failed");
                    aggregate.warnings += 1;
                }
            }
        }

        aggregate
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
        sink_tx: Option<&mpsc::SyncSender<ArtifactBatch>>,
        classifier_idx: Option<usize>,
        mime_dep_indices: &[usize],
        mime_catalog_matcher: &PreparedCatalogMatcher<'_, '_>,
        discovered_mime: &mut HashMap<usize, Vec<TechniqueCandidate>>,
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
        let mime_out: Mutex<HashMap<usize, Vec<TechniqueCandidate>>> = Mutex::new(HashMap::new());
        let worker_threads = slots.min(active_indices.len());

        thread::scope(|scope| {
            for _ in 0..worker_threads {
                let queue_ref = &queue;
                let results_ref = &results;
                let mime_out_ref = &mime_out;
                let coord = self.clone();
                let sink_cloned = sink_tx.cloned();
                scope.spawn(move || {
                    loop {
                        let next = { queue_ref.lock().unwrap().pop_front() };
                        let Some((idx, mut record, matched, dropped)) = next else {
                            break;
                        };
                        let is_classifier = Some(idx) == classifier_idx && !mime_dep_indices.is_empty();
                        let (outcome, succeeded) = coord.run_persistent_worker_rolling_stage(
                            root,
                            source,
                            &mut record,
                            matched,
                            dropped,
                            opts,
                            sink_cloned.as_ref(),
                            is_classifier.then_some((mime_dep_indices, mime_catalog_matcher, mime_out_ref)),
                        );
                        results_ref.lock().unwrap().push((idx, record, outcome, succeeded));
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

    /// Runs ONE technique as a single persistent worker process with overlapping rolling staging
    /// and rolling per-input cleanup (`StagingWindow(64)`).
    #[allow(clippy::too_many_arguments)]
    fn run_persistent_worker_rolling_stage(
        &self,
        root: &Path,
        source: &DataSourceRecord,
        technique: &mut ScheduledTechnique,
        matched: Vec<TechniqueCandidate>,
        dropped: u64,
        opts: &StreamingOptions,
        sink_tx: Option<&mpsc::SyncSender<ArtifactBatch>>,
        mime_router: Option<(
            &[usize],
            &PreparedCatalogMatcher<'_, '_>,
            &Mutex<HashMap<usize, Vec<TechniqueCandidate>>>,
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
        let total = matched.len() as u64;
        technique.job.status = "running".into();
        technique.job.phase = "parsing".into();
        technique.job.total = Some(total);
        technique.job.started_at = Some(now());
        technique.job.warning_count += dropped;
        technique.run.status = "running".into();
        technique.run.started_at = technique.job.started_at.clone();
        technique.run.warning_count = technique.job.warning_count;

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
        let tech_id_clone = technique_id.clone();
        let run_id_clone = worker_run_id.clone();
        let window_clone = window.clone();

        // Track candidate metadata by file_id if classifier needs to route MIME discoveries.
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
            // Producer thread: stages files on a rolling basis into `input_tx` while worker parses.
            let stager = scope.spawn(move || {
                let Ok(evidence_root) = EvidenceRoot::open(&root_buf, RootOptions::default()) else {
                    return;
                };
                let mut parent_cache = HashMap::<PathBuf, EvidenceDirectory>::new();
                for (seq, candidate) in matched.into_iter().enumerate() {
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
                        staged_path,
                        companions,
                        permit: Some(window_clone.clone()),
                    });
                    if input_tx
                        .send(StreamEnvelope {
                            staged,
                            _lease: Some(lease),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                let _ = tech_id_clone;
            });

            // Consumer (this thread): runs 1 persistent worker consuming `input_rx` continuously.
            match self.execute_streaming_worker(
                source,
                technique,
                &executable,
                &worker_run_id,
                input_rx,
                sink_tx,
                mime_router.map(|(indices, matcher, out)| {
                    (root, indices, matcher, out, &candidate_by_file)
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

    /// Routes C1, C2, E1, E2, E3:
    /// Single-pass file-centric fan-out!
    /// 1. Spawns persistent streaming worker(s) for each active technique (optionally sharded `k=4` for high-volume techniques).
    /// 2. Walks the unique matched files ONCE:
    ///    - C1 / E1: Stages each unique file ONCE into a shared refcounted `SharedStagedEntry` and sends clones to all matching workers.
    ///    - C2 / E2 / E3: Verifies via `EvidenceRoot` and sends the direct read-only canonical path to all matching workers (zero file copy!), falling back to shared staging only for oversized prefix-truncated or derived files.
    #[allow(clippy::too_many_arguments)]
    fn run_streaming_single_pass_fanout(
        &self,
        root: &Path,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
        active_indices: &[usize],
        candidates: &mut HashMap<String, Vec<TechniqueCandidate>>,
        overflow: &HashMap<String, u64>,
        opts: &StreamingOptions,
        sink_tx: Option<&mpsc::SyncSender<ArtifactBatch>>,
        classifier_idx: Option<usize>,
        mime_dep_indices: &[usize],
        mime_catalog_matcher: &PreparedCatalogMatcher<'_, '_>,
        discovered_mime: &mut HashMap<usize, Vec<TechniqueCandidate>>,
        promoted_runs: &mut Vec<(usize, String, String, String)>,
        aggregate: &mut TechniqueOutcome,
    ) {
        if active_indices.is_empty() {
            return;
        }

        // Invert technique -> candidates into unique file -> list of matching active slot positions!
        // Preserves exact matched set per technique while guaranteeing each file is visited & staged ONCE.
        let mut unique_files: Vec<TechniqueCandidate> = Vec::new();
        let mut file_index_by_id: HashMap<String, usize> = HashMap::new();
        let mut file_targets: Vec<Vec<usize>> = Vec::new(); // slot_pos (0..active_indices.len())
        let mut per_slot_counts: Vec<usize> = vec![0; active_indices.len()];
        let mut runnable_slots: Vec<Option<(PathBuf, ScheduledTechnique)>> =
            Vec::with_capacity(active_indices.len());

        for (slot_pos, &tech_idx) in active_indices.iter().enumerate() {
            let id = techniques[tech_idx].definition.manifest.id.clone();
            let list = candidates.remove(&id).unwrap_or_default();
            let dropped = overflow.get(&id).copied().unwrap_or(0);
            let Some(exe) = self.resolve_technique_executable(&techniques[tech_idx].definition) else {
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
            let mut rec = techniques[tech_idx].clone();
            rec.job.status = "running".into();
            rec.job.phase = "parsing".into();
            rec.job.total = Some(list.len() as u64);
            rec.job.started_at = Some(now());
            rec.job.warning_count += dropped;
            rec.run.status = "running".into();
            rec.run.started_at = rec.job.started_at.clone();
            rec.run.warning_count = rec.job.warning_count;
            per_slot_counts[slot_pos] = list.len();
            for cand in list {
                let fidx = *file_index_by_id.entry(cand.file_id.clone()).or_insert_with(|| {
                    let pos = unique_files.len();
                    unique_files.push(cand.clone());
                    file_targets.push(Vec::new());
                    pos
                });
                file_targets[fidx].push(slot_pos);
            }
            runnable_slots.push(Some((exe, rec)));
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
        if matches!(opts.staging, StagingStrategy::SharedRefcounted) {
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

        let mime_out: Mutex<HashMap<usize, Vec<TechniqueCandidate>>> = Mutex::new(HashMap::new());
        let results: Mutex<Vec<(usize, ScheduledTechnique, TechniqueOutcome, Option<String>)>> =
            Mutex::new(Vec::new());

        // Per-slot channels (a sharded technique has `k` channels and distributes round-robin!).
        let mut slot_senders: Vec<Vec<mpsc::SyncSender<StreamEnvelope>>> = (0..active_indices.len())
            .map(|_| Vec::new())
            .collect();
        let mut slot_receivers: Vec<Vec<mpsc::Receiver<StreamEnvelope>>> =
            (0..active_indices.len()).map(|_| Vec::new()).collect();
        let mut slot_prefix: Vec<Option<u64>> = vec![None; active_indices.len()];
        let mut slot_skip_comp: Vec<bool> = vec![true; active_indices.len()];
        let mut slot_run_ids: Vec<String> = vec![String::new(); active_indices.len()];

        for (slot_pos, entry) in runnable_slots.iter().enumerate() {
            let Some((_, rec)) = entry else { continue };
            let tid = &rec.definition.manifest.id;
            slot_prefix[slot_pos] = materialization_prefix_bytes(tid);
            slot_skip_comp[slot_pos] = skip_ordinary_companions(tid);
            slot_run_ids[slot_pos] = rec.run.id.clone();

            let shards = if opts.shard_workers > 1
                && per_slot_counts[slot_pos] >= opts.shard_threshold
                && !technique_supports_derived_files(tid)
            {
                opts.shard_workers
            } else {
                1
            };
            for _ in 0..shards {
                let (tx, rx) = mpsc::sync_channel::<StreamEnvelope>(128);
                slot_senders[slot_pos].push(tx);
                slot_receivers[slot_pos].push(rx);
            }
        }

        let window = StagingWindow::new(256);

        thread::scope(|scope| {
            // Launch persistent streaming worker(s) for each active technique slot.
            for (slot_pos, entry) in runnable_slots.into_iter().enumerate() {
                let Some((exe, rec)) = entry else { continue };
                let tech_idx = active_indices[slot_pos];
                let rxs = std::mem::take(&mut slot_receivers[slot_pos]);
                let is_classifier = Some(tech_idx) == classifier_idx && !mime_dep_indices.is_empty();
                let results_ref = &results;
                let mime_out_ref = &mime_out;
                let candidate_map_ref = &candidate_by_file;
                let coord = self.clone();
                let sink_cloned = sink_tx.cloned();

                if rxs.len() == 1 {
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
                        results_ref.lock().unwrap().push((tech_idx, record, outcome, err));
                    });
                } else {
                    // Sharded technique (`k` parallel persistent worker processes!)
                    let shard_count = rxs.len();
                    scope.spawn(move || {
                        let shard_results: Mutex<Vec<(TechniqueOutcome, u64, u64, u64, Option<String>)>> =
                            Mutex::new(Vec::new());
                        thread::scope(|inner| {
                            for (shard_id, rx) in rxs.into_iter().enumerate() {
                                let mut shard_rec = rec.clone();
                                let exe_c = exe.clone();
                                let coord_c = coord.clone();
                                let sink_c = sink_cloned.clone();
                                let sr_ref = &shard_results;
                                let worker_run_id = format!("{}:shard-{shard_id}", shard_rec.run.id);
                                inner.spawn(move || {
                                    let res = coord_c.execute_streaming_worker(
                                        source,
                                        &mut shard_rec,
                                        &exe_c,
                                        &worker_run_id,
                                        rx,
                                        sink_c.as_ref(),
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
                                    sr_ref.lock().unwrap().push((
                                        outcome,
                                        shard_rec.run.processed,
                                        shard_rec.run.artifact_count,
                                        shard_rec.run.warning_count,
                                        err,
                                    ));
                                });
                            }
                        });
                        let mut merged_rec = rec;
                        let mut merged_out = TechniqueOutcome::default();
                        let mut first_err = None;
                        let mut total_proc = 0u64;
                        let mut total_arts = 0u64;
                        let mut total_warn = 0u64;
                        for (o, p, a, w, err) in shard_results.into_inner().unwrap() {
                            merged_out.processed += o.processed;
                            merged_out.rejected += o.rejected;
                            merged_out.artifacts += o.artifacts;
                            merged_out.warnings += o.warnings;
                            total_proc += p;
                            total_arts += a;
                            total_warn += w;
                            if first_err.is_none() {
                                first_err = err;
                            }
                        }
                        merged_rec.job.processed = total_proc;
                        merged_rec.run.processed = total_proc;
                        merged_rec.run.artifact_count = total_arts;
                        merged_rec.job.warning_count = total_warn;
                        merged_rec.run.warning_count = total_warn;
                        let _ = shard_count;
                        results_ref
                            .lock()
                            .unwrap()
                            .push((tech_idx, merged_rec, merged_out, first_err));
                    });
                }
            }

            // Single-pass file-centric fan-out producer (parallelized staging threads for SharedRefcounted,
            // or ultra-fast single/multi-thread router for ZeroCopyDirect)!
            let fanout_threads = if matches!(opts.staging, StagingStrategy::SharedRefcounted) {
                4.min(fast_slot_count())
            } else {
                1
            };
            let next_file = AtomicUsize::new(0);
            let rr_counters: Vec<AtomicUsize> = (0..active_indices.len())
                .map(|_| AtomicUsize::new(0))
                .collect();

            let unique_files_ref = &unique_files;
            let file_targets_ref = &file_targets;
            let slot_senders_ref = &slot_senders;
            let slot_prefix_ref = &slot_prefix;
            let slot_skip_comp_ref = &slot_skip_comp;
            let slot_run_ids_ref = &slot_run_ids;
            let rr_ref = &rr_counters;
            let shared_stage_ref = &shared_stage_root;
            let window_ref = &window;
            let data_dir_ref = &self.config.data_dir;

            thread::scope(|fan_scope| {
                for _ in 0..fanout_threads {
                    let next_ref = &next_file;
                    fan_scope.spawn(move || {
                        let Ok(evidence_root) = EvidenceRoot::open(root, RootOptions::default()) else {
                            return;
                        };
                        let mut parent_cache = HashMap::<PathBuf, EvidenceDirectory>::new();
                        loop {
                            let fidx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if fidx >= unique_files_ref.len() {
                                break;
                            }
                            let candidate = &unique_files_ref[fidx];
                            let targets = &file_targets_ref[fidx];
                            if targets.is_empty() {
                                continue;
                            }

                            let any_needs_companions = targets.iter().any(|&s| !slot_skip_comp_ref[s]);
                            let use_zero_copy = matches!(opts.staging, StagingStrategy::ZeroCopyDirect)
                                && candidate.content_path.is_none()
                                && !targets.iter().any(|&s| {
                                    let id = &techniques_id_placeholder_check(slot_prefix_ref[s], candidate.size);
                                    *id
                                });

                            let shared_entry: Option<Arc<SharedStagedEntry>> = if use_zero_copy {
                                // Zero-copy direct read-only path pass-through: verify via EvidenceRoot once!
                                let t0 = Instant::now();
                                let Ok(parent) = open_staging_parent_cached(
                                    &evidence_root,
                                    &candidate.relative_path,
                                    &mut parent_cache,
                                ) else {
                                    continue;
                                };
                                let Some(basename) = candidate.relative_path.file_name() else {
                                    continue;
                                };
                                let Ok(original) = open_staging_child(&evidence_root, parent, basename) else {
                                    continue;
                                };
                                if original.len() != candidate.size {
                                    continue;
                                }
                                let direct_path = root.join(&candidate.relative_path);
                                let mut companions = Vec::new();
                                if any_needs_companions {
                                    for suffix in ["-wal", "-shm", "-journal"] {
                                        let mut cname = basename.to_os_string();
                                        cname.push(suffix);
                                        if open_staging_child(&evidence_root, parent, &cname).is_ok() {
                                            if let Some(p) = direct_path.parent() {
                                                companions.push(p.join(&cname));
                                            }
                                        }
                                    }
                                }
                                perf_metrics::add_staging(t0.elapsed().as_nanos() as u64, 0, 0);
                                Some(Arc::new(SharedStagedEntry {
                                    stage_dir: None,
                                    staged_path: direct_path,
                                    companions,
                                    permit: None,
                                }))
                            } else {
                                // Shared refcounted staging: copy file ONCE into shared pool!
                                window_ref.acquire();
                                let t0 = Instant::now();
                                let fdir = shared_stage_ref.join(format!("f-{fidx:06}"));
                                if fs::create_dir_all(&fdir).is_err() {
                                    window_ref.release();
                                    continue;
                                }
                                let sname = safe_basename(&candidate.relative_path)
                                    .unwrap_or_else(|_| "input.bin".into());
                                let spath = fdir.join(sname);
                                let mut companions = Vec::new();
                                let mut copied_bytes = 0u64;
                                let mut copied_files = 0u64;

                                // If ALL targets for this file share a prefix limit, we only need to copy up to max prefix.
                                let max_prefix = if targets.iter().all(|&s| slot_prefix_ref[s].is_some()) {
                                    targets
                                        .iter()
                                        .filter_map(|&s| slot_prefix_ref[s])
                                        .max()
                                } else {
                                    None
                                };
                                let mat_size =
                                    max_prefix.map_or(candidate.size, |l| candidate.size.min(l));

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
                                        validate_derived_content_path(data_dir_ref, source, content_path)
                                    {
                                        fs::copy(&resolved, &spath).is_ok()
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
                                    let c_ok = if max_prefix.is_some() {
                                        copy_staging_evidence_prefix_checked(
                                            &evidence_root,
                                            &original,
                                            candidate.size,
                                            mat_size,
                                            &spath,
                                            false,
                                        )
                                        .is_ok()
                                    } else {
                                        copy_staging_evidence(&evidence_root, &original, &spath).is_ok()
                                    };
                                    if c_ok && any_needs_companions {
                                        if let Some(base) = candidate.relative_path.file_name() {
                                            for suffix in ["-wal", "-shm", "-journal"] {
                                                let mut cname = base.to_os_string();
                                                cname.push(suffix);
                                                if let Ok(comp) =
                                                    open_staging_child(&evidence_root, parent, &cname)
                                                {
                                                    let ctarget = fdir.join(&cname);
                                                    if copy_staging_evidence(
                                                        &evidence_root,
                                                        &comp,
                                                        &ctarget,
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
                                    continue;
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
                                    staged_path: spath,
                                    companions,
                                    permit: Some(window_ref.clone()),
                                }))
                            };

                            let Some(entry) = shared_entry else { continue };
                            let base_meta = base_input_metadata(candidate);
                            let source_path = candidate
                                .relative_path
                                .to_string_lossy()
                                .replace('\\', "/");

                            // Fan out the ONE shared entry to ALL matching techniques!
                            for &slot_pos in targets {
                                let senders = &slot_senders_ref[slot_pos];
                                if senders.is_empty() {
                                    continue;
                                }
                                let seq = rr_ref[slot_pos].fetch_add(1, Ordering::Relaxed);
                                let shard_tx = &senders[seq % senders.len()];
                                let mut metadata = base_meta.clone();
                                if let Some(limit) = slot_prefix_ref[slot_pos] {
                                    let mat_len = candidate.size.min(limit);
                                    metadata.insert(
                                        "materialization".into(),
                                        json!({
                                            "kind": "prefix", "offset": 0, "length": mat_len,
                                            "logical_size": candidate.size,
                                        }),
                                    );
                                }
                                let staged = StagedInput {
                                    input_id: format!("in-{seq:06}"),
                                    worker_run_id: format!(
                                        "{}:stream-{}",
                                        slot_run_ids_ref[slot_pos],
                                        seq % senders.len()
                                    ),
                                    file_id: candidate.file_id.clone(),
                                    source_path: source_path.clone(),
                                    staged_path: entry.staged_path.clone(),
                                    companions: if slot_skip_comp_ref[slot_pos] {
                                        Vec::new()
                                    } else {
                                        entry.companions.clone()
                                    },
                                    metadata,
                                    derivation_depth: candidate.derivation_depth,
                                    content_sha256: candidate.content_sha256.clone(),
                                    ancestry_hashes: candidate.ancestry_hashes.clone(),
                                };
                                let _ = shard_tx.send(StreamEnvelope {
                                    staged,
                                    _lease: Some(entry.clone()),
                                });
                            }
                        }
                    });
                }
            });

            // Close all worker input channels so every persistent worker receives `finish` and exits cleanly!
            drop(slot_senders);
        });

        if matches!(opts.staging, StagingStrategy::SharedRefcounted) {
            let t_clean = Instant::now();
            let _ = fs::remove_dir_all(&shared_stage_root);
            perf_metrics::add_cleanup(t_clean.elapsed().as_nanos() as u64);
        }

        for (k, v) in mime_out.into_inner().unwrap() {
            discovered_mime.entry(k).or_default().extend(v);
        }
        for (tech_idx, mut record, outcome, err) in results.into_inner().unwrap() {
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

    fn finalize_streaming_technique(
        &self,
        technique: &mut ScheduledTechnique,
        outcome: TechniqueOutcome,
        failed: Option<String>,
        bulk_promote: bool,
    ) -> (TechniqueOutcome, bool) {
        if let Some(msg) = failed {
            technique.job.warning_count += 1;
            technique.run.warning_count = technique.job.warning_count;
            self.finish_technique(technique, "failed", "failed", &msg, Some(msg.clone()));
            return (outcome, false);
        }
        if outcome.processed == 0 || outcome.all_rejected() {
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
            "Processed {} inputs via persistent streaming worker and committed {} artifacts",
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
        sink_tx: Option<&mpsc::SyncSender<ArtifactBatch>>,
        mime_router: Option<(
            &Path,
            &[usize],
            &PreparedCatalogMatcher<'_, '_>,
            &Mutex<HashMap<usize, Vec<TechniqueCandidate>>>,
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
        let started = Instant::now();
        let deadline = started + timeout;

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

        let mut child = WorkerExecution::new(process, deadline);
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

        // Shared in-flight table populated by writer thread BEFORE sending `input` to worker,
        // and removed by reader loop on `complete`/`error` (which drops `SharedStagedEntry`!).
        let inflight: Arc<Mutex<HashMap<String, StreamEnvelope>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let total_sent = Arc::new(AtomicUsize::new(0));
        let writer_done = Arc::new(AtomicBool::new(false));

        let inflight_writer = inflight.clone();
        let total_sent_writer = total_sent.clone();
        let writer_done_flag = writer_done.clone();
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
                    let write_one = |env: StreamEnvelope,
                                         writer: &mut BufWriter<_>|
                     -> AppResult<()> {
                        let frame_id = env.staged.input_id.clone();
                        let frame_obj = env.staged.file_id.clone();
                        let frame_path = env.staged.staged_path.clone();
                        let frame_comp = env.staged.companions.clone();
                        let frame_meta = env.staged.metadata.clone();
                        {
                            inflight_writer
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(frame_id.clone(), env);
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
                    while let Ok(env) = input_rx.recv() {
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
                        // Flush whenever the currently queued burst drains so workers never stall!
                        writer.flush()?;
                    }
                    write_frame(&mut writer, &FinishFrame { frame_type: "finish" })?;
                    writer.flush()?;
                    writer_done_flag.store(true, Ordering::Release);
                    Ok(())
                })?,
        );

        let output_limit = technique
            .definition
            .manifest
            .limits
            .max_output_mb
            .saturating_mul(1024 * 1024)
            .min(MAX_PROTOCOL_OUTPUT_BYTES);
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

        let mut ready = false;
        let mut spawn_recorded = false;
        let mut stdout_done = false;
        let mut outcome = TechniqueOutcome::default();
        let mut sync_artifacts = PendingArtifacts::default();
        let mut async_rows: Vec<ArtifactRecord> = Vec::new();
        let mut async_oldest: Option<Instant> = None;
        let mut completed_count = 0usize;
        let mut fatal_error: Option<String> = None;
        let mut last_persist = Instant::now();
        let mut mime_match_scratch = Vec::new();

        let flush_async = |rows: &mut Vec<ArtifactRecord>,
                           oldest: &mut Option<Instant>,
                           tech: &mut ScheduledTechnique|
         -> AppResult<()> {
            if rows.is_empty() {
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
            *oldest = None;
            tx.send(batch)
                .map_err(|_| AppError::Unavailable("async duckdb sink closed".into()))?;
            tech.run.artifact_count += count;
            Ok(())
        };

        while !stdout_done {
            if started.elapsed() > timeout {
                let _ = child.kill();
                fatal_error = Some(format!("worker exceeded {}s timeout", timeout.as_secs()));
                break;
            }
            if sink_tx.is_some() {
                if !async_rows.is_empty()
                    && async_oldest.is_some_and(|t| t.elapsed() >= LIVE_ARTIFACT_BATCH_AGE)
                {
                    if let Err(err) = flush_async(&mut async_rows, &mut async_oldest, technique) {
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
            }

            match child
                .receiver
                .as_ref()
                .expect("receiver")
                .recv_timeout(Duration::from_millis(50))
            {
                Ok(ProtocolRead::Frame(frame)) => {
                    let ftype = frame
                        .get("type")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    match ftype {
                        "ready" => {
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

                            // Inline streaming MIME fan-out! If `file-type` just detected a trusted MIME,
                            // route directly into MIME-dependent techniques without DuckDB re-scan!
                            if let Some((root_path, dep_indices, matcher, out_map, cand_map)) =
                                mime_router
                                && let Some(detected_mime) =
                                    extract_trusted_detected_mime(&artifact)
                                && let Some(cand) = cand_map.get(&staged_input.file_id)
                            {
                                let sel_path = root_path.join(&cand.relative_path);
                                let prepared =
                                    PreparedFileMatch::new(&sel_path, &cand.relative_path);
                                matcher.matching_indices_into(
                                    &prepared,
                                    detected_mime,
                                    cand.size,
                                    &mut mime_match_scratch,
                                );
                                if !mime_match_scratch.is_empty() {
                                    let mut guard = out_map.lock().unwrap();
                                    for &mpos in &mime_match_scratch {
                                        guard
                                            .entry(dep_indices[mpos])
                                            .or_default()
                                            .push(cand.clone());
                                    }
                                }
                            }

                            if sink_tx.is_some() {
                                // Fast path: no redundant CountingWriter JSON serialization!
                                if async_rows.is_empty() {
                                    async_oldest = Some(Instant::now());
                                }
                                async_rows.push(artifact);
                                if async_rows.len() >= 1_000 {
                                    if let Err(err) =
                                        flush_async(&mut async_rows, &mut async_oldest, technique)
                                    {
                                        fatal_error = Some(err.to_string());
                                        let _ = child.kill();
                                        break;
                                    }
                                }
                                outcome.artifacts =
                                    technique.run.artifact_count + async_rows.len() as u64;
                            } else {
                                // Standard synchronous DuckDB flush path (Routes B, C1, C2).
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
                                }
                                if sync_artifacts.rows.is_empty() {
                                    sync_artifacts.deadline =
                                        Some(Instant::now() + LIVE_ARTIFACT_BATCH_AGE);
                                }
                                sync_artifacts.rows.push(artifact);
                                sync_artifacts.bytes = sync_artifacts.bytes.saturating_add(bytes);
                                if sync_artifacts.rows.len() >= self.config.ingest_batch_rows
                                    || sync_artifacts.bytes >= MAX_ARTIFACT_BATCH_BYTES
                                {
                                    if let Err(err) = sync_artifacts.flush(self, source, technique)
                                    {
                                        fatal_error = Some(err.to_string());
                                        let _ = child.kill();
                                        break;
                                    }
                                }
                                outcome.artifacts =
                                    technique.run.artifact_count + sync_artifacts.rows.len() as u64;
                            }
                        }
                        "warning" => {
                            outcome.warnings += 1;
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
                                    if removed.is_some() {
                                        completed_count += 1;
                                        outcome.rejected += 1;
                                        outcome.processed += 1;
                                        technique.job.processed += 1;
                                        technique.run.processed = technique.job.processed;
                                    }
                                }
                                outcome.warnings += 1;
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
                            // Dropping `removed` here immediately releases the staging lease / unlinks
                            // the staged file as soon as the last technique completes it!
                            let removed = inflight
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(input_id);
                            if removed.is_some() {
                                completed_count += 1;
                                outcome.processed += 1;
                                technique.job.processed += 1;
                                technique.run.processed = technique.job.processed;
                                if last_persist.elapsed() >= Duration::from_millis(250) {
                                    technique.job.message = format!(
                                        "Processed {} technique inputs",
                                        technique.job.processed
                                    );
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
        if fatal_error.is_none() {
            if sink_tx.is_some() {
                if let Err(err) = flush_async(&mut async_rows, &mut async_oldest, technique) {
                    fatal_error = Some(err.to_string());
                    let _ = child.kill();
                }
            } else if let Err(err) = sync_artifacts.flush(self, source, technique) {
                fatal_error = Some(err.to_string());
                let _ = child.kill();
            }
        }

        let status = wait_after_protocol(&mut child, deadline, || false);
        child.stop_io();
        let writer_res = child.writer.take().expect("writer").join();
        let reader_res = child.reader.take().expect("reader").join();
        let stderr_text = child
            .stderr_reader
            .take()
            .expect("stderr")
            .join()
            .unwrap_or_default();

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

fn techniques_id_placeholder_check(prefix_limit: Option<u64>, file_size: u64) -> bool {
    prefix_limit.is_some_and(|limit| file_size > limit)
}

/// Extracts high-confidence byte-signature MIME from a `file-type` artifact record
/// (matching the exact trust rule in `trusted_file_type_projection` in `analytics.rs`).
fn extract_trusted_detected_mime(row: &ArtifactRecord) -> Option<&str> {
    if row.parser_id != "org.martyrdom.file.type" || row.artifact_type != "file.type" {
        return None;
    }
    let attributes = row.details.get("attributes")?.as_object()?;
    let mime_type = attributes.get("mime_type")?.as_str()?;
    let confidence = attributes.get("confidence_score")?.as_i64()?;
    if !(80..=100).contains(&confidence) || mime_type.is_empty() || mime_type == "application/octet-stream" {
        return None;
    }
    Some(mime_type)
}
