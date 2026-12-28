use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{File, OpenOptions},
    path::Path,
    sync::{Arc, Mutex, OnceLock},
};

use martyrdom_outbox::{CommitCoordinator, RunConsistency};

use crate::{
    analytics::{DuckDbAnalyticsStore, DynAnalyticsStore, OutboxAnalyticsAdapter},
    bitlocker::BitlockerLeases,
    commands::{database_lock_path, normalize_storage_path},
    config::Config,
    control::{DynControlStore, ResumableAnalysisJob, SqliteControlStore, now},
    error::{AppError, AppResult},
    events::{DynEventBus, EventBus},
    favicon::FaviconCache,
    image_content::TskImageContentReader,
    ingest::{IngestService, ScheduledTechnique, TechniqueRunConfig},
    models::ArtifactDeclarationFacet,
    plugins::TechniqueCatalog,
    registry::{RegistryApiService, build_registry_service},
};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub control: DynControlStore,
    pub(crate) sqlite_control: Arc<SqliteControlStore>,
    pub analytics: DynAnalyticsStore,
    pub events: DynEventBus,
    pub techniques: Arc<TechniqueCatalog>,
    pub ingest: IngestService,
    pub deletion: Arc<crate::deletion::DeletionService>,
    pub(crate) image_content: Arc<TskImageContentReader>,
    pub(crate) inline_containers: Arc<crate::inline_container::InlineContainerCache>,
    pub(crate) bitlocker_leases: BitlockerLeases,
    pub(crate) favicon_cache: Arc<FaviconCache>,
    pub(crate) artifact_declaration_facets: Arc<OnceLock<Vec<ArtifactDeclarationFacet>>>,
    pending_resumes: Arc<Mutex<Vec<ResumableAnalysisJob>>>,
    registry: Arc<RegistryApiService>,
    _instance_locks: Arc<Vec<File>>,
}

impl AppState {
    pub fn bootstrap(config: Config) -> AppResult<Self> {
        config.prepare()?;
        let instance_locks = Arc::new(acquire_instance_locks(&config)?);
        let config = Arc::new(config);
        let sqlite_control = Arc::new(SqliteControlStore::new(&config.control_db));
        let control: DynControlStore = sqlite_control.clone();
        control.initialize()?;
        let analytics: DynAnalyticsStore =
            Arc::new(DuckDbAnalyticsStore::new(&config.analytics_db));
        analytics.initialize()?;
        let favicon_cache = Arc::new(FaviconCache::new());
        // Recovery precedes outbox receipts, result reconciliation, event
        // dispatch, and derived replay: none may resurrect a deleted scope.
        crate::image_representation::recover_owned_conversions(&config.data_dir)?;
        let deletion = Arc::new(crate::deletion::DeletionService::new(
            config.clone(),
            sqlite_control.clone(),
            analytics.clone(),
            favicon_cache.clone(),
        )?);
        deletion.recover()?;
        reconcile_file_batch_outbox(&control, &analytics, &config.control_db)?;
        let technique_roots = config.technique_roots();
        if technique_roots.is_empty() {
            return Err(AppError::Internal(
                "no technique root is configured; set MARTYRDOM_TECHNIQUE_ROOT or MARTYRDOM_TECHNIQUE_DEV_ROOT".into(),
            ));
        }
        let techniques = Arc::new(TechniqueCatalog::discover(&technique_roots)?);
        // Exclusive instance locks fence previous coordinators. No new work
        // can start until bootstrap returns, and committed batches are durable.
        // Identify replayable in-progress analysis plans that can safely resume
        // across restarts, and mark everything else interrupted as before.
        let mut resumable_jobs = Vec::new();
        let mut keep_parent_ids = Vec::new();
        for candidate in sqlite_control.list_resumable_analysis_jobs()? {
            if can_resume_analysis_job(&candidate, &control, &deletion, &techniques)? {
                keep_parent_ids.push(candidate.parent.id.clone());
                resumable_jobs.push(candidate);
            }
        }
        let interrupted_orphans =
            sqlite_control.interrupt_non_resumable_orphaned_jobs(&keep_parent_ids)?;
        let active_run_ids: HashSet<String> = resumable_jobs
            .iter()
            .flat_map(|item| item.runs.iter())
            .filter(|run| {
                !matches!(
                    run.status.as_str(),
                    "complete" | "failed" | "skipped" | "cancelled"
                )
            })
            .map(|run| run.id.clone())
            .collect();
        // Reclaim orphaned technique staging directories before DuckDB
        // pruning/compaction so low-space volumes have headroom for compaction.
        cleanup_orphaned_technique_staging(&config.data_dir, &active_run_ids);
        let mut durable_module_runs = Vec::new();
        let mut durable_sources = Vec::new();
        for case in control.list_cases()? {
            for source in control.list_sources(&case.id)? {
                durable_module_runs.extend(control.list_reconciliation_runs(&case.id, &source.id)?);
                durable_sources.push(source);
            }
        }
        let runs_reconciled = analytics.reconcile_artifact_runs(&durable_module_runs)?;
        let pruned_rows = analytics.prune_and_compact_startup(&active_run_ids)?;
        let analytics_bytes = std::fs::metadata(&config.analytics_db)
            .map(|meta| meta.len())
            .unwrap_or(0);
        // On a clean restart with a large (>= 256 MiB) analytics DB where no
        // jobs were interrupted/resumed and no artifact runs changed, SQLite
        // source counts are already up to date; skip a full-table DuckDB scan
        // so the case list loads immediately.
        let needs_count_reconciliation = analytics_bytes < 256 * 1024 * 1024
            || interrupted_orphans > 0
            || !resumable_jobs.is_empty()
            || runs_reconciled
            || pruned_rows > 0;
        if needs_count_reconciliation {
            // One grouped analytics scan avoids reopening DuckDB and recounting
            // artifacts separately for every source in a multi-source case.
            let current_counts = if durable_sources.len() > 1 {
                Some(analytics.current_artifact_counts()?)
            } else {
                None
            };
            for mut source in durable_sources {
                let current_count = match &current_counts {
                    Some(counts) => counts
                        .get(&(source.case_id.clone(), source.id.clone()))
                        .copied()
                        .unwrap_or(0),
                    None => analytics.current_artifact_count(&source.case_id, &source.id)?,
                };
                if source.artifact_count != current_count {
                    source.artifact_count = current_count;
                    source.updated_at = now();
                    control.update_source(&source)?;
                }
            }
        }
        let events = Arc::new(EventBus::new(
            control.clone(),
            &config.control_db,
            config.event_backlog,
        )?);
        let bitlocker_leases = BitlockerLeases::default();
        let image_content = Arc::new(
            TskImageContentReader::with_optional_programs(
                config.data_dir.clone(),
                config
                    .tsk_icat_program
                    .as_ref()
                    .map(|program| program.as_os_str().to_owned()),
                config
                    .tsk_fls_program
                    .as_ref()
                    .map(|program| program.as_os_str().to_owned()),
            )
            .with_bitlocker_leases(bitlocker_leases.clone()),
        );
        let ingest = IngestService::new(
            control.clone(),
            analytics.clone(),
            events.clone(),
            config.clone(),
            image_content.clone(),
        )
        .with_activity(deletion.activity.clone())
        .with_bitlocker_leases(bitlocker_leases.clone());
        let registry = Arc::new(build_registry_service(
            analytics.clone(),
            control.clone(),
            image_content.clone(),
            &config.data_dir,
        )?);
        let inline_containers = Arc::new(crate::inline_container::InlineContainerCache::new(
            config.data_dir.join("inline-containers"),
        ));
        Ok(Self {
            config,
            control,
            sqlite_control,
            analytics,
            events,
            techniques,
            ingest,
            deletion,
            image_content,
            inline_containers,
            bitlocker_leases,
            favicon_cache,
            artifact_declaration_facets: Arc::new(OnceLock::new()),
            pending_resumes: Arc::new(Mutex::new(resumable_jobs)),
            registry,
            _instance_locks: instance_locks,
        })
    }

    pub(crate) fn registry(&self) -> Arc<RegistryApiService> {
        self.registry.clone()
    }

    /// Re-launches any replayable analysis jobs that were mid-run when the
    /// previous session closed or crashed, preserving `started_at`, `elapsed_ms`,
    /// completed sibling techniques, and exact-once per-input checkpoints.
    /// Must be called within an active Tokio runtime context.
    pub fn resume_interrupted_analyses(&self) -> AppResult<usize> {
        let pending = {
            let mut guard = self
                .pending_resumes
                .lock()
                .map_err(|_| AppError::Internal("pending_resumes lock poisoned".into()))?;
            std::mem::take(&mut *guard)
        };
        if pending.is_empty() {
            return Ok(0);
        }
        let mut resumed = 0usize;
        for item in pending {
            let Some(source) = self
                .control
                .get_source(&item.parent.case_id, &item.parent.data_source_id)?
            else {
                continue;
            };
            let volatility =
                match crate::ingest::memory::validated_config(&source.kind, None) {
                    Ok(v) => v,
                    Err(error) => {
                        tracing::warn!(
                            job_id = %item.parent.id,
                            error = %error,
                            "could not validate source config while resuming analysis"
                        );
                        continue;
                    }
                };
            let mut child_by_id: HashMap<String, crate::models::JobRecord> = item
                .children
                .into_iter()
                .map(|j| (j.id.clone(), j))
                .collect();
            let mut run_by_tech: HashMap<String, crate::models::ModuleRunRecord> = item
                .runs
                .into_iter()
                .map(|r| (r.technique_id.clone(), r))
                .collect();

            let mut ordered_tech_ids: Vec<String> = Vec::new();
            for tid in &item.plan.technique_ids {
                if run_by_tech.contains_key(tid) {
                    ordered_tech_ids.push(tid.clone());
                }
            }
            for tid in run_by_tech.keys() {
                if !ordered_tech_ids.contains(tid) {
                    ordered_tech_ids.push(tid.clone());
                }
            }

            let resolved = match self
                .techniques
                .resolve_selection(Some(&ordered_tech_ids), &source.kind)
            {
                Ok(defs) => defs,
                Err(error) => {
                    tracing::warn!(
                        job_id = %item.parent.id,
                        error = %error,
                        "could not resolve techniques while resuming analysis"
                    );
                    continue;
                }
            };
            let def_by_id: HashMap<String, crate::plugins::TechniqueDefinition> = resolved
                .into_iter()
                .map(|d| (d.manifest.id.clone(), d))
                .collect();

            let mut scheduled = Vec::with_capacity(ordered_tech_ids.len());
            let mut valid = true;
            for tid in ordered_tech_ids {
                let Some(mut run) = run_by_tech.remove(&tid) else {
                    valid = false;
                    break;
                };
                let Some(mut job) = child_by_id.remove(&run.job_id) else {
                    valid = false;
                    break;
                };
                let Some(definition) = def_by_id.get(&tid).cloned() else {
                    valid = false;
                    break;
                };

                let terminal = matches!(
                    run.status.as_str(),
                    "complete" | "failed" | "skipped" | "cancelled"
                );
                if !terminal {
                    // Prune any uncommitted DuckDB rows whose inputs were not
                    // durably checkpointed before the previous exit so resumed
                    // execution produces exact-once artifacts.
                    let checkpointed = self.control.list_completed_inputs(&run.id)?;
                    let kept_artifacts = self.analytics.prune_uncheckpointed_run_artifacts(
                        &source.case_id,
                        &source.id,
                        &run.id,
                        &checkpointed,
                    )?;
                    run.artifact_count = kept_artifacts;
                    run.processed = checkpointed.len() as u64;
                    job.processed = run.processed;
                    if job.phase == "paused" || job.status == "running" {
                        job.phase = "resuming".into();
                    }
                    let stale_stage = self
                        .config
                        .data_dir
                        .join("cases")
                        .join(&source.case_id)
                        .join("sources")
                        .join(&source.id)
                        .join("techniques")
                        .join(&run.id);
                    if stale_stage.exists() {
                        let _ = std::fs::remove_dir_all(&stale_stage);
                    }
                    self.control.update_job(&job)?;
                    self.control.update_module_run(&run)?;
                }

                let run_config = if tid == "org.martyrdom.browser.firefox" {
                    TechniqueRunConfig::firefox(None, item.plan.firefox_decrypt_logins)
                } else if tid == "org.martyrdom.browser.chromium" {
                    TechniqueRunConfig::chromium(
                        None,
                        None,
                        item.plan.chromium_decrypt_secrets,
                        item.plan.chromium_platform.clone(),
                        BTreeMap::new(),
                        false,
                    )
                } else if tid == "org.martyrdom.chat.electron-secrets" {
                    TechniqueRunConfig::electron(
                        None,
                        None,
                        item.plan.electron_decrypt_secrets,
                        item.plan.electron_platform.clone(),
                        BTreeMap::new(),
                        false,
                    )
                } else if tid == "org.martyrdom.chat.zoom-native-db" {
                    TechniqueRunConfig::zoom(item.plan.zoom_decrypt, BTreeMap::new())
                } else {
                    TechniqueRunConfig::for_source(&tid, &volatility)
                };

                scheduled.push(ScheduledTechnique {
                    definition,
                    job,
                    run,
                    run_config,
                });
            }

            if !valid || scheduled.is_empty() {
                continue;
            }

            let mut parent = item.parent;
            parent.status = "running".into();
            parent.phase = "resuming".into();
            self.control.update_job(&parent)?;
            self.ingest.start_analysis(source, parent.clone(), scheduled)?;
            tracing::info!(
                job_id = %parent.id,
                case_id = %parent.case_id,
                elapsed_ms = parent.elapsed_ms,
                "resumed interrupted analysis job"
            );
            resumed += 1;
        }
        Ok(resumed)
    }
}

fn can_resume_analysis_job(
    candidate: &ResumableAnalysisJob,
    control: &DynControlStore,
    deletion: &crate::deletion::DeletionService,
    techniques: &TechniqueCatalog,
) -> AppResult<bool> {
    if !candidate.plan.replayable || candidate.runs.is_empty() {
        return Ok(false);
    }
    let Some(case) = control.get_case(&candidate.parent.case_id)? else {
        return Ok(false);
    };
    if case.status != "open" {
        return Ok(false);
    }
    let Some(source) =
        control.get_source(&candidate.parent.case_id, &candidate.parent.data_source_id)?
    else {
        return Ok(false);
    };
    if source.status != "ready" {
        return Ok(false);
    }
    if deletion.pending(&case.id, Some(&source.id))? {
        return Ok(false);
    }
    if source.kind == "directory" && !Path::new(&source.canonical_path).is_dir() {
        return Ok(false);
    }
    let child_ids: HashSet<&str> = candidate.children.iter().map(|j| j.id.as_str()).collect();
    let mut tech_ids = Vec::with_capacity(candidate.runs.len());
    for run in &candidate.runs {
        if !child_ids.contains(run.job_id.as_str()) {
            return Ok(false);
        }
        tech_ids.push(run.technique_id.clone());
    }
    let Ok(resolved) = techniques.resolve_selection(Some(&tech_ids), &source.kind) else {
        return Ok(false);
    };
    let version_by_id: HashMap<&str, &str> = resolved
        .iter()
        .map(|d| (d.manifest.id.as_str(), d.manifest.version.as_str()))
        .collect();
    for run in &candidate.runs {
        let Some(&installed_ver) = version_by_id.get(run.technique_id.as_str()) else {
            return Ok(false);
        };
        let unfinished = !matches!(
            run.status.as_str(),
            "complete" | "failed" | "skipped" | "cancelled"
        );
        if unfinished && installed_ver != run.technique_version {
            return Ok(false);
        }
    }
    Ok(true)
}

fn acquire_instance_locks(config: &Config) -> AppResult<Vec<File>> {
    let data_dir = normalize_storage_path(&config.data_dir)?;
    let control_db = normalize_storage_path(&config.control_db)?;
    let analytics_db = normalize_storage_path(&config.analytics_db)?;
    let mut unique_paths = Vec::new();
    let mut seen = HashSet::new();
    for lock_path in [
        data_dir.join(".martyrdom.lock"),
        database_lock_path(&control_db),
        database_lock_path(&analytics_db),
    ] {
        if seen.insert(lock_path.clone()) {
            unique_paths.push(lock_path);
        }
    }
    // Briefly retry lock acquisition (up to ~1.5s) so a fast close-and-reopen
    // succeeds seamlessly while the exiting process finishes flushing DuckDB
    // and releasing its workspace locks.
    const MAX_ATTEMPTS: usize = 15;
    for attempt in 0..MAX_ATTEMPTS {
        let mut locks = Vec::with_capacity(unique_paths.len());
        let mut conflict: Option<AppError> = None;
        for lock_path in &unique_paths {
            if let Some(parent) = lock_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(lock_path)?;
            if let Err(error) = file.try_lock() {
                conflict = Some(AppError::Conflict(format!(
                    "another Martyrdom process owns {}: {error}",
                    lock_path.display()
                )));
                break;
            }
            locks.push(file);
        }
        if let Some(err) = conflict {
            drop(locks);
            if attempt + 1 < MAX_ATTEMPTS {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
            return Err(err);
        }
        return Ok(locks);
    }
    unreachable!("loop always returns on final attempt")
}

fn reconcile_file_batch_outbox(
    control: &DynControlStore,
    analytics: &DynAnalyticsStore,
    control_path: &Path,
) -> AppResult<()> {
    let outbox_control = martyrdom_outbox::ControlStore::new(control_path);
    outbox_control
        .initialize()
        .map_err(|error| AppError::Internal(format!("transactional outbox: {error}")))?;
    let adapter = Arc::new(OutboxAnalyticsAdapter::new(analytics.clone()));
    let coordinator = CommitCoordinator::new(adapter, outbox_control);
    for case in control.list_cases()? {
        let jobs: Vec<_> = control
            .list_jobs(&case.id)?
            .into_iter()
            .filter(|job| job.technique_id.is_none())
            .collect();
        // Read the same latest-receipt query in job order on one DuckDB connection.
        // If prefetch fails, retain the original per-run inspection and its error order.
        let latest = (jobs.len() > 1)
            .then(|| {
                let ids: Vec<_> = jobs.iter().map(|job| job.id.as_str()).collect();
                analytics.outbox_latest_receipts(&ids).ok()
            })
            .flatten()
            .filter(|receipts| receipts.len() == jobs.len());
        for (index, mut job) in jobs.into_iter().enumerate() {
            let state = match latest.as_ref().and_then(|receipts| receipts.get(index)) {
                Some(receipt) => coordinator.inspect_run_with_latest(&job.id, receipt.clone()),
                None => coordinator.inspect_run(&job.id),
            }
            .map_err(|error| AppError::Internal(format!("transactional outbox: {error}")))?;
            match state.consistency {
                RunConsistency::Empty | RunConsistency::InSync => continue,
                RunConsistency::AnalyticsAhead => {
                    let mut after = state
                        .checkpoint
                        .as_ref()
                        .map_or(0, |checkpoint| checkpoint.last_sequence);
                    let mut pages = 0_usize;
                    loop {
                        pages += 1;
                        if pages > 100 {
                            return Err(AppError::Internal(format!(
                                "file-batch reconciliation for job {} exceeded 100 pages",
                                job.id
                            )));
                        }
                        let receipts = analytics.outbox_receipts_after(&job.id, after, 1_000)?;
                        if receipts.is_empty() {
                            break;
                        }
                        for receipt in receipts {
                            if receipt.id.sequence != after.saturating_add(1) {
                                return Err(AppError::Internal(format!(
                                    "file-batch receipt gap for job {}: expected {}, received {}",
                                    job.id,
                                    after.saturating_add(1),
                                    receipt.id.sequence
                                )));
                            }
                            let applied = control.apply_file_batch_receipt(&receipt, &job)?;
                            job.processed = applied.checkpoint.processed_rows;
                            job.message = format!(
                                "Committed {} entries (watermark {})",
                                job.processed, applied.checkpoint.analytics_watermark
                            );
                            after = receipt.id.sequence;
                        }
                        if analytics
                            .outbox_latest_receipt(&job.id)?
                            .is_none_or(|latest| latest.id.sequence <= after)
                        {
                            break;
                        }
                    }
                    let recovered = coordinator.inspect_run(&job.id).map_err(|error| {
                        AppError::Internal(format!("transactional outbox: {error}"))
                    })?;
                    if recovered.consistency != RunConsistency::InSync {
                        return Err(AppError::Internal(format!(
                            "file-batch reconciliation for job {} did not converge: {:?}",
                            job.id, recovered.consistency
                        )));
                    }
                }
                RunConsistency::AnalyticsMissing
                | RunConsistency::Diverged
                | RunConsistency::ProjectionGenerationChanged => {
                    return Err(AppError::Internal(format!(
                        "file-batch projection for job {} is not safely recoverable: {:?}",
                        job.id, state.consistency
                    )));
                }
            }
        }
    }
    Ok(())
}

fn is_ulid_like(name: &str) -> bool {
    name.len() == 26 && name.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Removes orphaned ephemeral staging directories left inside
/// `<data_dir>/cases/*/sources/*/techniques/` by previous crashed or killed
/// sessions. Never touches `derived/` or non-staging files.
fn cleanup_orphaned_technique_staging(
    data_dir: &Path,
    active_run_ids: &HashSet<String>,
) -> usize {
    let cases_dir = data_dir.join("cases");
    let Ok(case_entries) = std::fs::read_dir(&cases_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for case_entry in case_entries.flatten() {
        let sources_dir = case_entry.path().join("sources");
        let Ok(source_entries) = std::fs::read_dir(&sources_dir) else {
            continue;
        };
        for source_entry in source_entries.flatten() {
            let techniques_dir = source_entry.path().join("techniques");
            let Ok(stage_entries) = std::fs::read_dir(&techniques_dir) else {
                continue;
            };
            for stage_entry in stage_entries.flatten() {
                let Ok(file_type) = stage_entry.file_type() else {
                    continue;
                };
                if !file_type.is_dir() || file_type.is_symlink() {
                    continue;
                }
                let name = stage_entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                let should_remove = name_str.starts_with("shared-stream-")
                    || name_str == "favicon-preview"
                    || (is_ulid_like(name_str) && !active_run_ids.contains(name_str));
                if !should_remove {
                    continue;
                }
                match std::fs::remove_dir_all(stage_entry.path()) {
                    Ok(()) => removed += 1,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        tracing::warn!(
                            path = %stage_entry.path().display(),
                            error = %err,
                            "could not remove orphaned technique staging directory"
                        );
                    }
                }
            }
        }
    }
    if removed > 0 {
        tracing::info!(
            removed_dirs = removed,
            "cleaned orphaned technique staging directories on startup"
        );
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_orphaned_technique_staging_preserves_active_and_derived() {
        let dir = tempfile::tempdir().unwrap();
        let source_root = dir.path().join("cases/CASE1/sources/SRC1");
        let derived = source_root.join("derived/file1");
        let tech_root = source_root.join("techniques");
        let active_run = "01MA9NJHKFCMV4SWXTSVFRQMS7";
        let dead_run = "01MA5G8HYB1RG6HNXG2MRST7D4";
        let shared = tech_root.join("shared-stream-01MA8VTMZC0S6M48VGP042ZAYX");
        let favicon = tech_root.join("favicon-preview/abc123");
        let custom_keep = tech_root.join("custom-non-ulid");

        std::fs::create_dir_all(&derived).unwrap();
        std::fs::write(derived.join("extracted.bin"), b"keep").unwrap();
        std::fs::create_dir_all(tech_root.join(active_run)).unwrap();
        std::fs::create_dir_all(tech_root.join(dead_run)).unwrap();
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::write(shared.join("chunk.bin"), b"stale").unwrap();
        std::fs::create_dir_all(&favicon).unwrap();
        std::fs::create_dir_all(&custom_keep).unwrap();

        let mut active = HashSet::new();
        active.insert(active_run.to_string());

        let removed = cleanup_orphaned_technique_staging(dir.path(), &active);
        assert_eq!(removed, 3);
        assert!(derived.join("extracted.bin").exists());
        assert!(tech_root.join(active_run).exists());
        assert!(custom_keep.exists());
        assert!(!tech_root.join(dead_run).exists());
        assert!(!shared.exists());
        assert!(!tech_root.join("favicon-preview").exists());
    }
}
