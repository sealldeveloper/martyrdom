use std::{
    collections::HashSet,
    fs::{File, OpenOptions},
    path::Path,
    sync::{Arc, OnceLock},
};

use martyrdom_outbox::{CommitCoordinator, RunConsistency};

use crate::{
    analytics::{DuckDbAnalyticsStore, DynAnalyticsStore, OutboxAnalyticsAdapter},
    bitlocker::BitlockerLeases,
    commands::{database_lock_path, normalize_storage_path},
    config::Config,
    control::{DynControlStore, SqliteControlStore, now},
    error::{AppError, AppResult},
    events::{DynEventBus, EventBus},
    favicon::FaviconCache,
    image_content::TskImageContentReader,
    ingest::IngestService,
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
    pub(crate) bitlocker_leases: BitlockerLeases,
    pub(crate) favicon_cache: Arc<FaviconCache>,
    pub(crate) artifact_declaration_facets: Arc<OnceLock<Vec<ArtifactDeclarationFacet>>>,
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
        // Exclusive instance locks fence previous coordinators. No new work
        // can start until bootstrap returns, and committed batches are durable.
        sqlite_control.interrupt_orphaned_jobs()?;
        let mut durable_module_runs = Vec::new();
        let mut durable_sources = Vec::new();
        for case in control.list_cases()? {
            for source in control.list_sources(&case.id)? {
                durable_module_runs.extend(control.list_reconciliation_runs(&case.id, &source.id)?);
                durable_sources.push(source);
            }
        }
        analytics.reconcile_artifact_runs(&durable_module_runs)?;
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
        let events = Arc::new(EventBus::new(
            control.clone(),
            &config.control_db,
            config.event_backlog,
        )?);
        let technique_roots = config.technique_roots();
        if technique_roots.is_empty() {
            return Err(AppError::Internal(
                "no technique root is configured; set MARTYRDOM_TECHNIQUE_ROOT or MARTYRDOM_TECHNIQUE_DEV_ROOT".into(),
            ));
        }
        let techniques = Arc::new(TechniqueCatalog::discover(&technique_roots)?);
        let bitlocker_leases = BitlockerLeases::default();
        let image_content = Arc::new(
            TskImageContentReader::with_programs(
                config.data_dir.clone(),
                config
                    .tsk_icat_program
                    .as_ref()
                    .map(|program| program.as_os_str().to_owned())
                    .unwrap_or_else(|| crate::image::resolve_tsk_program("MARTYRDOM_TSK_ICAT", "icat")),
                config
                    .tsk_fls_program
                    .as_ref()
                    .map(|program| program.as_os_str().to_owned())
                    .unwrap_or_else(|| crate::image::resolve_tsk_program("MARTYRDOM_TSK_FLS", "fls")),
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
            bitlocker_leases,
            favicon_cache,
            artifact_declaration_facets: Arc::new(OnceLock::new()),
            registry,
            _instance_locks: instance_locks,
        })
    }

    pub(crate) fn registry(&self) -> Arc<RegistryApiService> {
        self.registry.clone()
    }
}

fn acquire_instance_locks(config: &Config) -> AppResult<Vec<File>> {
    let data_dir = normalize_storage_path(&config.data_dir)?;
    let control_db = normalize_storage_path(&config.control_db)?;
    let analytics_db = normalize_storage_path(&config.analytics_db)?;
    let candidates = [
        data_dir.join(".martyrdom.lock"),
        database_lock_path(&control_db),
        database_lock_path(&analytics_db),
    ];
    let mut seen = HashSet::new();
    let mut locks = Vec::new();
    for lock_path in candidates {
        if !seen.insert(lock_path.clone()) {
            continue;
        }
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        file.try_lock().map_err(|error| {
            AppError::Conflict(format!(
                "another Martyrdom process owns {}: {error}",
                lock_path.display()
            ))
        })?;
        locks.push(file);
    }
    Ok(locks)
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
