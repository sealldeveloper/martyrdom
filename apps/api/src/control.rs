use std::{
    collections::{BTreeSet, HashSet},
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use chrono::{Duration, SecondsFormat, Utc};
use martyrdom_outbox::{AnalyticsReceipt, ControlApply, EventPayload, OutboxError};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::Value;

use crate::{
    error::{AppError, AppResult},
    models::{
        AnalysisPlanRecord, AuditEventRecord, CaseEvent, CaseRecord, DataSourceRecord,
        DerivedImportRecord, JobRecord, ModuleRunRecord, UpdateCase,
    },
    portability::PortableControlSnapshot,
};

const MAX_CASES: i64 = 200;
const MAX_IDLE_CONNECTIONS: usize = 8;
const PREPARED_STATEMENT_CACHE_CAPACITY: usize = 64;
// Count from the covering source index without grouping the joined case rows.
const CASE_BY_ID: &str = "SELECT c.id,c.name,c.number,c.examiner,c.description,c.created_at,c.updated_at,c.status,\
    (SELECT COUNT(s.id) FROM data_sources s WHERE s.case_id=c.id) FROM cases c WHERE c.id=?";
const MAX_SOURCES_PER_CASE: i64 = 500;
const MAX_JOBS_PER_CASE: i64 = 500;
const MAX_AUDIT_EVENTS_PER_CASE: usize = 200;

const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('version', '1');

CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    number TEXT NOT NULL DEFAULT '',
    examiner TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cases_updated ON cases(updated_at DESC, id);

CREATE TABLE IF NOT EXISTS data_sources (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    path TEXT NOT NULL,
    canonical_path TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    file_count INTEGER NOT NULL DEFAULT 0,
    artifact_count INTEGER NOT NULL DEFAULT 0,
    technique_ids_json TEXT NOT NULL DEFAULT '[]',
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sources_case ON data_sources(case_id, created_at, id);

CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    data_source_id TEXT NOT NULL REFERENCES data_sources(id) ON DELETE CASCADE,
    technique_id TEXT,
    technique_version TEXT,
    parent_job_id TEXT REFERENCES jobs(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    phase TEXT NOT NULL,
    processed INTEGER NOT NULL DEFAULT 0,
    total INTEGER,
    warning_count INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    error TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    elapsed_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_jobs_case ON jobs(case_id, created_at DESC, id);
CREATE INDEX IF NOT EXISTS idx_jobs_source ON jobs(data_source_id, created_at, id);

CREATE TABLE IF NOT EXISTS analysis_plans (
    job_id TEXT PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    data_source_id TEXT NOT NULL REFERENCES data_sources(id) ON DELETE CASCADE,
    technique_ids_json TEXT NOT NULL,
    technique_versions_json TEXT NOT NULL,
    firefox_decrypt_logins INTEGER NOT NULL DEFAULT 0,
    chromium_decrypt_secrets INTEGER NOT NULL DEFAULT 0,
    chromium_platform TEXT NOT NULL DEFAULT 'auto',
    electron_decrypt_secrets INTEGER NOT NULL DEFAULT 0,
    electron_platform TEXT NOT NULL DEFAULT 'auto',
    zoom_decrypt INTEGER NOT NULL DEFAULT 0,
    replayable INTEGER NOT NULL DEFAULT 1,
    replay_block_reason TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_analysis_plans_case_source ON analysis_plans(case_id,data_source_id,created_at,job_id);

CREATE TABLE IF NOT EXISTS event_journal (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_case_sequence ON event_journal(case_id, sequence);

CREATE TABLE IF NOT EXISTS module_runs (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    data_source_id TEXT NOT NULL REFERENCES data_sources(id) ON DELETE CASCADE,
    job_id TEXT REFERENCES jobs(id) ON DELETE CASCADE,
    module_id TEXT NOT NULL,
    module_version TEXT NOT NULL,
    config_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    processed INTEGER NOT NULL DEFAULT 0,
    artifact_count INTEGER NOT NULL DEFAULT 0,
    warning_count INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    started_at TEXT,
    completed_at TEXT,
    error TEXT,
    elapsed_ms INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS technique_checkpoints (
    module_run_id TEXT NOT NULL REFERENCES module_runs(id) ON DELETE CASCADE,
    file_id TEXT NOT NULL,
    PRIMARY KEY (module_run_id, file_id)
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,
    action TEXT NOT NULL,
    subject_id TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_events_case_id ON audit_events(case_id,id DESC);

CREATE TABLE IF NOT EXISTS derived_imports (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    data_source_id TEXT NOT NULL REFERENCES data_sources(id) ON DELETE CASCADE,
    parent_file_id TEXT NOT NULL,
    child_file_id TEXT NOT NULL,
    module_run_id TEXT NOT NULL,
    worker_run_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    relationship TEXT NOT NULL,
    original_name TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    source_path TEXT NOT NULL,
    final_path TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    source_offset INTEGER,
    source_length INTEGER,
    depth INTEGER NOT NULL,
    ancestry_hashes_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    error TEXT,
    UNIQUE(module_run_id, worker_run_id, input_id, relative_path, sha256)
);
CREATE INDEX IF NOT EXISTS idx_derived_imports_status ON derived_imports(status, created_at, id);
"#;

pub fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn next_case_timestamp(current: &str) -> String {
    let now = Utc::now();
    let current = chrono::DateTime::parse_from_rfc3339(current)
        .ok()
        .map(|value| value.with_timezone(&Utc));
    let timestamp = match current {
        Some(current) if current >= now => current
            .checked_add_signed(Duration::milliseconds(1))
            .unwrap_or(now),
        _ => now,
    };
    timestamp.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn ensure_case_open(connection: &Connection, case_id: &str) -> AppResult<()> {
    let status = connection
        .query_row("SELECT status FROM cases WHERE id=?", [case_id], |row| {
            row.get::<_, String>(0)
        })
        .optional()?;
    match status.as_deref() {
        None => Err(AppError::NotFound("case".into())),
        Some("open") => Ok(()),
        Some("closed") => Err(AppError::Conflict(
            "case is closed; reopen it before starting new work".into(),
        )),
        Some(status) => Err(AppError::Conflict(format!(
            "case has unsupported lifecycle status '{status}'"
        ))),
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ResumableAnalysisJob {
    pub plan: AnalysisPlanRecord,
    pub parent: JobRecord,
    pub children: Vec<JobRecord>,
    pub runs: Vec<ModuleRunRecord>,
}

pub trait ControlStore: Send + Sync {
    fn initialize(&self) -> AppResult<()>;
    fn create_case(&self, record: &CaseRecord) -> AppResult<()>;
    fn list_cases(&self) -> AppResult<Vec<CaseRecord>>;
    fn get_case(&self, id: &str) -> AppResult<Option<CaseRecord>>;
    fn update_case(&self, id: &str, update: &UpdateCase) -> AppResult<CaseRecord>;
    fn list_audit_events(&self, case_id: &str, limit: usize) -> AppResult<Vec<AuditEventRecord>>;
    fn portable_control_snapshot(&self, case_id: &str) -> AppResult<PortableControlSnapshot>;
    fn record_case_audit(&self, case_id: &str, action: &str, details: &Value) -> AppResult<()>;
    fn import_portable_case(
        &self,
        case: &CaseRecord,
        sources: &[DataSourceRecord],
        audit_details: &Value,
    ) -> AppResult<CaseRecord>;
    fn rollback_portable_case(&self, case_id: &str) -> AppResult<()>;
    fn create_source(&self, record: &DataSourceRecord) -> AppResult<()>;
    fn create_source_with_plan(
        &self,
        source: &DataSourceRecord,
        ingest_job: &JobRecord,
        technique_jobs: &[JobRecord],
        module_runs: &[ModuleRunRecord],
    ) -> AppResult<()>;
    fn update_source(&self, record: &DataSourceRecord) -> AppResult<()>;
    /// Merges analysis summary fields without replacing independent source metadata.
    fn merge_analysis_source_summary(
        &self,
        case_id: &str,
        source_id: &str,
        added_files: u64,
        artifact_count: u64,
        technique_ids: &[String],
        updated_at: &str,
    ) -> AppResult<DataSourceRecord>;
    fn create_analysis_plan(
        &self,
        analysis_job: &JobRecord,
        technique_jobs: &[JobRecord],
        module_runs: &[ModuleRunRecord],
        replay: &AnalysisPlanRecord,
    ) -> AppResult<()>;
    fn list_sources(&self, case_id: &str) -> AppResult<Vec<DataSourceRecord>>;
    fn get_source(&self, case_id: &str, id: &str) -> AppResult<Option<DataSourceRecord>>;
    fn create_job(&self, record: &JobRecord) -> AppResult<()>;
    fn update_job(&self, record: &JobRecord) -> AppResult<()>;
    /// Advances `elapsed_ms` monotonically for a currently running job without
    /// modifying status, phase, processed counts, or messages.
    fn update_job_elapsed(&self, job_id: &str, elapsed_ms: u64) -> AppResult<()>;
    fn refresh_parent_job_progress(&self, parent_job_id: &str) -> AppResult<()>;
    /// Applies a file-batch receipt, advances job progress, and creates the
    /// durable batch event in one SQLite transaction.
    fn apply_file_batch_receipt(
        &self,
        receipt: &AnalyticsReceipt,
        job: &JobRecord,
    ) -> AppResult<ControlApply>;
    fn get_job(
        &self,
        case_id: &str,
        data_source_id: &str,
        id: &str,
    ) -> AppResult<Option<JobRecord>>;
    fn list_jobs(&self, case_id: &str) -> AppResult<Vec<JobRecord>>;
    fn technique_coverage(&self, case_id: &str) -> AppResult<Vec<JobRecord>>;
    fn get_analysis_plan(
        &self,
        case_id: &str,
        data_source_id: &str,
        job_id: &str,
    ) -> AppResult<Option<AnalysisPlanRecord>>;
    fn list_analysis_plans(
        &self,
        case_id: &str,
        data_source_id: Option<&str>,
    ) -> AppResult<Vec<AnalysisPlanRecord>>;
    fn list_progress_jobs(
        &self,
        case_id: &str,
        data_source_id: Option<&str>,
        limit: usize,
    ) -> AppResult<Vec<JobRecord>>;
    fn list_case_module_runs(
        &self,
        case_id: &str,
        data_source_id: Option<&str>,
        limit: usize,
    ) -> AppResult<Vec<ModuleRunRecord>>;
    fn event_watermark(&self, case_id: &str) -> AppResult<u64>;
    fn update_module_run(&self, record: &ModuleRunRecord) -> AppResult<()>;
    /// Atomically persists technique progress and both ordered durable events.
    /// Callers broadcast only the returned, already committed events.
    fn persist_technique_progress(
        &self,
        job: &JobRecord,
        run: &ModuleRunRecord,
    ) -> AppResult<(CaseEvent, CaseEvent)>;
    fn list_module_runs(
        &self,
        case_id: &str,
        data_source_id: &str,
    ) -> AppResult<Vec<ModuleRunRecord>>;
    /// Unbounded-by-history startup input: one latest completed run per module,
    /// or one non-completed run to preserve a module key with no successful run.
    fn list_reconciliation_runs(
        &self,
        case_id: &str,
        data_source_id: &str,
    ) -> AppResult<Vec<ModuleRunRecord>>;
    /// Durably records completed input `file_id`s for an in-progress module run
    /// after their artifacts are committed, enabling intra-technique resume.
    fn record_completed_inputs(&self, module_run_id: &str, file_ids: &[String]) -> AppResult<()> {
        let _ = (module_run_id, file_ids);
        Ok(())
    }
    /// Returns all previously checkpointed input `file_id`s for a resuming run.
    fn list_completed_inputs(&self, module_run_id: &str) -> AppResult<HashSet<String>> {
        let _ = module_run_id;
        Ok(HashSet::new())
    }
    /// Removes per-input checkpoints once a module run reaches a terminal state.
    fn clear_completed_inputs(&self, module_run_id: &str) -> AppResult<()> {
        let _ = module_run_id;
        Ok(())
    }
    fn append_event(
        &self,
        case_id: &str,
        event_type: &str,
        payload: &Value,
    ) -> AppResult<CaseEvent>;
    fn events_after(&self, case_id: &str, sequence: u64, limit: usize)
    -> AppResult<Vec<CaseEvent>>;
    fn recent_events(&self, case_id: &str, limit: usize) -> AppResult<Vec<CaseEvent>>;
    fn reserve_derived_imports(&self, records: &[DerivedImportRecord]) -> AppResult<()>;
    fn complete_derived_imports(&self, ids: &[String]) -> AppResult<()>;
    fn fail_derived_imports(&self, ids: &[String], error: &str) -> AppResult<()>;
    fn pending_derived_imports(&self) -> AppResult<Vec<DerivedImportRecord>>;
}

#[derive(Debug)]
struct PooledConnection {
    connection: Option<Connection>,
    pool: Arc<Mutex<Vec<Connection>>>,
    reusable: bool,
}

impl PooledConnection {
    fn new(connection: Connection, pool: Arc<Mutex<Vec<Connection>>>) -> Self {
        Self {
            connection: Some(connection),
            pool,
            reusable: true,
        }
    }

    fn discard(&mut self) {
        self.reusable = false;
        self.connection.take();
    }
}

impl Deref for PooledConnection {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        self.connection
            .as_ref()
            .expect("pooled connection is present while borrowed")
    }
}

impl DerefMut for PooledConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.connection
            .as_mut()
            .expect("pooled connection is present while borrowed")
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        let Some(connection) = self.connection.take() else {
            return;
        };
        if !self.reusable || std::thread::panicking() || !connection.is_autocommit() {
            return;
        }
        if let Ok(mut idle) = self.pool.lock()
            && idle.len() < MAX_IDLE_CONNECTIONS
        {
            idle.push(connection);
        }
    }
}

#[derive(Debug, Clone)]
pub struct SqliteControlStore {
    path: PathBuf,
    pool: Arc<Mutex<Vec<Connection>>>,
    outbox: Arc<martyrdom_outbox::ControlStore>,
}

impl SqliteControlStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let outbox = Arc::new(martyrdom_outbox::ControlStore::new(&path));
        Self {
            path,
            pool: Arc::new(Mutex::new(Vec::new())),
            outbox,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn clear_pool(&self) {
        if let Ok(mut idle) = self.pool.lock() {
            idle.clear();
        }
    }

    fn open_connection(&self) -> AppResult<Connection> {
        let connection = Connection::open(&self.path)?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "synchronous", "NORMAL")?;
        connection.pragma_update(None, "busy_timeout", 30_000)?;
        connection.set_prepared_statement_cache_capacity(PREPARED_STATEMENT_CACHE_CAPACITY);
        Ok(connection)
    }

    fn connect(&self) -> AppResult<PooledConnection> {
        if let Ok(mut idle) = self.pool.lock()
            && let Some(connection) = idle.pop()
        {
            return Ok(PooledConnection::new(connection, Arc::clone(&self.pool)));
        }
        let connection = self.open_connection()?;
        Ok(PooledConnection::new(connection, Arc::clone(&self.pool)))
    }

    fn with_connection<T>(&self, f: impl FnOnce(&mut Connection) -> AppResult<T>) -> AppResult<T> {
        let mut pooled = self.connect()?;
        let result = f(&mut pooled);
        if result.is_err() {
            pooled.discard();
        }
        result
    }

    /// Only after exclusive application locks and durable batch recovery. The
    /// coordinator does not resume in-memory queues from a previous process.
    #[allow(dead_code)]
    pub(crate) fn interrupt_orphaned_jobs(&self) -> AppResult<()> {
        self.interrupt_non_resumable_orphaned_jobs(&[]).map(|_| ())
    }

    /// Finds every replayable analysis run that was still `queued` or `running`
    /// on an open case when the previous application session ended.
    pub(crate) fn list_resumable_analysis_jobs(&self) -> AppResult<Vec<ResumableAnalysisJob>> {
        self.with_connection(|db| {
            let mut stmt = db.prepare(
                "SELECT j.id,j.case_id,j.data_source_id,j.technique_id,j.technique_version,j.parent_job_id,
                        j.status,j.phase,j.processed,j.total,j.warning_count,j.message,j.error,
                        j.created_at,j.started_at,j.completed_at,COALESCE(j.elapsed_ms,0)
                   FROM jobs j
                   JOIN analysis_plans p ON p.job_id=j.id AND p.case_id=j.case_id AND p.data_source_id=j.data_source_id
                   JOIN cases c ON c.id=j.case_id
                  WHERE j.parent_job_id IS NULL
                    AND j.status IN ('queued','running')
                    AND p.replayable = 1
                    AND c.status = 'open'
                  ORDER BY j.created_at, j.id",
            )?;
            let parents = stmt
                .query_map([], map_job)?
                .collect::<Result<Vec<_>, _>>()?;
            let mut results = Vec::new();
            for parent in parents {
                let Some(plan_row) = db
                    .query_row(
                        "SELECT job_id,case_id,data_source_id,technique_ids_json,technique_versions_json,
                                firefox_decrypt_logins,chromium_decrypt_secrets,chromium_platform,
                                electron_decrypt_secrets,electron_platform,replayable,replay_block_reason,
                                created_at,zoom_decrypt
                           FROM analysis_plans WHERE case_id=? AND data_source_id=? AND job_id=?",
                        params![parent.case_id, parent.data_source_id, parent.id],
                        map_analysis_plan,
                    )
                    .optional()?
                else {
                    continue;
                };
                let plan = decode_analysis_plan(plan_row)?;
                let mut child_stmt = db.prepare(
                    "SELECT id,case_id,data_source_id,technique_id,technique_version,parent_job_id,
                            status,phase,processed,total,warning_count,message,error,
                            created_at,started_at,completed_at,COALESCE(elapsed_ms,0)
                       FROM jobs WHERE case_id=? AND data_source_id=? AND parent_job_id=?
                      ORDER BY created_at, id",
                )?;
                let children = child_stmt
                    .query_map(
                        params![parent.case_id, parent.data_source_id, parent.id],
                        map_job,
                    )?
                    .collect::<Result<Vec<_>, _>>()?;
                let mut run_stmt = db.prepare(
                    "SELECT m.id,m.case_id,m.data_source_id,COALESCE(m.job_id,''),m.module_id,
                            m.module_version,m.status,m.processed,m.artifact_count,m.warning_count,
                            m.message,m.error,m.created_at,m.started_at,m.completed_at,COALESCE(m.elapsed_ms,0)
                       FROM module_runs m
                       JOIN jobs j ON j.id=m.job_id
                      WHERE m.case_id=? AND m.data_source_id=? AND j.parent_job_id=?
                      ORDER BY m.created_at, m.id",
                )?;
                let runs = run_stmt
                    .query_map(
                        params![parent.case_id, parent.data_source_id, parent.id],
                        map_module_run,
                    )?
                    .collect::<Result<Vec<_>, _>>()?;
                if children.is_empty() || runs.is_empty() {
                    continue;
                }
                results.push(ResumableAnalysisJob {
                    plan,
                    parent,
                    children,
                    runs,
                });
            }
            Ok(results)
        })
    }

    /// Marks orphaned `queued`/`running` jobs as failed/interrupted EXCEPT those
    /// belonging to `keep_parent_job_ids`, which are prepared for automatic resume
    /// with their original `started_at`, `elapsed_ms`, and checkpointed progress.
    pub(crate) fn interrupt_non_resumable_orphaned_jobs(
        &self,
        keep_parent_job_ids: &[String],
    ) -> AppResult<usize> {
        self.with_connection(|db| {
            let tx = db.transaction()?;
            let at = now();
            let reason =
                "Interrupted: the previous application session ended before this job finished.";
            let keep: HashSet<&str> = keep_parent_job_ids.iter().map(String::as_str).collect();
            let mut affected = 0usize;
            if keep.is_empty() {
                affected += tx.execute(
                    "UPDATE data_sources SET status=CASE WHEN status='analyzing' THEN 'ready' ELSE 'failed' END,
                        updated_at=? WHERE status IN ('analyzing','ingesting','indexing') AND EXISTS (
                        SELECT 1 FROM jobs j WHERE j.case_id=data_sources.case_id AND j.data_source_id=data_sources.id
                        AND j.status IN ('queued','running'))",
                    [&at],
                )?;
                affected += tx.execute(
                    "UPDATE module_runs SET status='failed',message=?1,error=?1,completed_at=?2
                     WHERE status IN ('queued','running')",
                    params![reason, at],
                )?;
                affected += tx.execute(
                    "UPDATE jobs SET status='failed',phase='interrupted',message=?1,error=?1,completed_at=?2
                     WHERE status IN ('queued','running')",
                    params![reason, at],
                )?;
            } else {
                tx.execute_batch(
                    "CREATE TEMP TABLE IF NOT EXISTS keep_resumable_parents (job_id TEXT PRIMARY KEY);
                     DELETE FROM keep_resumable_parents;",
                )?;
                for id in keep_parent_job_ids {
                    tx.execute(
                        "INSERT OR IGNORE INTO keep_resumable_parents(job_id) VALUES(?1)",
                        [id],
                    )?;
                }
                affected += tx.execute(
                    "UPDATE data_sources SET status=CASE WHEN status='analyzing' THEN 'ready' ELSE 'failed' END,
                        updated_at=? WHERE status IN ('analyzing','ingesting','indexing') AND EXISTS (
                        SELECT 1 FROM jobs j WHERE j.case_id=data_sources.case_id AND j.data_source_id=data_sources.id
                        AND j.status IN ('queued','running')
                        AND j.id NOT IN (SELECT job_id FROM keep_resumable_parents)
                        AND COALESCE(j.parent_job_id,'') NOT IN (SELECT job_id FROM keep_resumable_parents))",
                    [&at],
                )?;
                affected += tx.execute(
                    "UPDATE module_runs SET status='failed',message=?1,error=?1,completed_at=?2
                     WHERE status IN ('queued','running')
                       AND job_id NOT IN (
                           SELECT id FROM jobs
                            WHERE id IN (SELECT job_id FROM keep_resumable_parents)
                               OR parent_job_id IN (SELECT job_id FROM keep_resumable_parents)
                       )",
                    params![reason, at],
                )?;
                affected += tx.execute(
                    "UPDATE jobs SET status='failed',phase='interrupted',message=?1,error=?1,completed_at=?2
                     WHERE status IN ('queued','running')
                       AND id NOT IN (SELECT job_id FROM keep_resumable_parents)
                       AND COALESCE(parent_job_id,'') NOT IN (SELECT job_id FROM keep_resumable_parents)",
                    params![reason, at],
                )?;
                tx.execute(
                    "UPDATE jobs SET phase='resuming',message='Resuming analysis from previous session'
                     WHERE status IN ('queued','running')
                       AND id IN (SELECT job_id FROM keep_resumable_parents)",
                    [],
                )?;
                tx.execute_batch("DROP TABLE IF EXISTS keep_resumable_parents;")?;
            }
            tx.commit()?;
            Ok(affected)
        })
    }

    fn migrate(&self, connection: &Connection) -> AppResult<()> {
        ensure_column(
            connection,
            "data_sources",
            "technique_ids_json",
            "TEXT NOT NULL DEFAULT '[]'",
        )?;
        ensure_column(connection, "jobs", "technique_id", "TEXT")?;
        ensure_column(connection, "jobs", "technique_version", "TEXT")?;
        ensure_column(connection, "jobs", "parent_job_id", "TEXT")?;
        ensure_column(connection, "module_runs", "job_id", "TEXT")?;
        ensure_column(
            connection,
            "module_runs",
            "processed",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            connection,
            "module_runs",
            "artifact_count",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            connection,
            "module_runs",
            "warning_count",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            connection,
            "module_runs",
            "message",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        ensure_column(
            connection,
            "module_runs",
            "created_at",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        ensure_column(
            connection,
            "jobs",
            "elapsed_ms",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            connection,
            "module_runs",
            "elapsed_ms",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS technique_checkpoints (
                module_run_id TEXT NOT NULL REFERENCES module_runs(id) ON DELETE CASCADE,
                file_id TEXT NOT NULL,
                PRIMARY KEY (module_run_id, file_id)
            );",
        )?;
        ensure_column(
            connection,
            "analysis_plans",
            "chromium_decrypt_secrets",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            connection,
            "analysis_plans",
            "chromium_platform",
            "TEXT NOT NULL DEFAULT 'auto'",
        )?;
        ensure_column(
            connection,
            "analysis_plans",
            "electron_decrypt_secrets",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            connection,
            "analysis_plans",
            "electron_platform",
            "TEXT NOT NULL DEFAULT 'auto'",
        )?;
        ensure_column(
            connection,
            "analysis_plans",
            "zoom_decrypt",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        connection.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_jobs_source ON jobs(data_source_id,created_at,id);\
             CREATE INDEX IF NOT EXISTS idx_jobs_activity ON jobs(case_id,\
                 CASE WHEN parent_job_id IS NULL THEN 0 ELSE 1 END,created_at DESC,id);\
             CREATE INDEX IF NOT EXISTS idx_module_runs_source ON module_runs(case_id,data_source_id,created_at,id);\
             CREATE TABLE IF NOT EXISTS analysis_plans (\
                 job_id TEXT PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,\
                 case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,\
                 data_source_id TEXT NOT NULL REFERENCES data_sources(id) ON DELETE CASCADE,\
                 technique_ids_json TEXT NOT NULL,\
                 technique_versions_json TEXT NOT NULL,\
                 firefox_decrypt_logins INTEGER NOT NULL DEFAULT 0,\
                 chromium_decrypt_secrets INTEGER NOT NULL DEFAULT 0,\
                 chromium_platform TEXT NOT NULL DEFAULT 'auto',\
                 electron_decrypt_secrets INTEGER NOT NULL DEFAULT 0,\
                 electron_platform TEXT NOT NULL DEFAULT 'auto',\
                 zoom_decrypt INTEGER NOT NULL DEFAULT 0,\
                 replayable INTEGER NOT NULL DEFAULT 1,\
                 replay_block_reason TEXT,\
                 created_at TEXT NOT NULL\
             );\
             CREATE INDEX IF NOT EXISTS idx_analysis_plans_case_source ON analysis_plans(case_id,data_source_id,created_at,job_id);\
             UPDATE schema_meta SET value='6' WHERE key='version';",
        )?;
        Ok(())
    }
}

fn ensure_column(
    connection: &Connection,
    table: &str,
    column: &str,
    declaration: &str,
) -> AppResult<()> {
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let exists = statement
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .any(|name| name == column);
    if !exists {
        connection.execute_batch(&format!(
            "ALTER TABLE {table} ADD COLUMN {column} {declaration}"
        ))?;
    }
    Ok(())
}

impl ControlStore for SqliteControlStore {
    fn initialize(&self) -> AppResult<()> {
        self.clear_pool();
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let connection = self.open_connection()?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.execute_batch(SCHEMA)?;
        self.migrate(&connection)?;
        drop(connection);
        self.outbox.initialize().map_err(outbox_app_error)?;
        Ok(())
    }

    fn create_case(&self, record: &CaseRecord) -> AppResult<()> {
        self.with_connection(|connection| {
            let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            transaction.execute(
                "INSERT INTO cases(id,name,number,examiner,description,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                params![record.id, record.name, record.number, record.examiner, record.description, record.status, record.created_at, record.updated_at],
            )?;
            transaction.execute(
                "INSERT INTO audit_events(case_id,action,subject_id,details_json,created_at) VALUES(?,?,?,?,?)",
                params![record.id, "case.created", record.id, serde_json::json!({"status": record.status}).to_string(), record.created_at],
            )?;
            transaction.commit()?;
            Ok(())
        })
    }

    fn list_cases(&self) -> AppResult<Vec<CaseRecord>> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "SELECT c.id,c.name,c.number,c.examiner,c.description,c.created_at,c.updated_at,c.status,\
                 (SELECT COUNT(s.id) FROM data_sources s WHERE s.case_id=c.id) \
                 FROM cases c ORDER BY c.updated_at DESC,c.id LIMIT ?",
            )?;
            let records = statement
                .query_map([MAX_CASES], map_case)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(records)
        })
    }

    fn get_case(&self, id: &str) -> AppResult<Option<CaseRecord>> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(CASE_BY_ID)?;
            let record = statement.query_row([id], map_case).optional()?;
            Ok(record)
        })
    }

    fn update_case(&self, id: &str, update: &UpdateCase) -> AppResult<CaseRecord> {
        self.with_connection(|connection| {
            let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let current = transaction
                .query_row(CASE_BY_ID, [id], map_case)
                .optional()?
                .ok_or_else(|| AppError::NotFound("case".into()))?;
            if current.updated_at != update.updated_at {
                return Err(AppError::Conflict(
                    "case changed since it was last read; reload it before saving".into(),
                ));
            }

            let name = update.name.clone().unwrap_or_else(|| current.name.clone());
            let number = update
                .number
                .clone()
                .unwrap_or_else(|| current.number.clone());
            let examiner = update
                .examiner
                .clone()
                .unwrap_or_else(|| current.examiner.clone());
            let description = update
                .description
                .clone()
                .unwrap_or_else(|| current.description.clone());
            let status = update
                .status
                .clone()
                .unwrap_or_else(|| current.status.clone());
            let changed = name != current.name
                || number != current.number
                || examiner != current.examiner
                || description != current.description
                || status != current.status;
            if !changed {
                transaction.commit()?;
                return Ok(current);
            }

            let updated_at = next_case_timestamp(&current.updated_at);
            transaction.execute(
                "UPDATE cases SET name=?,number=?,examiner=?,description=?,status=?,updated_at=? WHERE id=?",
                params![name, number, examiner, description, status, updated_at, id],
            )?;
            let action = match (current.status.as_str(), status.as_str()) {
                (_, "closed") if current.status != "closed" => "case.closed",
                ("closed", "open") => "case.reopened",
                _ => "case.updated",
            };
            let details = serde_json::json!({
                "before": {
                    "name": current.name,
                    "number": current.number,
                    "examiner": current.examiner,
                    "description": current.description,
                    "status": current.status,
                    "updatedAt": current.updated_at,
                },
                "after": {
                    "name": name,
                    "number": number,
                    "examiner": examiner,
                    "description": description,
                    "status": status,
                    "updatedAt": updated_at,
                }
            });
            transaction.execute(
                "INSERT INTO audit_events(case_id,action,subject_id,details_json,created_at) VALUES(?,?,?,?,?)",
                params![id, action, id, details.to_string(), updated_at],
            )?;
            transaction.commit()?;
            Ok(CaseRecord {
                id: current.id,
                name,
                number,
                examiner,
                description,
                created_at: current.created_at,
                updated_at,
                status,
                data_source_count: current.data_source_count,
            })
        })
    }

    fn list_audit_events(&self, case_id: &str, limit: usize) -> AppResult<Vec<AuditEventRecord>> {
        if !(1..=MAX_AUDIT_EVENTS_PER_CASE).contains(&limit) {
            return Err(AppError::BadRequest(format!(
                "audit event limit must be between 1 and {MAX_AUDIT_EVENTS_PER_CASE}"
            )));
        }
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "SELECT id,case_id,action,subject_id,details_json,created_at \
                 FROM audit_events WHERE case_id=? ORDER BY id DESC LIMIT ?",
            )?;
            statement
                .query_map(
                    params![
                        case_id,
                        i64::try_from(limit).unwrap_or(MAX_AUDIT_EVENTS_PER_CASE as i64)
                    ],
                    map_audit_event,
                )?
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .map(decode_audit_event)
                .collect()
        })
    }

    fn portable_control_snapshot(&self, case_id: &str) -> AppResult<PortableControlSnapshot> {
        self.with_connection(|connection| {
            let case = connection
                .query_row(CASE_BY_ID, [case_id], map_case)
                .optional()?
                .ok_or_else(|| AppError::NotFound("case".into()))?;
            let mut source_statement = connection.prepare(
                "SELECT id,case_id,name,path,canonical_path,kind,status,file_count,artifact_count,technique_ids_json,error,created_at,updated_at \
                 FROM data_sources WHERE case_id=? ORDER BY created_at,id",
            )?;
            let sources = source_statement
                .query_map([case_id], map_source)?
                .collect::<Result<Vec<_>, _>>()?;
            let audit_event_count = connection.query_row(
                "SELECT COUNT(*) FROM audit_events WHERE case_id=?",
                [case_id],
                |row| Ok(row.get::<_, i64>(0)?.max(0) as u64),
            )?;
            let last_audit_event_at = connection
                .query_row(
                    "SELECT created_at FROM audit_events WHERE case_id=? ORDER BY id DESC LIMIT 1",
                    [case_id],
                    |row| row.get(0),
                )
                .optional()?;
            let mut action_statement = connection.prepare(
                "SELECT action,COUNT(*) FROM audit_events WHERE case_id=? GROUP BY action ORDER BY action",
            )?;
            let audit_actions = action_statement
                .query_map([case_id], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?.max(0) as u64,
                    ))
                })?
                .collect::<Result<std::collections::BTreeMap<_, _>, _>>()?;
            Ok(PortableControlSnapshot {
                case,
                sources,
                audit_event_count,
                audit_actions,
                last_audit_event_at,
            })
        })
    }

    fn record_case_audit(&self, case_id: &str, action: &str, details: &Value) -> AppResult<()> {
        if action.len() > 128 || action.is_empty() || action.contains('\0') {
            return Err(AppError::BadRequest("audit action is invalid".into()));
        }
        self.with_connection(|connection| {
            if connection
                .query_row("SELECT 1 FROM cases WHERE id=?", [case_id], |_| Ok(()))
                .optional()?
                .is_none()
            {
                return Err(AppError::NotFound("case".into()));
            }
            connection.execute(
                "INSERT INTO audit_events(case_id,action,subject_id,details_json,created_at) VALUES(?,?,?,?,?)",
                params![case_id, action, case_id, serde_json::to_string(details)?, now()],
            )?;
            Ok(())
        })
    }

    fn import_portable_case(
        &self,
        case: &CaseRecord,
        sources: &[DataSourceRecord],
        audit_details: &Value,
    ) -> AppResult<CaseRecord> {
        self.with_connection(|connection| {
            let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut name = case.name.clone();
            let mut suffix = 1_u32;
            while transaction
                .query_row("SELECT 1 FROM cases WHERE name=? LIMIT 1", [&name], |_| {
                    Ok(())
                })
                .optional()?
                .is_some()
            {
                let suffix_text = if suffix == 1 {
                    " (imported)".to_owned()
                } else {
                    format!(" (imported) {suffix}")
                };
                let base_limit = 160_usize.saturating_sub(suffix_text.chars().count());
                name = format!(
                    "{}{}",
                    case.name.chars().take(base_limit).collect::<String>(),
                    suffix_text
                );
                suffix = suffix.saturating_add(1);
            }
            transaction.execute(
                "INSERT INTO cases(id,name,number,examiner,description,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                params![case.id, name, case.number, case.examiner, case.description, case.status, case.created_at, case.updated_at],
            )?;
            for source in sources {
                let technique_ids = serde_json::to_string(&source.technique_ids)?;
                transaction.execute(
                    "INSERT INTO data_sources(id,case_id,name,path,canonical_path,kind,status,file_count,artifact_count,technique_ids_json,error,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    params![source.id, case.id, source.name, source.path, source.canonical_path, source.kind, source.status, to_i64(source.file_count), to_i64(source.artifact_count), technique_ids, source.error, source.created_at, source.updated_at],
                )?;
            }
            transaction.execute(
                "INSERT INTO audit_events(case_id,action,subject_id,details_json,created_at) VALUES(?,?,?,?,?)",
                params![case.id, "case.imported", case.id, serde_json::to_string(audit_details)?, case.updated_at],
            )?;
            transaction.commit()?;
            let mut imported = case.clone();
            imported.name = name;
            imported.data_source_count = sources.len() as u64;
            Ok(imported)
        })
    }

    fn rollback_portable_case(&self, case_id: &str) -> AppResult<()> {
        self.with_connection(|connection| {
            let imported = connection.query_row(
                "SELECT COUNT(*) FROM audit_events WHERE case_id=? AND action='case.imported'",
                [case_id],
                |row| row.get::<_, i64>(0),
            )? > 0;
            if !imported {
                return Err(AppError::Conflict(
                    "refusing to roll back a case that was not created by portable import".into(),
                ));
            }
            connection.execute("DELETE FROM cases WHERE id=?", [case_id])?;
            Ok(())
        })
    }

    fn create_source(&self, record: &DataSourceRecord) -> AppResult<()> {
        let technique_ids = serde_json::to_string(&record.technique_ids)?;
        self.with_connection(|connection| {
            let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure_case_open(&transaction, &record.case_id)?;
            transaction.execute(
                "INSERT INTO data_sources(id,case_id,name,path,canonical_path,kind,status,file_count,artifact_count,technique_ids_json,error,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                params![record.id, record.case_id, record.name, record.path, record.canonical_path, record.kind, record.status, to_i64(record.file_count), to_i64(record.artifact_count), technique_ids, record.error, record.created_at, record.updated_at],
            )?;
            transaction.commit()?;
            Ok(())
        })
    }

    fn create_source_with_plan(
        &self,
        source: &DataSourceRecord,
        ingest_job: &JobRecord,
        technique_jobs: &[JobRecord],
        module_runs: &[ModuleRunRecord],
    ) -> AppResult<()> {
        if technique_jobs.len() != module_runs.len() {
            return Err(AppError::Internal(
                "technique jobs and module runs must have identical lengths".into(),
            ));
        }
        self.with_connection(|connection| {
            let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure_case_open(&transaction, &source.case_id)?;
            transaction.execute(
                "INSERT INTO data_sources(id,case_id,name,path,canonical_path,kind,status,file_count,artifact_count,technique_ids_json,error,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                params![source.id, source.case_id, source.name, source.path, source.canonical_path, source.kind, source.status, to_i64(source.file_count), to_i64(source.artifact_count), serde_json::to_string(&source.technique_ids)?, source.error, source.created_at, source.updated_at],
            )?;
            insert_job(&transaction, ingest_job)?;
            for job in technique_jobs {
                insert_job(&transaction, job)?;
            }
            for run in module_runs {
                transaction.execute(
                    "INSERT INTO module_runs(id,case_id,data_source_id,job_id,module_id,module_version,config_hash,status,processed,artifact_count,warning_count,message,created_at,started_at,completed_at,error,elapsed_ms) VALUES(?,?,?,?,?,?,?, ?,?,?,?,?,?,?,?,?,?)",
                    params![run.id, run.case_id, run.data_source_id, run.job_id, run.technique_id, run.technique_version, "default:v1", run.status, to_i64(run.processed), to_i64(run.artifact_count), to_i64(run.warning_count), run.message, run.created_at, run.started_at, run.completed_at, run.error, to_i64(run.elapsed_ms)],
                )?;
            }
            transaction.commit()?;
            Ok(())
        })
    }

    fn update_source(&self, record: &DataSourceRecord) -> AppResult<()> {
        let technique_ids = serde_json::to_string(&record.technique_ids)?;
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "UPDATE data_sources SET name=?,path=?,canonical_path=?,kind=?,status=?,file_count=?,artifact_count=?,technique_ids_json=?,error=?,updated_at=? WHERE id=? AND case_id=?",
            )?;
            let changed = statement.execute(params![
                record.name,
                record.path,
                record.canonical_path,
                record.kind,
                record.status,
                to_i64(record.file_count),
                to_i64(record.artifact_count),
                technique_ids,
                record.error,
                record.updated_at,
                record.id,
                record.case_id
            ])?;
            if changed == 0 {
                return Err(AppError::NotFound(format!("data source {}", record.id)));
            }
            Ok(())
        })
    }

    fn merge_analysis_source_summary(
        &self,
        case_id: &str,
        source_id: &str,
        added_files: u64,
        artifact_count: u64,
        technique_ids: &[String],
        updated_at: &str,
    ) -> AppResult<DataSourceRecord> {
        self.with_connection(|connection| {
            let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut source = transaction
                .query_row(
                    "SELECT id,case_id,name,path,canonical_path,kind,status,file_count,artifact_count,technique_ids_json,error,created_at,updated_at FROM data_sources WHERE case_id=? AND id=?",
                    params![case_id, source_id],
                    map_source,
                )
                .optional()?
                .ok_or_else(|| AppError::NotFound("data source".into()))?;
            for technique_id in technique_ids {
                if !source.technique_ids.contains(technique_id) {
                    source.technique_ids.push(technique_id.clone());
                }
            }
            // In-flight analysis may finish after case closure. Only its summary
            // fields are updated; independent metadata writers retain their values.
            let merged = transaction.query_row(
                "UPDATE data_sources SET file_count=?,artifact_count=?,technique_ids_json=?,updated_at=? \
                 WHERE case_id=? AND id=? \
                 RETURNING id,case_id,name,path,canonical_path,kind,status,file_count,artifact_count,technique_ids_json,error,created_at,updated_at",
                params![
                    to_i64(source.file_count.saturating_add(added_files)),
                    to_i64(artifact_count),
                    serde_json::to_string(&source.technique_ids)?,
                    updated_at,
                    case_id,
                    source_id,
                ],
                map_source,
            )?;
            transaction.commit()?;
            Ok(merged)
        })
    }

    fn create_analysis_plan(
        &self,
        analysis_job: &JobRecord,
        technique_jobs: &[JobRecord],
        module_runs: &[ModuleRunRecord],
        replay: &AnalysisPlanRecord,
    ) -> AppResult<()> {
        if technique_jobs.len() != module_runs.len() {
            return Err(AppError::Internal(
                "technique jobs and module runs must have identical lengths".into(),
            ));
        }
        if replay.job_id != analysis_job.id
            || replay.case_id != analysis_job.case_id
            || replay.data_source_id != analysis_job.data_source_id
        {
            return Err(AppError::Internal(
                "analysis replay metadata does not belong to its parent plan".into(),
            ));
        }
        for (job, run) in technique_jobs.iter().zip(module_runs) {
            if job.case_id != analysis_job.case_id
                || job.data_source_id != analysis_job.data_source_id
                || job.parent_job_id.as_deref() != Some(analysis_job.id.as_str())
                || run.case_id != analysis_job.case_id
                || run.data_source_id != analysis_job.data_source_id
                || run.job_id != job.id
                || job.technique_id.as_deref() != Some(run.technique_id.as_str())
                || job.technique_version.as_deref() != Some(run.technique_version.as_str())
            {
                return Err(AppError::Internal(
                    "analysis technique jobs and module runs are not tied to their parent plan"
                        .into(),
                ));
            }
        }
        self.with_connection(|connection| {
            let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure_case_open(&transaction, &analysis_job.case_id)?;
            let source_exists: i64 = transaction.query_row(
                "SELECT COUNT(*) FROM data_sources WHERE id=? AND case_id=?",
                params![analysis_job.data_source_id, analysis_job.case_id],
                |row| row.get(0),
            )?;
            if source_exists != 1 {
                return Err(AppError::NotFound(format!(
                    "data source {}",
                    analysis_job.data_source_id
                )));
            }
            // Terminal incoming plans are historical records, not new active work.
            // Keep the active-plan check under the writer lock so concurrent identical
            // requests cannot both pass. Compare sets while streaming this source's
            // nonterminal persisted parent plans.
            if !matches!(
                analysis_job.status.as_str(),
                "complete" | "failed" | "cancelled" | "skipped" | "blocked"
            ) {
                let selected: BTreeSet<_> = replay.technique_ids.iter().cloned().collect();
                let mut statement = transaction.prepare(
                    "SELECT plan.technique_ids_json FROM analysis_plans AS plan \
                     JOIN jobs AS parent ON parent.id=plan.job_id \
                         AND parent.case_id=plan.case_id AND parent.data_source_id=plan.data_source_id \
                     WHERE plan.case_id=? AND plan.data_source_id=? \
                         AND parent.status NOT IN ('complete','failed','cancelled','skipped','blocked')",
                )?;
                let rows = statement.query_map(
                    params![analysis_job.case_id, analysis_job.data_source_id],
                    |row| row.get::<_, String>(0),
                )?;
                for row in rows {
                    let existing: BTreeSet<String> = serde_json::from_str(&row?)?;
                    if existing == selected {
                        return Err(AppError::Conflict(
                            "this source already has an active analysis plan for the same techniques; wait for it to finish"
                                .into(),
                        ));
                    }
                }
            }
            insert_job(&transaction, analysis_job)?;
            for job in technique_jobs {
                insert_job(&transaction, job)?;
            }
            for run in module_runs {
                transaction.execute(
                    "INSERT INTO module_runs(id,case_id,data_source_id,job_id,module_id,module_version,config_hash,status,processed,artifact_count,warning_count,message,created_at,started_at,completed_at,error,elapsed_ms) VALUES(?,?,?,?,?,?,?, ?,?,?,?,?,?,?,?,?,?)",
                    params![run.id, run.case_id, run.data_source_id, run.job_id, run.technique_id, run.technique_version, "default:v1", run.status, to_i64(run.processed), to_i64(run.artifact_count), to_i64(run.warning_count), run.message, run.created_at, run.started_at, run.completed_at, run.error, to_i64(run.elapsed_ms)],
                )?;
            }
            transaction.execute(
                "INSERT INTO analysis_plans(job_id,case_id,data_source_id,technique_ids_json,technique_versions_json,firefox_decrypt_logins,chromium_decrypt_secrets,chromium_platform,electron_decrypt_secrets,electron_platform,zoom_decrypt,replayable,replay_block_reason,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                params![replay.job_id, replay.case_id, replay.data_source_id, serde_json::to_string(&replay.technique_ids)?, serde_json::to_string(&replay.technique_versions)?, i64::from(replay.firefox_decrypt_logins), i64::from(replay.chromium_decrypt_secrets), replay.chromium_platform, i64::from(replay.electron_decrypt_secrets), replay.electron_platform, i64::from(replay.zoom_decrypt), i64::from(replay.replayable), replay.replay_block_reason, replay.created_at],
            )?;
            transaction.commit()?;
            Ok(())
        })
    }

    fn list_sources(&self, case_id: &str) -> AppResult<Vec<DataSourceRecord>> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "SELECT id,case_id,name,path,canonical_path,kind,status,file_count,artifact_count,technique_ids_json,error,created_at,updated_at FROM data_sources WHERE case_id=? ORDER BY created_at,id LIMIT ?",
            )?;
            Ok(statement
                .query_map(params![case_id, MAX_SOURCES_PER_CASE], map_source)?
                .collect::<Result<Vec<_>, _>>()?)
        })
    }

    fn get_source(&self, case_id: &str, id: &str) -> AppResult<Option<DataSourceRecord>> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "SELECT id,case_id,name,path,canonical_path,kind,status,file_count,artifact_count,technique_ids_json,error,created_at,updated_at FROM data_sources WHERE case_id=? AND id=?",
            )?;
            Ok(statement
                .query_row(params![case_id, id], map_source)
                .optional()?)
        })
    }

    fn create_job(&self, record: &JobRecord) -> AppResult<()> {
        self.with_connection(|connection| {
            let transaction = connection.transaction()?;
            insert_job(&transaction, record)?;
            transaction.commit()?;
            Ok(())
        })
    }

    fn update_job(&self, record: &JobRecord) -> AppResult<()> {
        self.with_connection(|connection| update_job_in_connection(connection, record))
    }

    fn update_job_elapsed(&self, job_id: &str, elapsed_ms: u64) -> AppResult<()> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "UPDATE jobs
                 SET elapsed_ms = MAX(elapsed_ms, ?2),
                     processed = CASE
                         WHEN EXISTS(SELECT 1 FROM jobs c WHERE c.parent_job_id = jobs.id)
                         THEN MAX(
                             processed,
                             (SELECT COUNT(*) FROM jobs c
                               WHERE c.parent_job_id = jobs.id
                                 AND c.status IN ('complete', 'skipped', 'failed', 'cancelled'))
                         )
                         ELSE processed
                     END
                 WHERE id = ?1 AND status = 'running'",
            )?;
            statement.execute(params![job_id, elapsed_ms as i64])?;
            Ok(())
        })
    }

    fn refresh_parent_job_progress(&self, parent_job_id: &str) -> AppResult<()> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "UPDATE jobs
                 SET processed = MAX(
                     processed,
                     (SELECT COUNT(*) FROM jobs c
                       WHERE c.parent_job_id = jobs.id
                         AND c.status IN ('complete', 'skipped', 'failed', 'cancelled'))
                 )
                 WHERE id = ?1 AND status = 'running'",
            )?;
            statement.execute(params![parent_job_id])?;
            Ok(())
        })
    }

    fn apply_file_batch_receipt(
        &self,
        receipt: &AnalyticsReceipt,
        job: &JobRecord,
    ) -> AppResult<ControlApply> {
        if receipt.job_id != job.id
            || receipt.case_id != job.case_id
            || receipt.source_id != job.data_source_id
            || receipt.record_kind != "files"
        {
            return Err(AppError::Conflict(
                "file-batch receipt does not match the target ingest job".into(),
            ));
        }
        let created_at = now();
        self.outbox
            .apply_receipt_with_hooks(
                receipt,
                unix_time_ms(),
                |transaction, checkpoint| {
                    {
                        let mut statement = transaction.prepare_cached(
                            "INSERT INTO sqlite_sequence(name,seq) \
                             SELECT 'outbox_events',COALESCE((SELECT MAX(sequence) FROM event_journal),0) \
                             WHERE NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='outbox_events')",
                        )?;
                        statement.execute([])?;
                    }
                    {
                        let mut statement = transaction.prepare_cached(
                            "UPDATE sqlite_sequence SET seq=MAX(seq,COALESCE((SELECT MAX(sequence) FROM event_journal),0)) \
                             WHERE name='outbox_events'",
                        )?;
                        statement.execute([])?;
                    }
                    let changed = {
                        let mut statement = transaction.prepare_cached(
                            "UPDATE jobs SET processed=?,warning_count=?,message=? WHERE id=? AND case_id=? AND data_source_id=?",
                        )?;
                        statement.execute(params![
                            i64::try_from(checkpoint.processed_rows).map_err(|_| OutboxError::NumericOverflow("processed row count"))?,
                            i64::try_from(job.warning_count).map_err(|_| OutboxError::NumericOverflow("warning count"))?,
                            format!("Committed {} entries (watermark {})", checkpoint.processed_rows, checkpoint.analytics_watermark),
                            job.id,
                            job.case_id,
                            job.data_source_id,
                        ])?
                    };
                    if changed != 1 {
                        return Err(OutboxError::Conflict(format!(
                            "ingest job {} disappeared while applying receipt",
                            job.id
                        )));
                    }
                    Ok(())
                },
                |transaction, _, event_id, payload| {
                    let EventPayload::IngestBatchCommitted(payload) = payload;
                    let mut statement = transaction.prepare_cached(
                        "INSERT INTO event_journal(sequence,case_id,event_type,payload_json,created_at) VALUES(?,?,?,?,?)",
                    )?;
                    statement.execute(params![
                        i64::try_from(event_id).map_err(|_| OutboxError::NumericOverflow("event id"))?,
                        job.case_id,
                        "ingest.batchCommitted",
                        serde_json::to_string(payload)?,
                        created_at,
                    ])?;
                    Ok(())
                },
            )
            .map_err(outbox_app_error)
    }

    fn get_job(
        &self,
        case_id: &str,
        data_source_id: &str,
        id: &str,
    ) -> AppResult<Option<JobRecord>> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "SELECT id,case_id,data_source_id,technique_id,technique_version,parent_job_id,status,phase,processed,total,warning_count,message,error,created_at,started_at,completed_at,COALESCE(elapsed_ms,0) FROM jobs WHERE case_id=? AND data_source_id=? AND id=?",
            )?;
            Ok(statement
                .query_row(params![case_id, data_source_id, id], map_job)
                .optional()?)
        })
    }

    fn technique_coverage(&self, case_id: &str) -> AppResult<Vec<JobRecord>> {
        // The activity feed is capped and parent-first. Rank the full case history
        // before projecting one child per source, technique and installed version.
        // Carry only the integer locator through the sort. Like the original ID
        // join, exclude NULL IDs after ranking, not before choosing the winner.
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "WITH ranked AS (
                    SELECT rowid AS job_row, ROW_NUMBER() OVER (
                        PARTITION BY data_source_id, technique_id, technique_version
                        ORDER BY created_at DESC, rowid DESC
                    ) AS position FROM jobs
                    WHERE case_id=? AND parent_job_id IS NOT NULL AND technique_id IS NOT NULL
                 ) SELECT j.id,j.case_id,j.data_source_id,j.technique_id,j.technique_version,
                    j.parent_job_id,j.status,j.phase,j.processed,j.total,j.warning_count,
                    '',NULL,j.created_at,j.started_at,j.completed_at,COALESCE(j.elapsed_ms,0)
                 FROM ranked r JOIN jobs j ON j.rowid=r.job_row
                 WHERE r.position=1 AND j.id IS NOT NULL",
            )?;
            Ok(statement
                .query_map([case_id], map_job)?
                .collect::<Result<Vec<_>, _>>()?)
        })
    }

    fn list_jobs(&self, case_id: &str) -> AppResult<Vec<JobRecord>> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "SELECT id,case_id,data_source_id,technique_id,technique_version,parent_job_id,status,phase,processed,total,warning_count,message,error,created_at,started_at,completed_at,COALESCE(elapsed_ms,0) FROM jobs WHERE case_id=? ORDER BY CASE WHEN parent_job_id IS NULL THEN 0 ELSE 1 END,created_at DESC,id LIMIT ?",
            )?;
            Ok(statement
                .query_map(params![case_id, MAX_JOBS_PER_CASE], map_job)?
                .collect::<Result<Vec<_>, _>>()?)
        })
    }

    fn get_analysis_plan(
        &self,
        case_id: &str,
        data_source_id: &str,
        job_id: &str,
    ) -> AppResult<Option<AnalysisPlanRecord>> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "SELECT job_id,case_id,data_source_id,technique_ids_json,technique_versions_json,firefox_decrypt_logins,chromium_decrypt_secrets,chromium_platform,electron_decrypt_secrets,electron_platform,replayable,replay_block_reason,created_at,zoom_decrypt FROM analysis_plans WHERE case_id=? AND data_source_id=? AND job_id=?",
            )?;
            let row = statement
                .query_row(params![case_id, data_source_id, job_id], map_analysis_plan)
                .optional()?;
            row.map(decode_analysis_plan).transpose()
        })
    }

    fn list_analysis_plans(
        &self,
        case_id: &str,
        data_source_id: Option<&str>,
    ) -> AppResult<Vec<AnalysisPlanRecord>> {
        self.with_connection(|connection| {
            let sql = if data_source_id.is_some() {
                "SELECT job_id,case_id,data_source_id,technique_ids_json,technique_versions_json,firefox_decrypt_logins,chromium_decrypt_secrets,chromium_platform,electron_decrypt_secrets,electron_platform,replayable,replay_block_reason,created_at,zoom_decrypt FROM analysis_plans WHERE case_id=? AND data_source_id=? ORDER BY created_at,job_id"
            } else {
                "SELECT job_id,case_id,data_source_id,technique_ids_json,technique_versions_json,firefox_decrypt_logins,chromium_decrypt_secrets,chromium_platform,electron_decrypt_secrets,electron_platform,replayable,replay_block_reason,created_at,zoom_decrypt FROM analysis_plans WHERE case_id=? ORDER BY created_at,job_id"
            };
            let mut statement = connection.prepare_cached(sql)?;
            let mapped = match data_source_id {
                Some(source_id) => {
                    statement.query_map(params![case_id, source_id], map_analysis_plan)?
                }
                None => statement.query_map(params![case_id], map_analysis_plan)?,
            };
            mapped
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .map(decode_analysis_plan)
                .collect()
        })
    }

    fn list_progress_jobs(
        &self,
        case_id: &str,
        data_source_id: Option<&str>,
        limit: usize,
    ) -> AppResult<Vec<JobRecord>> {
        self.with_connection(|connection| {
            let limit = limit.clamp(1, 5_000) as i64;
            let sql = if data_source_id.is_some() {
                "SELECT id,case_id,data_source_id,technique_id,technique_version,parent_job_id,status,phase,processed,total,warning_count,message,error,created_at,started_at,completed_at,COALESCE(elapsed_ms,0) FROM jobs WHERE case_id=? AND data_source_id=? ORDER BY created_at,id LIMIT ?"
            } else {
                "SELECT id,case_id,data_source_id,technique_id,technique_version,parent_job_id,status,phase,processed,total,warning_count,message,error,created_at,started_at,completed_at,COALESCE(elapsed_ms,0) FROM jobs WHERE case_id=? ORDER BY created_at,id LIMIT ?"
            };
            let mut statement = connection.prepare_cached(sql)?;
            let rows = match data_source_id {
                Some(source_id) => {
                    statement.query_map(params![case_id, source_id, limit], map_job)?
                }
                None => statement.query_map(params![case_id, limit], map_job)?,
            };
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })
    }

    fn list_case_module_runs(
        &self,
        case_id: &str,
        data_source_id: Option<&str>,
        limit: usize,
    ) -> AppResult<Vec<ModuleRunRecord>> {
        self.with_connection(|connection| {
            let limit = limit.clamp(1, 5_000) as i64;
            let sql = if data_source_id.is_some() {
                "SELECT id,case_id,data_source_id,COALESCE(job_id,''),module_id,module_version,status,processed,artifact_count,warning_count,message,error,created_at,started_at,completed_at,COALESCE(elapsed_ms,0) FROM module_runs WHERE case_id=? AND data_source_id=? ORDER BY created_at,id LIMIT ?"
            } else {
                "SELECT id,case_id,data_source_id,COALESCE(job_id,''),module_id,module_version,status,processed,artifact_count,warning_count,message,error,created_at,started_at,completed_at,COALESCE(elapsed_ms,0) FROM module_runs WHERE case_id=? ORDER BY created_at,id LIMIT ?"
            };
            let mut statement = connection.prepare_cached(sql)?;
            let rows = match data_source_id {
                Some(source_id) => {
                    statement.query_map(params![case_id, source_id, limit], map_module_run)?
                }
                None => statement.query_map(params![case_id, limit], map_module_run)?,
            };
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })
    }

    fn event_watermark(&self, case_id: &str) -> AppResult<u64> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "SELECT COALESCE(MAX(sequence),0) FROM event_journal WHERE case_id=?",
            )?;
            let value: i64 = statement.query_row([case_id], |row| row.get(0))?;
            Ok(value.max(0) as u64)
        })
    }

    fn update_module_run(&self, record: &ModuleRunRecord) -> AppResult<()> {
        self.with_connection(|connection| update_module_run_in_connection(connection, record))
    }

    fn persist_technique_progress(
        &self,
        job: &JobRecord,
        run: &ModuleRunRecord,
    ) -> AppResult<(CaseEvent, CaseEvent)> {
        if job.id != run.job_id
            || job.case_id != run.case_id
            || job.data_source_id != run.data_source_id
        {
            return Err(AppError::Internal(
                "technique progress job and module run do not belong to the same plan".into(),
            ));
        }
        let job_payload = serde_json::to_value(job)?;
        let run_payload = serde_json::to_value(run)?;
        self.with_connection(|connection| {
            let transaction = connection.transaction()?;
            update_job_in_connection(&transaction, job)?;
            update_module_run_in_connection(&transaction, run)?;
            let job_event = insert_event(&transaction, &job.case_id, "job.updated", &job_payload)?;
            let run_event = insert_event(
                &transaction,
                &run.case_id,
                "technique.updated",
                &run_payload,
            )?;
            transaction.commit()?;
            Ok((job_event, run_event))
        })
    }

    fn list_module_runs(
        &self,
        case_id: &str,
        data_source_id: &str,
    ) -> AppResult<Vec<ModuleRunRecord>> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "SELECT id,case_id,data_source_id,COALESCE(job_id,''),module_id,module_version,status,processed,artifact_count,warning_count,message,error,created_at,started_at,completed_at,COALESCE(elapsed_ms,0) FROM module_runs WHERE case_id=? AND data_source_id=? ORDER BY created_at,id LIMIT 500",
            )?;
            Ok(statement
                .query_map(params![case_id, data_source_id], map_module_run)?
                .collect::<Result<Vec<_>, _>>()?)
        })
    }

    fn list_reconciliation_runs(
        &self,
        case_id: &str,
        data_source_id: &str,
    ) -> AppResult<Vec<ModuleRunRecord>> {
        self.with_connection(|connection| {
            // The API history intentionally returns at most 500 oldest runs. Startup
            // recovery must instead see every module's latest successful run even
            // after arbitrarily many reruns. SQLite's text ordering matches the
            // (completed_at.unwrap_or(created_at), id) comparison in analytics.
            let mut statement = connection.prepare_cached(
                "SELECT id,case_id,data_source_id,COALESCE(job_id,''),module_id,module_version,status,processed,artifact_count,warning_count,message,error,created_at,started_at,completed_at,COALESCE(elapsed_ms,0) \
                 FROM (SELECT module_runs.*, ROW_NUMBER() OVER ( \
                     PARTITION BY module_id \
                     ORDER BY CASE WHEN status='complete' THEN 0 ELSE 1 END, \
                              COALESCE(completed_at,created_at) DESC,id DESC \
                 ) AS reconciliation_rank \
                 FROM module_runs WHERE case_id=? AND data_source_id=?) \
                 WHERE reconciliation_rank=1 ORDER BY module_id",
            )?;
            Ok(statement
                .query_map(params![case_id, data_source_id], map_module_run)?
                .collect::<Result<Vec<_>, _>>()?)
        })
    }

    fn record_completed_inputs(&self, module_run_id: &str, file_ids: &[String]) -> AppResult<()> {
        if file_ids.is_empty() {
            return Ok(());
        }
        self.with_connection(|connection| {
            let tx = connection.transaction()?;
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT OR IGNORE INTO technique_checkpoints(module_run_id, file_id) VALUES(?1, ?2)",
                )?;
                for file_id in file_ids {
                    stmt.execute(params![module_run_id, file_id])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
    }

    fn list_completed_inputs(&self, module_run_id: &str) -> AppResult<HashSet<String>> {
        self.with_connection(|connection| {
            let mut stmt = connection.prepare_cached(
                "SELECT file_id FROM technique_checkpoints WHERE module_run_id=?1",
            )?;
            let rows = stmt.query_map([module_run_id], |row| row.get::<_, String>(0))?;
            Ok(rows.collect::<Result<HashSet<_>, _>>()?)
        })
    }

    fn clear_completed_inputs(&self, module_run_id: &str) -> AppResult<()> {
        self.with_connection(|connection| {
            let mut stmt = connection.prepare_cached(
                "DELETE FROM technique_checkpoints WHERE module_run_id=?1",
            )?;
            stmt.execute([module_run_id])?;
            Ok(())
        })
    }

    fn append_event(
        &self,
        case_id: &str,
        event_type: &str,
        payload: &Value,
    ) -> AppResult<CaseEvent> {
        self.with_connection(|connection| insert_event(connection, case_id, event_type, payload))
    }

    fn events_after(
        &self,
        case_id: &str,
        sequence: u64,
        limit: usize,
    ) -> AppResult<Vec<CaseEvent>> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "SELECT sequence,event_type,payload_json,created_at FROM event_journal WHERE case_id=? AND sequence>? ORDER BY sequence LIMIT ?",
            )?;
            let rows =
                statement.query_map(params![case_id, to_i64(sequence), limit as i64], |row| {
                    let payload_json: String = row.get(2)?;
                    Ok((
                        row.get::<_, i64>(0)? as u64,
                        row.get::<_, String>(1)?,
                        payload_json,
                        row.get::<_, String>(3)?,
                    ))
                })?;
            let mut events = Vec::new();
            for row in rows {
                let (sequence, event_type, payload_json, created_at) = row?;
                events.push(CaseEvent {
                    event_type,
                    sequence,
                    payload: serde_json::from_str(&payload_json)?,
                    created_at,
                });
            }
            Ok(events)
        })
    }

    fn recent_events(&self, case_id: &str, limit: usize) -> AppResult<Vec<CaseEvent>> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "SELECT sequence,event_type,payload_json,created_at FROM event_journal WHERE case_id=? ORDER BY sequence DESC LIMIT ?",
            )?;
            let rows = statement.query_map(params![case_id, limit as i64], |row| {
                let payload_json: String = row.get(2)?;
                Ok((
                    row.get::<_, i64>(0)? as u64,
                    row.get::<_, String>(1)?,
                    payload_json,
                    row.get::<_, String>(3)?,
                ))
            })?;
            let mut events = Vec::new();
            for row in rows {
                let (sequence, event_type, payload_json, created_at) = row?;
                events.push(CaseEvent {
                    event_type,
                    sequence,
                    payload: serde_json::from_str(&payload_json)?,
                    created_at,
                });
            }
            events.reverse();
            Ok(events)
        })
    }

    fn reserve_derived_imports(&self, records: &[DerivedImportRecord]) -> AppResult<()> {
        if records.is_empty() {
            return Ok(());
        }
        self.with_connection(|connection| {
            let transaction = connection.transaction()?;
            {
                let mut statement = transaction.prepare_cached(
                    "INSERT INTO derived_imports(id,case_id,data_source_id,parent_file_id,child_file_id,module_run_id,worker_run_id,input_id,relationship,original_name,relative_path,source_path,final_path,size,sha256,source_offset,source_length,depth,ancestry_hashes_json,status,metadata_json,created_at,updated_at,error) \
                     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) \
                     ON CONFLICT(id) DO UPDATE SET source_path=excluded.source_path,final_path=excluded.final_path,updated_at=excluded.updated_at,error=NULL \
                     WHERE derived_imports.status != 'complete'",
                )?;
                for record in records {
                    statement.execute(params![
                        record.id,
                        record.case_id,
                        record.data_source_id,
                        record.parent_file_id,
                        record.child_file_id,
                        record.module_run_id,
                        record.worker_run_id,
                        record.input_id,
                        record.relationship,
                        record.original_name,
                        record.relative_path,
                        record.source_path,
                        record.final_path,
                        to_i64(record.size),
                        record.sha256,
                        record.source_offset.map(to_i64),
                        record.source_length.map(to_i64),
                        i64::from(record.depth),
                        serde_json::to_string(&record.ancestry_hashes)?,
                        "pending",
                        serde_json::to_string(&record.metadata)?,
                        record.created_at,
                        record.updated_at,
                        record.error,
                    ])?;
                }
            }
            transaction.commit()?;
            Ok(())
        })
    }

    fn complete_derived_imports(&self, ids: &[String]) -> AppResult<()> {
        if ids.is_empty() {
            return Ok(());
        }
        self.with_connection(|connection| {
            update_derived_import_status(connection, ids, "complete", None)
        })
    }

    fn fail_derived_imports(&self, ids: &[String], error: &str) -> AppResult<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let truncated = Some(error.chars().take(2_000).collect());
        self.with_connection(|connection| {
            update_derived_import_status(connection, ids, "failed", truncated)
        })
    }

    fn pending_derived_imports(&self) -> AppResult<Vec<DerivedImportRecord>> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "SELECT id,case_id,data_source_id,parent_file_id,child_file_id,module_run_id,worker_run_id,input_id,relationship,original_name,relative_path,source_path,final_path,size,sha256,source_offset,source_length,depth,ancestry_hashes_json,status,metadata_json,created_at,updated_at,error \
                 FROM derived_imports WHERE status='pending' ORDER BY created_at,id LIMIT 10000",
            )?;
            let rows = statement.query_map([], map_derived_import)?;
            let mut records = Vec::new();
            for row in rows {
                let (mut record, ancestry_json, metadata_json) = row?;
                record.ancestry_hashes = serde_json::from_str(&ancestry_json).unwrap_or_default();
                record.metadata = serde_json::from_str(&metadata_json).unwrap_or(Value::Null);
                records.push(record);
            }
            Ok(records)
        })
    }
}

fn update_job_in_connection(connection: &Connection, record: &JobRecord) -> AppResult<()> {
    let values = params![
        record.technique_id,
        record.technique_version,
        record.parent_job_id,
        record.status,
        record.phase,
        to_i64(record.processed),
        record.total.map(to_i64),
        to_i64(record.warning_count),
        record.message,
        record.error,
        record.started_at,
        record.completed_at,
        to_i64(record.elapsed_ms),
        record.id,
        record.case_id
    ];
    // Progress writes already hold a transaction. Avoid rebuilding the activity
    // index when the parent is unchanged, including NULL for top-level jobs.
    // Standalone updates stay atomic in one statement.
    if !connection.is_autocommit() {
        let mut statement = connection.prepare_cached(
            "UPDATE jobs SET technique_id=?1,technique_version=?2,status=?4,phase=?5,processed=?6,\
         total=?7,warning_count=?8,message=?9,error=?10,started_at=?11,completed_at=?12,elapsed_ms=?13 \
         WHERE id=?14 AND case_id=?15 AND parent_job_id IS ?3",
        )?;
        if statement.execute(values)? != 0 {
            return Ok(());
        }
    }
    let mut statement = connection.prepare_cached(
        "UPDATE jobs SET technique_id=?,technique_version=?,parent_job_id=?,status=?,phase=?,processed=?,total=?,warning_count=?,message=?,error=?,started_at=?,completed_at=?,elapsed_ms=? WHERE id=? AND case_id=?",
    )?;
    let changed = statement.execute(values)?;
    if changed == 0 {
        return Err(AppError::NotFound(format!("job {}", record.id)));
    }
    Ok(())
}

fn update_module_run_in_connection(
    connection: &Connection,
    record: &ModuleRunRecord,
) -> AppResult<()> {
    let mut statement = connection.prepare_cached(
        "UPDATE module_runs SET job_id=?,module_id=?,module_version=?,status=?,processed=?,artifact_count=?,warning_count=?,message=?,error=?,started_at=?,completed_at=?,elapsed_ms=? WHERE id=? AND case_id=?",
    )?;
    let changed = statement.execute(params![
        record.job_id,
        record.technique_id,
        record.technique_version,
        record.status,
        to_i64(record.processed),
        to_i64(record.artifact_count),
        to_i64(record.warning_count),
        record.message,
        record.error,
        record.started_at,
        record.completed_at,
        to_i64(record.elapsed_ms),
        record.id,
        record.case_id
    ])?;
    if changed == 0 {
        return Err(AppError::NotFound(format!("module run {}", record.id)));
    }
    Ok(())
}

fn insert_event(
    connection: &Connection,
    case_id: &str,
    event_type: &str,
    payload: &Value,
) -> AppResult<CaseEvent> {
    let created_at = now();
    let mut statement = connection.prepare_cached(
        "INSERT INTO event_journal(case_id,event_type,payload_json,created_at) VALUES(?,?,?,?)",
    )?;
    statement.execute(params![
        case_id,
        event_type,
        serde_json::to_string(payload)?,
        created_at
    ])?;
    Ok(CaseEvent {
        event_type: event_type.to_owned(),
        sequence: connection.last_insert_rowid() as u64,
        payload: payload.clone(),
        created_at,
    })
}

fn update_derived_import_status(
    connection: &mut Connection,
    ids: &[String],
    status: &str,
    error: Option<String>,
) -> AppResult<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let transaction = connection.transaction()?;
    let updated_at = now();
    {
        let mut statement = transaction.prepare_cached(
            "UPDATE derived_imports SET status=?,updated_at=?,error=? WHERE id=? AND status!='complete'",
        )?;
        for id in ids {
            statement.execute(params![status, updated_at, error, id])?;
        }
    }
    transaction.commit()?;
    Ok(())
}

fn map_derived_import(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<(DerivedImportRecord, String, String)> {
    let ancestry_json: String = row.get(18)?;
    let metadata_json: String = row.get(20)?;
    Ok((
        DerivedImportRecord {
            id: row.get(0)?,
            case_id: row.get(1)?,
            data_source_id: row.get(2)?,
            parent_file_id: row.get(3)?,
            child_file_id: row.get(4)?,
            module_run_id: row.get(5)?,
            worker_run_id: row.get(6)?,
            input_id: row.get(7)?,
            relationship: row.get(8)?,
            original_name: row.get(9)?,
            relative_path: row.get(10)?,
            source_path: row.get(11)?,
            final_path: row.get(12)?,
            size: row.get::<_, i64>(13)?.max(0) as u64,
            sha256: row.get(14)?,
            source_offset: row
                .get::<_, Option<i64>>(15)?
                .map(|value| value.max(0) as u64),
            source_length: row
                .get::<_, Option<i64>>(16)?
                .map(|value| value.max(0) as u64),
            depth: row.get::<_, i64>(17)?.clamp(0, u32::MAX as i64) as u32,
            ancestry_hashes: Vec::new(),
            status: row.get(19)?,
            metadata: Value::Null,
            created_at: row.get(21)?,
            updated_at: row.get(22)?,
            error: row.get(23)?,
        },
        ancestry_json,
        metadata_json,
    ))
}

fn map_analysis_plan(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<(AnalysisPlanRecord, String, String)> {
    Ok((
        AnalysisPlanRecord {
            job_id: row.get(0)?,
            case_id: row.get(1)?,
            data_source_id: row.get(2)?,
            technique_ids: Vec::new(),
            technique_versions: std::collections::BTreeMap::new(),
            firefox_decrypt_logins: row.get::<_, i64>(5)? != 0,
            chromium_decrypt_secrets: row.get::<_, i64>(6)? != 0,
            chromium_platform: row.get(7)?,
            electron_decrypt_secrets: row.get::<_, i64>(8)? != 0,
            electron_platform: row.get(9)?,
            zoom_decrypt: row.get::<_, i64>(13)? != 0,
            replayable: row.get::<_, i64>(10)? != 0,
            replay_block_reason: row.get(11)?,
            created_at: row.get(12)?,
        },
        row.get(3)?,
        row.get(4)?,
    ))
}

fn decode_analysis_plan(
    (mut plan, technique_ids_json, technique_versions_json): (AnalysisPlanRecord, String, String),
) -> AppResult<AnalysisPlanRecord> {
    plan.technique_ids = serde_json::from_str(&technique_ids_json)?;
    plan.technique_versions = serde_json::from_str(&technique_versions_json)?;
    Ok(plan)
}

fn map_audit_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<(AuditEventRecord, String)> {
    Ok((
        AuditEventRecord {
            id: row.get::<_, i64>(0)?.max(0) as u64,
            case_id: row.get(1)?,
            action: row.get(2)?,
            subject_id: row.get(3)?,
            details: Value::Null,
            created_at: row.get(5)?,
        },
        row.get(4)?,
    ))
}

fn decode_audit_event(
    (mut event, details_json): (AuditEventRecord, String),
) -> AppResult<AuditEventRecord> {
    event.details = serde_json::from_str(&details_json)?;
    Ok(event)
}

fn map_case(row: &rusqlite::Row<'_>) -> rusqlite::Result<CaseRecord> {
    Ok(CaseRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        number: row.get(2)?,
        examiner: row.get(3)?,
        description: row.get(4)?,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
        status: row.get(7)?,
        data_source_count: row.get::<_, i64>(8)?.max(0) as u64,
    })
}

fn map_source(row: &rusqlite::Row<'_>) -> rusqlite::Result<DataSourceRecord> {
    let technique_ids_json: String = row.get(9)?;
    Ok(DataSourceRecord {
        id: row.get(0)?,
        case_id: row.get(1)?,
        name: row.get(2)?,
        path: row.get(3)?,
        canonical_path: row.get(4)?,
        kind: row.get(5)?,
        status: row.get(6)?,
        file_count: row.get::<_, i64>(7)?.max(0) as u64,
        artifact_count: row.get::<_, i64>(8)?.max(0) as u64,
        technique_ids: serde_json::from_str(&technique_ids_json).unwrap_or_default(),
        error: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

fn map_job(row: &rusqlite::Row<'_>) -> rusqlite::Result<JobRecord> {
    Ok(JobRecord {
        id: row.get(0)?,
        case_id: row.get(1)?,
        data_source_id: row.get(2)?,
        technique_id: row.get(3)?,
        technique_version: row.get(4)?,
        parent_job_id: row.get(5)?,
        status: row.get(6)?,
        phase: row.get(7)?,
        processed: row.get::<_, i64>(8)?.max(0) as u64,
        total: row
            .get::<_, Option<i64>>(9)?
            .map(|value| value.max(0) as u64),
        warning_count: row.get::<_, i64>(10)?.max(0) as u64,
        message: row.get(11)?,
        error: row.get(12)?,
        created_at: row.get(13)?,
        started_at: row.get(14)?,
        completed_at: row.get(15)?,
        elapsed_ms: row.get::<_, i64>(16)?.max(0) as u64,
    })
}

fn map_module_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<ModuleRunRecord> {
    Ok(ModuleRunRecord {
        id: row.get(0)?,
        case_id: row.get(1)?,
        data_source_id: row.get(2)?,
        job_id: row.get(3)?,
        technique_id: row.get(4)?,
        technique_version: row.get(5)?,
        status: row.get(6)?,
        processed: row.get::<_, i64>(7)?.max(0) as u64,
        artifact_count: row.get::<_, i64>(8)?.max(0) as u64,
        warning_count: row.get::<_, i64>(9)?.max(0) as u64,
        message: row.get(10)?,
        error: row.get(11)?,
        created_at: row.get(12)?,
        started_at: row.get(13)?,
        completed_at: row.get(14)?,
        elapsed_ms: row.get::<_, i64>(15)?.max(0) as u64,
    })
}

fn insert_job(transaction: &rusqlite::Transaction<'_>, record: &JobRecord) -> AppResult<()> {
    transaction.execute(
        "INSERT INTO jobs(id,case_id,data_source_id,technique_id,technique_version,parent_job_id,status,phase,processed,total,warning_count,message,error,created_at,started_at,completed_at,elapsed_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![record.id, record.case_id, record.data_source_id, record.technique_id, record.technique_version, record.parent_job_id, record.status, record.phase, to_i64(record.processed), record.total.map(to_i64), to_i64(record.warning_count), record.message, record.error, record.created_at, record.started_at, record.completed_at, to_i64(record.elapsed_ms)],
    )?;
    Ok(())
}

fn to_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

fn unix_time_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

fn outbox_app_error(error: OutboxError) -> AppError {
    AppError::Internal(format!("transactional outbox: {error}"))
}

impl SqliteControlStore {
    pub(crate) fn initialize_deletions(&self) -> AppResult<()> {
        self.outbox
            .initialize()
            .map_err(|_| AppError::Internal("outbox initialization failed".into()))?;
        self.with_connection(|connection| {
            connection.execute_batch(
                "CREATE TABLE IF NOT EXISTS deletion_intents(
                id TEXT PRIMARY KEY,case_id TEXT NOT NULL,source_key TEXT NOT NULL,phase TEXT NOT NULL,
                UNIQUE(case_id,source_key));
                CREATE TABLE IF NOT EXISTS deleted_entities(case_id TEXT NOT NULL,kind TEXT NOT NULL,entity_id TEXT NOT NULL,deletion_id TEXT NOT NULL,
                PRIMARY KEY(case_id,kind,entity_id));",
            )?;
            Ok(())
        })
    }
    pub(crate) fn pending_deletions(&self) -> AppResult<Vec<crate::deletion::DeleteIntent>> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "SELECT id,case_id,source_key,phase FROM deletion_intents WHERE phase<>'complete' ORDER BY id",
            )?;
            Ok(statement
                .query_map([], |r| {
                    let source: String = r.get(2)?;
                    Ok(crate::deletion::DeleteIntent {
                        id: r.get(0)?,
                        scope: crate::deletion::DeleteScope {
                            case_id: r.get(1)?,
                            source_id: (!source.is_empty()).then_some(source),
                        },
                        phase: r.get(3)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?)
        })
    }
    pub(crate) fn deletion_pending(&self, case: &str, source: Option<&str>) -> AppResult<bool> {
        self.with_connection(|connection| deletion_pending_in_connection(connection, case, source))
    }
    pub(crate) fn evidence_roots(&self) -> AppResult<Vec<String>> {
        self.with_connection(|connection| {
            let mut q = connection.prepare_cached("SELECT canonical_path FROM data_sources")?;
            Ok(q.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?)
        })
    }
    pub(crate) fn check_delete_target(
        &self,
        scope: &crate::deletion::DeleteScope,
    ) -> AppResult<()> {
        scope.validate()?;
        self.with_connection(|connection| {
            let source = scope.source_id.as_deref();
            let exists: bool = connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM cases WHERE id=? AND (? IS NULL OR EXISTS(SELECT 1 FROM data_sources WHERE case_id=? AND id=?)))",
                params![scope.case_id, source, scope.case_id, source],
                |r| r.get(0),
            )?;
            if !exists {
                return Err(AppError::NotFound("case or data source".into()));
            }
            Ok(())
        })
    }
    pub(crate) fn begin_deletion(
        &self,
        scope: &crate::deletion::DeleteScope,
    ) -> AppResult<crate::deletion::DeleteIntent> {
        self.check_delete_target(scope)?;
        self.with_connection(|connection| {
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let source = scope.source_id.as_deref();
            let key = source.unwrap_or("");
            let failed_source: bool = if let Some(source_id) = source {
                tx.query_row(
                    "SELECT status = 'failed' FROM data_sources WHERE case_id=? AND id=?",
                    params![scope.case_id, source_id],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(false)
            } else {
                false
            };
            let busy: bool = if failed_source {
                false
            } else {
                tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM jobs WHERE case_id=? AND (? IS NULL OR data_source_id=?) AND status NOT IN('complete','failed','cancelled','skipped','blocked')) OR EXISTS(SELECT 1 FROM module_runs WHERE case_id=? AND (? IS NULL OR data_source_id=?) AND status NOT IN('complete','failed','cancelled','skipped','blocked'))",
                    params![scope.case_id, source, source, scope.case_id, source, source],
                    |r| r.get(0),
                )?
            };
            if busy {
                return Err(AppError::Conflict(
                    "active or queued jobs prevent deletion; no cancellation was performed".into(),
                ));
            }
            let conflicting: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM deletion_intents WHERE case_id=? AND phase<>'complete' AND source_key<>? AND (source_key='' OR ?=''))",
                params![scope.case_id, key, key],
                |r| r.get(0),
            )?;
            if conflicting {
                return Err(AppError::Conflict(
                    "another scoped deletion remains pending".into(),
                ));
            }
            let external: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM jobs WHERE (case_id<>? OR (? IS NOT NULL AND data_source_id<>?)) AND parent_job_id IN(SELECT id FROM jobs WHERE case_id=? AND (? IS NULL OR data_source_id=?))) OR EXISTS(SELECT 1 FROM module_runs WHERE (case_id<>? OR (? IS NOT NULL AND data_source_id<>?)) AND job_id IN(SELECT id FROM jobs WHERE case_id=? AND (? IS NULL OR data_source_id=?)))",
                params![
                    scope.case_id, source, source, scope.case_id, source, source, scope.case_id,
                    source, source, scope.case_id, source, source
                ],
                |r| r.get(0),
            )?;
            if external {
                return Err(AppError::Conflict(
                    "another scope references deletion jobs".into(),
                ));
            }
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT id,phase FROM deletion_intents WHERE case_id=? AND source_key=?",
                    params![scope.case_id, key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let (id, phase) = match existing {
                Some((_, phase)) if phase == "complete" => {
                    return Err(AppError::NotFound("deleted target".into()));
                }
                Some(row) => row,
                None => {
                    let id = ulid::Ulid::new().to_string();
                    tx.execute(
                        "INSERT INTO deletion_intents VALUES(?,?,?,'intent')",
                        params![id, scope.case_id, key],
                    )?;
                    (id, "intent".into())
                }
            };
            tx.commit()?;
            Ok(crate::deletion::DeleteIntent {
                id,
                scope: scope.clone(),
                phase,
            })
        })
    }
    pub(crate) fn deletion_phase(&self, id: &str, phase: &str) -> AppResult<()> {
        self.with_connection(|connection| {
            connection.execute(
                "UPDATE deletion_intents SET phase=? WHERE id=? AND phase<>'complete'",
                params![phase, id],
            )?;
            Ok(())
        })
    }
    pub(crate) fn finish_deletion(
        &self,
        intent: &crate::deletion::DeleteIntent,
    ) -> AppResult<Option<CaseEvent>> {
        let scope = &intent.scope;
        let source = scope.source_id.as_deref();
        self.with_connection(|connection| {
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let sequence: i64 = tx.query_row(
                "SELECT COALESCE(MAX(sequence),0)+1 FROM event_journal",
                [],
                |r| r.get(0),
            )?;
            for (table, kind) in [
                ("data_sources", "source"),
                ("jobs", "job"),
                ("module_runs", "run"),
            ] {
                let column = if table == "data_sources" {
                    "id"
                } else {
                    "data_source_id"
                };
                tx.execute(
                    &format!("INSERT OR IGNORE INTO deleted_entities SELECT case_id,?,id,? FROM {table} WHERE case_id=? AND (? IS NULL OR {column}=?)"),
                    params![kind, intent.id, scope.case_id, source, source],
                )?;
            }
            // Event identities are recorded before FK cascades. Do not erase sibling
            // history, and never rely on textual substring matches in messages.
            if source.is_none() {
                tx.execute(
                    "DELETE FROM event_journal WHERE case_id=?",
                    [&scope.case_id],
                )?;
            } else {
                let mut after = 0i64;
                loop {
                    let mut q = tx.prepare(
                        "SELECT sequence,event_type,payload_json FROM event_journal WHERE case_id=? AND sequence>? ORDER BY sequence LIMIT 1000",
                    )?;
                    let rows = q
                        .query_map(params![scope.case_id, after], |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                            ))
                        })?
                        .collect::<Result<Vec<_>, _>>()?;
                    drop(q);
                    if rows.is_empty() {
                        break;
                    }
                    for (seq, kind, payload) in rows {
                        after = seq;
                        let value: Value = serde_json::from_str(&payload)?;
                        let mut matched = false;
                        for (k, id) in event_identities(&kind, &value) {
                            let deleted: bool = tx.query_row(
                                "SELECT EXISTS(SELECT 1 FROM deleted_entities WHERE case_id=? AND deletion_id=? AND kind=? AND entity_id=?)",
                                params![scope.case_id, intent.id, k, id],
                                |r| r.get(0),
                            )?;
                            matched |= deleted;
                        }
                        if matched {
                            tx.execute(
                                "DELETE FROM event_journal WHERE case_id=? AND sequence=?",
                                params![scope.case_id, seq],
                            )?;
                        }
                    }
                }
            }
            tx.execute(
                "DELETE FROM analytics_commits WHERE case_id=? AND (? IS NULL OR source_id=?)",
                params![scope.case_id, source, source],
            )?;
            tx.execute(
                "DELETE FROM ingest_checkpoints WHERE case_id=? AND (? IS NULL OR source_id=?)",
                params![scope.case_id, source, source],
            )?;
            if let Some(source) = source {
                tx.execute(
                    "DELETE FROM audit_events WHERE case_id=? AND (subject_id=? OR json_extract(details_json,'$.dataSourceId')=?)",
                    params![scope.case_id, source, source],
                )?;
                tx.execute(
                    "DELETE FROM data_sources WHERE case_id=? AND id=?",
                    params![scope.case_id, source],
                )?;
                tx.execute(
                    "UPDATE cases SET updated_at=? WHERE id=?",
                    params![now(), scope.case_id],
                )?;
            } else {
                tx.execute("DELETE FROM cases WHERE id=?", [&scope.case_id])?;
            }
            tx.execute(
                "UPDATE deletion_intents SET phase='complete' WHERE id=?",
                [&intent.id],
            )?;
            let (event_type, payload) = if let Some(source) = source {
                ("source.deleted", serde_json::json!({"dataSourceId":source}))
            } else {
                ("case.deleted", serde_json::json!({"caseId":scope.case_id}))
            };
            let created_at = now();
            let sequence = if source.is_some() {
                tx.execute(
                    "INSERT INTO event_journal(case_id,event_type,payload_json,created_at) VALUES(?,?,?,?)",
                    params![scope.case_id, event_type, payload.to_string(), created_at],
                )?;
                tx.last_insert_rowid()
            } else {
                sequence
            };
            tx.commit()?;
            Ok(Some(CaseEvent {
                event_type: event_type.into(),
                sequence: sequence.max(0) as u64,
                payload,
                created_at,
            }))
        })
    }
    pub(crate) fn deletion_event_visible(
        &self,
        case: &str,
        kind: &str,
        payload: &Value,
    ) -> AppResult<bool> {
        self.with_connection(|connection| {
            if kind == "case.deleted" {
                if payload.get("caseId").and_then(Value::as_str) != Some(case) {
                    return Ok(false);
                }
                return Ok(connection.query_row(
                    "SELECT EXISTS(SELECT 1 FROM deletion_intents WHERE case_id=? AND source_key='' AND phase='complete')",
                    [case],
                    |r| r.get(0),
                )?);
            }
            if kind == "source.deleted" {
                let Some(source) = payload.get("dataSourceId").and_then(Value::as_str) else {
                    return Ok(false);
                };
                return Ok(connection.query_row(
                    "SELECT EXISTS(SELECT 1 FROM deletion_intents WHERE case_id=? AND source_key=? AND phase='complete')",
                    params![case, source],
                    |r| r.get(0),
                )?);
            }
            let alive: bool = connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM cases WHERE id=?) AND NOT EXISTS(SELECT 1 FROM deletion_intents WHERE case_id=? AND source_key='' AND phase<>'complete')",
                params![case, case],
                |r| r.get(0),
            )?;
            if !alive {
                return Ok(false);
            }
            for (entity, id) in event_identities(kind, payload) {
                let deleted: bool = connection.query_row(
                    "SELECT EXISTS(SELECT 1 FROM deleted_entities WHERE case_id=? AND kind=? AND entity_id=?)",
                    params![case, entity, id],
                    |r| r.get(0),
                )?;
                if deleted {
                    return Ok(false);
                }
                if entity == "source" && deletion_pending_in_connection(connection, case, Some(&id))?
                {
                    return Ok(false);
                }
                if matches!(entity.as_str(), "job" | "run") {
                    let table = if entity == "job" {
                        "jobs"
                    } else {
                        "module_runs"
                    };
                    let source: Option<String> = connection
                        .query_row(
                            &format!("SELECT data_source_id FROM {table} WHERE case_id=? AND id=?"),
                            params![case, id],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if let Some(source) = source {
                        if deletion_pending_in_connection(connection, case, Some(&source))? {
                            return Ok(false);
                        }
                    }
                }
            }
            Ok(true)
        })
    }
}

fn deletion_pending_in_connection(
    connection: &Connection,
    case: &str,
    source: Option<&str>,
) -> AppResult<bool> {
    let mut statement = connection.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM deletion_intents WHERE case_id=? AND phase<>'complete' AND (source_key='' OR ? IS NULL OR source_key=?))",
    )?;
    Ok(statement.query_row(params![case, source, source], |r| r.get(0))?)
}
fn event_identities(kind: &str, payload: &Value) -> Vec<(String, String)> {
    let mut values = Vec::new();
    for object in std::iter::once(payload).chain(
        ["source", "job", "run", "technique", "file", "artifact"]
            .into_iter()
            .filter_map(|key| payload.get(key)),
    ) {
        for (key, entity) in [
            ("dataSourceId", "source"),
            ("sourceId", "source"),
            ("jobId", "job"),
            ("moduleRunId", "run"),
        ] {
            if let Some(id) = object.get(key).and_then(Value::as_str) {
                values.push((entity.into(), id.into()));
            }
        }
        let entity = if kind == "source.updated" {
            Some("source")
        } else if kind == "job.updated" {
            Some("job")
        } else if kind == "technique.updated" {
            Some("run")
        } else {
            None
        };
        if let Some(entity) = entity {
            if let Some(id) = object.get("id").and_then(Value::as_str) {
                values.push((entity.into(), id.into()));
            }
        }
    }
    values
}

pub type DynControlStore = Arc<dyn ControlStore>;

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn legacy_activity_index_keeps_parent_first_order_and_limit() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("control.sqlite");
        Connection::open(&path).unwrap().execute_batch(
            "CREATE TABLE jobs (id TEXT PRIMARY KEY, case_id TEXT, data_source_id TEXT,
                status TEXT, phase TEXT, processed INTEGER, total INTEGER, warning_count INTEGER,
                message TEXT, error TEXT, created_at TEXT, started_at TEXT, completed_at TEXT);
             INSERT INTO jobs VALUES ('parent','case','source','complete','done',0,0,0,'',NULL,'1',NULL,NULL);",
        ).unwrap();
        let store = SqliteControlStore::new(&path);
        store.initialize().unwrap();
        store.initialize().unwrap();
        let db = store.connect().unwrap();
        db.execute_batch(
            "WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<510)
             INSERT INTO jobs(id,case_id,data_source_id,parent_job_id,status,phase,processed,
                 total,warning_count,message,created_at)
             SELECT printf('child-%03d',i),'case','source','parent','complete','done',0,0,0,'','2'
             FROM ids;",
        )
        .unwrap();
        let jobs = store.list_jobs("case").unwrap();
        assert_eq!(jobs.len(), 500);
        assert_eq!(jobs[0].id, "parent");
        assert_eq!(jobs[1].id, "child-001");
        assert_eq!(jobs[499].id, "child-499");
        db.execute_batch("DROP INDEX idx_jobs_activity").unwrap();
        let unindexed = store.list_jobs("case").unwrap();
        assert!(
            jobs.iter()
                .map(|j| &j.id)
                .eq(unindexed.iter().map(|j| &j.id))
        );
    }

    #[test]
    fn coverage_ranks_before_excluding_null_ids_and_breaks_ties_by_insertion() {
        let temp = tempdir().unwrap();
        let store = SqliteControlStore::new(temp.path().join("control.sqlite"));
        store.initialize().unwrap();
        let db = store.connect().unwrap();
        db.execute_batch(
            "PRAGMA foreign_keys=OFF;
             INSERT INTO jobs(id,case_id,data_source_id,technique_id,technique_version,
                 parent_job_id,status,phase,created_at) VALUES
             ('z','c','s','example',NULL,'p','complete','done','2'),
             ('a','c','s','example',NULL,'p','complete','done','2'),
             ('late','c','s','example',NULL,'p','complete','done','1'),
             ('other','d','s','example',NULL,'p','complete','done','3'),
             ('old','c','s','example','1','p','complete','done','1'),
             (NULL,'c','s','example','1','p','complete','done','2');",
        )
        .unwrap();
        let jobs = store.technique_coverage("c").unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].id, "a");
    }

    #[test]
    fn migrates_legacy_module_runs_before_creating_its_index() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("control.sqlite");
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE module_runs (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    data_source_id TEXT NOT NULL,
                    module_id TEXT NOT NULL,
                    module_version TEXT NOT NULL,
                    config_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    error TEXT
                );",
            )
            .unwrap();
        drop(connection);

        let store = SqliteControlStore::new(&path);
        store.initialize().unwrap();

        let connection = Connection::open(path).unwrap();
        let columns = connection
            .prepare("PRAGMA table_info(module_runs)")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(columns.iter().any(|column| column == "created_at"));
        let index_exists: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_module_runs_source'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(index_exists, 1);
    }

    #[test]
    fn migrates_secret_platforms_into_existing_analysis_plans() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("control.sqlite");
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE analysis_plans (
                    job_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    data_source_id TEXT NOT NULL,
                    technique_ids_json TEXT NOT NULL,
                    technique_versions_json TEXT NOT NULL,
                    firefox_decrypt_logins INTEGER NOT NULL DEFAULT 0,
                    chromium_decrypt_secrets INTEGER NOT NULL DEFAULT 0,
                    replayable INTEGER NOT NULL DEFAULT 1,
                    replay_block_reason TEXT,
                    created_at TEXT NOT NULL
                );",
            )
            .unwrap();
        drop(connection);

        let store = SqliteControlStore::new(&path);
        store.initialize().unwrap();

        let connection = Connection::open(path).unwrap();
        let columns = connection
            .prepare("PRAGMA table_info(analysis_plans)")
            .unwrap()
            .query_map([], |row| {
                Ok((row.get::<_, String>(1)?, row.get::<_, Option<String>>(4)?))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(columns.iter().any(|(name, default)| {
            name == "chromium_platform" && default.as_deref() == Some("'auto'")
        }));
        assert!(columns.iter().any(|(name, default)| {
            name == "electron_decrypt_secrets" && default.as_deref() == Some("0")
        }));
        assert!(columns.iter().any(|(name, default)| {
            name == "electron_platform" && default.as_deref() == Some("'auto'")
        }));
        assert!(columns.iter().any(|(name, default)| {
            name == "zoom_decrypt" && default.as_deref() == Some("0")
        }));
        let version: String = connection
            .query_row(
                "SELECT value FROM schema_meta WHERE key='version'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(version, "6");
    }

    #[test]
    fn reconciliation_uses_latest_completed_run_beyond_bounded_api_history() {
        let temp = tempdir().unwrap();
        let store = SqliteControlStore::new(temp.path().join("control.sqlite"));
        store.initialize().unwrap();
        let timestamp = now();
        store
            .create_case(&CaseRecord {
                id: "case".into(),
                name: "Case".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
                created_at: timestamp.clone(),
                updated_at: timestamp.clone(),
                status: "open".into(),
                data_source_count: 0,
            })
            .unwrap();
        store
            .create_source(&DataSourceRecord {
                id: "source".into(),
                case_id: "case".into(),
                name: "Source".into(),
                path: "/evidence".into(),
                canonical_path: "/evidence".into(),
                kind: "directory".into(),
                status: "ready".into(),
                file_count: 0,
                artifact_count: 0,
                technique_ids: Vec::new(),
                error: None,
                created_at: timestamp.clone(),
                updated_at: timestamp,
            })
            .unwrap();
        let mut connection = store.connect().unwrap();
        let transaction = connection.transaction().unwrap();
        for i in 0..520 {
            let id = format!("run-{i:04}");
            let time = format!("2026-01-01T00:{:02}:{:02}Z", i / 60, i % 60);
            transaction
                .execute(
                    "INSERT INTO module_runs(id,case_id,data_source_id,module_id,module_version,config_hash,status,created_at,completed_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    params![
                        id,
                        "case",
                        "source",
                        "primary",
                        "1",
                        "default:v1",
                        if i == 519 { "failed" } else { "complete" },
                        time.clone(),
                        time
                    ],
                )
                .unwrap();
        }
        for (id, module, status) in [
            ("only-failed", "failed-only", "failed"),
            ("tie-a", "tie", "complete"),
            ("tie-b", "tie", "complete"),
        ] {
            transaction
                .execute(
                    "INSERT INTO module_runs(id,case_id,data_source_id,module_id,module_version,config_hash,status,created_at,completed_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    params![
                        id,
                        "case",
                        "source",
                        module,
                        "1",
                        "default:v1",
                        status,
                        "2026-02-01T00:00:00Z",
                        "2026-02-02T00:00:00Z"
                    ],
                )
                .unwrap();
        }
        transaction.commit().unwrap();

        // Keep the API's pre-existing bounded, oldest-first history unchanged.
        let history = store.list_module_runs("case", "source").unwrap();
        assert_eq!(history.len(), 500);
        assert_eq!(history[0].id, "run-0000");
        assert!(history.iter().all(|run| run.id != "run-0518"));
        let selected = store.list_reconciliation_runs("case", "source").unwrap();
        assert_eq!(selected.len(), 3);
        assert_eq!(
            selected
                .iter()
                .find(|run| run.technique_id == "primary")
                .unwrap()
                .id,
            "run-0518"
        );
        assert_eq!(
            selected
                .iter()
                .find(|run| run.technique_id == "failed-only")
                .unwrap()
                .id,
            "only-failed"
        );
        assert_eq!(
            selected
                .iter()
                .find(|run| run.technique_id == "tie")
                .unwrap()
                .id,
            "tie-b"
        );
        assert!(
            store
                .list_reconciliation_runs("case", "other-source")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn technique_progress_persists_state_and_ordered_events_atomically() {
        let temp = tempdir().unwrap();
        let store = SqliteControlStore::new(temp.path().join("control.sqlite"));
        store.initialize().unwrap();
        let timestamp = now();
        store
            .create_case(&CaseRecord {
                id: "case".into(),
                name: "Case".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
                created_at: timestamp.clone(),
                updated_at: timestamp.clone(),
                status: "open".into(),
                data_source_count: 0,
            })
            .unwrap();
        let source = DataSourceRecord {
            id: "source".into(),
            case_id: "case".into(),
            name: "Source".into(),
            path: "/evidence".into(),
            canonical_path: "/evidence".into(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 0,
            artifact_count: 0,
            technique_ids: Vec::new(),
            error: None,
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
        };
        let parent_job = JobRecord {
            id: "ingest".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            technique_id: None,
            technique_version: None,
            parent_job_id: None,
            status: "complete".into(),
            phase: "complete".into(),
            processed: 0,
            total: None,
            warning_count: 0,
            message: String::new(),
            error: None,
            created_at: timestamp.clone(),
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        };
        let mut job = JobRecord {
            id: "technique-job".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            technique_id: Some("technique".into()),
            technique_version: Some("1".into()),
            parent_job_id: Some(parent_job.id.clone()),
            status: "queued".into(),
            phase: "queued".into(),
            processed: 0,
            total: Some(10),
            warning_count: 0,
            message: String::new(),
            error: None,
            created_at: timestamp.clone(),
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        };
        let mut run = ModuleRunRecord {
            id: "technique-run".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            job_id: job.id.clone(),
            technique_id: "technique".into(),
            technique_version: "1".into(),
            status: "queued".into(),
            processed: 0,
            artifact_count: 0,
            warning_count: 0,
            message: String::new(),
            error: None,
            created_at: timestamp,
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        };
        store
            .create_source_with_plan(&source, &parent_job, &[job.clone()], &[run.clone()])
            .unwrap();
        let baseline = store
            .append_event("case", "case.notice", &serde_json::json!({"ready":true}))
            .unwrap();

        job.status = "running".into();
        job.phase = "parsing".into();
        job.processed = 7;
        job.message = "seven inputs".into();
        run.status = "running".into();
        run.processed = 7;
        run.artifact_count = 3;
        run.message = "seven inputs".into();

        let mut missing_run = run.clone();
        missing_run.id = "missing".into();
        assert!(matches!(
            store.persist_technique_progress(&job, &missing_run),
            Err(AppError::NotFound(_))
        ));
        assert_eq!(
            store
                .list_jobs("case")
                .unwrap()
                .iter()
                .find(|entry| entry.id == job.id)
                .unwrap()
                .status,
            "queued"
        );
        assert_eq!(
            store.list_module_runs("case", "source").unwrap()[0].status,
            "queued"
        );
        assert_eq!(store.events_after("case", 0, 10).unwrap().len(), 1);

        // An event insertion failure must also roll back both state updates
        // and the earlier job.updated insertion in the same transaction.
        let connection = store.connect().unwrap();
        connection
            .execute_batch(
                "CREATE TRIGGER fail_run_event BEFORE INSERT ON event_journal \
                 WHEN NEW.event_type='technique.updated' BEGIN SELECT RAISE(ABORT, 'test failure'); END;",
            )
            .unwrap();
        assert!(store.persist_technique_progress(&job, &run).is_err());
        assert_eq!(
            store
                .list_jobs("case")
                .unwrap()
                .iter()
                .find(|entry| entry.id == job.id)
                .unwrap()
                .status,
            "queued"
        );
        assert_eq!(
            store.list_module_runs("case", "source").unwrap()[0].status,
            "queued"
        );
        assert_eq!(store.events_after("case", 0, 10).unwrap().len(), 1);
        connection
            .execute_batch("DROP TRIGGER fail_run_event")
            .unwrap();

        let (job_event, run_event) = store.persist_technique_progress(&job, &run).unwrap();
        assert_eq!(job_event.sequence, baseline.sequence + 1);
        assert_eq!(run_event.sequence, job_event.sequence + 1);
        assert_eq!(job_event.event_type, "job.updated");
        assert_eq!(run_event.event_type, "technique.updated");
        assert_eq!(job_event.payload, serde_json::to_value(&job).unwrap());
        assert_eq!(run_event.payload, serde_json::to_value(&run).unwrap());
        let durable = store.events_after("case", baseline.sequence, 10).unwrap();
        assert_eq!(durable.len(), 2);
        assert_eq!(
            serde_json::to_value(&durable[0]).unwrap(),
            serde_json::to_value(&job_event).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&durable[1]).unwrap(),
            serde_json::to_value(&run_event).unwrap()
        );
        assert_eq!(
            store
                .list_jobs("case")
                .unwrap()
                .iter()
                .find(|entry| entry.id == job.id)
                .unwrap()
                .processed,
            7
        );
        assert_eq!(
            store.list_module_runs("case", "source").unwrap()[0].artifact_count,
            3
        );
        let parent = job.parent_job_id.clone();
        for (step, id) in [parent.clone(), None, None, parent].into_iter().enumerate() {
            job.parent_job_id = id;
            job.message = format!("step {step}");
            store.persist_technique_progress(&job, &run).unwrap();
            let saved = store.get_job("case", "source", &job.id).unwrap().unwrap();
            assert_eq!(
                serde_json::to_value(saved).unwrap(),
                serde_json::to_value(&job).unwrap()
            );
        }
    }

    #[test]
    fn derived_import_journal_is_idempotent_and_replayable() {
        let temp = tempdir().unwrap();
        let store = SqliteControlStore::new(temp.path().join("control.sqlite"));
        store.initialize().unwrap();
        let timestamp = now();
        store
            .create_case(&CaseRecord {
                id: "case".into(),
                name: "Case".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
                created_at: timestamp.clone(),
                updated_at: timestamp.clone(),
                status: "open".into(),
                data_source_count: 0,
            })
            .unwrap();
        store
            .create_source(&DataSourceRecord {
                id: "source".into(),
                case_id: "case".into(),
                name: "Source".into(),
                path: "/evidence".into(),
                canonical_path: "/evidence".into(),
                kind: "directory".into(),
                status: "ready".into(),
                file_count: 1,
                artifact_count: 0,
                technique_ids: Vec::new(),
                error: None,
                created_at: timestamp.clone(),
                updated_at: timestamp.clone(),
            })
            .unwrap();
        let record = DerivedImportRecord {
            id: "relationship".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            parent_file_id: "parent".into(),
            child_file_id: "child".into(),
            module_run_id: "run".into(),
            worker_run_id: "worker".into(),
            input_id: "input".into(),
            relationship: "archive_member".into(),
            original_name: "child.txt".into(),
            relative_path: "child.txt".into(),
            source_path: "/controlled/child".into(),
            final_path: "/store/child".into(),
            size: 5,
            sha256: "0".repeat(64),
            source_offset: None,
            source_length: None,
            depth: 1,
            ancestry_hashes: vec!["1".repeat(64)],
            status: "pending".into(),
            metadata: serde_json::json!({"parserId":"test"}),
            created_at: timestamp.clone(),
            updated_at: timestamp,
            error: None,
        };
        store
            .reserve_derived_imports(std::slice::from_ref(&record))
            .unwrap();
        store
            .reserve_derived_imports(std::slice::from_ref(&record))
            .unwrap();
        let pending = store.pending_derived_imports().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].ancestry_hashes, record.ancestry_hashes);
        store
            .complete_derived_imports(std::slice::from_ref(&record.id))
            .unwrap();
        assert!(store.pending_derived_imports().unwrap().is_empty());
    }

    #[test]
    fn case_list_keeps_order_limit_and_scoped_source_counts() {
        let temp = tempdir().unwrap();
        let store = SqliteControlStore::new(temp.path().join("control.sqlite"));
        store.initialize().unwrap();
        store.connect().unwrap().execute_batch(
            "WITH RECURSIVE ids(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM ids WHERE n<201)
             INSERT INTO cases(id,name,created_at,updated_at)
             SELECT printf('%03d',n),'fixture','a',CASE WHEN n=201 THEN 'b' ELSE 'a' END FROM ids;
             INSERT INTO data_sources(id,case_id,name,path,canonical_path,kind,status,created_at,updated_at)
             SELECT id,id,'fixture','p','p','directory','ready','a','a' FROM cases WHERE id!='000';"
        ).unwrap();
        let cases = store.list_cases().unwrap();
        assert_eq!(cases.len(), 200);
        assert_eq!(cases[0].id, "201");
        assert_eq!(cases[1].id, "000");
        assert_eq!(cases[199].id, "198");
        for case in &cases {
            assert_eq!(case.data_source_count, u64::from(case.id != "000"));
        }
        assert_eq!(store.get_case("199").unwrap().unwrap().data_source_count, 1);
        assert!(store.get_case("missing").unwrap().is_none());
    }

    #[test]
    fn persists_cases_and_events() {
        let temp = tempdir().unwrap();
        let store = SqliteControlStore::new(temp.path().join("control.sqlite"));
        store.initialize().unwrap();
        let timestamp = now();
        let case = CaseRecord {
            id: "case-1".into(),
            name: "Test".into(),
            number: "001".into(),
            examiner: "Examiner".into(),
            description: String::new(),
            created_at: timestamp.clone(),
            updated_at: timestamp,
            status: "open".into(),
            data_source_count: 0,
        };
        store.create_case(&case).unwrap();
        assert_eq!(store.list_cases().unwrap().len(), 1);
        let event = store
            .append_event(
                "case-1",
                "case.notice",
                &serde_json::json!({"message":"ready"}),
            )
            .unwrap();
        assert_eq!(event.sequence, 1);
        store
            .append_event(
                "case-1",
                "case.notice",
                &serde_json::json!({"message":"second"}),
            )
            .unwrap();
        store
            .append_event(
                "case-1",
                "case.notice",
                &serde_json::json!({"message":"third"}),
            )
            .unwrap();
        assert_eq!(store.events_after("case-1", 0, 10).unwrap().len(), 3);
        let recent = store.recent_events("case-1", 2).unwrap();
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].payload["message"], "second");
    }
}

#[cfg(test)]
mod analysis_source_summary_tests {
    use super::*;
    use std::{sync::Barrier, thread};
    use tempfile::{TempDir, tempdir};

    fn fixture() -> (TempDir, SqliteControlStore) {
        let temp = tempdir().unwrap();
        let store = SqliteControlStore::new(temp.path().join("control.sqlite"));
        store.initialize().unwrap();
        let timestamp = now();
        for case_id in ["case", "other-case"] {
            store
                .create_case(&CaseRecord {
                    id: case_id.into(),
                    name: case_id.into(),
                    number: String::new(),
                    examiner: String::new(),
                    description: String::new(),
                    created_at: timestamp.clone(),
                    updated_at: timestamp.clone(),
                    status: "open".into(),
                    data_source_count: 0,
                })
                .unwrap();
        }
        for source_id in ["source", "other-source"] {
            store
                .create_source(&DataSourceRecord {
                    id: source_id.into(),
                    case_id: "case".into(),
                    name: format!("Name {source_id}"),
                    path: format!("synthetic/{source_id}"),
                    canonical_path: format!("synthetic/canonical/{source_id}"),
                    kind: "directory".into(),
                    status: "failed".into(),
                    file_count: 10,
                    artifact_count: 20,
                    technique_ids: vec!["historical-b".into(), "historical-a".into()],
                    error: Some("retained source error".into()),
                    created_at: timestamp.clone(),
                    updated_at: timestamp.clone(),
                })
                .unwrap();
        }
        (temp, store)
    }

    fn source(store: &SqliteControlStore, id: &str) -> DataSourceRecord {
        store.get_source("case", id).unwrap().unwrap()
    }

    fn assert_same_source(actual: &DataSourceRecord, expected: &DataSourceRecord) {
        assert_eq!(
            serde_json::to_value(actual).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
    }

    fn snapshot(store: &SqliteControlStore) -> Value {
        serde_json::json!({
            "cases": store.list_cases().unwrap(),
            "sources": store.list_sources("case").unwrap(),
            "other_case_sources": store.list_sources("other-case").unwrap(),
        })
    }

    #[test]
    fn merge_preserves_latest_nonanalysis_fields_and_finishes_after_case_closure() {
        let (_temp, store) = fixture();
        let other_before = serde_json::to_value(source(&store, "other-source")).unwrap();
        let mut latest = source(&store, "source");
        latest.name = "latest name".into();
        latest.path = "synthetic/latest-path".into();
        latest.canonical_path = "synthetic/latest-canonical-path".into();
        latest.kind = "image".into();
        latest.status = "ready".into();
        latest.error = Some("latest independent error".into());
        latest.file_count = 17;
        latest.artifact_count = 29;
        latest.technique_ids.push("independent-technique".into());
        store.update_source(&latest).unwrap();
        store
            .connect()
            .unwrap()
            .execute("UPDATE cases SET status='closed' WHERE id=?", ["case"])
            .unwrap();
        let case_before = serde_json::to_value(store.get_case("case").unwrap()).unwrap();
        let updated_at = "2026-01-02T00:00:00Z";
        let merged = store
            .merge_analysis_source_summary(
                "case",
                "source",
                5,
                41,
                &[
                    "historical-a".into(),
                    "new-technique".into(),
                    "new-technique".into(),
                    "independent-technique".into(),
                ],
                updated_at,
            )
            .unwrap();
        let mut expected = latest;
        expected.file_count = 22;
        expected.artifact_count = 41;
        expected.technique_ids.push("new-technique".into());
        expected.updated_at = updated_at.into();
        assert_same_source(&merged, &expected);
        assert_same_source(&source(&store, "source"), &merged);
        assert_eq!(
            serde_json::to_value(source(&store, "other-source")).unwrap(),
            other_before
        );
        assert_eq!(
            serde_json::to_value(store.get_case("case").unwrap()).unwrap(),
            case_before
        );
    }

    #[test]
    fn concurrent_merges_keep_both_file_deltas_and_historical_id_unions() {
        let (_temp, store) = fixture();
        let original = source(&store, "source");
        let other_before = serde_json::to_value(source(&store, "other-source")).unwrap();
        let barrier = Arc::new(Barrier::new(3));
        let handles: Vec<_> = [
            (
                3,
                31,
                vec![
                    "historical-a".into(),
                    "worker-a".into(),
                    "shared".into(),
                    "worker-a".into(),
                ],
                "first-update",
            ),
            (
                7,
                47,
                vec!["worker-b".into(), "shared".into()],
                "second-update",
            ),
        ]
        .into_iter()
        .map(|(added_files, artifact_count, technique_ids, updated_at)| {
            let store = store.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                store
                    .merge_analysis_source_summary(
                        "case",
                        "source",
                        added_files,
                        artifact_count,
                        &technique_ids,
                        updated_at,
                    )
                    .unwrap()
            })
        })
        .collect();
        barrier.wait();
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        let merged = source(&store, "source");
        assert_eq!(merged.file_count, 20);
        assert_eq!(
            results
                .iter()
                .filter(|record| record.file_count == 20)
                .count(),
            1
        );
        assert!(
            results
                .iter()
                .any(|record| record.file_count == 13 || record.file_count == 17)
        );
        assert!(results.iter().any(|record| {
            serde_json::to_value(record).unwrap() == serde_json::to_value(&merged).unwrap()
        }));
        let selected: BTreeSet<_> = merged.technique_ids.iter().map(String::as_str).collect();
        assert_eq!(
            selected,
            BTreeSet::from([
                "historical-b",
                "historical-a",
                "worker-a",
                "worker-b",
                "shared"
            ])
        );
        assert_eq!(merged.technique_ids.len(), 5);
        assert_eq!(
            &merged.technique_ids[..original.technique_ids.len()],
            original.technique_ids.as_slice()
        );
        match merged.updated_at.as_str() {
            "first-update" => assert_eq!(merged.artifact_count, 31),
            "second-update" => assert_eq!(merged.artifact_count, 47),
            other => panic!("unexpected merged timestamp: {other}"),
        }
        let mut expected = original;
        expected.file_count = merged.file_count;
        expected.artifact_count = merged.artifact_count;
        expected.technique_ids = merged.technique_ids.clone();
        expected.updated_at = merged.updated_at.clone();
        assert_same_source(&merged, &expected);
        assert_eq!(
            serde_json::to_value(source(&store, "other-source")).unwrap(),
            other_before
        );
    }

    #[test]
    fn missing_or_wrong_scope_returns_not_found_without_creating_rows() {
        let (_temp, store) = fixture();
        let before = snapshot(&store);
        for (case_id, source_id) in [
            ("case", "missing-source"),
            ("other-case", "source"),
            ("missing-case", "source"),
        ] {
            assert!(matches!(
                store.merge_analysis_source_summary(
                    case_id,
                    source_id,
                    1,
                    2,
                    &["new-technique".into()],
                    "attempted-update",
                ),
                Err(AppError::NotFound(_))
            ));
            assert_eq!(snapshot(&store), before);
        }
        assert!(store.get_case("missing-case").unwrap().is_none());
        assert!(
            store
                .get_source("case", "missing-source")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn merge_saturates_to_existing_storage_bounds_and_returns_persisted_values() {
        let (_temp, store) = fixture();
        let mut expected = source(&store, "source");
        expected.file_count = i64::MAX as u64 - 2;
        store.update_source(&expected).unwrap();
        let merged = store
            .merge_analysis_source_summary(
                "case",
                "source",
                u64::MAX,
                u64::MAX,
                &[],
                "bounded-update",
            )
            .unwrap();
        expected.file_count = i64::MAX as u64;
        expected.artifact_count = i64::MAX as u64;
        expected.updated_at = "bounded-update".into();
        assert_same_source(&merged, &expected);
        assert_same_source(&source(&store, "source"), &merged);
        let merged = store
            .merge_analysis_source_summary("case", "source", 1, 0, &[], "zero-artifacts")
            .unwrap();
        expected.artifact_count = 0;
        expected.updated_at = "zero-artifacts".into();
        assert_same_source(&merged, &expected);
        assert_same_source(&source(&store, "source"), &merged);
    }
}

#[cfg(test)]
mod duplicate_analysis_tests {
    use super::*;
    use std::{sync::Barrier, thread};
    use tempfile::{TempDir, tempdir};

    struct Plan {
        parent: JobRecord,
        children: Vec<JobRecord>,
        runs: Vec<ModuleRunRecord>,
        replay: AnalysisPlanRecord,
    }

    impl Plan {
        fn create(&self, store: &SqliteControlStore) -> AppResult<()> {
            store.create_analysis_plan(&self.parent, &self.children, &self.runs, &self.replay)
        }

        fn expected(&self) -> Value {
            serde_json::json!({
                "parent": self.parent,
                "children": self.children,
                "runs": self.runs,
                "replay": self.replay,
            })
        }
    }

    fn fixture() -> (TempDir, SqliteControlStore) {
        let temp = tempdir().unwrap();
        let store = SqliteControlStore::new(temp.path().join("control.sqlite"));
        store.initialize().unwrap();
        let timestamp = now();
        for case_id in ["case", "other-case"] {
            store
                .create_case(&CaseRecord {
                    id: case_id.into(),
                    name: case_id.into(),
                    number: String::new(),
                    examiner: String::new(),
                    description: String::new(),
                    created_at: timestamp.clone(),
                    updated_at: timestamp.clone(),
                    status: "open".into(),
                    data_source_count: 0,
                })
                .unwrap();
        }
        for (case_id, source_id) in [
            ("case", "source"),
            ("case", "other-source"),
            ("other-case", "other-case-source"),
        ] {
            store
                .create_source(&DataSourceRecord {
                    id: source_id.into(),
                    case_id: case_id.into(),
                    name: source_id.into(),
                    path: "synthetic-source".into(),
                    canonical_path: "synthetic-source".into(),
                    kind: "directory".into(),
                    status: "ready".into(),
                    file_count: 0,
                    artifact_count: 0,
                    technique_ids: Vec::new(),
                    error: None,
                    created_at: timestamp.clone(),
                    updated_at: timestamp.clone(),
                })
                .unwrap();
        }
        (temp, store)
    }

    fn plan(id: &str, case_id: &str, source_id: &str, selection: &[String]) -> Plan {
        let timestamp = now();
        let selected: BTreeSet<_> = selection.iter().cloned().collect();
        let parent = JobRecord {
            id: id.into(),
            case_id: case_id.into(),
            data_source_id: source_id.into(),
            technique_id: None,
            technique_version: None,
            parent_job_id: None,
            status: "queued".into(),
            phase: "analysis".into(),
            processed: 0,
            total: Some(selected.len() as u64),
            warning_count: 0,
            message: "synthetic plan".into(),
            error: None,
            created_at: timestamp.clone(),
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        };
        let children: Vec<_> = selected
            .iter()
            .enumerate()
            .map(|(index, technique)| {
                let mut child = parent.clone();
                child.id = format!("{id}-child-{index}");
                child.parent_job_id = Some(parent.id.clone());
                child.technique_id = Some(technique.clone());
                child.technique_version = Some("1".into());
                child
            })
            .collect();
        let runs = children
            .iter()
            .enumerate()
            .map(|(index, child)| ModuleRunRecord {
                id: format!("{id}-run-{index}"),
                case_id: case_id.into(),
                data_source_id: source_id.into(),
                job_id: child.id.clone(),
                technique_id: child.technique_id.clone().unwrap(),
                technique_version: "1".into(),
                status: "queued".into(),
                processed: 0,
                artifact_count: 0,
                warning_count: 0,
                message: "synthetic run".into(),
                error: None,
                created_at: timestamp.clone(),
                started_at: None,
                completed_at: None,
                elapsed_ms: 0,
            })
            .collect();
        let replay = AnalysisPlanRecord {
            job_id: id.into(),
            case_id: case_id.into(),
            data_source_id: source_id.into(),
            technique_ids: selection.to_vec(),
            technique_versions: selected
                .into_iter()
                .map(|technique| (technique, "1".into()))
                .collect(),
            firefox_decrypt_logins: true,
            chromium_decrypt_secrets: true,
            chromium_platform: "auto".into(),
            electron_decrypt_secrets: true,
            electron_platform: "auto".into(),
            zoom_decrypt: false,
            replayable: true,
            replay_block_reason: None,
            created_at: timestamp,
        };
        Plan {
            parent,
            children,
            runs,
            replay,
        }
    }

    fn persisted_plan(store: &SqliteControlStore, plan: &Plan) -> Value {
        let parent = &plan.parent;
        let children: Vec<_> = plan
            .children
            .iter()
            .map(|child| {
                store
                    .get_job(&parent.case_id, &parent.data_source_id, &child.id)
                    .unwrap()
                    .unwrap()
            })
            .collect();
        let stored_runs = store
            .list_module_runs(&parent.case_id, &parent.data_source_id)
            .unwrap();
        let runs: Vec<_> = plan
            .runs
            .iter()
            .map(|run| {
                stored_runs
                    .iter()
                    .find(|stored| stored.id == run.id)
                    .unwrap()
            })
            .collect();
        serde_json::json!({
            "parent": store.get_job(&parent.case_id, &parent.data_source_id, &parent.id).unwrap().unwrap(),
            "children": children,
            "runs": runs,
            "replay": store.get_analysis_plan(&parent.case_id, &parent.data_source_id, &parent.id).unwrap().unwrap(),
        })
    }

    fn snapshot(store: &SqliteControlStore) -> Value {
        let cases: Vec<_> = store
            .list_cases()
            .unwrap()
            .into_iter()
            .map(|case| {
                serde_json::json!({
                    "sources": store.list_sources(&case.id).unwrap(),
                    "jobs": store.list_progress_jobs(&case.id, None, 5_000).unwrap(),
                    "runs": store.list_case_module_runs(&case.id, None, 5_000).unwrap(),
                    "plans": store.list_analysis_plans(&case.id, None).unwrap(),
                    "events": store.events_after(&case.id, 0, 5_000).unwrap(),
                    "audit": store.list_audit_events(&case.id, 200).unwrap(),
                    "case": case,
                })
            })
            .collect();
        serde_json::json!(cases)
    }

    fn row_counts(store: &SqliteControlStore) -> (i64, i64, i64) {
        store
            .connect()
            .unwrap()
            .query_row(
                "SELECT (SELECT COUNT(*) FROM jobs), \
                 (SELECT COUNT(*) FROM module_runs), (SELECT COUNT(*) FROM analysis_plans)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
    }

    fn assert_duplicate(result: AppResult<()>) {
        assert!(
            matches!(&result, Err(AppError::Conflict(message)) if message ==
                "this source already has an active analysis plan for the same techniques; wait for it to finish"),
            "expected duplicate conflict, got {result:?}"
        );
    }

    #[test]
    fn concurrent_selected71_creation_commits_exactly_one_complete_plan() {
        let (_temp, store) = fixture();
        let selection: Vec<_> = (0..71)
            .map(|index| format!("technique-{index:02}"))
            .collect();
        let sources_before = serde_json::to_value(store.list_sources("case").unwrap()).unwrap();
        let barrier = Arc::new(Barrier::new(3));
        let handles: Vec<_> = ["first", "second"]
            .into_iter()
            .map(|id| {
                let store = store.clone();
                let barrier = Arc::clone(&barrier);
                let mut selection = selection.clone();
                if id == "second" {
                    selection.reverse();
                }
                let plan = plan(id, "case", "source", &selection);
                thread::spawn(move || {
                    barrier.wait();
                    let result = plan.create(&store);
                    let accepted = result.is_ok();
                    if !accepted {
                        assert_duplicate(result);
                    }
                    (plan, accepted)
                })
            })
            .collect();
        barrier.wait();
        let outcomes: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        assert_eq!(outcomes.iter().filter(|(_, accepted)| *accepted).count(), 1);
        assert_eq!(row_counts(&store), (72, 71, 1));
        for (plan, accepted) in &outcomes {
            if *accepted {
                assert_eq!(persisted_plan(&store, plan), plan.expected());
            } else {
                for job in std::iter::once(&plan.parent).chain(&plan.children) {
                    assert!(store.get_job("case", "source", &job.id).unwrap().is_none());
                }
                assert!(
                    store
                        .get_analysis_plan("case", "source", &plan.parent.id)
                        .unwrap()
                        .is_none()
                );
            }
        }
        assert_eq!(
            serde_json::to_value(store.list_sources("case").unwrap()).unwrap(),
            sources_before
        );
        assert_eq!(store.event_watermark("case").unwrap(), 0);
    }

    #[test]
    fn reordered_and_repeated_ids_are_duplicates_without_mutating_existing_work() {
        let (_temp, store) = fixture();
        let mut original = plan(
            "original",
            "case",
            "source",
            &["alpha".into(), "beta".into()],
        );
        original.parent.status = "running".into();
        original.create(&store).unwrap();
        let before = snapshot(&store);
        for (index, selection) in [
            vec!["beta".into(), "alpha".into()],
            vec!["beta".into(), "alpha".into(), "beta".into()],
        ]
        .into_iter()
        .enumerate()
        {
            let mut retry = plan(&format!("retry-{index}"), "case", "source", &selection);
            retry.replay.firefox_decrypt_logins = false;
            retry.replay.replayable = false;
            retry.replay.replay_block_reason = Some("synthetic restriction".into());
            assert_duplicate(retry.create(&store));
            assert_eq!(snapshot(&store), before);
        }
        assert_eq!(persisted_plan(&store, &original), original.expected());
        assert_eq!(row_counts(&store), (3, 2, 1));
    }

    #[test]
    fn preexisting_duplicate_active_plans_are_left_unchanged() {
        let (_temp, store) = fixture();
        let selection = ["alpha".into(), "beta".into()];
        let mut first = plan("first", "case", "source", &selection);
        first.parent.status = "complete".into();
        first.create(&store).unwrap();
        let second = plan("second", "case", "source", &selection);
        second.create(&store).unwrap();
        // Model an already-persisted running/queued pair in this temporary DB.
        first.parent.status = "running".into();
        store.update_job(&first.parent).unwrap();
        let before = snapshot(&store);
        let retry = plan("retry", "case", "source", &selection);
        assert_duplicate(retry.create(&store));
        assert_eq!(snapshot(&store), before);
        assert_eq!(persisted_plan(&store, &first), first.expected());
        assert_eq!(persisted_plan(&store, &second), second.expected());
        assert_eq!(row_counts(&store), (6, 4, 2));
    }

    #[test]
    fn every_nonterminal_persisted_parent_status_prevents_duplicates() {
        let (_temp, store) = fixture();
        let selection = ["alpha".into()];
        let mut original = plan("original", "case", "source", &selection);
        original.create(&store).unwrap();
        for (index, status) in ["queued", "running", "paused", "cancelling", "unknown", ""]
            .into_iter()
            .enumerate()
        {
            original.parent.status = status.into();
            store.update_job(&original.parent).unwrap();
            let before = snapshot(&store);
            let retry = plan(&format!("retry-{index}"), "case", "source", &selection);
            assert_duplicate(retry.create(&store));
            assert_eq!(snapshot(&store), before);
        }
        assert_eq!(row_counts(&store), (2, 1, 1));
    }

    #[test]
    fn terminal_persisted_parents_allow_retry_without_changing_old_children() {
        for status in ["complete", "failed", "cancelled", "skipped", "blocked"] {
            let (_temp, store) = fixture();
            let selection = ["alpha".into(), "beta".into()];
            let mut original = plan("original", "case", "source", &selection);
            original.create(&store).unwrap();
            original.parent.status = status.into();
            store.update_job(&original.parent).unwrap();
            let retry = plan("retry", "case", "source", &selection);
            retry.create(&store).unwrap();
            assert_eq!(persisted_plan(&store, &original), original.expected());
            assert_eq!(persisted_plan(&store, &retry), retry.expected());
            assert_eq!(row_counts(&store), (6, 4, 2));
            assert_eq!(store.event_watermark("case").unwrap(), 0);
        }
    }

    #[test]
    fn startup_interrupts_orphaned_jobs_once_without_changing_finished_history() {
        let (_temp, store) = fixture();
        let selection = ["alpha".into(), "beta".into()];
        let mut work = plan("orphan", "case", "source", &selection);
        work.parent.status = "running".into();
        work.children[0].status = "complete".into();
        work.runs[0].status = "complete".into();
        work.runs[1].status = "running".into();
        work.runs[1].processed = 17;
        work.create(&store).unwrap();
        let db = store.connect().unwrap();
        db.execute(
            "UPDATE data_sources SET status='analyzing' WHERE id='source'",
            [],
        )
        .unwrap();
        store.interrupt_orphaned_jobs().unwrap();
        let after = persisted_plan(&store, &work);
        let jobs = store.list_jobs("case").unwrap();
        assert_eq!(
            jobs.iter()
                .filter(|j| j.status == "failed"
                    && j.phase == "interrupted"
                    && j.completed_at.is_some())
                .count(),
            2
        );
        assert_eq!(jobs.iter().filter(|j| j.status == "complete").count(), 1);
        assert_eq!(
            store.get_source("case", "source").unwrap().unwrap().status,
            "ready"
        );
        let count: i64 = db.query_row("SELECT count(*) FROM module_runs WHERE status='failed' AND processed=17 AND completed_at IS NOT NULL", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 1);
        store.interrupt_orphaned_jobs().unwrap();
        assert_eq!(persisted_plan(&store, &work), after);
        plan("retry", "case", "source", &selection)
            .create(&store)
            .unwrap();
    }

    #[test]
    fn incoming_terminal_history_does_not_conflict_with_or_change_active_work() {
        for active_status in ["queued", "running"] {
            let (_temp, store) = fixture();
            let selection = ["alpha".into(), "beta".into()];
            let mut active = plan("active", "case", "source", &selection);
            active.parent.status = active_status.into();
            active.create(&store).unwrap();
            let active_before = persisted_plan(&store, &active);
            let sources_before = serde_json::to_value(store.list_sources("case").unwrap()).unwrap();
            for status in ["complete", "failed", "cancelled", "skipped", "blocked"] {
                let mut history = plan(status, "case", "source", &selection);
                history.parent.status = status.into();
                history.create(&store).unwrap();
                assert_eq!(persisted_plan(&store, &history), history.expected());
                assert_eq!(persisted_plan(&store, &active), active_before);
            }
            assert_eq!(row_counts(&store), (18, 12, 6));
            let before_unknown = snapshot(&store);
            let mut unknown = plan("unknown", "case", "source", &selection);
            unknown.parent.status = "future-status".into();
            assert_duplicate(unknown.create(&store));
            assert_eq!(snapshot(&store), before_unknown);
            assert_eq!(
                serde_json::to_value(store.list_sources("case").unwrap()).unwrap(),
                sources_before
            );
            assert_eq!(store.event_watermark("case").unwrap(), 0);
        }
    }

    #[test]
    fn different_source_case_or_exact_selection_does_not_block_or_cancel() {
        let (_temp, store) = fixture();
        let selection = ["alpha".into(), "beta".into()];
        let plans = [
            plan("original", "case", "source", &selection),
            plan("different-source", "case", "other-source", &selection),
            plan(
                "different-case",
                "other-case",
                "other-case-source",
                &selection,
            ),
            plan("subset", "case", "source", &["alpha".into()]),
            plan(
                "superset",
                "case",
                "source",
                &["alpha".into(), "beta".into(), "gamma".into()],
            ),
            plan(
                "different-member",
                "case",
                "source",
                &["alpha".into(), "gamma".into()],
            ),
        ];
        for plan in &plans {
            plan.create(&store).unwrap();
        }
        for plan in &plans {
            assert_eq!(persisted_plan(&store, plan), plan.expected());
        }
        assert_eq!(row_counts(&store), (18, 12, 6));
        assert_eq!(store.event_watermark("case").unwrap(), 0);
        assert_eq!(store.event_watermark("other-case").unwrap(), 0);
    }

    #[test]
    fn duplicate_guard_preserves_parent_and_run_metadata_validation() {
        let (_temp, store) = fixture();
        let selection = ["alpha".into()];
        plan("original", "case", "source", &selection)
            .create(&store)
            .unwrap();
        let before = snapshot(&store);
        let mut invalid_replay = plan("bad-replay", "case", "source", &selection);
        invalid_replay.replay.job_id = "wrong-parent".into();
        assert!(matches!(
            invalid_replay.create(&store),
            Err(AppError::Internal(_))
        ));
        let mut invalid_run = plan("bad-run", "case", "source", &selection);
        invalid_run.runs[0].job_id = "wrong-child".into();
        assert!(matches!(
            invalid_run.create(&store),
            Err(AppError::Internal(_))
        ));
        let mut invalid_child = plan("bad-child", "case", "source", &selection);
        invalid_child.children[0].parent_job_id = Some("wrong-parent".into());
        assert!(matches!(
            invalid_child.create(&store),
            Err(AppError::Internal(_))
        ));
        assert_eq!(snapshot(&store), before);
        assert_eq!(row_counts(&store), (2, 1, 1));
    }
}
