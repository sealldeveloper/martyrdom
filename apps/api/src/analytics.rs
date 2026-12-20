mod file_types;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use duckdb::{Connection, OptionalExt, params, params_from_iter, types::Value as DuckValue};
use martyrdom_accounts::{
    AccountAttribute, AccountCredential, AccountCredentialSummary, AccountDetails,
    AccountSummary as AccountRecordSummary, AssociatedObject, CursorPage,
};
use martyrdom_outbox::{
    AnalyticsBatch as OutboxAnalyticsBatch, AnalyticsCommit as OutboxAnalyticsCommit,
    AnalyticsEngine, AnalyticsReceipt, AnalyticsStore as OutboxAnalyticsStore, BatchId,
    OutboxError, RECEIPT_SCHEMA_VERSION,
};
use martyrdom_source_summary::DataSourceSummarySnapshot;
use serde::{Deserialize, Serialize};

use crate::{
    error::{AppError, AppResult},
    models::{
        AnalysisSecretReference, ArtifactBatch, ArtifactQuery, ArtifactRecord,
        ArtifactSecretReveal, DataSourceRecord, DerivedFileBatch, EmailClientsResponse,
        EphemeralSecret, FileBatch, FileHierarchyQuery, FileQuery, FileRecord, ModuleRunRecord,
        Page, WebArtifactCategory, WebArtifactProfile, WebArtifactTree,
    },
    native::NavigationPresence,
    portability::{
        MAX_PORTABLE_ARTIFACTS, MAX_PORTABLE_FILES, PortableAnalyticsSnapshot, PortableImportPlan,
    },
    windows::{
        self, AccountAssociationQuery, AccountChildQuery, AccountCredentialQuery,
        AccountProjectionQuery,
    },
};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS analytics_migrations (
    name VARCHAR PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS analytics_meta (
    key VARCHAR PRIMARY KEY,
    value VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS files (
    id VARCHAR PRIMARY KEY,
    case_id VARCHAR NOT NULL,
    data_source_id VARCHAR NOT NULL,
    parent_id VARCHAR,
    name VARCHAR NOT NULL,
    relative_path VARCHAR NOT NULL,
    extension VARCHAR NOT NULL,
    mime_type VARCHAR NOT NULL,
    size BIGINT,
    modified_at VARCHAR,
    created_at VARCHAR,
    accessed_at VARCHAR,
    hash VARCHAR,
    kind VARCHAR NOT NULL,
    allocation VARCHAR NOT NULL,
    artifact_count BIGINT NOT NULL,
    tags_json VARCHAR NOT NULL,
    owner VARCHAR,
    permissions VARCHAR,
    preview_text VARCHAR,
    detected_mime_type VARCHAR,
    detected_mime_confidence BIGINT,
    detected_mime_parser VARCHAR,
    detected_mime_version VARCHAR,
    content_path VARCHAR,
    derivation_depth BIGINT NOT NULL DEFAULT 0,
    content_sha256 VARCHAR,
    ancestry_hashes_json VARCHAR NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_files_case_source_parent_kind_name ON files(case_id, data_source_id, parent_id, kind, name, id);

-- Candidate-only index. Names/MIME are discovery hints, not proof of a valid hive.
CREATE TABLE IF NOT EXISTS registry_hive_candidates (
    file_id VARCHAR PRIMARY KEY,
    case_id VARCHAR NOT NULL,
    data_source_id VARCHAR NOT NULL,
    lower_name VARCHAR NOT NULL,
    display_name VARCHAR NOT NULL,
    source_path VARCHAR NOT NULL,
    byte_length BIGINT,
    allocation VARCHAR NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_registry_hives_scope_page
    ON registry_hive_candidates(case_id,data_source_id,lower_name,file_id);
CREATE INDEX IF NOT EXISTS idx_registry_hives_case_page
    ON registry_hive_candidates(case_id,lower_name,file_id);
CREATE TABLE IF NOT EXISTS registry_hive_scope_revisions (
    case_id VARCHAR NOT NULL,
    scope_kind VARCHAR NOT NULL,
    source_id VARCHAR NOT NULL,
    revision VARCHAR NOT NULL,
    PRIMARY KEY(case_id,scope_kind,source_id)
);

CREATE TABLE IF NOT EXISTS artifacts (
    id VARCHAR PRIMARY KEY,
    case_id VARCHAR NOT NULL,
    data_source_id VARCHAR NOT NULL,
    file_id VARCHAR,
    artifact_type VARCHAR NOT NULL,
    title VARCHAR NOT NULL,
    value VARCHAR NOT NULL,
    source VARCHAR NOT NULL,
    event_timestamp VARCHAR,
    domain VARCHAR,
    details_json VARCHAR NOT NULL,
    parser_id VARCHAR NOT NULL,
    parser_version VARCHAR NOT NULL,
    provenance_json VARCHAR NOT NULL,
    module_run_id VARCHAR,
    technique_id VARCHAR,
    is_current BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS current_artifact_runs (
    case_id VARCHAR NOT NULL,
    data_source_id VARCHAR NOT NULL,
    technique_id VARCHAR NOT NULL,
    module_run_id VARCHAR NOT NULL,
    technique_version VARCHAR NOT NULL,
    promoted_at TIMESTAMP DEFAULT current_timestamp,
    PRIMARY KEY(case_id, data_source_id, technique_id)
);
CREATE INDEX IF NOT EXISTS idx_current_artifact_runs_run ON current_artifact_runs(module_run_id);

CREATE TABLE IF NOT EXISTS derived_relationships (
    id VARCHAR PRIMARY KEY,
    case_id VARCHAR NOT NULL,
    data_source_id VARCHAR NOT NULL,
    parent_file_id VARCHAR NOT NULL,
    child_file_id VARCHAR NOT NULL,
    relationship VARCHAR NOT NULL,
    original_name VARCHAR NOT NULL,
    relative_path VARCHAR NOT NULL,
    parser_id VARCHAR NOT NULL,
    parser_version VARCHAR NOT NULL,
    module_run_id VARCHAR NOT NULL,
    worker_run_id VARCHAR NOT NULL,
    input_id VARCHAR NOT NULL,
    source_offset BIGINT,
    source_length BIGINT,
    metadata_json VARCHAR NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_derived_parent ON derived_relationships(case_id,parent_file_id,child_file_id);
CREATE INDEX IF NOT EXISTS idx_derived_child ON derived_relationships(case_id,child_file_id);

CREATE TABLE IF NOT EXISTS ingest_batches (
    watermark BIGINT PRIMARY KEY,
    case_id VARCHAR NOT NULL,
    data_source_id VARCHAR NOT NULL,
    record_kind VARCHAR NOT NULL,
    batch_sequence BIGINT NOT NULL,
    row_count BIGINT NOT NULL,
    committed_at TIMESTAMP DEFAULT current_timestamp,
    run_id VARCHAR,
    checksum VARCHAR,
    idempotency_key VARCHAR,
    schema_version BIGINT,
    engine VARCHAR,
    analytics_generation VARCHAR,
    job_id VARCHAR,
    commit_token VARCHAR,
    committed_at_ms BIGINT,
    summary_json VARCHAR,
    receipt_digest VARCHAR,
    UNIQUE(data_source_id, record_kind, batch_sequence)
);
"#;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchCommit {
    pub watermark: u64,
    pub rows: usize,
    pub duplicate: bool,
    /// Present for crash-consistent source file batches. Other analytical
    /// projections remain on the legacy boundary until their own cutover.
    pub receipt: Option<AnalyticsReceipt>,
}

/// Minimal internal file projection for technique input selection. It is not
/// exposed through the case/files HTTP contract.
#[derive(Debug, Clone)]
pub struct CandidateFileRecord {
    pub id: String,
    pub path: String,
    pub mime_type: String,
    pub size: Option<u64>,
    pub allocation: String,
    pub content_path: Option<String>,
    pub derivation_depth: u32,
    pub content_sha256: Option<String>,
    pub ancestry_hashes: Vec<String>,
}

/// An indexed discovery hint. Opening must still validate bytes and evidence identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryHiveCandidate {
    pub file_id: String,
    pub data_source_id: String,
    pub display_name: String,
    pub source_path: String,
    pub byte_length: Option<u64>,
    pub allocation: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryCandidateCursor {
    case_id: String,
    source_id: Option<String>,
    revision: String,
    file_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactTypeCount {
    pub artifact_type: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedFileTypeCount {
    pub mime_type: String,
    pub count: u64,
    pub size_bytes: Option<u64>,
}

pub trait AnalyticsStore: Send + Sync {
    fn navigation_presence(
        &self,
        case_id: &str,
        source_id: Option<&str>,
        sources: &[DataSourceRecord],
    ) -> AppResult<NavigationPresence>;
    fn engine_name(&self) -> &'static str;
    fn check_delete_scope(&self, scope: &crate::deletion::DeleteScope) -> AppResult<()>;
    fn delete_scope(&self, scope: &crate::deletion::DeleteScope) -> AppResult<()>;
    fn initialize(&self) -> AppResult<()>;
    fn append_file_batch(&self, batch: &FileBatch) -> AppResult<BatchCommit>;
    /// Source-ingest write path with a stable job/run identity for receipts.
    fn append_file_batch_for_job(&self, batch: &FileBatch, job_id: &str) -> AppResult<BatchCommit>;
    fn append_artifact_batch(&self, batch: &ArtifactBatch) -> AppResult<BatchCommit>;
    /// Coalesced multi-technique artifact commit in a single DuckDB transaction.
    fn append_mixed_artifact_batches(&self, batches: &[ArtifactBatch]) -> AppResult<Vec<BatchCommit>> {
        let mut commits = Vec::with_capacity(batches.len());
        for batch in batches {
            commits.push(self.append_artifact_batch(batch)?);
        }
        Ok(commits)
    }
    /// Coalesced multi-technique artifact commit that defers `UPDATE files` MIME
    /// projections to an explicit `apply_file_type_projections` bulk pass (used by
    /// `AsyncArtifactSink` during Wave 1 so 50+ mid-run flushes don't repeatedly
    /// rewrite the `files` table in DuckDB MVCC).
    fn append_mixed_artifact_batches_deferred_mime(
        &self,
        batches: &[ArtifactBatch],
    ) -> AppResult<Vec<BatchCommit>> {
        self.append_mixed_artifact_batches(batches)
    }
    /// Applies a deduplicated bulk batch of trusted `file.type` MIME detections
    /// `(case_id, source_id, file_id, mime_type, confidence, parser_id, parser_version)`
    /// to `files` and `registry_hive_candidates` in one transaction.
    fn apply_file_type_projections(
        &self,
        _projections: &[(String, String, String, String, i64, String, String)],
    ) -> AppResult<()> {
        Ok(())
    }
    fn set_live_run(&self, _run: &ModuleRunRecord, _visible: bool) {}
    /// Atomically replaces the visible artifact set for one technique only after
    /// its coordinator run has completed successfully.
    fn promote_artifact_run(
        &self,
        case_id: &str,
        source_id: &str,
        technique_id: &str,
        technique_version: &str,
        module_run_id: &str,
    ) -> AppResult<BatchCommit>;
    /// Bulk atomic promotion of multiple completed techniques in one transaction.
    fn promote_artifact_runs_bulk(
        &self,
        case_id: &str,
        source_id: &str,
        runs: &[(String, String, String)],
    ) -> AppResult<u64> {
        let mut last = self.watermark();
        for (technique_id, technique_version, module_run_id) in runs {
            let commit = self.promote_artifact_run(
                case_id,
                source_id,
                technique_id,
                technique_version,
                module_run_id,
            )?;
            last = commit.watermark;
        }
        Ok(last)
    }
    /// Removes uncommitted (`is_current = FALSE`) artifacts for a resuming
    /// `module_run_id` whose `file_id` was not durably checkpointed, and returns
    /// the surviving artifact count for that run.
    fn prune_uncheckpointed_run_artifacts(
        &self,
        case_id: &str,
        source_id: &str,
        module_run_id: &str,
        keep_file_ids: &std::collections::HashSet<String>,
    ) -> AppResult<u64> {
        let _ = (case_id, source_id, module_run_id, keep_file_ids);
        Ok(0)
    }
    /// Prunes permanently dead (`is_current = FALSE`) artifact rows whose
    /// `module_run_id` is not in `active_run_ids` and compacts bloated
    /// databases in a single filtered rebuild pass (avoiding slow ART-index
    /// deletes across millions of dead rows). Safe to call after
    /// `reconcile_artifact_runs` on startup.
    fn prune_and_compact_startup(
        &self,
        _active_run_ids: &std::collections::HashSet<String>,
    ) -> AppResult<u64> {
        Ok(0)
    }
    /// Removes older superseded (`is_current = FALSE`) artifact rows for
    /// techniques whose newly promoted runs have already been durably marked
    /// `complete` in the control store.
    fn prune_superseded_runs_for_techniques(
        &self,
        _case_id: &str,
        _source_id: &str,
        _promoted_runs: &[(String, String)],
    ) -> AppResult<u64> {
        Ok(0)
    }
    /// Removes uncommitted (`is_current = FALSE`) artifact rows left behind by
    /// a failed or cancelled module run after the control store has recorded
    /// its terminal status.
    fn prune_failed_run_artifacts(
        &self,
        _case_id: &str,
        _source_id: &str,
        _module_run_id: &str,
    ) -> AppResult<u64> {
        Ok(0)
    }
    fn prune_failed_runs_artifacts(
        &self,
        _case_id: &str,
        _source_id: &str,
        _module_run_ids: &[String],
    ) -> AppResult<u64> {
        Ok(0)
    }
    /// Rebuilds current-result pointers from durable successful module-run
    /// history. Used at startup for migrations and crash reconciliation.
    fn reconcile_artifact_runs(&self, runs: &[ModuleRunRecord]) -> AppResult<bool>;
    /// Returns the visible, latest-successful artifact count for a source.
    fn current_artifact_count(&self, case_id: &str, source_id: &str) -> AppResult<u64>;
    /// Reads every source's visible count in one pass for startup reconciliation.
    /// Missing keys have zero visible artifacts.
    fn current_artifact_counts(&self) -> AppResult<HashMap<(String, String), u64>>;
    fn import_derived_batch(&self, batch: &DerivedFileBatch) -> AppResult<BatchCommit>;
    fn portable_analytics_snapshot(&self, case_id: &str) -> AppResult<PortableAnalyticsSnapshot>;
    fn import_portable_case(&self, plan: &PortableImportPlan) -> AppResult<u64>;
    fn rollback_portable_case(&self, case_id: &str) -> AppResult<()>;
    fn list_files(&self, case_id: &str, query: &FileQuery) -> AppResult<Page<FileRecord>>;
    /// Pages all raw file rows in public name/ID order without repeated totals
    /// or unrelated display columns. The cursor includes unallocated rows so
    /// callers may filter them without skipping a later page.
    fn candidate_file_page(
        &self,
        case_id: &str,
        source_id: &str,
        after: Option<(&str, &str)>,
        limit: usize,
    ) -> AppResult<(Vec<CandidateFileRecord>, Option<(String, String)>)>;
    /// Streams allocated/derived candidate files with a non-null size in
    /// deterministic `(lower(name), id)` order without keyset re-query overhead.
    fn scan_candidate_files(
        &self,
        case_id: &str,
        data_source_id: &str,
        visit: &mut dyn FnMut(CandidateFileRecord) -> AppResult<()>,
    ) -> AppResult<()> {
        let mut cursor: Option<(String, String)> = None;
        loop {
            let (page, next) = self.candidate_file_page(
                case_id,
                data_source_id,
                cursor
                    .as_ref()
                    .map(|(name, id)| (name.as_str(), id.as_str())),
                5_000,
            )?;
            for file in page {
                if !matches!(file.allocation.as_str(), "allocated" | "derived")
                    || file.size.is_none()
                {
                    continue;
                }
                visit(file)?;
            }
            let Some(next_cursor) = next else {
                break;
            };
            cursor = Some(next_cursor);
        }
        Ok(())
    }
    /// Pages the persisted candidate-only index (not all source files). The
    /// opaque cursor fences case/source and invalidates after scoped writes.
    /// Hints never establish whether a hive is parseable or can be opened.
    fn registry_hive_candidate_page(
        &self,
        case_id: &str,
        source_id: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> AppResult<(Vec<RegistryHiveCandidate>, Option<String>)>;
    fn list_file_hierarchy(
        &self,
        case_id: &str,
        source_id: &str,
        parent_id: Option<&str>,
        query: &FileHierarchyQuery,
    ) -> AppResult<Page<FileRecord>>;
    fn get_file(&self, case_id: &str, id: &str) -> AppResult<Option<FileRecord>>;
    fn get_file_by_source_path(
        &self,
        case_id: &str,
        source_id: &str,
        path: &str,
    ) -> AppResult<Option<FileRecord>>;
    fn artifact_type_counts(
        &self,
        case_id: &str,
        source_id: Option<&str>,
    ) -> AppResult<Vec<ArtifactTypeCount>>;
    fn detected_file_type_counts(
        &self,
        case_id: &str,
        source_id: Option<&str>,
    ) -> AppResult<Vec<DetectedFileTypeCount>>;
    fn email_client_tree(
        &self,
        case_id: &str,
        source_id: Option<&str>,
    ) -> AppResult<EmailClientsResponse>;
    fn get_artifact(&self, case_id: &str, id: &str) -> AppResult<Option<ArtifactRecord>>;
    fn reveal_artifact_secret(
        &self,
        case_id: &str,
        source_id: &str,
        artifact_id: &str,
        field_path: &str,
    ) -> AppResult<Option<ArtifactSecretReveal>>;
    fn resolve_analysis_secret_reference(
        &self,
        case_id: &str,
        source_id: &str,
        reference: &AnalysisSecretReference,
    ) -> AppResult<Option<EphemeralSecret>>;
    fn resolve_same_run_keychain_secret(
        &self,
        case_id: &str,
        source_id: &str,
        module_run_id: &str,
        scope: &crate::artifact_secrets::SameRunSafeStorageScope,
    ) -> AppResult<Option<EphemeralSecret>>;
    fn list_artifacts(
        &self,
        case_id: &str,
        query: &ArtifactQuery,
    ) -> AppResult<Page<ArtifactRecord>>;
    fn web_artifact_tree(
        &self,
        case_id: &str,
        sources: &[DataSourceRecord],
    ) -> AppResult<WebArtifactTree>;
    fn search_accounts(
        &self,
        case_id: &str,
        sources: &[DataSourceRecord],
        query: &AccountProjectionQuery,
    ) -> AppResult<CursorPage<AccountRecordSummary>>;
    fn get_account(
        &self,
        case_id: &str,
        sources: &[DataSourceRecord],
        account_id: &str,
        data_source_id: Option<&str>,
    ) -> AppResult<Option<AccountDetails>>;
    fn list_account_attributes(
        &self,
        case_id: &str,
        sources: &[DataSourceRecord],
        account_id: &str,
        query: &AccountChildQuery,
    ) -> AppResult<Option<CursorPage<AccountAttribute>>>;
    fn list_account_associations(
        &self,
        case_id: &str,
        sources: &[DataSourceRecord],
        account_id: &str,
        query: &AccountAssociationQuery,
    ) -> AppResult<Option<CursorPage<AssociatedObject>>>;
    fn list_account_credentials(
        &self,
        case_id: &str,
        sources: &[DataSourceRecord],
        account_id: &str,
        query: &AccountCredentialQuery,
    ) -> AppResult<Option<CursorPage<AccountCredentialSummary>>>;
    fn get_account_credential(
        &self,
        case_id: &str,
        sources: &[DataSourceRecord],
        account_id: &str,
        credential_id: &str,
        data_source_id: Option<&str>,
    ) -> AppResult<Option<AccountCredential>>;
    fn source_summary(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        runs: &[ModuleRunRecord],
        facet_limit: u16,
    ) -> AppResult<DataSourceSummarySnapshot>;
    fn run_cypher_query(
        &self,
        _case_id: &str,
        _data_source_id: Option<&str>,
        _query: &str,
    ) -> AppResult<crate::cypher::CypherQueryResult> {
        Err(AppError::BadRequest(
            "Cypher queries require the DuckDB analytics store".into(),
        ))
    }
    fn compare_sources(
        &self,
        _case_id: &str,
        _query: &crate::compare::SourceComparisonQuery,
    ) -> AppResult<crate::compare::SourceComparisonResult> {
        Err(AppError::BadRequest(
            "Source comparison requires the DuckDB analytics store".into(),
        ))
    }
    /// Receipt ledger for crash-consistent source-file batches.
    fn outbox_generation(&self) -> AppResult<String>;
    fn outbox_receipt(&self, run_id: &str, sequence: u64) -> AppResult<Option<AnalyticsReceipt>>;
    fn outbox_receipts_after(
        &self,
        run_id: &str,
        sequence: u64,
        limit: usize,
    ) -> AppResult<Vec<AnalyticsReceipt>>;
    fn outbox_latest_receipt(&self, run_id: &str) -> AppResult<Option<AnalyticsReceipt>>;
    /// Return latest receipts in the same order as the supplied run IDs.
    /// The default preserves existing stores' per-run lookup behavior.
    fn outbox_latest_receipts(&self, run_ids: &[&str]) -> AppResult<Vec<Option<AnalyticsReceipt>>> {
        run_ids
            .iter()
            .map(|id| self.outbox_latest_receipt(id))
            .collect()
    }
    fn watermark(&self) -> u64;
    /// Highest committed `batch_sequence` (or watermark) across `ingest_batches`,
    /// so new sessions never collide with previously committed batch sequences.
    fn max_batch_sequence(&self) -> u64 {
        self.watermark()
    }
}

// Keep SQL backfill/projection and fast ingest classification in sync. This
// table lists only plausible, indexed regular evidence. Nothing parses here.
const REGISTRY_CANDIDATE_SQL: &str = "kind='file' AND allocation IN ('allocated','derived') AND (\
    (lower(name) IN ('system','software','security','default','components','drivers') AND (\
        NOT regexp_matches(lower(replace(relative_path, chr(92), '/')), '(^|/)(etc|usr|var|opt|lib|share)/') \
        OR regexp_matches(lower(replace(relative_path, chr(92), '/')), '(^|/)system32/config/'))) \
    OR lower(name) IN ('sam','bcd','bcd-template','elam','bbi','userdiff','ntuser.dat','ntuser.man','usrclass.dat') \
    OR lower(name) LIKE '%.hiv' OR lower(name) LIKE '%.hive' OR lower(name) LIKE '%.regf' OR lower(name) LIKE '%.hve' \
    OR (lower(detected_mime_type) IN ('application/x-windows-registry-hive','application/vnd.microsoft.registry') \
        AND detected_mime_confidence BETWEEN 80 AND 100 \
        AND detected_mime_parser IN ('org.martyrdom.file.type','org.martyrdom.file-type')))";

fn registry_candidate_file(row: &FileRecord) -> bool {
    if row.kind != "file" || !matches!(row.allocation.as_str(), "allocated" | "derived") {
        return false;
    }
    // Filter common Unix collisions at indexing time, not just in navigation.
    // A mounted Windows config directory or trusted detection still wins.
    let named = crate::registry_catalog::is_registry_hive_basename(&row.name)
        && match row.name.to_ascii_lowercase().as_str() {
            "system" | "software" | "security" | "default" | "components" | "drivers" => {
                let path = format!("/{}", row.path.replace('\\', "/").to_ascii_lowercase());
                path.contains("/system32/config/")
                    || !["/etc/", "/usr/", "/var/", "/opt/", "/lib/", "/share/"]
                        .iter()
                        .any(|dir| path.contains(*dir))
            }
            _ => true,
        };
    named
        || (row.detected_mime_type.as_deref().is_some_and(|mime| {
            matches!(
                mime.to_ascii_lowercase().as_str(),
                "application/x-windows-registry-hive" | "application/vnd.microsoft.registry"
            )
        }) && row
            .detected_mime_confidence
            .is_some_and(|confidence| (80..=100).contains(&confidence))
            && matches!(
                row.detected_mime_parser.as_deref(),
                Some("org.martyrdom.file.type" | "org.martyrdom.file-type")
            ))
}

fn bump_registry_scope_revision(
    connection: &Connection,
    case_id: &str,
    source_id: &str,
) -> AppResult<()> {
    for (kind, source) in [("case", ""), ("source", source_id)] {
        connection.execute(
            "INSERT INTO registry_hive_scope_revisions(case_id,scope_kind,source_id,revision) VALUES(?,?,?,?) \
             ON CONFLICT(case_id,scope_kind,source_id) DO UPDATE SET revision=excluded.revision",
            params![case_id, kind, source, uuid::Uuid::new_v4().to_string()],
        )?;
    }
    Ok(())
}

fn refresh_registry_detection_candidates(connection: &Connection) -> AppResult<()> {
    // A stronger later signature may change a previously trusted registry
    // MIME to another type. SEMI JOIN preserves one row per files primary key
    // even for repeated detections. OFFSET 0 keeps DuckDB from pushing the
    // expensive name/path checks down to the entire catalog before the join.
    connection.execute_batch(&format!(
        "DELETE FROM registry_hive_candidates c USING registry_hive_detection_files p \
             WHERE c.file_id=p.file_id AND c.case_id=p.case_id AND c.data_source_id=p.data_source_id; \
         INSERT INTO registry_hive_candidates(file_id,case_id,data_source_id,lower_name,display_name,source_path,byte_length,allocation) \
             SELECT f.id,f.case_id,f.data_source_id,lower(f.name),f.name,f.relative_path,f.size,f.allocation \
             FROM (SELECT f.* FROM files f SEMI JOIN registry_hive_detection_files p \
                   ON f.id=p.file_id AND f.case_id=p.case_id AND f.data_source_id=p.data_source_id OFFSET 0) f \
             WHERE {REGISTRY_CANDIDATE_SQL}; \
         DROP TABLE registry_hive_detection_files"
    ))?;
    Ok(())
}

fn append_registry_candidates(connection: &Connection, rows: &[FileRecord]) -> AppResult<()> {
    let mut appender = None;
    for row in rows.iter().filter(|row| registry_candidate_file(row)) {
        if appender.is_none() {
            appender = Some(connection.appender("registry_hive_candidates")?);
        }
        appender
            .as_mut()
            .expect("appender initialized above")
            .append_row(params![
                row.id,
                row.case_id,
                row.data_source_id,
                row.name.to_ascii_lowercase(),
                row.name,
                row.path,
                row.size.map(to_i64),
                row.allocation,
            ])?;
    }
    if let Some(mut appender) = appender {
        appender.flush()?;
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
struct AccountProjectionCacheKey {
    case_id: String,
    data_source_id: Option<String>,
    watermark: u64,
    live_runs: Vec<(String, String, String)>,
    sources: Vec<(String, String)>,
}

struct AccountProjectionCacheEntry {
    key: AccountProjectionCacheKey,
    accounts: std::sync::Arc<Vec<windows::AccountAggregate>>,
}

pub struct DuckDbAnalyticsStore {
    path: PathBuf,
    writer: Mutex<()>,
    // Owns the database instance without holding a read transaction. Each
    // operation clones an independent connection and still drops it on error.
    anchor: Mutex<Option<Connection>>,
    live: Mutex<HashMap<(String, String, String), String>>,
    account_cache: Mutex<Option<AccountProjectionCacheEntry>>,
    watermark: AtomicU64,
    generation: OnceLock<String>,
    current_database: OnceLock<String>,
}

impl std::fmt::Debug for DuckDbAnalyticsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DuckDbAnalyticsStore")
            .field("path", &self.path)
            .finish()
    }
}

impl DuckDbAnalyticsStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            writer: Mutex::new(()),
            anchor: Mutex::new(None),
            live: Mutex::new(HashMap::new()),
            account_cache: Mutex::new(None),
            watermark: AtomicU64::new(0),
            generation: OnceLock::new(),
            current_database: OnceLock::new(),
        }
    }

    fn projected_accounts_cached(
        &self,
        connection: &Connection,
        case_id: &str,
        sources: &[DataSourceRecord],
        data_source_id: Option<&str>,
    ) -> AppResult<std::sync::Arc<Vec<windows::AccountAggregate>>> {
        let mut live_runs: Vec<(String, String, String)> = self
            .live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|((c, _, _), _)| c == case_id)
            .map(|((_, s, t), id)| (s.clone(), t.clone(), id.clone()))
            .collect();
        live_runs.sort();
        let mut source_sig: Vec<(String, String)> = sources
            .iter()
            .filter(|s| s.case_id == case_id)
            .map(|s| (s.id.clone(), s.name.clone()))
            .collect();
        source_sig.sort();
        let key = AccountProjectionCacheKey {
            case_id: case_id.to_owned(),
            data_source_id: data_source_id.map(str::to_owned),
            watermark: self.watermark(),
            live_runs,
            sources: source_sig,
        };
        if let Ok(guard) = self.account_cache.lock()
            && let Some(entry) = guard.as_ref()
            && entry.key == key
        {
            return Ok(std::sync::Arc::clone(&entry.accounts));
        }
        let accounts = std::sync::Arc::new(windows::project_accounts(
            connection,
            case_id,
            sources,
            data_source_id,
        )?);
        if let Ok(mut guard) = self.account_cache.lock() {
            *guard = Some(AccountProjectionCacheEntry {
                key,
                accounts: std::sync::Arc::clone(&accounts),
            });
        }
        Ok(accounts)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Streams all allocated/derived files with non-null size for one source in
    /// a single DuckDB query ordered by `(lower(name), id)`.
    pub fn scan_candidate_files<F>(
        &self,
        case_id: &str,
        data_source_id: &str,
        visit: F,
    ) -> AppResult<()>
    where
        F: FnMut(CandidateFileRecord) -> AppResult<()>,
    {
        self.scan_candidate_files_impl(case_id, data_source_id, visit)
    }

    fn scan_candidate_files_impl<F>(
        &self,
        case_id: &str,
        data_source_id: &str,
        mut visit: F,
    ) -> AppResult<()>
    where
        F: FnMut(CandidateFileRecord) -> AppResult<()>,
    {
        let connection = self.connect()?;
        let mut statement = connection.prepare(
            "SELECT id,relative_path,COALESCE(detected_mime_type,mime_type),size,allocation,\
             content_path,COALESCE(derivation_depth,0),content_sha256,\
             COALESCE(ancestry_hashes_json,'[]') \
             FROM files \
             WHERE case_id = ? AND data_source_id = ? AND kind = 'file' \
               AND allocation IN ('allocated', 'derived') AND size IS NOT NULL \
             ORDER BY lower(name), id",
        )?;
        let mut rows = statement.query(params![case_id, data_source_id])?;
        while let Some(row) = rows.next()? {
            visit(map_candidate_file(row)?)?;
        }
        Ok(())
    }

    fn cached_generation(&self, connection: &Connection) -> AppResult<String> {
        if let Some(generation) = self.generation.get() {
            return Ok(generation.clone());
        }
        let generation: String = connection.query_row(
            "SELECT value FROM analytics_meta WHERE key='generation'",
            [],
            |row| row.get(0),
        )?;
        let _ = self.generation.set(generation.clone());
        Ok(generation)
    }

    fn build_duckdb_config(&self, memory_limit_override: Option<&str>) -> duckdb::Result<duckdb::Config> {
        let memory_limit = memory_limit_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("1536MB");
        let default_threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8) as i64)
            .unwrap_or(4);
        let threads = std::env::var("MARTYRDOM_DUCKDB_THREADS")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|&n| (1..=64).contains(&n))
            .unwrap_or(default_threads);
        // Cap DuckDB's buffer pool and thread arenas so large databases never
        // exhaust host virtual commit (DuckDB defaults to 80% of RAM and one
        // thread per logical CPU). Keep checkpoint_threshold at 128MB (8x the
        // 16MB default) to avoid checkpoint thrash while bounding WAL growth.
        let mut config = duckdb::Config::default()
            .max_memory(memory_limit)?
            .threads(threads)?
            .with("preserve_insertion_order", "false")?
            .with("checkpoint_threshold", "128MB")?;
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            let temp_dir = parent.join("duckdb-temp");
            if std::fs::create_dir_all(&temp_dir).is_ok()
                && let Some(temp_str) = temp_dir.to_str()
            {
                config = config.with("temp_directory", temp_str)?;
            }
        }
        Ok(config)
    }

    fn backup_path(&self) -> PathBuf {
        let mut os = self.path.as_os_str().to_os_string();
        os.push(".bak");
        PathBuf::from(os)
    }

    fn compact_tmp_path(&self) -> PathBuf {
        let mut os = self.path.as_os_str().to_os_string();
        os.push(".compact.tmp");
        PathBuf::from(os)
    }

    fn wal_path_for(path: &Path) -> PathBuf {
        let mut os = path.as_os_str().to_os_string();
        os.push(".wal");
        PathBuf::from(os)
    }

    fn connect(&self) -> AppResult<Connection> {
        let mut anchor = self
            .anchor
            .lock()
            .map_err(|_| AppError::Internal("analytics connection lock poisoned".into()))?;
        if anchor.is_none() {
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            // Recover from an interrupted compaction swap where the original
            // file was moved to `.bak` right before moving the compacted file in.
            let backup = self.backup_path();
            if !self.path.exists() && backup.exists() {
                tracing::warn!(
                    backup = %backup.display(),
                    target = %self.path.display(),
                    "restoring analytics database from interrupted compaction backup"
                );
                std::fs::rename(&backup, &self.path)?;
            }
            let env_limit = std::env::var("MARTYRDOM_DUCKDB_MEMORY_LIMIT").ok();
            let conn = match self
                .build_duckdb_config(env_limit.as_deref())
                .and_then(|cfg| Connection::open_with_flags(&self.path, cfg))
            {
                Ok(conn) => conn,
                Err(err) if env_limit.is_some() => {
                    tracing::warn!(
                        error = %err,
                        "invalid MARTYRDOM_DUCKDB_MEMORY_LIMIT; falling back to default DuckDB config"
                    );
                    let cfg = self.build_duckdb_config(None)?;
                    Connection::open_with_flags(&self.path, cfg)?
                }
                Err(err) => return Err(err.into()),
            };
            *anchor = Some(conn);
        }
        // try_clone opens a separate DuckDB connection to the already-open
        // database instance, not a shared connection or transaction. Reads
        // remain concurrent, and failed write transactions are still dropped.
        Ok(anchor
            .as_ref()
            .expect("anchor initialized above")
            .try_clone()?)
    }

    pub(crate) fn prune_and_compact_startup_with_thresholds(
        &self,
        active_run_ids: &std::collections::HashSet<String>,
        min_file_bytes: u64,
        bulk_prune_row_threshold: u64,
    ) -> AppResult<(u64, bool)> {
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let compact_path = self.compact_tmp_path();
        let compact_wal = Self::wal_path_for(&compact_path);
        let _ = std::fs::remove_file(&compact_path);
        let _ = std::fs::remove_file(&compact_wal);

        let (dead_rows, file_bytes, compaction_sig, should_rebuild) = {
            let connection = self.connect()?;
            let dead_rows: u64 = if active_run_ids.is_empty() {
                connection.query_row(
                    "SELECT COUNT(*) FROM artifacts WHERE COALESCE(is_current, FALSE) = FALSE",
                    [],
                    |row| Ok(row.get::<_, i64>(0)?.max(0) as u64),
                )?
            } else {
                connection.execute_batch(
                    "CREATE TEMP TABLE __martyrdom_active_runs (module_run_id VARCHAR)",
                )?;
                {
                    let mut appender = connection.appender("__martyrdom_active_runs")?;
                    for run_id in active_run_ids {
                        appender.append_row(params![run_id])?;
                    }
                    appender.flush()?;
                }
                let count = connection.query_row(
                    "SELECT COUNT(*) FROM artifacts \
                     WHERE COALESCE(is_current, FALSE) = FALSE \
                       AND (module_run_id IS NULL \
                            OR module_run_id NOT IN (SELECT module_run_id FROM __martyrdom_active_runs))",
                    [],
                    |row| Ok(row.get::<_, i64>(0)?.max(0) as u64),
                )?;
                let _ = connection.execute_batch("DROP TABLE __martyrdom_active_runs");
                count
            };
            let file_bytes = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
            let mut compaction_sig: Option<String> = None;
            let should_rebuild = if dead_rows >= bulk_prune_row_threshold {
                true
            } else if file_bytes >= min_file_bytes {
                // Only run bloat-only compaction when DuckDB actually has
                // substantial reclaimable free blocks (>= 25% of total blocks
                // and >= min_file_bytes / 2). Checking `pragma_database_size()`
                // is O(1) metadata and prevents multi-GB dense live workspaces
                // from copying the entire DB on every app startup.
                let free_block_bloat = connection
                    .query_row(
                        "SELECT block_size, total_blocks, free_blocks FROM pragma_database_size() LIMIT 1",
                        [],
                        |row| {
                            Ok((
                                row.get::<_, i64>(0)?.max(0) as u64,
                                row.get::<_, i64>(1)?.max(0) as u64,
                                row.get::<_, i64>(2)?.max(0) as u64,
                            ))
                        },
                    )
                    .ok()
                    .is_some_and(|(block_size, total_blocks, free_blocks)| {
                        total_blocks > 0
                            && free_blocks.saturating_mul(4) >= total_blocks
                            && free_blocks.saturating_mul(block_size) >= min_file_bytes / 2
                    });
                if free_block_bloat {
                    let sig = format!("{file_bytes}:{dead_rows}");
                    let already_skipped = connection
                        .query_row(
                            "SELECT value FROM analytics_meta WHERE key = 'compaction_skip_sig'",
                            [],
                            |row| row.get::<_, String>(0),
                        )
                        .ok()
                        .is_some_and(|prev| prev == sig);
                    compaction_sig = Some(sig);
                    !already_skipped
                } else {
                    false
                }
            } else {
                false
            };
            if !should_rebuild {
                if dead_rows == 0 {
                    return Ok((0, false));
                }
                // Small dead-row count on an unbloated DB: quick in-place delete.
                connection.execute_batch("BEGIN TRANSACTION")?;
                let res = (|| -> AppResult<u64> {
                    let deleted = if active_run_ids.is_empty() {
                        connection.execute(
                            "DELETE FROM artifacts WHERE COALESCE(is_current, FALSE) = FALSE",
                            [],
                        )?
                    } else {
                        connection.execute_batch(
                            "CREATE TEMP TABLE __martyrdom_active_runs (module_run_id VARCHAR)",
                        )?;
                        {
                            let mut appender = connection.appender("__martyrdom_active_runs")?;
                            for run_id in active_run_ids {
                                appender.append_row(params![run_id])?;
                            }
                            appender.flush()?;
                        }
                        let deleted = connection.execute(
                            "DELETE FROM artifacts \
                             WHERE COALESCE(is_current, FALSE) = FALSE \
                               AND (module_run_id IS NULL \
                                    OR module_run_id NOT IN (SELECT module_run_id FROM __martyrdom_active_runs))",
                            [],
                        )?;
                        let _ = connection.execute_batch("DROP TABLE __martyrdom_active_runs");
                        deleted
                    };
                    Ok(deleted as u64)
                })();
                return match res {
                    Ok(deleted) => {
                        connection.execute_batch("COMMIT")?;
                        if deleted > 0 {
                            let _ = connection.execute_batch("CHECKPOINT;");
                            tracing::info!(
                                pruned_rows = deleted,
                                "pruned dead non-current artifact rows on startup"
                            );
                        }
                        Ok((deleted, false))
                    }
                    Err(error) => {
                        let _ = connection.execute_batch("ROLLBACK");
                        Err(error)
                    }
                };
            }
            (dead_rows, file_bytes, compaction_sig, should_rebuild)
        };
        debug_assert!(should_rebuild);

        // Filtered rebuild-compact path: initialize a fresh schema database at
        // `compact_path`, stream all live tables + ONLY live/active `artifacts`
        // rows into it via `INSERT INTO ... BY NAME`, and atomically swap.
        // This avoids deleting millions of dead rows from the bloated source
        // table's PRIMARY KEY ART index and reclaims disk space in one pass.
        {
            let compact_store = DuckDbAnalyticsStore::new(&compact_path);
            if let Err(err) = compact_store.initialize() {
                let _ = std::fs::remove_file(&compact_path);
                let _ = std::fs::remove_file(&compact_wal);
                tracing::warn!(
                    error = %err,
                    "could not initialize compacted analytics database; keeping existing database"
                );
                return Ok((0, false));
            }
            drop(compact_store);
        }

        let compact_bytes = {
            let connection = self.connect()?;
            let src_db = self.cached_database(&connection)?.to_owned();
            let escaped_compact = compact_path.to_string_lossy().replace('\'', "''");
            let rebuild_res = (|| -> AppResult<()> {
                connection.execute_batch(&format!(
                    "ATTACH '{escaped_compact}' AS __martyrdom_compact;"
                ))?;
                connection.execute_batch(&format!(
                    "DELETE FROM __martyrdom_compact.analytics_migrations; \
                     INSERT INTO __martyrdom_compact.analytics_migrations BY NAME \
                         SELECT * FROM \"{src_db}\".main.analytics_migrations; \
                     DELETE FROM __martyrdom_compact.analytics_meta; \
                     INSERT INTO __martyrdom_compact.analytics_meta BY NAME \
                         SELECT * FROM \"{src_db}\".main.analytics_meta; \
                     INSERT INTO __martyrdom_compact.files BY NAME \
                         SELECT * FROM \"{src_db}\".main.files; \
                     INSERT INTO __martyrdom_compact.registry_hive_candidates BY NAME \
                         SELECT * FROM \"{src_db}\".main.registry_hive_candidates; \
                     INSERT INTO __martyrdom_compact.registry_hive_scope_revisions BY NAME \
                         SELECT * FROM \"{src_db}\".main.registry_hive_scope_revisions; \
                     INSERT INTO __martyrdom_compact.current_artifact_runs BY NAME \
                         SELECT * FROM \"{src_db}\".main.current_artifact_runs; \
                     INSERT INTO __martyrdom_compact.derived_relationships BY NAME \
                         SELECT * FROM \"{src_db}\".main.derived_relationships; \
                     INSERT INTO __martyrdom_compact.ingest_batches BY NAME \
                         SELECT * FROM \"{src_db}\".main.ingest_batches;"
                ))?;
                if active_run_ids.is_empty() {
                    connection.execute_batch(&format!(
                        "INSERT INTO __martyrdom_compact.artifacts BY NAME \
                         SELECT * FROM \"{src_db}\".main.artifacts \
                         WHERE COALESCE(is_current, FALSE) = TRUE;"
                    ))?;
                } else {
                    connection.execute_batch(
                        "CREATE TEMP TABLE __martyrdom_active_runs (module_run_id VARCHAR)",
                    )?;
                    {
                        let mut appender = connection.appender("__martyrdom_active_runs")?;
                        for run_id in active_run_ids {
                            appender.append_row(params![run_id])?;
                        }
                        appender.flush()?;
                    }
                    connection.execute_batch(&format!(
                        "INSERT INTO __martyrdom_compact.artifacts BY NAME \
                         SELECT * FROM \"{src_db}\".main.artifacts \
                         WHERE COALESCE(is_current, FALSE) = TRUE \
                            OR module_run_id IN (SELECT module_run_id FROM __martyrdom_active_runs); \
                         DROP TABLE __martyrdom_active_runs;"
                    ))?;
                }
                connection.execute_batch(
                    "CHECKPOINT __martyrdom_compact; DETACH __martyrdom_compact;",
                )?;
                Ok(())
            })();
            if let Err(err) = rebuild_res {
                let _ = connection.execute_batch(
                    "DROP TABLE IF EXISTS __martyrdom_active_runs; \
                     DETACH IF EXISTS __martyrdom_compact;",
                );
                let _ = std::fs::remove_file(&compact_path);
                let _ = std::fs::remove_file(&compact_wal);
                tracing::warn!(
                    error = %err,
                    file_bytes,
                    dead_rows,
                    "analytics database rebuild-compaction skipped; keeping existing database"
                );
                return Ok((0, false));
            }
            let compact_bytes = std::fs::metadata(&compact_path)
                .map(|m| m.len())
                .unwrap_or(file_bytes);
            if dead_rows == 0 && compact_bytes.saturating_mul(10) >= file_bytes.saturating_mul(9) {
                let _ = std::fs::remove_file(&compact_path);
                let _ = std::fs::remove_file(&compact_wal);
                if let Some(sig) = compaction_sig.as_deref() {
                    let _ = connection.execute(
                        "INSERT INTO analytics_meta(key, value) VALUES('compaction_skip_sig', ?) \
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        [sig],
                    );
                }
                return Ok((0, false));
            }
            compact_bytes
        };

        // Close the anchor connection so DuckDB releases the database file handle
        // before swapping on Windows.
        {
            let mut anchor = self
                .anchor
                .lock()
                .map_err(|_| AppError::Internal("analytics connection lock poisoned".into()))?;
            *anchor = None;
        }

        let backup_path = self.backup_path();
        let wal_path = Self::wal_path_for(&self.path);
        let _ = std::fs::remove_file(&backup_path);
        if let Err(err) = std::fs::rename(&self.path, &backup_path) {
            let _ = std::fs::remove_file(&compact_path);
            let _ = std::fs::remove_file(&compact_wal);
            tracing::warn!(
                error = %err,
                "could not move analytics database aside for compaction; keeping existing database"
            );
            return Ok((0, false));
        }
        let _ = std::fs::remove_file(&wal_path);
        if let Err(err) = std::fs::rename(&compact_path, &self.path) {
            let _ = std::fs::rename(&backup_path, &self.path);
            let _ = std::fs::remove_file(&compact_path);
            let _ = std::fs::remove_file(&compact_wal);
            tracing::warn!(
                error = %err,
                "could not install compacted analytics database; restored original"
            );
            return Ok((0, false));
        }
        let _ = std::fs::remove_file(&compact_wal);

        // Verify the compacted database reopens cleanly before deleting backup.
        if let Err(err) = self.connect() {
            let _ = std::fs::remove_file(&self.path);
            let _ = std::fs::rename(&backup_path, &self.path);
            return Err(err);
        }
        let _ = std::fs::remove_file(&backup_path);
        tracing::info!(
            pruned_rows = dead_rows,
            before_mb = file_bytes / (1024 * 1024),
            after_mb = compact_bytes / (1024 * 1024),
            saved_mb = file_bytes.saturating_sub(compact_bytes) / (1024 * 1024),
            "rebuilt and compacted analytics.duckdb"
        );
        Ok((dead_rows, true))
    }

    fn cached_database(&self, connection: &Connection) -> AppResult<&str> {
        if let Some(database) = self.current_database.get() {
            return Ok(database.as_str());
        }
        let database: String =
            connection.query_row("SELECT current_database()", [], |r| r.get(0))?;
        let _ = self.current_database.set(database.replace('"', "\"\""));
        Ok(self
            .current_database
            .get()
            .expect("current_database initialized above")
            .as_str())
    }

    // Only interactive readers overlay the running revision. The durable current
    // set remains untouched until promotion, including during failures/restarts.
    fn browse(&self, case: &str) -> AppResult<Connection> {
        let connection = self.connect()?;
        let runs: Vec<_> = self
            .live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|((c, _, _), _)| c == case)
            .map(|((_, source, technique), id)| (source.clone(), technique.clone(), id.clone()))
            .collect();
        if runs.is_empty() {
            return Ok(connection);
        }
        connection.execute_batch(
            "CREATE TEMP TABLE live_scope(source VARCHAR, technique VARCHAR, run_id VARCHAR)",
        )?;
        {
            // Publish the full connection-local snapshot before creating the view.
            let mut scope = connection.appender("live_scope")?;
            for (source, technique, id) in runs {
                scope.append_row(params![source, technique, id])?;
            }
            scope.flush()?;
        }
        let database = self.cached_database(&connection)?;
        connection.execute_batch(&format!(
            r#"CREATE TEMP VIEW artifacts AS
            SELECT a.* REPLACE (CASE WHEN l.run_id IS NULL THEN a.is_current
                ELSE a.module_run_id = l.run_id AND a.module_run_id IS NOT NULL END AS is_current)
            FROM "{database}".main.artifacts a LEFT JOIN live_scope l
            ON a.data_source_id=l.source AND coalesce(a.technique_id,a.parser_id)=l.technique"#,
        ))?;
        Ok(connection)
    }

    fn next_watermark(&self, connection: &Connection) -> AppResult<u64> {
        let durable:i64=connection.query_row("SELECT GREATEST(COALESCE((SELECT MAX(watermark) FROM ingest_batches),0),COALESCE((SELECT TRY_CAST(value AS BIGINT) FROM analytics_meta WHERE key='deletion_watermark_floor'),0))",[],|row|row.get(0))?;
        (durable.max(0) as u64)
            .max(self.watermark.load(Ordering::Acquire))
            .checked_add(1)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or_else(|| AppError::Internal("analytics watermark exhausted".into()))
    }

    fn existing_batch(
        &self,
        connection: &Connection,
        source_id: &str,
        kind: &str,
        sequence: u64,
    ) -> AppResult<Option<u64>> {
        Ok(connection.query_row(
            "SELECT watermark FROM ingest_batches WHERE data_source_id=? AND record_kind=? AND batch_sequence=?",
            params![source_id, kind, to_i64(sequence)],
            |row| Ok(row.get::<_, i64>(0)?.max(0) as u64),
        ).optional()?)
    }

    fn append_mixed_artifact_batches_inner(
        &self,
        batches: &[ArtifactBatch],
        defer_mime_projection: bool,
    ) -> AppResult<Vec<BatchCommit>> {
        let non_empty: Vec<&ArtifactBatch> = batches.iter().filter(|b| !b.rows.is_empty()).collect();
        if non_empty.is_empty() {
            let wm = self.watermark();
            return Ok(batches
                .iter()
                .map(|_| BatchCommit {
                    watermark: wm,
                    rows: 0,
                    duplicate: false,
                    receipt: None,
                })
                .collect());
        }
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<(u64, Vec<BatchCommit>)> {
            let mut duplicate_watermarks: Vec<Option<u64>> = vec![None; batches.len()];
            let mut seen_in_call: HashMap<(&str, u64), usize> = HashMap::new();
            let mut active: Vec<(usize, &ArtifactBatch)> = Vec::with_capacity(non_empty.len());
            for (idx, batch) in batches.iter().enumerate() {
                if batch.rows.is_empty() {
                    continue;
                }
                if let Some(existing_wm) = self.existing_batch(
                    &connection,
                    &batch.source_id,
                    "artifacts",
                    batch.batch_sequence,
                )? {
                    duplicate_watermarks[idx] = Some(existing_wm);
                    continue;
                }
                if seen_in_call
                    .insert((batch.source_id.as_str(), batch.batch_sequence), idx)
                    .is_some()
                {
                    duplicate_watermarks[idx] = Some(self.watermark());
                    continue;
                }
                active.push((idx, batch));
            }
            if !active.is_empty() {
                let mut appender = connection.appender("artifacts")?;
                let (mut details, mut provenance) = (Vec::new(), Vec::new());
                for (_, batch) in &active {
                    for row in &batch.rows {
                        appender.append_row(params![
                            row.id,
                            row.case_id,
                            row.data_source_id,
                            row.file_id,
                            row.artifact_type,
                            row.title,
                            row.value,
                            row.source,
                            row.timestamp,
                            row.domain,
                            artifact_json(&row.details, &mut details)?,
                            row.parser_id,
                            row.parser_version,
                            artifact_json(&row.provenance, &mut provenance)?,
                            batch.module_run_id.as_deref(),
                            batch.technique_id.as_deref(),
                            batch.module_run_id.is_none(),
                        ])?;
                    }
                }
                appender.flush()?;
            }
            if !defer_mime_projection {
                let mut by_file = BTreeMap::new();
                let mut trusted_scopes = BTreeSet::new();
                let mut any_registry_mime = false;
                for (_, batch) in &active {
                    for row in &batch.rows {
                        if let Some((mime_type, confidence)) = trusted_file_type_projection(row) {
                            if matches!(
                                mime_type.to_ascii_lowercase().as_str(),
                                "application/x-windows-registry-hive"
                                    | "application/vnd.microsoft.registry"
                            ) {
                                any_registry_mime = true;
                            }
                            trusted_scopes
                                .insert((row.case_id.as_str(), row.data_source_id.as_str()));
                            let key = (
                                row.case_id.as_str(),
                                row.data_source_id.as_str(),
                                row.file_id
                                    .as_deref()
                                    .expect("trusted detection has a file ID"),
                            );
                            let detection = (
                                mime_type,
                                confidence,
                                row.parser_id.as_str(),
                                row.parser_version.as_str(),
                            );
                            by_file
                                .entry(key)
                                .and_modify(|prior: &mut (&str, i64, &str, &str)| {
                                    if confidence >= prior.1 {
                                        *prior = detection;
                                    }
                                })
                                .or_insert(detection);
                        }
                    }
                }
                if !by_file.is_empty() {
                    connection.execute_batch(
                        "CREATE TEMP TABLE registry_hive_detection_files (case_id VARCHAR, data_source_id VARCHAR, \
                         file_id VARCHAR, mime_type VARCHAR, confidence BIGINT, parser VARCHAR, version VARCHAR)",
                    )?;
                    {
                        let mut appender = connection.appender("registry_hive_detection_files")?;
                        for (
                            (case_id, source_id, file_id),
                            (mime_type, confidence, parser, version),
                        ) in by_file
                        {
                            appender.append_row(params![
                                case_id, source_id, file_id, mime_type, confidence, parser, version
                            ])?;
                        }
                        appender.flush()?;
                    }
                    connection.execute_batch(
                        "UPDATE files SET detected_mime_type=p.mime_type, detected_mime_confidence=p.confidence, \
                         detected_mime_parser=p.parser, detected_mime_version=p.version \
                         FROM registry_hive_detection_files AS p \
                         WHERE files.case_id=p.case_id AND files.data_source_id=p.data_source_id AND files.id=p.file_id \
                         AND (files.detected_mime_confidence IS NULL OR files.detected_mime_confidence <= p.confidence)",
                    )?;
                    if any_registry_mime {
                        refresh_registry_detection_candidates(&connection)?;
                        for (case_id, source_id) in trusted_scopes {
                            bump_registry_scope_revision(&connection, case_id, source_id)?;
                        }
                    } else {
                        let deleted = connection.execute(
                            "DELETE FROM registry_hive_candidates c USING registry_hive_detection_files p \
                             WHERE c.file_id=p.file_id AND c.case_id=p.case_id AND c.data_source_id=p.data_source_id",
                            [],
                        )?;
                        if deleted > 0 {
                            refresh_registry_detection_candidates(&connection)?;
                            for (case_id, source_id) in trusted_scopes {
                                bump_registry_scope_revision(&connection, case_id, source_id)?;
                            }
                        } else {
                            connection.execute_batch("DROP TABLE registry_hive_detection_files")?;
                        }
                    }
                }
            }
            let mut last_watermark = self.watermark();
            let mut commits = Vec::with_capacity(batches.len());
            for (idx, batch) in batches.iter().enumerate() {
                if batch.rows.is_empty() {
                    commits.push(BatchCommit {
                        watermark: last_watermark,
                        rows: 0,
                        duplicate: false,
                        receipt: None,
                    });
                    continue;
                }
                if let Some(existing_wm) = duplicate_watermarks[idx] {
                    commits.push(BatchCommit {
                        watermark: existing_wm,
                        rows: 0,
                        duplicate: true,
                        receipt: None,
                    });
                    continue;
                }
                let watermark = self.next_watermark(&connection)?;
                connection.execute(
                    "INSERT INTO ingest_batches(watermark,case_id,data_source_id,record_kind,batch_sequence,row_count) VALUES(?,?,?,?,?,?)",
                    params![
                        to_i64(watermark),
                        batch.case_id,
                        batch.source_id,
                        "artifacts",
                        to_i64(batch.batch_sequence),
                        batch.rows.len() as i64
                    ],
                )?;
                last_watermark = watermark;
                commits.push(BatchCommit {
                    watermark,
                    rows: batch.rows.len(),
                    duplicate: false,
                    receipt: None,
                });
            }
            Ok((last_watermark, commits))
        })();
        match result {
            Ok((watermark, commits)) => {
                connection.execute_batch("COMMIT")?;
                self.watermark.store(watermark, Ordering::Release);
                Ok(commits)
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }
}

impl AnalyticsStore for DuckDbAnalyticsStore {
    fn set_live_run(&self, run: &ModuleRunRecord, visible: bool) {
        let key = (
            run.case_id.clone(),
            run.data_source_id.clone(),
            run.technique_id.clone(),
        );
        let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        if visible {
            live.insert(key, run.id.clone());
        } else if live.get(&key) == Some(&run.id) {
            live.remove(&key);
        }
    }

    fn navigation_presence(
        &self,
        case_id: &str,
        source_id: Option<&str>,
        sources: &[DataSourceRecord],
    ) -> AppResult<NavigationPresence> {
        // One snapshot, even if a new analysis run is promoted mid-query.
        let mut connection = self.browse(case_id)?;
        let tx = connection.transaction()?;
        let mut result = NavigationPresence::default();
        file_types::load_files_presence(&tx, case_id, source_id, &mut result)?;
        // Use exactly the same scoped candidate index as the catalog.
        result.registry = tx.query_row(
            r#"SELECT EXISTS (SELECT 1 FROM analytics_migrations WHERE name='registry-candidates-v2')
                AND EXISTS (
                    SELECT 1 FROM registry_hive_candidates c
                    WHERE c.case_id=? AND (? IS NULL OR c.data_source_id=?)
                )"#,
            params![case_id, source_id, source_id], |row| row.get(0),
        )?;
        let (artifacts, geo, has_accounts, has_web): (bool, bool, bool, bool) = tx.query_row(
            "SELECT count(*) > 0, count(*) FILTER (WHERE artifact_type='geo.location') > 0,
                    count(*) FILTER (WHERE artifact_type IN ('os.account','os.account_group')) > 0,
                    count(*) FILTER (WHERE starts_with(lower(artifact_type),'web.')) > 0
             FROM artifacts WHERE case_id=? AND (? IS NULL OR data_source_id=?)
               AND COALESCE(is_current,TRUE)",
            params![case_id, source_id, source_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        result.artifacts = artifacts;
        result.geo = geo;
        if has_accounts {
            // windows::project_accounts requires a nonblank string or numeric ID/SID.
            // Host, realm, profile and identity-less event rows are not accounts.
            result.accounts = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM (
                    SELECT unnest(json_extract(details_json, ['$.attributes.id',
                        '$.attributes.account_id', '$.attributes.sid',
                        '$.attributes.target_user_sid', '$.attributes.user_sid'])) AS identity_value
                    FROM artifacts WHERE case_id=? AND (? IS NULL OR data_source_id=?)
                      AND COALESCE(is_current,TRUE) AND artifact_type IN ('os.account','os.account_group')
                 ) identities WHERE json_type(identity_value) IN ('BIGINT','UBIGINT','DOUBLE')
                    OR (json_type(identity_value)='VARCHAR'
                        AND regexp_matches(json_extract_string(identity_value,'$'), '[^\\p{Z}\\x09-\\x0D\\x{85}]')))",
                params![case_id, source_id, source_id], |row| row.get(0),
            )?;
        }
        if result.files || has_web {
            result.browser =
                has_browser_profile(&tx, case_id, source_id, sources, has_web, result.files)?;
        }
        tx.commit()?;
        Ok(result)
    }

    fn check_delete_scope(&self, scope: &crate::deletion::DeleteScope) -> AppResult<()> {
        let connection = self.connect()?;
        let source = scope.source_id.as_deref();
        let external:bool=connection.query_row("SELECT EXISTS(SELECT 1 FROM artifacts a JOIN files f ON a.file_id=f.id WHERE f.case_id=? AND (? IS NULL OR f.data_source_id=?) AND (a.case_id<>? OR (? IS NOT NULL AND a.data_source_id<>?))) OR EXISTS(SELECT 1 FROM files child JOIN files parent ON child.parent_id=parent.id WHERE parent.case_id=? AND (? IS NULL OR parent.data_source_id=?) AND (child.case_id<>? OR (? IS NOT NULL AND child.data_source_id<>?))) OR EXISTS(SELECT 1 FROM derived_relationships d JOIN files f ON (d.parent_file_id=f.id OR d.child_file_id=f.id) WHERE f.case_id=? AND (? IS NULL OR f.data_source_id=?) AND (d.case_id<>? OR (? IS NOT NULL AND d.data_source_id<>?)))",params![scope.case_id,source,source,scope.case_id,source,source,scope.case_id,source,source,scope.case_id,source,source,scope.case_id,source,source,scope.case_id,source,source],|r|r.get(0))?;
        if external {
            return Err(AppError::Conflict(
                "other source records reference this scope; deletion refused".into(),
            ));
        }
        Ok(())
    }
    fn delete_scope(&self, scope: &crate::deletion::DeleteScope) -> AppResult<()> {
        scope.validate()?;
        let _writer = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        let source = scope.source_id.as_deref();
        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<u64> {
            for table in [
                "registry_hive_candidates",
                "derived_relationships",
                "artifacts",
                "files",
                "current_artifact_runs",
                "ingest_batches",
            ] {
                connection.execute(
                    &format!(
                        "DELETE FROM {table} WHERE case_id=? AND (? IS NULL OR data_source_id=?)"
                    ),
                    params![scope.case_id, source, source],
                )?;
            }
            let floor = self
                .watermark
                .load(Ordering::Acquire)
                .checked_add(1)
                .filter(|n| *n <= i64::MAX as u64)
                .ok_or_else(|| AppError::Internal("analytics watermark exhausted".into()))?;
            connection.execute("INSERT OR REPLACE INTO analytics_meta(key,value) VALUES('deletion_watermark_floor',?)",[floor.to_string()])?;
            if let Some(source_id) = source {
                bump_registry_scope_revision(&connection, &scope.case_id, source_id)?;
            } else {
                // Retain the case row through deletion for ABA cursor fencing.
                connection.execute(
                    "INSERT INTO registry_hive_scope_revisions(case_id,scope_kind,source_id,revision) VALUES(?,'case','',?) \
                     ON CONFLICT(case_id,scope_kind,source_id) DO UPDATE SET revision=excluded.revision",
                    params![scope.case_id, uuid::Uuid::new_v4().to_string()],
                )?;
                connection.execute("DELETE FROM registry_hive_scope_revisions WHERE case_id=? AND scope_kind='source'", [scope.case_id.as_str()])?;
            }
            Ok(floor)
        })();
        match result {
            Ok(floor) => {
                connection.execute_batch("COMMIT")?;
                self.watermark.store(floor, Ordering::Release);
                Ok(())
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }
    fn engine_name(&self) -> &'static str {
        "duckdb"
    }

    fn initialize(&self) -> AppResult<()> {
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        connection.execute_batch(SCHEMA)?;
        // Migrate workspaces created before crash-consistent analytical receipts.
        connection.execute_batch(
            "ALTER TABLE ingest_batches ADD COLUMN IF NOT EXISTS run_id VARCHAR;
             ALTER TABLE ingest_batches ADD COLUMN IF NOT EXISTS checksum VARCHAR;
             ALTER TABLE ingest_batches ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR;
             ALTER TABLE ingest_batches ADD COLUMN IF NOT EXISTS schema_version BIGINT;
             ALTER TABLE ingest_batches ADD COLUMN IF NOT EXISTS engine VARCHAR;
             ALTER TABLE ingest_batches ADD COLUMN IF NOT EXISTS analytics_generation VARCHAR;
             ALTER TABLE ingest_batches ADD COLUMN IF NOT EXISTS job_id VARCHAR;
             ALTER TABLE ingest_batches ADD COLUMN IF NOT EXISTS commit_token VARCHAR;
             ALTER TABLE ingest_batches ADD COLUMN IF NOT EXISTS committed_at_ms BIGINT;
             ALTER TABLE ingest_batches ADD COLUMN IF NOT EXISTS summary_json VARCHAR;
             ALTER TABLE ingest_batches ADD COLUMN IF NOT EXISTS receipt_digest VARCHAR;
             CREATE UNIQUE INDEX IF NOT EXISTS idx_ingest_receipt_run_sequence ON ingest_batches(run_id,batch_sequence);
             CREATE UNIQUE INDEX IF NOT EXISTS idx_ingest_receipt_idempotency ON ingest_batches(idempotency_key);",
        )?;
        connection.execute(
            "INSERT INTO analytics_meta(key,value) VALUES('generation',?) ON CONFLICT(key) DO NOTHING",
            [format!("pmg1-{}", uuid::Uuid::new_v4())],
        )?;
        let _ = self.cached_generation(&connection)?;
        // Migrate workspaces created before byte-signature MIME projection.
        connection.execute_batch(
            "ALTER TABLE files ADD COLUMN IF NOT EXISTS detected_mime_type VARCHAR;
             ALTER TABLE files ADD COLUMN IF NOT EXISTS detected_mime_confidence BIGINT;
             ALTER TABLE files ADD COLUMN IF NOT EXISTS detected_mime_parser VARCHAR;
             ALTER TABLE files ADD COLUMN IF NOT EXISTS detected_mime_version VARCHAR;
             ALTER TABLE files ADD COLUMN IF NOT EXISTS content_path VARCHAR;
             ALTER TABLE files ADD COLUMN IF NOT EXISTS derivation_depth BIGINT DEFAULT 0;
             ALTER TABLE files ADD COLUMN IF NOT EXISTS content_sha256 VARCHAR;
             ALTER TABLE files ADD COLUMN IF NOT EXISTS ancestry_hashes_json VARCHAR DEFAULT '[]';
             ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS module_run_id VARCHAR;
             ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS technique_id VARCHAR;
             ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS is_current BOOLEAN DEFAULT TRUE;",
        )?;
        // Secondary composite VARCHAR ART indexes on `artifacts` turn every
        // Appender batch, UPDATE is_current promotion, and WAL checkpoint into
        // multi-index radix tree rewrites and gigabytes of DB/RAM bloat.
        // Retain PRIMARY KEY(id) and rely on DuckDB's columnar zone-map scans.
        connection.execute_batch(
            "DROP INDEX IF EXISTS idx_artifacts_current_scope;
             DROP INDEX IF EXISTS idx_artifacts_technique_current;
             DROP INDEX IF EXISTS idx_artifacts_case_type_id;
             DROP INDEX IF EXISTS idx_artifacts_source_id;
             DROP INDEX IF EXISTS idx_artifacts_run;
             DROP INDEX IF EXISTS idx_files_case_parent_name;
             DROP INDEX IF EXISTS idx_files_source_path;
             DROP INDEX IF EXISTS idx_files_case_name_source;
             DROP INDEX IF EXISTS idx_files_case_kind_name_source;",
        )?;
        // A legacy workspace predates the candidate-only index. Backfill the
        // complete historical files table exactly once, atomically with the
        // marker: a crash retries, never publishes a partially filled catalog.
        let registry_backfilled: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM analytics_migrations WHERE name='registry-candidates-v2')",
            [],
            |row| row.get(0),
        )?;
        if !registry_backfilled {
            connection.execute_batch("BEGIN TRANSACTION")?;
            let migration = connection.execute_batch(&format!(
                "DELETE FROM registry_hive_candidates; \
                 INSERT INTO registry_hive_candidates(file_id,case_id,data_source_id,lower_name,display_name,source_path,byte_length,allocation) \
                    SELECT id,case_id,data_source_id,lower(name),name,relative_path,size,allocation \
                    FROM files WHERE {REGISTRY_CANDIDATE_SQL}; \
                 UPDATE registry_hive_scope_revisions SET revision=CAST(uuid() AS VARCHAR); \
                 INSERT INTO analytics_migrations(name) VALUES('registry-candidates-v2')"
            ));
            if let Err(error) = migration {
                let _ = connection.execute_batch("ROLLBACK");
                return Err(error.into());
            }
            connection.execute_batch("COMMIT")?;
        }
        // Only legacy rows need JSON-derived run/technique identity. Keep the
        // backfill and its marker atomic: a crash before commit retries it,
        // while subsequent launches avoid updating the entire artifact table.
        let backfilled: i64 = connection.query_row(
            "SELECT COUNT(*) FROM analytics_migrations WHERE name='artifact-run-identity-v1'",
            [],
            |row| row.get(0),
        )?;
        if backfilled == 0 {
            connection.execute_batch("BEGIN TRANSACTION")?;
            let migration = connection.execute_batch(
                "UPDATE artifacts
                    SET module_run_id=COALESCE(module_run_id,json_extract_string(provenance_json,'$.moduleRunId')),
                        technique_id=COALESCE(technique_id,json_extract_string(provenance_json,'$.techniqueId'),parser_id),
                        is_current=COALESCE(is_current,TRUE)
                  WHERE technique_id IS NULL OR is_current IS NULL
                     OR (module_run_id IS NULL AND json_extract_string(provenance_json,'$.moduleRunId') IS NOT NULL);
                 INSERT INTO analytics_migrations(name) VALUES('artifact-run-identity-v1');",
            );
            if let Err(error) = migration {
                let _ = connection.execute_batch("ROLLBACK");
                return Err(error.into());
            }
            connection.execute_batch("COMMIT")?;
        }
        let watermark = connection
            .query_row(
                "SELECT GREATEST(COALESCE((SELECT MAX(watermark) FROM ingest_batches),0),COALESCE((SELECT TRY_CAST(value AS BIGINT) FROM analytics_meta WHERE key='deletion_watermark_floor'),0))",
                [],
                |row| row.get::<_, i64>(0),
            )?
            .max(0) as u64;
        self.watermark.store(watermark, Ordering::Release);
        Ok(())
    }

    fn append_file_batch(&self, batch: &FileBatch) -> AppResult<BatchCommit> {
        let legacy_run_id = format!("legacy-file:{}", batch.source_id);
        self.append_file_batch_for_job(batch, &legacy_run_id)
    }

    fn append_file_batch_for_job(&self, batch: &FileBatch, job_id: &str) -> AppResult<BatchCommit> {
        if batch.rows.is_empty() {
            return Ok(BatchCommit {
                watermark: self.watermark(),
                rows: 0,
                duplicate: false,
                receipt: None,
            });
        }
        // Stream canonical JSON directly into BLAKE3 before waiting for the writer.
        let logical = OutboxAnalyticsBatch::for_json(
            job_id,
            batch.batch_sequence,
            &canonical_file_batch_payload(batch, job_id),
            &batch.case_id,
            &batch.source_id,
            job_id,
            "files",
            batch.rows.len() as u64,
            serde_json::json!({"files": batch.rows.len()}),
        )
        .map_err(outbox_app_error)?;
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        if let Some(receipt) = load_outbox_receipt(&connection, job_id, batch.batch_sequence)? {
            ensure_receipt_matches(&receipt, &logical)?;
            let rows = usize::try_from(receipt.row_count).map_err(|_| {
                AppError::Internal("receipt row count exceeds this platform's usize".into())
            })?;
            return Ok(BatchCommit {
                watermark: receipt.analytics_watermark,
                rows,
                duplicate: true,
                receipt: Some(receipt),
            });
        }
        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<(u64, AnalyticsReceipt)> {
            {
                let mut appender = connection.appender("files")?;
                for row in &batch.rows {
                    let tags = file_list_json(&row.tags)?;
                    let ancestry = file_list_json(&row.ancestry_hashes)?;
                    appender.append_row(params![
                        row.id,
                        row.case_id,
                        row.data_source_id,
                        row.parent_id,
                        row.name,
                        row.path,
                        row.extension,
                        row.acquisition_mime_type,
                        row.size.map(to_i64),
                        row.modified_at,
                        row.created_at,
                        row.accessed_at,
                        row.hash,
                        row.kind,
                        row.allocation,
                        to_i64(row.artifact_count),
                        tags.as_ref(),
                        row.owner,
                        row.permissions,
                        row.preview_text,
                        row.detected_mime_type,
                        row.detected_mime_confidence.map(to_i64),
                        row.detected_mime_parser,
                        row.detected_mime_version,
                        row.content_path,
                        i64::from(row.derivation_depth),
                        row.content_sha256,
                        ancestry.as_ref(),
                    ])?;
                }
                appender.flush()?;
            }
            append_registry_candidates(&connection, &batch.rows)?;
            bump_registry_scope_revision(&connection, &batch.case_id, &batch.source_id)?;
            let watermark = self.next_watermark(&connection)?;
            let generation = self.cached_generation(&connection)?;
            let committed_at_ms = unix_time_ms();
            let receipt = AnalyticsReceipt {
                schema_version: RECEIPT_SCHEMA_VERSION,
                engine: AnalyticsEngine::DuckDb,
                analytics_generation: generation.clone(),
                id: logical.id.clone(),
                idempotency_key: logical.id.idempotency_key(),
                case_id: logical.case_id.clone(),
                source_id: logical.source_id.clone(),
                job_id: logical.job_id.clone(),
                record_kind: logical.record_kind.clone(),
                row_count: logical.row_count,
                analytics_watermark: watermark,
                commit_token: format!("duckdb:{generation}:{watermark}"),
                committed_at_ms,
                summary: logical.summary.clone(),
                receipt_digest: String::new(),
            }
            .seal()
            .map_err(outbox_app_error)?;
            connection.execute(
                "INSERT INTO ingest_batches(\
                    watermark,case_id,data_source_id,record_kind,batch_sequence,row_count,\
                    run_id,checksum,idempotency_key,schema_version,engine,analytics_generation,\
                    job_id,commit_token,committed_at_ms,summary_json,receipt_digest\
                 ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                params![
                    to_i64(watermark),
                    batch.case_id,
                    batch.source_id,
                    "files",
                    to_i64(batch.batch_sequence),
                    batch.rows.len() as i64,
                    receipt.id.run_id,
                    receipt.id.checksum,
                    receipt.idempotency_key,
                    i64::from(receipt.schema_version),
                    "duckdb",
                    receipt.analytics_generation,
                    receipt.job_id,
                    receipt.commit_token,
                    receipt.committed_at_ms,
                    serde_json::to_string(&receipt.summary)?,
                    receipt.receipt_digest,
                ],
            )?;
            Ok((watermark, receipt))
        })();
        match result {
            Ok((watermark, receipt)) => {
                connection.execute_batch("COMMIT")?;
                self.watermark.store(watermark, Ordering::Release);
                Ok(BatchCommit {
                    watermark,
                    rows: batch.rows.len(),
                    duplicate: false,
                    receipt: Some(receipt),
                })
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn append_artifact_batch(&self, batch: &ArtifactBatch) -> AppResult<BatchCommit> {
        if batch.rows.is_empty() {
            return Ok(BatchCommit {
                watermark: self.watermark(),
                rows: 0,
                duplicate: false,
                receipt: None,
            });
        }
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        if let Some(watermark) = self.existing_batch(
            &connection,
            &batch.source_id,
            "artifacts",
            batch.batch_sequence,
        )? {
            return Ok(BatchCommit {
                watermark,
                rows: 0,
                duplicate: true,
                receipt: None,
            });
        }
        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<u64> {
            {
                let mut appender = connection.appender("artifacts")?;
                let (mut details, mut provenance) = (Vec::new(), Vec::new());
                for row in &batch.rows {
                    appender.append_row(params![
                        row.id,
                        row.case_id,
                        row.data_source_id,
                        row.file_id,
                        row.artifact_type,
                        row.title,
                        row.value,
                        row.source,
                        row.timestamp,
                        row.domain,
                        artifact_json(&row.details, &mut details)?,
                        row.parser_id,
                        row.parser_version,
                        artifact_json(&row.provenance, &mut provenance)?,
                        batch.module_run_id.as_deref(),
                        batch.technique_id.as_deref(),
                        batch.module_run_id.is_none(),
                    ])?;
                }
                appender.flush()?;
            }
            // `files.mime_type` remains acquisition/catalog provenance. A
            // trusted, high-confidence byte-signature result is projected into
            // dedicated columns and exposed as the effective MIME for later
            // selectors and file views.
            let trusted = batch
                .rows
                .iter()
                .filter_map(|row| trusted_file_type_projection(row).map(|value| (row, value)))
                .collect::<Vec<_>>();
            let trusted_scopes = trusted
                .iter()
                .map(|(row, _)| (row.case_id.as_str(), row.data_source_id.as_str()))
                .collect::<BTreeSet<_>>();
            if !trusted.is_empty() {
                // A single vectorized UPDATE avoids an indexed UPDATE for every
                // file in a trusted type-identification batch and already stages
                // the exact distinct keys needed by the candidate refresh below.
                // Collapse repeated file IDs to the highest confidence, taking
                // the last equal score: identical to the sequential <= predicate.
                let mut by_file = BTreeMap::new();
                for (row, (mime_type, confidence)) in &trusted {
                    let key = (
                        row.case_id.as_str(),
                        row.data_source_id.as_str(),
                        row.file_id
                            .as_deref()
                            .expect("trusted detection has a file ID"),
                    );
                    let detection = (
                        *mime_type,
                        *confidence,
                        row.parser_id.as_str(),
                        row.parser_version.as_str(),
                    );
                    by_file
                        .entry(key)
                        .and_modify(|prior: &mut (&str, i64, &str, &str)| {
                            if *confidence >= prior.1 {
                                *prior = detection;
                            }
                        })
                        .or_insert(detection);
                }
                connection.execute_batch(
                    "CREATE TEMP TABLE registry_hive_detection_files (case_id VARCHAR, data_source_id VARCHAR, \
                     file_id VARCHAR, mime_type VARCHAR, confidence BIGINT, parser VARCHAR, version VARCHAR)",
                )?;
                {
                    let mut appender = connection.appender("registry_hive_detection_files")?;
                    for ((case_id, source_id, file_id), (mime_type, confidence, parser, version)) in
                        by_file
                    {
                        appender.append_row(params![
                            case_id, source_id, file_id, mime_type, confidence, parser, version
                        ])?;
                    }
                    appender.flush()?;
                }
                connection.execute_batch(
                    "UPDATE files SET detected_mime_type=p.mime_type, detected_mime_confidence=p.confidence, \
                     detected_mime_parser=p.parser, detected_mime_version=p.version \
                     FROM registry_hive_detection_files AS p \
                     WHERE files.case_id=p.case_id AND files.data_source_id=p.data_source_id AND files.id=p.file_id \
                     AND (files.detected_mime_confidence IS NULL OR files.detected_mime_confidence <= p.confidence)",
                )?;
            }
            // The large-batch projection already contains the exact distinct
            // (case, source, file) keys needed by the candidate refresh.
            if !trusted_scopes.is_empty() {
                refresh_registry_detection_candidates(&connection)?;
            }
            for (case_id, source_id) in trusted_scopes {
                bump_registry_scope_revision(&connection, case_id, source_id)?;
            }
            let watermark = self.next_watermark(&connection)?;
            connection.execute(
                "INSERT INTO ingest_batches(watermark,case_id,data_source_id,record_kind,batch_sequence,row_count) VALUES(?,?,?,?,?,?)",
                params![to_i64(watermark), batch.case_id, batch.source_id, "artifacts", to_i64(batch.batch_sequence), batch.rows.len() as i64],
            )?;
            Ok(watermark)
        })();
        match result {
            Ok(watermark) => {
                connection.execute_batch("COMMIT")?;
                self.watermark.store(watermark, Ordering::Release);
                Ok(BatchCommit {
                    watermark,
                    rows: batch.rows.len(),
                    duplicate: false,
                    receipt: None,
                })
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn append_mixed_artifact_batches(&self, batches: &[ArtifactBatch]) -> AppResult<Vec<BatchCommit>> {
        self.append_mixed_artifact_batches_inner(batches, false)
    }

    fn append_mixed_artifact_batches_deferred_mime(
        &self,
        batches: &[ArtifactBatch],
    ) -> AppResult<Vec<BatchCommit>> {
        self.append_mixed_artifact_batches_inner(batches, true)
    }

    fn apply_file_type_projections(
        &self,
        projections: &[(String, String, String, String, i64, String, String)],
    ) -> AppResult<()> {
        if projections.is_empty() {
            return Ok(());
        }
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<()> {
            let mut trusted_scopes = BTreeSet::new();
            let mut any_registry_mime = false;
            connection.execute_batch(
                "CREATE TEMP TABLE registry_hive_detection_files (case_id VARCHAR, data_source_id VARCHAR, \
                 file_id VARCHAR, mime_type VARCHAR, confidence BIGINT, parser VARCHAR, version VARCHAR)",
            )?;
            {
                let mut appender = connection.appender("registry_hive_detection_files")?;
                for (case_id, source_id, file_id, mime_type, confidence, parser, version) in
                    projections
                {
                    if matches!(
                        mime_type.to_ascii_lowercase().as_str(),
                        "application/x-windows-registry-hive"
                            | "application/vnd.microsoft.registry"
                    ) {
                        any_registry_mime = true;
                    }
                    trusted_scopes.insert((case_id.as_str(), source_id.as_str()));
                    appender.append_row(params![
                        case_id, source_id, file_id, mime_type, confidence, parser, version
                    ])?;
                }
                appender.flush()?;
            }
            connection.execute_batch(
                "UPDATE files SET detected_mime_type=p.mime_type, detected_mime_confidence=p.confidence, \
                 detected_mime_parser=p.parser, detected_mime_version=p.version \
                 FROM registry_hive_detection_files AS p \
                 WHERE files.case_id=p.case_id AND files.data_source_id=p.data_source_id AND files.id=p.file_id \
                 AND (files.detected_mime_confidence IS NULL OR files.detected_mime_confidence <= p.confidence)",
            )?;
            if any_registry_mime {
                refresh_registry_detection_candidates(&connection)?;
                for (case_id, source_id) in trusted_scopes {
                    bump_registry_scope_revision(&connection, case_id, source_id)?;
                }
            } else {
                let deleted = connection.execute(
                    "DELETE FROM registry_hive_candidates c USING registry_hive_detection_files p \
                     WHERE c.file_id=p.file_id AND c.case_id=p.case_id AND c.data_source_id=p.data_source_id",
                    [],
                )?;
                if deleted > 0 {
                    refresh_registry_detection_candidates(&connection)?;
                    for (case_id, source_id) in trusted_scopes {
                        bump_registry_scope_revision(&connection, case_id, source_id)?;
                    }
                } else {
                    connection.execute_batch("DROP TABLE registry_hive_detection_files")?;
                }
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                connection.execute_batch("COMMIT")?;
                Ok(())
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn promote_artifact_runs_bulk(
        &self,
        case_id: &str,
        source_id: &str,
        runs: &[(String, String, String)],
    ) -> AppResult<u64> {
        if runs.is_empty() {
            return Ok(self.watermark());
        }
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<u64> {
            connection.execute_batch(
                "CREATE TEMP TABLE bulk_promote_runs (technique_id VARCHAR, technique_version VARCHAR, module_run_id VARCHAR)",
            )?;
            let mut min_run_id: Option<&str> = None;
            let mut max_run_id: Option<&str> = None;
            {
                let mut appender = connection.appender("bulk_promote_runs")?;
                for (technique_id, technique_version, module_run_id) in runs {
                    min_run_id = Some(match min_run_id {
                        Some(cur) if cur <= module_run_id.as_str() => cur,
                        _ => module_run_id.as_str(),
                    });
                    max_run_id = Some(match max_run_id {
                        Some(cur) if cur >= module_run_id.as_str() => cur,
                        _ => module_run_id.as_str(),
                    });
                    appender.append_row(params![technique_id, technique_version, module_run_id])?;
                }
                appender.flush()?;
            }
            // Split demotion and promotion into zone-map-pushable UPDATEs bounded by
            // exact ULID `module_run_id` ranges so DuckDB skips unrelated row groups:
            // 1) Look up exact previously-promoted `module_run_id`s from `current_artifact_runs`
            //    and demote only that exact ULID range (plus any legacy NULL-run rows if present).
            let mut old_run_ids: Vec<String> = Vec::new();
            {
                let mut stmt = connection.prepare(
                    "SELECT DISTINCT c.module_run_id \
                     FROM current_artifact_runs c \
                     INNER JOIN bulk_promote_runs p ON p.technique_id = c.technique_id \
                     WHERE c.case_id = ? AND c.data_source_id = ? \
                       AND c.module_run_id <> p.module_run_id",
                )?;
                let mut rows = stmt.query(params![case_id, source_id])?;
                while let Some(row) = rows.next()? {
                    old_run_ids.push(row.get(0)?);
                }
            }
            if !old_run_ids.is_empty() {
                let old_min = old_run_ids.iter().map(String::as_str).min().unwrap();
                let old_max = old_run_ids.iter().map(String::as_str).max().unwrap();
                connection.execute_batch(
                    "CREATE TEMP TABLE bulk_demote_runs (module_run_id VARCHAR)",
                )?;
                {
                    let mut appender = connection.appender("bulk_demote_runs")?;
                    for old_id in &old_run_ids {
                        appender.append_row(params![old_id])?;
                    }
                    appender.flush()?;
                }
                connection.execute(
                    "UPDATE artifacts SET is_current = FALSE \
                     WHERE case_id = ? AND data_source_id = ? AND is_current = TRUE \
                       AND module_run_id >= ? AND module_run_id <= ? \
                       AND module_run_id IN (SELECT module_run_id FROM bulk_demote_runs)",
                    params![case_id, source_id, old_min, old_max],
                )?;
            }
            let has_legacy_null_run: bool = connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM artifacts \
                 WHERE case_id = ? AND data_source_id = ? AND is_current = TRUE \
                   AND module_run_id IS NULL LIMIT 1)",
                params![case_id, source_id],
                |row| row.get(0),
            )?;
            if has_legacy_null_run {
                connection.execute(
                    "UPDATE artifacts SET is_current = FALSE \
                     WHERE case_id = ? AND data_source_id = ? AND is_current = TRUE \
                       AND module_run_id IS NULL \
                       AND COALESCE(technique_id, parser_id) IN (SELECT technique_id FROM bulk_promote_runs)",
                    params![case_id, source_id],
                )?;
            }
            // 2) Promote only the newly written ULID `module_run_id` range so DuckDB
            //    skips all older row groups via min/max zone maps on `module_run_id`.
            if let (Some(min_id), Some(max_id)) = (min_run_id, max_run_id) {
                connection.execute(
                    "UPDATE artifacts SET is_current = TRUE \
                     WHERE case_id = ? AND data_source_id = ? AND is_current = FALSE \
                       AND module_run_id >= ? AND module_run_id <= ? \
                       AND module_run_id IN (SELECT module_run_id FROM bulk_promote_runs)",
                    params![case_id, source_id, min_id, max_id],
                )?;
            }
            connection.execute(
                "DELETE FROM current_artifact_runs WHERE case_id = ? AND data_source_id = ? \
                 AND technique_id IN (SELECT technique_id FROM bulk_promote_runs)",
                params![case_id, source_id],
            )?;
            connection.execute(
                "INSERT INTO current_artifact_runs(case_id, data_source_id, technique_id, module_run_id, technique_version) \
                 SELECT ?, ?, technique_id, module_run_id, technique_version FROM bulk_promote_runs",
                params![case_id, source_id],
            )?;
            let watermark = self.next_watermark(&connection)?;
            connection.execute(
                "INSERT INTO ingest_batches(watermark, case_id, data_source_id, record_kind, batch_sequence, row_count) \
                 VALUES(?, ?, ?, 'artifact-current:bulk', ?, ?)",
                params![
                    to_i64(watermark),
                    case_id,
                    source_id,
                    to_i64(watermark),
                    runs.len() as i64
                ],
            )?;
            Ok(watermark)
        })();
        match result {
            Ok(watermark) => {
                connection.execute_batch("COMMIT")?;
                self.watermark.store(watermark, Ordering::Release);
                Ok(watermark)
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn prune_uncheckpointed_run_artifacts(
        &self,
        case_id: &str,
        source_id: &str,
        module_run_id: &str,
        keep_file_ids: &std::collections::HashSet<String>,
    ) -> AppResult<u64> {
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<u64> {
            if keep_file_ids.is_empty() {
                connection.execute(
                    "DELETE FROM artifacts WHERE case_id=? AND data_source_id=? AND module_run_id=? AND COALESCE(is_current,FALSE)=FALSE",
                    params![case_id, source_id, module_run_id],
                )?;
                return Ok(0);
            }
            connection.execute_batch(
                "CREATE TEMP TABLE resume_keep_files (file_id VARCHAR)",
            )?;
            {
                let mut appender = connection.appender("resume_keep_files")?;
                for file_id in keep_file_ids {
                    appender.append_row(params![file_id])?;
                }
                appender.flush()?;
            }
            connection.execute(
                "DELETE FROM artifacts WHERE case_id=? AND data_source_id=? AND module_run_id=? \
                 AND COALESCE(is_current,FALSE)=FALSE \
                 AND (file_id IS NULL OR file_id NOT IN (SELECT file_id FROM resume_keep_files))",
                params![case_id, source_id, module_run_id],
            )?;
            let surviving: i64 = connection.query_row(
                "SELECT COUNT(*) FROM artifacts WHERE case_id=? AND data_source_id=? AND module_run_id=?",
                params![case_id, source_id, module_run_id],
                |row| row.get(0),
            )?;
            Ok(surviving.max(0) as u64)
        })();
        match result {
            Ok(count) => {
                connection.execute_batch("COMMIT")?;
                Ok(count)
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn promote_artifact_run(
        &self,
        case_id: &str,
        source_id: &str,
        technique_id: &str,
        technique_version: &str,
        module_run_id: &str,
    ) -> AppResult<BatchCommit> {
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        let existing = connection
            .query_row(
                "SELECT module_run_id FROM current_artifact_runs WHERE case_id=? AND data_source_id=? AND technique_id=?",
                params![case_id, source_id, technique_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        if existing.as_deref() == Some(module_run_id) {
            let rows = connection.query_row(
                "SELECT COUNT(*) FROM artifacts WHERE case_id=? AND data_source_id=? AND module_run_id=? AND COALESCE(is_current,FALSE)=TRUE",
                params![case_id, source_id, module_run_id],
                |row| row.get::<_, i64>(0),
            )?;
            return Ok(BatchCommit {
                watermark: self.watermark(),
                rows: rows.max(0) as usize,
                duplicate: true,
                receipt: None,
            });
        }

        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<(u64, usize)> {
            connection.execute(
                "UPDATE artifacts SET is_current=COALESCE(module_run_id=?,FALSE) \
                 WHERE case_id=? AND data_source_id=? AND COALESCE(technique_id,parser_id)=? \
                   AND is_current IS DISTINCT FROM COALESCE(module_run_id=?,FALSE)",
                params![module_run_id, case_id, source_id, technique_id, module_run_id],
            )?;
            let rows = connection.query_row(
                "SELECT COUNT(*) FROM artifacts WHERE case_id=? AND data_source_id=? AND module_run_id=? AND COALESCE(is_current,FALSE)=TRUE",
                params![case_id, source_id, module_run_id],
                |row| row.get::<_, i64>(0),
            )?;
            connection.execute(
                "DELETE FROM current_artifact_runs WHERE case_id=? AND data_source_id=? AND technique_id=?",
                params![case_id, source_id, technique_id],
            )?;
            connection.execute(
                "INSERT INTO current_artifact_runs(case_id,data_source_id,technique_id,module_run_id,technique_version) VALUES(?,?,?,?,?)",
                params![case_id, source_id, technique_id, module_run_id, technique_version],
            )?;
            let watermark = self.next_watermark(&connection)?;
            connection.execute(
                "INSERT INTO ingest_batches(watermark,case_id,data_source_id,record_kind,batch_sequence,row_count) VALUES(?,?,?,?,?,?)",
                params![
                    to_i64(watermark),
                    case_id,
                    source_id,
                    format!("artifact-current:{technique_id}"),
                    to_i64(watermark),
                    rows.max(0),
                ],
            )?;
            Ok((watermark, rows.max(0) as usize))
        })();
        match result {
            Ok((watermark, rows)) => {
                connection.execute_batch("COMMIT")?;
                self.watermark.store(watermark, Ordering::Release);
                Ok(BatchCommit {
                    watermark,
                    rows,
                    duplicate: false,
                    receipt: None,
                })
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn prune_and_compact_startup(
        &self,
        active_run_ids: &std::collections::HashSet<String>,
    ) -> AppResult<u64> {
        let (pruned, _) = self.prune_and_compact_startup_with_thresholds(
            active_run_ids,
            512 * 1024 * 1024,
            100_000,
        )?;
        Ok(pruned)
    }

    fn prune_superseded_runs_for_techniques(
        &self,
        case_id: &str,
        source_id: &str,
        promoted_runs: &[(String, String)],
    ) -> AppResult<u64> {
        if promoted_runs.is_empty() {
            return Ok(0);
        }
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<u64> {
            connection.execute_batch(
                "CREATE TEMP TABLE promoted_cleanup_runs (technique_id VARCHAR, module_run_id VARCHAR)",
            )?;
            {
                let mut appender = connection.appender("promoted_cleanup_runs")?;
                for (technique_id, module_run_id) in promoted_runs {
                    appender.append_row(params![technique_id, module_run_id])?;
                }
                appender.flush()?;
            }
            let deleted = connection.execute(
                "DELETE FROM artifacts \
                 WHERE case_id = ? AND data_source_id = ? \
                   AND COALESCE(is_current, FALSE) = FALSE \
                   AND EXISTS ( \
                       SELECT 1 FROM promoted_cleanup_runs p \
                       WHERE p.technique_id = COALESCE(artifacts.technique_id, artifacts.parser_id) \
                         AND (artifacts.module_run_id IS NULL OR artifacts.module_run_id < p.module_run_id) \
                   )",
                params![case_id, source_id],
            )?;
            let _ = connection.execute_batch("DROP TABLE promoted_cleanup_runs");
            Ok(deleted as u64)
        })();
        match result {
            Ok(deleted) => {
                connection.execute_batch("COMMIT")?;
                Ok(deleted)
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn prune_failed_run_artifacts(
        &self,
        case_id: &str,
        source_id: &str,
        module_run_id: &str,
    ) -> AppResult<u64> {
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        let deleted = connection.execute(
            "DELETE FROM artifacts \
             WHERE case_id = ? AND data_source_id = ? AND module_run_id = ? \
               AND COALESCE(is_current, FALSE) = FALSE",
            params![case_id, source_id, module_run_id],
        )?;
        Ok(deleted as u64)
    }

    fn prune_failed_runs_artifacts(
        &self,
        case_id: &str,
        source_id: &str,
        module_run_ids: &[String],
    ) -> AppResult<u64> {
        if module_run_ids.is_empty() {
            return Ok(0);
        }
        if module_run_ids.len() == 1 {
            return self.prune_failed_run_artifacts(case_id, source_id, &module_run_ids[0]);
        }
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        connection.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS __martyrdom_prune_runs (module_run_id VARCHAR); \
             DELETE FROM __martyrdom_prune_runs;",
        )?;
        {
            let mut appender = connection.appender("__martyrdom_prune_runs")?;
            for run_id in module_run_ids {
                appender.append_row(params![run_id])?;
            }
            appender.flush()?;
        }
        let deleted = connection.execute(
            "DELETE FROM artifacts \
             WHERE case_id = ? AND data_source_id = ? \
               AND COALESCE(is_current, FALSE) = FALSE \
               AND module_run_id IN (SELECT module_run_id FROM __martyrdom_prune_runs)",
            params![case_id, source_id],
        )?;
        let _ = connection.execute_batch("DROP TABLE IF EXISTS __martyrdom_prune_runs");
        Ok(deleted as u64)
    }

    fn reconcile_artifact_runs(&self, runs: &[ModuleRunRecord]) -> AppResult<bool> {
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        let mut keys = BTreeSet::<(String, String, String)>::new();
        let mut latest = BTreeMap::<(String, String, String), &ModuleRunRecord>::new();
        for run in runs {
            let key = (
                run.case_id.clone(),
                run.data_source_id.clone(),
                run.technique_id.clone(),
            );
            keys.insert(key.clone());
            if run.status != "complete" {
                continue;
            }
            let replace = latest.get(&key).is_none_or(|current| {
                let run_time = run.completed_at.as_deref().unwrap_or(&run.created_at);
                let current_time = current
                    .completed_at
                    .as_deref()
                    .unwrap_or(&current.created_at);
                (run_time, run.id.as_str()) > (current_time, current.id.as_str())
            });
            if replace {
                latest.insert(key, run);
            }
        }

        // Artifact visibility and its current-run pointer are changed together
        // in one DuckDB transaction. If durable control history already agrees
        // with those pointers, there is nothing to recover; avoid rewriting
        // every historical artifact on each ordinary service startup.
        let mut current = BTreeMap::<(String, String, String), (String, String)>::new();
        {
            let mut statement = connection.prepare(
                "SELECT case_id,data_source_id,technique_id,module_run_id,technique_version \
                 FROM current_artifact_runs",
            )?;
            let rows = statement.query_map([], |row| {
                Ok((
                    (row.get(0)?, row.get(1)?, row.get(2)?),
                    (row.get(3)?, row.get(4)?),
                ))
            })?;
            for row in rows {
                let (key, value) = row?;
                current.insert(key, value);
            }
        }
        if current.len() == latest.len()
            && latest.iter().all(|(key, run)| {
                current.get(key).is_some_and(|(run_id, version)| {
                    run_id == &run.id && version == &run.technique_version
                })
            })
        {
            return Ok(false);
        }

        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<()> {
            connection.execute("DELETE FROM current_artifact_runs", [])?;
            if !keys.is_empty() {
                connection.execute_batch(
                    "CREATE TEMP TABLE reconcile_artifact_scopes (\
                     case_id VARCHAR, data_source_id VARCHAR, technique_id VARCHAR, \
                     module_run_id VARCHAR, technique_version VARCHAR)",
                )?;
                {
                    let mut appender = connection.appender("reconcile_artifact_scopes")?;
                    for key in &keys {
                        let winner = latest.get(key);
                        appender.append_row(params![
                            key.0,
                            key.1,
                            key.2,
                            winner.map(|run| run.id.as_str()),
                            winner.map(|run| run.technique_version.as_str()),
                        ])?;
                    }
                    appender.flush()?;
                }
                connection.execute_batch(
                    "UPDATE artifacts \
                     SET is_current = COALESCE(artifacts.module_run_id = s.module_run_id, FALSE) \
                     FROM reconcile_artifact_scopes AS s \
                     WHERE artifacts.case_id = s.case_id \
                       AND artifacts.data_source_id = s.data_source_id \
                       AND COALESCE(artifacts.technique_id, artifacts.parser_id) = s.technique_id \
                       AND artifacts.is_current IS DISTINCT FROM COALESCE(artifacts.module_run_id = s.module_run_id, FALSE); \
                     INSERT INTO current_artifact_runs(case_id, data_source_id, technique_id, module_run_id, technique_version) \
                     SELECT case_id, data_source_id, technique_id, module_run_id, technique_version \
                     FROM reconcile_artifact_scopes WHERE module_run_id IS NOT NULL; \
                     DROP TABLE reconcile_artifact_scopes",
                )?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                connection.execute_batch("COMMIT")?;
                Ok(true)
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn current_artifact_count(&self, case_id: &str, source_id: &str) -> AppResult<u64> {
        let connection = self.connect()?;
        let count = connection.query_row(
            &format!(
                "SELECT COUNT(*) FROM artifacts WHERE case_id=? AND data_source_id=? AND {}",
                windows::CURRENT_VISIBLE_ARTIFACT_PREDICATE
            ),
            params![case_id, source_id],
            |row| row.get::<_, i64>(0),
        )?;
        Ok(count.max(0) as u64)
    }

    fn current_artifact_counts(&self) -> AppResult<HashMap<(String, String), u64>> {
        let connection = self.connect()?;
        let mut statement = connection.prepare(&format!(
            "SELECT case_id,data_source_id,COUNT(*) FROM artifacts WHERE {} GROUP BY case_id,data_source_id",
            windows::CURRENT_VISIBLE_ARTIFACT_PREDICATE
        ))?;
        let mut counts = HashMap::new();
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (case_id, source_id, count) = row?;
            counts.insert((case_id, source_id), count.max(0) as u64);
        }
        Ok(counts)
    }

    fn import_derived_batch(&self, batch: &DerivedFileBatch) -> AppResult<BatchCommit> {
        if batch.files.is_empty() {
            return Ok(BatchCommit {
                watermark: self.watermark(),
                rows: 0,
                duplicate: false,
                receipt: None,
            });
        }
        if batch.files.len() != batch.relationships.len() {
            return Err(AppError::Internal(
                "derived files and relationships must have identical lengths".into(),
            ));
        }
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        // Check identities in bounded groups rather than opening one DuckDB query
        // per derived file. Count input occurrences (not distinct IDs) to retain
        // the original all/none/partial retry semantics for duplicate input IDs.
        let mut present_ids = HashSet::new();
        for relationships in batch.relationships.chunks(256) {
            let placeholders = std::iter::repeat_n("?", relationships.len())
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!("SELECT id FROM derived_relationships WHERE id IN ({placeholders})");
            let mut statement = connection.prepare(&sql)?;
            let matches = statement.query_map(
                params_from_iter(relationships.iter().map(|relationship| &relationship.id)),
                |row| row.get::<_, String>(0),
            )?;
            for matched_id in matches {
                present_ids.insert(matched_id?);
            }
        }
        let existing = batch
            .relationships
            .iter()
            .filter(|relationship| present_ids.contains(&relationship.id))
            .count();
        if existing == batch.relationships.len() {
            return Ok(BatchCommit {
                watermark: self.watermark(),
                rows: 0,
                duplicate: true,
                receipt: None,
            });
        }
        if existing != 0 {
            return Err(AppError::Conflict(
                "derived import batch was only partially committed".into(),
            ));
        }

        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<u64> {
            {
                let mut appender = connection.appender("files")?;
                for row in &batch.files {
                    let tags = file_list_json(&row.tags)?;
                    let ancestry = file_list_json(&row.ancestry_hashes)?;
                    appender.append_row(params![
                        row.id,
                        row.case_id,
                        row.data_source_id,
                        row.parent_id,
                        row.name,
                        row.path,
                        row.extension,
                        row.acquisition_mime_type,
                        row.size.map(to_i64),
                        row.modified_at,
                        row.created_at,
                        row.accessed_at,
                        row.hash,
                        row.kind,
                        row.allocation,
                        to_i64(row.artifact_count),
                        tags.as_ref(),
                        row.owner,
                        row.permissions,
                        row.preview_text,
                        row.detected_mime_type,
                        row.detected_mime_confidence.map(to_i64),
                        row.detected_mime_parser,
                        row.detected_mime_version,
                        row.content_path,
                        i64::from(row.derivation_depth),
                        row.content_sha256,
                        ancestry.as_ref(),
                    ])?;
                }
                appender.flush()?;
            }
            append_registry_candidates(&connection, &batch.files)?;
            bump_registry_scope_revision(&connection, &batch.case_id, &batch.source_id)?;
            {
                let mut appender = connection.appender("derived_relationships")?;
                let mut metadata = Vec::new();
                for row in &batch.relationships {
                    appender.append_row(params![
                        row.id,
                        row.case_id,
                        row.data_source_id,
                        row.parent_file_id,
                        row.child_file_id,
                        row.relationship,
                        row.original_name,
                        row.relative_path,
                        row.parser_id,
                        row.parser_version,
                        row.module_run_id,
                        row.worker_run_id,
                        row.input_id,
                        row.source_offset.map(to_i64),
                        row.source_length.map(to_i64),
                        artifact_json(&row.metadata, &mut metadata)?,
                    ])?;
                }
                appender.flush()?;
            }
            let watermark = self.next_watermark(&connection)?;
            connection.execute(
                "INSERT INTO ingest_batches(watermark,case_id,data_source_id,record_kind,batch_sequence,row_count) VALUES(?,?,?,?,?,?)",
                params![
                    to_i64(watermark),
                    batch.case_id,
                    batch.source_id,
                    "derived_files",
                    to_i64(watermark),
                    batch.files.len() as i64,
                ],
            )?;
            Ok(watermark)
        })();
        match result {
            Ok(watermark) => {
                connection.execute_batch("COMMIT")?;
                self.watermark.store(watermark, Ordering::Release);
                Ok(BatchCommit {
                    watermark,
                    rows: batch.files.len(),
                    duplicate: false,
                    receipt: None,
                })
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn portable_analytics_snapshot(&self, case_id: &str) -> AppResult<PortableAnalyticsSnapshot> {
        let connection = self.connect()?;
        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<PortableAnalyticsSnapshot> {
            let file_count = connection.query_row(
                "SELECT COUNT(*) FROM files WHERE case_id=?",
                [case_id],
                |row| row.get::<_, i64>(0),
            )?;
            let artifact_count = connection.query_row(
                &format!(
                    "SELECT COUNT(*) FROM artifacts WHERE case_id=? AND {}",
                    windows::CURRENT_VISIBLE_ARTIFACT_PREDICATE
                ),
                [case_id],
                |row| row.get::<_, i64>(0),
            )?;
            if file_count.max(0) as usize > MAX_PORTABLE_FILES
                || artifact_count.max(0) as usize > MAX_PORTABLE_ARTIFACTS
            {
                return Err(AppError::PayloadTooLarge(
                    "case exceeds portable package record limits".into(),
                ));
            }
            let mut file_statement = connection.prepare(
                "SELECT id,case_id,data_source_id,parent_id,name,relative_path,extension,COALESCE(detected_mime_type,mime_type),mime_type,detected_mime_type,detected_mime_confidence,detected_mime_parser,detected_mime_version,size,modified_at,created_at,accessed_at,hash,kind,allocation,artifact_count,tags_json,owner,permissions,preview_text,content_path,COALESCE(derivation_depth,0),content_sha256,COALESCE(ancestry_hashes_json,'[]') \
                 FROM files WHERE case_id=? ORDER BY id",
            )?;
            let files = file_statement
                .query_map([case_id], map_file)?
                .collect::<Result<Vec<_>, _>>()?;
            let mut artifact_statement = connection.prepare(&format!(
                "SELECT id,case_id,data_source_id,file_id,artifact_type,title,value,source,event_timestamp,domain,details_json,parser_id,parser_version,provenance_json \
                 FROM artifacts WHERE case_id=? AND {} ORDER BY id",
                windows::CURRENT_VISIBLE_ARTIFACT_PREDICATE
            ))?;
            let capacity = artifact_count.max(0) as usize;
            let mut artifacts = Vec::with_capacity(capacity);
            let mut artifacts_redacted = Vec::with_capacity(capacity);
            for row in artifact_statement.query_map([case_id], map_artifact_with_redaction_flag)? {
                let (record, redacted) = row?;
                artifacts.push(record);
                artifacts_redacted.push(redacted);
            }
            let watermark = connection.query_row(
                "SELECT GREATEST(COALESCE((SELECT MAX(watermark) FROM ingest_batches),0),COALESCE((SELECT TRY_CAST(value AS BIGINT) FROM analytics_meta WHERE key='deletion_watermark_floor'),0))",
                [],
                |row| Ok(row.get::<_, i64>(0)?.max(0) as u64),
            )?;
            Ok(PortableAnalyticsSnapshot {
                files,
                artifacts,
                watermark,
                artifacts_redacted: Some(artifacts_redacted),
            })
        })();
        match result {
            Ok(snapshot) => {
                connection.execute_batch("COMMIT")?;
                Ok(snapshot)
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn import_portable_case(&self, plan: &PortableImportPlan) -> AppResult<u64> {
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<u64> {
            {
                let mut appender = connection.appender("files")?;
                for row in &plan.files {
                    let tags = file_list_json(&row.tags)?;
                    appender.append_row(params![
                        row.id,
                        row.case_id,
                        row.data_source_id,
                        row.parent_id,
                        row.name,
                        row.path,
                        row.extension,
                        row.acquisition_mime_type,
                        row.size.map(to_i64),
                        row.modified_at,
                        row.created_at,
                        row.accessed_at,
                        row.hash,
                        row.kind,
                        row.allocation,
                        to_i64(row.artifact_count),
                        tags.as_ref(),
                        row.owner,
                        row.permissions,
                        Option::<String>::None,
                        row.detected_mime_type,
                        row.detected_mime_confidence.map(to_i64),
                        row.detected_mime_parser,
                        row.detected_mime_version,
                        Option::<String>::None,
                        0_i64,
                        Option::<String>::None,
                        "[]",
                    ])?;
                }
                appender.flush()?;
            }
            // Portable rows do not carry content paths; index only their
            // imported metadata. This is bounded by MAX_PORTABLE_FILES.
            connection.execute(&format!(
                "INSERT INTO registry_hive_candidates(file_id,case_id,data_source_id,lower_name,display_name,source_path,byte_length,allocation) \
                 SELECT id,case_id,data_source_id,lower(name),name,relative_path,size,allocation \
                 FROM files WHERE case_id=? AND {REGISTRY_CANDIDATE_SQL}"
            ), [plan.case.id.as_str()])?;
            for source in &plan.sources {
                bump_registry_scope_revision(&connection, &plan.case.id, &source.id)?;
            }
            {
                let mut appender = connection.appender("artifacts")?;
                let (mut details, mut provenance) = (Vec::new(), Vec::new());
                for row in &plan.artifacts {
                    appender.append_row(params![
                        row.id,
                        row.case_id,
                        row.data_source_id,
                        row.file_id,
                        row.artifact_type,
                        row.title,
                        row.value,
                        row.source,
                        row.timestamp,
                        row.domain,
                        artifact_json(&row.details, &mut details)?,
                        row.parser_id,
                        row.parser_version,
                        artifact_json(&row.provenance, &mut provenance)?,
                        Option::<String>::None,
                        Option::<String>::None,
                        true,
                    ])?;
                }
                appender.flush()?;
            }
            let mut watermark = connection.query_row(
                "SELECT GREATEST(COALESCE((SELECT MAX(watermark) FROM ingest_batches),0),COALESCE((SELECT TRY_CAST(value AS BIGINT) FROM analytics_meta WHERE key='deletion_watermark_floor'),0))",
                [],
                |row| Ok(row.get::<_, i64>(0)?.max(0) as u64),
            )?;
            // Count receipts once per imported row rather than rescanning the
            // entire package for every source. Only known source IDs contribute,
            // and receipt publication still follows the original source order.
            let mut source_counts: HashMap<&str, (usize, usize)> = plan
                .sources
                .iter()
                .map(|source| (source.id.as_str(), (0, 0)))
                .collect();
            for file in &plan.files {
                if let Some((count, _)) = source_counts.get_mut(file.data_source_id.as_str()) {
                    *count += 1;
                }
            }
            for artifact in &plan.artifacts {
                if let Some((_, count)) = source_counts.get_mut(artifact.data_source_id.as_str()) {
                    *count += 1;
                }
            }
            for source in &plan.sources {
                let (file_count, artifact_count) = source_counts
                    .get(source.id.as_str())
                    .copied()
                    .unwrap_or_default();
                if file_count > 0 {
                    watermark = watermark
                        .checked_add(1)
                        .ok_or_else(|| AppError::Internal("analytics watermark overflow".into()))?;
                    connection.execute(
                        "INSERT INTO ingest_batches(watermark,case_id,data_source_id,record_kind,batch_sequence,row_count) VALUES(?,?,?,?,?,?)",
                        params![to_i64(watermark), plan.case.id, source.id, "files", 0_i64, file_count as i64],
                    )?;
                }
                if artifact_count > 0 {
                    watermark = watermark
                        .checked_add(1)
                        .ok_or_else(|| AppError::Internal("analytics watermark overflow".into()))?;
                    connection.execute(
                        "INSERT INTO ingest_batches(watermark,case_id,data_source_id,record_kind,batch_sequence,row_count) VALUES(?,?,?,?,?,?)",
                        params![to_i64(watermark), plan.case.id, source.id, "artifacts", 0_i64, artifact_count as i64],
                    )?;
                }
            }
            Ok(watermark)
        })();
        match result {
            Ok(watermark) => {
                connection.execute_batch("COMMIT")?;
                self.watermark.store(watermark, Ordering::Release);
                Ok(watermark)
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn rollback_portable_case(&self, case_id: &str) -> AppResult<()> {
        let _guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("analytics writer lock poisoned".into()))?;
        let connection = self.connect()?;
        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<()> {
            connection.execute("DELETE FROM artifacts WHERE case_id=?", [case_id])?;
            connection.execute(
                "DELETE FROM registry_hive_candidates WHERE case_id=?",
                [case_id],
            )?;
            connection.execute("DELETE FROM files WHERE case_id=?", [case_id])?;
            // Keep case revision history to reject stale A→delete→reimport cursors.
            connection.execute(
                "INSERT INTO registry_hive_scope_revisions(case_id,scope_kind,source_id,revision) VALUES(?,'case','',?) \
                 ON CONFLICT(case_id,scope_kind,source_id) DO UPDATE SET revision=excluded.revision",
                params![case_id, uuid::Uuid::new_v4().to_string()],
            )?;
            connection.execute(
                "DELETE FROM registry_hive_scope_revisions WHERE case_id=? AND scope_kind='source'",
                [case_id],
            )?;
            connection.execute("DELETE FROM ingest_batches WHERE case_id=?", [case_id])?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                connection.execute_batch("COMMIT")?;
                let watermark = connection.query_row(
                    "SELECT GREATEST(COALESCE((SELECT MAX(watermark) FROM ingest_batches),0),COALESCE((SELECT TRY_CAST(value AS BIGINT) FROM analytics_meta WHERE key='deletion_watermark_floor'),0))",
                    [],
                    |row| Ok(row.get::<_, i64>(0)?.max(0) as u64),
                )?;
                self.watermark.store(watermark, Ordering::Release);
                Ok(())
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn registry_hive_candidate_page(
        &self,
        case_id: &str,
        source_id: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> AppResult<(Vec<RegistryHiveCandidate>, Option<String>)> {
        if case_id.is_empty() || source_id.is_some_and(str::is_empty) || limit == 0 || limit > 250 {
            return Err(AppError::BadRequest(
                "invalid registry candidate scope or page limit".into(),
            ));
        }
        let connection = self.connect()?;
        // A cursor's revision, anchor row, and resulting page must come from
        // one snapshot. Otherwise an ingest/delete can commit between the
        // revision check and the page, producing a mixed generation.
        connection.execute_batch("BEGIN TRANSACTION")?;
        let result = (|| -> AppResult<(Vec<RegistryHiveCandidate>, Option<String>)> {
            let ready: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM analytics_migrations WHERE name='registry-candidates-v2')",
            [], |row| row.get(0),
        )?;
            if !ready {
                return Err(AppError::Unavailable(
                    "registry candidate index has not been completely backfilled".into(),
                ));
            }
            let (kind, scope_source) = source_id.map_or(("case", ""), |source| ("source", source));
            let revision: String = connection.query_row(
                "SELECT COALESCE((SELECT revision FROM registry_hive_scope_revisions \
                 WHERE case_id=? AND scope_kind=? AND source_id=?), \
                 (SELECT value FROM analytics_meta WHERE key='generation'))",
                params![case_id, kind, scope_source],
                |row| row.get(0),
            )?;
            let after = if let Some(token) = cursor {
                if token.is_empty() || token.len() > 4_096 {
                    return Err(AppError::BadRequest(
                        "invalid registry candidate cursor".into(),
                    ));
                }
                let decoded = URL_SAFE_NO_PAD.decode(token).map_err(|_| {
                    AppError::BadRequest("invalid registry candidate cursor".into())
                })?;
                let previous: RegistryCandidateCursor =
                    serde_json::from_slice(&decoded).map_err(|_| {
                        AppError::BadRequest("invalid registry candidate cursor".into())
                    })?;
                if previous.case_id != case_id
                    || previous.source_id.as_deref() != source_id
                    || previous.revision != revision
                    || previous.file_id.is_empty()
                {
                    return Err(AppError::Conflict(
                        "registry candidate cursor scope or revision changed".into(),
                    ));
                }
                let name = connection
                    .query_row(
                        "SELECT lower_name FROM registry_hive_candidates \
                 WHERE file_id=? AND case_id=? AND (? IS NULL OR data_source_id=?)",
                        params![previous.file_id, case_id, source_id, source_id],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?
                    .ok_or_else(|| {
                        AppError::Conflict(
                            "registry candidate cursor file is no longer indexed".into(),
                        )
                    })?;
                Some((name, previous.file_id))
            } else {
                None
            };
            let mut values = vec![DuckValue::Text(case_id.to_owned())];
            let source_clause = if let Some(source_id) = source_id {
                values.push(DuckValue::Text(source_id.to_owned()));
                " AND data_source_id=?"
            } else {
                ""
            };
            let cursor_clause = if let Some((ref name, ref id)) = after {
                values.extend([
                    DuckValue::Text(name.clone()),
                    DuckValue::Text(name.clone()),
                    DuckValue::Text(id.clone()),
                ]);
                " AND (lower_name>? OR (lower_name=? AND file_id>?))"
            } else {
                ""
            };
            let fetch_limit = limit + 1;
            let mut statement = connection.prepare(&format!(
                "SELECT file_id,data_source_id,display_name,source_path,byte_length,allocation \
             FROM registry_hive_candidates WHERE case_id=?{source_clause}{cursor_clause} \
             ORDER BY lower_name,file_id LIMIT {fetch_limit}"
            ))?;
            let mut rows = statement
                .query_map(params_from_iter(values), |row| {
                    let size: Option<i64> = row.get(4)?;
                    Ok(RegistryHiveCandidate {
                        file_id: row.get(0)?,
                        data_source_id: row.get(1)?,
                        display_name: row.get(2)?,
                        source_path: row.get(3)?,
                        byte_length: size.and_then(|size| u64::try_from(size).ok()),
                        allocation: row.get(5)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            let more = rows.len() > limit;
            rows.truncate(limit);
            let next = if more {
                let file_id = rows
                    .last()
                    .expect("extra row implies full page")
                    .file_id
                    .clone();
                let encoded =
                    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&RegistryCandidateCursor {
                        case_id: case_id.to_owned(),
                        source_id: source_id.map(str::to_owned),
                        revision,
                        file_id,
                    })?);
                if encoded.len() > 4_096 {
                    return Err(AppError::PayloadTooLarge(
                        "registry candidate cursor exceeds 4096 bytes".into(),
                    ));
                }
                Some(encoded)
            } else {
                None
            };
            Ok((rows, next))
        })();
        match result {
            Ok(page) => {
                connection.execute_batch("COMMIT")?;
                Ok(page)
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn candidate_file_page(
        &self,
        case_id: &str,
        source_id: &str,
        after: Option<(&str, &str)>,
        limit: usize,
    ) -> AppResult<(Vec<CandidateFileRecord>, Option<(String, String)>)> {
        let limit = limit.clamp(1, 5_000);
        let connection = self.connect()?;
        let mut values = vec![
            DuckValue::Text(case_id.to_owned()),
            DuckValue::Text(source_id.to_owned()),
        ];
        let cursor_clause = if let Some((name, id)) = after {
            // Both columns are non-null. Compare the exact ORDER BY pair once.
            values.extend([
                DuckValue::Text(name.to_owned()),
                DuckValue::Text(id.to_owned()),
            ]);
            " AND (lower(name),id) > (?,?)"
        } else {
            ""
        };
        let fetch_limit = limit + 1;
        let sql = format!(
            "SELECT id,relative_path,COALESCE(detected_mime_type,mime_type),size,allocation,\
             content_path,COALESCE(derivation_depth,0),content_sha256,\
             COALESCE(ancestry_hashes_json,'[]'),lower(name) \
             FROM files WHERE case_id=? AND data_source_id=? AND kind='file'\
             {cursor_clause} ORDER BY lower(name),id LIMIT {fetch_limit}"
        );
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query(params_from_iter(values))?;
        let (page, key) = read_page_rows(rows, limit as u64, 9, map_candidate_file)?;
        let next = key
            .zip(page.last())
            .map(|(name, file)| (name, file.id.clone()));
        Ok((page, next))
    }

    fn scan_candidate_files(
        &self,
        case_id: &str,
        data_source_id: &str,
        visit: &mut dyn FnMut(CandidateFileRecord) -> AppResult<()>,
    ) -> AppResult<()> {
        self.scan_candidate_files_impl(case_id, data_source_id, visit)
    }

    fn list_files(&self, case_id: &str, query: &FileQuery) -> AppResult<Page<FileRecord>> {
        if query.page_number() > 1 && query.cursor.is_none() {
            return Err(AppError::BadRequest(
                "pages after the first require an opaque cursor".into(),
            ));
        }
        if query.path_prefix.is_some() && query.data_source_id.is_none() {
            return Err(AppError::BadRequest(
                "path_prefix requires data_source_id".into(),
            ));
        }
        if query.web_category.is_some() && query.path_prefix.is_none() {
            return Err(AppError::BadRequest(
                "web_category requires path_prefix".into(),
            ));
        }
        if query.web_category.is_some() && query.kind.as_deref().is_some_and(|kind| kind != "file")
        {
            return Err(AppError::BadRequest(
                "web_category queries are file-only".into(),
            ));
        }
        if let Some(category) = query.web_category.as_deref()
            && web_category_sql(category).is_none()
        {
            return Err(AppError::BadRequest(format!(
                "unsupported web_category {category:?}"
            )));
        }
        if let Some(prefix) = query.path_prefix.as_deref()
            && query.web_category.is_some()
            && !is_detected_browser_profile(prefix)
        {
            return Err(AppError::BadRequest(
                "web_category path_prefix is not a detected browser profile".into(),
            ));
        }
        let connection = self.connect()?;
        let size = query.bounded_page_size();
        let cursor_scope = CursorScope::for_files(case_id, query);
        let direction = if query.sort_direction.as_deref() == Some("desc") {
            "DESC"
        } else {
            "ASC"
        };
        let sort_column = match query.sort_by.as_deref() {
            Some("path") => "lower(relative_path)",
            Some("mimeType") | Some("mime_type") => "lower(COALESCE(detected_mime_type,mime_type))",
            Some("size") => "printf('%020d', COALESCE(size, -1))",
            Some("recent") => "greatest(coalesce(modified_at, ''), coalesce(created_at, ''))",
            Some("modifiedAt") | Some("modified_at") => "COALESCE(modified_at, '')",
            Some("artifactCount") | Some("artifact_count") => "printf('%020d', artifact_count)",
            _ => "lower(name)",
        };
        let mut clauses = vec!["case_id = ?".to_owned()];
        let mut values = vec![DuckValue::Text(case_id.to_owned())];
        if let Some(source) = query.data_source_id.as_deref() {
            clauses.push("data_source_id = ?".into());
            values.push(DuckValue::Text(source.to_owned()));
        } else if let Some(sources) = query.data_source_ids.as_deref() {
            if sources.is_empty() {
                clauses.push("1 = 0".into());
            } else {
                let placeholders = vec!["?"; sources.len()].join(",");
                clauses.push(format!("data_source_id IN ({placeholders})"));
                for s in sources {
                    values.push(DuckValue::Text(s.clone()));
                }
            }
        }
        if let Some(parent) = query.parent_id.as_deref() {
            clauses.push("parent_id = ?".into());
            values.push(DuckValue::Text(parent.to_owned()));
        }
        if let Some(allocation) = query.allocation.as_deref() {
            clauses.push("allocation = ?".into());
            values.push(DuckValue::Text(allocation.to_owned()));
        }
        if let Some(derived) = query.derived {
            clauses.push(if derived {
                "COALESCE(derivation_depth,0) > ?".into()
            } else {
                "COALESCE(derivation_depth,0) <= ?".into()
            });
            values.push(DuckValue::BigInt(0));
        }
        if let Some(kind) = query.kind.as_deref() {
            clauses.push("kind = ?".into());
            values.push(DuckValue::Text(kind.to_owned()));
        } else if query.web_category.is_some()
            || query.detected_mime_type.is_some()
            || query.detected_mime_family.is_some()
        {
            clauses.push("kind = 'file'".into());
        }
        if let Some(mime_type) = query
            .detected_mime_type
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            if !valid_mime_type(mime_type) {
                return Err(AppError::BadRequest(
                    "detected_mime_type is not a valid MIME type".into(),
                ));
            }
            clauses.push("lower(detected_mime_type) = ?".into());
            values.push(DuckValue::Text(mime_type.to_ascii_lowercase()));
        }
        if let Some(family) = query
            .detected_mime_family
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            if let Some(label) = family
                .strip_prefix("type:")
                .filter(|s| file_types::recognized(s))
            {
                clauses.push(format!(
                    "{} = ?",
                    file_types::classification("lower(detected_mime_type)")
                ));
                values.push(DuckValue::Text(label.to_owned()));
            } else if valid_mime_family(family) {
                clauses.push("lower(split_part(detected_mime_type, '/', 1)) = ?".into());
                values.push(DuckValue::Text(family.to_ascii_lowercase()));
            } else {
                return Err(AppError::BadRequest(
                    "detected_mime_family is not a valid MIME family".into(),
                ));
            }
        }
        if let Some(prefix) = query
            .path_prefix
            .as_deref()
            .map(normalize_evidence_path)
            .filter(|value| !value.is_empty())
        {
            let prefixes = equivalent_profile_paths(&prefix);
            let mut prefix_clauses = Vec::with_capacity(prefixes.len());
            for profile_path in prefixes {
                prefix_clauses.push(
                    "(lower(relative_path) = ? OR starts_with(lower(relative_path), ?))".to_owned(),
                );
                values.push(DuckValue::Text(profile_path.to_lowercase()));
                values.push(DuckValue::Text(format!("{}/", profile_path.to_lowercase())));
                if query.web_category.as_deref() == Some("preferences")
                    && let Some(local_state) = chromium_local_state_sibling(&profile_path)
                {
                    prefix_clauses.push("lower(relative_path) = ?".to_owned());
                    values.push(DuckValue::Text(local_state.to_lowercase()));
                }
            }
            clauses.push(format!("({})", prefix_clauses.join(" OR ")));
        }
        if let Some(category) = query.web_category.as_deref() {
            clauses.push(
                web_category_sql(category)
                    .expect("validated category")
                    .into(),
            );
        }
        let tag = if query.browser_only.unwrap_or(false) {
            Some("Browser data")
        } else {
            query.tag.as_deref()
        };
        if let Some(tag) = tag {
            clauses.push("tags_json LIKE ?".into());
            values.push(DuckValue::Text(format!(
                "%{}%",
                serde_json::to_string(tag)?
            )));
        }
        if let Some(search) = query
            .search
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            clauses.push("(lower(name) LIKE ? OR lower(relative_path) LIKE ?)".into());
            let needle = DuckValue::Text(format!("%{}%", search.to_lowercase()));
            values.extend([needle.clone(), needle]);
        }
        let cursor = query
            .cursor
            .as_deref()
            .map(|encoded| decode_cursor(encoded, &cursor_scope, query.page_number()))
            .transpose()?;
        let mut where_sql = clauses.join(" AND ");
        let total: i64 = connection.query_row(
            &format!("SELECT COUNT(*) FROM files WHERE {where_sql}"),
            params_from_iter(&values),
            |row| row.get(0),
        )?;
        if total <= 0 {
            return Ok(Page {
                items: Vec::new(),
                total: 0,
                page: query.page_number(),
                page_size: size,
                next_cursor: None,
                previous_cursor: None,
                as_of_watermark: self.watermark(),
            });
        }
        // Only large selections amortize the extra projection and outer sort.
        let numeric = match query.sort_by.as_deref() {
            Some("size") if total >= 50_000 => Some("COALESCE(size,-1)"),
            Some("artifactCount" | "artifact_count") if total >= 50_000 => Some("artifact_count"),
            _ => None,
        };
        if let Some(cursor) = cursor {
            let op = if direction == "DESC" { "<" } else { ">" };
            if let Some(col) = numeric
                && let Ok(n) = cursor.value.parse::<i64>()
                && format!("{n:020}") == cursor.value
            {
                where_sql.push_str(&format!(
                    " AND (({col}>=0),abs({col}::HUGEINT),id) {op} ((?>=0),abs(?::HUGEINT),?)"
                ));
                values.extend([DuckValue::BigInt(n), DuckValue::BigInt(n)]);
            } else {
                where_sql.push_str(&format!(
                    " AND ({sort_column} {op} ? OR ({sort_column} = ? AND id {op} ?))"
                ));
                values.push(DuckValue::Text(cursor.value.clone()));
                values.push(DuckValue::Text(cursor.value));
            }
            values.push(DuckValue::Text(cursor.id));
        }
        // Give DuckDB the bounded lookahead at prepare time. Only this
        // clamped integer is formatted; filters and cursor values stay bound.
        let limit = size + 1;
        const COLUMNS: &str = "id,case_id,data_source_id,parent_id,name,relative_path,extension,COALESCE(detected_mime_type,mime_type),mime_type,detected_mime_type,detected_mime_confidence,detected_mime_parser,detected_mime_version,size,modified_at,created_at,accessed_at,hash,kind,allocation,artifact_count,tags_json,owner,permissions,preview_text,content_path,COALESCE(derivation_depth,0),content_sha256,COALESCE(ancestry_hashes_json,'[]')";
        let sql = if let Some(col) = numeric {
            // Padded decimal strings sort negatives first, then by magnitude
            // within each sign. Widen before abs to cover i64::MIN. Preserve
            // the original cursor text, but format only the bounded page.
            format!("SELECT *, {sort_column} AS cursor_value FROM (
                SELECT {COLUMNS} FROM files WHERE {where_sql}
                ORDER BY ({col}>=0) {direction},abs({col}::HUGEINT) {direction},id {direction} LIMIT {limit}
                ) p ORDER BY cursor_value {direction},id {direction}")
        } else {
            format!(
                "SELECT {COLUMNS},{sort_column} AS cursor_value FROM files WHERE {where_sql}
                ORDER BY {sort_column} {direction},id {direction} LIMIT {limit}"
            )
        };
        let mut statement = connection.prepare(&sql)?;
        let (items, key) = read_page_rows(
            statement.query(params_from_iter(values))?,
            size,
            29,
            map_file,
        )?;
        let next_cursor = key
            .zip(items.last())
            .map(|(value, record)| {
                encode_cursor(&value, &record.id, &cursor_scope, query.page_number() + 1)
            })
            .transpose()?;
        Ok(Page {
            items,
            total: total.max(0) as u64,
            page: query.page_number(),
            page_size: size,
            next_cursor,
            previous_cursor: None,
            as_of_watermark: self.watermark(),
        })
    }

    fn list_file_hierarchy(
        &self,
        case_id: &str,
        source_id: &str,
        parent_id: Option<&str>,
        query: &FileHierarchyQuery,
    ) -> AppResult<Page<FileRecord>> {
        if let Some(requested_source) = query.data_source_id.as_deref()
            && requested_source != source_id
        {
            return Err(AppError::BadRequest(
                "data source filter does not match the requested hierarchy".into(),
            ));
        }
        if query.cursor.is_none() && query.requested_page().unwrap_or(1) > 1 {
            return Err(AppError::BadRequest(
                "pages after the first require an opaque cursor".into(),
            ));
        }

        let connection = self.connect()?;
        let size = query.bounded_page_size();
        let cursor_scope = CursorScope::for_file_hierarchy(case_id, source_id, parent_id);
        let sort_column = "CASE WHEN kind = 'directory' THEN '0:' ELSE '1:' END || lower(name)";
        let mut clauses = vec!["case_id = ?".to_owned(), "data_source_id = ?".to_owned()];
        let mut values = vec![
            DuckValue::Text(case_id.to_owned()),
            DuckValue::Text(source_id.to_owned()),
        ];
        match parent_id {
            Some(parent_id) => {
                clauses.push("parent_id = ?".into());
                values.push(DuckValue::Text(parent_id.to_owned()));
            }
            None => clauses.push("parent_id IS NULL".into()),
        }

        let page = if let Some(encoded) = query.cursor.as_deref() {
            let cursor = decode_scoped_cursor(encoded, &cursor_scope)?;
            if let Some(requested_page) = query.requested_page()
                && cursor.page != requested_page
            {
                return Err(AppError::BadRequest(
                    "query cursor does not match the requested page".into(),
                ));
            }
            // Compare the fixed directory/file prefix separately so rejected rows
            // need no concatenated key. Keep the original ordering and wire key.
            let after = "(lower(name) > ? OR (lower(name) = ? AND id > ?))";
            let key = if let Some(name) = cursor.value.strip_prefix("0:") {
                clauses.push(format!("(kind != 'directory' OR {after})"));
                name
            } else if let Some(name) = cursor.value.strip_prefix("1:") {
                clauses.push(format!("kind != 'directory' AND {after}"));
                name
            } else {
                clauses.push(format!(
                    "({sort_column} > ? OR ({sort_column} = ? AND id > ?))"
                ));
                &cursor.value
            };
            values.push(DuckValue::Text(key.to_owned()));
            values.push(DuckValue::Text(key.to_owned()));
            values.push(DuckValue::Text(cursor.id));
            cursor.page
        } else {
            1
        };

        let base_clause_count = clauses.len() - usize::from(query.cursor.is_some());
        let base_value_count = values.len() - if query.cursor.is_some() { 3 } else { 0 };
        let total: i64 = connection.query_row(
            &format!(
                "SELECT COUNT(*) FROM files WHERE {}",
                clauses[..base_clause_count].join(" AND ")
            ),
            params_from_iter(&values[..base_value_count]),
            |row| row.get(0),
        )?;
        if total <= 0 {
            return Ok(Page {
                items: Vec::new(),
                total: 0,
                page,
                page_size: size,
                next_cursor: None,
                previous_cursor: None,
                as_of_watermark: self.watermark(),
            });
        }

        let where_sql = clauses.join(" AND ");
        let limit = size + 1;
        let sql = format!(
            "SELECT id,case_id,data_source_id,parent_id,name,relative_path,extension,COALESCE(detected_mime_type,mime_type),mime_type,detected_mime_type,detected_mime_confidence,detected_mime_parser,detected_mime_version,size,modified_at,created_at,accessed_at,hash,kind,allocation,artifact_count,tags_json,owner,permissions,preview_text,content_path,COALESCE(derivation_depth,0),content_sha256,COALESCE(ancestry_hashes_json,'[]'),{sort_column} AS cursor_value \
             FROM files WHERE {where_sql} ORDER BY {sort_column} ASC,id ASC LIMIT {limit}"
        );
        let mut statement = connection.prepare(&sql)?;
        let (items, key) = read_page_rows(
            statement.query(params_from_iter(values))?,
            size,
            29,
            map_file,
        )?;
        let next_cursor = key
            .zip(items.last())
            .map(|(value, record)| encode_cursor(&value, &record.id, &cursor_scope, page + 1))
            .transpose()?;
        Ok(Page {
            items,
            total: total.max(0) as u64,
            page,
            page_size: size,
            next_cursor,
            previous_cursor: None,
            as_of_watermark: self.watermark(),
        })
    }

    fn get_file(&self, case_id: &str, id: &str) -> AppResult<Option<FileRecord>> {
        let connection = self.connect()?;
        Ok(connection.query_row(
            "SELECT id,case_id,data_source_id,parent_id,name,relative_path,extension,COALESCE(detected_mime_type,mime_type),mime_type,detected_mime_type,detected_mime_confidence,detected_mime_parser,detected_mime_version,size,modified_at,created_at,accessed_at,hash,kind,allocation,artifact_count,tags_json,owner,permissions,preview_text,content_path,COALESCE(derivation_depth,0),content_sha256,COALESCE(ancestry_hashes_json,'[]') FROM files WHERE case_id=? AND id=?",
            params![case_id, id],
            map_file,
        ).optional()?)
    }

    fn get_file_by_source_path(
        &self,
        case_id: &str,
        source_id: &str,
        path: &str,
    ) -> AppResult<Option<FileRecord>> {
        let connection = self.connect()?;
        Ok(connection.query_row(
            "SELECT id,case_id,data_source_id,parent_id,name,relative_path,extension,COALESCE(detected_mime_type,mime_type),mime_type,detected_mime_type,detected_mime_confidence,detected_mime_parser,detected_mime_version,size,modified_at,created_at,accessed_at,hash,kind,allocation,artifact_count,tags_json,owner,permissions,preview_text,content_path,COALESCE(derivation_depth,0),content_sha256,COALESCE(ancestry_hashes_json,'[]') FROM files WHERE case_id=? AND data_source_id=? AND lower(relative_path)=lower(?) ORDER BY id LIMIT 1",
            params![case_id, source_id, path],
            map_file,
        ).optional()?)
    }

    fn artifact_type_counts(
        &self,
        case_id: &str,
        source_id: Option<&str>,
    ) -> AppResult<Vec<ArtifactTypeCount>> {
        let connection = self.browse(case_id)?;
        let mut values = vec![DuckValue::Text(case_id.to_owned())];
        let source_clause = if let Some(source_id) = source_id {
            values.push(DuckValue::Text(source_id.to_owned()));
            " AND data_source_id=?"
        } else {
            ""
        };
        let sql = format!(
            "SELECT artifact_type,COUNT(*) FROM artifacts WHERE case_id=? AND {}{} GROUP BY artifact_type ORDER BY artifact_type",
            windows::CURRENT_VISIBLE_ARTIFACT_PREDICATE,
            source_clause,
        );
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(values), |row| {
            Ok(ArtifactTypeCount {
                artifact_type: row.get(0)?,
                count: row.get::<_, i64>(1)?.max(0) as u64,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    fn detected_file_type_counts(
        &self,
        case_id: &str,
        source_id: Option<&str>,
    ) -> AppResult<Vec<DetectedFileTypeCount>> {
        let connection = self.connect()?;
        let mut values = vec![DuckValue::Text(case_id.to_owned())];
        let source_clause = if let Some(source_id) = source_id {
            values.push(DuckValue::Text(source_id.to_owned()));
            " AND data_source_id=?"
        } else {
            ""
        };
        let sql = format!(
            "SELECT lower(detected_mime_type),COUNT(*),SUM(COALESCE(size,0)) FROM files \
             WHERE case_id=?{source_clause} AND kind='file' AND detected_mime_type IS NOT NULL \
             GROUP BY lower(detected_mime_type) ORDER BY lower(detected_mime_type)"
        );
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(values), |row| {
            Ok(DetectedFileTypeCount {
                mime_type: row.get(0)?,
                count: row.get::<_, i64>(1)?.max(0) as u64,
                size_bytes: row
                    .get::<_, Option<i64>>(2)?
                    .map(|value| value.max(0) as u64),
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    fn email_client_tree(
        &self,
        case_id: &str,
        source_id: Option<&str>,
    ) -> AppResult<EmailClientsResponse> {
        let connection = self.connect()?;
        crate::email::project_email_clients(&connection, case_id, source_id, self.watermark())
    }

    fn get_artifact(&self, case_id: &str, id: &str) -> AppResult<Option<ArtifactRecord>> {
        let connection = self.browse(case_id)?;
        connection
            .query_row(
                "SELECT id,case_id,data_source_id,file_id,artifact_type,title,value,source,event_timestamp,domain,details_json,parser_id,parser_version,provenance_json FROM artifacts WHERE case_id=? AND id=? AND COALESCE(is_current,TRUE)=TRUE",
                params![case_id, id],
                map_artifact,
            )
            .optional()
            .map_err(Into::into)
    }

    fn reveal_artifact_secret(
        &self,
        case_id: &str,
        source_id: &str,
        artifact_id: &str,
        field_path: &str,
    ) -> AppResult<Option<ArtifactSecretReveal>> {
        let connection = self.browse(case_id)?;
        let record = connection
            .query_row(
                "SELECT id,case_id,data_source_id,file_id,artifact_type,title,value,source,event_timestamp,domain,details_json,parser_id,parser_version,provenance_json FROM artifacts WHERE case_id=? AND data_source_id=? AND id=? AND COALESCE(is_current,TRUE)=TRUE",
                params![case_id, source_id, artifact_id],
                map_artifact_unredacted,
            )
            .optional()?;
        record
            .as_ref()
            .map(|record| crate::artifact_secrets::reveal_artifact_secret(record, field_path))
            .transpose()
    }

    fn resolve_analysis_secret_reference(
        &self,
        case_id: &str,
        source_id: &str,
        reference: &AnalysisSecretReference,
    ) -> AppResult<Option<EphemeralSecret>> {
        let connection = self.browse(case_id)?;
        let record = connection
            .query_row(
                "SELECT id,case_id,data_source_id,file_id,artifact_type,title,value,source,event_timestamp,domain,details_json,parser_id,parser_version,provenance_json FROM artifacts WHERE case_id=? AND data_source_id=? AND id=? AND COALESCE(is_current,TRUE)=TRUE",
                params![case_id, source_id, reference.artifact_id],
                map_artifact_unredacted,
            )
            .optional()?;
        record
            .as_ref()
            .map(|record| {
                crate::artifact_secrets::resolve_safe_storage_reference(record, reference)
            })
            .transpose()
    }

    fn resolve_same_run_keychain_secret(
        &self,
        case_id: &str,
        source_id: &str,
        module_run_id: &str,
        scope: &crate::artifact_secrets::SameRunSafeStorageScope,
    ) -> AppResult<Option<EphemeralSecret>> {
        let connection = self.browse(case_id)?;
        let mut statement = connection.prepare(
            "SELECT id,case_id,data_source_id,file_id,artifact_type,title,value,source,event_timestamp,domain,details_json,parser_id,parser_version,provenance_json FROM artifacts WHERE case_id=? AND data_source_id=? AND module_run_id=? AND COALESCE(is_current,FALSE)=TRUE ORDER BY id"
        )?;
        let rows = statement.query_map(
            params![case_id, source_id, module_run_id],
            map_artifact_unredacted,
        )?;
        let mut selected = None;
        for row in rows {
            let record = row?;
            match crate::artifact_secrets::resolve_same_run_safe_storage(&record, scope) {
                Ok(secret) if selected.is_none() => selected = Some(secret),
                Ok(_) => {
                    return Err(AppError::BadRequest(
                        "same-run Keychain Safe Storage recovery is ambiguous".into(),
                    ));
                }
                Err(AppError::BadRequest(_)) | Err(AppError::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(selected)
    }

    fn list_artifacts(
        &self,
        case_id: &str,
        query: &ArtifactQuery,
    ) -> AppResult<Page<ArtifactRecord>> {
        if query.page_number() > 1 && query.cursor.is_none() {
            return Err(AppError::BadRequest(
                "pages after the first require an opaque cursor".into(),
            ));
        }
        if query.profile_path.is_some() && query.data_source_id.is_none() {
            return Err(AppError::BadRequest(
                "profile_path requires data_source_id".into(),
            ));
        }
        if let Some(reason) = query.analysis_reason.as_deref()
            && reason != "high_entropy"
        {
            return Err(AppError::BadRequest(format!(
                "unsupported analysis_reason {reason:?}"
            )));
        }
        if query.analysis_reason.is_some()
            && query.artifact_type.as_deref() != Some("analysis.encryption_suspected")
        {
            return Err(AppError::BadRequest(
                "analysis_reason requires artifact_type=analysis.encryption_suspected".into(),
            ));
        }
        let connection = self.browse(case_id)?;
        let size = query.bounded_page_size();
        let cursor_scope = CursorScope::for_artifacts(case_id, query);
        let direction = if query.sort_direction.as_deref() == Some("desc") {
            "DESC"
        } else {
            "ASC"
        };
        let sort_column = match query.sort_by.as_deref() {
            Some("type") | Some("artifactType") | Some("artifact_type") => "lower(artifact_type)",
            Some("title") => "lower(title)",
            Some("domain") => "lower(COALESCE(domain, ''))",
            Some("source") => "lower(source)",
            _ => "COALESCE(event_timestamp, '')",
        };
        // Only these two types have cross-parser suppression rules. For
        // other exact types avoid running unrelated subqueries and JSON
        // extraction on both the count and page. Keep the live view's flag.
        let visibility = match query.artifact_type.as_deref() {
            None | Some("os.installed_application" | "os.usb_device") => {
                windows::CURRENT_VISIBLE_ARTIFACT_PREDICATE
            }
            Some(_) => "COALESCE(artifacts.is_current,TRUE)=TRUE",
        };
        let mut clauses = vec!["case_id = ?".to_owned(), visibility.to_owned()];
        let mut values = vec![DuckValue::Text(case_id.to_owned())];
        if let Some(source) = query.data_source_id.as_deref() {
            clauses.push("data_source_id = ?".into());
            values.push(DuckValue::Text(source.to_owned()));
        } else if let Some(sources) = query.data_source_ids.as_deref() {
            if sources.is_empty() {
                clauses.push("1 = 0".into());
            } else {
                let placeholders = vec!["?"; sources.len()].join(",");
                clauses.push(format!("data_source_id IN ({placeholders})"));
                for s in sources {
                    values.push(DuckValue::Text(s.clone()));
                }
            }
        }
        if let Some(kind) = query.artifact_type.as_deref() {
            if kind == "os.program_execution" {
                // Prefetch remains a source-specific artifact on disk, but its
                // declared semantic projection participates in the Program
                // execution view without inserting a duplicate row.
                clauses.push(
                    "(artifact_type = ? OR (artifact_type = 'os.prefetch_execution' AND COALESCE(json_extract_string(details_json,'$.attributes.semantic_type'),json_extract_string(details_json,'$.attributes.semanticType')) = 'os.program_execution'))"
                        .into(),
                );
            } else {
                clauses.push("artifact_type = ?".into());
            }
            values.push(DuckValue::Text(kind.to_owned()));
        }
        if query.analysis_reason.as_deref() == Some("high_entropy") {
            clauses.push(
                "json_extract_string(details_json, '$.attributes.detection_type') IN ('high_entropy_file','high_entropy_regions')"
                    .into(),
            );
        }
        let mut profile_clauses = Vec::new();
        let mut profile_values = Vec::new();
        if let Some(profile_path) = query
            .profile_path
            .as_deref()
            .map(normalize_evidence_path)
            .filter(|value| !value.is_empty())
        {
            let prefixes = equivalent_profile_paths(&profile_path);
            profile_clauses.reserve(prefixes.len());
            for prefix in prefixes {
                let prefix = prefix.to_lowercase();
                let descendant = format!("{prefix}/");
                let profile_name = prefix.rsplit('/').next().unwrap_or(&prefix).to_owned();
                let profile_parent = parent_evidence_path(&prefix).unwrap_or_default();
                if profile_parent.is_empty() {
                    profile_clauses.push(
                        "((src_path = ? OR starts_with(src_path, ?)) OR \
                          (attr_profile_path = ? OR starts_with(attr_profile_path, ?)) OR \
                          ((src_path = 'local state' OR ends_with(src_path, '/local state')) AND attr_profile = ?))"
                            .to_owned(),
                    );
                    profile_values.extend([
                        DuckValue::Text(prefix.clone()),
                        DuckValue::Text(descendant.clone()),
                        DuckValue::Text(prefix),
                        DuckValue::Text(descendant),
                        DuckValue::Text(profile_name),
                    ]);
                } else {
                    let local_state_path = format!("{profile_parent}/local state");
                    profile_clauses.push(
                        "((src_path = ? OR starts_with(src_path, ?)) OR \
                          (attr_profile_path = ? OR starts_with(attr_profile_path, ?)) OR \
                          (src_path = ? AND attr_profile = ?))"
                            .to_owned(),
                    );
                    profile_values.extend([
                        DuckValue::Text(prefix.clone()),
                        DuckValue::Text(descendant.clone()),
                        DuckValue::Text(prefix),
                        DuckValue::Text(descendant),
                        DuckValue::Text(local_state_path),
                        DuckValue::Text(profile_name),
                    ]);
                }
            }
        }
        if let Some(search) = query
            .search
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            append_artifact_search_predicates(
                search,
                query.artifact_type.is_some(),
                &mut clauses,
                &mut values,
            );
        }
        let cursor = query
            .cursor
            .as_deref()
            .map(|encoded| decode_cursor(encoded, &cursor_scope, query.page_number()))
            .transpose()?;
        // Fast path for Page 1 without profile filters: run the bounded Top-N page
        // query FIRST. If it returns <= `size` rows (common for selective event_id
        // or text searches), we already know `total == items.len()` and completely
        // skip the second full-table `SELECT COUNT(*)` scan.
        if cursor.is_none() && profile_clauses.is_empty() {
            let limit = size + 1;
            let sql = format!(
                "SELECT id,case_id,data_source_id,file_id,artifact_type,title,value,source,event_timestamp,domain,details_json,parser_id,parser_version,provenance_json,{sort_column} AS cursor_value \
                 FROM artifacts WHERE {} ORDER BY {sort_column} {direction},id {direction} LIMIT {limit}",
                clauses.join(" AND ")
            );
            let mut statement = connection.prepare(&sql)?;
            let (items, key) = read_page_rows(
                statement.query(params_from_iter(&values))?,
                size,
                14,
                map_artifact,
            )?;
            let total: u64 = if key.is_none() {
                items.len() as u64
            } else {
                let count_where = clauses.join(" AND ");
                connection
                    .query_row(
                        &format!("SELECT COUNT(*) FROM artifacts WHERE {count_where}"),
                        params_from_iter(&values),
                        |row| row.get::<_, i64>(0),
                    )?
                    .max(0) as u64
            };
            let next_cursor = key
                .zip(items.last())
                .map(|(value, record)| {
                    encode_cursor(&value, &record.id, &cursor_scope, query.page_number() + 1)
                })
                .transpose()?;
            return Ok(Page {
                items,
                total,
                page: query.page_number(),
                page_size: size,
                next_cursor,
                previous_cursor: None,
                as_of_watermark: self.watermark(),
            });
        }
        let total: i64 = if profile_clauses.is_empty() {
            let count_where = clauses.join(" AND ");
            connection.query_row(
                &format!("SELECT COUNT(*) FROM artifacts WHERE {count_where}"),
                params_from_iter(&values),
                |row| row.get(0),
            )?
        } else {
            let base_where = clauses.join(" AND ");
            let profile_where = profile_clauses.join(" OR ");
            connection.query_row(
                &format!(
                    "SELECT COUNT(*) FROM (\
                     SELECT lower(trim(COALESCE(json_extract_string(provenance_json, '$.sourcePath'), source), '/')) AS src_path, \
                            lower(trim(COALESCE(json_extract_string(details_json, '$.attributes.profile_path'), ''), '/')) AS attr_profile_path, \
                            lower(COALESCE(json_extract_string(details_json, '$.attributes.profile'), '')) AS attr_profile \
                     FROM artifacts WHERE {base_where}) AS filtered WHERE {profile_where}"
                ),
                params_from_iter(values.iter().chain(profile_values.iter())),
                |row| row.get(0),
            )?
        };
        if total <= 0 {
            return Ok(Page {
                items: Vec::new(),
                total: 0,
                page: query.page_number(),
                page_size: size,
                next_cursor: None,
                previous_cursor: None,
                as_of_watermark: self.watermark(),
            });
        }
        if let Some(cursor) = cursor {
            let operator = if direction == "DESC" { "<" } else { ">" };
            // Compare the same non-null tuple as ORDER BY. An expanded OR can
            // trigger DuckDB's invalid physical-index assertion on later pages.
            clauses.push(format!("({sort_column}, id) {operator} (?, ?)"));
            values.push(DuckValue::Text(cursor.value));
            values.push(DuckValue::Text(cursor.id));
        }
        let limit = size + 1;
        let sql = if profile_clauses.is_empty() {
            format!(
                "SELECT id,case_id,data_source_id,file_id,artifact_type,title,value,source,event_timestamp,domain,details_json,parser_id,parser_version,provenance_json,{sort_column} AS cursor_value \
                 FROM artifacts WHERE {} ORDER BY {sort_column} {direction},id {direction} LIMIT {limit}",
                clauses.join(" AND ")
            )
        } else {
            let base_where = clauses.join(" AND ");
            let profile_where = profile_clauses.join(" OR ");
            values.extend(profile_values);
            format!(
                "SELECT id,case_id,data_source_id,file_id,artifact_type,title,value,source,event_timestamp,domain,details_json,parser_id,parser_version,provenance_json,cursor_value \
                 FROM (SELECT id,case_id,data_source_id,file_id,artifact_type,title,value,source,event_timestamp,domain,details_json,parser_id,parser_version,provenance_json,{sort_column} AS cursor_value, \
                       lower(trim(COALESCE(json_extract_string(provenance_json, '$.sourcePath'), source), '/')) AS src_path, \
                       lower(trim(COALESCE(json_extract_string(details_json, '$.attributes.profile_path'), ''), '/')) AS attr_profile_path, \
                       lower(COALESCE(json_extract_string(details_json, '$.attributes.profile'), '')) AS attr_profile \
                       FROM artifacts WHERE {base_where}) AS filtered \
                 WHERE {profile_where} ORDER BY cursor_value {direction},id {direction} LIMIT {limit}"
            )
        };
        let mut statement = connection.prepare(&sql)?;
        let (items, key) = read_page_rows(
            statement.query(params_from_iter(values))?,
            size,
            14,
            map_artifact,
        )?;
        let next_cursor = key
            .zip(items.last())
            .map(|(value, record)| {
                encode_cursor(&value, &record.id, &cursor_scope, query.page_number() + 1)
            })
            .transpose()?;
        Ok(Page {
            items,
            total: total.max(0) as u64,
            page: query.page_number(),
            page_size: size,
            next_cursor,
            previous_cursor: None,
            as_of_watermark: self.watermark(),
        })
    }

    fn web_artifact_tree(
        &self,
        case_id: &str,
        sources: &[DataSourceRecord],
    ) -> AppResult<WebArtifactTree> {
        let connection = self.browse(case_id)?;
        let source_contexts = sources
            .iter()
            .filter(|source| source.case_id == case_id)
            .map(|source| (source.id.clone(), WebSourceContext::from(source)))
            .collect::<HashMap<_, _>>();
        let mut profiles = BTreeMap::<String, WebProfileBuilder>::new();
        let mut shared_profile_evidence = Vec::<SharedProfileEvidence>::new();

        {
            let mut statement = connection.prepare(
                "SELECT data_source_id,artifact_type,\
                 COALESCE(json_extract_string(provenance_json, '$.sourcePath'), source),\
                 COALESCE(json_extract_string(details_json, '$.attributes.browser_family'), ''),\
                 MIN(COALESCE(json_extract_string(details_json, '$.attributes.browser'), '')),\
                 MIN(COALESCE(json_extract_string(details_json, '$.attributes.browser_name'), '')),\
                 COALESCE(json_extract_string(details_json, '$.attributes.profile'), ''),\
                 COALESCE(json_extract_string(details_json, '$.attributes.profile_name'), ''),\
                 COALESCE(json_extract_string(details_json, '$.attributes.profile_path'), ''),\
                 COUNT(*) \
                 FROM artifacts \
                 WHERE case_id=? AND COALESCE(is_current,TRUE)=TRUE AND starts_with(lower(artifact_type), 'web.') \
                 GROUP BY data_source_id,artifact_type,\
                 COALESCE(json_extract_string(provenance_json, '$.sourcePath'), source),\
                 COALESCE(json_extract_string(details_json, '$.attributes.browser_family'), ''),\
                 COALESCE(json_extract_string(details_json, '$.attributes.profile'), ''),\
                 COALESCE(json_extract_string(details_json, '$.attributes.profile_name'), ''),\
                 COALESCE(json_extract_string(details_json, '$.attributes.profile_path'), '')", 
            )?;
            let rows = statement.query_map(params![case_id], |row| {
                Ok(WebArtifactAggregate {
                    data_source_id: row.get(0)?,
                    artifact_type: row.get(1)?,
                    source_path: row.get(2)?,
                    browser_family: row.get(3)?,
                    browser: row.get(4)?,
                    browser_name: row.get(5)?,
                    profile: row.get(6)?,
                    profile_name: row.get(7)?,
                    profile_path: row.get(8)?,
                    count: row.get::<_, i64>(9)?.max(0) as u64,
                })
            })?;
            for row in rows {
                let row = row?;
                let Some(identity) =
                    profile_from_artifact(&row, source_contexts.get(&row.data_source_id))
                else {
                    continue;
                };
                let key = identity.group_key(&row.data_source_id);
                let profile = profiles
                    .entry(key)
                    .or_insert_with(|| WebProfileBuilder::new(&row.data_source_id, &identity));
                profile.merge_identity(&identity);
                profile.artifact_count = profile.artifact_count.saturating_add(row.count);
                let (category_key, label) = artifact_category(&row.artifact_type);
                let category = profile.category(&category_key, &label);
                category.artifact_type = Some(row.artifact_type);
                category.artifact_count = category.artifact_count.saturating_add(row.count);
            }
        }

        {
            let sql = format!(
                "SELECT id,data_source_id,name,relative_path FROM files \
                 WHERE case_id=? AND kind='file' AND ({WEB_EVIDENCE_NAME_SQL} OR {WEB_EVIDENCE_PATH_SQL}) \
                 LIMIT ?"
            );
            let mut statement = connection.prepare(&sql)?;
            let rows = statement.query_map(
                params![case_id, (MAX_WEB_EVIDENCE_CANDIDATES + 1) as i64],
                |row| {
                    Ok(WebEvidenceCandidate {
                        id: row.get(0)?,
                        data_source_id: row.get(1)?,
                        name: row.get(2)?,
                        path: row.get(3)?,
                    })
                },
            )?;
            let mut candidate_count = 0_usize;
            for row in rows {
                let row = row?;
                candidate_count += 1;
                if candidate_count > MAX_WEB_EVIDENCE_CANDIDATES {
                    return Err(AppError::Unavailable(format!(
                        "web evidence candidate scan exceeded the {MAX_WEB_EVIDENCE_CANDIDATES}-file safety cap"
                    )));
                }
                let categories = evidence_categories(&row.name, &row.path);
                if categories.is_empty() {
                    continue;
                }
                let Some(identity) =
                    profile_from_evidence(&row.path, source_contexts.get(&row.data_source_id))
                else {
                    if is_local_state_path(&row.path) {
                        shared_profile_evidence.push(SharedProfileEvidence {
                            id: row.id,
                            data_source_id: row.data_source_id,
                            profile_root: parent_evidence_path(&row.path)
                                .unwrap_or_else(|| ".".into()),
                            categories,
                        });
                    }
                    continue;
                };
                let key = identity.group_key(&row.data_source_id);
                let profile = profiles
                    .entry(key)
                    .or_insert_with(|| WebProfileBuilder::new(&row.data_source_id, &identity));
                profile.merge_identity(&identity);
                profile.evidence_ids.insert(row.id.clone());
                for category_key in categories {
                    let category = profile.category(category_key, category_label(category_key));
                    category.evidence_ids.insert(row.id.clone());
                }
            }
        }

        // Local State is shared by all Chromium profiles below the same User Data root. Attach
        // that one evidence file to each known profile without inventing a fake Local State
        // profile. Profiles can originate from either parsed info_cache records or sibling files.
        attach_shared_profile_evidence(&mut profiles, shared_profile_evidence);

        let mut output = profiles
            .into_values()
            .filter_map(WebProfileBuilder::finish)
            .collect::<Vec<_>>();
        output.sort_by_cached_key(|profile| {
            (
                profile.browser_name.to_lowercase(),
                profile.profile_name.to_lowercase(),
                profile.data_source_id.clone(),
                profile.profile_path.clone(),
            )
        });
        Ok(WebArtifactTree { profiles: output })
    }

    fn search_accounts(
        &self,
        case_id: &str,
        sources: &[DataSourceRecord],
        query: &AccountProjectionQuery,
    ) -> AppResult<CursorPage<AccountRecordSummary>> {
        let connection = self.browse(case_id)?;
        let projected = self.projected_accounts_cached(
            &connection,
            case_id,
            sources,
            query.data_source_id.as_deref(),
        )?;
        windows::search_accounts_with_projection(&projected, case_id, query, self.watermark())
    }

    fn get_account(
        &self,
        case_id: &str,
        sources: &[DataSourceRecord],
        account_id: &str,
        data_source_id: Option<&str>,
    ) -> AppResult<Option<AccountDetails>> {
        let connection = self.browse(case_id)?;
        let projected =
            self.projected_accounts_cached(&connection, case_id, sources, data_source_id)?;
        windows::get_account_with_projection(&projected, sources, account_id)
    }

    fn list_account_attributes(
        &self,
        case_id: &str,
        sources: &[DataSourceRecord],
        account_id: &str,
        query: &AccountChildQuery,
    ) -> AppResult<Option<CursorPage<AccountAttribute>>> {
        let connection = self.browse(case_id)?;
        let projected = self.projected_accounts_cached(
            &connection,
            case_id,
            sources,
            query.data_source_id.as_deref(),
        )?;
        windows::list_account_attributes_with_projection(
            &projected,
            case_id,
            sources,
            account_id,
            query,
            self.watermark(),
        )
    }

    fn list_account_associations(
        &self,
        case_id: &str,
        sources: &[DataSourceRecord],
        account_id: &str,
        query: &AccountAssociationQuery,
    ) -> AppResult<Option<CursorPage<AssociatedObject>>> {
        let connection = self.browse(case_id)?;
        let projected = self.projected_accounts_cached(
            &connection,
            case_id,
            sources,
            query.data_source_id.as_deref(),
        )?;
        windows::list_account_associations_with_projection(
            &connection,
            &projected,
            case_id,
            sources,
            account_id,
            query,
            self.watermark(),
        )
    }

    fn list_account_credentials(
        &self,
        case_id: &str,
        sources: &[DataSourceRecord],
        account_id: &str,
        query: &AccountCredentialQuery,
    ) -> AppResult<Option<CursorPage<AccountCredentialSummary>>> {
        let connection = self.browse(case_id)?;
        let projected = self.projected_accounts_cached(
            &connection,
            case_id,
            sources,
            query.data_source_id.as_deref(),
        )?;
        windows::list_account_credentials_with_projection(
            &connection,
            &projected,
            case_id,
            sources,
            account_id,
            query,
            self.watermark(),
        )
    }

    fn get_account_credential(
        &self,
        case_id: &str,
        sources: &[DataSourceRecord],
        account_id: &str,
        credential_id: &str,
        data_source_id: Option<&str>,
    ) -> AppResult<Option<AccountCredential>> {
        let connection = self.browse(case_id)?;
        let projected =
            self.projected_accounts_cached(&connection, case_id, sources, data_source_id)?;
        windows::get_account_credential_with_projection(
            &connection,
            &projected,
            case_id,
            sources,
            account_id,
            credential_id,
            data_source_id,
        )
    }

    fn source_summary(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        runs: &[ModuleRunRecord],
        facet_limit: u16,
    ) -> AppResult<DataSourceSummarySnapshot> {
        let connection = self.browse(case_id)?;
        windows::build_source_summary(&connection, case_id, source, runs, facet_limit)
    }

    fn run_cypher_query(
        &self,
        case_id: &str,
        data_source_id: Option<&str>,
        query: &str,
    ) -> AppResult<crate::cypher::CypherQueryResult> {
        let connection = self.browse(case_id)?;
        crate::cypher::execute_cypher(&connection, case_id, data_source_id, query)
    }

    fn compare_sources(
        &self,
        case_id: &str,
        query: &crate::compare::SourceComparisonQuery,
    ) -> AppResult<crate::compare::SourceComparisonResult> {
        let connection = self.browse(case_id)?;
        crate::compare::execute_source_comparison(&connection, case_id, query)
    }

    fn outbox_generation(&self) -> AppResult<String> {
        if let Some(generation) = self.generation.get() {
            return Ok(generation.clone());
        }
        let connection = self.connect()?;
        self.cached_generation(&connection)
    }

    fn outbox_receipt(&self, run_id: &str, sequence: u64) -> AppResult<Option<AnalyticsReceipt>> {
        load_outbox_receipt(&self.connect()?, run_id, sequence)
    }

    fn outbox_receipts_after(
        &self,
        run_id: &str,
        sequence: u64,
        limit: usize,
    ) -> AppResult<Vec<AnalyticsReceipt>> {
        if limit > martyrdom_outbox::MAX_QUERY_LIMIT {
            return Err(AppError::BadRequest(
                "receipt query limit is too large".into(),
            ));
        }
        let connection = self.connect()?;
        let mut statement = connection.prepare(&format!(
            "SELECT {OUTBOX_RECEIPT_COLUMNS} FROM ingest_batches \
             WHERE run_id=? AND batch_sequence>? ORDER BY batch_sequence ASC LIMIT ?"
        ))?;
        let rows = statement.query_map(
            params![
                run_id,
                to_i64(sequence),
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
            map_outbox_receipt,
        )?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    fn outbox_latest_receipt(&self, run_id: &str) -> AppResult<Option<AnalyticsReceipt>> {
        let connection = self.connect()?;
        Ok(connection
            .query_row(
                &format!(
                    "SELECT {OUTBOX_RECEIPT_COLUMNS} FROM ingest_batches \
                     WHERE run_id=? ORDER BY batch_sequence DESC LIMIT 1"
                ),
                [run_id],
                map_outbox_receipt,
            )
            .optional()?)
    }

    fn outbox_latest_receipts(&self, run_ids: &[&str]) -> AppResult<Vec<Option<AnalyticsReceipt>>> {
        if run_ids.is_empty() {
            return Ok(Vec::new());
        }
        let connection = self.connect()?;
        let mut unique_ids = Vec::with_capacity(run_ids.len());
        let mut seen = HashSet::with_capacity(run_ids.len());
        for &id in run_ids {
            if seen.insert(id) {
                unique_ids.push(id);
            }
        }
        let mut by_run_id = HashMap::<String, AnalyticsReceipt>::with_capacity(unique_ids.len());
        for chunk in unique_ids.chunks(256) {
            let placeholders = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "SELECT {OUTBOX_RECEIPT_COLUMNS} FROM ingest_batches \
                 WHERE run_id IN ({placeholders}) \
                 QUALIFY row_number() OVER (PARTITION BY run_id ORDER BY batch_sequence DESC) = 1"
            );
            let mut statement = connection.prepare(&sql)?;
            let rows =
                statement.query_map(params_from_iter(chunk.iter().copied()), map_outbox_receipt)?;
            for row in rows {
                let receipt = row?;
                by_run_id.insert(receipt.id.run_id.clone(), receipt);
            }
        }
        Ok(run_ids
            .iter()
            .map(|id| by_run_id.get(*id).cloned())
            .collect())
    }

    fn watermark(&self) -> u64 {
        self.watermark.load(Ordering::Acquire)
    }

    fn max_batch_sequence(&self) -> u64 {
        let wm = self.watermark.load(Ordering::Acquire);
        let Ok(connection) = self.connect() else {
            return wm;
        };
        let max_seq: i64 = connection
            .query_row(
                "SELECT GREATEST(COALESCE(MAX(watermark),0), COALESCE(MAX(batch_sequence),0)) FROM ingest_batches",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);
        wm.max(max_seq.max(0) as u64)
    }
}

const MAX_WEB_EVIDENCE_CANDIDATES: usize = 250_000;

/// Stream only the fields needed by the tree's identity predicates. No evidence
/// sets, artifact records or profile trees are accumulated for navigation.
fn has_browser_profile(
    connection: &Connection,
    case_id: &str,
    source_id: Option<&str>,
    sources: &[DataSourceRecord],
    has_web: bool,
    has_files: bool,
) -> AppResult<bool> {
    use duckdb::arrow::array::StringArray;
    let contexts = sources
        .iter()
        .filter(|source| source.case_id == case_id)
        .map(|source| (source.id.as_str(), WebSourceContext::from(source)))
        .collect::<HashMap<_, _>>();
    // Keep the same grouping as web_artifact_tree. A missing family on one
    // row must not hide a different row's profile or inflate its count.
    let artifact_sql = "SELECT data_source_id, artifact_type,
            COALESCE(json_extract_string(provenance_json, '$.sourcePath'), source),
            COALESCE(json_extract_string(details_json, '$.attributes.browser_family'), ''),
            COALESCE(json_extract_string(details_json, '$.attributes.profile'), ''),
            COALESCE(json_extract_string(details_json, '$.attributes.profile_name'), ''),
            COALESCE(json_extract_string(details_json, '$.attributes.profile_path'), '')
        FROM artifacts WHERE case_id=? AND (? IS NULL OR data_source_id=?)
            AND COALESCE(is_current,TRUE) AND starts_with(lower(artifact_type),'web.')
        GROUP BY ALL";
    // Probe common profile filenames on the small name column first. Do not
    // evaluate every path predicate over a disk image when a name is enough.
    let names = format!(
        "SELECT data_source_id,name,relative_path FROM files
        WHERE case_id=? AND (? IS NULL OR data_source_id=?) AND kind='file'
        AND {WEB_EVIDENCE_NAME_SQL} LIMIT {}",
        MAX_WEB_EVIDENCE_CANDIDATES + 1
    );
    let paths = format!(
        "SELECT data_source_id,name,relative_path FROM files
        WHERE case_id=? AND (? IS NULL OR data_source_id=?) AND kind='file'
        AND NOT {WEB_EVIDENCE_NAME_SQL} AND {WEB_EVIDENCE_PATH_SQL} LIMIT {}",
        MAX_WEB_EVIDENCE_CANDIDATES + 1
    );
    let mut seen = 0;
    for (enabled, from_files, sql) in [
        (has_files, true, names.as_str()),
        (has_web, false, artifact_sql),
        (has_files, true, paths.as_str()),
    ] {
        if !enabled {
            continue;
        }
        let mut stmt = connection.prepare(sql)?;
        for batch in stmt.stream_arrow(params![case_id, source_id, source_id])? {
            let batch = batch?;
            let columns = batch
                .columns()
                .iter()
                .map(|column| {
                    column
                        .as_any()
                        .downcast_ref::<StringArray>()
                        .ok_or_else(|| {
                            AppError::Internal("unexpected browser index column type".into())
                        })
                })
                .collect::<AppResult<Vec<_>>>()?;
            for i in 0..batch.num_rows() {
                let id = columns[0].value(i);
                let source = contexts.get(id);
                let path = columns[2].value(i);
                if from_files {
                    seen += 1;
                    if seen > MAX_WEB_EVIDENCE_CANDIDATES {
                        return Err(AppError::Unavailable(
                            "web evidence candidate scan exceeded safety cap".into(),
                        ));
                    }
                    if !evidence_categories(columns[1].value(i), path).is_empty()
                        && profile_from_evidence(path, source).is_some()
                    {
                        return Ok(true);
                    }
                } else {
                    let row = WebArtifactAggregate {
                        data_source_id: id.into(),
                        artifact_type: columns[1].value(i).into(),
                        source_path: path.into(),
                        browser_family: columns[3].value(i).into(),
                        profile: columns[4].value(i).into(),
                        profile_name: columns[5].value(i).into(),
                        profile_path: columns[6].value(i).into(),
                        browser: String::new(),
                        browser_name: String::new(),
                        count: 1,
                    };
                    if profile_from_artifact(&row, source).is_some() {
                        return Ok(true);
                    }
                }
            }
        }
    }
    Ok(false)
}

const WEB_CATEGORY_IDS: [&str; 24] = [
    "history",
    "searches",
    "downloads",
    "bookmarks",
    "cookies",
    "logins",
    "favicons",
    "cache",
    "sessions",
    "tabs",
    "storage",
    "autofill",
    "preferences",
    "extensions",
    "addons",
    "permissions",
    "site_settings",
    "top_sites",
    "shortcuts",
    "media_history",
    "service_workers",
    "notifications",
    "network_state",
    "transport_security",
];

// The tree never transfers the full case file catalog into Rust. Exact browser basenames and
// directory-backed store paths are filtered in a single DuckDB scan without per-profile queries.
const WEB_EVIDENCE_NAME_SQL: &str = "(lower(name) IN (\
    'history','places.sqlite','history.db','downloads.plist','bookmarks','bookmarks.bak',\
    'bookmarks.plist','cookies','network cookies','cookies.sqlite','cookies.binarycookies',\
    'login data','logins.json','signons.sqlite','key3.db','key4.db','favicons',\
    'favicons.sqlite','webpageicons.db','cache.db','data_0','data_1','data_2','data_3',\
    'current session','last session','current tabs','last tabs','session','tabs',\
    'sessionstore.js','sessionstore.jsonlz4','recovery.jsonlz4','recovery.baklz4',\
    'previous.jsonlz4','lastsession.plist','recentlyclosedtabs.plist','browserstate.db',\
    'safaritabs.db','cloudtabs.db','webappsstore.sqlite','localstorage.sqlite3',\
    'localstorage.db','web data','formhistory.sqlite','form values','preferences',\
    'secure preferences','local state','prefs.js','user.js','xulstore.json',\
    'com.apple.safari.plist','safaripreferences.plist','extensions.json','extensions.ini',\
    'extensions.sqlite','addons.json','addonstartup.json.lz4','permissions.sqlite',\
    'content-prefs.sqlite','per-site preferences.db','top sites','topsites.plist',\
    'frequentlyvisitedsites.plist','shortcuts','shortcuts-journal','media history',\
    'media engagement','video decode stats','notificationstore.json','platform notifications',\
    'notifications.db','network persistent state','network action predictor','alternateservices.txt',\
    'reporting and nel','trust tokens','transportsecurity','sitesecurityservicestate.txt',\
    'origin bound certs'\
) OR lower(name) LIKE 'upgrade.jsonlz4-%' OR lower(name) LIKE '%.localstorage')";

const WEB_EVIDENCE_PATH_SQL: &str = r#"regexp_matches(lower(relative_path), '/(cache|cache2|code cache|gpucache|network cache|sessions|sessionstore-backups|local storage|localstorage|session storage|indexeddb|storage|databases|webstorage|websitedata|extensions|extension state|extension rules|local extension settings|managed extension settings|sync extension settings|service worker|serviceworkers|platform notifications|notifications|com\.apple\.safari\.savedstate)/|\.(safariextension/info\.plist|appex/contents/info\.plist)$')"#;

#[derive(Debug)]
struct WebArtifactAggregate {
    data_source_id: String,
    artifact_type: String,
    source_path: String,
    browser_family: String,
    browser: String,
    browser_name: String,
    profile: String,
    profile_name: String,
    profile_path: String,
    count: u64,
}

#[derive(Debug, Clone)]
struct WebSourceContext {
    kind: String,
    root_path: String,
}

impl From<&DataSourceRecord> for WebSourceContext {
    fn from(source: &DataSourceRecord) -> Self {
        Self {
            kind: source.kind.clone(),
            root_path: normalize_evidence_path(&source.canonical_path),
        }
    }
}

#[derive(Debug)]
struct WebEvidenceCandidate {
    id: String,
    data_source_id: String,
    name: String,
    path: String,
}

#[derive(Debug, Clone)]
struct SharedProfileEvidence {
    id: String,
    data_source_id: String,
    profile_root: String,
    categories: Vec<&'static str>,
}

fn attach_shared_profile_evidence(
    profiles: &mut BTreeMap<String, WebProfileBuilder>,
    shared_evidence: Vec<SharedProfileEvidence>,
) {
    let mut profiles_by_shared_root = HashMap::<(String, String), Vec<String>>::new();
    for (key, profile) in profiles.iter() {
        if profile.browser_family != "chromium" {
            continue;
        }
        for path in &profile.profile_paths {
            let parent = parent_evidence_path(path).unwrap_or_else(|| ".".into());
            let matches = profiles_by_shared_root
                .entry((profile.data_source_id.clone(), parent.to_ascii_lowercase()))
                .or_default();
            if matches.last() != Some(key) {
                matches.push(key.clone());
            }
        }
    }
    for shared in shared_evidence {
        let root = (
            shared.data_source_id,
            shared.profile_root.to_ascii_lowercase(),
        );
        if let Some(profile_keys) = profiles_by_shared_root.get(&root) {
            for key in profile_keys {
                let profile = profiles.get_mut(key).expect("indexed profile exists");
                profile.evidence_ids.insert(shared.id.clone());
                for category_key in &shared.categories {
                    profile
                        .category(category_key, category_label(category_key))
                        .evidence_ids
                        .insert(shared.id.clone());
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct BrowserProfileIdentity {
    browser_family: String,
    browser_name: String,
    profile_name: String,
    profile_path: String,
    group_path: String,
}

impl BrowserProfileIdentity {
    fn new(
        browser_family: impl Into<String>,
        browser_name: impl Into<String>,
        profile_name: impl Into<String>,
        profile_path: String,
    ) -> Self {
        Self {
            browser_family: browser_family.into(),
            browser_name: browser_name.into(),
            profile_name: profile_name.into(),
            group_path: profile_path.clone(),
            profile_path,
        }
    }

    fn group_key(&self, source_id: &str) -> String {
        let path = self.group_path.to_lowercase();
        if self.browser_family == "firefox" {
            let user = firefox_user_prefix(&path).unwrap_or_else(|| path.clone());
            return format!(
                "{source_id}|firefox|{user}|{}",
                self.profile_name.to_lowercase()
            );
        }
        if self.browser_family == "safari" {
            let user = safari_user_prefix(&path).unwrap_or_else(|| path.clone());
            return format!("{source_id}|safari|{user}");
        }
        format!("{source_id}|{}|{path}", self.browser_family)
    }
}

#[derive(Debug, Default, Clone)]
struct WebCategoryBuilder {
    label: String,
    artifact_type: Option<String>,
    artifact_count: u64,
    evidence_ids: HashSet<String>,
}

#[derive(Debug, Clone)]
struct WebProfileBuilder {
    group_id: String,
    data_source_id: String,
    browser_family: String,
    browser_name: String,
    profile_name: String,
    profile_paths: BTreeSet<String>,
    artifact_count: u64,
    evidence_ids: HashSet<String>,
    categories: BTreeMap<String, WebCategoryBuilder>,
}

impl WebProfileBuilder {
    fn new(data_source_id: &str, identity: &BrowserProfileIdentity) -> Self {
        let mut profile_paths = BTreeSet::new();
        profile_paths.insert(identity.profile_path.clone());
        Self {
            group_id: identity.group_key(data_source_id),
            data_source_id: data_source_id.into(),
            browser_family: identity.browser_family.clone(),
            browser_name: identity.browser_name.clone(),
            profile_name: identity.profile_name.clone(),
            profile_paths,
            artifact_count: 0,
            evidence_ids: HashSet::new(),
            categories: BTreeMap::new(),
        }
    }

    fn merge_identity(&mut self, identity: &BrowserProfileIdentity) {
        self.profile_paths.insert(identity.profile_path.clone());
        if self.browser_name == canonical_browser_name(&self.browser_family)
            && identity.browser_name != self.browser_name
        {
            self.browser_name = identity.browser_name.clone();
        }
    }

    fn category(&mut self, key: &str, label: &str) -> &mut WebCategoryBuilder {
        self.categories
            .entry(key.to_owned())
            .or_insert_with(|| WebCategoryBuilder {
                label: label.to_owned(),
                ..Default::default()
            })
    }

    fn finish(self) -> Option<WebArtifactProfile> {
        if self.categories.is_empty() {
            return None;
        }
        let profile_path = preferred_profile_path(&self.browser_family, &self.profile_paths)?;
        let encoded = URL_SAFE_NO_PAD.encode(&self.group_id);
        let profile_id = format!("web-profile-{encoded}");
        let mut categories = self
            .categories
            .into_iter()
            .filter_map(|(key, category)| {
                let evidence_count = category.evidence_ids.len() as u64;
                if category.artifact_count == 0 && evidence_count == 0 {
                    return None;
                }
                let artifact_type = category
                    .artifact_type
                    .or_else(|| artifact_type_for_category(&key).map(str::to_owned));
                Some((
                    category_order(&key),
                    key.clone(),
                    WebArtifactCategory {
                        id: format!("{profile_id}-{key}"),
                        label: category.label,
                        web_category: key.clone(),
                        artifact_type: artifact_type.clone(),
                        artifact_count: category.artifact_count,
                        evidence_count,
                        view: if artifact_type.is_some() {
                            "artifacts".into()
                        } else {
                            "files".into()
                        },
                    },
                ))
            })
            .collect::<Vec<_>>();
        categories.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
        Some(WebArtifactProfile {
            id: profile_id,
            data_source_id: self.data_source_id,
            browser_family: self.browser_family,
            browser_name: self.browser_name,
            profile_name: self.profile_name,
            profile_path,
            profile_paths: self.profile_paths.into_iter().collect(),
            artifact_count: self.artifact_count,
            evidence_count: self.evidence_ids.len() as u64,
            categories: categories
                .into_iter()
                .map(|(_, _, category)| category)
                .collect(),
        })
    }
}

fn normalize_evidence_path(path: &str) -> String {
    path.replace('\\', "/")
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn detect_browser_profile(path: &str) -> Option<BrowserProfileIdentity> {
    let normalized = normalize_evidence_path(path);
    if normalized.is_empty() {
        return None;
    }
    let components = normalized.split('/').collect::<Vec<_>>();
    let lower = components
        .iter()
        .map(|component| component.to_lowercase())
        .collect::<Vec<_>>();

    if let Some(index) = lower.iter().position(|component| component == "user data")
        && components.get(index + 1).is_some()
    {
        let prior = lower[..index].join("/");
        let browser_name = if prior.contains("microsoft/edge") {
            "Microsoft Edge"
        } else if prior.contains("bravesoftware/brave-browser") {
            "Brave"
        } else if prior.contains("vivaldi") {
            "Vivaldi"
        } else if prior.contains("chromium") {
            "Chromium"
        } else if prior.contains("google/chrome") || prior.ends_with("/chrome") {
            "Google Chrome"
        } else {
            return None;
        };
        return chromium_identity(browser_name, &components, index + 1);
    }

    for (pattern, browser_name) in [
        (
            &["library", "application support", "google", "chrome"][..],
            "Google Chrome",
        ),
        (
            &["library", "application support", "microsoft edge"][..],
            "Microsoft Edge",
        ),
        (
            &[
                "library",
                "application support",
                "bravesoftware",
                "brave-browser",
            ][..],
            "Brave",
        ),
        (
            &["library", "application support", "vivaldi"][..],
            "Vivaldi",
        ),
        (
            &["library", "application support", "chromium"][..],
            "Chromium",
        ),
    ] {
        if let Some(index) = find_component_sequence(&lower, pattern)
            && components.get(index + pattern.len()).is_some()
        {
            return chromium_identity(browser_name, &components, index + pattern.len());
        }
    }

    for (marker, browser_name) in [
        ("google-chrome", "Google Chrome"),
        ("google-chrome-beta", "Google Chrome"),
        ("chromium", "Chromium"),
        ("microsoft-edge", "Microsoft Edge"),
        ("microsoft-edge-dev", "Microsoft Edge"),
        ("vivaldi", "Vivaldi"),
    ] {
        if let Some(config_index) = find_component_sequence(&lower, &[".config", marker])
            && components.get(config_index + 2).is_some()
        {
            return chromium_identity(browser_name, &components, config_index + 2);
        }
    }
    if let Some(config_index) =
        find_component_sequence(&lower, &[".config", "bravesoftware", "brave-browser"])
        && components.get(config_index + 3).is_some()
    {
        return chromium_identity("Brave", &components, config_index + 3);
    }

    if let Some(index) = lower
        .iter()
        .position(|component| component == "opera software")
        && let Some(profile_name) = components.get(index + 1)
    {
        let browser_name = if profile_name.to_lowercase().contains("gx") {
            "Opera GX"
        } else {
            "Opera"
        };
        return chromium_identity(browser_name, &components, index + 1);
    }
    for (marker, browser_name) in [
        ("com.operasoftware.opera", "Opera"),
        ("com.operasoftware.operagx", "Opera GX"),
    ] {
        if let Some(index) = lower.iter().position(|component| component == marker) {
            return Some(BrowserProfileIdentity::new(
                "chromium",
                browser_name,
                "Default",
                components[..=index].join("/"),
            ));
        }
    }
    for (marker, browser_name) in [
        ("opera", "Opera"),
        ("opera-beta", "Opera"),
        ("opera-developer", "Opera"),
    ] {
        if let Some(index) = find_component_sequence(&lower, &[".config", marker]) {
            return Some(BrowserProfileIdentity::new(
                "chromium",
                browser_name,
                "Default",
                components[..=index + 1].join("/"),
            ));
        }
    }

    if let Some(index) = lower.iter().position(|component| component == "profiles")
        && index > 0
        && lower[..index]
            .iter()
            .any(|component| component == "firefox" || component == "mozilla")
        && let Some(profile_name) = components.get(index + 1)
    {
        return Some(BrowserProfileIdentity::new(
            "firefox",
            "Mozilla Firefox",
            *profile_name,
            components[..=index + 1].join("/"),
        ));
    }
    for pattern in [
        &[".mozilla", "firefox"][..],
        &[".cache", "mozilla", "firefox"][..],
    ] {
        if let Some(index) = find_component_sequence(&lower, pattern)
            && let Some(profile_name) = components.get(index + pattern.len())
        {
            return Some(BrowserProfileIdentity::new(
                "firefox",
                "Mozilla Firefox",
                *profile_name,
                components[..=index + pattern.len()].join("/"),
            ));
        }
    }

    for pattern in [
        &["library", "safari"][..],
        &["library", "caches", "com.apple.safari"][..],
        &["library", "cookies"][..],
        &["library", "preferences"][..],
        &[
            "library",
            "saved application state",
            "com.apple.safari.savedstate",
        ][..],
    ] {
        if let Some(index) = find_component_sequence(&lower, pattern) {
            return Some(BrowserProfileIdentity::new(
                "safari",
                "Safari",
                "Default",
                components[..index + pattern.len()].join("/"),
            ));
        }
    }

    None
}

fn chromium_cache_directory(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "graphitedawncache"
            | "shadercache"
            | "grshadercache"
            | "dawncache"
            | "dawngraphitecache"
            | "dawnwebgpucache"
            | "gpucache"
            | "glcache"
            | "cache"
            | "code cache"
            | "cache_data"
            | "media cache"
    )
}

fn chromium_identity(
    browser_name: &str,
    components: &[&str],
    profile_index: usize,
) -> Option<BrowserProfileIdentity> {
    let profile_name = *components.get(profile_index)?;
    // Local State lives at the User Data root and describes many profiles; it is not itself a
    // browser profile. Per-profile info_cache records are attributed in profile_from_artifact.
    if profile_name.eq_ignore_ascii_case("Local State") || chromium_cache_directory(profile_name) {
        return None;
    }
    Some(BrowserProfileIdentity::new(
        "chromium",
        browser_name,
        profile_name,
        components[..=profile_index].join("/"),
    ))
}

fn find_component_sequence(components: &[String], expected: &[&str]) -> Option<usize> {
    components.windows(expected.len()).position(|window| {
        window
            .iter()
            .zip(expected)
            .all(|(actual, expected)| actual == expected)
    })
}

fn profile_from_artifact(
    row: &WebArtifactAggregate,
    source: Option<&WebSourceContext>,
) -> Option<BrowserProfileIdentity> {
    let family = row.browser_family.trim().to_lowercase();
    let profile_directory = row.profile.trim();
    let browser_name = [&row.browser, &row.browser_name]
        .into_iter()
        .find(|value| !value.trim().is_empty())
        .map(|value| value.trim().to_owned())
        .unwrap_or_else(|| canonical_browser_name(&family));

    // Chromium Local State is shared by every profile in a User Data root. Its info_cache
    // records therefore have identical coordinator provenance and must be split by the parser's
    // per-record profile identity before considering the source path itself. Older parser output
    // did not include profile_path, so reconstruct it from the Local State parent and profile key.
    if is_local_state_path(&row.source_path) && !profile_directory.is_empty() {
        if chromium_cache_directory(profile_directory) {
            return None;
        }
        let candidate = if !row.profile_path.trim().is_empty() {
            normalize_evidence_path(&row.profile_path)
        } else if let Some(parent) = parent_evidence_path(&row.source_path) {
            join_evidence_path(&parent, profile_directory)
        } else {
            profile_directory.to_owned()
        };
        if let Some(mut identity) = profile_from_artifact_profile_path(&candidate, source) {
            identity.profile_name = profile_directory.to_owned();
            if identity.browser_name == canonical_browser_name(&identity.browser_family) {
                identity.browser_name = browser_name;
            }
            return Some(identity);
        }
        if family == "chromium" {
            return Some(BrowserProfileIdentity::new(
                family,
                browser_name,
                profile_directory,
                candidate,
            ));
        }
    }

    if let Some(identity) = profile_from_evidence(&row.source_path, source) {
        return Some(identity);
    }
    if !matches!(family.as_str(), "chromium" | "firefox" | "safari") {
        return None;
    }
    let profile_path = parent_evidence_path(&row.source_path).unwrap_or_else(|| ".".into());
    let profile_name = [&row.profile, &row.profile_name]
        .into_iter()
        .find(|value| !value.trim().is_empty())
        .map(|value| value.trim().to_owned())
        .or_else(|| source.and_then(source_profile_name))
        .or_else(|| profile_path.rsplit('/').next().map(str::to_owned))?;
    // Older cache artifacts can supply a synthetic profile even when path detection
    // rejects it. A real profile containing a cache already returned above.
    if family == "chromium"
        && (chromium_cache_directory(&profile_name)
            || profile_path.split('/').any(chromium_cache_directory))
    {
        return None;
    }
    Some(BrowserProfileIdentity::new(
        family,
        browser_name,
        profile_name,
        profile_path,
    ))
}

fn profile_from_artifact_profile_path(
    path: &str,
    source: Option<&WebSourceContext>,
) -> Option<BrowserProfileIdentity> {
    let identity = detect_browser_profile(path).or_else(|| {
        let source = source.filter(|source| source.kind == "directory")?;
        detect_browser_profile(&join_evidence_path(&source.root_path, path))
    })?;
    Some(match source.filter(|source| source.kind == "directory") {
        Some(source) => relativize_profile_identity(identity, &source.root_path),
        None => identity,
    })
}

fn is_local_state_path(path: &str) -> bool {
    normalize_evidence_path(path)
        .rsplit('/')
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case("Local State"))
}

fn chromium_local_state_sibling(profile_path: &str) -> Option<String> {
    let normalized = normalize_evidence_path(profile_path);
    let profile_name = normalized.rsplit('/').next()?;
    let detected_chromium = detect_browser_profile(&normalized)
        .is_some_and(|identity| identity.browser_family == "chromium");
    if !detected_chromium
        && !profile_name.eq_ignore_ascii_case("Default")
        && !profile_name.to_lowercase().starts_with("profile ")
    {
        return None;
    }
    Some(match parent_evidence_path(&normalized) {
        Some(parent) => join_evidence_path(&parent, "Local State"),
        None => "Local State".into(),
    })
}

fn profile_from_evidence(
    relative_path: &str,
    source: Option<&WebSourceContext>,
) -> Option<BrowserProfileIdentity> {
    if let Some(identity) = detect_browser_profile(relative_path) {
        return Some(identity);
    }
    let source = source.filter(|source| source.kind == "directory")?;
    let joined = join_evidence_path(&source.root_path, relative_path);
    let identity = detect_browser_profile(&joined)?;
    Some(relativize_profile_identity(identity, &source.root_path))
}

fn join_evidence_path(root: &str, relative_path: &str) -> String {
    let root = normalize_evidence_path(root);
    let relative = normalize_evidence_path(relative_path);
    if relative.is_empty() {
        root
    } else if root.is_empty() {
        relative
    } else {
        format!("{root}/{relative}")
    }
}

fn relativize_profile_identity(
    mut identity: BrowserProfileIdentity,
    source_root: &str,
) -> BrowserProfileIdentity {
    let profile_path = normalize_evidence_path(&identity.profile_path);
    let source_root = normalize_evidence_path(source_root);
    if profile_path.eq_ignore_ascii_case(&source_root) {
        identity.profile_path = ".".into();
    } else if let Some(relative) = strip_path_prefix_case_insensitive(&profile_path, &source_root) {
        identity.profile_path = relative.to_owned();
    }
    identity
}

fn strip_path_prefix_case_insensitive<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() || path.len() <= prefix.len() {
        return None;
    }
    let (candidate, remainder) = path.split_at(prefix.len());
    if candidate.eq_ignore_ascii_case(prefix) && remainder.starts_with('/') {
        Some(remainder.trim_start_matches('/'))
    } else {
        None
    }
}

fn source_profile_name(source: &WebSourceContext) -> Option<String> {
    source
        .root_path
        .rsplit('/')
        .find(|component| !component.is_empty())
        .map(str::to_owned)
}

fn parent_evidence_path(path: &str) -> Option<String> {
    let normalized = normalize_evidence_path(path);
    let (parent, _) = normalized.rsplit_once('/')?;
    (!parent.is_empty()).then(|| parent.to_owned())
}

fn is_detected_browser_profile(path: &str) -> bool {
    let normalized = normalize_evidence_path(path);
    if normalized.is_empty()
        || !normalized.contains('/')
        || matches!(
            normalized.to_lowercase().as_str(),
            "caches/com.apple.safari" | "saved application state/com.apple.safari.savedstate"
        )
    {
        return true;
    }
    detect_browser_profile(&normalized)
        .map(|identity| {
            equivalent_profile_paths(&identity.profile_path)
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(&normalized))
        })
        .unwrap_or(false)
}

fn equivalent_profile_paths(path: &str) -> Vec<String> {
    let normalized = normalize_evidence_path(path);
    if normalized.is_empty() {
        return vec![".".into()];
    }
    let mut paths = BTreeSet::from([normalized.clone()]);
    for (from, to) in [
        (
            "/appdata/roaming/mozilla/firefox/",
            "/AppData/Local/Mozilla/Firefox/",
        ),
        (
            "/appdata/local/mozilla/firefox/",
            "/AppData/Roaming/Mozilla/Firefox/",
        ),
        ("/roaming/mozilla/firefox/", "/Local/Mozilla/Firefox/"),
        ("/local/mozilla/firefox/", "/Roaming/Mozilla/Firefox/"),
        (
            "/library/application support/firefox/profiles/",
            "/Library/Caches/Firefox/Profiles/",
        ),
        (
            "/library/caches/firefox/profiles/",
            "/Library/Application Support/Firefox/Profiles/",
        ),
        ("/.mozilla/firefox/", "/.cache/mozilla/firefox/"),
        ("/.cache/mozilla/firefox/", "/.mozilla/firefox/"),
    ] {
        if let Some((prefix, suffix)) = split_at_case_insensitive_marker(&normalized, from) {
            paths.insert(normalize_evidence_path(&format!("{prefix}{to}{suffix}")));
        }
    }
    if let Some(user_prefix) = safari_user_prefix(&normalized) {
        for suffix in [
            "Library/Safari",
            "Library/Caches/com.apple.Safari",
            "Library/Cookies",
            "Library/Preferences",
            "Library/Saved Application State/com.apple.Safari.savedState",
        ] {
            paths.insert(join_evidence_path(&user_prefix, suffix));
        }
    } else if matches!(
        normalized.to_lowercase().as_str(),
        "safari"
            | "caches/com.apple.safari"
            | "cookies"
            | "preferences"
            | "saved application state/com.apple.safari.savedstate"
    ) {
        for suffix in [
            "Safari",
            "Caches/com.apple.Safari",
            "Cookies",
            "Preferences",
            "Saved Application State/com.apple.Safari.savedState",
        ] {
            paths.insert(suffix.into());
        }
    }
    paths.into_iter().collect()
}

fn split_at_case_insensitive_marker<'a>(path: &'a str, marker: &str) -> Option<(&'a str, &'a str)> {
    let padded = format!("/{path}");
    let index = padded.to_lowercase().find(marker)?;
    let source_index = index.saturating_sub(1);
    let suffix_index = source_index + marker.len().saturating_sub(1);
    Some((&path[..source_index], &path[suffix_index..]))
}

fn marker_prefix(path: &str, markers: &[&str]) -> Option<String> {
    let padded = format!("/{}", normalize_evidence_path(path).to_lowercase());
    markers.iter().find_map(|marker| {
        padded.find(marker).map(|index| {
            if index == 0 {
                String::new()
            } else {
                padded[1..index].trim_matches('/').to_owned()
            }
        })
    })
}

fn firefox_user_prefix(path: &str) -> Option<String> {
    marker_prefix(
        path,
        &[
            "/appdata/roaming/mozilla/firefox/profiles/",
            "/appdata/local/mozilla/firefox/profiles/",
            "/roaming/mozilla/firefox/profiles/",
            "/local/mozilla/firefox/profiles/",
            "/.mozilla/firefox/",
            "/.cache/mozilla/firefox/",
            "/library/application support/firefox/profiles/",
            "/library/caches/firefox/profiles/",
        ],
    )
}

fn safari_user_prefix(path: &str) -> Option<String> {
    marker_prefix(path, &["/library/"])
}

fn preferred_profile_path(family: &str, paths: &BTreeSet<String>) -> Option<String> {
    if paths.contains(".") {
        return Some(".".into());
    }
    if family == "firefox"
        && let Some(path) = paths.iter().find(|path| {
            let padded = format!("/{}/", path.to_lowercase());
            padded.contains("/appdata/roaming/")
                || padded.contains("/roaming/mozilla/")
                || padded.contains("/library/application support/firefox/")
                || padded.contains("/.mozilla/firefox/")
        })
    {
        return Some(path.clone());
    }
    if family == "safari"
        && let Some(path) = paths.iter().find(|path| {
            let padded = format!("/{}", path.to_lowercase());
            padded.ends_with("/library/safari") || padded == "/safari"
        })
    {
        return Some(path.clone());
    }
    paths.iter().next().cloned()
}

fn canonical_browser_name(family: &str) -> String {
    match family {
        "firefox" => "Mozilla Firefox",
        "safari" => "Safari",
        "chromium" => "Chromium",
        _ => family,
    }
    .into()
}

fn artifact_category(artifact_type: &str) -> (String, String) {
    let category = match artifact_type {
        "web.history" => Some("history"),
        "web.search" => Some("searches"),
        "web.download" => Some("downloads"),
        "web.bookmark" => Some("bookmarks"),
        "web.cookie" => Some("cookies"),
        "web.login" => Some("logins"),
        "web.favicon" => Some("favicons"),
        "web.cache" => Some("cache"),
        "web.session" => Some("sessions"),
        "web.storage" => Some("storage"),
        "web.autofill" => Some("autofill"),
        "web.preference" => Some("preferences"),
        "web.extension" => Some("extensions"),
        "web.addon" => Some("addons"),
        "web.permission" => Some("permissions"),
        "web.site_setting" => Some("site_settings"),
        "web.top_site" => Some("top_sites"),
        "web.shortcut" => Some("shortcuts"),
        "web.media_history" => Some("media_history"),
        "web.service_worker" => Some("service_workers"),
        "web.notification" => Some("notifications"),
        "web.network_state" => Some("network_state"),
        "web.transport_security" => Some("transport_security"),
        "web.tab" => Some("tabs"),
        _ => None,
    };
    match category {
        Some(category) => (category.into(), category_label(category).into()),
        None => {
            let suffix = artifact_type.strip_prefix("web.").unwrap_or(artifact_type);
            // Unknown artifact types must retain an injective category key.
            // Replacing punctuation with '-' merged distinct types (and could
            // collide with a known category such as web.bookmark -> bookmarks),
            // summing their counts while leaving only one exact artifact_type.
            // Use the full UTF-8 type, not a lossy display slug; file-only
            // category names never use the reserved artifact- prefix.
            let key = format!(
                "artifact-{}",
                URL_SAFE_NO_PAD.encode(artifact_type.as_bytes())
            );
            let label = suffix
                .split(['.', '_', '-'])
                .filter(|part| !part.is_empty())
                .map(|part| {
                    let mut chars = part.chars();
                    chars
                        .next()
                        .map(|first| first.to_uppercase().collect::<String>() + chars.as_str())
                        .unwrap_or_default()
                })
                .collect::<Vec<_>>()
                .join(" ");
            (key, label)
        }
    }
}

fn artifact_type_for_category(category: &str) -> Option<&'static str> {
    match category {
        "history" => Some("web.history"),
        "searches" => Some("web.search"),
        "downloads" => Some("web.download"),
        "bookmarks" => Some("web.bookmark"),
        "cookies" => Some("web.cookie"),
        "logins" => Some("web.login"),
        "favicons" => Some("web.favicon"),
        "cache" => Some("web.cache"),
        "sessions" => Some("web.session"),
        "tabs" => Some("web.tab"),
        "storage" => Some("web.storage"),
        "autofill" => Some("web.autofill"),
        "preferences" => Some("web.preference"),
        "extensions" => Some("web.extension"),
        "addons" => Some("web.addon"),
        "permissions" => Some("web.permission"),
        "site_settings" => Some("web.site_setting"),
        "top_sites" => Some("web.top_site"),
        "shortcuts" => Some("web.shortcut"),
        "media_history" => Some("web.media_history"),
        // These categories currently expose source evidence only. If a future
        // parser emits either type, the artifact-derived category above still
        // becomes a parsed view without making raw files masquerade as results.
        "service_workers" | "notifications" => None,
        "network_state" => Some("web.network_state"),
        "transport_security" => Some("web.transport_security"),
        _ => None,
    }
}

fn category_label(category: &str) -> &'static str {
    match category {
        "history" => "History",
        "searches" => "Searches",
        "downloads" => "Downloads",
        "bookmarks" => "Bookmarks",
        "cookies" => "Cookies",
        "logins" => "Logins",
        "favicons" => "Favicons",
        "cache" => "Cache",
        "sessions" => "Sessions",
        "tabs" => "Tabs",
        "storage" => "Storage",
        "autofill" => "Autofill",
        "preferences" => "Preferences",
        "extensions" => "Extensions",
        "addons" => "Add-ons",
        "permissions" => "Permissions",
        "site_settings" => "Site settings",
        "top_sites" => "Top sites",
        "shortcuts" => "Shortcuts",
        "media_history" => "Media history",
        "service_workers" => "Service workers",
        "notifications" => "Notifications",
        "network_state" => "Network state",
        "transport_security" => "Transport security",
        _ => "Web artifacts",
    }
}

fn category_order(category: &str) -> usize {
    WEB_CATEGORY_IDS
        .iter()
        .position(|candidate| *candidate == category)
        .unwrap_or(WEB_CATEGORY_IDS.len())
}

fn evidence_categories(name: &str, path: &str) -> Vec<&'static str> {
    let name = name.to_lowercase();
    let path = format!("/{}/", normalize_evidence_path(path).to_lowercase());
    WEB_CATEGORY_IDS
        .iter()
        .copied()
        .filter(|category| evidence_matches_category(category, &name, &path))
        .collect()
}

fn evidence_matches_category(category: &str, name: &str, path: &str) -> bool {
    match category {
        "history" => matches!(name, "history" | "places.sqlite" | "history.db"),
        // Only Chromium History contains the keyword_search_terms table parsed as web.search.
        // Firefox places.sqlite and Safari History.db are history/download evidence, not searches.
        "searches" => name == "history",
        "downloads" => matches!(
            name,
            "history" | "places.sqlite" | "downloads.plist"
        ),
        "bookmarks" => matches!(
            name,
            "bookmarks" | "bookmarks.bak" | "places.sqlite" | "bookmarks.plist"
        ),
        "cookies" => matches!(
            name,
            "cookies" | "network cookies" | "cookies.sqlite" | "cookies.binarycookies"
        ),
        "logins" => matches!(
            name,
            "login data" | "logins.json" | "signons.sqlite" | "key3.db" | "key4.db"
        ),
        "favicons" => matches!(
            name,
            "favicons" | "favicons.sqlite" | "places.sqlite" | "webpageicons.db"
        ),
        "cache" => {
            matches!(
                name,
                "cache.db" | "data_0" | "data_1" | "data_2" | "data_3"
            ) || [
                "/cache/",
                "/cache2/",
                "/code cache/",
                "/gpucache/",
                "/network cache/",
            ]
            .iter()
            .any(|segment| path.contains(segment))
        }
        "sessions" => {
            matches!(
                name,
                "current session"
                    | "last session"
                    | "session"
                    | "tabs"
                    | "sessionstore.js"
                    | "sessionstore.jsonlz4"
                    | "recovery.jsonlz4"
                    | "recovery.baklz4"
                    | "previous.jsonlz4"
                    | "lastsession.plist"
                    | "recentlyclosedtabs.plist"
                    | "browserstate.db"
                    | "safaritabs.db"
                    | "cloudtabs.db"
            ) || name.starts_with("upgrade.jsonlz4-")
                || path.contains("/sessions/")
                || path.contains("/sessionstore-backups/")
                || path.contains("/com.apple.safari.savedstate/")
        }
        "tabs" => {
            matches!(
                name,
                "current tabs"
                    | "last tabs"
                    | "session"
                    | "tabs"
                    | "sessionstore.js"
                    | "sessionstore.jsonlz4"
                    | "recovery.jsonlz4"
                    | "recovery.baklz4"
                    | "previous.jsonlz4"
                    | "lastsession.plist"
                    | "recentlyclosedtabs.plist"
                    | "browserstate.db"
                    | "safaritabs.db"
                    | "cloudtabs.db"
            ) || name.starts_with("upgrade.jsonlz4-")
                || path.contains("/sessions/")
                || path.contains("/sessionstore-backups/")
                || path.contains("/com.apple.safari.savedstate/")
        }
        "storage" => {
            matches!(
                name,
                "webappsstore.sqlite" | "localstorage.sqlite3" | "localstorage.db"
            ) || name.ends_with(".localstorage")
                || [
                    "/local storage/",
                    "/localstorage/",
                    "/session storage/",
                    "/indexeddb/",
                    "/storage/",
                    "/databases/",
                    "/webstorage/",
                    "/websitedata/",
                ]
                .iter()
                .any(|segment| path.contains(segment))
        }
        "autofill" => matches!(
            name,
            "web data" | "formhistory.sqlite" | "form values"
        ),
        "preferences" => matches!(
            name,
            "preferences"
                | "secure preferences"
                | "prefs.js"
                | "user.js"
                | "xulstore.json"
                | "local state"
                | "com.apple.safari.plist"
                | "safaripreferences.plist"
        ),
        "extensions" => {
            matches!(
                name,
                "extensions.json" | "extensions.ini" | "extensions.sqlite"
            ) || [
                "/extensions/",
                "/extension state/",
                "/extension rules/",
                "/local extension settings/",
                "/managed extension settings/",
                "/sync extension settings/",
                ".safariextension/info.plist/",
                ".appex/contents/info.plist/",
            ]
            .iter()
            .any(|segment| path.contains(segment))
        }
        "addons" => matches!(name, "addons.json" | "addonstartup.json.lz4"),
        "permissions" => matches!(
            name,
            "preferences"
                | "secure preferences"
                | "permissions.sqlite"
                | "content-prefs.sqlite"
                | "per-site preferences.db"
        ),
        "site_settings" => matches!(
            name,
            "preferences"
                | "secure preferences"
                | "permissions.sqlite"
                | "content-prefs.sqlite"
                | "per-site preferences.db"
        ),
        "top_sites" => matches!(
            name,
            "top sites" | "topsites.plist" | "frequentlyvisitedsites.plist"
        ),
        "shortcuts" => matches!(name, "shortcuts" | "shortcuts-journal"),
        "media_history" => matches!(
            name,
            "media history" | "media engagement" | "video decode stats"
        ),
        "service_workers" => path.contains("/service worker/") || path.contains("/serviceworkers/"),
        "notifications" => {
            matches!(
                name,
                "notificationstore.json" | "platform notifications" | "notifications.db"
            ) || path.contains("/platform notifications/")
                || path.contains("/notifications/")
        }
        "network_state" => matches!(
            name,
            "network persistent state"
                | "network action predictor"
                | "alternateservices.txt"
                | "reporting and nel"
                | "trust tokens"
        ),
        "transport_security" => matches!(
            name,
            "transportsecurity" | "sitesecurityservicestate.txt" | "origin bound certs"
        ),
        _ => false,
    }
}

fn web_category_sql(category: &str) -> Option<&'static str> {
    match category {
        "history" => Some("lower(name) IN ('history','places.sqlite','history.db')"),
        "searches" => Some("lower(name) = 'history'"),
        "downloads" => Some("lower(name) IN ('history','places.sqlite','downloads.plist')"),
        "bookmarks" => {
            Some("lower(name) IN ('bookmarks','bookmarks.bak','places.sqlite','bookmarks.plist')")
        }
        "cookies" => Some(
            "lower(name) IN ('cookies','network cookies','cookies.sqlite','cookies.binarycookies')",
        ),
        "logins" => {
            Some("lower(name) IN ('login data','logins.json','signons.sqlite','key3.db','key4.db')")
        }
        "favicons" => {
            Some("lower(name) IN ('favicons','favicons.sqlite','places.sqlite','webpageicons.db')")
        }
        "cache" => Some(
            "(lower(name) IN ('cache.db','data_0','data_1','data_2','data_3') OR lower(relative_path) LIKE '%/cache/%' OR lower(relative_path) LIKE '%/cache2/%' OR lower(relative_path) LIKE '%/code cache/%' OR lower(relative_path) LIKE '%/gpucache/%' OR lower(relative_path) LIKE '%/network cache/%')",
        ),
        "sessions" => Some(
            "(lower(name) IN ('current session','last session','session','tabs','sessionstore.js','sessionstore.jsonlz4','recovery.jsonlz4','recovery.baklz4','previous.jsonlz4','lastsession.plist','recentlyclosedtabs.plist','browserstate.db','safaritabs.db','cloudtabs.db') OR lower(name) LIKE 'upgrade.jsonlz4-%' OR lower(relative_path) LIKE '%/sessions/%' OR lower(relative_path) LIKE '%/sessionstore-backups/%' OR lower(relative_path) LIKE '%/com.apple.safari.savedstate/%')",
        ),
        "tabs" => Some(
            "(lower(name) IN ('current tabs','last tabs','session','tabs','sessionstore.js','sessionstore.jsonlz4','recovery.jsonlz4','recovery.baklz4','previous.jsonlz4','lastsession.plist','recentlyclosedtabs.plist','browserstate.db','safaritabs.db','cloudtabs.db') OR lower(name) LIKE 'upgrade.jsonlz4-%' OR lower(relative_path) LIKE '%/sessions/%' OR lower(relative_path) LIKE '%/sessionstore-backups/%' OR lower(relative_path) LIKE '%/com.apple.safari.savedstate/%')",
        ),
        "storage" => Some(
            "(lower(name) IN ('webappsstore.sqlite','localstorage.sqlite3','localstorage.db') OR lower(name) LIKE '%.localstorage' OR lower(relative_path) LIKE '%/local storage/%' OR lower(relative_path) LIKE '%/localstorage/%' OR lower(relative_path) LIKE '%/session storage/%' OR lower(relative_path) LIKE '%/indexeddb/%' OR lower(relative_path) LIKE '%/storage/%' OR lower(relative_path) LIKE '%/databases/%' OR lower(relative_path) LIKE '%/webstorage/%' OR lower(relative_path) LIKE '%/websitedata/%')",
        ),
        "autofill" => Some("lower(name) IN ('web data','formhistory.sqlite','form values')"),
        "preferences" => Some(
            "lower(name) IN ('preferences','secure preferences','local state','prefs.js','user.js','xulstore.json','com.apple.safari.plist','safaripreferences.plist')",
        ),
        "extensions" => Some(
            "(lower(name) IN ('extensions.json','extensions.ini','extensions.sqlite') OR lower(relative_path) LIKE '%/extensions/%' OR lower(relative_path) LIKE '%/extension state/%' OR lower(relative_path) LIKE '%/extension rules/%' OR lower(relative_path) LIKE '%/local extension settings/%' OR lower(relative_path) LIKE '%/managed extension settings/%' OR lower(relative_path) LIKE '%/sync extension settings/%' OR lower(relative_path) LIKE '%.safariextension/info.plist' OR lower(relative_path) LIKE '%.appex/contents/info.plist')",
        ),
        "addons" => Some("lower(name) IN ('addons.json','addonstartup.json.lz4')"),
        "permissions" => Some(
            "lower(name) IN ('preferences','secure preferences','permissions.sqlite','content-prefs.sqlite','per-site preferences.db')",
        ),
        "site_settings" => Some(
            "lower(name) IN ('preferences','secure preferences','permissions.sqlite','content-prefs.sqlite','per-site preferences.db')",
        ),
        "top_sites" => {
            Some("lower(name) IN ('top sites','topsites.plist','frequentlyvisitedsites.plist')")
        }
        "shortcuts" => Some("lower(name) IN ('shortcuts','shortcuts-journal')"),
        "media_history" => {
            Some("lower(name) IN ('media history','media engagement','video decode stats')")
        }
        "service_workers" => Some(
            "(lower(relative_path) LIKE '%/service worker/%' OR lower(relative_path) LIKE '%/serviceworkers/%')",
        ),
        "notifications" => Some(
            "(lower(name) IN ('notificationstore.json','platform notifications','notifications.db') OR lower(relative_path) LIKE '%/platform notifications/%' OR lower(relative_path) LIKE '%/notifications/%')",
        ),
        "network_state" => Some(
            "lower(name) IN ('network persistent state','network action predictor','alternateservices.txt','reporting and nel','trust tokens')",
        ),
        "transport_security" => Some(
            "lower(name) IN ('transportsecurity','sitesecurityservicestate.txt','origin bound certs')",
        ),
        _ => None,
    }
}

/// Explicit scale-out seam. The lab implementation uses the same domain operations but
/// can apply ClickHouse-specific MergeTree order keys, async inserts and materialized views.
/// It is intentionally not silently selected in local builds.
#[derive(Debug, Clone)]
pub struct ClickHouseAnalyticsStore {
    pub endpoint: String,
    pub database: String,
}

impl ClickHouseAnalyticsStore {
    pub fn new(endpoint: impl Into<String>, database: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            database: database.into(),
        }
    }
    fn unavailable<T>(&self) -> AppResult<T> {
        Err(AppError::Unavailable(format!(
            "ClickHouse adapter for {} is a lab-mode feature; enable it in a server build",
            self.endpoint
        )))
    }
}

impl AnalyticsStore for ClickHouseAnalyticsStore {
    fn navigation_presence(
        &self,
        _: &str,
        _: Option<&str>,
        _: &[DataSourceRecord],
    ) -> AppResult<NavigationPresence> {
        self.unavailable()
    }

    fn check_delete_scope(&self, _: &crate::deletion::DeleteScope) -> AppResult<()> {
        Err(AppError::Unavailable(
            "deletion is not supported by this analytics backend".into(),
        ))
    }
    fn delete_scope(&self, _: &crate::deletion::DeleteScope) -> AppResult<()> {
        Err(AppError::Unavailable(
            "deletion is not supported by this analytics backend".into(),
        ))
    }
    fn engine_name(&self) -> &'static str {
        "clickhouse"
    }
    fn initialize(&self) -> AppResult<()> {
        self.unavailable()
    }
    fn append_file_batch(&self, _: &FileBatch) -> AppResult<BatchCommit> {
        self.unavailable()
    }
    fn append_file_batch_for_job(&self, _: &FileBatch, _: &str) -> AppResult<BatchCommit> {
        self.unavailable()
    }
    fn append_artifact_batch(&self, _: &ArtifactBatch) -> AppResult<BatchCommit> {
        self.unavailable()
    }
    fn promote_artifact_run(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
    ) -> AppResult<BatchCommit> {
        self.unavailable()
    }
    fn reconcile_artifact_runs(&self, _: &[ModuleRunRecord]) -> AppResult<bool> {
        self.unavailable()
    }
    fn current_artifact_count(&self, _: &str, _: &str) -> AppResult<u64> {
        self.unavailable()
    }
    fn current_artifact_counts(&self) -> AppResult<HashMap<(String, String), u64>> {
        self.unavailable()
    }
    fn import_derived_batch(&self, _: &DerivedFileBatch) -> AppResult<BatchCommit> {
        self.unavailable()
    }
    fn portable_analytics_snapshot(&self, _: &str) -> AppResult<PortableAnalyticsSnapshot> {
        self.unavailable()
    }
    fn import_portable_case(&self, _: &PortableImportPlan) -> AppResult<u64> {
        self.unavailable()
    }
    fn rollback_portable_case(&self, _: &str) -> AppResult<()> {
        self.unavailable()
    }
    fn list_files(&self, _: &str, _: &FileQuery) -> AppResult<Page<FileRecord>> {
        self.unavailable()
    }
    fn candidate_file_page(
        &self,
        _: &str,
        _: &str,
        _: Option<(&str, &str)>,
        _: usize,
    ) -> AppResult<(Vec<CandidateFileRecord>, Option<(String, String)>)> {
        self.unavailable()
    }
    fn scan_candidate_files(
        &self,
        _: &str,
        _: &str,
        _: &mut dyn FnMut(CandidateFileRecord) -> AppResult<()>,
    ) -> AppResult<()> {
        self.unavailable()
    }
    fn registry_hive_candidate_page(
        &self,
        _: &str,
        _: Option<&str>,
        _: Option<&str>,
        _: usize,
    ) -> AppResult<(Vec<RegistryHiveCandidate>, Option<String>)> {
        self.unavailable()
    }
    fn list_file_hierarchy(
        &self,
        _: &str,
        _: &str,
        _: Option<&str>,
        _: &FileHierarchyQuery,
    ) -> AppResult<Page<FileRecord>> {
        self.unavailable()
    }
    fn get_file(&self, _: &str, _: &str) -> AppResult<Option<FileRecord>> {
        self.unavailable()
    }
    fn get_file_by_source_path(&self, _: &str, _: &str, _: &str) -> AppResult<Option<FileRecord>> {
        self.unavailable()
    }
    fn artifact_type_counts(&self, _: &str, _: Option<&str>) -> AppResult<Vec<ArtifactTypeCount>> {
        self.unavailable()
    }
    fn detected_file_type_counts(
        &self,
        _: &str,
        _: Option<&str>,
    ) -> AppResult<Vec<DetectedFileTypeCount>> {
        self.unavailable()
    }
    fn email_client_tree(&self, _: &str, _: Option<&str>) -> AppResult<EmailClientsResponse> {
        self.unavailable()
    }
    fn get_artifact(&self, _: &str, _: &str) -> AppResult<Option<ArtifactRecord>> {
        self.unavailable()
    }
    fn reveal_artifact_secret(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
    ) -> AppResult<Option<ArtifactSecretReveal>> {
        self.unavailable()
    }
    fn resolve_analysis_secret_reference(
        &self,
        _: &str,
        _: &str,
        _: &AnalysisSecretReference,
    ) -> AppResult<Option<EphemeralSecret>> {
        self.unavailable()
    }
    fn resolve_same_run_keychain_secret(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &crate::artifact_secrets::SameRunSafeStorageScope,
    ) -> AppResult<Option<EphemeralSecret>> {
        self.unavailable()
    }
    fn list_artifacts(&self, _: &str, _: &ArtifactQuery) -> AppResult<Page<ArtifactRecord>> {
        self.unavailable()
    }
    fn web_artifact_tree(&self, _: &str, _: &[DataSourceRecord]) -> AppResult<WebArtifactTree> {
        self.unavailable()
    }
    fn search_accounts(
        &self,
        _: &str,
        _: &[DataSourceRecord],
        _: &AccountProjectionQuery,
    ) -> AppResult<CursorPage<AccountRecordSummary>> {
        self.unavailable()
    }
    fn get_account(
        &self,
        _: &str,
        _: &[DataSourceRecord],
        _: &str,
        _: Option<&str>,
    ) -> AppResult<Option<AccountDetails>> {
        self.unavailable()
    }
    fn list_account_attributes(
        &self,
        _: &str,
        _: &[DataSourceRecord],
        _: &str,
        _: &AccountChildQuery,
    ) -> AppResult<Option<CursorPage<AccountAttribute>>> {
        self.unavailable()
    }
    fn list_account_associations(
        &self,
        _: &str,
        _: &[DataSourceRecord],
        _: &str,
        _: &AccountAssociationQuery,
    ) -> AppResult<Option<CursorPage<AssociatedObject>>> {
        self.unavailable()
    }
    fn list_account_credentials(
        &self,
        _: &str,
        _: &[DataSourceRecord],
        _: &str,
        _: &AccountCredentialQuery,
    ) -> AppResult<Option<CursorPage<AccountCredentialSummary>>> {
        self.unavailable()
    }
    fn get_account_credential(
        &self,
        _: &str,
        _: &[DataSourceRecord],
        _: &str,
        _: &str,
        _: Option<&str>,
    ) -> AppResult<Option<AccountCredential>> {
        self.unavailable()
    }
    fn source_summary(
        &self,
        _: &str,
        _: &DataSourceRecord,
        _: &[ModuleRunRecord],
        _: u16,
    ) -> AppResult<DataSourceSummarySnapshot> {
        self.unavailable()
    }
    fn outbox_generation(&self) -> AppResult<String> {
        self.unavailable()
    }
    fn outbox_receipt(&self, _: &str, _: u64) -> AppResult<Option<AnalyticsReceipt>> {
        self.unavailable()
    }
    fn outbox_receipts_after(&self, _: &str, _: u64, _: usize) -> AppResult<Vec<AnalyticsReceipt>> {
        self.unavailable()
    }
    fn outbox_latest_receipt(&self, _: &str) -> AppResult<Option<AnalyticsReceipt>> {
        self.unavailable()
    }
    fn watermark(&self) -> u64 {
        0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CursorScope {
    entity: String,
    case_id: String,
    sort_by: String,
    sort_direction: String,
    search: Option<String>,
    data_source_id: Option<String>,
    parent_id: Option<String>,
    artifact_type: Option<String>,
    allocation: Option<String>,
    #[serde(default)]
    derived: Option<bool>,
    kind: Option<String>,
    tag: Option<String>,
    browser_only: bool,
    path_prefix: Option<String>,
    web_category: Option<String>,
    detected_mime_type: Option<String>,
    detected_mime_family: Option<String>,
    profile_path: Option<String>,
    analysis_reason: Option<String>,
}

impl CursorScope {
    fn for_files(case_id: &str, query: &FileQuery) -> Self {
        let sort_by = match query.sort_by.as_deref() {
            Some("path") => "path",
            Some("mimeType") | Some("mime_type") => "mime_type",
            Some("size") => "size",
            Some("recent") => "recent",
            Some("modifiedAt") | Some("modified_at") => "modified_at",
            Some("artifactCount") | Some("artifact_count") => "artifact_count",
            _ => "name",
        };
        Self {
            entity: "files".into(),
            case_id: case_id.into(),
            sort_by: sort_by.into(),
            sort_direction: normalized_direction(query.sort_direction.as_deref()).into(),
            search: query.search.clone(),
            data_source_id: query.data_source_id.clone().or_else(|| {
                query.data_source_ids.as_ref().map(|ids| {
                    let mut sorted = ids.clone();
                    sorted.sort();
                    sorted.dedup();
                    format!("group:{}", sorted.join(","))
                })
            }),
            parent_id: query.parent_id.clone(),
            artifact_type: None,
            allocation: query.allocation.clone(),
            derived: query.derived,
            kind: query.kind.clone(),
            tag: query.tag.clone(),
            browser_only: query.browser_only.unwrap_or(false),
            path_prefix: query.path_prefix.as_deref().map(normalize_evidence_path),
            web_category: query.web_category.clone(),
            detected_mime_type: query.detected_mime_type.clone(),
            detected_mime_family: query.detected_mime_family.clone(),
            profile_path: None,
            analysis_reason: None,
        }
    }

    fn for_file_hierarchy(case_id: &str, source_id: &str, parent_id: Option<&str>) -> Self {
        Self {
            entity: "file_hierarchy".into(),
            case_id: case_id.into(),
            sort_by: "directory_then_name".into(),
            sort_direction: "asc".into(),
            search: None,
            data_source_id: Some(source_id.into()),
            parent_id: parent_id.map(str::to_owned),
            artifact_type: None,
            allocation: None,
            derived: None,
            kind: None,
            tag: None,
            browser_only: false,
            path_prefix: None,
            web_category: None,
            detected_mime_type: None,
            detected_mime_family: None,
            profile_path: None,
            analysis_reason: None,
        }
    }

    fn for_artifacts(case_id: &str, query: &ArtifactQuery) -> Self {
        let sort_by = match query.sort_by.as_deref() {
            Some("type") | Some("artifactType") | Some("artifact_type") => "artifact_type",
            Some("title") => "title",
            Some("domain") => "domain",
            Some("source") => "source",
            _ => "timestamp",
        };
        Self {
            entity: "artifacts".into(),
            case_id: case_id.into(),
            sort_by: sort_by.into(),
            sort_direction: normalized_direction(query.sort_direction.as_deref()).into(),
            search: query.search.clone(),
            data_source_id: query.data_source_id.clone().or_else(|| {
                query.data_source_ids.as_ref().map(|ids| {
                    let mut sorted = ids.clone();
                    sorted.sort();
                    sorted.dedup();
                    format!("group:{}", sorted.join(","))
                })
            }),
            parent_id: None,
            artifact_type: query.artifact_type.clone(),
            allocation: None,
            derived: None,
            kind: None,
            tag: None,
            browser_only: false,
            path_prefix: None,
            web_category: None,
            detected_mime_type: None,
            detected_mime_family: None,
            profile_path: query.profile_path.as_deref().map(normalize_evidence_path),
            analysis_reason: query.analysis_reason.clone(),
        }
    }
}

fn normalized_direction(direction: Option<&str>) -> &'static str {
    if direction == Some("desc") {
        "desc"
    } else {
        "asc"
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct QueryCursor {
    value: String,
    id: String,
    scope: CursorScope,
    page: u64,
}

fn encode_cursor(value: &str, id: &str, scope: &CursorScope, page: u64) -> AppResult<String> {
    Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&QueryCursor {
        value: value.to_owned(),
        id: id.to_owned(),
        scope: scope.clone(),
        page,
    })?))
}

fn decode_cursor(
    encoded: &str,
    expected_scope: &CursorScope,
    expected_page: u64,
) -> AppResult<QueryCursor> {
    let cursor = decode_scoped_cursor(encoded, expected_scope)?;
    if cursor.page != expected_page {
        return Err(AppError::BadRequest(
            "query cursor does not match the requested case, filters, sort, or page".into(),
        ));
    }
    Ok(cursor)
}

fn decode_scoped_cursor(encoded: &str, expected_scope: &CursorScope) -> AppResult<QueryCursor> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| AppError::BadRequest("invalid query cursor".into()))?;
    let cursor: QueryCursor = serde_json::from_slice(&bytes)
        .map_err(|_| AppError::BadRequest("invalid query cursor".into()))?;
    if cursor.scope != *expected_scope {
        return Err(AppError::BadRequest(
            "query cursor does not match the requested case, filters, sort, or page".into(),
        ));
    }
    Ok(cursor)
}

// Queries request one lookahead row. Validate it just like a visible row,
// but keep only the last visible sort key and avoid a second record vector.
fn read_page_rows<T>(
    mut rows: duckdb::Rows<'_>,
    size: u64,
    key_column: usize,
    map: impl Fn(&duckdb::Row<'_>) -> duckdb::Result<T>,
) -> duckdb::Result<(Vec<T>, Option<String>)> {
    let limit = size as usize;
    // Use the executed statement's count only as an allocation hint.
    let count = rows.as_ref().map_or(0, |stmt| stmt.row_count());
    let mut items = Vec::with_capacity(count.min(limit));
    let mut key = None;
    while let Some(row) = rows.next()? {
        let item = map(row)?;
        if items.len() + 1 == limit {
            key = Some(row.get(key_column)?);
        } else if row.get_ref(key_column)?.as_str().is_err() {
            row.get::<_, String>(key_column)?;
        }
        if items.len() == limit {
            return Ok((items, key));
        }
        items.push(item);
    }
    Ok((items, None))
}

// Serde emits UTF-8 JSON. Bind it as VARCHAR, not BLOB; append_row consumes
// the text before the next row reuses this batch-local buffer.
fn artifact_json<'a>(
    value: &serde_json::Value,
    buffer: &'a mut Vec<u8>,
) -> serde_json::Result<duckdb::types::ToSqlOutput<'a>> {
    use duckdb::types::{ToSqlOutput, ValueRef};
    buffer.clear();
    serde_json::to_writer(&mut *buffer, value)?;
    Ok(ToSqlOutput::Borrowed(ValueRef::Text(buffer)))
}

fn file_list_json(values: &[String]) -> serde_json::Result<std::borrow::Cow<'static, str>> {
    if values.is_empty() {
        Ok(std::borrow::Cow::Borrowed("[]"))
    } else {
        serde_json::to_string(values).map(std::borrow::Cow::Owned)
    }
}

fn file_string_list(row: &duckdb::Row<'_>, column: usize) -> duckdb::Result<Vec<String>> {
    // Borrow VARCHAR data for parsing, preserving DuckDB's String conversion
    // and error handling for other values. Most files have two empty arrays.
    let value = row.get_ref(column)?;
    let owned;
    let json = match value.as_str() {
        Ok("[]") => return Ok(Vec::new()),
        Ok(text) => text,
        Err(_) => {
            owned = row.get::<_, String>(column)?;
            &owned
        }
    };
    Ok(serde_json::from_str(json).unwrap_or_default())
}

fn map_file(row: &duckdb::Row<'_>) -> duckdb::Result<FileRecord> {
    let tags = file_string_list(row, 21)?;
    let record = FileRecord {
        id: row.get(0)?,
        case_id: row.get(1)?,
        data_source_id: row.get(2)?,
        parent_id: row.get(3)?,
        name: row.get(4)?,
        path: row.get(5)?,
        extension: row.get(6)?,
        mime_type: row.get(7)?,
        acquisition_mime_type: row.get(8)?,
        detected_mime_type: row.get(9)?,
        detected_mime_confidence: row
            .get::<_, Option<i64>>(10)?
            .map(|value| value.max(0) as u64),
        detected_mime_parser: row.get(11)?,
        detected_mime_version: row.get(12)?,
        size: row
            .get::<_, Option<i64>>(13)?
            .map(|value| value.max(0) as u64),
        modified_at: row.get(14)?,
        created_at: row.get(15)?,
        accessed_at: row.get(16)?,
        hash: row.get(17)?,
        kind: row.get(18)?,
        allocation: row.get(19)?,
        artifact_count: row.get::<_, i64>(20)?.max(0) as u64,
        tags,
        owner: row.get(22)?,
        permissions: row.get(23)?,
        preview_text: row.get(24)?,
        content_path: row.get(25)?,
        derivation_depth: row.get::<_, i64>(26)?.clamp(0, u32::MAX as i64) as u32,
        content_sha256: row.get(27)?,
        ancestry_hashes: file_string_list(row, 28).unwrap_or_default(),
    };
    Ok(record)
}

fn map_candidate_file(row: &duckdb::Row<'_>) -> duckdb::Result<CandidateFileRecord> {
    let ancestry_hashes = file_string_list(row, 8).unwrap_or_default();
    Ok(CandidateFileRecord {
        id: row.get(0)?,
        path: row.get(1)?,
        mime_type: row.get(2)?,
        size: row.get::<_, Option<i64>>(3)?.map(|size| size.max(0) as u64),
        allocation: row.get(4)?,
        content_path: row.get(5)?,
        derivation_depth: row.get::<_, i64>(6)?.clamp(0, u32::MAX as i64) as u32,
        content_sha256: row.get(7)?,
        ancestry_hashes,
    })
}

fn borrow_json_value(row: &duckdb::Row<'_>, column: usize) -> duckdb::Result<serde_json::Value> {
    let value = row.get_ref(column)?;
    let owned;
    let json = match value.as_str() {
        Ok(text) => text,
        Err(_) => {
            owned = row.get::<_, String>(column)?;
            &owned
        }
    };
    Ok(serde_json::from_str(json).unwrap_or_default())
}

fn tokenize_artifact_search(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
            }
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn is_safe_json_attr_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_safe_ascii_substring(val: &str) -> bool {
    !val.is_empty()
        && val
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
}

fn append_artifact_search_predicates(
    search: &str,
    has_artifact_type_filter: bool,
    clauses: &mut Vec<String>,
    values: &mut Vec<DuckValue>,
) {
    let tokens = tokenize_artifact_search(search);
    if tokens.is_empty() {
        return;
    }
    let mut negate_next = false;
    for raw_token in tokens {
        if raw_token.eq_ignore_ascii_case("AND") {
            continue;
        }
        if raw_token.eq_ignore_ascii_case("NOT") {
            negate_next = true;
            continue;
        }
        let (negated, token) = if let Some(rest) = raw_token.strip_prefix('-')
            && !rest.is_empty()
        {
            (true, rest)
        } else {
            let n = std::mem::take(&mut negate_next);
            (n, raw_token.as_str())
        };
        let (expr, mut token_vals) = build_artifact_search_token(token, has_artifact_type_filter);
        if expr.is_empty() {
            continue;
        }
        if negated {
            clauses.push(format!("NOT ({expr})"));
        } else {
            clauses.push(format!("({expr})"));
        }
        values.append(&mut token_vals);
    }
}

fn build_artifact_search_token(
    token: &str,
    has_artifact_type_filter: bool,
) -> (String, Vec<DuckValue>) {
    if let Some((raw_key, raw_val)) = token.split_once(':')
        && !raw_val.is_empty()
    {
        let key = raw_key.to_ascii_lowercase();
        let val = raw_val.trim();
        if !val.is_empty() {
            match key.as_str() {
                "event_id" | "eventid" | "eid" => {
                    let ids: Vec<&str> = val
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !ids.is_empty() {
                        let mut vals = Vec::new();
                        let mut prefilters = Vec::new();
                        let mut exacts = Vec::new();
                        for id in &ids {
                            if is_safe_ascii_substring(id) {
                                prefilters.push("contains(details_json, ?)");
                                vals.push(DuckValue::Text((*id).to_owned()));
                            }
                        }
                        for id in &ids {
                            exacts.push("?");
                            vals.push(DuckValue::Text((*id).to_owned()));
                        }
                        let pre = if prefilters.is_empty() {
                            "contains(details_json, '\"event_id\"')".to_owned()
                        } else {
                            format!(
                                "contains(details_json, '\"event_id\"') AND ({})",
                                prefilters.join(" OR ")
                            )
                        };
                        let sql = format!(
                            "CASE WHEN ({pre}) THEN json_extract_string(details_json, '$.attributes.event_id') IN ({}) ELSE FALSE END",
                            exacts.join(",")
                        );
                        return (sql, vals);
                    }
                }
                "channel" => {
                    return (
                        "CASE WHEN contains(details_json, '\"channel\"') THEN contains(lower(COALESCE(json_extract_string(details_json, '$.attributes.channel'), '')), ?) ELSE FALSE END".into(),
                        vec![DuckValue::Text(val.to_lowercase())],
                    );
                }
                "provider" => {
                    return (
                        "CASE WHEN (contains(details_json, '\"provider\"') OR contains(details_json, '\"provider_name\"')) THEN contains(lower(COALESCE(json_extract_string(details_json, '$.attributes.provider'), json_extract_string(details_json, '$.attributes.provider_name'), '')), ?) ELSE FALSE END".into(),
                        vec![DuckValue::Text(val.to_lowercase())],
                    );
                }
                "computer" | "host" => {
                    return (
                        "CASE WHEN (contains(details_json, '\"computer\"') OR contains(details_json, '\"hostname\"')) THEN contains(lower(COALESCE(json_extract_string(details_json, '$.attributes.computer'), json_extract_string(details_json, '$.attributes.hostname'), '')), ?) ELSE FALSE END".into(),
                        vec![DuckValue::Text(val.to_lowercase())],
                    );
                }
                "level" => {
                    let levels: Vec<&str> = val
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !levels.is_empty() {
                        let placeholders = vec!["?"; levels.len()].join(",");
                        let vals = levels
                            .into_iter()
                            .map(|s| DuckValue::Text(s.to_lowercase()))
                            .collect();
                        return (
                            format!(
                                "CASE WHEN contains(details_json, '\"level\"') THEN lower(COALESCE(json_extract_string(details_json, '$.attributes.level'), '')) IN ({placeholders}) ELSE FALSE END"
                            ),
                            vals,
                        );
                    }
                }
                "user" | "username" => {
                    let lower = val.to_lowercase();
                    return (
                        "CASE WHEN (contains(details_json, '\"username\"') OR contains(details_json, '\"target_user_name\"') OR contains(details_json, '\"subject_user_name\"') OR contains(details_json, '\"user\"')) THEN (\
                            contains(lower(COALESCE(json_extract_string(details_json, '$.attributes.username'), '')), ?) \
                            OR contains(lower(COALESCE(json_extract_string(details_json, '$.attributes.target_user_name'), '')), ?) \
                            OR contains(lower(COALESCE(json_extract_string(details_json, '$.attributes.subject_user_name'), '')), ?) \
                            OR contains(lower(COALESCE(json_extract_string(details_json, '$.attributes.user'), '')), ?)\
                        ) ELSE FALSE END".into(),
                        vec![
                            DuckValue::Text(lower.clone()),
                            DuckValue::Text(lower.clone()),
                            DuckValue::Text(lower.clone()),
                            DuckValue::Text(lower),
                        ],
                    );
                }
                "sid" => {
                    let pre = if is_safe_ascii_substring(val) {
                        "contains(details_json, ?)"
                    } else {
                        "(contains(details_json, '\"sid\"') OR contains(details_json, '\"user_sid\"') OR contains(details_json, '\"target_user_sid\"') OR contains(details_json, '\"system_user_sid\"'))"
                    };
                    let mut vals = Vec::new();
                    if is_safe_ascii_substring(val) {
                        vals.push(DuckValue::Text(val.to_owned()));
                    }
                    let lower = val.to_lowercase();
                    vals.extend([
                        DuckValue::Text(lower.clone()),
                        DuckValue::Text(lower.clone()),
                        DuckValue::Text(lower.clone()),
                        DuckValue::Text(lower.clone()),
                        DuckValue::Text(lower),
                    ]);
                    return (
                        format!(
                            "CASE WHEN {pre} THEN (\
                                lower(COALESCE(json_extract_string(details_json, '$.attributes.sid'), '')) = ? \
                                OR lower(COALESCE(json_extract_string(details_json, '$.attributes.user_sid'), '')) = ? \
                                OR lower(COALESCE(json_extract_string(details_json, '$.attributes.target_user_sid'), '')) = ? \
                                OR lower(COALESCE(json_extract_string(details_json, '$.attributes.subject_user_sid'), '')) = ? \
                                OR lower(COALESCE(json_extract_string(details_json, '$.attributes.system_user_sid'), '')) = ?\
                            ) ELSE FALSE END"
                        ),
                        vals,
                    );
                }
                "source" | "path" => {
                    return (
                        "contains(lower(source), ?)".into(),
                        vec![DuckValue::Text(val.to_lowercase())],
                    );
                }
                "domain" => {
                    return (
                        "contains(lower(COALESCE(domain, '')), ?)".into(),
                        vec![DuckValue::Text(val.to_lowercase())],
                    );
                }
                "type" => {
                    return (
                        "lower(artifact_type) = ?".into(),
                        vec![DuckValue::Text(val.to_lowercase())],
                    );
                }
                "after" => {
                    return (
                        "COALESCE(event_timestamp, '') >= ?".into(),
                        vec![DuckValue::Text(val.to_owned())],
                    );
                }
                "before" => {
                    return (
                        "COALESCE(event_timestamp, '') <= ?".into(),
                        vec![DuckValue::Text(val.to_owned())],
                    );
                }
                _ => {
                    if let Some(attr_key) = raw_key.strip_prefix("attr.")
                        && is_safe_json_attr_key(attr_key)
                        && !crate::artifact_secrets::is_sensitive_field_name(attr_key)
                    {
                        let key_lit = format!("\"{attr_key}\"");
                        let sql = format!(
                            "artifact_type NOT IN ('os.account_credential','os.system_secret') AND CASE WHEN contains(details_json, ?) THEN contains(lower(COALESCE(json_extract_string(details_json, '$.attributes.{attr_key}'), '')), ?) ELSE FALSE END"
                        );
                        return (
                            sql,
                            vec![
                                DuckValue::Text(key_lit),
                                DuckValue::Text(val.to_lowercase()),
                            ],
                        );
                    }
                }
            }
        }
    }

    let needle = DuckValue::Text(token.to_lowercase());
    if has_artifact_type_filter {
        // When narrowed to a specific artifact type (such as os.event_log_record),
        // also match non-secret details_json (e.g. searching "4624" or a command
        // line inside event data) while protecting redacted credential/secret rows.
        (
            "contains(lower(title), ?) OR contains(lower(value), ?) OR contains(lower(COALESCE(domain, '')), ?) OR contains(lower(source), ?) OR (artifact_type NOT IN ('os.account_credential','os.system_secret') AND contains(lower(details_json), ?))".into(),
            vec![
                needle.clone(),
                needle.clone(),
                needle.clone(),
                needle.clone(),
                needle,
            ],
        )
    } else {
        (
            "contains(lower(title), ?) OR contains(lower(value), ?) OR contains(lower(COALESCE(domain, '')), ?)".into(),
            vec![needle.clone(), needle.clone(), needle],
        )
    }
}

fn map_artifact(row: &duckdb::Row<'_>) -> duckdb::Result<ArtifactRecord> {
    let (record, _) = map_artifact_with_redaction_flag(row)?;
    Ok(record)
}

fn map_artifact_with_redaction_flag(
    row: &duckdb::Row<'_>,
) -> duckdb::Result<(ArtifactRecord, bool)> {
    let mut record = map_artifact_unredacted(row)?;
    let redacted = crate::artifact_secrets::redact_artifact_for_generic_read(&mut record);
    Ok((record, redacted))
}

fn map_artifact_unredacted(row: &duckdb::Row<'_>) -> duckdb::Result<ArtifactRecord> {
    let details = borrow_json_value(row, 10)?;
    let provenance = borrow_json_value(row, 13)?;
    let mut record = ArtifactRecord {
        id: row.get(0)?,
        case_id: row.get(1)?,
        data_source_id: row.get(2)?,
        file_id: row.get(3)?,
        artifact_type: row.get(4)?,
        title: row.get(5)?,
        value: row.get(6)?,
        source: row.get(7)?,
        timestamp: row.get(8)?,
        domain: row.get(9)?,
        details,
        parser_id: row.get(11)?,
        parser_version: row.get(12)?,
        provenance,
    };
    stringify_exact_timestamps_for_response(&mut record.details);
    if record.artifact_type == "os.installed_application" {
        canonicalize_installed_application_details(&mut record.details, &record.source);
    }
    Ok(record)
}

fn is_raw_timestamp_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    (bytes.len() >= 4
        && (bytes[..4].eq_ignore_ascii_case(b"raw_")
            || bytes[bytes.len() - 4..].eq_ignore_ascii_case(b"_raw")))
        || bytes
            .windows(5)
            .any(|window| window.eq_ignore_ascii_case(b"_raw_"))
        || key.eq_ignore_ascii_case("rawfiletime")
}

fn stringify_exact_timestamps_for_response(details: &mut serde_json::Value) {
    let Some(attributes) = details
        .get_mut("attributes")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    for (key, value) in attributes.iter_mut() {
        let serde_json::Value::Number(number) = value else {
            continue;
        };
        if is_raw_timestamp_key(key) {
            *value = serde_json::Value::String(number.to_string());
        }
    }
    // Browser records also store raw values inside individual timestamps.
    let Some(timestamps) = attributes
        .get_mut("timestamps")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    for timestamp in timestamps.values_mut() {
        let Some(timestamp) = timestamp.as_object_mut() else {
            continue;
        };
        let Some(raw) = timestamp.get_mut("raw") else {
            continue;
        };
        if let serde_json::Value::Number(number) = raw {
            *raw = serde_json::Value::String(number.to_string());
        }
    }
}

fn canonicalize_installed_application_details(details: &mut serde_json::Value, source: &str) {
    let Some(attributes) = details
        .get_mut("attributes")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    let installation_paths = collect_attribute_paths(
        attributes,
        &[
            "installation_paths",
            "installed_paths",
            "install_paths",
            "installation_path",
            "install_path",
            "bundle_path",
        ],
    );
    let executable_paths =
        collect_attribute_paths(attributes, &["executable_paths", "executable_path"]);
    let mut source_paths = collect_attribute_paths(
        attributes,
        &[
            "source_paths",
            "source_path",
            "evidence_path",
            "receipt_path",
            "formula_source_path",
        ],
    );
    if !source.trim().is_empty() && !source_paths.iter().any(|path| path == source) {
        source_paths.push(source.to_owned());
    }
    source_paths.sort();
    source_paths.dedup();
    if let Some(first) = installation_paths.first().cloned() {
        attributes.insert(
            "installation_paths".into(),
            serde_json::json!(installation_paths),
        );
        attributes
            .entry("installation_path")
            .or_insert_with(|| serde_json::json!(first));
    }
    if let Some(first) = executable_paths.first().cloned() {
        attributes.insert(
            "executable_paths".into(),
            serde_json::json!(executable_paths),
        );
        attributes
            .entry("executable_path")
            .or_insert_with(|| serde_json::json!(first));
    }
    if let Some(first) = source_paths.first().cloned() {
        attributes.insert("source_paths".into(), serde_json::json!(source_paths));
        attributes
            .entry("source_path")
            .or_insert_with(|| serde_json::json!(first));
    }
}

fn collect_attribute_paths(
    attributes: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Vec<String> {
    let mut paths = Vec::new();
    for key in keys {
        match attributes.get(*key) {
            Some(serde_json::Value::String(value)) if !value.trim().is_empty() => {
                paths.push(value.trim().to_owned());
            }
            Some(serde_json::Value::Array(values)) => {
                paths.extend(
                    values
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .map(ToOwned::to_owned),
                );
            }
            _ => {}
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

pub(crate) fn trusted_file_type_projection(row: &ArtifactRecord) -> Option<(&str, i64)> {
    if row.artifact_type != "file.type" || row.parser_id != "org.martyrdom.file.type" {
        return None;
    }
    let attributes = row.details.get("attributes")?.as_object()?;
    let mime_type = attributes.get("mime_type")?.as_str()?;
    let confidence = attributes.get("confidence_score")?.as_i64()?;
    if confidence < 80
        || confidence > 100
        || mime_type == "application/octet-stream"
        || !valid_mime_type(mime_type)
        || row.file_id.is_none()
    {
        return None;
    }
    Some((mime_type, confidence))
}

fn valid_mime_type(value: &str) -> bool {
    value.len() <= 255
        && value.split_once('/').is_some_and(|(major, minor)| {
            !major.is_empty()
                && !minor.is_empty()
                && major.bytes().all(is_mime_token_byte)
                && minor.bytes().all(is_mime_token_byte)
        })
}

fn valid_mime_family(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && value.bytes().all(is_mime_token_byte)
}

fn is_mime_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
        )
}

fn to_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

const OUTBOX_RECEIPT_COLUMNS: &str = "schema_version,analytics_generation,run_id,batch_sequence,checksum,\
    idempotency_key,case_id,data_source_id,job_id,record_kind,row_count,watermark,commit_token,\
    committed_at_ms,summary_json,receipt_digest";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalFile<'a> {
    id: &'a str,
    case_id: &'a str,
    data_source_id: &'a str,
    parent_id: &'a Option<String>,
    name: &'a str,
    path: &'a str,
    extension: &'a str,
    acquisition_mime_type: &'a str,
    size: Option<u64>,
    modified_at: &'a Option<String>,
    created_at: &'a Option<String>,
    accessed_at: &'a Option<String>,
    hash: &'a Option<String>,
    kind: &'a str,
    allocation: &'a str,
    artifact_count: u64,
    tags: &'a [String],
    owner: &'a Option<String>,
    permissions: &'a Option<String>,
    preview_text: &'a Option<String>,
    detected_mime_type: &'a Option<String>,
    detected_mime_confidence: Option<u64>,
    detected_mime_parser: &'a Option<String>,
    detected_mime_version: &'a Option<String>,
    content_path: &'a Option<String>,
    derivation_depth: u32,
    content_sha256: &'a Option<String>,
    ancestry_hashes: &'a [String],
}

// Keep the canonical sequence and field order, without materializing a second
// batch of wide row projections before serializing the receipt payload.
struct CanonicalRows<'a>(&'a FileBatch);

impl Serialize for CanonicalRows<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.rows.iter().map(|row| CanonicalFile {
            id: &row.id,
            case_id: &row.case_id,
            data_source_id: &row.data_source_id,
            parent_id: &row.parent_id,
            name: &row.name,
            path: &row.path,
            extension: &row.extension,
            acquisition_mime_type: &row.acquisition_mime_type,
            size: row.size,
            modified_at: &row.modified_at,
            created_at: &row.created_at,
            accessed_at: &row.accessed_at,
            hash: &row.hash,
            kind: &row.kind,
            allocation: &row.allocation,
            artifact_count: row.artifact_count,
            tags: &row.tags,
            owner: &row.owner,
            permissions: &row.permissions,
            preview_text: &row.preview_text,
            detected_mime_type: &row.detected_mime_type,
            detected_mime_confidence: row.detected_mime_confidence,
            detected_mime_parser: &row.detected_mime_parser,
            detected_mime_version: &row.detected_mime_version,
            content_path: &row.content_path,
            derivation_depth: row.derivation_depth,
            content_sha256: &row.content_sha256,
            ancestry_hashes: &row.ancestry_hashes,
        }))
    }
}

fn canonical_file_batch_payload<'a>(
    batch: &'a FileBatch,
    job_id: &'a str,
) -> (
    &'static str,
    &'a String,
    &'a String,
    &'a str,
    u64,
    CanonicalRows<'a>,
) {
    (
        "file-batch-v1",
        &batch.case_id,
        &batch.source_id,
        job_id,
        batch.batch_sequence,
        CanonicalRows(batch),
    )
}

#[cfg(test)]
fn canonical_file_batch(batch: &FileBatch, job_id: &str) -> AppResult<Vec<u8>> {
    Ok(serde_json::to_vec(&canonical_file_batch_payload(
        batch, job_id,
    ))?)
}

fn load_outbox_receipt(
    connection: &Connection,
    run_id: &str,
    sequence: u64,
) -> AppResult<Option<AnalyticsReceipt>> {
    let receipt = connection
        .query_row(
            &format!(
                "SELECT {OUTBOX_RECEIPT_COLUMNS} FROM ingest_batches WHERE run_id=? AND batch_sequence=?"
            ),
            params![run_id, to_i64(sequence)],
            map_outbox_receipt,
        )
        .optional()?;
    if let Some(receipt) = receipt.as_ref() {
        receipt.validate().map_err(outbox_app_error)?;
    }
    Ok(receipt)
}

fn map_outbox_receipt(row: &duckdb::Row<'_>) -> duckdb::Result<AnalyticsReceipt> {
    let summary_json: String = row.get(14)?;
    Ok(AnalyticsReceipt {
        schema_version: u16::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
        engine: AnalyticsEngine::DuckDb,
        analytics_generation: row.get(1)?,
        id: BatchId {
            run_id: row.get(2)?,
            sequence: u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
            checksum: row.get(4)?,
        },
        idempotency_key: row.get(5)?,
        case_id: row.get(6)?,
        source_id: row.get(7)?,
        job_id: row.get(8)?,
        record_kind: row.get(9)?,
        row_count: u64::try_from(row.get::<_, i64>(10)?).unwrap_or(0),
        analytics_watermark: u64::try_from(row.get::<_, i64>(11)?).unwrap_or(0),
        commit_token: row.get(12)?,
        committed_at_ms: row.get(13)?,
        summary: serde_json::from_str(&summary_json).unwrap_or(serde_json::Value::Null),
        receipt_digest: row.get(15)?,
    })
}

fn ensure_receipt_matches(
    receipt: &AnalyticsReceipt,
    batch: &OutboxAnalyticsBatch,
) -> AppResult<()> {
    receipt.validate().map_err(outbox_app_error)?;
    if receipt.id != batch.id
        || receipt.idempotency_key != batch.id.idempotency_key()
        || receipt.case_id != batch.case_id
        || receipt.source_id != batch.source_id
        || receipt.job_id != batch.job_id
        || receipt.record_kind != batch.record_kind
        || receipt.row_count != batch.row_count
        || receipt.summary != batch.summary
    {
        return Err(AppError::Conflict(format!(
            "run {} sequence {} was already committed with different content or metadata",
            batch.id.run_id, batch.id.sequence
        )));
    }
    Ok(())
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

#[derive(Clone)]
pub struct OutboxAnalyticsAdapter {
    inner: DynAnalyticsStore,
}

impl OutboxAnalyticsAdapter {
    pub fn new(inner: DynAnalyticsStore) -> Self {
        Self { inner }
    }
}

impl OutboxAnalyticsStore for OutboxAnalyticsAdapter {
    fn engine(&self) -> AnalyticsEngine {
        AnalyticsEngine::DuckDb
    }

    fn generation(&self) -> martyrdom_outbox::Result<String> {
        self.inner
            .outbox_generation()
            .map_err(|error| OutboxError::Invalid(error.to_string()))
    }

    fn commit_batch(
        &self,
        batch: &OutboxAnalyticsBatch,
    ) -> martyrdom_outbox::Result<OutboxAnalyticsCommit> {
        let receipt = self
            .inner
            .outbox_receipt(&batch.id.run_id, batch.id.sequence)
            .map_err(|error| OutboxError::Invalid(error.to_string()))?
            .ok_or_else(|| {
                OutboxError::Invalid(
                    "typed file rows must be committed through append_file_batch".into(),
                )
            })?;
        ensure_receipt_matches(&receipt, batch)
            .map_err(|error| OutboxError::Conflict(error.to_string()))?;
        Ok(OutboxAnalyticsCommit {
            receipt,
            duplicate: true,
        })
    }

    fn receipt(
        &self,
        run_id: &str,
        sequence: u64,
    ) -> martyrdom_outbox::Result<Option<AnalyticsReceipt>> {
        self.inner
            .outbox_receipt(run_id, sequence)
            .map_err(|error| OutboxError::Invalid(error.to_string()))
    }

    fn receipts_after(
        &self,
        run_id: &str,
        sequence: u64,
        limit: usize,
    ) -> martyrdom_outbox::Result<Vec<AnalyticsReceipt>> {
        self.inner
            .outbox_receipts_after(run_id, sequence, limit)
            .map_err(|error| OutboxError::Invalid(error.to_string()))
    }

    fn latest_receipt(&self, run_id: &str) -> martyrdom_outbox::Result<Option<AnalyticsReceipt>> {
        self.inner
            .outbox_latest_receipt(run_id)
            .map_err(|error| OutboxError::Invalid(error.to_string()))
    }

    fn current_watermark(&self) -> martyrdom_outbox::Result<u64> {
        Ok(self.inner.watermark())
    }
}

pub type DynAnalyticsStore = Arc<dyn AnalyticsStore>;

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn unknown_web_artifact_categories_never_merge_distinct_exact_types() {
        let types = [
            "web.foo.bar",
            "web.foo_bar",
            "web.bookmark",  // known category: bookmarks
            "web.bookmarks", // unknown type formerly collided with it
            "web.FOO-BAR",
        ];
        let identity = BrowserProfileIdentity::new(
            "chromium",
            "Chromium",
            "Default",
            "User Data/Default".into(),
        );
        let mut profile = WebProfileBuilder::new("source", &identity);
        let mut keys = HashSet::new();
        for (index, artifact_type) in types.into_iter().enumerate() {
            let (key, label) = artifact_category(artifact_type);
            assert!(
                keys.insert(key.clone()),
                "category collision for {artifact_type}"
            );
            let category = profile.category(&key, &label);
            category.artifact_type = Some(artifact_type.into());
            category.artifact_count = index as u64 + 1;
        }
        let projected = profile.finish().expect("profile with observed categories");
        assert_eq!(projected.categories.len(), types.len());
        for artifact_type in types {
            let category = projected
                .categories
                .iter()
                .find(|row| row.artifact_type.as_deref() == Some(artifact_type))
                .expect("each exact artifact type retains its own navigation target");
            assert_eq!(category.view, "artifacts");
        }
    }

    #[test]
    fn deletion_last_mutation_failure_rolls_back_scoped_rows_and_retries() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![file("FILE", "synthetic")],
                batch_sequence: 1,
            })
            .unwrap();
        let before = store.watermark();
        let scope = crate::deletion::DeleteScope::source("case".into(), "source".into());
        // Use a clone of the STORE'S ANCHORED DuckDB instance, not an external
        // Connection::open (which may use a different connection cache).
        // analytics_meta has no dependent view: hide it to fail the final floor
        // insert, after the preceding scoped DELETE statements have executed.
        let fault = store.connect().unwrap();
        fault
            .execute_batch("ALTER TABLE analytics_meta RENAME TO temporarily_unavailable_meta")
            .unwrap();
        assert!(store.delete_scope(&scope).is_err());
        assert_eq!(store.watermark(), before);
        assert!(store.get_file("case", "FILE").unwrap().is_some());
        let batches: i64 = fault
            .query_row(
                "SELECT COUNT(*) FROM ingest_batches WHERE case_id='case'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(batches, 1);
        fault
            .execute_batch("ALTER TABLE temporarily_unavailable_meta RENAME TO analytics_meta")
            .unwrap();
        store.delete_scope(&scope).unwrap();
        assert!(store.get_file("case", "FILE").unwrap().is_none());
        assert!(store.watermark() > before);
    }

    #[test]
    fn observed_types_match_category_and_exact_queries_in_scope() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("types.duckdb"));
        store.initialize().unwrap();
        let mut rows = vec![file("missing", "looks.pdf")];
        for (id, mime) in [
            ("pdf", "application/pdf"),
            ("txt", "text/plain"),
            ("png", "IMAGE/PNG"),
            ("png2", "image/png"),
            ("vid", "video/mp4"),
            ("aud", "audio/mpeg"),
            ("zip", "application/zip"),
            ("misc", "application/x-custom"),
            ("invalid", "bad mime"),
            ("dir", "image/png"),
        ] {
            let mut row = file(id, id);
            row.detected_mime_type = Some(mime.into());
            if id == "dir" {
                row.kind = "directory".into();
            }
            rows.push(row);
        }
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                batch_sequence: 1,
                rows,
            })
            .unwrap();
        let mut extra = file("extra", "extra");
        extra.data_source_id = "second".into();
        extra.detected_mime_type = Some("application/pdf".into());
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "second".into(),
                batch_sequence: 2,
                rows: vec![extra],
            })
            .unwrap();
        let groups = store
            .navigation_presence("case", Some("source"), &[])
            .unwrap()
            .file_types;
        assert_eq!(
            groups
                .iter()
                .map(|g| (g.label, g.count))
                .collect::<Vec<_>>(),
            [
                ("Documents", 2),
                ("Videos", 1),
                ("Images", 2),
                ("Audio", 1),
                ("Archives", 1),
                ("Other", 1)
            ]
        );
        assert_eq!(groups[2].types, [("image/png".to_owned(), 2)]);
        assert_eq!(
            store
                .navigation_presence("case", None, &[])
                .unwrap()
                .file_types[0]
                .count,
            3
        );
        assert!(
            store
                .navigation_presence("other", None, &[])
                .unwrap()
                .file_types
                .is_empty()
        );
        for group in groups {
            let mut query = FileQuery {
                data_source_id: Some("source".into()),
                detected_mime_family: Some(group.filter),
                ..Default::default()
            };
            assert_eq!(store.list_files("case", &query).unwrap().total, group.count);
            query.detected_mime_family = None;
            for (mime, count) in group.types {
                query.detected_mime_type = Some(mime);
                assert_eq!(store.list_files("case", &query).unwrap().total, count);
            }
        }
    }

    #[test]
    fn navigation_presence_matches_scoped_indexes_and_projected_identities() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let presence = |id: Option<&str>| store.navigation_presence("case", id, &[]).unwrap();
        assert_eq!(presence(None), NavigationPresence::default());
        let mut deleted = file("d", "notes.txt");
        deleted.allocation = "deleted".into();
        deleted.tags = vec!["Notable".into(), "Sensitive".into(), "Browser data".into()];
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                batch_sequence: 1,
                rows: vec![deleted, file("h", "SYSTEM"), file("w", "History")],
            })
            .unwrap();
        let add = |batch_sequence, rows| {
            store
                .append_artifact_batch(&ArtifactBatch {
                    case_id: "case".into(),
                    source_id: "source".into(),
                    rows,
                    batch_sequence,
                    module_run_id: None,
                    technique_id: None,
                })
                .unwrap();
        };
        add(
            1,
            vec![
                artifact("a", "os.account", "missing identity"),
                artifact("b", "web.history", "missing profile"),
            ],
        );
        let first = presence(Some("source"));
        assert!(first.files && first.artifacts && first.registry && first.deleted);
        assert!(first.notable && first.sensitive && first.browser_tag);
        assert!(!first.accounts && !first.browser && !first.geo);
        let mut group = artifact("g", "os.account_group", "group");
        group.details = serde_json::json!({"attributes": {"sid": "synthetic"}});
        let mut web = artifact("p", "web.history", "profile");
        web.details = serde_json::json!({"attributes": {"browser_family": "firefox"}});
        add(
            2,
            vec![group, web, artifact("l", "geo.location", "location")],
        );
        let all = presence(None);
        assert!(all.accounts && all.browser && all.geo, "{all:?}");
        // Web Artifacts must actually have the profile that enabled the menu.
        // The older history record has the same path but no browser identity.
        let tree = store.web_artifact_tree("case", &[]).unwrap();
        assert_eq!(tree.profiles.len(), 1);
        assert_eq!(tree.profiles[0].browser_family, "firefox");
        assert_eq!(tree.profiles[0].artifact_count, 1);
        assert_eq!(all, presence(Some("source")));
        assert_eq!(presence(Some("other")), NavigationPresence::default());
        assert_eq!(
            store.navigation_presence("other", None, &[]).unwrap(),
            NavigationPresence::default()
        );
    }

    #[test]
    fn navigation_presence_does_not_advertise_unix_name_collisions() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let add = |source: &str, name: &str, path: &str, detected: bool| {
            let mut row = file(source, name);
            row.path = path.into();
            row.data_source_id = source.into();
            if detected {
                row.detected_mime_type = Some("application/x-windows-registry-hive".into());
                row.detected_mime_confidence = Some(95);
                row.detected_mime_parser = Some("org.martyrdom.file.type".into());
            }
            store
                .append_file_batch(&FileBatch {
                    case_id: "case".into(),
                    source_id: source.into(),
                    batch_sequence: 1,
                    rows: vec![row],
                })
                .unwrap();
        };
        let visible = |scope| {
            store
                .navigation_presence("case", scope, &[])
                .unwrap()
                .registry
        };
        add(
            "unix",
            "default",
            "etc/nginx/sites-available/default",
            false,
        );
        add("other", "system", "/usr/share/example/system", false);
        assert!(!visible(None));
        assert!(
            store
                .registry_hive_candidate_page("case", None, None, 25)
                .unwrap()
                .0
                .is_empty()
        );
        add(
            "windows",
            "DEFAULT",
            "var/mount/Windows/System32/config/DEFAULT",
            false,
        );
        add("signature", "security", "opt/archive/security", true);
        assert!(visible(None));
        assert!(!visible(Some("unix")));
        assert!(visible(Some("windows")));
        assert!(visible(Some("signature")));
    }

    #[test]
    fn registry_filename_hints_match_navigation_before_and_after_backfill() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let names = [
            "BCD-Template",
            "Drivers",
            "ELAM",
            "BBI",
            "UserDiff",
            "ntuser.MAN",
            "Amcache.hve",
            "custom.HVE",
            "custom.hiv",
            "custom.HIVE",
            "custom.regf",
        ];
        let noise = [
            "random.dat",
            "other.man",
            "notntuser.dat",
            "Amcache.hve.LOG1",
            "export.reg",
        ];
        for (source, entries) in [("hives", &names[..]), ("noise", &noise[..])] {
            let rows = entries
                .iter()
                .map(|name| {
                    let mut row = file(name, name);
                    row.data_source_id = source.into();
                    row
                })
                .collect();
            store
                .append_file_batch(&FileBatch {
                    case_id: "case".into(),
                    source_id: source.into(),
                    batch_sequence: 1,
                    rows,
                })
                .unwrap();
        }
        let check = || {
            for (source, expected) in [("hives", &names[..]), ("noise", &[][..])] {
                let rows = store
                    .registry_hive_candidate_page("case", Some(source), None, 50)
                    .unwrap()
                    .0;
                assert_eq!(rows.len(), expected.len());
                assert!(
                    rows.iter()
                        .all(|row| expected.contains(&row.display_name.as_str()))
                );
                assert_eq!(
                    store
                        .navigation_presence("case", Some(source), &[])
                        .unwrap()
                        .registry,
                    !rows.is_empty()
                );
            }
        };
        check();
        store.connect().unwrap().execute_batch(
            "UPDATE analytics_migrations SET name='registry-candidates-v1' WHERE name='registry-candidates-v2'"
        ).unwrap();
        store.initialize().unwrap();
        check();
    }

    #[test]
    fn registry_candidates_are_indexed_scoped_sorted_and_cursor_fenced() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut rows = (0..500)
            .map(|number| file(&format!("unrelated-{number}"), "image.png"))
            .collect::<Vec<_>>();
        rows.extend([file("a", "SYSTEM"), file("b", "system"), file("c", "SAM")]);
        let mut wrong_case = file("wrong-case", "SECURITY");
        wrong_case.case_id = "other-case".into();
        let mut wrong_source = file("wrong-source", "SOFTWARE");
        wrong_source.data_source_id = "other-source".into();
        let mut directory = file("directory", "SYSTEM");
        directory.kind = "directory".into();
        rows.extend([wrong_case, wrong_source, directory]);
        // Ingest batches are source-scoped; split the isolation fixtures.
        let others = rows.split_off(503);
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows,
                batch_sequence: 1,
            })
            .unwrap();
        for (index, row) in others.into_iter().enumerate() {
            store
                .append_file_batch(&FileBatch {
                    case_id: row.case_id.clone(),
                    source_id: row.data_source_id.clone(),
                    rows: vec![row],
                    batch_sequence: (index + 2) as u64,
                })
                .unwrap();
        }
        let (one, cursor) = store
            .registry_hive_candidate_page("case", Some("source"), None, 2)
            .unwrap();
        assert_eq!(
            one.iter()
                .map(|row| row.file_id.as_str())
                .collect::<Vec<_>>(),
            ["c", "a"]
        );
        let token = cursor.expect("two candidates and another page");
        assert!(
            store
                .registry_hive_candidate_page("case", Some("other-source"), Some(&token), 2)
                .is_err()
        );
        assert!(
            store
                .registry_hive_candidate_page("other-case", Some("source"), Some(&token), 2)
                .is_err()
        );
        let (two, end) = store
            .registry_hive_candidate_page("case", Some("source"), Some(&token), 2)
            .unwrap();
        assert_eq!(
            two.iter()
                .map(|row| row.file_id.as_str())
                .collect::<Vec<_>>(),
            ["b"]
        );
        assert!(end.is_none());
        let (all, _) = store
            .registry_hive_candidate_page("case", None, None, 10)
            .unwrap();
        assert_eq!(all.len(), 4);
        // A same-source write invalidates an in-flight cursor, even if the
        // newly indexed name would sort behind the old pagination position.
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![file("later", "NTUSER.DAT")],
                batch_sequence: 10,
            })
            .unwrap();
        assert!(
            store
                .registry_hive_candidate_page("case", Some("source"), Some(&token), 2)
                .is_err()
        );
        assert_eq!(
            store
                .registry_hive_candidate_page("case", Some("source"), None, 100)
                .unwrap()
                .0
                .len(),
            4
        );
        let scope = crate::deletion::DeleteScope::source("case".into(), "source".into());
        store.delete_scope(&scope).unwrap();
        assert!(
            store
                .registry_hive_candidate_page("case", Some("source"), None, 10)
                .unwrap()
                .0
                .is_empty()
        );
    }

    #[test]
    fn registry_candidates_backfill_complete_legacy_rows_and_fail_closed_without_marker() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let connection = store.connect().unwrap();
        connection
            .execute_batch(
                "DELETE FROM analytics_migrations WHERE name='registry-candidates-v2'; \
            DELETE FROM registry_hive_candidates",
            )
            .unwrap();
        connection.execute("INSERT INTO files(id,case_id,data_source_id,name,relative_path,extension,mime_type,kind,allocation,artifact_count,tags_json) \
            VALUES ('legacy','case','source','unknown.dat','Windows/unknown.dat','dat','application/octet-stream','file','allocated',0,'[]')", []).unwrap();
        connection.execute("UPDATE files SET detected_mime_type='application/x-windows-registry-hive', \
            detected_mime_confidence=100, detected_mime_parser='org.martyrdom.file.type' WHERE id='legacy'", []).unwrap();
        assert!(
            store
                .registry_hive_candidate_page("case", Some("source"), None, 10)
                .is_err()
        );
        store.initialize().unwrap();
        let (rows, _) = store
            .registry_hive_candidate_page("case", Some("source"), None, 10)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].file_id, "legacy");
        assert_eq!(rows[0].source_path, "Windows/unknown.dat");
        assert_eq!(rows[0].byte_length, None);
        store.initialize().unwrap();
        assert_eq!(
            store
                .registry_hive_candidate_page("case", Some("source"), None, 10)
                .unwrap()
                .0
                .len(),
            1
        );
    }

    #[test]
    fn registry_candidate_detection_is_trusted_and_reindexed_after_mime_update() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut low = file("low", "unusual.dat");
        low.detected_mime_type = Some("application/x-windows-registry-hive".into());
        low.detected_mime_confidence = Some(30);
        low.detected_mime_parser = Some("org.martyrdom.file.type".into());
        let mut wrong = file("wrong", "another.dat");
        wrong.detected_mime_type = low.detected_mime_type.clone();
        wrong.detected_mime_confidence = Some(100);
        wrong.detected_mime_parser = Some("untrusted".into());
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![low, wrong, file("unknown", "whatever.dat")],
                batch_sequence: 1,
            })
            .unwrap();
        assert!(
            store
                .registry_hive_candidate_page("case", Some("source"), None, 10)
                .unwrap()
                .0
                .is_empty()
        );
        let mut detection = artifact("detection", "file.type", "registry signature");
        detection.file_id = Some("unknown".into());
        detection.parser_id = "org.martyrdom.file.type".into();
        detection.details = serde_json::json!({"attributes": {"mime_type": "application/x-windows-registry-hive", "confidence_score": 100}});
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![detection],
                batch_sequence: 2,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        let (rows, _) = store
            .registry_hive_candidate_page("case", Some("source"), None, 10)
            .unwrap();
        assert_eq!(
            rows.iter()
                .map(|row| row.file_id.as_str())
                .collect::<Vec<_>>(),
            ["unknown"]
        );
    }

    fn file(id: &str, name: &str) -> FileRecord {
        FileRecord {
            id: id.into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            parent_id: None,
            name: name.into(),
            path: name.into(),
            extension: String::new(),
            mime_type: "application/octet-stream".into(),
            acquisition_mime_type: "application/octet-stream".into(),
            detected_mime_type: None,
            detected_mime_confidence: None,
            detected_mime_parser: None,
            detected_mime_version: None,
            size: Some(10),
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
            ancestry_hashes: Vec::new(),
        }
    }

    fn hierarchy_file(
        case_id: &str,
        source_id: &str,
        id: &str,
        parent_id: Option<&str>,
        name: &str,
        kind: &str,
    ) -> FileRecord {
        let mut record = file(id, name);
        record.case_id = case_id.into();
        record.data_source_id = source_id.into();
        record.parent_id = parent_id.map(str::to_owned);
        record.kind = kind.into();
        if kind == "directory" {
            record.mime_type = "inode/directory".into();
            record.acquisition_mime_type = "inode/directory".into();
            record.size = None;
        }
        record
    }

    fn artifact(id: &str, artifact_type: &str, title: &str) -> ArtifactRecord {
        ArtifactRecord {
            id: id.into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            file_id: None,
            artifact_type: artifact_type.into(),
            title: title.into(),
            value: String::new(),
            source: "fixture".into(),
            timestamp: None,
            domain: None,
            details: serde_json::json!({}),
            parser_id: "test".into(),
            parser_version: "1".into(),
            provenance: serde_json::json!({}),
        }
    }

    fn web_file(case_id: &str, source_id: &str, id: &str, path: &str) -> FileRecord {
        let name = path.rsplit('/').next().unwrap_or(path);
        let mut record = file(id, name);
        record.case_id = case_id.into();
        record.data_source_id = source_id.into();
        record.path = path.into();
        record
    }

    fn web_directory(case_id: &str, source_id: &str, id: &str, path: &str) -> FileRecord {
        let mut record = web_file(case_id, source_id, id, path);
        record.kind = "directory".into();
        record.mime_type = "inode/directory".into();
        record.size = None;
        record
    }

    fn source(case_id: &str, source_id: &str, canonical_path: &str) -> DataSourceRecord {
        DataSourceRecord {
            id: source_id.into(),
            case_id: case_id.into(),
            name: source_id.into(),
            path: canonical_path.into(),
            canonical_path: canonical_path.into(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 0,
            artifact_count: 0,
            technique_ids: vec![],
            error: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    fn module_run(id: &str, technique_id: &str, version: &str, status: &str) -> ModuleRunRecord {
        ModuleRunRecord {
            id: id.into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            job_id: format!("job-{id}"),
            technique_id: technique_id.into(),
            technique_version: version.into(),
            status: status.into(),
            processed: 0,
            artifact_count: 0,
            warning_count: 0,
            message: String::new(),
            error: None,
            created_at: format!("2026-01-01T00:00:0{}Z", id.chars().last().unwrap_or('0')),
            started_at: None,
            completed_at: Some(format!(
                "2026-01-01T00:00:0{}Z",
                id.chars().last().unwrap_or('0')
            )),
            elapsed_ms: 0,
        }
    }

    fn run_artifact(id: &str, technique_id: &str, version: &str, title: &str) -> ArtifactRecord {
        let mut record = artifact(id, "web.history", title);
        record.parser_id = technique_id.into();
        record.parser_version = version.into();
        record.provenance = serde_json::json!({"moduleRunId": id.split('-').next().unwrap_or(id), "techniqueId": technique_id});
        record
    }

    fn web_artifact(
        case_id: &str,
        source_id: &str,
        id: &str,
        artifact_type: &str,
        source: &str,
    ) -> ArtifactRecord {
        let mut record = artifact(id, artifact_type, id);
        record.case_id = case_id.into();
        record.data_source_id = source_id.into();
        record.source = source.into();
        record.details = serde_json::json!({
            "attributes": {
                "source_path": source,
            }
        });
        record.provenance = serde_json::json!({ "sourcePath": source });
        record
    }

    #[test]
    fn derived_import_is_transactional_idempotent_and_visible_as_a_child() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let parent = file("parent", "archive.zip");
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![parent],
                batch_sequence: 1,
            })
            .unwrap();
        let backing = temp.path().join("child.txt");
        std::fs::write(&backing, b"child").unwrap();
        let mut child = file("derived-child", "child.txt");
        child.parent_id = Some("parent".into());
        child.path = "$Derived/derived-child/child.txt".into();
        child.allocation = "derived".into();
        child.size = Some(5);
        child.content_path = Some(backing.display().to_string());
        child.derivation_depth = 1;
        child.content_sha256 =
            Some("ddc9e669194254cef019a29d3619a2c16592e55a837ed9c089eeaa6a338ceafc".into());
        let relationship = crate::models::DerivedRelationshipRecord {
            id: "relationship-1".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            parent_file_id: "parent".into(),
            child_file_id: "derived-child".into(),
            relationship: "archive_member".into(),
            original_name: "child.txt".into(),
            relative_path: "child.txt".into(),
            parser_id: "org.martyrdom.embedded.extraction".into(),
            parser_version: "0.1.0".into(),
            module_run_id: "run".into(),
            worker_run_id: "worker".into(),
            input_id: "input".into(),
            source_offset: None,
            source_length: None,
            metadata: serde_json::json!({"container":"archive.zip"}),
        };
        let batch = DerivedFileBatch {
            case_id: "case".into(),
            source_id: "source".into(),
            files: vec![child],
            relationships: vec![relationship],
        };
        let first = store.import_derived_batch(&batch).unwrap();
        assert_eq!(first.rows, 1);
        let second = store.import_derived_batch(&batch).unwrap();
        assert!(second.duplicate);
        let visible = store.get_file("case", "derived-child").unwrap().unwrap();
        assert_eq!(visible.parent_id.as_deref(), Some("parent"));
        assert_eq!(visible.allocation, "derived");
        assert_eq!(visible.derivation_depth, 1);
        assert_eq!(visible.content_path.as_deref(), backing.to_str());
        let connection = store.connect().unwrap();
        let relationships: i64 = connection
            .query_row("SELECT COUNT(*) FROM derived_relationships", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(relationships, 1);
    }

    #[test]
    fn derived_import_duplicate_lookup_spans_chunks_and_rejects_partial_retries() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut batch = DerivedFileBatch {
            case_id: "case".into(),
            source_id: "source".into(),
            files: Vec::new(),
            relationships: Vec::new(),
        };
        for index in 0..260 {
            let id = format!("child-{index}");
            let mut child = file(&id, &format!("child-{index}.txt"));
            child.allocation = "derived".into();
            batch.files.push(child);
            batch
                .relationships
                .push(crate::models::DerivedRelationshipRecord {
                    id: format!("relationship-{index}"),
                    case_id: "case".into(),
                    data_source_id: "source".into(),
                    parent_file_id: "parent".into(),
                    child_file_id: id,
                    relationship: "archive_member".into(),
                    original_name: format!("child-{index}.txt"),
                    relative_path: format!("child-{index}.txt"),
                    parser_id: "parser".into(),
                    parser_version: "1".into(),
                    module_run_id: "run".into(),
                    worker_run_id: "worker".into(),
                    input_id: "input".into(),
                    source_offset: None,
                    source_length: None,
                    metadata: serde_json::json!({}),
                });
        }
        assert_eq!(store.import_derived_batch(&batch).unwrap().rows, 260);
        assert!(store.import_derived_batch(&batch).unwrap().duplicate);
        batch.relationships[259].id = "missing-relationship".into();
        assert!(matches!(
            store.import_derived_batch(&batch),
            Err(AppError::Conflict(_))
        ));
        let connection = store.connect().unwrap();
        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM derived_relationships", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 260);
    }

    #[test]
    fn high_confidence_file_type_projection_preserves_acquisition_mime() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut evidence = file("file-1", "disguised.txt");
        evidence.mime_type = "text/plain".into();
        evidence.acquisition_mime_type = "text/plain".into();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![evidence],
                batch_sequence: 1,
            })
            .unwrap();
        let mut detection = artifact("artifact-1", "file.type", "PDF document");
        detection.file_id = Some("file-1".into());
        detection.parser_id = "org.martyrdom.file.type".into();
        detection.parser_version = "0.1.0".into();
        detection.details = serde_json::json!({
            "attributes": {
                "mime_type":"application/pdf",
                "confidence":"certain",
                "confidence_score":99
            }
        });
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![detection],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();

        assert_eq!(
            store.get_file("case", "file-1").unwrap().unwrap().mime_type,
            "application/pdf"
        );
        let connection = store.connect().unwrap();
        let (acquisition, detected): (String, Option<String>) = connection
            .query_row(
                "SELECT mime_type,detected_mime_type FROM files WHERE id='file-1'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(acquisition, "text/plain");
        assert_eq!(detected.as_deref(), Some("application/pdf"));
    }

    #[test]
    fn legacy_artifact_identity_backfill_is_atomic_and_one_time() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut record = artifact("legacy-artifact", "web.history", "Legacy");
        record.provenance = serde_json::json!({
            "moduleRunId": "old-run", "techniqueId": "org.martyrdom.browser.firefox"
        });
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![record],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        {
            let connection = store.connect().unwrap();
            connection
                .execute(
                    "DELETE FROM analytics_migrations WHERE name='artifact-run-identity-v1'",
                    [],
                )
                .unwrap();
            connection.execute("UPDATE artifacts SET module_run_id=NULL,technique_id=NULL WHERE id='legacy-artifact'", []).unwrap();
        }
        store.initialize().unwrap();
        store.initialize().unwrap();
        let connection = store.connect().unwrap();
        let (module, technique, markers): (Option<String>, String, i64) = connection
            .query_row(
                "SELECT module_run_id,technique_id,
                    (SELECT COUNT(*) FROM analytics_migrations WHERE name='artifact-run-identity-v1')
                 FROM artifacts WHERE id='legacy-artifact'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(module.as_deref(), Some("old-run"));
        assert_eq!(technique, "org.martyrdom.browser.firefox");
        assert_eq!(markers, 1);
    }

    #[test]
    fn batched_file_type_projection_keeps_confidence_and_input_order() {
        for count in [4, 31, 32, 63, 64] {
            check_file_type_projection(count);
        }
    }

    fn check_file_type_projection(count: usize) {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![file("file-1", "one.bin"), file("file-2", "two.bin")],
                batch_sequence: 1,
            })
            .unwrap();
        let mut detections: Vec<_> = [
            ("first", "file-1", "image/png", 90),
            ("weaker", "file-1", "text/plain", 80),
            ("equal", "file-1", "application/pdf", 90),
            ("other", "file-2", "image/jpeg", 95),
        ]
        .into_iter()
        .map(|(id, file_id, mime, confidence)| {
            let mut row = artifact(id, "file.type", mime);
            row.file_id = Some(file_id.into());
            row.parser_id = "org.martyrdom.file.type".into();
            row.parser_version = "0.1.0".into();
            row.details = serde_json::json!({
                "attributes": { "mime_type": mime, "confidence_score": confidence }
            });
            row
        })
        .collect();
        while detections.len() < count {
            let mut weaker = detections[1].clone();
            weaker.id = format!("weak-{}", detections.len());
            detections.push(weaker);
        }
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: detections,
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        assert_eq!(
            store.get_file("case", "file-1").unwrap().unwrap().mime_type,
            "application/pdf"
        );
        assert_eq!(
            store.get_file("case", "file-2").unwrap().unwrap().mime_type,
            "image/jpeg"
        );
        let (candidates, next) = store
            .candidate_file_page("case", "source", None, 500)
            .unwrap();
        assert!(next.is_none());
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].mime_type, "application/pdf");
        assert_eq!(candidates[1].mime_type, "image/jpeg");
    }

    #[test]
    fn large_file_type_batch_preserves_confidence_and_last_equal_detection() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let files = (0..80)
            .map(|index| file(&format!("file-{index}"), &format!("{index:03}.bin")))
            .collect();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: files,
                batch_sequence: 1,
            })
            .unwrap();
        let detection = |id: &str, file_id: &str, mime: &str, confidence| {
            let mut row = artifact(id, "file.type", mime);
            row.file_id = Some(file_id.into());
            row.parser_id = "org.martyrdom.file.type".into();
            row.parser_version = id.into();
            row.details = serde_json::json!({
                "attributes": { "mime_type": mime, "confidence_score": confidence }
            });
            row
        };
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![detection("already-stronger", "file-0", "image/jpeg", 99)],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        let mut rows = (0..80)
            .map(|index| {
                detection(
                    &format!("bulk-{index}"),
                    &format!("file-{index}"),
                    "image/png",
                    90,
                )
            })
            .collect::<Vec<_>>();
        rows.extend([
            detection("lower-than-existing", "file-0", "text/plain", 95),
            detection("weaker", "file-1", "text/plain", 80),
            detection("equal", "file-1", "application/pdf", 90),
        ]);
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows,
                batch_sequence: 2,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        assert_eq!(
            store.get_file("case", "file-0").unwrap().unwrap().mime_type,
            "image/jpeg"
        );
        assert_eq!(
            store.get_file("case", "file-1").unwrap().unwrap().mime_type,
            "application/pdf"
        );
        assert_eq!(
            store.get_file("case", "file-2").unwrap().unwrap().mime_type,
            "image/png"
        );
        let connection = store.connect().unwrap();
        let version: String = connection
            .query_row(
                "SELECT detected_mime_version FROM files WHERE id='file-1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(version, "equal");
        drop(connection);

        // Each bulk update has 64 detections but just one distinct file.
        // The shared staging table must refresh that key once, then disappear.
        for (sequence, mime, expected) in [
            (3, "application/vnd.microsoft.registry", 1),
            (4, "image/png", 0),
        ] {
            let rows = (0..64)
                .map(|i| detection(&format!("repeat-{sequence}-{i}"), "file-2", mime, 100))
                .collect();
            store
                .append_artifact_batch(&ArtifactBatch {
                    case_id: "case".into(),
                    source_id: "source".into(),
                    rows,
                    batch_sequence: sequence,
                    module_run_id: None,
                    technique_id: None,
                })
                .unwrap();
            let count: i64 = store
                .connect()
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM registry_hive_candidates WHERE file_id='file-2'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, expected);
        }
    }

    #[test]
    fn candidate_page_cap_keeps_tied_unicode_names_across_the_boundary() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: (0..5001)
                    .rev()
                    .map(|i| file(&format!("{i:04}"), if i % 2 == 0 { "山A" } else { "山a" }))
                    .collect(),
                batch_sequence: 1,
            })
            .unwrap();
        let (page, cursor) = store
            .candidate_file_page("case", "source", None, usize::MAX)
            .unwrap();
        assert_eq!(page.len(), 5000);
        assert!(
            page.iter()
                .enumerate()
                .all(|(i, row)| row.id == format!("{i:04}"))
        );
        let (name, id) = cursor.unwrap();
        assert_eq!((name.as_str(), id.as_str()), ("山a", "4999"));
        let (tail, end) = store
            .candidate_file_page("case", "source", Some((&name, &id)), 5000)
            .unwrap();
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].id, "5000");
        assert!(end.is_none());
    }

    #[test]
    fn candidate_pages_preserve_public_name_order_across_filtered_rows() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut deleted = file("01", "Same");
        deleted.allocation = "deleted".into();
        let mut missing_size = file("02", "same");
        missing_size.size = None;
        let mut derived = file("03", "same");
        derived.allocation = "derived".into();
        derived.derivation_depth = 1;
        derived.content_sha256 = Some("abc".into());
        derived.ancestry_hashes = vec!["parent".into()];
        let mut directory = file("04", "same");
        directory.kind = "directory".into();
        let last = file("05", "zebra");
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![last, directory, derived, missing_size, deleted],
                batch_sequence: 1,
            })
            .unwrap();
        let (minimum, next) = store
            .candidate_file_page("case", "source", None, 0)
            .unwrap();
        assert_eq!(minimum.len(), 1);
        assert_eq!(next, Some(("same".into(), "01".into())));
        let (all, end) = store
            .candidate_file_page("case", "source", None, usize::MAX)
            .unwrap();
        assert_eq!(
            all.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(),
            ["01", "02", "03", "05"]
        );
        assert!(end.is_none());
        let (first, next) = store
            .candidate_file_page("case", "source", None, 2)
            .unwrap();
        assert_eq!(first.len(), 2);
        assert_eq!(next, Some(("same".into(), "02".into())));
        let (last, end) = store
            .candidate_file_page("case", "source", Some(("same", "02")), 2)
            .unwrap();
        assert_eq!(
            last.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(),
            ["03", "05"]
        );
        assert!(end.is_none());
        let mut cursor: Option<(String, String)> = None;
        let mut selected = Vec::new();
        let mut raw_ids = Vec::new();
        loop {
            let (page, next) = store
                .candidate_file_page(
                    "case",
                    "source",
                    cursor
                        .as_ref()
                        .map(|(name, id)| (name.as_str(), id.as_str())),
                    1,
                )
                .unwrap();
            assert_eq!(page.len(), 1);
            for file in page {
                raw_ids.push(file.id.clone());
                if matches!(file.allocation.as_str(), "allocated" | "derived")
                    && file.size.is_some()
                {
                    selected.push(file);
                }
            }
            let Some(next) = next else { break };
            cursor = Some(next);
        }
        assert_eq!(raw_ids, ["01", "02", "03", "05"]);
        assert_eq!(
            selected
                .iter()
                .map(|file| file.id.as_str())
                .collect::<Vec<_>>(),
            ["03", "05"]
        );
        assert_eq!(selected[0].derivation_depth, 1);
        assert_eq!(selected[0].content_sha256.as_deref(), Some("abc"));
        assert_eq!(selected[0].ancestry_hashes, ["parent"]);
        let public = store
            .list_files(
                "case",
                &FileQuery {
                    data_source_id: Some("source".into()),
                    kind: Some("file".into()),
                    limit: Some(5),
                    sort_by: Some("name".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            raw_ids,
            public
                .items
                .iter()
                .map(|file| file.id.as_str())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn file_metadata_survives_batch_replay() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut tagged = file("a", "sample");
        tagged.tags = vec!["quoted\"".into(), "雪".into()];
        tagged.ancestry_hashes = vec!["parent".into()];
        let mut batch = FileBatch {
            case_id: "case".into(),
            source_id: "source".into(),
            batch_sequence: 1,
            rows: vec![tagged, file("b", "empty")],
        };
        let first = store.append_file_batch(&batch).unwrap();
        assert!(!first.duplicate);
        let replay = store.append_file_batch(&batch).unwrap();
        assert!(replay.duplicate);
        assert_eq!(first.watermark, replay.watermark);
        batch.rows[1].tags.push("different".into());
        assert!(store.append_file_batch(&batch).is_err());
        batch.rows[1].tags.clear();
        for expected in batch.rows {
            let actual = store.get_file("case", &expected.id).unwrap().unwrap();
            assert_eq!(actual.tags, expected.tags);
            assert_eq!(actual.ancestry_hashes, expected.ancestry_hashes);
        }
    }

    #[test]
    fn file_list_json_matches_serde() {
        for values in [
            vec![],
            vec![String::new()],
            vec!["雪\n\"".into(), "\\".into(), "雪\n\"".into()],
        ] {
            let encoded = file_list_json(&values).unwrap();
            assert_eq!(encoded, serde_json::to_string(&values).unwrap());
            assert_eq!(
                matches!(encoded, std::borrow::Cow::Borrowed(_)),
                values.is_empty()
            );
        }
    }

    #[test]
    fn file_string_lists_match_owned_decoding() {
        let db = Connection::open_in_memory().unwrap();
        for text in ["[]", "[ ]", r#"["λ","a\nb","λ"]"#, "[1]", "null", "bad"] {
            let actual = db
                .query_row("SELECT ?", params![text], |row| file_string_list(row, 0))
                .unwrap();
            assert_eq!(
                actual,
                serde_json::from_str::<Vec<String>>(text).unwrap_or_default()
            );
        }
        assert!(
            db.query_row("SELECT NULL::VARCHAR", [], |row| file_string_list(row, 0))
                .is_err()
        );
    }

    #[test]
    fn page_keys_require_lookahead_and_validate_every_row() {
        let db = duckdb::Connection::open_in_memory().unwrap();
        let read = |count: i64, invalid: i64| {
            let mut stmt = db.prepare(
                "SELECT i, CASE WHEN i = ? THEN NULL ELSE 'λ' || i END FROM range(?) t(i) ORDER BY i",
            )?;
            let rows = stmt.query([invalid, count])?;
            read_page_rows(rows, 2, 1, |row| row.get::<_, i64>(0))
        };
        assert_eq!(read(0, -1).unwrap(), (vec![], None));
        assert_eq!(read(1, -1).unwrap(), (vec![0], None));
        assert_eq!(read(2, -1).unwrap(), (vec![0, 1], None));
        assert_eq!(read(3, -1).unwrap(), (vec![0, 1], Some("λ1".into())));
        for invalid in 0..3 {
            assert!(read(3, invalid).is_err());
        }
    }

    #[test]
    fn numeric_cursor_survives_large_result_threshold() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("threshold.duckdb"));
        store.initialize().unwrap();
        let db = store.connect().unwrap();
        db.execute_batch(
            "INSERT INTO files (id,case_id,data_source_id,name,relative_path,extension,
            mime_type,size,kind,allocation,artifact_count,tags_json)
            SELECT i::VARCHAR,'case','source','file','dir/file'||i,'txt','text/plain',
                NULL,'file','allocated',2,'[]' FROM range(49999) t(i)",
        )
        .unwrap();
        for (sort, direction, n) in [("size", "asc", -1i64), ("artifact_count", "desc", 2)] {
            let mut query = FileQuery {
                sort_by: Some(sort.into()),
                sort_direction: Some(direction.into()),
                limit: Some(10),
                ..Default::default()
            };
            let first = store.list_files("case", &query).unwrap();
            assert_eq!(first.total, 49999);
            query.cursor = first.next_cursor;
            query.page = Some(2);
            let expected = store.list_files("case", &query).unwrap();
            let id = if n < 0 { "z" } else { "!" };
            db.execute(
                "INSERT INTO files SELECT * REPLACE (? AS id) FROM files LIMIT 1",
                [id],
            )
            .unwrap();
            let actual = store.list_files("case", &query).unwrap();
            assert_eq!(actual.total, 50000);
            assert_eq!(actual.next_cursor, expected.next_cursor);
            assert!(
                actual
                    .items
                    .iter()
                    .map(|r| &r.id)
                    .eq(expected.items.iter().map(|r| &r.id))
            );
            query.cursor = actual.next_cursor;
            query.page = Some(3);
            let third = store.list_files("case", &query).unwrap();
            db.execute("DELETE FROM files WHERE id=?", [id]).unwrap();
            assert_eq!(
                third.next_cursor,
                store.list_files("case", &query).unwrap().next_cursor
            );
        }
    }

    #[test]
    fn numeric_file_pages_keep_padded_keys_and_tie_order() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("numbers.duckdb"));
        store.initialize().unwrap();
        let values = [-1i64, -1, -10, i64::MIN, 0, 2, 2, 10, i64::MAX];
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                batch_sequence: 1,
                rows: (0..values.len())
                    .map(|i| file(&i.to_string(), "item"))
                    .collect(),
            })
            .unwrap();
        let db = store.connect().unwrap();
        for (i, value) in values.iter().enumerate() {
            db.execute(
                "UPDATE files SET size=?, artifact_count=? WHERE id=?",
                params![(i != 0).then_some(*value), value, i.to_string()],
            )
            .unwrap();
        }
        drop(db);
        for sort in ["size", "artifactCount"] {
            for direction in ["asc", "desc"] {
                let mut expected: Vec<_> = values
                    .iter()
                    .enumerate()
                    .map(|(i, n)| (format!("{n:020}"), i.to_string()))
                    .collect();
                expected.sort();
                if direction == "desc" {
                    expected.reverse();
                }
                let mut query = FileQuery {
                    sort_by: Some(sort.into()),
                    sort_direction: Some(direction.into()),
                    limit: Some(3),
                    ..Default::default()
                };
                for (i, chunk) in expected.chunks(3).enumerate() {
                    query.page = Some(i as u64 + 1);
                    let page = store.list_files("case", &query).unwrap();
                    assert_eq!(page.total, 9);
                    assert!(
                        page.items
                            .iter()
                            .map(|r| &r.id)
                            .eq(chunk.iter().map(|r| &r.1))
                    );
                    if i < 2 {
                        let scope = CursorScope::for_files("case", &query);
                        let cursor = decode_cursor(
                            page.next_cursor.as_deref().unwrap(),
                            &scope,
                            i as u64 + 2,
                        )
                        .unwrap();
                        assert_eq!((cursor.value, cursor.id), chunk[2]);
                    } else {
                        assert!(page.next_cursor.is_none());
                    }
                    query.cursor = page.next_cursor;
                }
            }
        }
    }

    #[test]
    fn appends_and_cursor_pages_files() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![file("01", "alpha"), file("02", "beta")],
                batch_sequence: 1,
            })
            .unwrap();
        for (limit, bounded, returned) in [(0, 1, 1), (2, 2, 2), (u64::MAX, 500, 2)] {
            let page = store
                .list_files(
                    "case",
                    &FileQuery {
                        limit: Some(limit),
                        page_size: Some(1),
                        ..Default::default()
                    },
                )
                .unwrap();
            assert_eq!(page.page_size, bounded);
            assert_eq!(page.items.len(), returned);
            assert_eq!(page.next_cursor.is_some(), returned < 2);
            assert_eq!(page.total, 2);
        }
        let first = store
            .list_files(
                "case",
                &FileQuery {
                    cursor: None,
                    page: Some(1),
                    limit: Some(1),
                    derived: None,
                    detected_mime_type: None,
                    detected_mime_family: None,
                    page_size: None,
                    search: None,
                    data_source_id: None,
                    data_source_ids: None,
                    parent_id: None,
                    allocation: None,
                    kind: None,
                    tag: None,
                    browser_only: None,
                    path_prefix: None,
                    web_category: None,
                    sort_by: None,
                    sort_direction: None,
                },
            )
            .unwrap();
        assert_eq!(first.items[0].name, "alpha");
        let second = store
            .list_files(
                "case",
                &FileQuery {
                    cursor: first.next_cursor.clone(),
                    detected_mime_type: None,
                    detected_mime_family: None,
                    derived: None,
                    page: Some(2),
                    limit: Some(1),
                    page_size: None,
                    search: None,
                    data_source_id: None,
                    data_source_ids: None,
                    parent_id: None,
                    allocation: None,
                    kind: None,
                    tag: None,
                    browser_only: None,
                    path_prefix: None,
                    web_category: None,
                    sort_by: None,
                    sort_direction: None,
                },
            )
            .unwrap();
        assert_eq!(second.items[0].name, "beta");
        let mismatched_cursor = store.list_files(
            "case",
            &FileQuery {
                cursor: first.next_cursor.clone(),
                page: Some(2),
                limit: Some(1),
                derived: None,
                page_size: None,
                search: None,
                data_source_id: None,
                data_source_ids: None,
                parent_id: None,
                allocation: None,
                kind: None,
                tag: None,
                browser_only: None,
                path_prefix: None,
                web_category: None,
                sort_by: Some("path".into()),
                sort_direction: None,
                detected_mime_type: None,
                detected_mime_family: None,
            },
        );
        assert!(matches!(mismatched_cursor, Err(AppError::BadRequest(_))));
        let mismatched_page = store.list_files(
            "case",
            &FileQuery {
                cursor: first.next_cursor,
                page: Some(999),
                limit: Some(1),
                derived: None,
                detected_mime_type: None,
                detected_mime_family: None,
                page_size: None,
                search: None,
                data_source_id: None,
                data_source_ids: None,
                parent_id: None,
                allocation: None,
                kind: None,
                tag: None,
                browser_only: None,
                path_prefix: None,
                web_category: None,
                sort_by: None,
                sort_direction: None,
            },
        );
        assert!(matches!(mismatched_page, Err(AppError::BadRequest(_))));
        let invalid_page = store.list_files(
            "case",
            &FileQuery {
                cursor: None,
                page: Some(2),
                derived: None,
                detected_mime_type: None,
                detected_mime_family: None,
                limit: Some(1),
                page_size: None,
                search: None,
                data_source_id: None,
                data_source_ids: None,
                parent_id: None,
                allocation: None,
                kind: None,
                tag: None,
                browser_only: None,
                path_prefix: None,
                web_category: None,
                sort_by: None,
                sort_direction: None,
            },
        );
        assert!(matches!(invalid_page, Err(AppError::BadRequest(_))));
        assert_eq!(store.watermark(), 1);
    }

    #[test]
    fn derived_file_filter_uses_depth_independently_of_allocation() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let plain = file("plain", "a-plain");
        let mut flagged_only = file("flagged-only", "b-flagged-only");
        flagged_only.allocation = "derived".into();
        let mut depth_only = file("depth-only", "c-depth-only");
        depth_only.derivation_depth = 1;
        let mut both = file("both", "d-both");
        both.allocation = "derived".into();
        both.derivation_depth = 2;
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![plain, flagged_only, depth_only, both],
                batch_sequence: 1,
            })
            .unwrap();

        let derived = store
            .list_files(
                "case",
                &FileQuery {
                    derived: Some(true),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(derived.total, 2);
        assert_eq!(
            derived
                .items
                .iter()
                .map(|file| file.id.as_str())
                .collect::<Vec<_>>(),
            ["depth-only", "both"]
        );
        let not_derived = store
            .list_files(
                "case",
                &FileQuery {
                    derived: Some(false),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(not_derived.total, 2);
        assert_eq!(
            not_derived
                .items
                .iter()
                .map(|file| file.id.as_str())
                .collect::<Vec<_>>(),
            ["plain", "flagged-only"]
        );
        assert_eq!(
            store
                .list_files("case", &FileQuery::default())
                .unwrap()
                .total,
            4
        );
        for (derived, expected) in [(true, "both"), (false, "flagged-only")] {
            let page = store
                .list_files(
                    "case",
                    &FileQuery {
                        allocation: Some("derived".into()),
                        derived: Some(derived),
                        ..Default::default()
                    },
                )
                .unwrap();
            assert_eq!(page.total, 1);
            assert_eq!(page.items[0].id, expected);
        }
    }

    #[test]
    fn derived_file_cursor_rejects_changed_filter_and_accepts_legacy_none() {
        use base64::Engine as _;

        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut first = file("first", "a-derived");
        first.derivation_depth = 1;
        let mut second = file("second", "b-derived");
        second.derivation_depth = 2;
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![first, second, file("plain", "c-plain")],
                batch_sequence: 1,
            })
            .unwrap();

        let first_page = store
            .list_files(
                "case",
                &FileQuery {
                    derived: Some(true),
                    limit: Some(1),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(first_page.total, 2);
        let cursor = first_page.next_cursor.unwrap();
        let second_page = store
            .list_files(
                "case",
                &FileQuery {
                    derived: Some(true),
                    cursor: Some(cursor.clone()),
                    page: Some(2),
                    limit: Some(1),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(second_page.total, 2);
        assert_eq!(second_page.items[0].id, "second");
        for derived in [None, Some(false)] {
            assert!(matches!(
                store.list_files(
                    "case",
                    &FileQuery {
                        derived,
                        cursor: Some(cursor.clone()),
                        page: Some(2),
                        limit: Some(1),
                        ..Default::default()
                    }
                ),
                Err(AppError::BadRequest(_))
            ));
        }

        let unfiltered = store
            .list_files(
                "case",
                &FileQuery {
                    limit: Some(1),
                    ..Default::default()
                },
            )
            .unwrap();
        let old_cursor = unfiltered.next_cursor.unwrap();
        let mut payload: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(old_cursor).unwrap()).unwrap();
        payload["scope"].as_object_mut().unwrap().remove("derived");
        let legacy_cursor = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let next = store
            .list_files(
                "case",
                &FileQuery {
                    cursor: Some(legacy_cursor.clone()),
                    page: Some(2),
                    limit: Some(1),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(next.items.len(), 1);
        assert!(matches!(
            store.list_files(
                "case",
                &FileQuery {
                    derived: Some(true),
                    cursor: Some(legacy_cursor),
                    page: Some(2),
                    limit: Some(1),
                    ..Default::default()
                }
            ),
            Err(AppError::BadRequest(_))
        ));
    }

    #[test]
    fn hierarchy_cursor_crosses_ties_and_directory_boundary() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let rows = [
            ("d2", "Z", "directory"),
            ("f3", "λ", "file"),
            ("f1", "0:a", "file"),
            ("d1", "z", "directory"),
            ("f2", "0:A", "file"),
            ("f0", "", "file"),
        ]
        .into_iter()
        .map(|(id, name, kind)| hierarchy_file("case", "source", id, None, name, kind))
        .collect();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows,
                batch_sequence: 1,
            })
            .unwrap();
        let mut query = FileHierarchyQuery {
            limit: Some(1),
            ..Default::default()
        };
        for id in ["d1", "d2", "f0", "f1", "f2", "f3"] {
            let page = store
                .list_file_hierarchy("case", "source", None, &query)
                .unwrap();
            assert_eq!(page.total, 6);
            assert_eq!(page.items[0].id, id);
            assert_eq!(page.next_cursor.is_some(), id != "f3");
            query.cursor = page.next_cursor;
        }
    }

    #[test]
    fn hierarchy_is_source_scoped_directory_first_and_cursor_paged() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![
                    hierarchy_file("case", "source", "dir-b", None, "Beta", "directory"),
                    hierarchy_file("case", "source", "file-z", None, "aardvark.txt", "file"),
                    hierarchy_file("case", "source", "dir-a", None, "alpha", "directory"),
                    hierarchy_file(
                        "case",
                        "source",
                        "nested",
                        Some("dir-a"),
                        "inside.txt",
                        "file",
                    ),
                ],
                batch_sequence: 1,
            })
            .unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "other-source".into(),
                rows: vec![hierarchy_file(
                    "case",
                    "other-source",
                    "other-source-root",
                    None,
                    "should-not-leak",
                    "directory",
                )],
                batch_sequence: 1,
            })
            .unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "other-case".into(),
                source_id: "other-case-source".into(),
                rows: vec![hierarchy_file(
                    "other-case",
                    "other-case-source",
                    "other-case-root",
                    None,
                    "should-not-leak",
                    "directory",
                )],
                batch_sequence: 1,
            })
            .unwrap();

        let first = store
            .list_file_hierarchy(
                "case",
                "source",
                None,
                &FileHierarchyQuery {
                    limit: Some(2),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(first.total, 3);
        assert_eq!(first.page, 1);
        assert_eq!(first.items[0].name, "alpha");
        assert_eq!(first.items[1].name, "Beta");
        assert!(first.items.iter().all(|item| item.kind == "directory"));

        for (limit, bounded, returned) in [(0, 1, 1), (3, 3, 3), (u64::MAX, 500, 3)] {
            let page = store
                .list_file_hierarchy(
                    "case",
                    "source",
                    None,
                    &FileHierarchyQuery {
                        limit: Some(limit),
                        ..Default::default()
                    },
                )
                .unwrap();
            assert_eq!(page.page_size, bounded);
            assert_eq!(page.items.len(), returned);
            assert_eq!(page.next_cursor.is_some(), returned < 3);
            assert_eq!(page.total, 3);
        }

        let second = store
            .list_file_hierarchy(
                "case",
                "source",
                None,
                &FileHierarchyQuery {
                    cursor: first.next_cursor.clone(),
                    limit: Some(2),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(second.page, 2);
        assert_eq!(second.items.len(), 1);
        assert_eq!(second.items[0].name, "aardvark.txt");
        assert!(second.next_cursor.is_none());

        let children = store
            .list_file_hierarchy(
                "case",
                "source",
                Some("dir-a"),
                &FileHierarchyQuery::default(),
            )
            .unwrap();
        assert_eq!(children.total, 1);
        assert_eq!(children.items[0].id, "nested");

        let wrong_source_filter = store.list_file_hierarchy(
            "case",
            "source",
            None,
            &FileHierarchyQuery {
                data_source_id: Some("other-source".into()),
                ..Default::default()
            },
        );
        assert!(matches!(wrong_source_filter, Err(AppError::BadRequest(_))));

        let wrong_branch_cursor = store.list_file_hierarchy(
            "case",
            "source",
            Some("dir-a"),
            &FileHierarchyQuery {
                cursor: first.next_cursor,
                ..Default::default()
            },
        );
        assert!(matches!(wrong_branch_cursor, Err(AppError::BadRequest(_))));

        let bounded = store
            .list_file_hierarchy(
                "case",
                "source",
                None,
                &FileHierarchyQuery {
                    limit: Some(5_000),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(bounded.page_size, 500);
    }

    #[test]
    fn generic_artifact_reads_redact_and_exact_reveal_is_current_source_scoped() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut system_secret = artifact("system-secret", "os.system_secret", "Machine secret");
        system_secret.details = serde_json::json!({"attributes": {
            "credential_kind": "dpapi-system",
            "future_material": "SYSTEM-SENTINEL"
        }});
        system_secret.provenance = serde_json::json!({
            "nested": {"encrypted_token": "PROVENANCE-SENTINEL"}
        });
        let mut account_secret = artifact(
            "account-secret",
            "os.account_credential",
            "Account credential",
        );
        account_secret.details = serde_json::json!({"attributes": {
            "account_id": "account",
            "nt_hash": "ACCOUNT-SENTINEL"
        }});
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![system_secret, account_secret],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();

        let generic = store
            .get_artifact("case", "system-secret")
            .unwrap()
            .unwrap();
        let serialized = serde_json::to_string(&generic).unwrap();
        assert!(!serialized.contains("SYSTEM-SENTINEL"));
        assert!(!serialized.contains("PROVENANCE-SENTINEL"));
        let listed = store
            .list_artifacts("case", &ArtifactQuery::default())
            .unwrap();
        let serialized_list = serde_json::to_string(&listed).unwrap();
        assert!(!serialized_list.contains("SYSTEM-SENTINEL"));
        assert!(!serialized_list.contains("PROVENANCE-SENTINEL"));
        assert!(!serialized_list.contains("ACCOUNT-SENTINEL"));

        let reveal = store
            .reveal_artifact_secret("case", "source", "system-secret", "future_material")
            .unwrap()
            .unwrap();
        assert_eq!(
            reveal.value.expose(),
            &serde_json::Value::String("SYSTEM-SENTINEL".into())
        );
        assert!(
            store
                .reveal_artifact_secret(
                    "case",
                    "source",
                    "system-secret",
                    "/provenance/nested/encrypted_token",
                )
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .reveal_artifact_secret("case", "other-source", "system-secret", "future_material")
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .reveal_artifact_secret("other-case", "source", "system-secret", "future_material")
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            store.reveal_artifact_secret("case", "source", "system-secret", "credential_kind",),
            Err(AppError::BadRequest(_))
        ));
        let orphan_reveal = store
            .reveal_artifact_secret("case", "source", "account-secret", "nt_hash")
            .unwrap()
            .unwrap();
        assert_eq!(
            orphan_reveal.value.expose(),
            &serde_json::Value::String("ACCOUNT-SENTINEL".into())
        );

        store
            .connect()
            .unwrap()
            .execute(
                "UPDATE artifacts SET is_current=FALSE WHERE case_id=? AND id=?",
                params!["case", "system-secret"],
            )
            .unwrap();
        assert!(
            store
                .reveal_artifact_secret("case", "source", "system-secret", "future_material")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn analysis_secret_reference_is_exact_case_source_and_current_scoped() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut row = artifact("keychain-secret", "os.keychain_item", "display title");
        row.parser_id = "org.martyrdom.macos.keychain".into();
        row.details = serde_json::json!({"attributes": {
            "itemClass": "generic-password",
            "account": "display-only",
            "service": "Chrome Safe Storage",
            "decryption_state": "decrypted",
            "decryption_method": "legacy_keychain_3des_cbc",
            "decryption_authenticated": false,
            "secretEncoding": "utf8",
            "secret_fields": ["secret"],
            "secret": "SAFE-STORAGE-SENTINEL"
        }});
        row.provenance = serde_json::json!({
            "parser": "org.martyrdom.macos.keychain",
            "locator": "table=legacy-genp;rowid=9"
        });
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![row],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        let reference = AnalysisSecretReference {
            technique_id: "org.martyrdom.browser.chromium".into(),
            slot: "safeStoragePassword".into(),
            artifact_id: "keychain-secret".into(),
            field_path: "/attributes/secret".into(),
        };
        let secret = store
            .resolve_analysis_secret_reference("case", "source", &reference)
            .unwrap()
            .unwrap();
        assert_eq!(secret.expose(), "SAFE-STORAGE-SENTINEL");
        assert!(
            store
                .resolve_analysis_secret_reference("other-case", "source", &reference)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .resolve_analysis_secret_reference("case", "other-source", &reference)
                .unwrap()
                .is_none()
        );
        store.connect().unwrap().execute(
            "UPDATE artifacts SET is_current=FALSE WHERE case_id=? AND data_source_id=? AND id=?",
            params!["case", "source", "keychain-secret"],
        ).unwrap();
        assert!(
            store
                .resolve_analysis_secret_reference("case", "source", &reference)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn same_run_keychain_resolution_is_module_run_user_service_and_ambiguity_scoped() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let make = |id: &str, service: &str, secret: &str, source: &str| {
            let mut row = artifact(id, "os.keychain_item", "Safe Storage");
            row.source = source.into();
            row.parser_id = "org.martyrdom.macos.keychain".into();
            row.details = serde_json::json!({"attributes": {
                "itemClass": "generic-password", "service": service,
                "decryption_state": "decrypted", "decryption_method": "legacy_keychain_3des_cbc",
                "decryption_authenticated": false, "secretEncoding": "utf8",
                "secret_fields": ["secret"], "secret": secret
            }});
            row.provenance = serde_json::json!({
                "parser": "org.martyrdom.macos.keychain", "locator": "table=legacy-genp;rowid=1"
            });
            row
        };
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![make(
                    "stale",
                    "Chrome Safe Storage",
                    "STALE",
                    "Users/alice/Library/Keychains/login.keychain-db",
                )],
                batch_sequence: 1,
                module_run_id: Some("old-run".into()),
                technique_id: Some("org.martyrdom.macos.keychain".into()),
            })
            .unwrap();
        store
            .promote_artifact_run(
                "case",
                "source",
                "org.martyrdom.macos.keychain",
                "1",
                "old-run",
            )
            .unwrap();
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![make(
                    "current",
                    "Chrome Safe Storage",
                    "CURRENT",
                    "Users/alice/Library/Keychains/login.keychain-db",
                )],
                batch_sequence: 2,
                module_run_id: Some("new-run".into()),
                technique_id: Some("org.martyrdom.macos.keychain".into()),
            })
            .unwrap();
        store
            .promote_artifact_run(
                "case",
                "source",
                "org.martyrdom.macos.keychain",
                "1",
                "new-run",
            )
            .unwrap();
        let scope = crate::artifact_secrets::SameRunSafeStorageScope {
            technique_id: "org.martyrdom.browser.chromium".into(),
            services: vec!["Chrome Safe Storage".into()],
            macos_user: "alice".into(),
        };
        assert_eq!(
            store
                .resolve_same_run_keychain_secret("case", "source", "new-run", &scope)
                .unwrap()
                .unwrap()
                .expose(),
            "CURRENT"
        );
        assert!(
            store
                .resolve_same_run_keychain_secret("case", "source", "old-run", &scope)
                .unwrap()
                .is_none()
        );
        let wrong_user = crate::artifact_secrets::SameRunSafeStorageScope {
            macos_user: "bob".into(),
            ..scope.clone()
        };
        assert!(
            store
                .resolve_same_run_keychain_secret("case", "source", "new-run", &wrong_user)
                .unwrap()
                .is_none()
        );

        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![
                    make(
                        "ambiguous-a",
                        "Slack Safe Storage",
                        "ONE",
                        "Users/alice/Library/Keychains/login.keychain-db",
                    ),
                    make(
                        "ambiguous-b",
                        "Slack Safe Storage",
                        "TWO",
                        "Users/alice/Library/Keychains/login.keychain-db",
                    ),
                ],
                batch_sequence: 3,
                module_run_id: Some("ambiguous-run".into()),
                technique_id: Some("org.martyrdom.macos.keychain".into()),
            })
            .unwrap();
        store
            .promote_artifact_run(
                "case",
                "source",
                "org.martyrdom.macos.keychain",
                "1",
                "ambiguous-run",
            )
            .unwrap();
        let electron = crate::artifact_secrets::SameRunSafeStorageScope {
            technique_id: "org.martyrdom.chat.electron-secrets".into(),
            services: vec!["Slack Safe Storage".into()],
            macos_user: "alice".into(),
        };
        assert!(
            store
                .resolve_same_run_keychain_secret("case", "source", "ambiguous-run", &electron)
                .is_err()
        );
    }

    #[test]
    fn exact_timestamp_mapping_preserves_types_and_precision() {
        let mut details = serde_json::json!({"attributes": {
            "RAW_山": u64::MAX, "end_Raw": -1, "a_raw_b": 0, "RawFileTime": 42,
            "raw_text": "001", "draw": 7, "raw_bool": true, "raw_null": null,
            "timestamps": {"created": {"raw": u64::MAX}, "modified": {"raw": "002"}, "other": 3}
        }});
        let expected = serde_json::json!({"attributes": {
            "RAW_山": "18446744073709551615", "end_Raw": "-1", "a_raw_b": "0", "RawFileTime": "42",
            "raw_text": "001", "draw": 7, "raw_bool": true, "raw_null": null,
            "timestamps": {"created": {"raw": "18446744073709551615"}, "modified": {"raw": "002"}, "other": 3}
        }});
        for _ in 0..2 {
            stringify_exact_timestamps_for_response(&mut details);
            assert_eq!(details, expected);
        }
    }

    #[test]
    fn artifact_batch_preserves_exact_json_across_different_row_lengths() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let values = [
            serde_json::json!({"text": "雪\n\"λ\u{0}".repeat(1024)}),
            serde_json::Value::Null,
            serde_json::json!([true, false, u64::MAX]),
            serde_json::json!({}),
        ];
        let rows = values
            .iter()
            .enumerate()
            .map(|(i, value)| {
                let mut row = artifact(&i.to_string(), "test.example", "Example");
                row.details = value.clone();
                row.provenance = values[values.len() - 1 - i].clone();
                row
            })
            .collect();
        let batch = ArtifactBatch {
            case_id: "case".into(),
            source_id: "source".into(),
            rows,
            batch_sequence: 1,
            module_run_id: None,
            technique_id: None,
        };
        store.append_artifact_batch(&batch).unwrap();
        assert!(store.append_artifact_batch(&batch).unwrap().duplicate);
        let db = store.connect().unwrap();
        for row in &batch.rows {
            let stored: (String, String) = db
                .query_row(
                    "SELECT details_json, provenance_json FROM artifacts WHERE id=?",
                    params![row.id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(stored.0, serde_json::to_string(&row.details).unwrap());
            assert_eq!(stored.1, serde_json::to_string(&row.provenance).unwrap());
        }
    }

    #[test]
    fn appends_and_cursor_pages_artifacts_by_type() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![
                    artifact("02", "web.history", "History"),
                    artifact("01", "web.bookmark", "Bookmark"),
                ],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        let first = store
            .list_artifacts(
                "case",
                &ArtifactQuery {
                    cursor: None,
                    page: Some(1),
                    limit: Some(1),
                    page_size: None,
                    search: None,
                    data_source_id: None,
                    data_source_ids: None,
                    artifact_type: None,
                    profile_path: None,
                    analysis_reason: None,
                    sort_by: Some("type".into()),
                    sort_direction: Some("asc".into()),
                },
            )
            .unwrap();
        assert_eq!(first.items[0].artifact_type, "web.bookmark");
        let second = store
            .list_artifacts(
                "case",
                &ArtifactQuery {
                    cursor: first.next_cursor,
                    page: Some(2),
                    limit: Some(1),
                    page_size: None,
                    search: None,
                    data_source_id: None,
                    data_source_ids: None,
                    artifact_type: None,
                    profile_path: None,
                    analysis_reason: None,
                    sort_by: Some("type".into()),
                    sort_direction: Some("asc".into()),
                },
            )
            .unwrap();
        assert_eq!(second.items[0].artifact_type, "web.history");
        assert_eq!(store.watermark(), 1);
    }

    #[test]
    fn program_execution_filter_projects_prefetch_semantics_without_duplicate_rows() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut prefetch = artifact("prefetch-row", "os.prefetch_execution", "CMD.EXE");
        prefetch.details = serde_json::json!({
            "attributes": {
                "semantic_type": "os.program_execution",
                "evidence_kind": "prefetch",
                "executableName": "CMD.EXE"
            }
        });
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![prefetch],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        let projected = store
            .list_artifacts(
                "case",
                &ArtifactQuery {
                    artifact_type: Some("os.program_execution".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(projected.total, 1);
        assert_eq!(projected.items[0].artifact_type, "os.prefetch_execution");
        assert_eq!(
            store
                .list_artifacts("case", &ArtifactQuery::default())
                .unwrap()
                .total,
            1
        );
        let source = source("case", "source", temp.path().to_str().unwrap());
        let summary = store.source_summary("case", &source, &[], 12).unwrap();
        let program_execution = summary
            .recent_activity
            .items
            .iter()
            .find(|bucket| bucket.artifact_type == "os.program_execution")
            .unwrap();
        assert_eq!(program_execution.count.0, 1);
        assert!(
            summary
                .recent_activity
                .items
                .iter()
                .all(|bucket| bucket.artifact_type != "os.prefetch_execution")
        );
    }

    #[test]
    fn source_summary_merges_windows_version_and_system_configuration_evidence() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut version = artifact("windows-version", "os.system_info", "Windows 7 Ultimate");
        version.details = serde_json::json!({
            "attributes": {
                "platform": "windows",
                "record_kind": "windows_version",
                "product_name": "Windows 7 Ultimate",
                "version": "6.1",
                "build": "7601"
            }
        });
        let mut configuration = artifact(
            "windows-configuration",
            "os.system_info",
            "Windows system configuration",
        );
        configuration.details = serde_json::json!({
            "attributes": {
                "platform": "windows",
                "record_kind": "windows_system_configuration",
                "architecture_normalized": "x86_64",
                "hostname": "IACIS-HDD-2014"
            }
        });
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![version, configuration],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        let source = source("case", "source", temp.path().to_str().unwrap());
        let summary = store.source_summary("case", &source, &[], 12).unwrap();
        assert_eq!(summary.operating_systems.items.len(), 1);
        let windows = &summary.operating_systems.items[0];
        assert_eq!(windows.product_name, "Windows 7 Ultimate");
        assert_eq!(windows.version.as_deref(), Some("6.1"));
        assert_eq!(windows.architecture.as_deref(), Some("x86_64"));
        assert_eq!(windows.host_name.as_deref(), Some("IACIS-HDD-2014"));
        assert_eq!(windows.evidence_count.0, 2);
    }

    #[test]
    fn projects_windows_accounts_and_source_summary_from_current_artifacts() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![file("sam-file", "SAM")],
                batch_sequence: 1,
            })
            .unwrap();
        let mut account = artifact("account-row", "os.account", "alice");
        account.file_id = Some("sam-file".into());
        account.timestamp = Some("2026-01-01T00:00:00Z".into());
        account.details = serde_json::json!({
            "attributes": {
                "id": "windows:sid:S-1-5-21-1-1001",
                "account_type": "user",
                "username": "alice",
                "full_name": "Alice Example",
                "status": "active",
                "sid": "S-1-5-21-1-1001",
                "rid": "1001"
            }
        });
        account.parser_id = "org.martyrdom.windows.accounts".into();
        account.provenance = serde_json::json!({
            "source": "SAM",
            "sourcePath": "Windows/System32/config/SAM",
            "format": "windows-registry-hive",
            "locator": "registry:SAM\\Domains\\Account\\Users\\000003E9 value Some(\"V\")",
            "byteOffset": 4096
        });
        let mut os = artifact("os-row", "os.system_info", "Windows 11 Pro");
        os.details = serde_json::json!({
            "attributes": {
                "platform": "windows",
                "product_name": "Windows 11 Pro",
                "display_version": "24H2",
                "architecture_normalized": "x86_64",
                "hostname": "WORKSTATION"
            }
        });
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![account, os],
                batch_sequence: 2,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        let source = source("case", "source", temp.path().to_str().unwrap());
        let accounts = store
            .search_accounts(
                "case",
                std::slice::from_ref(&source),
                &AccountProjectionQuery {
                    search: "alice".into(),
                    data_source_id: Some("source".into()),
                    realm_id: None,
                    host_id: None,
                    cursor: None,
                    limit: 50,
                },
            )
            .unwrap();
        assert_eq!(accounts.total, Some(1));
        assert_eq!(accounts.items[0].login_name.as_deref(), Some("alice"));
        let details = store
            .get_account(
                "case",
                std::slice::from_ref(&source),
                "windows:sid:S-1-5-21-1-1001",
                Some("source"),
            )
            .unwrap()
            .unwrap();
        assert_eq!(details.identifiers[0].value, "S-1-5-21-1-1001");
        assert!(matches!(
            details.provenance[0].locator,
            martyrdom_accounts::SourceLocator::Registry { .. }
        ));
        let summary = store.source_summary("case", &source, &[], 12).unwrap();
        assert_eq!(summary.accounts.total.0, 1);
        assert_eq!(summary.operating_systems.items.len(), 1);
        assert_eq!(
            summary.operating_systems.items[0].product_name,
            "Windows 11 Pro"
        );
        assert_eq!(summary.counts.artifacts.0, 2);
        assert!(!summary.watermark.token.is_empty());
    }

    #[test]
    fn live_unpromoted_accounts_are_visible_in_account_projection_and_source_summary() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![file("sam-file", "SAM")],
                batch_sequence: 1,
            })
            .unwrap();
        let technique = "org.martyrdom.windows.accounts";
        let mut account = artifact("live-account-row", "os.account", "bob");
        account.file_id = Some("sam-file".into());
        account.parser_id = technique.into();
        account.details = serde_json::json!({
            "attributes": {
                "id": "windows:sid:S-1-5-21-1-1002",
                "account_type": "user",
                "username": "bob",
                "full_name": "Bob Live",
                "status": "active",
                "sid": "S-1-5-21-1-1002",
                "rid": "1002"
            }
        });
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![account],
                batch_sequence: 2,
                module_run_id: Some("live-run-1".into()),
                technique_id: Some(technique.into()),
            })
            .unwrap();
        let source = source("case", "source", temp.path().to_str().unwrap());
        let query = AccountProjectionQuery {
            search: String::new(),
            data_source_id: Some("source".into()),
            realm_id: None,
            host_id: None,
            cursor: None,
            limit: 50,
        };
        // Unpromoted run without live visibility stays hidden.
        assert_eq!(
            store
                .search_accounts("case", std::slice::from_ref(&source), &query)
                .unwrap()
                .total,
            Some(0)
        );
        // Once the active run is registered as live, OS Accounts, details,
        // navigation presence, and source summary all agree immediately.
        let running = module_run("live-run-1", technique, "0.1.0", "running");
        store.set_live_run(&running, true);
        let presence = store
            .navigation_presence("case", Some("source"), std::slice::from_ref(&source))
            .unwrap();
        assert!(presence.accounts);
        let accounts = store
            .search_accounts("case", std::slice::from_ref(&source), &query)
            .unwrap();
        assert_eq!(accounts.total, Some(1));
        assert_eq!(accounts.items[0].login_name.as_deref(), Some("bob"));
        let details = store
            .get_account(
                "case",
                std::slice::from_ref(&source),
                "windows:sid:S-1-5-21-1-1002",
                Some("source"),
            )
            .unwrap()
            .unwrap();
        assert_eq!(details.identifiers[0].value, "S-1-5-21-1-1002");
        let summary = store.source_summary("case", &source, &[], 12).unwrap();
        assert_eq!(summary.accounts.total.0, 1);
        store.set_live_run(&running, false);
        assert_eq!(
            store
                .search_accounts("case", std::slice::from_ref(&source), &query)
                .unwrap()
                .total,
            Some(0)
        );
    }

    #[test]
    fn legacy_artifact_indexes_migrate_without_publishing_staged_rows() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("analytics.duckdb");
        let technique = "org.martyrdom.file.type";
        {
            let store = DuckDbAnalyticsStore::new(path.clone());
            store.initialize().unwrap();
            for (seq, id) in [(1, "old"), (2, "new")] {
                store
                    .append_artifact_batch(&ArtifactBatch {
                        case_id: "case".into(),
                        source_id: "source".into(),
                        rows: vec![run_artifact(id, technique, "1", id)],
                        batch_sequence: seq,
                        module_run_id: Some(id.into()),
                        technique_id: Some(technique.into()),
                    })
                    .unwrap();
            }
            store
                .promote_artifact_run("case", "source", technique, "1", "old")
                .unwrap();
            store.connect().unwrap().execute_batch(
                "CREATE INDEX idx_artifacts_current_scope ON artifacts(case_id,data_source_id,is_current,artifact_type,id);
                 CREATE INDEX idx_artifacts_technique_current ON artifacts(case_id,data_source_id,technique_id,is_current,id);"
            ).unwrap();
        }
        let store = DuckDbAnalyticsStore::new(path.clone());
        store.initialize().unwrap();
        store.initialize().unwrap();
        let reader = store.connect().unwrap();
        let mutable: i64 = reader.query_row(
            "SELECT COUNT(*) FROM duckdb_indexes() WHERE table_name='artifacts' AND expressions LIKE '%is_current%'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(mutable, 0);
        let visible = |db: &Connection| {
            db.query_row(
                "SELECT string_agg(id, ',' ORDER BY id) FROM artifacts WHERE is_current",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap()
        };
        reader.execute_batch("BEGIN").unwrap();
        assert_eq!(visible(&reader), "old");
        store
            .promote_artifact_run("case", "source", technique, "1", "new")
            .unwrap();
        assert_eq!(visible(&reader), "old");
        reader.execute_batch("COMMIT").unwrap();
        assert_eq!(visible(&reader), "new");
        drop(reader);
        drop(store);
        let reopened = DuckDbAnalyticsStore::new(path);
        reopened.initialize().unwrap();
        assert_eq!(visible(&reopened.connect().unwrap()), "new");
    }

    #[test]
    fn current_artifact_sets_supersede_only_after_success_without_collapsing_rows() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let technique = "org.martyrdom.browser.firefox";
        let other_technique = "org.martyrdom.browser.cache";

        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![
                    run_artifact("run-1-row-a", technique, "0.2.0", "same entry"),
                    run_artifact("run-1-row-b", technique, "0.2.0", "same entry"),
                ],
                batch_sequence: 11,
                module_run_id: Some("run-1".into()),
                technique_id: Some(technique.into()),
            })
            .unwrap();
        assert_eq!(
            store
                .list_artifacts("case", &ArtifactQuery::default())
                .unwrap()
                .total,
            0
        );
        store
            .promote_artifact_run("case", "source", technique, "0.2.0", "run-1")
            .unwrap();
        let first = store
            .list_artifacts(
                "case",
                &ArtifactQuery {
                    limit: Some(1),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(first.total, 2);
        assert_eq!(first.items.len(), 1);
        let second = store
            .list_artifacts(
                "case",
                &ArtifactQuery {
                    cursor: first.next_cursor,
                    page: Some(2),
                    limit: Some(1),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(second.total, 2);
        assert_eq!(second.items.len(), 1);
        assert_ne!(first.items[0].id, second.items[0].id);

        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![
                    run_artifact("run-2-row-a", technique, "0.3.0", "same entry"),
                    run_artifact("run-2-row-b", technique, "0.3.0", "same entry"),
                ],
                batch_sequence: 12,
                module_run_id: Some("run-2".into()),
                technique_id: Some(technique.into()),
            })
            .unwrap();
        // Browsing the new batch must not mix old and new versions, or
        // change the durable result set if this run subsequently fails.
        let running = module_run("run-2", technique, "0.3.0", "running");
        store.set_live_run(&running, true);
        let other = module_run("other-run", "other-technique", "0.1.0", "running");
        store.set_live_run(&other, true);
        let snapshot = store.browse("case").unwrap();
        store.set_live_run(&other, false);
        let contains =
            |connection: &Connection, run: &ModuleRunRecord| {
                connection.query_row(
                "SELECT count(*) FROM live_scope WHERE source=? AND technique=? AND run_id=?",
                params![run.data_source_id, run.technique_id, run.id],
                |row| row.get::<_, i64>(0),
            ).unwrap() == 1
            };
        assert!(contains(&snapshot, &running));
        assert!(contains(&snapshot, &other));
        let updated = store.browse("case").unwrap();
        assert!(contains(&updated, &running));
        assert!(!contains(&updated, &other));
        drop(updated);
        drop(snapshot);
        let live = store
            .list_artifacts("case", &ArtifactQuery::default())
            .unwrap();
        assert_eq!(live.total, 2);
        assert!(live.items.iter().all(|a| a.id.starts_with("run-2-")));
        assert!(store.get_artifact("case", "run-2-row-a").unwrap().is_some());
        let exact = ArtifactQuery {
            artifact_type: Some(live.items[0].artifact_type.clone()),
            data_source_id: Some("source".into()),
            ..Default::default()
        };
        let filtered = store.list_artifacts("case", &exact).unwrap();
        assert_eq!(filtered.total, live.total);
        assert!(
            filtered
                .items
                .iter()
                .map(|a| &a.id)
                .eq(live.items.iter().map(|a| &a.id))
        );
        store.set_live_run(&running, false);
        let restored = store.list_artifacts("case", &exact).unwrap();
        assert_eq!(restored.total, 2);
        assert_eq!(restored.items.len(), 2);
        assert!(restored.items.iter().all(|a| a.id.starts_with("run-1-")));
        assert!(store.get_artifact("case", "run-2-row-a").unwrap().is_none());
        assert!(store.get_artifact("case", "run-1-row-a").unwrap().is_some());
        // A failed/cancelled rerun is retained for audit but never promoted.
        store
            .reconcile_artifact_runs(&[
                module_run("run-1", technique, "0.2.0", "complete"),
                module_run("run-2", technique, "0.3.0", "failed"),
            ])
            .unwrap();
        let still_first = store
            .list_artifacts("case", &ArtifactQuery::default())
            .unwrap();
        assert_eq!(still_first.total, 2);
        assert!(
            still_first
                .items
                .iter()
                .all(|row| row.id.starts_with("run-1-"))
        );

        let mut cache = run_artifact("cache-1-row", other_technique, "0.1.0", "cache");
        cache.artifact_type = "web.cache".into();
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![cache],
                batch_sequence: 13,
                module_run_id: Some("cache-1".into()),
                technique_id: Some(other_technique.into()),
            })
            .unwrap();
        store
            .promote_artifact_run("case", "source", other_technique, "0.1.0", "cache-1")
            .unwrap();
        let promotion = store
            .promote_artifact_run("case", "source", technique, "0.3.0", "run-2")
            .unwrap();
        assert_eq!(promotion.rows, 2);
        let current = store
            .list_artifacts("case", &ArtifactQuery::default())
            .unwrap();
        assert_eq!(current.total, 3);
        assert_eq!(store.current_artifact_count("case", "source").unwrap(), 3);
        assert_eq!(
            current
                .items
                .iter()
                .filter(|row| row.parser_id == technique)
                .count(),
            2
        );
        assert!(
            current
                .items
                .iter()
                .filter(|row| row.parser_id == technique)
                .all(|row| row.id.starts_with("run-2-"))
        );
        assert!(
            store
                .promote_artifact_run("case", "source", technique, "0.3.0", "run-2")
                .unwrap()
                .duplicate
        );
        let completed_runs = [
            module_run("run-1", technique, "0.2.0", "complete"),
            module_run("run-2", technique, "0.3.0", "complete"),
            module_run("cache-1", other_technique, "0.1.0", "complete"),
        ];
        // An ordinary restart already agrees with the atomic current-run
        // pointers; repeating reconciliation must preserve the same result.
        store.reconcile_artifact_runs(&completed_runs).unwrap();
        store.reconcile_artifact_runs(&completed_runs).unwrap();
        assert_eq!(store.current_artifact_count("case", "source").unwrap(), 3);
        // Simulate promotion committing before control marked the rerun
        // complete. Recovery restores the last durable successful run.
        let mut incomplete_runs = completed_runs.clone();
        incomplete_runs[1].status = "failed".into();
        store.reconcile_artifact_runs(&incomplete_runs).unwrap();
        assert_eq!(
            store
                .list_artifacts("case", &ArtifactQuery::default())
                .unwrap()
                .items
                .iter()
                .filter(|row| row.parser_id == technique && row.id.starts_with("run-1-"))
                .count(),
            2
        );
        store.reconcile_artifact_runs(&completed_runs).unwrap();
        assert_eq!(store.current_artifact_count("case", "source").unwrap(), 3);

        // A later successful empty result set supersedes previous artifacts while
        // leaving another technique's current set untouched.
        store
            .promote_artifact_run("case", "source", technique, "0.4.0", "run-3")
            .unwrap();
        let empty_latest = store
            .list_artifacts("case", &ArtifactQuery::default())
            .unwrap();
        assert_eq!(empty_latest.total, 1);
        assert_eq!(store.current_artifact_count("case", "source").unwrap(), 1);
        assert_eq!(empty_latest.items[0].artifact_type, "web.cache");
        store
            .reconcile_artifact_runs(&[
                completed_runs[0].clone(),
                completed_runs[1].clone(),
                module_run("run-3", technique, "0.4.0", "complete"),
                completed_runs[2].clone(),
            ])
            .unwrap();
        assert_eq!(store.current_artifact_count("case", "source").unwrap(), 1);
    }

    #[test]
    fn independent_cloned_readers_observe_committed_batches_during_writes() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("analytics.duckdb");
        let store = Arc::new(DuckDbAnalyticsStore::new(&path));
        store.initialize().unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(5));
        let readers = (0..4)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..20 {
                        let page = store.list_files("case", &FileQuery::default()).unwrap();
                        assert!(page.items.len() <= 20);
                        assert!(page.total <= 20);
                        assert_eq!(store.current_artifact_count("case", "source").unwrap(), 0);
                    }
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        for index in 0..20 {
            store
                .append_file_batch(&FileBatch {
                    case_id: "case".into(),
                    source_id: "source".into(),
                    rows: vec![file(&format!("file-{index}"), &format!("file-{index}.txt"))],
                    batch_sequence: index + 1,
                })
                .unwrap();
        }
        for reader in readers {
            reader.join().unwrap();
        }
        assert_eq!(
            store
                .list_files("case", &FileQuery::default())
                .unwrap()
                .total,
            20
        );
        drop(store);
        let reopened = DuckDbAnalyticsStore::new(path);
        reopened.initialize().unwrap();
        assert_eq!(
            reopened
                .list_files("case", &FileQuery::default())
                .unwrap()
                .total,
            20
        );
    }

    #[test]
    fn grouped_current_artifact_counts_match_each_source_and_ignore_staged_runs() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut other = artifact("other-visible", "web.history", "other");
        other.case_id = "other-case".into();
        other.data_source_id = "other-source".into();
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "other-case".into(),
                source_id: "other-source".into(),
                rows: vec![other],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        let staged = run_artifact("staged-row", "test.technique", "1", "hidden");
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![staged],
                batch_sequence: 1,
                module_run_id: Some("staged-run".into()),
                technique_id: Some("test.technique".into()),
            })
            .unwrap();
        let counts = store.current_artifact_counts().unwrap();
        assert_eq!(
            counts.get(&("other-case".into(), "other-source".into())),
            Some(&1)
        );
        assert!(!counts.contains_key(&("case".into(), "source".into())));
        assert_eq!(store.current_artifact_count("case", "source").unwrap(), 0);
        store
            .promote_artifact_run("case", "source", "test.technique", "1", "staged-run")
            .unwrap();
        let counts = store.current_artifact_counts().unwrap();
        for (case_id, source_id) in [("other-case", "other-source"), ("case", "source")] {
            assert_eq!(
                counts
                    .get(&(case_id.into(), source_id.into()))
                    .copied()
                    .unwrap_or(0),
                store.current_artifact_count(case_id, source_id).unwrap(),
            );
        }
        assert_eq!(counts.get(&("case".into(), "source".into())), Some(&1));
        assert_eq!(counts.len(), 2);
    }

    #[test]
    fn dedicated_mac_app_only_supersedes_same_current_source_file() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE artifacts AS SELECT *, 'os.installed_application' AS artifact_type,
            '{}' AS details_json, NULL::VARCHAR AS parser_id FROM (VALUES
            ('recent','a','s','file','org.martyrdom.recent-activity',true),
            ('mac','a','s','file','org.martyrdom.macos.system',true),
            ('other','a','s','other','org.martyrdom.recent-activity',true),
            ('old','a','s','other','org.martyrdom.macos.system',false),
            ('source','a','t','file','org.martyrdom.recent-activity',true),
            ('case','b','s','file','org.martyrdom.recent-activity',true)
        ) t(id,case_id,data_source_id,file_id,technique_id,is_current)",
        )
        .unwrap();
        let sql = format!(
            "SELECT string_agg(id, ',' ORDER BY id) FROM artifacts WHERE {}",
            windows::CURRENT_VISIBLE_ARTIFACT_PREDICATE
        );
        let visible = || {
            db.query_row(&sql, [], |row| row.get::<_, String>(0))
                .unwrap()
        };
        assert_eq!(visible(), "case,mac,other,source");
        db.execute_batch("UPDATE artifacts SET is_current=false WHERE id='mac'")
            .unwrap();
        assert_eq!(visible(), "case,other,recent,source");
    }

    #[test]
    fn device_visibility_requires_matching_scope_and_nonempty_identity() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE artifacts AS SELECT id,case_id,data_source_id,is_current,
                'os.usb_device' AS artifact_type, NULL::VARCHAR AS file_id,
                NULL::VARCHAR AS technique_id, 'org.martyrdom.' || parser AS parser_id,
                to_json(struct_pack(attributes := struct_pack(device_class := cls,
                    device_instance_id := instance)))::VARCHAR AS details_json
             FROM (VALUES
                ('match','c','s',true,'recent-activity',' Å ','abc'),
                ('case','d','s',true,'recent-activity','Å','abc'),
                ('source','c','t',true,'recent-activity','Å','abc'),
                ('empty','c','s',true,'recent-activity','','abc'),
                ('missing','c','s',true,'recent-activity','Å',NULL),
                ('device','c','s',true,'windows.devices','å',' ABC '),
                ('blank','c','s',true,'windows.devices','','abc'),
                ('null','c','s',true,'windows.devices','Å',NULL)
             ) t(id,case_id,data_source_id,is_current,parser,cls,instance)",
        )
        .unwrap();
        let sql = format!(
            "SELECT string_agg(id, ',' ORDER BY id) FROM artifacts WHERE {}",
            windows::CURRENT_VISIBLE_ARTIFACT_PREDICATE
        );
        let visible = || {
            db.query_row(&sql, [], |row| row.get::<_, String>(0))
                .unwrap()
        };
        assert_eq!(visible(), "blank,case,device,empty,missing,null,source");
        db.execute_batch("UPDATE artifacts SET is_current=false WHERE id='device'")
            .unwrap();
        assert_eq!(visible(), "blank,case,empty,match,missing,null,source");
    }

    #[test]
    fn dedicated_windows_devices_collapses_matching_recent_activity_usb_rows() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let usb = |id: &str, parser: &str, class: &str, instance: &str| {
            let mut record = artifact(id, "os.usb_device", instance);
            record.parser_id = parser.into();
            record.details = serde_json::json!({
                "attributes": {
                    "device_class": class,
                    "device_instance_id": instance
                }
            });
            record.provenance = serde_json::json!({
                "techniqueId": parser,
                "locator": format!("USBSTOR\\{class}\\{instance}")
            });
            record
        };
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![
                    usb(
                        "legacy-duplicate",
                        "org.martyrdom.recent-activity",
                        "Disk&Ven_Fixture&Prod_Disk",
                        "SERIAL&0",
                    ),
                    usb(
                        "legacy-distinct",
                        "org.martyrdom.recent-activity",
                        "Disk&Ven_Fixture&Prod_Disk",
                        "OTHER&0",
                    ),
                ],
                batch_sequence: 1,
                module_run_id: Some("recent-run".into()),
                technique_id: Some("org.martyrdom.recent-activity".into()),
            })
            .unwrap();
        store
            .promote_artifact_run(
                "case",
                "source",
                "org.martyrdom.recent-activity",
                "0.1.0",
                "recent-run",
            )
            .unwrap();
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![usb(
                    "dedicated",
                    "org.martyrdom.windows.devices",
                    "disk&ven_fixture&prod_disk",
                    " serial&0 ",
                )],
                batch_sequence: 2,
                module_run_id: Some("devices-run".into()),
                technique_id: Some("org.martyrdom.windows.devices".into()),
            })
            .unwrap();
        store
            .promote_artifact_run(
                "case",
                "source",
                "org.martyrdom.windows.devices",
                "0.1.0",
                "devices-run",
            )
            .unwrap();

        let visible = store
            .list_artifacts(
                "case",
                &ArtifactQuery {
                    data_source_id: Some("source".into()),
                    artifact_type: Some("os.usb_device".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(visible.total, 2);
        assert_eq!(store.current_artifact_count("case", "source").unwrap(), 2);
        assert!(visible.items.iter().any(|row| row.id == "dedicated"));
        assert!(visible.items.iter().any(|row| row.id == "legacy-distinct"));
        assert!(visible.items.iter().all(|row| row.id != "legacy-duplicate"));
        let retained = store
            .get_artifact("case", "legacy-duplicate")
            .unwrap()
            .expect("collapsed legacy row remains available by exact ID for provenance audit");
        assert_eq!(
            retained.provenance["techniqueId"],
            "org.martyrdom.recent-activity"
        );
    }

    #[test]
    fn browser_artifact_responses_stringify_lossless_raw_timestamps() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut record = artifact("history", "web.history", "History");
        record.details = serde_json::json!({
            "attributes": {
                "raw_visit_time": 9_007_199_254_740_993_u64,
                "timestamps": {
                    "visited": {
                        "raw": 9_007_199_254_740_993_u64,
                        "sourceField": "moz_historyvisits.visit_date",
                        "epoch": "unix",
                        "unit": "microseconds",
                        "precision": "microsecond",
                        "timezone": "UTC",
                        "normalizedUtc": "2255-06-05T23:47:34.740993Z"
                    }
                }
            }
        });
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![record],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        let page = store
            .list_artifacts(
                "case",
                &ArtifactQuery {
                    artifact_type: Some("web.history".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            page.items[0].details["attributes"]["raw_visit_time"],
            serde_json::json!("9007199254740993")
        );
        assert_eq!(
            page.items[0].details["attributes"]["timestamps"]["visited"]["raw"],
            serde_json::json!("9007199254740993")
        );
    }

    #[test]
    fn high_entropy_reason_filter_is_scoped_and_cursor_bound() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mut whole = artifact(
            "entropy-whole",
            "analysis.encryption_suspected",
            "whole.bin",
        );
        whole.details = serde_json::json!({"attributes":{"detection_type":"high_entropy_file","entropy_bits_per_byte":7.99}});
        let mut regions = artifact(
            "entropy-regions",
            "analysis.encryption_suspected",
            "regions.bin",
        );
        regions.details = serde_json::json!({"attributes":{"detection_type":"high_entropy_regions","entropy_bits_per_byte":7.81}});
        let mut sqlcipher = artifact("sqlcipher", "analysis.encryption_suspected", "database.db");
        sqlcipher.details =
            serde_json::json!({"attributes":{"detection_type":"sqlcipher_candidate"}});
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![
                    whole,
                    regions,
                    sqlcipher,
                    artifact("detected", "analysis.encryption_detected", "volume"),
                ],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        let query = ArtifactQuery {
            artifact_type: Some("analysis.encryption_suspected".into()),
            analysis_reason: Some("high_entropy".into()),
            limit: Some(1),
            ..Default::default()
        };
        let first = store.list_artifacts("case", &query).unwrap();
        assert_eq!(first.total, 2);
        assert_eq!(first.items.len(), 1);
        let second = store
            .list_artifacts(
                "case",
                &ArtifactQuery {
                    cursor: first.next_cursor,
                    page: Some(2),
                    ..query.clone()
                },
            )
            .unwrap();
        assert_eq!(second.items.len(), 1);
        assert!(
            store
                .list_artifacts(
                    "case",
                    &ArtifactQuery {
                        artifact_type: Some("analysis.encryption_detected".into()),
                        analysis_reason: Some("high_entropy".into()),
                        ..Default::default()
                    }
                )
                .is_err()
        );
    }

    #[test]
    fn chromium_caches_are_not_profiles() {
        let root = "Users/Test/AppData/Local/Google/Chrome/User Data";
        for cache in [
            "GraphiteDawnCache",
            "ShaderCache",
            "GrShaderCache",
            "gpucache",
        ] {
            let path = format!("{root}/{cache}/data_0");
            assert!(detect_browser_profile(&path).is_none());
            let mut row = WebArtifactAggregate {
                data_source_id: "synthetic".into(),
                artifact_type: "browser.cache".into(),
                source_path: path,
                browser_family: "chromium".into(),
                profile: cache.into(),
                profile_name: String::new(),
                profile_path: String::new(),
                browser: String::new(),
                browser_name: String::new(),
                count: 1,
            };
            assert!(profile_from_artifact(&row, None).is_none());
            row.source_path = format!("{root}/Default/{cache}/data_0");
            assert_eq!(
                profile_from_artifact(&row, None).unwrap().profile_name,
                "Default"
            );
            row.source_path = format!("{root}/Local State");
            assert!(profile_from_artifact(&row, None).is_none());
        }
    }

    #[test]
    fn detects_supported_browser_profile_layouts() {
        for (path, family, browser, profile) in [
            (
                "Users/A/AppData/Local/Google/Chrome/User Data/Default/History",
                "chromium",
                "Google Chrome",
                "Default",
            ),
            (
                "Users/A/AppData/Local/Microsoft/Edge/User Data/Profile 1/History",
                "chromium",
                "Microsoft Edge",
                "Profile 1",
            ),
            (
                "Users/A/AppData/Local/BraveSoftware/Brave-Browser/User Data/Default/History",
                "chromium",
                "Brave",
                "Default",
            ),
            (
                "Users/A/AppData/Local/Vivaldi/User Data/Profile 2/History",
                "chromium",
                "Vivaldi",
                "Profile 2",
            ),
            (
                "Users/A/AppData/Roaming/Opera Software/Opera Stable/History",
                "chromium",
                "Opera",
                "Opera Stable",
            ),
            (
                "Users/A/Library/Application Support/Google/Chrome/Default/History",
                "chromium",
                "Google Chrome",
                "Default",
            ),
            (
                "Users/A/Library/Application Support/Microsoft Edge/Profile 3/History",
                "chromium",
                "Microsoft Edge",
                "Profile 3",
            ),
            (
                "Users/A/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/places.sqlite",
                "firefox",
                "Mozilla Firefox",
                "x.default",
            ),
            (
                "Users/A/Library/Safari/History.db",
                "safari",
                "Safari",
                "Default",
            ),
            (
                "Users/A/Library/Cookies/Cookies.binarycookies",
                "safari",
                "Safari",
                "Default",
            ),
            (
                "Users/A/Library/Preferences/com.apple.Safari.plist",
                "safari",
                "Safari",
                "Default",
            ),
        ] {
            let detected = detect_browser_profile(path).unwrap();
            assert_eq!(detected.browser_family, family);
            assert_eq!(detected.browser_name, browser);
            assert_eq!(detected.profile_name, profile);
        }
        assert!(detect_browser_profile("usr/lib/chromium/Default/History").is_none());
        assert!(detect_browser_profile("opt/google-chrome/Default/History").is_none());
        assert!(detect_browser_profile("home/a/.config/chromium/Default/History").is_some());
    }

    #[test]
    fn direct_profile_roots_and_coordinator_artifact_paths_are_canonical() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();

        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "direct-profile".into(),
                rows: vec![web_file(
                    "case",
                    "direct-profile",
                    "direct-history",
                    "History",
                )],
                batch_sequence: 1,
            })
            .unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "user-data".into(),
                rows: vec![web_file(
                    "case",
                    "user-data",
                    "default-history",
                    "Default/History",
                )],
                batch_sequence: 1,
            })
            .unwrap();

        let mut divergent = web_artifact(
            "case",
            "user-data",
            "controlled-history",
            "web.history",
            "Default/History",
        );
        divergent.source = "Profile 2/History".into();
        divergent.details = serde_json::json!({
            "attributes": {
                "browser_family": "chromium",
                "profile": "Profile 2",
                "source_path": "Profile 2/History"
            }
        });
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "user-data".into(),
                rows: vec![divergent],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();

        let sources = vec![
            source(
                "case",
                "direct-profile",
                "/Users/A/Library/Application Support/Google/Chrome/Default",
            ),
            source(
                "case",
                "user-data",
                "/Users/A/Library/Application Support/Google/Chrome",
            ),
        ];
        let tree = store.web_artifact_tree("case", &sources).unwrap();
        let direct = tree
            .profiles
            .iter()
            .find(|profile| profile.data_source_id == "direct-profile")
            .unwrap();
        assert_eq!(direct.profile_name, "Default");
        assert_eq!(direct.profile_path, ".");
        assert_eq!(direct.categories[0].web_category, "history");

        let parent = tree
            .profiles
            .iter()
            .find(|profile| profile.data_source_id == "user-data")
            .unwrap();
        assert_eq!(parent.profile_name, "Default");
        assert_eq!(parent.profile_path, "Default");
        assert_eq!(parent.artifact_count, 1);
        assert!(!tree.profiles.iter().any(|profile| {
            profile.data_source_id == "user-data" && profile.profile_name == "Profile 2"
        }));

        let direct_files = store
            .list_files(
                "case",
                &FileQuery {
                    data_source_id: Some("direct-profile".into()),
                    path_prefix: Some(".".into()),
                    web_category: Some("history".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(direct_files.total, 1);
        let parent_files = store
            .list_files(
                "case",
                &FileQuery {
                    data_source_id: Some("user-data".into()),
                    path_prefix: Some("Default".into()),
                    web_category: Some("history".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(parent_files.total, 1);

        let controlled = store
            .list_artifacts(
                "case",
                &ArtifactQuery {
                    data_source_id: Some("user-data".into()),
                    artifact_type: Some("web.history".into()),
                    profile_path: Some("Default".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(controlled.total, 1);
        let plugin_path = store
            .list_artifacts(
                "case",
                &ArtifactQuery {
                    data_source_id: Some("user-data".into()),
                    artifact_type: Some("web.history".into()),
                    profile_path: Some("Profile 2".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(plugin_path.total, 0);
    }

    fn attach_shared_profile_evidence_by_scan(
        profiles: &mut BTreeMap<String, WebProfileBuilder>,
        shared_evidence: Vec<SharedProfileEvidence>,
    ) {
        for shared in shared_evidence {
            for profile in profiles.values_mut().filter(|profile| {
                profile.data_source_id == shared.data_source_id
                    && profile.browser_family == "chromium"
                    && profile.profile_paths.iter().any(|path| {
                        parent_evidence_path(path)
                            .unwrap_or_else(|| ".".into())
                            .eq_ignore_ascii_case(&shared.profile_root)
                    })
            }) {
                profile.evidence_ids.insert(shared.id.clone());
                for category_key in &shared.categories {
                    profile
                        .category(category_key, category_label(category_key))
                        .evidence_ids
                        .insert(shared.id.clone());
                }
            }
        }
    }

    fn shared_evidence_fixture(
        profile_count: usize,
        evidence_count: usize,
    ) -> (
        BTreeMap<String, WebProfileBuilder>,
        Vec<SharedProfileEvidence>,
    ) {
        let mut profiles = BTreeMap::new();
        for index in 0..profile_count {
            let source = format!("source-{}", index % 2);
            let parent = format!("User Data {}", index % 10);
            let path = if index % 17 == 0 {
                format!("Default {index}")
            } else {
                format!("{parent}/Profile {index}")
            };
            let family = if index % 13 == 0 {
                "firefox"
            } else {
                "chromium"
            };
            let identity = BrowserProfileIdentity::new(family, "Browser", path.clone(), path);
            let mut profile = WebProfileBuilder::new(&source, &identity);
            if index % 7 == 0 && index % 17 != 0 {
                profile
                    .profile_paths
                    .insert(format!("{parent}/Alternative {index}"));
            }
            profiles.insert(identity.group_key(&source), profile);
        }
        let evidence = (0..evidence_count)
            .map(|index| SharedProfileEvidence {
                id: format!("state-{}", index / 11),
                data_source_id: format!("source-{}", index % 2),
                profile_root: if index % 19 == 0 {
                    "Unknown Root".into()
                } else if index % 17 == 0 {
                    ".".into()
                } else {
                    format!("USER DATA {}", index % 10)
                },
                categories: if index % 3 == 0 {
                    vec!["preferences", "history"]
                } else {
                    vec!["preferences"]
                },
            })
            .collect();
        (profiles, evidence)
    }

    fn assert_shared_evidence_matches_scan(
        profile_count: usize,
        evidence_count: usize,
    ) -> (u128, u128) {
        let (mut indexed, shared_evidence) = shared_evidence_fixture(profile_count, evidence_count);
        let mut scanned = indexed.clone();
        let started = std::time::Instant::now();
        attach_shared_profile_evidence_by_scan(&mut scanned, shared_evidence.clone());
        let scan_us = started.elapsed().as_micros();
        let started = std::time::Instant::now();
        attach_shared_profile_evidence(&mut indexed, shared_evidence);
        let indexed_us = started.elapsed().as_micros();
        for (key, profile) in &indexed {
            let old = scanned.get(key).unwrap();
            assert_eq!(profile.evidence_ids, old.evidence_ids, "{key}");
            assert_eq!(profile.categories.len(), old.categories.len(), "{key}");
            for (category_key, category) in &profile.categories {
                assert_eq!(
                    category.evidence_ids,
                    old.categories.get(category_key).unwrap().evidence_ids,
                    "{key}:{category_key}"
                );
            }
        }
        let indexed_output = indexed
            .into_values()
            .filter_map(WebProfileBuilder::finish)
            .collect::<Vec<_>>();
        let scanned_output = scanned
            .into_values()
            .filter_map(WebProfileBuilder::finish)
            .collect::<Vec<_>>();
        assert_eq!(
            serde_json::to_value(indexed_output).unwrap(),
            serde_json::to_value(scanned_output).unwrap()
        );
        (scan_us, indexed_us)
    }

    #[test]
    fn shared_chromium_evidence_index_matches_scanned_results() {
        assert_shared_evidence_matches_scan(180, 133);
    }

    #[test]
    #[ignore = "large synthetic scaling probe; run explicitly"]
    fn benchmark_shared_chromium_evidence_attachment() {
        for (profiles, evidence) in [(100, 100), (1_000, 1_000)] {
            let (scan_us, indexed_us) = assert_shared_evidence_matches_scan(profiles, evidence);
            println!(
                "shared evidence: profiles={profiles} files={evidence} scan={scan_us}us indexed={indexed_us}us"
            );
        }
    }

    #[test]
    fn chromium_local_state_is_split_between_real_profiles_and_filters_canonically() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "user-data".into(),
                rows: vec![
                    web_file("case", "user-data", "local-state", "LoCaL StAtE"),
                    web_file("case", "user-data", "default-history", "Default/History"),
                    web_file(
                        "case",
                        "user-data",
                        "profile-two-history",
                        "Profile 2/History",
                    ),
                ],
                batch_sequence: 1,
            })
            .unwrap();

        let mut default = web_artifact(
            "case",
            "user-data",
            "local-state-default",
            "web.preference",
            "Local State",
        );
        default.details = serde_json::json!({
            "attributes": {
                "browser_family": "chromium",
                "browser": "Google Chrome",
                "profile": "Default",
                "profile_name": "Person 1",
                "record_kind": "profile_metadata"
            }
        });
        let mut profile_two = web_artifact(
            "case",
            "user-data",
            "local-state-profile-two",
            "web.preference",
            "Local State",
        );
        profile_two.details = serde_json::json!({
            "attributes": {
                "browser_family": "chromium",
                "browser": "Google Chrome",
                "profile": "Profile 2",
                "profile_name": "Work",
                "profile_path": "Profile 2",
                "record_kind": "profile_metadata"
            }
        });
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "user-data".into(),
                rows: vec![default, profile_two],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();

        let sources = vec![source(
            "case",
            "user-data",
            "/Users/A/Library/Application Support/Google/Chrome",
        )];
        let tree = store.web_artifact_tree("case", &sources).unwrap();
        assert_eq!(tree.profiles.len(), 2);
        assert!(
            !tree
                .profiles
                .iter()
                .any(|profile| profile.profile_name.eq_ignore_ascii_case("Local State"))
        );
        for (profile_name, artifact_id) in [
            ("Default", "local-state-default"),
            ("Profile 2", "local-state-profile-two"),
        ] {
            let profile = tree
                .profiles
                .iter()
                .find(|profile| profile.profile_name == profile_name)
                .unwrap();
            assert_eq!(profile.profile_path, profile_name);
            assert_eq!(profile.artifact_count, 1);
            let preferences = profile
                .categories
                .iter()
                .find(|category| category.web_category == "preferences")
                .unwrap();
            assert_eq!(preferences.artifact_count, 1);
            assert_eq!(preferences.evidence_count, 1);

            let artifacts = store
                .list_artifacts(
                    "case",
                    &ArtifactQuery {
                        data_source_id: Some("user-data".into()),
                        artifact_type: Some("web.preference".into()),
                        profile_path: Some(profile_name.into()),
                        ..Default::default()
                    },
                )
                .unwrap();
            assert_eq!(artifacts.total, 1);
            assert_eq!(artifacts.items[0].id, artifact_id);

            let files = store
                .list_files(
                    "case",
                    &FileQuery {
                        data_source_id: Some("user-data".into()),
                        path_prefix: Some(profile_name.into()),
                        web_category: Some("preferences".into()),
                        ..Default::default()
                    },
                )
                .unwrap();
            assert_eq!(files.total, 1);
            assert_eq!(files.items[0].id, "local-state");
        }
    }

    #[test]
    fn mixed_case_supported_evidence_is_discovered_and_searches_stay_chromium_only() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let chrome = "Users/A/AppData/Local/Google/Chrome/User Data/Default";
        let firefox = "Users/A/AppData/Roaming/Mozilla/Firefox/Profiles/a.default";
        let safari = "Users/A/Library/Safari";
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![
                    web_file(
                        "case",
                        "source",
                        "bookmarks-backup",
                        &format!("{chrome}/bOoKmArKs.BaK"),
                    ),
                    web_file(
                        "case",
                        "source",
                        "network-cookies",
                        &format!("{chrome}/NeTwOrK CoOkIeS"),
                    ),
                    web_file(
                        "case",
                        "source",
                        "chrome-session",
                        &format!("{chrome}/sEsSiOn"),
                    ),
                    web_file("case", "source", "chrome-tabs", &format!("{chrome}/TaBs")),
                    web_file(
                        "case",
                        "source",
                        "chrome-history",
                        &format!("{chrome}/HiStOrY"),
                    ),
                    web_file(
                        "case",
                        "source",
                        "firefox-history",
                        &format!("{firefox}/PlAcEs.SqLiTe"),
                    ),
                    web_file(
                        "case",
                        "source",
                        "safari-history",
                        &format!("{safari}/HiStOrY.Db"),
                    ),
                    web_file(
                        "case",
                        "source",
                        "safari-browser-state",
                        &format!("{safari}/bRoWsErStAtE.Db"),
                    ),
                    web_file(
                        "case",
                        "source",
                        "safari-tabs",
                        &format!("{safari}/SaFaRiTaBs.Db"),
                    ),
                    web_file(
                        "case",
                        "source",
                        "safari-cloud-tabs",
                        &format!("{safari}/ClOuDtAbS.Db"),
                    ),
                    web_file(
                        "case",
                        "source",
                        "safari-preferences",
                        "Users/A/Library/Preferences/SaFaRiPrEfErEnCeS.PlIsT",
                    ),
                ],
                batch_sequence: 1,
            })
            .unwrap();

        let tree = store.web_artifact_tree("case", &[]).unwrap();
        let chrome_profile = tree
            .profiles
            .iter()
            .find(|profile| profile.profile_path == chrome)
            .unwrap();
        for category in ["bookmarks", "cookies", "sessions", "tabs", "searches"] {
            assert!(
                chrome_profile
                    .categories
                    .iter()
                    .any(|candidate| candidate.web_category == category)
            );
        }
        let safari_profile = tree
            .profiles
            .iter()
            .find(|profile| profile.browser_family == "safari")
            .unwrap();
        for category in ["sessions", "tabs", "preferences"] {
            assert!(
                safari_profile
                    .categories
                    .iter()
                    .any(|candidate| candidate.web_category == category)
            );
        }

        for (profile_path, expected) in [(chrome, 1), (firefox, 0), (safari, 0)] {
            let searches = store
                .list_files(
                    "case",
                    &FileQuery {
                        data_source_id: Some("source".into()),
                        path_prefix: Some(profile_path.into()),
                        web_category: Some("searches".into()),
                        ..Default::default()
                    },
                )
                .unwrap();
            assert_eq!(searches.total, expected);
        }
    }

    #[test]
    fn firefox_split_stores_group_on_windows_macos_and_linux() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mac_primary = "Users/A/Library/Application Support/Firefox/Profiles/mac.default";
        let mac_cache = "Users/A/Library/Caches/Firefox/Profiles/mac.default";
        let linux_primary = "home/a/.mozilla/firefox/linux.default";
        let linux_cache = "home/a/.cache/mozilla/firefox/linux.default";
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![
                    web_file(
                        "case",
                        "source",
                        "mac-history",
                        &format!("{mac_primary}/places.sqlite"),
                    ),
                    web_file(
                        "case",
                        "source",
                        "mac-cache",
                        &format!("{mac_cache}/cache2/entries/001"),
                    ),
                    web_file(
                        "case",
                        "source",
                        "linux-history",
                        &format!("{linux_primary}/places.sqlite"),
                    ),
                    web_file(
                        "case",
                        "source",
                        "linux-cache",
                        &format!("{linux_cache}/cache2/entries/002"),
                    ),
                ],
                batch_sequence: 1,
            })
            .unwrap();

        let tree = store.web_artifact_tree("case", &[]).unwrap();
        assert_eq!(tree.profiles.len(), 2);
        let mac = tree
            .profiles
            .iter()
            .find(|profile| profile.profile_name == "mac.default")
            .unwrap();
        assert_eq!(mac.profile_path, mac_primary);
        assert_eq!(mac.profile_paths.len(), 2);
        let linux = tree
            .profiles
            .iter()
            .find(|profile| profile.profile_name == "linux.default")
            .unwrap();
        assert_eq!(linux.profile_path, linux_primary);
        assert_eq!(linux.profile_paths.len(), 2);

        for (profile_path, expected_id) in
            [(mac_primary, "mac-cache"), (linux_primary, "linux-cache")]
        {
            let cache = store
                .list_files(
                    "case",
                    &FileQuery {
                        data_source_id: Some("source".into()),
                        path_prefix: Some(profile_path.into()),
                        web_category: Some("cache".into()),
                        ..Default::default()
                    },
                )
                .unwrap();
            assert_eq!(cache.total, 1);
            assert_eq!(cache.items[0].id, expected_id);
        }
    }

    #[test]
    fn relative_firefox_and_safari_split_stores_group_without_leading_slashes() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let firefox_roaming = "AppData/Roaming/Mozilla/Firefox/Profiles/x.default-release";
        let firefox_local = "AppData/Local/Mozilla/Firefox/Profiles/x.default-release";
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                rows: vec![
                    web_file(
                        "case",
                        "source",
                        "ff-places",
                        &format!("{firefox_roaming}/places.sqlite"),
                    ),
                    web_file(
                        "case",
                        "source",
                        "ff-cache",
                        &format!("{firefox_local}/Cache/data_0"),
                    ),
                    web_file(
                        "case",
                        "source",
                        "safari-history",
                        "Library/Safari/History.db",
                    ),
                    web_file(
                        "case",
                        "source",
                        "safari-cache",
                        "Library/Caches/com.apple.Safari/Cache.db",
                    ),
                    web_file(
                        "case",
                        "source",
                        "safari-cookies",
                        "Library/Cookies/Cookies.binarycookies",
                    ),
                    web_file(
                        "case",
                        "source",
                        "safari-preferences",
                        "Library/Preferences/com.apple.Safari.plist",
                    ),
                    web_file(
                        "case",
                        "source",
                        "safari-session",
                        "Library/Safari/LastSession.plist",
                    ),
                    web_file(
                        "case",
                        "source",
                        "safari-saved-state",
                        "Library/Saved Application State/com.apple.Safari.savedState/windows.plist",
                    ),
                ],
                batch_sequence: 1,
            })
            .unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "library-root".into(),
                rows: vec![
                    web_file(
                        "case",
                        "library-root",
                        "root-safari-history",
                        "Safari/History.db",
                    ),
                    web_file(
                        "case",
                        "library-root",
                        "root-safari-cookies",
                        "Cookies/Cookies.binarycookies",
                    ),
                    web_file(
                        "case",
                        "library-root",
                        "root-safari-cache",
                        "Caches/com.apple.Safari/Cache.db",
                    ),
                ],
                batch_sequence: 1,
            })
            .unwrap();

        let sources = vec![source("case", "library-root", "/Users/A/Library")];
        let tree = store.web_artifact_tree("case", &sources).unwrap();
        assert_eq!(tree.profiles.len(), 3);
        let firefox = tree
            .profiles
            .iter()
            .find(|profile| profile.browser_family == "firefox")
            .unwrap();
        assert_eq!(firefox.profile_paths.len(), 2);
        assert_eq!(firefox.profile_path, firefox_roaming);
        let safari = tree
            .profiles
            .iter()
            .find(|profile| {
                profile.browser_family == "safari" && profile.data_source_id == "source"
            })
            .unwrap();
        assert_eq!(safari.profile_path, "Library/Safari");
        assert_eq!(safari.profile_paths.len(), 5);
        for category in ["cookies", "preferences", "sessions", "cache"] {
            assert!(
                safari
                    .categories
                    .iter()
                    .any(|candidate| candidate.web_category == category)
            );
        }

        let firefox_cache = store
            .list_files(
                "case",
                &FileQuery {
                    data_source_id: Some("source".into()),
                    path_prefix: Some(firefox_roaming.into()),
                    web_category: Some("cache".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(firefox_cache.total, 1);
        let library_safari = tree
            .profiles
            .iter()
            .find(|profile| profile.data_source_id == "library-root")
            .unwrap();
        assert_eq!(library_safari.profile_path, "Safari");
        assert_eq!(library_safari.profile_paths.len(), 3);

        let safari_cookies = store
            .list_files(
                "case",
                &FileQuery {
                    data_source_id: Some("source".into()),
                    path_prefix: Some("Library/Safari".into()),
                    web_category: Some("cookies".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(safari_cookies.total, 1);
        let root_safari_cookies = store
            .list_files(
                "case",
                &FileQuery {
                    data_source_id: Some("library-root".into()),
                    path_prefix: Some("Safari".into()),
                    web_category: Some("cookies".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(root_safari_cookies.total, 1);
    }

    #[test]
    fn web_tree_groups_profiles_counts_evidence_and_scopes_filters() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
        store.initialize().unwrap();

        let chrome_default = "Users/Alice/AppData/Local/Google/Chrome/User Data/Default";
        let chrome_profile_two = "Users/Alice/AppData/Local/Google/Chrome/User Data/Profile 2";
        let firefox_roaming =
            "USERS/Jimmy Wilson/AppData/Roaming/Mozilla/Firefox/Profiles/8pp14cbi.default";
        let firefox_local =
            "USERS/Jimmy Wilson/AppData/Local/Mozilla/Firefox/Profiles/8pp14cbi.default";

        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source-a".into(),
                rows: vec![
                    web_file(
                        "case",
                        "source-a",
                        "chrome-history",
                        &format!("{chrome_default}/History"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "chrome-favicons",
                        &format!("{chrome_default}/Favicons"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "chrome-cache-1",
                        &format!("{chrome_default}/Cache/data_0"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "chrome-cache-2",
                        &format!("{chrome_default}/Cache/data_1"),
                    ),
                    web_directory(
                        "case",
                        "source-a",
                        "chrome-cache-directory",
                        &format!("{chrome_default}/Cache/fake-directory"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "chrome-preferences",
                        &format!("{chrome_default}/Preferences"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "chrome-extension-state",
                        &format!("{chrome_default}/Extension State/000003.log"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "chrome-top-sites",
                        &format!("{chrome_default}/Top Sites"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "chrome-shortcuts",
                        &format!("{chrome_default}/Shortcuts"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "chrome-media-history",
                        &format!("{chrome_default}/Media History"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "chrome-service-worker",
                        &format!("{chrome_default}/Service Worker/Database/000003.log"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "chrome-notifications",
                        &format!("{chrome_default}/Platform Notifications/000003.log"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "chrome-network-state",
                        &format!("{chrome_default}/Network Persistent State"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "chrome-transport-security",
                        &format!("{chrome_default}/TransportSecurity"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "chrome-bookmarks",
                        &format!("{chrome_profile_two}/Bookmarks"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "firefox-places",
                        &format!("{firefox_roaming}/places.sqlite"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "firefox-cookies",
                        &format!("{firefox_roaming}/cookies.sqlite"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "firefox-session",
                        &format!("{firefox_roaming}/sessionstore.js"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "firefox-storage",
                        &format!("{firefox_roaming}/webappsstore.sqlite"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "firefox-login",
                        &format!("{firefox_roaming}/signons.sqlite"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "firefox-permissions",
                        &format!("{firefox_roaming}/permissions.sqlite"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "firefox-extensions",
                        &format!("{firefox_roaming}/extensions.json"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "firefox-addons",
                        &format!("{firefox_roaming}/addons.json"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "firefox-notifications",
                        &format!("{firefox_roaming}/notificationstore.json"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "firefox-transport-security",
                        &format!("{firefox_roaming}/SiteSecurityServiceState.txt"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "firefox-cache",
                        &format!("{firefox_local}/Cache/_CACHE_001_"),
                    ),
                    web_file(
                        "case",
                        "source-a",
                        "system-cache",
                        "Windows/System32/config/systemprofile/AppData/Local/Cache/data_0",
                    ),
                ],
                batch_sequence: 1,
            })
            .unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source-b".into(),
                rows: vec![web_file(
                    "case",
                    "source-b",
                    "other-source-history",
                    &format!("{chrome_default}/History"),
                )],
                batch_sequence: 1,
            })
            .unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "other-case".into(),
                source_id: "other-case-source".into(),
                rows: vec![web_file(
                    "other-case",
                    "other-case-source",
                    "other-case-history",
                    &format!("{chrome_default}/History"),
                )],
                batch_sequence: 1,
            })
            .unwrap();

        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source-a".into(),
                rows: vec![
                    web_artifact(
                        "case",
                        "source-a",
                        "history-1",
                        "web.history",
                        &format!("{chrome_default}/History"),
                    ),
                    web_artifact(
                        "case",
                        "source-a",
                        "history-2",
                        "web.history",
                        &format!("{chrome_default}/History"),
                    ),
                    web_artifact(
                        "case",
                        "source-a",
                        "preference-1",
                        "web.preference",
                        &format!("{chrome_default}/Preferences"),
                    ),
                    web_artifact(
                        "case",
                        "source-a",
                        "top-site-1",
                        "web.top_site",
                        &format!("{chrome_default}/Top Sites"),
                    ),
                    web_artifact(
                        "case",
                        "source-a",
                        "bookmark-1",
                        "web.bookmark",
                        &format!("{chrome_profile_two}/Bookmarks"),
                    ),
                    web_artifact(
                        "case",
                        "source-a",
                        "firefox-history",
                        "web.history",
                        &format!("{firefox_roaming}/places.sqlite"),
                    ),
                ],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "case".into(),
                source_id: "source-b".into(),
                rows: vec![web_artifact(
                    "case",
                    "source-b",
                    "other-source-artifact",
                    "web.history",
                    &format!("{chrome_default}/History"),
                )],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
        store
            .append_artifact_batch(&ArtifactBatch {
                case_id: "other-case".into(),
                source_id: "other-case-source".into(),
                rows: vec![web_artifact(
                    "other-case",
                    "other-case-source",
                    "other-case-artifact",
                    "web.history",
                    &format!("{chrome_default}/History"),
                )],
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();

        let tree = store.web_artifact_tree("case", &[]).unwrap();
        let serialized_tree = serde_json::to_value(&tree).unwrap();
        assert!(
            serialized_tree["profiles"][0]["categories"][0]
                .get("webCategory")
                .is_some()
        );
        assert_eq!(tree.profiles.len(), 4);
        assert!(tree.profiles.iter().all(|profile| {
            profile.data_source_id == "source-a" || profile.data_source_id == "source-b"
        }));

        let default = tree
            .profiles
            .iter()
            .find(|profile| {
                profile.data_source_id == "source-a"
                    && profile.browser_name == "Google Chrome"
                    && profile.profile_name == "Default"
            })
            .unwrap();
        assert_eq!(default.artifact_count, 4);
        assert_eq!(default.evidence_count, 13);
        let history = default
            .categories
            .iter()
            .find(|category| category.label == "History")
            .unwrap();
        assert_eq!(history.web_category, "history");
        assert_eq!(history.artifact_count, 2);
        assert_eq!(history.evidence_count, 1);
        assert_eq!(history.view, "artifacts");
        let favicons = default
            .categories
            .iter()
            .find(|category| category.label == "Favicons")
            .unwrap();
        assert_eq!(favicons.artifact_count, 0);
        assert_eq!(favicons.evidence_count, 1);
        assert_eq!(favicons.artifact_type.as_deref(), Some("web.favicon"));
        assert_eq!(favicons.view, "artifacts");
        let preferences = default
            .categories
            .iter()
            .find(|category| category.label == "Preferences")
            .unwrap();
        assert_eq!(preferences.artifact_type.as_deref(), Some("web.preference"));
        assert_eq!(preferences.artifact_count, 1);
        assert_eq!(preferences.evidence_count, 1);
        let top_sites = default
            .categories
            .iter()
            .find(|category| category.label == "Top sites")
            .unwrap();
        assert_eq!(top_sites.artifact_type.as_deref(), Some("web.top_site"));
        for label in [
            "Permissions",
            "Site settings",
            "Extensions",
            "Shortcuts",
            "Media history",
            "Service workers",
            "Notifications",
            "Network state",
            "Transport security",
        ] {
            assert!(
                default
                    .categories
                    .iter()
                    .any(|category| category.label == label)
            );
        }

        let firefox = tree
            .profiles
            .iter()
            .find(|profile| profile.browser_family == "firefox")
            .unwrap();
        assert_eq!(firefox.profile_path, firefox_roaming);
        assert_eq!(firefox.profile_paths.len(), 2);
        assert_eq!(firefox.evidence_count, 11);
        for label in [
            "History",
            "Downloads",
            "Bookmarks",
            "Cookies",
            "Logins",
            "Favicons",
            "Cache",
            "Sessions",
            "Tabs",
            "Storage",
            "Permissions",
            "Site settings",
            "Extensions",
            "Add-ons",
            "Notifications",
            "Transport security",
        ] {
            assert!(
                firefox
                    .categories
                    .iter()
                    .any(|category| category.label == label)
            );
        }
        assert_eq!(
            firefox
                .categories
                .iter()
                .find(|category| category.label == "Cache")
                .unwrap()
                .evidence_count,
            1
        );
        let empty_downloads = firefox
            .categories
            .iter()
            .find(|category| category.label == "Downloads")
            .unwrap();
        assert_eq!(
            empty_downloads.artifact_type.as_deref(),
            Some("web.download")
        );
        assert_eq!(empty_downloads.artifact_count, 0);
        assert_eq!(empty_downloads.view, "artifacts");
        let service_workers = default
            .categories
            .iter()
            .find(|category| category.label == "Service workers")
            .unwrap();
        assert_eq!(service_workers.artifact_type, None);
        assert_eq!(service_workers.view, "files");
        assert!(
            !tree
                .profiles
                .iter()
                .any(|profile| { profile.profile_path.contains("systemprofile") })
        );

        let history_page = store
            .list_artifacts(
                "case",
                &ArtifactQuery {
                    data_source_id: Some("source-a".into()),
                    artifact_type: Some("web.history".into()),
                    profile_path: Some(chrome_default.into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(history_page.total, 2);
        assert!(
            history_page
                .items
                .iter()
                .all(|item| item.id.starts_with("history-"))
        );

        let first_history = store
            .list_artifacts(
                "case",
                &ArtifactQuery {
                    page: Some(1),
                    limit: Some(1),
                    data_source_id: Some("source-a".into()),
                    artifact_type: Some("web.history".into()),
                    profile_path: Some(chrome_default.into()),
                    ..Default::default()
                },
            )
            .unwrap();
        let mismatched_artifact_cursor = store.list_artifacts(
            "case",
            &ArtifactQuery {
                cursor: first_history.next_cursor,
                page: Some(2),
                limit: Some(1),
                data_source_id: Some("source-a".into()),
                artifact_type: Some("web.history".into()),
                profile_path: Some(firefox_roaming.into()),
                ..Default::default()
            },
        );
        assert!(matches!(
            mismatched_artifact_cursor,
            Err(AppError::BadRequest(_))
        ));

        let firefox_cache = store
            .list_files(
                "case",
                &FileQuery {
                    data_source_id: Some("source-a".into()),
                    path_prefix: Some(firefox_roaming.into()),
                    web_category: Some("cache".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(firefox_cache.total, 1);
        assert_eq!(firefox_cache.items[0].id, "firefox-cache");

        let service_workers = store
            .list_files(
                "case",
                &FileQuery {
                    data_source_id: Some("source-a".into()),
                    path_prefix: Some(chrome_default.into()),
                    web_category: Some("service_workers".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(service_workers.total, 1);
        assert_eq!(service_workers.items[0].id, "chrome-service-worker");

        let first_cache = store
            .list_files(
                "case",
                &FileQuery {
                    page: Some(1),
                    limit: Some(1),
                    data_source_id: Some("source-a".into()),
                    path_prefix: Some(chrome_default.into()),
                    web_category: Some("cache".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(first_cache.total, 2);
        assert!(first_cache.items.iter().all(|file| file.kind == "file"));
        let directory_category = store.list_files(
            "case",
            &FileQuery {
                data_source_id: Some("source-a".into()),
                path_prefix: Some(chrome_default.into()),
                web_category: Some("cache".into()),
                kind: Some("directory".into()),
                ..Default::default()
            },
        );
        assert!(matches!(directory_category, Err(AppError::BadRequest(_))));
        let mismatched_file_cursor = store.list_files(
            "case",
            &FileQuery {
                cursor: first_cache.next_cursor,
                page: Some(2),
                limit: Some(1),
                data_source_id: Some("source-a".into()),
                path_prefix: Some(chrome_default.into()),
                web_category: Some("favicons".into()),
                ..Default::default()
            },
        );
        assert!(matches!(
            mismatched_file_cursor,
            Err(AppError::BadRequest(_))
        ));

        let system_cache = store.list_files(
            "case",
            &FileQuery {
                data_source_id: Some("source-a".into()),
                path_prefix: Some("Windows/System32/config/systemprofile".into()),
                web_category: Some("cache".into()),
                ..Default::default()
            },
        );
        assert!(matches!(system_cache, Err(AppError::BadRequest(_))));

        let other_case_tree = store.web_artifact_tree("other-case", &[]).unwrap();
        assert_eq!(other_case_tree.profiles.len(), 1);
        assert_eq!(
            other_case_tree.profiles[0].data_source_id,
            "other-case-source"
        );
    }

    #[test]
    #[ignore = "requires MARTYRDOM_BENCHMARK_ANALYTICS_BACKUP from a consistent, immutable backup"]
    fn benchmark_duckdb_connection_open_on_isolated_backup() {
        use std::time::Instant;

        let backup = std::env::var_os("MARTYRDOM_BENCHMARK_ANALYTICS_BACKUP")
            .expect("set MARTYRDOM_BENCHMARK_ANALYTICS_BACKUP to an immutable backup");
        let workspace = tempdir().unwrap();
        let snapshot = workspace.path().join("snapshot.duckdb");
        std::fs::copy(backup, &snapshot).unwrap();
        let persistent = Connection::open(&snapshot).unwrap();
        let mut reopened = Vec::new();
        let mut cloned = Vec::new();
        let mut reused = Vec::new();
        for _ in 0..100 {
            let start = Instant::now();
            let connection = Connection::open(&snapshot).unwrap();
            let _: i32 = connection
                .query_row("SELECT 1", [], |row| row.get(0))
                .unwrap();
            reopened.push(start.elapsed());

            let start = Instant::now();
            let connection = persistent.try_clone().unwrap();
            let _: i32 = connection
                .query_row("SELECT 1", [], |row| row.get(0))
                .unwrap();
            cloned.push(start.elapsed());

            let start = Instant::now();
            let _: i32 = persistent
                .query_row("SELECT 1", [], |row| row.get(0))
                .unwrap();
            reused.push(start.elapsed());
        }
        for (label, durations) in [
            ("reopen", &mut reopened),
            ("clone", &mut cloned),
            ("reuse", &mut reused),
        ] {
            durations.sort_unstable();
            println!("{label}: p50 {:?}, p95 {:?}", durations[49], durations[94]);
        }
    }

    #[test]
    fn streaming_file_batch_checksum_matches_materialized_canonical_json() {
        let rows: Vec<FileRecord> = (0..120)
            .map(|index| {
                let mut record = file(&format!("file-{index:04}"), &format!("doc-{index}.bin"));
                record.path = format!("Users/alice/dir-{index}/doc-{index}.bin");
                record.size = Some(index as u64 * 1024 + 17);
                record.tags = if index % 5 == 0 {
                    vec!["Notable".into()]
                } else {
                    Vec::new()
                };
                record
            })
            .collect();
        let batch = FileBatch {
            case_id: "case".into(),
            source_id: "source".into(),
            batch_sequence: 7,
            rows,
        };
        let materialized = OutboxAnalyticsBatch::for_payload(
            "job-1",
            batch.batch_sequence,
            &canonical_file_batch(&batch, "job-1").unwrap(),
            &batch.case_id,
            &batch.source_id,
            "job-1",
            "files",
            batch.rows.len() as u64,
            serde_json::json!({"files": batch.rows.len()}),
        )
        .unwrap();
        let streamed = OutboxAnalyticsBatch::for_json(
            "job-1",
            batch.batch_sequence,
            &canonical_file_batch_payload(&batch, "job-1"),
            &batch.case_id,
            &batch.source_id,
            "job-1",
            "files",
            batch.rows.len() as u64,
            serde_json::json!({"files": batch.rows.len()}),
        )
        .unwrap();
        assert_eq!(streamed, materialized);
    }

    #[test]
    fn web_evidence_path_regex_matches_all_legacy_like_patterns() {
        const LEGACY_LIKE_SQL: &str = "(\
            lower(relative_path) LIKE '%/cache/%' OR lower(relative_path) LIKE '%/cache2/%' OR \
            lower(relative_path) LIKE '%/code cache/%' OR lower(relative_path) LIKE '%/gpucache/%' OR \
            lower(relative_path) LIKE '%/network cache/%' OR lower(relative_path) LIKE '%/sessions/%' OR \
            lower(relative_path) LIKE '%/sessionstore-backups/%' OR \
            lower(relative_path) LIKE '%/local storage/%' OR \
            lower(relative_path) LIKE '%/localstorage/%' OR \
            lower(relative_path) LIKE '%/session storage/%' OR lower(relative_path) LIKE '%/indexeddb/%' OR \
            lower(relative_path) LIKE '%/storage/%' OR lower(relative_path) LIKE '%/databases/%' OR \
            lower(relative_path) LIKE '%/webstorage/%' OR lower(relative_path) LIKE '%/websitedata/%' OR \
            lower(relative_path) LIKE '%/extensions/%' OR lower(relative_path) LIKE '%/extension state/%' OR \
            lower(relative_path) LIKE '%/extension rules/%' OR \
            lower(relative_path) LIKE '%/local extension settings/%' OR \
            lower(relative_path) LIKE '%/managed extension settings/%' OR \
            lower(relative_path) LIKE '%/sync extension settings/%' OR \
            lower(relative_path) LIKE '%/service worker/%' OR \
            lower(relative_path) LIKE '%/serviceworkers/%' OR \
            lower(relative_path) LIKE '%/platform notifications/%' OR \
            lower(relative_path) LIKE '%/notifications/%' OR \
            lower(relative_path) LIKE '%/com.apple.safari.savedstate/%' OR \
            lower(relative_path) LIKE '%.safariextension/info.plist' OR \
            lower(relative_path) LIKE '%.appex/contents/info.plist'\
        )";
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch("CREATE TABLE paths (relative_path VARCHAR NOT NULL);")
            .unwrap();
        let samples = [
            "a/Cache/data",
            "a/cache2/entry",
            "a/Code Cache/js/0",
            "a/GPUCache/f_0",
            "a/Network Cache/x",
            "a/Sessions/Session_1",
            "a/sessionstore-backups/recovery.jsonlz4",
            "a/Local Storage/leveldb/000001.ldb",
            "a/LocalStorage/x",
            "a/Session Storage/000003.log",
            "a/IndexedDB/site.blob",
            "a/storage/default/x",
            "a/databases/db",
            "a/WebStorage/db",
            "a/WebsiteData/x",
            "a/Extensions/abc/manifest.json",
            "a/Extension State/000001.log",
            "a/Extension Rules/000001.log",
            "a/Local Extension Settings/abc/000001.log",
            "a/Managed Extension Settings/abc/000001.log",
            "a/Sync Extension Settings/abc/000001.log",
            "a/Service Worker/CacheStorage/x",
            "a/ServiceWorkers/x",
            "a/Platform Notifications/000001.log",
            "a/Notifications/x",
            "Users/a/Library/Saved Application State/com.apple.Safari.savedState/data.data",
            "Users/a/Library/Safari/Extensions/Foo.safariextension/Info.plist",
            "Foo.safariextension/Info.plist",
            "Applications/App.app/PlugIns/Ext.appex/Contents/Info.plist",
            "Ext.appex/Contents/Info.plist",
            // Negative edge cases
            "cache/no-leading-slash",
            "a/cache",
            "a/mycache/x",
            "a/cache3/x",
            "a/comXappleXsafariXsavedstate/x",
            "a/fooXsafariextension/infoXplist",
            "a/foo.safariextension/info.plist.bak",
            "a/foo.appex/contents/info.plist/extra",
            "Users/alice/Documents/report.pdf",
        ];
        for path in samples {
            connection
                .execute("INSERT INTO paths VALUES (?)", [path])
                .unwrap();
        }
        let sql = format!(
            "SELECT relative_path, ({LEGACY_LIKE_SQL}) AS legacy, ({WEB_EVIDENCE_PATH_SQL}) AS regex FROM paths"
        );
        let mut statement = connection.prepare(&sql).unwrap();
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, bool>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            })
            .unwrap();
        for row in rows {
            let (path, legacy, regex) = row.unwrap();
            assert_eq!(regex, legacy, "mismatch for path {path:?}");
        }
    }

    #[test]
    fn scan_candidate_files_matches_filtered_candidate_file_page() {
        let temp = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(temp.path().join("candidates.duckdb"));
        store.initialize().unwrap();
        let mut dir = file("00", "dir");
        dir.kind = "directory".into();
        let mut deleted = file("01", "beta.txt");
        deleted.allocation = "deleted".into();
        let mut no_size = file("02", "alpha.txt");
        no_size.size = None;
        let mut allocated = file("03", "Zeta.txt");
        allocated.size = Some(42);
        let mut derived = file("04", "alpha.txt");
        derived.allocation = "derived".into();
        derived.size = Some(10);
        derived.derivation_depth = 1;
        store
            .append_file_batch(&FileBatch {
                case_id: "case".into(),
                source_id: "source".into(),
                batch_sequence: 1,
                rows: vec![dir, deleted, no_size, allocated, derived],
            })
            .unwrap();

        let mut streamed_ids = Vec::new();
        store
            .scan_candidate_files("case", "source", |record| {
                streamed_ids.push(record.id);
                Ok(())
            })
            .unwrap();
        assert_eq!(streamed_ids, vec!["04", "03"]);

        let dyn_store: DynAnalyticsStore = Arc::new(store);
        let mut trait_ids = Vec::new();
        dyn_store
            .scan_candidate_files("case", "source", &mut |record| {
                trait_ids.push(record.id);
                Ok(())
            })
            .unwrap();
        assert_eq!(trait_ids, streamed_ids);
    }

    #[test]
    fn raw_timestamp_key_matcher_matches_lowercase_rules() {
        for key in [
            "",
            "raw",
            "raw_",
            "RAW_ts",
            "ts_raw",
            "TS_RAW",
            "a_raw_b",
            "A_RaW_B",
            "rawfiletime",
            "RawFileTime",
            "RAW_FILETIME",
            "drawer",
            "timestamp",
            "é_RAW",
        ] {
            let normalized = key.to_ascii_lowercase();
            let expected = normalized.starts_with("raw_")
                || normalized.ends_with("_raw")
                || normalized.contains("_raw_")
                || normalized == "rawfiletime"
                || normalized == "raw_filetime";
            assert_eq!(is_raw_timestamp_key(key), expected, "key={key:?}");
        }
    }

    #[test]
    fn mixed_artifact_batches_and_bulk_promotion_are_atomic_and_current() {
        let dir = tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(dir.path().join("analytics.duckdb"));
        store.initialize().unwrap();

        let mk_row = |id: &str, parser: &str| ArtifactRecord {
            id: id.into(),
            case_id: "CASE1".into(),
            data_source_id: "SRC1".into(),
            file_id: Some("F1".into()),
            artifact_type: "test.item".into(),
            title: id.into(),
            value: id.into(),
            source: "a.txt".into(),
            timestamp: None,
            domain: None,
            details: serde_json::json!({"k": id}),
            parser_id: parser.into(),
            parser_version: "1.0.0".into(),
            provenance: serde_json::json!({}),
        };

        let batches = vec![
            ArtifactBatch {
                case_id: "CASE1".into(),
                source_id: "SRC1".into(),
                rows: vec![mk_row("A1", "org.martyrdom.alpha")],
                batch_sequence: 1,
                module_run_id: Some("RUN_A1".into()),
                technique_id: Some("org.martyrdom.alpha".into()),
            },
            ArtifactBatch {
                case_id: "CASE1".into(),
                source_id: "SRC1".into(),
                rows: vec![
                    mk_row("B1", "org.martyrdom.beta"),
                    mk_row("B2", "org.martyrdom.beta"),
                ],
                batch_sequence: 2,
                module_run_id: Some("RUN_B1".into()),
                technique_id: Some("org.martyrdom.beta".into()),
            },
        ];

        let commits = store.append_mixed_artifact_batches(&batches).unwrap();
        assert_eq!(commits.len(), 2);
        assert_eq!(commits[0].rows, 1);
        assert_eq!(commits[1].rows, 2);
        assert_eq!(store.current_artifact_count("CASE1", "SRC1").unwrap(), 0);

        store
            .promote_artifact_runs_bulk(
                "CASE1",
                "SRC1",
                &[
                    ("org.martyrdom.alpha".into(), "1.0.0".into(), "RUN_A1".into()),
                    ("org.martyrdom.beta".into(), "1.0.0".into(), "RUN_B1".into()),
                ],
            )
            .unwrap();
        assert_eq!(store.current_artifact_count("CASE1", "SRC1").unwrap(), 3);

        // Superseding alpha in a new run must flip old RUN_A1 off and new RUN_A2 on, leaving beta intact.
        store
            .append_mixed_artifact_batches(&[ArtifactBatch {
                case_id: "CASE1".into(),
                source_id: "SRC1".into(),
                rows: vec![
                    mk_row("A2", "org.martyrdom.alpha"),
                    mk_row("A3", "org.martyrdom.alpha"),
                ],
                batch_sequence: 3,
                module_run_id: Some("RUN_A2".into()),
                technique_id: Some("org.martyrdom.alpha".into()),
            }])
            .unwrap();
        store
            .promote_artifact_runs_bulk(
                "CASE1",
                "SRC1",
                &[("org.martyrdom.alpha".into(), "1.0.0".into(), "RUN_A2".into())],
            )
            .unwrap();
        assert_eq!(store.current_artifact_count("CASE1", "SRC1").unwrap(), 4);

        // High batch_sequence ahead of watermark must be reflected by max_batch_sequence(),
        // and replaying an already-committed batch_sequence in append_mixed_artifact_batches
        // must be idempotent without throwing a UNIQUE constraint violation.
        let high_commits = store
            .append_mixed_artifact_batches(&[ArtifactBatch {
                case_id: "CASE1".into(),
                source_id: "SRC1".into(),
                rows: vec![mk_row("A4", "org.martyrdom.alpha")],
                batch_sequence: 500,
                module_run_id: Some("RUN_A3".into()),
                technique_id: Some("org.martyrdom.alpha".into()),
            }])
            .unwrap();
        assert_eq!(high_commits.len(), 1);
        assert!(!high_commits[0].duplicate);
        assert!(store.max_batch_sequence() >= 500);
        assert!(store.max_batch_sequence() > store.watermark());

        let replay_commits = store
            .append_mixed_artifact_batches(&[
                ArtifactBatch {
                    case_id: "CASE1".into(),
                    source_id: "SRC1".into(),
                    rows: vec![mk_row("A4_DUP", "org.martyrdom.alpha")],
                    batch_sequence: 500,
                    module_run_id: Some("RUN_A3".into()),
                    technique_id: Some("org.martyrdom.alpha".into()),
                },
                ArtifactBatch {
                    case_id: "CASE1".into(),
                    source_id: "SRC1".into(),
                    rows: vec![mk_row("A5", "org.martyrdom.alpha")],
                    batch_sequence: 501,
                    module_run_id: Some("RUN_A3".into()),
                    technique_id: Some("org.martyrdom.alpha".into()),
                },
            ])
            .unwrap();
        assert_eq!(replay_commits.len(), 2);
        assert!(replay_commits[0].duplicate);
        assert_eq!(replay_commits[0].rows, 0);
        assert!(!replay_commits[1].duplicate);
        assert_eq!(replay_commits[1].rows, 1);
    }

    #[test]
    fn duckdb_config_prune_and_compaction_preserve_live_data_and_shrink_file() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("analytics.duckdb");
        let store = DuckDbAnalyticsStore::new(&db_path);
        store.initialize().unwrap();

        // Verify DuckDB config settings are applied on connect.
        {
            let conn = store.connect().unwrap();
            let preserve_order: String = conn
                .query_row(
                    "SELECT value FROM duckdb_settings() WHERE name = 'preserve_insertion_order'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(preserve_order.to_ascii_lowercase(), "false");
            let temp_dir: String = conn
                .query_row(
                    "SELECT value FROM duckdb_settings() WHERE name = 'temp_directory'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(temp_dir.contains("duckdb-temp"), "temp_directory={temp_dir}");
        }

        // Seed a file row + several superseded/dead artifact runs + one live run + one resuming run.
        store
            .append_file_batch(&FileBatch {
                case_id: "CASE1".into(),
                source_id: "SRC1".into(),
                batch_sequence: 1,
                rows: vec![FileRecord {
                    id: "F1".into(),
                    case_id: "CASE1".into(),
                    data_source_id: "SRC1".into(),
                    parent_id: None,
                    name: "sample.bin".into(),
                    path: "/sample.bin".into(),
                    extension: "bin".into(),
                    mime_type: "application/octet-stream".into(),
                    acquisition_mime_type: "application/octet-stream".into(),
                    size: Some(128),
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
                    detected_mime_type: None,
                    detected_mime_confidence: None,
                    detected_mime_parser: None,
                    detected_mime_version: None,
                    content_path: None,
                    derivation_depth: 0,
                    content_sha256: None,
                    ancestry_hashes: vec![],
                }],
            })
            .unwrap();

        let make_blob = |seed: u64| -> String {
            let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
            let mut out = String::with_capacity(4096);
            const HEX: &[u8; 16] = b"0123456789abcdef";
            for _ in 0..256 {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                for shift in (0..64).step_by(4) {
                    out.push(HEX[((s >> shift) & 0xf) as usize] as char);
                }
            }
            out
        };
        let mk_row = |id: &str, tech: &str, seed: u64| {
            let blob = make_blob(seed);
            ArtifactRecord {
                id: id.into(),
                case_id: "CASE1".into(),
                data_source_id: "SRC1".into(),
                file_id: Some("F1".into()),
                artifact_type: "test.item".into(),
                title: id.into(),
                value: blob.clone(),
                source: "/sample.bin".into(),
                timestamp: None,
                domain: None,
                details: serde_json::json!({"blob": blob}),
                parser_id: tech.into(),
                parser_version: "1.0.0".into(),
                provenance: serde_json::json!({}),
            }
        };

        // Write 2,400 incompressible rows across dead/superseded runs so the DB grows > 15 MB.
        let mut seq = 10u64;
        for run_idx in 0..3u64 {
            let run_id = format!("01MA000000000000000000000{run_idx}");
            let rows: Vec<_> = (0..800u64)
                .map(|i| {
                    mk_row(
                        &format!("DEAD_{run_idx}_{i}"),
                        "org.martyrdom.alpha",
                        run_idx * 10_000 + i,
                    )
                })
                .collect();
            store
                .append_mixed_artifact_batches(&[ArtifactBatch {
                    case_id: "CASE1".into(),
                    source_id: "SRC1".into(),
                    rows,
                    batch_sequence: seq,
                    module_run_id: Some(run_id.clone()),
                    technique_id: Some("org.martyrdom.alpha".into()),
                }])
                .unwrap();
            seq += 1;
            store
                .promote_artifact_runs_bulk(
                    "CASE1",
                    "SRC1",
                    &[("org.martyrdom.alpha".into(), "1.0.0".into(), run_id)],
                )
                .unwrap();
        }
        // Final current run with 2 small rows.
        let live_run = "01MA0000000000000000000009";
        store
            .append_mixed_artifact_batches(&[ArtifactBatch {
                case_id: "CASE1".into(),
                source_id: "SRC1".into(),
                rows: vec![
                    mk_row("LIVE_1", "org.martyrdom.alpha", 900_001),
                    mk_row("LIVE_2", "org.martyrdom.alpha", 900_002),
                ],
                batch_sequence: seq,
                module_run_id: Some(live_run.into()),
                technique_id: Some("org.martyrdom.alpha".into()),
            }])
            .unwrap();
        seq += 1;
        store
            .promote_artifact_runs_bulk(
                "CASE1",
                "SRC1",
                &[("org.martyrdom.alpha".into(), "1.0.0".into(), live_run.into())],
            )
            .unwrap();
        // Resuming in-flight run (must survive prune_dead_artifact_runs!).
        let active_run = "01MA0000000000000000000010";
        store
            .append_mixed_artifact_batches(&[ArtifactBatch {
                case_id: "CASE1".into(),
                source_id: "SRC1".into(),
                rows: vec![mk_row("RESUMING_1", "org.martyrdom.beta", 900_003)],
                batch_sequence: seq,
                module_run_id: Some(active_run.into()),
                technique_id: Some("org.martyrdom.beta".into()),
            }])
            .unwrap();
        seq += 1;
        // Failed run (removed by prune_failed_run_artifacts).
        let failed_run = "01MA0000000000000000000011";
        store
            .append_mixed_artifact_batches(&[ArtifactBatch {
                case_id: "CASE1".into(),
                source_id: "SRC1".into(),
                rows: vec![mk_row("FAILED_1", "org.martyrdom.gamma", 900_004)],
                batch_sequence: seq,
                module_run_id: Some(failed_run.into()),
                technique_id: Some("org.martyrdom.gamma".into()),
            }])
            .unwrap();
        store.connect().unwrap().execute_batch("CHECKPOINT;").unwrap();
        let before_bytes = std::fs::metadata(&db_path).unwrap().len();

        let failed_pruned = store
            .prune_failed_run_artifacts("CASE1", "SRC1", failed_run)
            .unwrap();
        assert_eq!(failed_pruned, 1);

        let mut active = std::collections::HashSet::new();
        active.insert(active_run.to_string());
        let (pruned, compacted) = store
            .prune_and_compact_startup_with_thresholds(&active, 128 * 1024, 500)
            .unwrap();
        assert_eq!(pruned, 2400);
        assert!(compacted, "expected bloated test DB ({before_bytes} bytes) to rebuild-compact");
        let after_bytes = std::fs::metadata(&db_path).unwrap().len();
        assert!(
            after_bytes < before_bytes / 2,
            "expected compacted DB ({after_bytes}) < half of original ({before_bytes})"
        );
        assert!(!store.backup_path().exists());
        assert!(!store.compact_tmp_path().exists());

        // Verify all live + active rows, files, current_artifact_runs, and PK/indexes survive.
        assert_eq!(store.current_artifact_count("CASE1", "SRC1").unwrap(), 2);
        let conn = store.connect().unwrap();
        let total_artifacts: i64 = conn
            .query_row("SELECT COUNT(*) FROM artifacts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(total_artifacts, 3, "2 live + 1 active resuming row");
        let total_files: i64 = conn
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
            .unwrap();
        assert_eq!(total_files, 1);
        let current_runs: i64 = conn
            .query_row("SELECT COUNT(*) FROM current_artifact_runs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(current_runs, 1);
        // Re-running initialize() and inserting a duplicate PK must still work/enforce PK.
        drop(conn);
        store.initialize().unwrap();
        let dup = store
            .connect()
            .unwrap()
            .execute("INSERT INTO analytics_meta(key,value) VALUES('generation','dup')", []);
        assert!(dup.is_err(), "PRIMARY KEY constraint must survive compaction");

        // Verify prune_superseded_runs_for_techniques cleans older non-current rows after promotion.
        let next_run = "01MA0000000000000000000012";
        store
            .append_mixed_artifact_batches(&[ArtifactBatch {
                case_id: "CASE1".into(),
                source_id: "SRC1".into(),
                rows: vec![mk_row("LIVE_3", "org.martyrdom.alpha", 900_005)],
                batch_sequence: seq + 1,
                module_run_id: Some(next_run.into()),
                technique_id: Some("org.martyrdom.alpha".into()),
            }])
            .unwrap();
        store
            .promote_artifact_runs_bulk(
                "CASE1",
                "SRC1",
                &[("org.martyrdom.alpha".into(), "1.0.0".into(), next_run.into())],
            )
            .unwrap();
        let superseded = store
            .prune_superseded_runs_for_techniques(
                "CASE1",
                "SRC1",
                &[("org.martyrdom.alpha".into(), next_run.into())],
            )
            .unwrap();
        assert_eq!(superseded, 2);
        assert_eq!(store.current_artifact_count("CASE1", "SRC1").unwrap(), 1);

        // A dense live DB with >2 KiB/row payloads and 0 dead rows must NOT
        // trigger a wasted rebuild-compaction on subsequent restarts.
        let dense_run = "01MA0000000000000000000013";
        let dense_rows: Vec<_> = (0..400u64)
            .map(|i| mk_row(&format!("DENSE_{i}"), "org.martyrdom.dense", 500_000 + i))
            .collect();
        store
            .append_mixed_artifact_batches(&[ArtifactBatch {
                case_id: "CASE1".into(),
                source_id: "SRC1".into(),
                rows: dense_rows,
                batch_sequence: seq + 2,
                module_run_id: Some(dense_run.into()),
                technique_id: Some("org.martyrdom.dense".into()),
            }])
            .unwrap();
        store
            .promote_artifact_runs_bulk(
                "CASE1",
                "SRC1",
                &[("org.martyrdom.dense".into(), "1.0.0".into(), dense_run.into())],
            )
            .unwrap();
        store.connect().unwrap().execute_batch("CHECKPOINT;").unwrap();
        let dense_bytes = std::fs::metadata(&db_path).unwrap().len();
        assert!(dense_bytes > 512 * 1024, "expected > 512 KiB dense live DB");
        let (pruned_dense, compacted_dense) = store
            .prune_and_compact_startup_with_thresholds(&active, 128 * 1024, 500)
            .unwrap();
        assert_eq!(pruned_dense, 0);
        assert!(
            !compacted_dense,
            "dense live DB with 0 dead rows must not rebuild-compact on startup"
        );
    }

    #[test]
    fn list_artifacts_supports_event_id_and_structured_filters_and_blocks_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(dir.path().join("analytics.duckdb"));
        store.initialize().unwrap();
        let mk_evtx = |id: &str, eid: &str, channel: &str, user: &str, computer: &str, ts: &str| ArtifactRecord {
            id: id.into(),
            case_id: "C_EVTX".into(),
            data_source_id: "S1".into(),
            file_id: Some("F1".into()),
            artifact_type: "os.event_log_record".into(),
            title: format!("Event {eid} on {computer}"),
            value: format!("{channel} {user}"),
            source: "/Windows/System32/winevt/Logs/Security.evtx".into(),
            domain: None,
            timestamp: Some(ts.into()),
            parser_id: "org.martyrdom.windows.event-logs".into(),
            parser_version: "1.0.0".into(),
            provenance: serde_json::json!({}),
            details: serde_json::json!({
                "attributes": {
                    "event_id": eid,
                    "channel": channel,
                    "provider": "Microsoft-Windows-Security-Auditing",
                    "computer": computer,
                    "level": "Information",
                    "target_user_name": user,
                    "password": "super-secret-value"
                }
            }),
        };
        store
            .append_mixed_artifact_batches(&[ArtifactBatch {
                case_id: "C_EVTX".into(),
                source_id: "S1".into(),
                rows: vec![
                    mk_evtx("E1", "4624", "Security", "alice", "WORKSTATION01", "2026-01-01T00:00:00Z"),
                    mk_evtx("E2", "4625", "Security", "bob", "WORKSTATION01", "2026-01-01T00:01:00Z"),
                    mk_evtx("E3", "4688", "Security", "alice", "DC01", "2026-01-01T00:02:00Z"),
                    mk_evtx("E4", "7045", "System", "SYSTEM", "DC01", "2026-01-01T00:03:00Z"),
                ],
                batch_sequence: 1,
                module_run_id: Some("R1".into()),
                technique_id: Some("org.martyrdom.windows.event-logs".into()),
            }])
            .unwrap();
        store
            .promote_artifact_runs_bulk(
                "C_EVTX",
                "S1",
                &[(
                    "org.martyrdom.windows.event-logs".into(),
                    "1.0.0".into(),
                    "R1".into(),
                )],
            )
            .unwrap();

        let query_with = |q: &str| {
            store
                .list_artifacts(
                    "C_EVTX",
                    &ArtifactQuery {
                        data_source_id: Some("S1".into()),
                        artifact_type: Some("os.event_log_record".into()),
                        search: Some(q.into()),
                        limit: Some(20),
                        ..Default::default()
                    },
                )
                .unwrap()
        };

        // Comma-separated event IDs
        let logons = query_with("event_id:4624,4625");
        assert_eq!(logons.total, 2);
        let ids: Vec<_> = logons.items.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"E1") && ids.contains(&"E2"));

        // Combined event_id + computer + negation
        let filtered = query_with("channel:Security user:alice -event_id:4688");
        assert_eq!(filtered.total, 1);
        assert_eq!(filtered.items[0].id, "E1");

        // Secret field filtering must be blocked (matches 0 rows, never leaks password)
        let secret = query_with("attr.password:super-secret-value");
        assert_eq!(secret.total, 0);
    }
}
