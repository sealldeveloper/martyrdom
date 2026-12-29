//! Transport-independent coordinator commands shared by HTTP and the native GUI.
//!
//! `create_source_command` performs blocking validation and persistence. Its caller
//! must hold the deletion admission guard and enter a Tokio runtime before calling
//! it: ingest scheduling spawns bounded background workers on that runtime.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use ulid::Ulid;

use crate::{
    AppState, Config,
    control::now,
    error::{AppError, AppResult},
    image::{image_type_for_path, validate_disk_image},
    ingest::{ScheduledTechnique, TechniqueRunConfig, validate_directory_root},
    models::{
        AnalysisJobActionResponse, AnalysisPlanRecord, AnalysisProgressAggregate,
        AnalysisProgressItem, AnalysisProgressSnapshot, AnalysisRunResponse, AnalysisSecretInput,
        AnalysisSecretKind, ArtifactDeclarationFacet, ArtifactFacetsResponse,
        ArtifactObservedFacet, AuditEventRecord, BitlockerProbeResponse, BrowseEntry, BrowseQuery,
        BrowseResponse, CaseRecord, CreateAnalysisRun, CreateDataSource, DataSourceRecord,
        EmailClientsResponse, EphemeralSecret, FileTypeFacetItem, FileTypeFacetsResponse,
        FileTypeQueryLink, HealthCapabilities, JobRecord, ModuleRunRecord, ProbeBitlockerSource,
        ProgressCounts, ProgressValue, UpdateCase,
    },
    native::HealthSnapshot,
    portability::{
        MAX_PACKAGE_BYTES, PortableCasePackage, build_package, export_audit_details,
        import_audit_details, validate_and_remap_package,
    },
};

/// Build the identical case/source-scoped facet projection for HTTP and native.
/// Hold an activity lease for the entire lookup, count, watermark read, and
/// declaration projection so deletion cannot remove the query's scope midway.
/// The watermark is sampled after the count query, not a transactional snapshot
/// of concurrent ingest; consumers must not treat it as completeness proof.
pub(crate) fn artifact_facets_command(
    state: &AppState,
    case_id: &str,
    source_id: Option<&str>,
) -> AppResult<ArtifactFacetsResponse> {
    let source_id = source_id.map(str::trim).filter(|value| !value.is_empty());
    if state.deletion.pending(case_id, source_id)? {
        return Err(AppError::Conflict(
            "deletion cleanup remains pending; retry the same DELETE after resolving the cause"
                .into(),
        ));
    }
    let _lease = state.deletion.activity.track(case_id, source_id)?;
    state
        .control
        .get_case(case_id)?
        .ok_or_else(|| AppError::NotFound("case".into()))?;
    if let Some(source_id) = source_id {
        state
            .control
            .get_source(case_id, source_id)?
            .ok_or_else(|| AppError::NotFound("data source".into()))?;
    }
    let observed = state.analytics.artifact_type_counts(case_id, source_id)?;
    let watermark = state.analytics.watermark();
    let base = state
        .artifact_declaration_facets
        .get_or_init(|| build_base_artifact_declarations(&state.techniques));
    let mut extras = BTreeSet::<&str>::new();
    for row in &observed {
        if base
            .binary_search_by(|facet| facet.artifact_type.as_str().cmp(row.artifact_type.as_str()))
            .is_err()
        {
            extras.insert(row.artifact_type.as_str());
        }
    }
    let declared = if extras.is_empty() {
        base.clone()
    } else {
        let mut merged = Vec::with_capacity(base.len() + extras.len());
        merged.extend(base.iter().cloned());
        for artifact_type in extras {
            merged.push(ArtifactDeclarationFacet {
                label: Some(artifact_type_label(artifact_type)),
                description: None,
                artifact_type: artifact_type.to_owned(),
                technique_ids: Vec::new(),
                platforms: Vec::new(),
            });
        }
        merged.sort_by(|left, right| left.artifact_type.cmp(&right.artifact_type));
        merged
    };
    let total = observed
        .iter()
        .fold(0_u64, |total, row| total.saturating_add(row.count));
    Ok(ArtifactFacetsResponse {
        schema_version: "1".into(),
        watermark: watermark.to_string(),
        declared,
        observed: observed
            .into_iter()
            .map(|row| ArtifactObservedFacet {
                artifact_type: row.artifact_type,
                count: row.count.to_string(),
            })
            .collect(),
        total: total.to_string(),
    })
}

fn build_base_artifact_declarations(
    techniques: &crate::plugins::TechniqueCatalog,
) -> Vec<ArtifactDeclarationFacet> {
    let mut declarations =
        BTreeMap::<String, (BTreeSet<String>, BTreeSet<String>, Vec<String>)>::new();
    for declaration in techniques.artifact_output_declarations() {
        let entry = declarations
            .entry(declaration.artifact_type)
            .or_insert_with(|| (BTreeSet::new(), BTreeSet::new(), Vec::new()));
        entry.0.insert(declaration.technique_id);
        entry.1.insert(declaration.platform);
        if !declaration.technique_description.trim().is_empty() {
            entry.2.push(declaration.technique_description);
        }
    }
    declarations
        .into_iter()
        .map(
            |(artifact_type, (technique_ids, platforms, mut descriptions))| {
                descriptions.sort();
                descriptions.dedup();
                ArtifactDeclarationFacet {
                    label: Some(artifact_type_label(&artifact_type)),
                    description: (!descriptions.is_empty()).then(|| descriptions.join(" ")),
                    artifact_type,
                    technique_ids: technique_ids.into_iter().collect(),
                    platforms: platforms.into_iter().collect(),
                }
            },
        )
        .collect()
}

fn artifact_type_label(artifact_type: &str) -> String {
    artifact_type
        .split('.')
        .next_back()
        .unwrap_or(artifact_type)
        .split(['_', '-'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut characters = part.chars();
            match characters.next() {
                Some(first) => first.to_uppercase().chain(characters).collect(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Portable import details returned identically by HTTP and the native GUI.
/// The package holds indexed evidence values, not the original evidence bytes.
/// Declared recovered account-secret fields are redacted, but callers must
/// still warn that other exported forensic values may be sensitive.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortableImportResult {
    pub case: CaseRecord,
    pub file_count: u64,
    pub artifact_count: u64,
    pub source_count: u64,
    pub warnings: Vec<String>,
}

/// Serialize and audit one portable case through the shared coordinator. The
/// scoped activity lease blocks deletion until both snapshots and the audit
/// write finish. No HTTP response, filesystem export path, or socket is used.
/// Call on a worker, not on a GUI render thread or Tokio executor thread.
pub(crate) fn export_portable_case_command(state: &AppState, case_id: &str) -> AppResult<Vec<u8>> {
    if state.deletion.pending(case_id, None)? {
        return Err(AppError::Conflict(
            "deletion cleanup remains pending; retry the same DELETE after resolving the cause"
                .into(),
        ));
    }
    let _lease = state.deletion.activity.track(case_id, None)?;
    let control = state.control.portable_control_snapshot(case_id)?;
    let analytics = state.analytics.portable_analytics_snapshot(case_id)?;
    let package = build_package(control, analytics, now())?;
    let bytes = serde_json::to_vec(&package)?;
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err(AppError::PayloadTooLarge(format!(
            "portable case package exceeds the {MAX_PACKAGE_BYTES}-byte response limit"
        )));
    }
    state.control.record_case_audit(
        case_id,
        "case.exported",
        &export_audit_details(&package, bytes.len()),
    )?;
    Ok(bytes)
}

/// Validate and import portable JSON using exactly the same remapping,
/// compensating rollback, warning, and audit behavior as HTTP. The caller
/// MUST hold `deletion.admission` across this entire command, since this
/// writes to SQLite and DuckDB in separate durable transactions. The caller
/// also bounds any file read at `MAX_PACKAGE_BYTES + 1` before admission.
pub(crate) fn import_portable_case_command(
    state: &AppState,
    body: &[u8],
) -> AppResult<PortableImportResult> {
    if body.is_empty() {
        return Err(AppError::BadRequest("portable case body is empty".into()));
    }
    if body.len() > MAX_PACKAGE_BYTES {
        return Err(AppError::PayloadTooLarge(format!(
            "portable case package exceeds the {MAX_PACKAGE_BYTES}-byte request limit"
        )));
    }
    let package: PortableCasePackage = serde_json::from_slice(body)
        .map_err(|_| AppError::BadRequest("portable case JSON is invalid".into()))?;
    let plan = validate_and_remap_package(package, &now())?;
    let file_count = plan.files.len() as u64;
    let artifact_count = plan.artifacts.len() as u64;
    let source_count = plan.sources.len() as u64;
    let details = import_audit_details(&plan);
    let imported_case = state
        .control
        .import_portable_case(&plan.case, &plan.sources, &details)?;
    if let Err(error) = state.analytics.import_portable_case(&plan) {
        if let Err(rollback_error) = state.control.rollback_portable_case(&imported_case.id) {
            tracing::error!(case_id = %imported_case.id, error = %rollback_error, "portable import failed and control rollback also failed");
        }
        return Err(error);
    }
    if let Err(error) = state.events.publish(
        &imported_case.id,
        "case.notice",
        &json!({
            "level": "warning",
            "message": "Portable index imported without original evidence bytes; sources are detached"
        }),
    ) {
        tracing::warn!(case_id = %imported_case.id, error = %error, "portable import completed but its live notice could not be journaled");
    }
    Ok(PortableImportResult {
        case: imported_case,
        file_count,
        artifact_count,
        source_count,
        warnings: vec![
            "Original evidence and derived-content bytes are not included; imported sources are detached and cannot be analysed.".into(),
            "The package contains indexed forensic artifact values and may contain sensitive evidence; protect it accordingly.".into(),
        ],
    })
}

/// Apply the same optimistic case metadata/lifecycle mutation for HTTP and native.
/// The caller holds `deletion.admission` until the store write and notice are
/// complete; the scoped pending fence also applies when only a source is being
/// deleted. This command never deletes cases or sources.
pub(crate) fn update_case_command(
    state: &AppState,
    case_id: &str,
    mut input: UpdateCase,
) -> AppResult<CaseRecord> {
    if state.deletion.pending(case_id, None)? {
        return Err(AppError::Conflict(
            "deletion cleanup remains pending; retry the same DELETE after resolving the cause"
                .into(),
        ));
    }
    if chrono::DateTime::parse_from_rfc3339(input.updated_at.trim()).is_err() {
        return Err(AppError::BadRequest(
            "updatedAt must be the RFC 3339 value returned by the last case read".into(),
        ));
    }
    input.updated_at = input.updated_at.trim().to_owned();
    input.name = input.name.map(|value| value.trim().to_owned());
    if input
        .name
        .as_ref()
        .is_some_and(|value| value.is_empty() || value.chars().count() > 160)
    {
        return Err(AppError::BadRequest(
            "case name must contain 1-160 characters".into(),
        ));
    }
    input.number = input.number.map(|value| value.trim().to_owned());
    if input
        .number
        .as_ref()
        .is_some_and(|value| value.chars().count() > 160)
    {
        return Err(AppError::BadRequest(
            "case number must contain at most 160 characters".into(),
        ));
    }
    input.examiner = input.examiner.map(|value| value.trim().to_owned());
    if input
        .examiner
        .as_ref()
        .is_some_and(|value| value.chars().count() > 160)
    {
        return Err(AppError::BadRequest(
            "examiner must contain at most 160 characters".into(),
        ));
    }
    if input
        .description
        .as_ref()
        .is_some_and(|value| value.chars().count() > 16_384)
    {
        return Err(AppError::BadRequest(
            "case description must contain at most 16384 characters".into(),
        ));
    }
    input.status = input.status.map(|value| value.trim().to_ascii_lowercase());
    if input
        .status
        .as_deref()
        .is_some_and(|status| !matches!(status, "open" | "closed"))
    {
        return Err(AppError::BadRequest(
            "case status must be 'open' or 'closed'".into(),
        ));
    }
    if input.name.is_none()
        && input.number.is_none()
        && input.examiner.is_none()
        && input.description.is_none()
        && input.status.is_none()
    {
        return Err(AppError::BadRequest(
            "case update must include at least one mutable field".into(),
        ));
    }

    let expected_updated_at = input.updated_at.clone();
    let record = state.control.update_case(case_id, &input)?;
    if record.updated_at != expected_updated_at {
        if let Err(error) = state.events.publish(case_id, "case.updated", &record) {
            tracing::warn!(case_id, error = %error, "case was updated but its live event could not be journaled");
        }
    }
    Ok(record)
}

pub(crate) fn normalize_storage_path(path: &Path) -> AppResult<PathBuf> {
    if path.exists() {
        return Ok(path.canonicalize()?);
    }
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let parent = absolute.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let normalized_parent = parent.canonicalize()?;
    Ok(normalized_parent.join(
        absolute
            .file_name()
            .ok_or_else(|| AppError::BadRequest("database path has no file name".into()))?,
    ))
}

pub(crate) fn database_lock_path(database: &Path) -> PathBuf {
    let name = database
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "database".into());
    database.with_file_name(format!(".{name}.martyrdom.lock"))
}

fn validate_bitlocker_recovery_password(value: &str) -> bool {
    let mut groups = value.split('-');
    for _ in 0..8 {
        let Some(group) = groups.next() else {
            return false;
        };
        if group.len() != 6 || !group.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        let Ok(numeric) = group.parse::<u32>() else {
            return false;
        };
        if numeric > 720_885 || numeric % 11 != 0 {
            return false;
        }
    }
    groups.next().is_none()
}

fn validate_source_workspace_separation(config: &Config, source: &Path) -> AppResult<()> {
    let data_dir = normalize_storage_path(&config.data_dir)?;
    if source.starts_with(&data_dir) || data_dir.starts_with(source) {
        return Err(AppError::BadRequest(
            "evidence source must not overlap the Martyrdom workspace".into(),
        ));
    }
    let resource_dir = normalize_storage_path(&config.technique_resource_dir)?;
    if source.starts_with(&resource_dir) || resource_dir.starts_with(source) {
        return Err(AppError::BadRequest(
            "evidence source must not overlap coordinator-owned technique resources".into(),
        ));
    }
    for database in [&config.control_db, &config.analytics_db] {
        let database = normalize_storage_path(database)?;
        let database_lock = database_lock_path(&database);
        if database.starts_with(source) || database_lock.starts_with(source) {
            return Err(AppError::BadRequest(
                "evidence source must not contain Martyrdom database files".into(),
            ));
        }
    }
    Ok(())
}

/// Identical validation, transactional plan, event publication, and ingest
/// scheduling for native and HTTP source admission. No Axum request or socket is
/// involved here. Caller holds the deletion admission mutex for the operation.
pub(crate) fn probe_bitlocker_source_command(
    state: &AppState,
    input: ProbeBitlockerSource,
) -> AppResult<BitlockerProbeResponse> {
    let spec = validate_disk_image(Path::new(&input.path))?;
    if crate::image::is_logical_container(&spec.primary) {
        return Err(AppError::BadRequest(
            "BitLocker probing is not supported for AD1 or ZIP containers".into(),
        ));
    }
    validate_source_workspace_separation(&state.config, &spec.primary)?;
    crate::bitlocker::probe_path(&input.path)
}

pub(crate) fn create_source_command(
    state: &AppState,
    case_id: &str,
    input: CreateDataSource,
) -> AppResult<DataSourceRecord> {
    create_configured_source(state, case_id, input, None)
}

pub(crate) fn create_configured_source(
    state: &AppState,
    case_id: &str,
    input: CreateDataSource,
    config: Option<serde_json::Value>,
) -> AppResult<DataSourceRecord> {
    admit_source_inner(state, case_id, input, config, false)
}

/// Opens an indexed archive or disk-image file (from a directory or disk-image
/// source) as an in-case catalog-only `disk-image` source so the examiner can
/// immediately browse its contents in Source Explorer without manually
/// extracting and re-adding files. Reuses an existing active source if already
/// opened.
pub(crate) fn open_nested_source_command(
    state: &AppState,
    case_id: &str,
    file_id: &str,
) -> AppResult<DataSourceRecord> {
    let case = state
        .control
        .get_case(case_id)?
        .ok_or_else(|| AppError::NotFound("case".into()))?;
    if case.status != "open" {
        return Err(AppError::Conflict(
            "case is closed; reopen it before exploring archives".into(),
        ));
    }
    if state.deletion.pending(case_id, None)? {
        return Err(AppError::Conflict(
            "deletion cleanup remains pending; retry after resolving cleanup".into(),
        ));
    }
    let file = state
        .analytics
        .get_file(case_id, file_id)?
        .ok_or_else(|| AppError::NotFound("file".into()))?;
    if file.kind != "file" || file.allocation != "allocated" {
        return Err(AppError::BadRequest(
            "only allocated regular archive or disk-image files can be explored".into(),
        ));
    }
    if image_type_for_path(Path::new(&file.name)).is_none() {
        return Err(AppError::BadRequest(format!(
            "'{}' is not a supported archive or disk-image format",
            file.name
        )));
    }
    let parent = state
        .control
        .get_source(case_id, &file.data_source_id)?
        .ok_or_else(|| AppError::NotFound("data source".into()))?;
    if parent.status == "detached" {
        return Err(AppError::Conflict(
            "portable source has no original evidence bytes".into(),
        ));
    }

    let (target_path, allow_nested_workspace) = match parent.kind.as_str() {
        "directory" => {
            let root = martyrdom_evidence::EvidenceRoot::open(
                &parent.canonical_path,
                martyrdom_evidence::RootOptions::default(),
            )
            .map_err(|e| AppError::BadRequest(format!("parent directory unavailable: {e}")))?;
            let _ = root
                .open_file(Path::new(&file.path))
                .map_err(|e| AppError::BadRequest(format!("archive file unavailable: {e}")))?;
            let joined = Path::new(&parent.canonical_path).join(&file.path);
            let canonical = joined.canonicalize().map_err(|e| {
                AppError::BadRequest(format!("could not canonicalize nested archive: {e}"))
            })?;
            (canonical, false)
        }
        "disk-image" => {
            let expected_size = file.size.ok_or_else(|| {
                AppError::BadRequest("nested archive has no indexed size".into())
            })?;
            if expected_size == 0 {
                return Err(AppError::BadRequest("nested archive is empty".into()));
            }
            if expected_size > 16 * 1024 * 1024 * 1024 {
                return Err(AppError::PayloadTooLarge(
                    "nested archive exceeds 16 GiB staging limit".into(),
                ));
            }
            let safe_id: String = file
                .id
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            let safe_name: String = file
                .name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let safe_name = safe_name.trim();
            if safe_name.is_empty() || matches!(safe_name, "." | "..") {
                return Err(AppError::BadRequest("unsafe nested archive filename".into()));
            }
            let nested_dir = state
                .config
                .data_dir
                .join("cases")
                .join(case_id)
                .join("sources")
                .join(&parent.id)
                .join("nested")
                .join(&safe_id);
            fs::create_dir_all(&nested_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&nested_dir, fs::Permissions::from_mode(0o700));
            }
            let dest = nested_dir.join(safe_name);
            let reuse = fs::symlink_metadata(&dest)
                .map(|m| !m.file_type().is_symlink() && m.is_file() && m.len() == expected_size)
                .unwrap_or(false);
            if !reuse {
                use std::io::Write;
                let part = nested_dir.join(format!("{safe_name}.part"));
                let _ = fs::remove_file(&part);
                let mut opts = fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
                }
                let mut out = opts.open(&part)?;
                let mut offset = 0u64;
                let chunk_size = 1024 * 1024u64;
                let write_res = (|| -> AppResult<()> {
                    while offset < expected_size {
                        let len = (expected_size - offset).min(chunk_size);
                        let outcome = crate::content::read_content(
                            Arc::clone(&state.analytics),
                            Arc::clone(&state.control),
                            Arc::clone(&state.image_content),
                            &state.config.data_dir,
                            case_id,
                            file_id,
                            crate::content::ContentRequest {
                                range: None,
                                offset: Some(offset),
                                length: Some(len),
                            },
                            4 * 1024 * 1024,
                            state.config.evidence_no_atime,
                        )?;
                        match outcome {
                            crate::content::ContentOutcome::Data(slice) => {
                                if slice.bytes.is_empty() {
                                    return Err(AppError::Conflict(
                                        "truncated read while staging nested archive".into(),
                                    ));
                                }
                                out.write_all(&slice.bytes)?;
                                offset = offset.saturating_add(slice.bytes.len() as u64);
                            }
                            _ => {
                                return Err(AppError::Conflict(
                                    "unexpected empty read while staging nested archive".into(),
                                ));
                            }
                        }
                    }
                    out.flush()?;
                    out.sync_all()?;
                    Ok(())
                })();
                if let Err(err) = write_res {
                    let _ = fs::remove_file(&part);
                    return Err(err);
                }
                fs::rename(&part, &dest)?;
            }
            let canonical = dest.canonicalize()?;
            (canonical, true)
        }
        other => {
            return Err(AppError::BadRequest(format!(
                "exploring nested files is not supported for source kind '{other}'"
            )));
        }
    };

    let canonical_str = target_path.display().to_string();
    let existing = state.control.list_sources(case_id)?;
    if let Some(found) = existing.into_iter().find(|s| {
        s.kind == "disk-image"
            && s.canonical_path == canonical_str
            && !matches!(s.status.as_str(), "failed" | "detached")
    }) {
        return Ok(found);
    }

    admit_source_inner(
        state,
        case_id,
        CreateDataSource {
            name: Some(format!("{} ({})", file.name, parent.name)),
            path: canonical_str,
            kind: "disk-image".into(),
            technique_ids: Some(Vec::new()),
            bitlocker_unlock: None,
        },
        None,
        allow_nested_workspace,
    )
}

fn admit_source_inner(
    state: &AppState,
    case_id: &str,
    input: CreateDataSource,
    config: Option<serde_json::Value>,
    allow_nested_workspace: bool,
) -> AppResult<DataSourceRecord> {
    let case = state
        .control
        .get_case(case_id)?
        .ok_or_else(|| AppError::NotFound("case".into()))?;
    if case.status != "open" {
        return Err(AppError::Conflict(
            "case is closed; reopen it before starting new work".into(),
        ));
    }
    if state.deletion.pending(case_id, None)? {
        return Err(AppError::Conflict(
            "deletion cleanup remains pending; retry the same DELETE after resolving the cause"
                .into(),
        ));
    }
    let kind = input.kind.trim().to_ascii_lowercase();
    let bitlocker_unlock = input.bitlocker_unlock;
    if bitlocker_unlock.is_some() && kind != "disk-image" {
        return Err(AppError::BadRequest(
            "bitlockerUnlock is accepted only for disk-image sources".into(),
        ));
    }
    if let Some(unlock) = bitlocker_unlock.as_ref() {
        let is_luks = crate::luks::is_luks_object_id(&unlock.volume_object_id);
        let secret = unlock.recovery_password.expose();
        if unlock.volume_object_id.is_empty()
            || unlock.volume_object_id.len() > 512
            || unlock.volume_object_id.chars().any(char::is_control)
            || unlock.recovery_password.is_empty()
            || secret.contains('\0')
            || (is_luks && secret.len() > 256)
            || (!is_luks && (secret.len() > 64 || !validate_bitlocker_recovery_password(secret)))
        {
            return Err(AppError::BadRequest(if is_luks {
                "LUKS volume selector or passphrase is invalid or exceeds its bound".into()
            } else {
                "BitLocker volume selector or recovery password is invalid or exceeds its bound"
                    .into()
            }));
        }
    }
    let selected_techniques = state
        .techniques
        .resolve_selection(input.technique_ids.as_deref(), &kind)?;
    let volatility = crate::ingest::memory::validated_config(&kind, config)?;
    let canonical = match kind.as_str() {
        "memory-dump" => crate::ingest::memory::validate_path(Path::new(&input.path)),
        "directory" => validate_directory_root(Path::new(&input.path)),
        "disk-image" => validate_disk_image(Path::new(&input.path)).and_then(|spec| {
            if bitlocker_unlock.is_some() && crate::image::is_logical_container(&spec.primary) {
                return Err(AppError::BadRequest(
                    "BitLocker unlock is not supported for AD1 or ZIP containers".into(),
                ));
            }
            Ok(spec.primary)
        }),
        _ => Err(AppError::BadRequest(format!(
            "unsupported data-source kind '{kind}'"
        ))),
    }?;
    if !allow_nested_workspace {
        validate_source_workspace_separation(&state.config, &canonical)?;
    }
    let timestamp = now();
    let name = input
        .name
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| {
            canonical
                .file_name()
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_else(|| canonical.display().to_string())
        });
    let mut source = DataSourceRecord {
        id: Ulid::new().to_string(),
        case_id: case_id.to_owned(),
        name,
        path: input.path,
        canonical_path: canonical.display().to_string(),
        kind,
        status: "queued".into(),
        file_count: 0,
        artifact_count: 0,
        technique_ids: selected_techniques
            .iter()
            .map(|technique| technique.manifest.id.clone())
            .collect(),
        error: None,
        created_at: timestamp.clone(),
        updated_at: timestamp.clone(),
    };
    let job = JobRecord {
        id: Ulid::new().to_string(),
        case_id: case_id.to_owned(),
        data_source_id: source.id.clone(),
        technique_id: None,
        technique_version: None,
        parent_job_id: None,
        status: "queued".into(),
        phase: "queued".into(),
        processed: 0,
        total: None,
        warning_count: 0,
        message: "Waiting for ingest worker".into(),
        error: None,
        created_at: timestamp.clone(),
        started_at: None,
        completed_at: None,
        elapsed_ms: 0,
    };
    let mut scheduled = Vec::with_capacity(selected_techniques.len());
    for definition in selected_techniques {
        let technique_job = JobRecord {
            id: Ulid::new().to_string(),
            case_id: case_id.to_owned(),
            data_source_id: source.id.clone(),
            technique_id: Some(definition.manifest.id.clone()),
            technique_version: Some(definition.manifest.version.clone()),
            parent_job_id: Some(job.id.clone()),
            status: "queued".into(),
            phase: "waiting-for-catalog".into(),
            processed: 0,
            total: None,
            warning_count: 0,
            message: "Waiting for source catalog".into(),
            error: None,
            created_at: timestamp.clone(),
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        };
        let run = ModuleRunRecord {
            id: Ulid::new().to_string(),
            case_id: case_id.to_owned(),
            data_source_id: source.id.clone(),
            job_id: technique_job.id.clone(),
            technique_id: definition.manifest.id.clone(),
            technique_version: definition.manifest.version.clone(),
            status: "queued".into(),
            processed: 0,
            artifact_count: 0,
            warning_count: 0,
            message: "Waiting for source catalog".into(),
            error: None,
            created_at: timestamp.clone(),
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        };
        // Source admission is metadata-first. Credential recovery requires a
        // later explicit analysis run and is never enabled implicitly here.
        let run_config = TechniqueRunConfig::for_source(&definition.manifest.id, &volatility);
        scheduled.push(ScheduledTechnique {
            definition,
            job: technique_job,
            run,
            run_config,
        });
    }
    let mut has_bitlocker_unlock = false;
    if let Some(unlock) = bitlocker_unlock {
        let spec = validate_disk_image(Path::new(&source.canonical_path))?;
        if crate::luks::is_luks_object_id(&unlock.volume_object_id) {
            let unlocked_dir = state
                .config
                .data_dir
                .join("cases")
                .join(case_id)
                .join("sources")
                .join(&source.id)
                .join("luks-unlocked");
            let dest_raw = unlocked_dir.join("volume.raw");
            crate::luks::unlock_volume_to_file(
                &spec,
                &unlock.volume_object_id,
                unlock.recovery_password.expose(),
                &dest_raw,
            )?;
            source.canonical_path = dest_raw.display().to_string();
        } else {
            state
                .bitlocker_leases
                .unlock_and_register(&source.id, &spec, unlock)?;
            has_bitlocker_unlock = true;
        }
    }

    let stored_technique_jobs = scheduled
        .iter()
        .map(|technique| technique.job.clone())
        .collect::<Vec<_>>();
    let stored_runs = scheduled
        .iter()
        .map(|technique| technique.run.clone())
        .collect::<Vec<_>>();
    if let Err(error) =
        state
            .control
            .create_source_with_plan(&source, &job, &stored_technique_jobs, &stored_runs)
    {
        if has_bitlocker_unlock {
            state.bitlocker_leases.remove_lease(&source.id);
        }
        return Err(error);
    }
    if let Err(error) = state.events.publish(case_id, "source.updated", &source) {
        tracing::warn!(case_id, error = %error, "source was created but its live event could not be journaled");
    }
    if let Err(error) = state.events.publish(case_id, "job.updated", &job) {
        tracing::warn!(case_id, error = %error, "job was created but its live event could not be journaled");
    }
    for technique in &scheduled {
        if let Err(error) = state.events.publish(case_id, "job.updated", &technique.job) {
            tracing::warn!(case_id, error = %error, "technique job was created but its live event could not be journaled");
        }
        if let Err(error) = state
            .events
            .publish(case_id, "technique.updated", &technique.run)
        {
            tracing::warn!(case_id, error = %error, "module run was created but its live event could not be journaled");
        }
    }
    match source.kind.as_str() {
        "directory" | "memory-dump" => {
            state
                .ingest
                .start_logical_source(source.clone(), job, scheduled)?
        }
        "disk-image" if has_bitlocker_unlock => {
            if let Err(error) = state
                .ingest
                .start_bitlocker_image(source.clone(), job, scheduled)
            {
                state.bitlocker_leases.remove_lease(&source.id);
                return Err(error);
            }
        }
        "disk-image" => state
            .ingest
            .start_disk_image(source.clone(), job, scheduled)?,
        _ => unreachable!("source kind was validated before persistence"),
    }
    Ok(source)
}

/// Caller holds the global deletion admission guard and has entered a Tokio
/// runtime for ingest scheduling. The same guard covers retry's lookup and
/// creation; retry calls this command directly rather than acquiring it again.
pub(crate) fn start_analysis_command(
    state: &AppState,
    case_id: &str,
    source_id: &str,
    input: CreateAnalysisRun,
) -> AppResult<AnalysisRunResponse> {
    start_configured_analysis(state, case_id, source_id, input, None)
}

fn validate_analysis_secrets(
    inputs: Vec<AnalysisSecretInput>,
    selected: &[crate::plugins::TechniqueDefinition],
) -> AppResult<BTreeMap<String, BTreeMap<String, EphemeralSecret>>> {
    // Multiple DPAPI consumers can each require five scoped values, plus
    // Chromium v20/ABE, Dropbox, Zoom, and other recovery slots. Keep a hard
    // bound and strict per-slot validation below.
    if inputs.len() > 96 {
        return Err(AppError::BadRequest(
            "analysisSecrets accepts at most 96 entries".into(),
        ));
    }
    let selected_ids = selected
        .iter()
        .map(|definition| definition.manifest.id.as_str())
        .collect::<BTreeSet<_>>();
    let mut grouped: BTreeMap<String, BTreeMap<String, EphemeralSecret>> = BTreeMap::new();
    for input in inputs {
        if !selected_ids.contains(input.technique_id.as_str()) {
            return Err(AppError::BadRequest(format!(
                "analysis secret targets unselected technique '{}'",
                input.technique_id
            )));
        }
        let allows_empty = (input.technique_id == "org.martyrdom.windows.efs-recovery"
            && input.slot == "pfxPassword")
            || (input.technique_id == "org.martyrdom.document.pdf-password-recovery"
                && input.slot == "password");
        if input.technique_id.len() > 255
            || input.slot.is_empty()
            || input.slot.len() > 64
            || input.slot.chars().any(char::is_control)
            || (!allows_empty && input.value.is_empty())
            || input.value.expose().contains('\0')
        {
            return Err(AppError::BadRequest(
                "analysis secret identity or value is empty or exceeds its bound".into(),
            ));
        }
        let (worker_key, expected_kind, hex_lengths): (
            &str,
            AnalysisSecretKind,
            Option<&'static [usize]>,
        ) = match (input.technique_id.as_str(), input.slot.as_str()) {
            ("org.martyrdom.crypto.aes-recovery", "keyHex") => {
                ("keyHex", AnalysisSecretKind::RawKeyHex, Some(&[16, 24, 32]))
            }
            ("org.martyrdom.crypto.aes-recovery", "ivHex") => {
                ("ivHex", AnalysisSecretKind::RawKeyHex, Some(&[16]))
            }
            ("org.martyrdom.browser.chromium", "linuxKeyringPassword")
            | ("org.martyrdom.chat.electron-secrets", "linuxKeyringPassword") => {
                ("linuxKeyringPassword", AnalysisSecretKind::Password, None)
            }
            ("org.martyrdom.browser.chromium", "password")
            | ("org.martyrdom.chat.electron-secrets", "password")
            | ("org.martyrdom.chat.zoom-native-db", "password") => {
                ("dpapiPassword", AnalysisSecretKind::Password, None)
            }
            ("org.martyrdom.browser.chromium", "ntHashHex")
            | ("org.martyrdom.chat.electron-secrets", "ntHashHex") => {
                ("dpapiNtHashHex", AnalysisSecretKind::RawKeyHex, Some(&[16]))
            }
            ("org.martyrdom.browser.chromium", "prekeyHex")
            | ("org.martyrdom.chat.electron-secrets", "prekeyHex")
            | ("org.martyrdom.chat.zoom-native-db", "prekeyHex") => {
                ("dpapiPrekeyHex", AnalysisSecretKind::RawKeyHex, Some(&[20]))
            }
            ("org.martyrdom.browser.chromium", "systemMachineKeyHex")
            | ("org.martyrdom.chat.electron-secrets", "systemMachineKeyHex") => (
                "dpapiSystemMachineKeyHex",
                AnalysisSecretKind::RawKeyHex,
                Some(&[20]),
            ),
            ("org.martyrdom.browser.chromium", "systemUserKeyHex")
            | ("org.martyrdom.chat.electron-secrets", "systemUserKeyHex") => (
                "dpapiSystemUserKeyHex",
                AnalysisSecretKind::RawKeyHex,
                Some(&[20]),
            ),
            ("org.martyrdom.browser.chromium", "v20MasterKeyHex" | "chromiumV20MasterKeyHex") => (
                "chromiumV20MasterKeyHex",
                AnalysisSecretKind::RawKeyHex,
                Some(&[32]),
            ),
            ("org.martyrdom.browser.chromium", "abeKeyHex" | "chromiumAbeKeyHex") => (
                "chromiumAbeKeyHex",
                AnalysisSecretKind::RawKeyHex,
                Some(&[32]),
            ),
            ("org.martyrdom.chat.zoom-native-db", "passphrase") => {
                ("zoomPassphrase", AnalysisSecretKind::Password, None)
            }
            ("org.martyrdom.cloud.dropbox-dbx-recovery", "dbxKeyHex" | "dropboxDbxKeyHex") => (
                "dropboxDbxKeyHex",
                AnalysisSecretKind::RawKeyHex,
                Some(&[32]),
            ),
            ("org.martyrdom.cloud.dropbox-dbx-recovery", "ksBlobHex" | "dropboxKsBlobHex") => {
                ("dropboxKsBlobHex", AnalysisSecretKind::RawKeyHex, None)
            }
            ("org.martyrdom.cloud.dropbox-dbx-recovery", "password") => {
                ("dpapiPassword", AnalysisSecretKind::Password, None)
            }
            ("org.martyrdom.cloud.dropbox-dbx-recovery", "ntHashHex") => {
                ("dpapiNtHashHex", AnalysisSecretKind::RawKeyHex, Some(&[16]))
            }
            ("org.martyrdom.cloud.dropbox-dbx-recovery", "prekeyHex") => {
                ("dpapiPrekeyHex", AnalysisSecretKind::RawKeyHex, Some(&[20]))
            }
            ("org.martyrdom.windows.dpapi-masterkeys", "password") => {
                ("dpapiPassword", AnalysisSecretKind::Password, None)
            }
            ("org.martyrdom.windows.dpapi-masterkeys", "ntHashHex") => {
                ("dpapiNtHashHex", AnalysisSecretKind::RawKeyHex, Some(&[16]))
            }
            ("org.martyrdom.windows.dpapi-masterkeys", "prekeyHex") => {
                ("dpapiPrekeyHex", AnalysisSecretKind::RawKeyHex, Some(&[20]))
            }
            ("org.martyrdom.windows.dpapi-masterkeys", "systemMachineKeyHex") => (
                "dpapiSystemMachineKeyHex",
                AnalysisSecretKind::RawKeyHex,
                Some(&[20]),
            ),
            ("org.martyrdom.windows.dpapi-masterkeys", "systemUserKeyHex")
            | ("org.martyrdom.windows.wifi-recovery", "systemUserKeyHex")
            | ("org.martyrdom.windows.wireguard-recovery", "systemUserKeyHex") => (
                "dpapiSystemUserKeyHex",
                AnalysisSecretKind::RawKeyHex,
                Some(&[20]),
            ),
            ("org.martyrdom.windows.wifi-recovery", "password")
            | ("org.martyrdom.windows.wireguard-recovery", "password") => {
                ("dpapiPassword", AnalysisSecretKind::Password, None)
            }
            ("org.martyrdom.windows.wifi-recovery", "ntHashHex")
            | ("org.martyrdom.windows.wireguard-recovery", "ntHashHex") => {
                ("dpapiNtHashHex", AnalysisSecretKind::RawKeyHex, Some(&[16]))
            }
            ("org.martyrdom.windows.wifi-recovery", "prekeyHex")
            | ("org.martyrdom.windows.wireguard-recovery", "prekeyHex") => {
                ("dpapiPrekeyHex", AnalysisSecretKind::RawKeyHex, Some(&[20]))
            }
            ("org.martyrdom.windows.wifi-recovery", "systemMachineKeyHex")
            | ("org.martyrdom.windows.wireguard-recovery", "systemMachineKeyHex") => (
                "dpapiSystemMachineKeyHex",
                AnalysisSecretKind::RawKeyHex,
                Some(&[20]),
            ),
            ("org.martyrdom.windows.credential-recovery", "password")
            | (
                "org.martyrdom.windows.powershell-credential-recovery"
                | "org.martyrdom.remote.rdcman-recovery"
                | "org.martyrdom.cloud.cli-credentials",
                "password" | "dpapiPassword",
            ) => ("dpapiPassword", AnalysisSecretKind::Password, None),
            ("org.martyrdom.windows.credential-recovery", "ntHashHex")
            | (
                "org.martyrdom.windows.powershell-credential-recovery"
                | "org.martyrdom.remote.rdcman-recovery"
                | "org.martyrdom.cloud.cli-credentials",
                "ntHashHex" | "dpapiNtHashHex",
            ) => ("dpapiNtHashHex", AnalysisSecretKind::RawKeyHex, Some(&[16])),
            ("org.martyrdom.windows.credential-recovery", "prekeyHex")
            | (
                "org.martyrdom.windows.powershell-credential-recovery"
                | "org.martyrdom.remote.rdcman-recovery"
                | "org.martyrdom.cloud.cli-credentials",
                "prekeyHex" | "dpapiPrekeyHex",
            ) => ("dpapiPrekeyHex", AnalysisSecretKind::RawKeyHex, Some(&[20])),
            ("org.martyrdom.windows.credential-recovery", "systemMachineKeyHex")
            | (
                "org.martyrdom.windows.powershell-credential-recovery"
                | "org.martyrdom.remote.rdcman-recovery"
                | "org.martyrdom.cloud.cli-credentials",
                "systemMachineKeyHex" | "dpapiSystemMachineKeyHex",
            ) => (
                "dpapiSystemMachineKeyHex",
                AnalysisSecretKind::RawKeyHex,
                Some(&[20]),
            ),
            ("org.martyrdom.windows.credential-recovery", "systemUserKeyHex")
            | (
                "org.martyrdom.windows.powershell-credential-recovery"
                | "org.martyrdom.remote.rdcman-recovery"
                | "org.martyrdom.cloud.cli-credentials",
                "systemUserKeyHex" | "dpapiSystemUserKeyHex",
            ) => (
                "dpapiSystemUserKeyHex",
                AnalysisSecretKind::RawKeyHex,
                Some(&[20]),
            ),
            ("org.martyrdom.archive.password-recovery", "password")
            | ("org.martyrdom.archive.sevenzip-recovery", "password")
            | ("org.martyrdom.document.password-recovery", "password")
            | ("org.martyrdom.document.pdf-password-recovery", "password") => {
                ("password", AnalysisSecretKind::Password, None)
            }
            (
                "org.martyrdom.db.client-credentials",
                "pgadminMasterPassword" | "masterPassword",
            ) => ("pgadminMasterPassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.crypto.ssh-pgp-keys",
                "keyPassphrase" | "passphrase",
            ) => ("keyPassphrase", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.crypto.volume-headers",
                "volumePassphrase" | "passphrase",
            ) => ("volumePassphrase", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.crypto.volume-headers",
                "veracryptPim" | "pim",
            ) => ("veracryptPim", AnalysisSecretKind::Text, None),
            (
                "org.martyrdom.crypto.volume-headers",
                "volumeFormat" | "format",
            ) => ("volumeFormat", AnalysisSecretKind::Text, None),
            (
                "org.martyrdom.crypto.volume-headers",
                "veracryptHash" | "hash",
            ) => ("veracryptHash", AnalysisSecretKind::Text, None),
            (
                "org.martyrdom.crypto.volume-headers",
                "veracryptIterations" | "iterations",
            ) => ("veracryptIterations", AnalysisSecretKind::Text, None),
            (
                "org.martyrdom.apple.notes-recovery",
                "appleNotesPassword" | "password",
            ) => ("appleNotesPassword", AnalysisSecretKind::Password, None),
            ("org.martyrdom.password.keepass-recovery", "password") => {
                ("password", AnalysisSecretKind::Password, None)
            }
            (
                "org.martyrdom.password.pwsafe-recovery",
                "password" | "pwsafePassword",
            ) => ("pwsafePassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.password.bitwarden-recovery",
                "password" | "bitwardenPassword",
            ) => ("bitwardenPassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.password.bitwarden-recovery",
                "email" | "bitwardenEmail",
            ) => ("bitwardenEmail", AnalysisSecretKind::Text, None),
            (
                "org.martyrdom.password.onepassword-recovery",
                "password" | "onepasswordPassword",
            ) => ("onepasswordPassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.crypto.wallet-vault-recovery",
                "password" | "walletPassword",
            ) => ("walletPassword", AnalysisSecretKind::Password, None),
            ("org.martyrdom.macos.keychain", "password") => {
                ("keychainPassword", AnalysisSecretKind::Password, None)
            }
            ("org.martyrdom.macos.keychain", "masterKeyHex") => (
                "keychainMasterKeyHex",
                AnalysisSecretKind::RawKeyHex,
                Some(&[24]),
            ),
            ("org.martyrdom.android.adb-backup-recovery", "password") => {
                ("password", AnalysisSecretKind::Password, None)
            }
            ("org.martyrdom.ios.backup-recovery", "password") => {
                ("password", AnalysisSecretKind::Password, None)
            }
            ("org.martyrdom.windows.efs-recovery", "privateKeyPkcs8Pem") => {
                ("privateKeyPkcs8Pem", AnalysisSecretKind::Text, None)
            }
            ("org.martyrdom.windows.efs-recovery", "privateKeyPassword") => {
                ("privateKeyPassword", AnalysisSecretKind::Password, None)
            }
            ("org.martyrdom.windows.efs-recovery", "pfxPassword") => {
                ("pfxPassword", AnalysisSecretKind::Password, None)
            }
            (
                "org.martyrdom.remote.winscp-recovery",
                "masterPassword" | "winscpMasterPassword",
            ) => ("winscpMasterPassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.remote.mremoteng-recovery",
                "masterPassword" | "mremotengMasterPassword",
            ) => (
                "mremotengMasterPassword",
                AnalysisSecretKind::Password,
                None,
            ),
            (
                "org.martyrdom.remote.filezilla-recovery",
                "masterPassword" | "filezillaMasterPassword",
            ) => (
                "filezillaMasterPassword",
                AnalysisSecretKind::Password,
                None,
            ),
            (
                "org.martyrdom.cloud.onedrive-odl-recovery",
                "keyHex" | "onedriveKeyHex",
            ) => (
                "onedriveKeyHex",
                AnalysisSecretKind::RawKeyHex,
                Some(&[16, 32]),
            ),
            (
                "org.martyrdom.cloud.cli-credentials",
                "masterPassword" | "mobaxtermMasterPassword",
            ) => (
                "mobaxtermMasterPassword",
                AnalysisSecretKind::Password,
                None,
            ),
            (
                "org.martyrdom.cloud.cli-credentials",
                "sessionP" | "mobaxtermSessionP",
            ) => (
                "mobaxtermSessionP",
                AnalysisSecretKind::Password,
                None,
            ),
            (
                "org.martyrdom.cloud.rclone-recovery",
                "configPassword" | "rcloneConfigPassword",
            ) => ("rcloneConfigPassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.chat.telegram-tdata-recovery",
                "passcode" | "telegramPasscode",
            ) => ("telegramPasscode", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.chat.telegram-tdata-recovery",
                "recoverAuthKeys" | "telegramRecoverAuthKeys",
            ) => ("telegramRecoverAuthKeys", AnalysisSecretKind::Text, None),
            (
                "org.martyrdom.chat.whatsapp-crypt-recovery",
                "e2eeKeyHex" | "whatsappE2eeKeyHex",
            ) => (
                "whatsappE2eeKeyHex",
                AnalysisSecretKind::RawKeyHex,
                Some(&[32]),
            ),
            (
                "org.martyrdom.chat.whatsapp-crypt-recovery",
                "keyHex" | "whatsappKeyHex",
            ) => ("whatsappKeyHex", AnalysisSecretKind::RawKeyHex, Some(&[32])),
            (
                "org.martyrdom.chat.whatsapp-crypt-recovery",
                "decrypt" | "whatsappDecrypt",
            ) => ("whatsappDecrypt", AnalysisSecretKind::Text, None),
            (
                "org.martyrdom.windows.defender-quarantine",
                "extractQuarantinedSample",
            ) => ("extractQuarantinedSample", AnalysisSecretKind::Text, None),
            (
                "org.martyrdom.ai.ide-artifacts",
                "captureSecretEnv",
            ) => ("captureSecretEnv", AnalysisSecretKind::Text, None),
            (
                "org.martyrdom.auth.backup-recovery",
                "authenticatorPassword" | "password",
            ) => ("authenticatorPassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.password.managers-tier2-recovery",
                "vaultPassword" | "password",
            ) => ("vaultPassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.password.managers-tier2-recovery",
                "vaultEmail" | "email",
            ) => ("vaultEmail", AnalysisSecretKind::Text, None),
            (
                "org.martyrdom.password.managers-tier2-recovery",
                "lastpassIterations" | "iterations",
            ) => ("lastpassIterations", AnalysisSecretKind::Text, None),
            (
                "org.martyrdom.password.managers-tier2-recovery",
                "keyfileHex",
            ) => ("keyfileHex", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.crypto.desktop-wallets",
                "walletPassword" | "password",
            ) => ("walletPassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.cloud.vault-recovery",
                "vaultPassword" | "password",
            ) => ("vaultPassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.archive.backup-container-recovery",
                "backupPassword" | "password",
            ) => ("backupPassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.apple.dmg-recovery",
                "dmgPassphrase" | "passphrase",
            ) => ("dmgPassphrase", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.apple.dmg-recovery",
                "extractDecryptedDmg",
            ) => ("extractDecryptedDmg", AnalysisSecretKind::Text, None),
            (
                "org.martyrdom.mail.credentials-recovery",
                "primaryPassword",
            ) => ("primaryPassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.mail.credentials-recovery"
                | "org.martyrdom.remote.terminal-sftp-recovery"
                | "org.martyrdom.dev.devops-secrets-recovery",
                "dpapiPassword",
            ) => ("dpapiPassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.mail.credentials-recovery"
                | "org.martyrdom.remote.terminal-sftp-recovery"
                | "org.martyrdom.dev.devops-secrets-recovery",
                "ntHashHex" | "dpapiNtHashHex",
            ) => ("dpapiNtHashHex", AnalysisSecretKind::RawKeyHex, Some(&[16])),
            (
                "org.martyrdom.mail.credentials-recovery"
                | "org.martyrdom.remote.terminal-sftp-recovery"
                | "org.martyrdom.dev.devops-secrets-recovery",
                "prekeyHex" | "dpapiPrekeyHex",
            ) => ("dpapiPrekeyHex", AnalysisSecretKind::RawKeyHex, Some(&[20])),
            (
                "org.martyrdom.notes.encrypted-recovery",
                "notesPassword" | "password",
            ) => ("notesPassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.notes.encrypted-recovery",
                "sessionDbKeyHex",
            ) => ("sessionDbKeyHex", AnalysisSecretKind::Password, Some(&[32])),
            (
                "org.martyrdom.remote.terminal-sftp-recovery",
                "securecrtPassphrase",
            ) => ("securecrtPassphrase", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.remote.terminal-sftp-recovery",
                "windowsUsername",
            ) => ("windowsUsername", AnalysisSecretKind::Text, None),
            (
                "org.martyrdom.remote.terminal-sftp-recovery",
                "windowsUserSid",
            ) => ("windowsUserSid", AnalysisSecretKind::Text, None),
            (
                "org.martyrdom.remote.terminal-sftp-recovery",
                "royaltsPassword",
            ) => ("royaltsPassword", AnalysisSecretKind::Password, None),
            (
                "org.martyrdom.dev.devops-secrets-recovery",
                "ansibleVaultPassword" | "vaultPassword",
            ) => ("ansibleVaultPassword", AnalysisSecretKind::Password, None),
            _ => {
                return Err(AppError::BadRequest(format!(
                    "technique '{}' does not declare analysis secret slot '{}'",
                    input.technique_id, input.slot
                )));
            }
        };
        if input.kind != expected_kind {
            return Err(AppError::BadRequest(format!(
                "analysis secret slot '{}' has the wrong kind",
                input.slot
            )));
        }
        let value = input.value.expose();
        if input.technique_id == "org.martyrdom.chat.zoom-native-db"
            && input.slot == "passphrase"
            && (value.len() != 44
                || !value.as_bytes()[..43]
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'+' | b'/'))
                || !b"AEIMQUYcgkosw048".contains(&value.as_bytes()[42])
                || value.as_bytes()[43] != b'=')
        {
            return Err(AppError::BadRequest(
                "Zoom passphrase must be exactly 44 ASCII Base64 characters encoding 32 bytes".into(),
            ));
        }
        if ((input.technique_id == "org.martyrdom.password.bitwarden-recovery"
            && worker_key == "bitwardenEmail")
            || (input.technique_id == "org.martyrdom.password.managers-tier2-recovery"
                && worker_key == "vaultEmail"))
            && (value.trim().is_empty()
                || value.len() > 512
                || value.chars().any(char::is_control))
        {
            return Err(AppError::BadRequest(format!(
                "{worker_key} must be a non-empty string up to 512 bytes with no control characters"
            )));
        }
        if input.technique_id == "org.martyrdom.password.managers-tier2-recovery"
            && worker_key == "lastpassIterations"
            && value
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|n| *n >= 1 && *n <= 2_000_000)
                .is_none()
        {
            return Err(AppError::BadRequest(
                "lastpassIterations must be an integer between 1 and 2000000".into(),
            ));
        }
        if input.technique_id == "org.martyrdom.remote.terminal-sftp-recovery"
            && worker_key == "windowsUsername"
            && (value.is_empty() || value.len() > 256 || value.chars().any(char::is_control))
        {
            return Err(AppError::BadRequest(
                "windowsUsername must be a non-empty string up to 256 bytes with no control characters".into(),
            ));
        }
        if input.technique_id == "org.martyrdom.remote.terminal-sftp-recovery"
            && worker_key == "windowsUserSid"
        {
            let mut parts = value.split('-');
            let sid_ok = value.len() <= 128
                && parts.next() == Some("S")
                && {
                    let mut count = 0usize;
                    let mut valid = true;
                    for part in parts {
                        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                            valid = false;
                            break;
                        }
                        count += 1;
                    }
                    valid && count >= 3
                };
            if !sid_ok {
                return Err(AppError::BadRequest(
                    "windowsUserSid must be a valid Windows SID (e.g., S-1-5-21-...)".into(),
                ));
            }
        }
        if ((input.technique_id == "org.martyrdom.chat.telegram-tdata-recovery"
            && worker_key == "telegramRecoverAuthKeys")
            || (input.technique_id == "org.martyrdom.chat.whatsapp-crypt-recovery"
                && worker_key == "whatsappDecrypt")
            || (input.technique_id == "org.martyrdom.windows.defender-quarantine"
                && worker_key == "extractQuarantinedSample")
            || (input.technique_id == "org.martyrdom.ai.ide-artifacts"
                && worker_key == "captureSecretEnv")
            || (input.technique_id == "org.martyrdom.apple.dmg-recovery"
                && worker_key == "extractDecryptedDmg"))
            && !matches!(value, "true" | "false")
        {
            return Err(AppError::BadRequest(format!(
                "analysis secret slot '{}' must be 'true' or 'false'",
                input.slot
            )));
        }
        if input.technique_id == "org.martyrdom.crypto.volume-headers" {
            match worker_key {
                "veracryptPim" => {
                    let parsed = value.trim().parse::<u32>().ok().filter(|n| *n >= 1 && *n <= 5_000);
                    if parsed.is_none() {
                        return Err(AppError::BadRequest(
                            "veracryptPim must be an integer between 1 and 5000".into(),
                        ));
                    }
                }
                "volumeFormat" => {
                    if !matches!(value, "auto" | "luks" | "veracrypt" | "truecrypt") {
                        return Err(AppError::BadRequest(
                            "volumeFormat must be one of auto, luks, veracrypt, or truecrypt".into(),
                        ));
                    }
                }
                "veracryptHash" => {
                    if !matches!(value, "auto" | "sha512" | "sha256") {
                        return Err(AppError::BadRequest(
                            "veracryptHash must be one of auto, sha512, or sha256".into(),
                        ));
                    }
                }
                "veracryptIterations" => {
                    let parsed = value
                        .trim()
                        .parse::<u32>()
                        .ok()
                        .filter(|n| *n >= 1 && *n <= 5_000_000);
                    if parsed.is_none() {
                        return Err(AppError::BadRequest(
                            "veracryptIterations must be an integer between 1 and 5000000".into(),
                        ));
                    }
                }
                _ => {}
            }
        }
        if let Some(lengths) = hex_lengths {
            let maximum_bytes = lengths.iter().copied().max().unwrap_or(0);
            if value.len() > maximum_bytes.saturating_mul(2) {
                return Err(AppError::BadRequest(format!(
                    "analysis secret slot '{}' exceeds its maximum byte length",
                    input.slot
                )));
            }
            if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) || value.len() % 2 != 0 {
                return Err(AppError::BadRequest(format!(
                    "analysis secret slot '{}' must contain hexadecimal bytes",
                    input.slot
                )));
            }
            let bytes = value.len() / 2;
            if !lengths.contains(&bytes) {
                return Err(AppError::BadRequest(format!(
                    "analysis secret slot '{}' has an unsupported byte length",
                    input.slot
                )));
            }
        } else if (input.technique_id == "org.martyrdom.cloud.dropbox-dbx-recovery"
            && matches!(input.slot.as_str(), "ksBlobHex" | "dropboxKsBlobHex"))
            || (input.technique_id == "org.martyrdom.password.managers-tier2-recovery"
                && worker_key == "keyfileHex")
        {
            if value.len() > 65_536 * 2 {
                return Err(AppError::BadRequest(format!(
                    "analysis secret slot '{}' exceeds its maximum byte length",
                    input.slot
                )));
            }
            if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) || value.len() % 2 != 0 {
                return Err(AppError::BadRequest(format!(
                    "analysis secret slot '{}' must contain hexadecimal bytes",
                    input.slot
                )));
            }
        } else {
            let maximum = if input.technique_id == "org.martyrdom.windows.efs-recovery"
                && input.slot == "privateKeyPkcs8Pem"
            {
                65_536
            } else {
                1_024
            };
            if value.len() > maximum {
                return Err(AppError::BadRequest(format!(
                    "analysis secret slot '{}' exceeds {maximum} bytes",
                    input.slot
                )));
            }
        }
        let slots = grouped.entry(input.technique_id).or_default();
        if slots.insert(worker_key.into(), input.value).is_some() {
            return Err(AppError::BadRequest(format!(
                "analysis secret slot '{}' was supplied more than once",
                input.slot
            )));
        }
    }

    if selected_ids.contains("org.martyrdom.crypto.aes-recovery") {
        let aes = grouped.get("org.martyrdom.crypto.aes-recovery");
        if aes.is_some_and(|slots| {
            slots.len() != 2 || !slots.contains_key("keyHex") || !slots.contains_key("ivHex")
        }) {
            return Err(AppError::BadRequest(
                "AES recovery requires exactly keyHex and ivHex analysis secrets".into(),
            ));
        }
    }
    if grouped
        .get("org.martyrdom.macos.keychain")
        .is_some_and(|slots| slots.len() > 1)
    {
        return Err(AppError::BadRequest(
            "macOS Keychain accepts at most one password or masterKeyHex analysis secret".into(),
        ));
    }
    if let Some(efs) = grouped.get("org.martyrdom.windows.efs-recovery") {
        let has_pem = efs.contains_key("privateKeyPkcs8Pem");
        let has_key_password = efs.contains_key("privateKeyPassword");
        let has_pfx_password = efs.contains_key("pfxPassword");
        if has_key_password && !has_pem {
            return Err(AppError::BadRequest(
                "EFS privateKeyPassword requires privateKeyPkcs8Pem".into(),
            ));
        }
        if has_pfx_password && (has_pem || has_key_password) {
            return Err(AppError::BadRequest(
                "EFS pfxPassword cannot be combined with privateKeyPkcs8Pem or privateKeyPassword"
                    .into(),
            ));
        }
    }
    if let Some(dropbox) = grouped.get("org.martyrdom.cloud.dropbox-dbx-recovery") {
        let has_direct = dropbox.contains_key("dropboxDbxKeyHex");
        let has_ks_blob = dropbox.contains_key("dropboxKsBlobHex");
        let has_dpapi = dropbox.contains_key("dpapiPassword")
            || dropbox.contains_key("dpapiNtHashHex")
            || dropbox.contains_key("dpapiPrekeyHex");
        if has_direct && (has_dpapi || has_ks_blob) {
            return Err(AppError::BadRequest(
                "Dropbox DBX raw key cannot be combined with DPAPI recovery material or dropboxKsBlobHex".into(),
            ));
        }
        if !has_direct && !has_dpapi {
            return Err(AppError::BadRequest(
                "Dropbox DBX recovery requires either dropboxDbxKeyHex or at least one DPAPI password, ntHashHex, or prekeyHex".into(),
            ));
        }
    }
    if let Some(whatsapp) = grouped.get("org.martyrdom.chat.whatsapp-crypt-recovery") {
        let has_e2ee = whatsapp.contains_key("whatsappE2eeKeyHex");
        let has_raw = whatsapp.contains_key("whatsappKeyHex");
        if has_e2ee && has_raw {
            return Err(AppError::BadRequest(
                "WhatsApp recovery accepts either whatsappE2eeKeyHex or whatsappKeyHex, not both"
                    .into(),
            ));
        }
        if whatsapp
            .get("whatsappDecrypt")
            .is_some_and(|flag| flag.expose() == "false")
            && (has_e2ee || has_raw)
        {
            return Err(AppError::BadRequest(
                "WhatsApp key material cannot be supplied when whatsappDecrypt is disabled".into(),
            ));
        }
    }
    if let Some(volume) = grouped.get("org.martyrdom.crypto.volume-headers")
        && volume.contains_key("veracryptPim")
        && volume
            .get("volumeFormat")
            .is_some_and(|fmt| matches!(fmt.expose(), "luks" | "truecrypt"))
    {
        return Err(AppError::BadRequest(
            "veracryptPim cannot be combined with luks or truecrypt volumeFormat".into(),
        ));
    }
    Ok(grouped)
}

pub(crate) fn start_configured_analysis(
    state: &AppState,
    case_id: &str,
    source_id: &str,
    mut input: CreateAnalysisRun,
    config: Option<serde_json::Value>,
) -> AppResult<AnalysisRunResponse> {
    ensure_analysis_scope(state, case_id, source_id, true)?;
    let source = state
        .control
        .get_source(case_id, source_id)?
        .ok_or_else(|| AppError::NotFound("data source".into()))?;
    if source.status != "ready" {
        return Err(AppError::Conflict(format!(
            "data source is not ready for analysis (current status: {})",
            source.status
        )));
    }
    let selected_techniques = state
        .techniques
        .resolve_selection(input.technique_ids.as_deref(), &source.kind)?;
    if selected_techniques.is_empty() {
        return Err(AppError::BadRequest(
            "analysis run must select at least one compatible technique".into(),
        ));
    }
    let analysis_secret_references = std::mem::take(&mut input.analysis_secret_references);
    let mut analysis_secrets_by_technique = validate_analysis_secrets(
        std::mem::take(&mut input.analysis_secrets),
        &selected_techniques,
    )?;
    let volatility = crate::ingest::memory::validated_config(&source.kind, config)?;
    let firefox_selected = selected_techniques
        .iter()
        .any(|definition| definition.manifest.id == "org.martyrdom.browser.firefox");
    let chromium_selected = selected_techniques
        .iter()
        .any(|definition| definition.manifest.id == "org.martyrdom.browser.chromium");
    let electron_selected = selected_techniques
        .iter()
        .any(|definition| definition.manifest.id == "org.martyrdom.chat.electron-secrets");
    let zoom_selected = selected_techniques
        .iter()
        .any(|definition| definition.manifest.id == "org.martyrdom.chat.zoom-native-db");
    let zoom_decrypt = input.zoom_decrypt.unwrap_or(false);
    if input.zoom_decrypt.is_some() && !zoom_selected {
        return Err(AppError::BadRequest(
            "zoomDecrypt requires the Zoom native database technique to be selected".into(),
        ));
    }
    let zoom_secrets = analysis_secrets_by_technique.get("org.martyrdom.chat.zoom-native-db");
    if zoom_decrypt && zoom_secrets.is_none_or(BTreeMap::is_empty) {
        return Err(AppError::BadRequest(
            "zoomDecrypt requires exactly one Zoom passphrase, password, or prekeyHex analysis secret".into(),
        ));
    }
    if let Some(secrets) = zoom_secrets {
        if !zoom_decrypt {
            return Err(AppError::BadRequest(
                "Zoom analysis secrets require zoomDecrypt to be explicitly enabled".into(),
            ));
        }
        // The Zoom worker supports one recovery factor per run. Do not quietly
        // discard extra material or offer unsupported DPAPI slots.
        if secrets.len() != 1 {
            return Err(AppError::BadRequest(
                "Zoom accepts exactly one of passphrase, password, or prekeyHex".into(),
            ));
        }
    }
    let keychain_selected = selected_techniques
        .iter()
        .any(|definition| definition.manifest.id == "org.martyrdom.macos.keychain");
    let chromium_use_recovered_keychain_secret = input.chromium_use_recovered_keychain_secret;
    let electron_use_recovered_keychain_secret = input.electron_use_recovered_keychain_secret;
    let chromium_linux_keyring = analysis_secrets_by_technique
        .get("org.martyrdom.browser.chromium")
        .is_some_and(|slots| slots.contains_key("linuxKeyringPassword"));
    let electron_linux_keyring = analysis_secrets_by_technique
        .get("org.martyrdom.chat.electron-secrets")
        .is_some_and(|slots| slots.contains_key("linuxKeyringPassword"));
    let chromium_dpapi = analysis_secrets_by_technique
        .get("org.martyrdom.browser.chromium")
        .is_some_and(|slots| slots.keys().any(|key| key.starts_with("dpapi")));
    let chromium_v20_master_key = analysis_secrets_by_technique
        .get("org.martyrdom.browser.chromium")
        .is_some_and(|slots| slots.contains_key("chromiumV20MasterKeyHex"));
    let chromium_abe_key = analysis_secrets_by_technique
        .get("org.martyrdom.browser.chromium")
        .is_some_and(|slots| slots.contains_key("chromiumAbeKeyHex"));
    let dropbox_decrypt = analysis_secrets_by_technique
        .get("org.martyrdom.cloud.dropbox-dbx-recovery")
        .is_some_and(|slots| !slots.is_empty());
    let telegram_recover_auth_keys = analysis_secrets_by_technique
        .get_mut("org.martyrdom.chat.telegram-tdata-recovery")
        .and_then(|slots| slots.remove("telegramRecoverAuthKeys"))
        .is_some_and(|flag| flag.expose() == "true");
    if analysis_secrets_by_technique
        .get("org.martyrdom.chat.telegram-tdata-recovery")
        .is_some_and(BTreeMap::is_empty)
    {
        analysis_secrets_by_technique.remove("org.martyrdom.chat.telegram-tdata-recovery");
    }
    let whatsapp_explicit_decrypt = analysis_secrets_by_technique
        .get_mut("org.martyrdom.chat.whatsapp-crypt-recovery")
        .and_then(|slots| slots.remove("whatsappDecrypt"))
        .map(|flag| flag.expose() == "true");
    if analysis_secrets_by_technique
        .get("org.martyrdom.chat.whatsapp-crypt-recovery")
        .is_some_and(BTreeMap::is_empty)
    {
        analysis_secrets_by_technique.remove("org.martyrdom.chat.whatsapp-crypt-recovery");
    }
    let whatsapp_has_key = analysis_secrets_by_technique
        .get("org.martyrdom.chat.whatsapp-crypt-recovery")
        .is_some_and(|slots| {
            slots.contains_key("whatsappE2eeKeyHex") || slots.contains_key("whatsappKeyHex")
        });
    let whatsapp_decrypt = whatsapp_explicit_decrypt.unwrap_or(whatsapp_has_key);
    let defender_extract_quarantined_sample = analysis_secrets_by_technique
        .get_mut("org.martyrdom.windows.defender-quarantine")
        .and_then(|slots| slots.remove("extractQuarantinedSample"))
        .is_some_and(|flag| flag.expose() == "true");
    if analysis_secrets_by_technique
        .get("org.martyrdom.windows.defender-quarantine")
        .is_some_and(BTreeMap::is_empty)
    {
        analysis_secrets_by_technique.remove("org.martyrdom.windows.defender-quarantine");
    }
    let ai_ide_capture_secret_env = analysis_secrets_by_technique
        .get_mut("org.martyrdom.ai.ide-artifacts")
        .and_then(|slots| slots.remove("captureSecretEnv"))
        .is_some_and(|flag| flag.expose() == "true");
    if analysis_secrets_by_technique
        .get("org.martyrdom.ai.ide-artifacts")
        .is_some_and(BTreeMap::is_empty)
    {
        analysis_secrets_by_technique.remove("org.martyrdom.ai.ide-artifacts");
    }
    let volume_format = analysis_secrets_by_technique
        .get_mut("org.martyrdom.crypto.volume-headers")
        .and_then(|slots| slots.remove("volumeFormat"))
        .map(|v| v.expose().to_owned());
    let volume_veracrypt_pim = analysis_secrets_by_technique
        .get_mut("org.martyrdom.crypto.volume-headers")
        .and_then(|slots| slots.remove("veracryptPim"))
        .and_then(|v| v.expose().trim().parse::<u32>().ok());
    let volume_veracrypt_hash = analysis_secrets_by_technique
        .get_mut("org.martyrdom.crypto.volume-headers")
        .and_then(|slots| slots.remove("veracryptHash"))
        .map(|v| v.expose().to_owned());
    let volume_veracrypt_iterations = analysis_secrets_by_technique
        .get_mut("org.martyrdom.crypto.volume-headers")
        .and_then(|slots| slots.remove("veracryptIterations"))
        .and_then(|v| v.expose().trim().parse::<u32>().ok());
    if analysis_secrets_by_technique
        .get("org.martyrdom.crypto.volume-headers")
        .is_some_and(BTreeMap::is_empty)
    {
        analysis_secrets_by_technique.remove("org.martyrdom.crypto.volume-headers");
    }
    let has_volume_header_options = volume_format.is_some()
        || volume_veracrypt_pim.is_some()
        || volume_veracrypt_hash.is_some()
        || volume_veracrypt_iterations.is_some();
    let tier2_lastpass_iterations = analysis_secrets_by_technique
        .get_mut("org.martyrdom.password.managers-tier2-recovery")
        .and_then(|slots| slots.remove("lastpassIterations"))
        .and_then(|v| v.expose().trim().parse::<u32>().ok());
    if analysis_secrets_by_technique
        .get("org.martyrdom.password.managers-tier2-recovery")
        .is_some_and(BTreeMap::is_empty)
    {
        analysis_secrets_by_technique.remove("org.martyrdom.password.managers-tier2-recovery");
    }
    let apple_dmg_extract_decrypted_dmg = analysis_secrets_by_technique
        .get_mut("org.martyrdom.apple.dmg-recovery")
        .and_then(|slots| slots.remove("extractDecryptedDmg"))
        .is_some_and(|flag| flag.expose() == "true");
    if analysis_secrets_by_technique
        .get("org.martyrdom.apple.dmg-recovery")
        .is_some_and(BTreeMap::is_empty)
    {
        analysis_secrets_by_technique.remove("org.martyrdom.apple.dmg-recovery");
    }
    let electron_dpapi = analysis_secrets_by_technique
        .get("org.martyrdom.chat.electron-secrets")
        .is_some_and(|slots| slots.keys().any(|key| key.starts_with("dpapi")));
    if analysis_secret_references.len() > 2 {
        return Err(AppError::BadRequest(
            "analysisSecretReferences accepts at most 2 entries".into(),
        ));
    }
    let mut referenced_targets = BTreeSet::new();
    let mut referenced_chromium_secret = None;
    let mut referenced_electron_secret = None;
    for reference in &analysis_secret_references {
        let (selected, platform, direct_password, direct_key, linux_keyring) =
            match reference.technique_id.as_str() {
                "org.martyrdom.browser.chromium" => (
                    chromium_selected,
                    input.chromium_platform.as_deref(),
                    input.chromium_safe_storage_password.is_some(),
                    input.chromium_master_key_hex.is_some()
                        || chromium_v20_master_key
                        || chromium_abe_key,
                    chromium_linux_keyring,
                ),
                "org.martyrdom.chat.electron-secrets" => (
                    electron_selected,
                    input.electron_platform.as_deref(),
                    input.electron_safe_storage_password.is_some(),
                    input.electron_master_key_hex.is_some(),
                    electron_linux_keyring,
                ),
                _ => {
                    return Err(AppError::BadRequest(format!(
                        "technique '{}' does not support analysis secret references",
                        reference.technique_id
                    )));
                }
            };
        if reference.slot != "safeStoragePassword" || reference.field_path != "/attributes/secret" {
            return Err(AppError::BadRequest(
                "analysis secret references must target safeStoragePassword at /attributes/secret"
                    .into(),
            ));
        }
        if !selected {
            return Err(AppError::BadRequest(format!(
                "analysis secret reference targets unselected technique '{}'",
                reference.technique_id
            )));
        }
        if !referenced_targets.insert(reference.technique_id.as_str()) {
            return Err(AppError::BadRequest(format!(
                "analysis secret reference targets technique '{}' more than once",
                reference.technique_id
            )));
        }
        if platform != Some("macos") {
            return Err(AppError::BadRequest(format!(
                "analysis secret reference for '{}' requires its platform to be explicitly macos",
                reference.technique_id
            )));
        }
        let same_run_handoff = match reference.technique_id.as_str() {
            "org.martyrdom.browser.chromium" => chromium_use_recovered_keychain_secret,
            "org.martyrdom.chat.electron-secrets" => electron_use_recovered_keychain_secret,
            _ => false,
        };
        if direct_password || direct_key || linux_keyring || same_run_handoff {
            return Err(AppError::BadRequest(format!(
                "analysis secret reference for '{}' conflicts with directly supplied decryption material",
                reference.technique_id
            )));
        }
        let secret = state
            .analytics
            .resolve_analysis_secret_reference(case_id, source_id, reference)?
            .ok_or_else(|| {
                AppError::BadRequest(
                    "analysis secret reference is unavailable or not eligible for this recovery"
                        .into(),
                )
            })?;
        if reference.technique_id == "org.martyrdom.browser.chromium" {
            referenced_chromium_secret = Some(secret);
        } else {
            referenced_electron_secret = Some(secret);
        }
    }
    // Recovered plaintext is persisted as secret case evidence. Keep recovery
    // explicitly opt-in for API clients that omit both the flag and a secret;
    // supplying a decryption secret is itself an explicit recovery request.
    let firefox_decrypt_logins = input
        .firefox_decrypt_logins
        .unwrap_or(input.firefox_primary_password.is_some());
    let chromium_decrypt_secrets = input.chromium_decrypt_secrets.unwrap_or(
        input.chromium_safe_storage_password.is_some()
            || input.chromium_master_key_hex.is_some()
            || chromium_v20_master_key
            || chromium_abe_key
            || chromium_linux_keyring
            || chromium_dpapi
            || referenced_chromium_secret.is_some()
            || chromium_use_recovered_keychain_secret,
    );
    let electron_decrypt_supplied = input.electron_decrypt_secrets.is_some();
    let electron_decrypt_secrets = input.electron_decrypt_secrets.unwrap_or(
        input.electron_safe_storage_password.is_some()
            || input.electron_master_key_hex.is_some()
            || electron_linux_keyring
            || electron_dpapi
            || referenced_electron_secret.is_some()
            || electron_use_recovered_keychain_secret,
    );
    if firefox_decrypt_logins && !firefox_selected {
        return Err(AppError::BadRequest(
            "firefoxDecryptLogins requires the Firefox technique to be selected".into(),
        ));
    }
    if chromium_decrypt_secrets && !chromium_selected {
        return Err(AppError::BadRequest(
            "chromiumDecryptSecrets requires the Chromium technique to be selected".into(),
        ));
    }
    if (electron_decrypt_supplied || electron_decrypt_secrets) && !electron_selected {
        return Err(AppError::BadRequest(
            "electronDecryptSecrets requires the Electron chat secrets technique to be selected"
                .into(),
        ));
    }
    let chromium_platform_supplied = input.chromium_platform.is_some();
    let chromium_platform = input.chromium_platform.unwrap_or_else(|| "auto".into());
    if !matches!(
        chromium_platform.as_str(),
        "auto" | "linux" | "macos" | "windows"
    ) {
        return Err(AppError::BadRequest(
            "chromiumPlatform must be one of auto, linux, macos, or windows".into(),
        ));
    }
    if chromium_platform_supplied && !chromium_selected {
        return Err(AppError::BadRequest(
            "chromiumPlatform requires the Chromium technique to be selected".into(),
        ));
    }
    if chromium_platform_supplied && !chromium_decrypt_secrets {
        return Err(AppError::BadRequest(
            "chromiumPlatform cannot be supplied when Chromium decryption is disabled".into(),
        ));
    }
    let electron_platform_supplied = input.electron_platform.is_some();
    let electron_platform = input.electron_platform.unwrap_or_else(|| "auto".into());
    if !matches!(
        electron_platform.as_str(),
        "auto" | "linux" | "macos" | "windows"
    ) {
        return Err(AppError::BadRequest(
            "electronPlatform must be one of auto, linux, macos, or windows".into(),
        ));
    }
    if electron_platform_supplied && !electron_selected {
        return Err(AppError::BadRequest(
            "electronPlatform requires the Electron chat secrets technique to be selected".into(),
        ));
    }
    if electron_platform_supplied && !electron_decrypt_secrets {
        return Err(AppError::BadRequest(
            "electronPlatform cannot be supplied when Electron decryption is disabled".into(),
        ));
    }
    for (
        target,
        enabled,
        selected,
        decrypt_enabled,
        platform,
        direct_password,
        direct_key,
        linux_keyring,
        referenced,
    ) in [
        (
            "org.martyrdom.browser.chromium",
            chromium_use_recovered_keychain_secret,
            chromium_selected,
            chromium_decrypt_secrets,
            chromium_platform.as_str(),
            input.chromium_safe_storage_password.is_some(),
            input.chromium_master_key_hex.is_some()
                || chromium_v20_master_key
                || chromium_abe_key,
            chromium_linux_keyring,
            referenced_chromium_secret.is_some(),
        ),
        (
            "org.martyrdom.chat.electron-secrets",
            electron_use_recovered_keychain_secret,
            electron_selected,
            electron_decrypt_secrets,
            electron_platform.as_str(),
            input.electron_safe_storage_password.is_some(),
            input.electron_master_key_hex.is_some(),
            electron_linux_keyring,
            referenced_electron_secret.is_some(),
        ),
    ] {
        if !enabled {
            continue;
        }
        if !selected || !keychain_selected {
            return Err(AppError::BadRequest(format!(
                "same-run Keychain recovery for '{target}' requires both it and the macOS Keychain technique to be selected"
            )));
        }
        if !decrypt_enabled {
            return Err(AppError::BadRequest(format!(
                "same-run Keychain recovery for '{target}' requires protected-value recovery to be enabled"
            )));
        }
        if platform != "macos" {
            return Err(AppError::BadRequest(format!(
                "same-run Keychain recovery for '{target}' requires its platform to be explicitly macos"
            )));
        }
        if direct_password || direct_key || linux_keyring || referenced {
            return Err(AppError::BadRequest(format!(
                "same-run Keychain recovery for '{target}' conflicts with directly supplied or referenced decryption material"
            )));
        }
        if analysis_secrets_by_technique
            .get("org.martyrdom.macos.keychain")
            .map_or(0, BTreeMap::len)
            != 1
        {
            return Err(AppError::BadRequest(
                "same-run Keychain recovery requires exactly one Keychain password or masterKeyHex analysis secret".into(),
            ));
        }
    }
    let mut firefox_primary_password = input.firefox_primary_password;
    let mut chromium_safe_storage_password = input
        .chromium_safe_storage_password
        .or(referenced_chromium_secret);
    let mut chromium_master_key_hex = input.chromium_master_key_hex;
    let mut electron_safe_storage_password = input
        .electron_safe_storage_password
        .or(referenced_electron_secret);
    let mut electron_master_key_hex = input.electron_master_key_hex;
    if let Some(secret) = firefox_primary_password.as_ref() {
        if !firefox_selected {
            return Err(AppError::BadRequest(
                "firefoxPrimaryPassword requires the Firefox technique to be selected".into(),
            ));
        }
        if !firefox_decrypt_logins {
            return Err(AppError::BadRequest("firefoxPrimaryPassword cannot be supplied when Firefox login decryption is disabled".into()));
        }
        if secret.len() > 1_024 || secret.expose().contains('\0') {
            return Err(AppError::BadRequest(
                "firefoxPrimaryPassword must contain at most 1024 bytes and no NUL characters"
                    .into(),
            ));
        }
        if secret.is_empty() {
            firefox_primary_password = None;
        }
    }
    if let Some(secret) = chromium_safe_storage_password.as_ref() {
        if !chromium_selected {
            return Err(AppError::BadRequest(
                "chromiumSafeStoragePassword requires the Chromium technique to be selected".into(),
            ));
        }
        if !chromium_decrypt_secrets {
            return Err(AppError::BadRequest(
                "chromiumSafeStoragePassword cannot be supplied when Chromium decryption is disabled".into(),
            ));
        }
        if secret.len() > 1_024 || secret.expose().contains('\0') {
            return Err(AppError::BadRequest(
                "chromiumSafeStoragePassword must contain at most 1024 bytes and no NUL characters"
                    .into(),
            ));
        }
        if secret.is_empty() {
            chromium_safe_storage_password = None;
        }
    }
    if let Some(secret) = chromium_master_key_hex.as_ref() {
        if !chromium_selected {
            return Err(AppError::BadRequest(
                "chromiumMasterKeyHex requires the Chromium technique to be selected".into(),
            ));
        }
        if !chromium_decrypt_secrets {
            return Err(AppError::BadRequest(
                "chromiumMasterKeyHex cannot be supplied when Chromium decryption is disabled"
                    .into(),
            ));
        }
        let key = secret.expose();
        if !key.is_empty() && (key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(AppError::BadRequest(
                "chromiumMasterKeyHex must be exactly 64 hexadecimal characters".into(),
            ));
        }
        if key.is_empty() {
            chromium_master_key_hex = None;
        }
    }
    if chromium_linux_keyring && chromium_safe_storage_password.is_some() {
        return Err(AppError::BadRequest(
            "supply either chromiumSafeStoragePassword or linuxKeyringPassword, not both".into(),
        ));
    }
    if chromium_dpapi
        && (chromium_safe_storage_password.is_some()
            || chromium_master_key_hex.is_some()
            || chromium_linux_keyring)
    {
        return Err(AppError::BadRequest(
            "Chromium DPAPI recovery conflicts with directly supplied profile-key, Safe Storage, or Linux keyring material".into(),
        ));
    }
    if chromium_dpapi
        && (!chromium_decrypt_secrets || !matches!(chromium_platform.as_str(), "auto" | "windows"))
    {
        return Err(AppError::BadRequest(
            "Chromium DPAPI recovery requires protected-value recovery and platform auto or windows"
                .into(),
        ));
    }
    if chromium_linux_keyring && !matches!(chromium_platform.as_str(), "auto" | "linux") {
        return Err(AppError::BadRequest(
            "Chromium linuxKeyringPassword requires platform auto or linux".into(),
        ));
    }
    if chromium_safe_storage_password.is_some() && chromium_platform == "windows" {
        return Err(AppError::BadRequest(
            "chromiumSafeStoragePassword is not valid for the Windows Chromium platform".into(),
        ));
    }
    if chromium_master_key_hex.is_some() && matches!(chromium_platform.as_str(), "linux" | "macos")
    {
        return Err(AppError::BadRequest(
            "chromiumMasterKeyHex is only valid for the Windows Chromium platform or auto detection"
                .into(),
        ));
    }
    if (chromium_v20_master_key || chromium_abe_key) && !chromium_decrypt_secrets {
        return Err(AppError::BadRequest(
            "chromiumV20MasterKeyHex and chromiumAbeKeyHex cannot be supplied when Chromium decryption is disabled"
                .into(),
        ));
    }
    if (chromium_v20_master_key || chromium_abe_key)
        && matches!(chromium_platform.as_str(), "linux" | "macos")
    {
        return Err(AppError::BadRequest(
            "chromiumV20MasterKeyHex and chromiumAbeKeyHex are only valid for the Windows Chromium platform or auto detection"
                .into(),
        ));
    }
    if (chromium_v20_master_key || chromium_abe_key)
        && (chromium_safe_storage_password.is_some() || chromium_linux_keyring)
    {
        return Err(AppError::BadRequest(
            "Chromium Windows v20/ABE keys conflict with Safe Storage or Linux keyring material"
                .into(),
        ));
    }
    if let Some(secret) = electron_safe_storage_password.as_ref() {
        if !electron_selected {
            return Err(AppError::BadRequest(
                "electronSafeStoragePassword requires the Electron chat secrets technique to be selected".into(),
            ));
        }
        if !electron_decrypt_secrets {
            return Err(AppError::BadRequest(
                "electronSafeStoragePassword cannot be supplied when Electron decryption is disabled".into(),
            ));
        }
        if secret.len() > 1_024 || secret.expose().contains('\0') {
            return Err(AppError::BadRequest(
                "electronSafeStoragePassword must contain at most 1024 bytes and no NUL characters"
                    .into(),
            ));
        }
        if secret.is_empty() {
            electron_safe_storage_password = None;
        }
    }
    if let Some(secret) = electron_master_key_hex.as_ref() {
        if !electron_selected {
            return Err(AppError::BadRequest(
                "electronMasterKeyHex requires the Electron chat secrets technique to be selected"
                    .into(),
            ));
        }
        if !electron_decrypt_secrets {
            return Err(AppError::BadRequest(
                "electronMasterKeyHex cannot be supplied when Electron decryption is disabled"
                    .into(),
            ));
        }
        let key = secret.expose();
        if !key.is_empty() && (key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(AppError::BadRequest(
                "electronMasterKeyHex must be exactly 64 hexadecimal characters".into(),
            ));
        }
        if key.is_empty() {
            electron_master_key_hex = None;
        }
    }
    if electron_linux_keyring && electron_safe_storage_password.is_some() {
        return Err(AppError::BadRequest(
            "supply either electronSafeStoragePassword or linuxKeyringPassword, not both".into(),
        ));
    }
    if electron_dpapi
        && (electron_safe_storage_password.is_some()
            || electron_master_key_hex.is_some()
            || electron_linux_keyring)
    {
        return Err(AppError::BadRequest(
            "Electron DPAPI recovery conflicts with directly supplied profile-key, Safe Storage, or Linux keyring material".into(),
        ));
    }
    if electron_dpapi
        && (!electron_decrypt_secrets || !matches!(electron_platform.as_str(), "auto" | "windows"))
    {
        return Err(AppError::BadRequest(
            "Electron DPAPI recovery requires protected-value recovery and platform auto or windows"
                .into(),
        ));
    }
    if electron_linux_keyring && !matches!(electron_platform.as_str(), "auto" | "linux") {
        return Err(AppError::BadRequest(
            "Electron linuxKeyringPassword requires platform auto or linux".into(),
        ));
    }
    if electron_safe_storage_password.is_some() && electron_platform == "windows" {
        return Err(AppError::BadRequest(
            "electronSafeStoragePassword is not valid for the Windows Electron platform".into(),
        ));
    }
    if electron_master_key_hex.is_some() && matches!(electron_platform.as_str(), "linux" | "macos")
    {
        return Err(AppError::BadRequest(
            "electronMasterKeyHex is only valid for the Windows Electron platform or auto detection"
                .into(),
        ));
    }
    let custom_memory = volatility.contains_key("plugins") || volatility.contains_key("profile");
    let replayable = !custom_memory
        && analysis_secrets_by_technique.is_empty()
        && firefox_primary_password.is_none()
        && chromium_safe_storage_password.is_none()
        && chromium_master_key_hex.is_none()
        && electron_safe_storage_password.is_none()
        && electron_master_key_hex.is_none()
        && !chromium_use_recovered_keychain_secret
        && !electron_use_recovered_keychain_secret
        && !telegram_recover_auth_keys
        && !whatsapp_decrypt
        && !defender_extract_quarantined_sample
        && !ai_ide_capture_secret_env
        && !has_volume_header_options
        && tier2_lastpass_iterations.is_none()
        && !apple_dmg_extract_decrypted_dmg;
    let replay_block_reason = (!replayable).then(|| {
        if custom_memory {
            return "Memory inventory settings were not persisted; start a new analysis with the original settings".into();
        }
        if defender_extract_quarantined_sample
            && !ai_ide_capture_secret_env
            && analysis_secrets_by_technique.is_empty()
            && firefox_primary_password.is_none()
            && chromium_safe_storage_password.is_none()
            && chromium_master_key_hex.is_none()
            && electron_safe_storage_password.is_none()
            && electron_master_key_hex.is_none()
            && !chromium_use_recovered_keychain_secret
            && !electron_use_recovered_keychain_secret
            && !telegram_recover_auth_keys
            && !whatsapp_decrypt
        {
            return "Windows Defender quarantine sample extraction is an opt-in setting that was not persisted; start a new analysis with the original settings".into();
        }
        if ai_ide_capture_secret_env
            && !defender_extract_quarantined_sample
            && analysis_secrets_by_technique.is_empty()
            && firefox_primary_password.is_none()
            && chromium_safe_storage_password.is_none()
            && chromium_master_key_hex.is_none()
            && electron_safe_storage_password.is_none()
            && electron_master_key_hex.is_none()
            && !chromium_use_recovered_keychain_secret
            && !electron_use_recovered_keychain_secret
            && !telegram_recover_auth_keys
            && !whatsapp_decrypt
        {
            return "AI IDE MCP secret environment capture is an opt-in setting that was not persisted; start a new analysis with the original settings".into();
        }
        "The original run used ephemeral decryption secrets that were intentionally not persisted"
            .into()
    });
    let technique_versions = selected_techniques
        .iter()
        .map(|definition| {
            (
                definition.manifest.id.clone(),
                definition.manifest.version.clone(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let replay_technique_ids = selected_techniques
        .iter()
        .map(|definition| definition.manifest.id.clone())
        .collect::<Vec<_>>();
    let timestamp = now();
    let job = JobRecord {
        id: Ulid::new().to_string(),
        case_id: case_id.into(),
        data_source_id: source.id.clone(),
        technique_id: None,
        technique_version: None,
        parent_job_id: None,
        status: "queued".into(),
        phase: "queued".into(),
        processed: 0,
        total: Some(selected_techniques.len() as u64),
        warning_count: 0,
        message: "Waiting for analysis worker".into(),
        error: None,
        created_at: timestamp.clone(),
        started_at: None,
        completed_at: None,
        elapsed_ms: 0,
    };
    // Windows Chromium/Electron consumers may privately unwrap their own
    // Local State key when the explicitly selected DPAPI master-key technique
    // received recovery material. Duplicate only into zeroizing run memory;
    // none of these values enter the persisted plan or event journal.
    let dpapi_consumer_secrets = analysis_secrets_by_technique
        .get("org.martyrdom.windows.dpapi-masterkeys")
        .cloned()
        .unwrap_or_default();
    let mut scheduled = Vec::with_capacity(selected_techniques.len());
    for definition in selected_techniques {
        let technique_job = JobRecord {
            id: Ulid::new().to_string(),
            case_id: case_id.into(),
            data_source_id: source.id.clone(),
            technique_id: Some(definition.manifest.id.clone()),
            technique_version: Some(definition.manifest.version.clone()),
            parent_job_id: Some(job.id.clone()),
            status: "queued".into(),
            phase: "waiting-for-analysis".into(),
            processed: 0,
            total: None,
            warning_count: 0,
            message: "Waiting for analysis input selection".into(),
            error: None,
            created_at: timestamp.clone(),
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        };
        let run = ModuleRunRecord {
            id: Ulid::new().to_string(),
            case_id: case_id.into(),
            data_source_id: source.id.clone(),
            job_id: technique_job.id.clone(),
            technique_id: definition.manifest.id.clone(),
            technique_version: definition.manifest.version.clone(),
            status: "queued".into(),
            processed: 0,
            artifact_count: 0,
            warning_count: 0,
            message: "Waiting for analysis input selection".into(),
            error: None,
            created_at: timestamp.clone(),
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        };
        let run_config = if definition.manifest.id == "org.martyrdom.browser.firefox" {
            TechniqueRunConfig::firefox(firefox_primary_password.take(), firefox_decrypt_logins)
        } else if definition.manifest.id == "org.martyrdom.browser.chromium" {
            let mut consumer_secrets = dpapi_consumer_secrets.clone();
            if let Some(own) = analysis_secrets_by_technique.remove(&definition.manifest.id) {
                consumer_secrets.extend(own);
            }
            TechniqueRunConfig::chromium(
                chromium_safe_storage_password.take(),
                chromium_master_key_hex.take(),
                chromium_decrypt_secrets,
                chromium_platform.clone(),
                consumer_secrets,
                chromium_use_recovered_keychain_secret,
            )
        } else if definition.manifest.id == "org.martyrdom.chat.electron-secrets" {
            let mut consumer_secrets = dpapi_consumer_secrets.clone();
            if let Some(own) = analysis_secrets_by_technique.remove(&definition.manifest.id) {
                consumer_secrets.extend(own);
            }
            TechniqueRunConfig::electron(
                electron_safe_storage_password.take(),
                electron_master_key_hex.take(),
                electron_decrypt_secrets,
                electron_platform.clone(),
                consumer_secrets,
                electron_use_recovered_keychain_secret,
            )
        } else if definition.manifest.id == "org.martyrdom.chat.zoom-native-db" {
            TechniqueRunConfig::zoom(
                zoom_decrypt,
                analysis_secrets_by_technique
                    .remove(&definition.manifest.id)
                    .unwrap_or_default(),
            )
        } else if definition.manifest.id == "org.martyrdom.cloud.dropbox-dbx-recovery" {
            TechniqueRunConfig::dropbox(
                dropbox_decrypt,
                analysis_secrets_by_technique
                    .remove(&definition.manifest.id)
                    .unwrap_or_default(),
            )
        } else if definition.manifest.id == "org.martyrdom.chat.telegram-tdata-recovery" {
            TechniqueRunConfig::telegram_tdata(
                telegram_recover_auth_keys,
                analysis_secrets_by_technique
                    .remove(&definition.manifest.id)
                    .unwrap_or_default(),
            )
        } else if definition.manifest.id == "org.martyrdom.chat.whatsapp-crypt-recovery" {
            TechniqueRunConfig::whatsapp_crypt(
                whatsapp_decrypt,
                analysis_secrets_by_technique
                    .remove(&definition.manifest.id)
                    .unwrap_or_default(),
            )
        } else if definition.manifest.id == "org.martyrdom.windows.defender-quarantine" {
            TechniqueRunConfig::defender_quarantine(defender_extract_quarantined_sample)
        } else if definition.manifest.id == "org.martyrdom.ai.ide-artifacts" {
            TechniqueRunConfig::ai_ide_artifacts(ai_ide_capture_secret_env)
        } else if definition.manifest.id == "org.martyrdom.crypto.volume-headers" {
            TechniqueRunConfig::volume_headers(
                volume_format.clone(),
                volume_veracrypt_pim,
                volume_veracrypt_hash.clone(),
                volume_veracrypt_iterations,
                analysis_secrets_by_technique
                    .remove(&definition.manifest.id)
                    .unwrap_or_default(),
            )
        } else if definition.manifest.id == "org.martyrdom.password.managers-tier2-recovery" {
            TechniqueRunConfig::password_managers_tier2(
                tier2_lastpass_iterations,
                analysis_secrets_by_technique
                    .remove(&definition.manifest.id)
                    .unwrap_or_default(),
            )
        } else if definition.manifest.id == "org.martyrdom.apple.dmg-recovery" {
            TechniqueRunConfig::apple_dmg(
                apple_dmg_extract_decrypted_dmg,
                analysis_secrets_by_technique
                    .remove(&definition.manifest.id)
                    .unwrap_or_default(),
            )
        } else if let Some(secrets) = analysis_secrets_by_technique.remove(&definition.manifest.id)
        {
            TechniqueRunConfig::analysis_secrets(secrets)
        } else {
            TechniqueRunConfig::for_source(&definition.manifest.id, &volatility)
        };
        scheduled.push(ScheduledTechnique {
            definition,
            job: technique_job,
            run,
            run_config,
        });
    }
    let stored_jobs = scheduled
        .iter()
        .map(|technique| technique.job.clone())
        .collect::<Vec<_>>();
    let stored_runs = scheduled
        .iter()
        .map(|technique| technique.run.clone())
        .collect::<Vec<_>>();
    let replay = AnalysisPlanRecord {
        job_id: job.id.clone(),
        case_id: case_id.into(),
        data_source_id: source.id.clone(),
        technique_ids: replay_technique_ids,
        technique_versions,
        firefox_decrypt_logins,
        chromium_decrypt_secrets,
        chromium_platform,
        electron_decrypt_secrets,
        electron_platform,
        zoom_decrypt,
        replayable,
        replay_block_reason,
        created_at: timestamp,
    };
    state
        .control
        .create_analysis_plan(&job, &stored_jobs, &stored_runs, &replay)?;
    if let Err(error) = state.events.publish(case_id, "job.updated", &job) {
        tracing::warn!(case_id, error = %error, "analysis job was created but its live event could not be journaled");
    }
    for technique in &scheduled {
        if let Err(error) = state.events.publish(case_id, "job.updated", &technique.job) {
            tracing::warn!(case_id, error = %error, "analysis technique job was created but its live event could not be journaled");
        }
        if let Err(error) = state
            .events
            .publish(case_id, "technique.updated", &technique.run)
        {
            tracing::warn!(case_id, error = %error, "analysis module run was created but its live event could not be journaled");
        }
    }
    let response = AnalysisRunResponse {
        job: job.clone(),
        technique_runs: stored_runs,
    };
    state.ingest.start_analysis(source, job, scheduled)?;
    Ok(response)
}

fn ensure_analysis_scope(
    state: &AppState,
    case_id: &str,
    source_id: &str,
    open: bool,
) -> AppResult<()> {
    let case = state
        .control
        .get_case(case_id)?
        .ok_or_else(|| AppError::NotFound("case".into()))?;
    if open && case.status != "open" {
        return Err(AppError::Conflict(
            "case is closed; reopen it before starting new work".into(),
        ));
    }
    if state.deletion.pending(case_id, Some(source_id))? {
        return Err(AppError::Conflict(
            "deletion cleanup remains pending; retry the same DELETE after resolving the cause"
                .into(),
        ));
    }
    Ok(())
}

pub(crate) fn cancel_analysis_job_command(
    state: &AppState,
    case_id: &str,
    source_id: &str,
    job_id: &str,
) -> AppResult<AnalysisJobActionResponse> {
    ensure_analysis_scope(state, case_id, source_id, false)?;
    let job = state
        .control
        .get_job(case_id, source_id, job_id)?
        .ok_or_else(|| AppError::NotFound("analysis job".into()))?;
    let root_id = job.parent_job_id.clone().unwrap_or_else(|| job.id.clone());
    let root = state
        .control
        .get_job(case_id, source_id, &root_id)?
        .ok_or_else(|| AppError::NotFound("analysis parent job".into()))?;
    if state
        .control
        .get_analysis_plan(case_id, source_id, &root_id)?
        .is_none()
    {
        return Err(AppError::Conflict(
            "source-ingest jobs cannot be cancelled through the analysis action endpoint".into(),
        ));
    }
    if matches!(
        root.status.as_str(),
        "complete" | "failed" | "skipped" | "cancelled"
    ) {
        return Ok(AnalysisJobActionResponse { job: root });
    }
    if !state.ingest.request_analysis_cancel(&root_id) {
        return Err(AppError::Conflict(
            "analysis job is not active in this coordinator process".into(),
        ));
    }
    if let Err(error) = state.events.publish(
        case_id,
        "case.notice",
        &json!({"level":"info","message":"Analysis cancellation requested","jobId":root_id}),
    ) {
        tracing::warn!(case_id, error = %error, "analysis cancellation was requested but its notice could not be journaled");
    }
    Ok(AnalysisJobActionResponse { job: root })
}

pub(crate) fn cancel_technique_job_command(
    state: &AppState,
    case_id: &str,
    source_id: &str,
    job_id: &str,
) -> AppResult<AnalysisJobActionResponse> {
    ensure_analysis_scope(state, case_id, source_id, false)?;
    let job = state
        .control
        .get_job(case_id, source_id, job_id)?
        .ok_or_else(|| AppError::NotFound("technique job".into()))?;
    if job.parent_job_id.is_none() || job.technique_id.is_none() {
        return Err(AppError::BadRequest(
            "use analysis cancellation to cancel a parent analysis run".into(),
        ));
    }
    if matches!(
        job.status.as_str(),
        "complete" | "failed" | "skipped" | "cancelled"
    ) {
        return Ok(AnalysisJobActionResponse { job });
    }
    if !state.ingest.request_technique_cancel(&job.id) {
        return Err(AppError::Conflict(
            "technique job is not active in this coordinator process".into(),
        ));
    }
    if let Err(error) = state.events.publish(
        case_id,
        "case.notice",
        &json!({"level":"info","message":"Technique cancellation requested","jobId":job.id}),
    ) {
        tracing::warn!(case_id, error = %error, "technique cancellation was requested but its notice could not be journaled");
    }
    Ok(AnalysisJobActionResponse { job })
}

pub(crate) fn defer_technique_job_command(
    state: &AppState,
    case_id: &str,
    source_id: &str,
    job_id: &str,
) -> AppResult<AnalysisJobActionResponse> {
    ensure_analysis_scope(state, case_id, source_id, false)?;
    let mut job = state
        .control
        .get_job(case_id, source_id, job_id)?
        .ok_or_else(|| AppError::NotFound("technique job".into()))?;
    if job.parent_job_id.is_none() || job.technique_id.is_none() {
        return Err(AppError::BadRequest(
            "only individual technique jobs can be deferred in the queue".into(),
        ));
    }
    if !matches!(job.status.as_str(), "queued" | "running") {
        return Ok(AnalysisJobActionResponse { job });
    }
    if !state.ingest.defer_technique(&job.id) {
        return Err(AppError::Conflict(
            "technique job is not active in this coordinator process".into(),
        ));
    }
    job.status = "queued".into();
    job.phase = "deferred".into();
    job.message = "Moved later in queue".into();
    let _ = state.control.update_job(&job);
    let _ = state.events.publish(case_id, "job.updated", &job);
    if let Err(error) = state.events.publish(
        case_id,
        "case.notice",
        &json!({"level":"info","message":"Technique moved later in queue","jobId":job.id}),
    ) {
        tracing::warn!(case_id, error = %error, "technique deferral notice could not be journaled");
    }
    Ok(AnalysisJobActionResponse { job })
}

pub(crate) fn retry_analysis_job_command(
    state: &AppState,
    case_id: &str,
    source_id: &str,
    job_id: &str,
) -> AppResult<AnalysisRunResponse> {
    ensure_analysis_scope(state, case_id, source_id, true)?;
    let job = state
        .control
        .get_job(case_id, source_id, job_id)?
        .ok_or_else(|| AppError::NotFound("analysis job".into()))?;
    if !matches!(job.status.as_str(), "failed" | "skipped" | "cancelled") {
        return Err(AppError::Conflict(
            "only failed, skipped, or cancelled analysis jobs can be retried".into(),
        ));
    }
    let root_id = job.parent_job_id.clone().unwrap_or_else(|| job.id.clone());
    let plan = state
        .control
        .get_analysis_plan(case_id, source_id, &root_id)?
        .ok_or_else(|| {
            AppError::Conflict(
                "source-ingest jobs and legacy analysis jobs have no replayable plan".into(),
            )
        })?;
    if !plan.replayable {
        return Err(AppError::Conflict(plan.replay_block_reason.unwrap_or_else(
            || "the original analysis configuration cannot be replayed safely".into(),
        )));
    }
    let technique_ids = match job.technique_id.as_ref() {
        Some(id) => vec![id.clone()],
        None => plan.technique_ids.clone(),
    };
    let source = state
        .control
        .get_source(case_id, source_id)?
        .ok_or_else(|| AppError::NotFound("data source".into()))?;
    let current = state
        .techniques
        .resolve_selection(Some(&technique_ids), &source.kind)?;
    for definition in &current {
        if plan.technique_versions.get(&definition.manifest.id)
            != Some(&definition.manifest.version)
        {
            return Err(AppError::Conflict(format!(
                "technique '{}' changed version since the original run; create a new analysis run explicitly",
                definition.manifest.id
            )));
        }
    }
    let firefox_selected = technique_ids
        .iter()
        .any(|id| id == "org.martyrdom.browser.firefox");
    let chromium_selected = technique_ids
        .iter()
        .any(|id| id == "org.martyrdom.browser.chromium");
    let electron_selected = technique_ids
        .iter()
        .any(|id| id == "org.martyrdom.chat.electron-secrets");
    let zoom_selected = technique_ids
        .iter()
        .any(|id| id == "org.martyrdom.chat.zoom-native-db");
    start_analysis_command(
        state,
        case_id,
        source_id,
        CreateAnalysisRun {
            technique_ids: Some(technique_ids),
            analysis_secrets: Vec::new(),
            analysis_secret_references: Vec::new(),
            firefox_primary_password: None,
            firefox_decrypt_logins: firefox_selected.then_some(plan.firefox_decrypt_logins),
            chromium_safe_storage_password: None,
            chromium_master_key_hex: None,
            chromium_decrypt_secrets: chromium_selected.then_some(plan.chromium_decrypt_secrets),
            chromium_platform: (chromium_selected && plan.chromium_decrypt_secrets)
                .then(|| plan.chromium_platform.clone()),
            chromium_use_recovered_keychain_secret: false,
            electron_safe_storage_password: None,
            electron_master_key_hex: None,
            electron_decrypt_secrets: electron_selected.then_some(plan.electron_decrypt_secrets),
            electron_platform: (electron_selected && plan.electron_decrypt_secrets)
                .then(|| plan.electron_platform.clone()),
            electron_use_recovered_keychain_secret: false,
            zoom_decrypt: zoom_selected.then_some(plan.zoom_decrypt),
        },
    )
}

pub(crate) fn health_snapshot_command(state: &AppState) -> HealthSnapshot {
    let capable = state.deletion.capable();
    HealthSnapshot {
        status: "ok".into(),
        service: "martyrdom-api".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        analytics: state.analytics.engine_name().into(),
        capabilities: HealthCapabilities {
            delete_cases: capable,
            delete_data_sources: capable,
        },
    }
}

pub(crate) fn list_audit_events_command(
    state: &AppState,
    case_id: &str,
    limit: usize,
) -> AppResult<Vec<AuditEventRecord>> {
    state
        .control
        .get_case(case_id)?
        .ok_or_else(|| AppError::NotFound("case".into()))?;
    state.control.list_audit_events(case_id, limit)
}

pub(crate) fn list_technique_runs_command(
    state: &AppState,
    case_id: &str,
    source_id: &str,
) -> AppResult<Vec<ModuleRunRecord>> {
    state
        .control
        .get_case(case_id)?
        .ok_or_else(|| AppError::NotFound("case".into()))?;
    state.control.list_module_runs(case_id, source_id)
}

pub(crate) fn analysis_progress_snapshot_command(
    state: &AppState,
    case_id: &str,
    source_id: Option<&str>,
) -> AppResult<AnalysisProgressSnapshot> {
    state
        .control
        .get_case(case_id)?
        .ok_or_else(|| AppError::NotFound("case".into()))?;
    let source_filter = source_id.map(str::trim).filter(|value| !value.is_empty());
    let mut sources = state.control.list_sources(case_id)?;
    if let Some(source_id) = source_filter {
        if !sources.iter().any(|source| source.id == source_id) {
            return Err(AppError::NotFound("data source".into()));
        }
        sources.retain(|source| source.id == source_id);
    }
    let jobs = state
        .control
        .list_progress_jobs(case_id, source_filter, 5_000)?;
    let runs = state
        .control
        .list_case_module_runs(case_id, source_filter, 5_000)?;
    let plans = state.control.list_analysis_plans(case_id, source_filter)?;
    let watermark = state.control.event_watermark(case_id)?;
    let technique_names = state
        .techniques
        .summaries()
        .into_iter()
        .map(|technique| (technique.id, technique.name))
        .collect::<HashMap<_, _>>();
    let active_analysis_jobs = plans
        .iter()
        .filter(|plan| state.ingest.is_analysis_cancellable(&plan.job_id))
        .map(|plan| plan.job_id.clone())
        .collect::<HashSet<_>>();
    Ok(build_progress_snapshot(
        case_id,
        sources,
        jobs,
        runs,
        plans,
        active_analysis_jobs,
        watermark,
        &technique_names,
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct FileTypeCursor {
    version: u8,
    case_id: String,
    data_source_id: Option<String>,
    watermark: String,
    offset: usize,
}

pub(crate) fn file_type_facets_command(
    state: &AppState,
    case_id: &str,
    source_id: Option<&str>,
    cursor: Option<&str>,
    limit: Option<u16>,
) -> AppResult<FileTypeFacetsResponse> {
    let source_id = source_id.map(str::trim).filter(|value| !value.is_empty());
    if state.deletion.pending(case_id, source_id)? {
        return Err(AppError::Conflict(
            "deletion cleanup remains pending; retry the same DELETE after resolving the cause"
                .into(),
        ));
    }
    let _lease = state.deletion.activity.track(case_id, source_id)?;
    state
        .control
        .get_case(case_id)?
        .ok_or_else(|| AppError::NotFound("case".into()))?;
    if let Some(source_id) = source_id {
        state
            .control
            .get_source(case_id, source_id)?
            .ok_or_else(|| AppError::NotFound("data source".into()))?;
    }
    let counts = state
        .analytics
        .detected_file_type_counts(case_id, source_id)?;
    let watermark = state.analytics.watermark();
    let mut families = BTreeMap::<String, (u64, u64)>::new();
    let mut exact_items = Vec::new();
    let mut total_files = 0_u64;
    for count in counts {
        let family = count
            .mime_type
            .split_once('/')
            .map(|(family, _)| family)
            .unwrap_or("other")
            .to_ascii_lowercase();
        let size = count.size_bytes.unwrap_or(0);
        let family_count = families.entry(family.clone()).or_default();
        family_count.0 = family_count.0.saturating_add(count.count);
        family_count.1 = family_count.1.saturating_add(size);
        total_files = total_files.saturating_add(count.count);
        exact_items.push(FileTypeFacetItem {
            id: format!("mime:{}", count.mime_type),
            family: family.clone(),
            label: count.mime_type.clone(),
            mime_type: Some(count.mime_type.clone()),
            count: count.count.to_string(),
            size_bytes: count.size_bytes.map(|value| value.to_string()),
            query: FileTypeQueryLink {
                family,
                mime_type: Some(count.mime_type),
            },
        });
    }
    let mut items = Vec::with_capacity(families.len() + exact_items.len());
    for (family, (count, size)) in families {
        items.push(FileTypeFacetItem {
            id: format!("family:{family}"),
            family: family.clone(),
            label: mime_family_label(&family),
            mime_type: None,
            count: count.to_string(),
            size_bytes: Some(size.to_string()),
            query: FileTypeQueryLink {
                family,
                mime_type: None,
            },
        });
    }
    exact_items.sort_by(|left, right| {
        left.family
            .cmp(&right.family)
            .then_with(|| left.mime_type.cmp(&right.mime_type))
    });
    items.extend(exact_items);
    items.sort_by(|left, right| {
        left.family
            .cmp(&right.family)
            .then_with(|| left.mime_type.is_some().cmp(&right.mime_type.is_some()))
            .then_with(|| left.mime_type.cmp(&right.mime_type))
    });
    let total_items = items.len();
    let expected_cursor = FileTypeCursor {
        version: 1,
        case_id: case_id.to_owned(),
        data_source_id: source_id.map(str::to_owned),
        watermark: watermark.to_string(),
        offset: 0,
    };
    let offset = cursor
        .map(|cursor| decode_file_type_cursor(cursor, &expected_cursor))
        .transpose()?
        .unwrap_or(0);
    if offset > total_items {
        return Err(AppError::BadRequest("invalid file type cursor".into()));
    }
    let limit = usize::from(limit.unwrap_or(100).clamp(1, 500));
    let end = offset.saturating_add(limit).min(total_items);
    let page = items[offset..end].to_vec();
    let next_cursor = (end < total_items)
        .then(|| {
            encode_file_type_cursor(&FileTypeCursor {
                offset: end,
                ..expected_cursor
            })
        })
        .transpose()?;
    Ok(FileTypeFacetsResponse {
        schema_version: "1".into(),
        watermark: watermark.to_string(),
        items: page,
        next_cursor,
        total_items: total_items.to_string(),
        total_files: total_files.to_string(),
    })
}

pub(crate) fn email_clients_command(
    state: &AppState,
    case_id: &str,
    source_id: Option<&str>,
) -> AppResult<EmailClientsResponse> {
    let source_id = source_id.map(str::trim).filter(|value| !value.is_empty());
    if state.deletion.pending(case_id, source_id)? {
        return Err(AppError::Conflict(
            "deletion cleanup remains pending; retry the same DELETE after resolving the cause"
                .into(),
        ));
    }
    let _lease = state.deletion.activity.track(case_id, source_id)?;
    state
        .control
        .get_case(case_id)?
        .ok_or_else(|| AppError::NotFound("case".into()))?;
    if let Some(source_id) = source_id {
        state
            .control
            .get_source(case_id, source_id)?
            .ok_or_else(|| AppError::NotFound("data source".into()))?;
    }
    state.analytics.email_client_tree(case_id, source_id)
}

pub(crate) fn browse_local_filesystem(query: BrowseQuery) -> AppResult<BrowseResponse> {
    const MAX_ENTRIES: usize = 2_000;
    const MAX_SCANNED: usize = 20_000;

    let mode = query.mode.as_deref().unwrap_or("directory");
    if !matches!(mode, "directory" | "disk-image") {
        return Err(AppError::BadRequest(
            "browse mode must be 'directory' or 'disk-image'".into(),
        ));
    }
    let requested = query
        .path
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_browse_path);
    let metadata = std::fs::symlink_metadata(&requested)
        .map_err(|error| AppError::BadRequest(format!("browse path is not accessible: {error}")))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(AppError::BadRequest(
            "browse path must be a real directory".into(),
        ));
    }
    let current = requested.canonicalize()?;
    let mut entries = Vec::new();
    let mut truncated = false;

    for (index, entry) in std::fs::read_dir(&current)?.enumerate() {
        if index >= MAX_SCANNED {
            truncated = true;
            break;
        }
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        let is_directory = metadata.is_dir();
        let image_type = (!is_directory)
            .then(|| image_type_for_path(&path).map(str::to_owned))
            .flatten();
        if !is_directory && (mode == "directory" || image_type.is_none() || !metadata.is_file()) {
            continue;
        }
        entries.push(BrowseEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            path: path.display().to_string(),
            kind: if is_directory { "directory" } else { "file" }.into(),
            size: (!is_directory).then_some(metadata.len()),
            modified_at: metadata.modified().ok().map(|value| {
                DateTime::<Utc>::from(value).to_rfc3339_opts(SecondsFormat::Millis, true)
            }),
            image_type,
        });
    }
    entries.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
            .then_with(|| left.name.cmp(&right.name))
    });
    if entries.len() > MAX_ENTRIES {
        entries.truncate(MAX_ENTRIES);
        truncated = true;
    }
    let parent_path = current
        .parent()
        .filter(|parent| *parent != current)
        .map(|parent| parent.display().to_string());
    Ok(BrowseResponse {
        current_path: current.display().to_string(),
        parent_path,
        entries,
        truncated,
    })
}

fn default_browse_path() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

const MAX_PROGRESS_ITEMS: usize = 500;

fn build_progress_snapshot(
    _case_id: &str,
    mut sources: Vec<DataSourceRecord>,
    mut jobs: Vec<JobRecord>,
    mut runs: Vec<ModuleRunRecord>,
    plans: Vec<AnalysisPlanRecord>,
    active_analysis_jobs: HashSet<String>,
    watermark: u64,
    technique_names: &HashMap<String, String>,
) -> AnalysisProgressSnapshot {
    jobs.sort_by(|left, right| {
        left.created_at
            .cmp(&right.created_at)
            .then_with(|| left.id.cmp(&right.id))
    });
    runs.sort_by(|left, right| {
        left.created_at
            .cmp(&right.created_at)
            .then_with(|| left.id.cmp(&right.id))
    });
    let plans_by_job = plans
        .into_iter()
        .map(|plan| (plan.job_id.clone(), plan))
        .collect::<HashMap<_, _>>();
    let jobs_by_id = jobs
        .iter()
        .map(|job| (job.id.clone(), job))
        .collect::<HashMap<_, _>>();
    let queued_positions = jobs
        .iter()
        .filter(|job| normalize_progress_state(&job.status) == "queued")
        .enumerate()
        .map(|(index, job)| (job.id.clone(), (index + 1).to_string()))
        .collect::<HashMap<_, _>>();

    let mut counts = ProgressCounter::default();
    let mut aggregate_current = 0_u64;
    let mut aggregate_total = 0_u64;
    let mut aggregate_determinate = true;
    let mut started_at: Option<String> = None;
    let mut updated_at = now();
    let mut finished_at: Option<String> = None;
    for job in &jobs {
        let state = normalize_progress_state(&job.status);
        counts.record(state);
        aggregate_current = aggregate_current.saturating_add(job.processed);
        match job.total {
            Some(total) => aggregate_total = aggregate_total.saturating_add(total),
            None if matches!(state, "queued" | "running") => aggregate_determinate = false,
            None => {}
        }
        update_min_timestamp(&mut started_at, job.started_at.as_deref());
        update_max_timestamp(
            &mut updated_at,
            job.completed_at
                .as_deref()
                .or(job.started_at.as_deref())
                .unwrap_or(&job.created_at),
        );
        update_max_optional_timestamp(&mut finished_at, job.completed_at.as_deref());
    }
    for source in &sources {
        update_max_timestamp(&mut updated_at, &source.updated_at);
    }

    let aggregate_state = counts.aggregate_state().to_owned();
    let active = counts.queued > 0 || counts.running > 0;
    if active {
        finished_at = None;
    }

    sources.sort_by(|left, right| {
        progress_state_rank(normalize_source_progress_state(&left.status))
            .cmp(&progress_state_rank(normalize_source_progress_state(
                &right.status,
            )))
            .then_with(|| left.created_at.cmp(&right.created_at))
            .then_with(|| left.id.cmp(&right.id))
    });
    let mut runs_by_job = HashMap::<String, Vec<ModuleRunRecord>>::new();
    for run in runs.drain(..) {
        runs_by_job.entry(run.job_id.clone()).or_default().push(run);
    }
    let mut root_jobs_by_source = HashMap::<String, Vec<JobRecord>>::new();
    let mut child_jobs_by_parent = HashMap::<String, Vec<JobRecord>>::new();
    for job in jobs.iter().cloned() {
        if let Some(parent) = job.parent_job_id.as_ref() {
            child_jobs_by_parent
                .entry(parent.clone())
                .or_default()
                .push(job);
        } else {
            root_jobs_by_source
                .entry(job.data_source_id.clone())
                .or_default()
                .push(job);
        }
    }

    let estimated_items = sources
        .len()
        .saturating_add(jobs.len())
        .saturating_add(runs_by_job.values().map(Vec::len).sum::<usize>());
    let mut items = Vec::with_capacity(estimated_items.min(MAX_PROGRESS_ITEMS));
    for source in sources {
        if items.len() >= MAX_PROGRESS_ITEMS {
            break;
        }
        let source_item_id = format!("source:{}", source.id);
        items.push(AnalysisProgressItem {
            id: source_item_id.clone(),
            parent_id: None,
            kind: "data-source".into(),
            label: source.name.clone(),
            detail: Some(source.kind.clone()),
            order: String::new(),
            queue_position: None,
            state: normalize_source_progress_state(&source.status).into(),
            progress: ProgressValue {
                current: source.file_count.to_string(),
                total: None,
            },
            phase: Some(source.status.clone()),
            message: source.error.clone(),
            created_at: source.created_at.clone(),
            started_at: None,
            finished_at: matches!(
                normalize_source_progress_state(&source.status),
                "complete" | "failed" | "cancelled"
            )
            .then_some(source.updated_at.clone()),
            cancellable: false,
            retryable: false,
        });
        let mut roots = root_jobs_by_source.remove(&source.id).unwrap_or_default();
        roots.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        for root in roots {
            if !append_job_progress_tree(
                &mut items,
                &root,
                &source_item_id,
                &mut child_jobs_by_parent,
                &mut runs_by_job,
                &queued_positions,
                technique_names,
                &jobs_by_id,
                &plans_by_job,
                &active_analysis_jobs,
            ) {
                break;
            }
        }
    }
    for (index, item) in items.iter_mut().enumerate() {
        item.order = index.to_string();
    }

    AnalysisProgressSnapshot {
        schema_version: "1".into(),
        watermark: watermark.to_string(),
        display: if items.is_empty() {
            "hidden".into()
        } else if active {
            "active".into()
        } else {
            "summary".into()
        },
        connection: "live".into(),
        connection_message: (estimated_items > MAX_PROGRESS_ITEMS).then(|| {
            format!(
                "Progress snapshot is limited to the first {MAX_PROGRESS_ITEMS} parent-qualified items"
            )
        }),
        aggregate: AnalysisProgressAggregate {
            state: aggregate_state,
            progress: ProgressValue {
                current: aggregate_current.to_string(),
                total: aggregate_determinate.then(|| aggregate_total.to_string()),
            },
            counts: counts.into_model(),
            started_at,
            updated_at,
            finished_at,
        },
        items,
    }
}

#[allow(clippy::too_many_arguments)]
fn append_job_progress_tree(
    items: &mut Vec<AnalysisProgressItem>,
    job: &JobRecord,
    parent_id: &str,
    children: &mut HashMap<String, Vec<JobRecord>>,
    runs_by_job: &mut HashMap<String, Vec<ModuleRunRecord>>,
    queue_positions: &HashMap<String, String>,
    technique_names: &HashMap<String, String>,
    jobs_by_id: &HashMap<String, &JobRecord>,
    plans_by_job: &HashMap<String, AnalysisPlanRecord>,
    active_analysis_jobs: &HashSet<String>,
) -> bool {
    if items.len() >= MAX_PROGRESS_ITEMS {
        return false;
    }
    let job_item_id = format!("job:{}", job.id);
    let label = job
        .technique_id
        .as_deref()
        .and_then(|id| technique_names.get(id))
        .cloned()
        .or_else(|| job.technique_id.clone())
        .unwrap_or_else(|| "Data source ingest".into());
    let state = normalize_progress_state(&job.status);
    items.push(AnalysisProgressItem {
        id: job_item_id.clone(),
        parent_id: Some(parent_id.into()),
        kind: "job".into(),
        label,
        detail: job.technique_version.clone(),
        order: String::new(),
        queue_position: queue_positions.get(&job.id).cloned(),
        state: state.into(),
        progress: ProgressValue {
            current: job.processed.to_string(),
            total: job.total.map(|total| total.to_string()),
        },
        phase: (!job.phase.is_empty()).then(|| job.phase.clone()),
        message: (!job.message.is_empty())
            .then(|| job.message.clone())
            .or_else(|| job.error.clone()),
        created_at: job.created_at.clone(),
        started_at: job.started_at.clone(),
        finished_at: job.completed_at.clone(),
        cancellable: job.parent_job_id.is_none()
            && active_analysis_jobs.contains(&job.id)
            && matches!(state, "queued" | "running"),
        retryable: matches!(state, "failed" | "skipped" | "cancelled")
            && job
                .parent_job_id
                .as_deref()
                .or(Some(job.id.as_str()))
                .and_then(|parent| plans_by_job.get(parent))
                .is_some_and(|plan| plan.replayable),
    });

    if let Some(mut runs) = runs_by_job.remove(&job.id) {
        runs.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        for run in runs {
            if items.len() >= MAX_PROGRESS_ITEMS {
                return false;
            }
            let linked_job = jobs_by_id.get(&run.job_id).copied().unwrap_or(job);
            let state = normalize_progress_state(&run.status);
            items.push(AnalysisProgressItem {
                id: format!("run:{}", run.id),
                parent_id: Some(job_item_id.clone()),
                kind: "technique-run".into(),
                label: technique_names
                    .get(&run.technique_id)
                    .cloned()
                    .unwrap_or_else(|| run.technique_id.clone()),
                detail: Some(run.technique_version.clone()),
                order: String::new(),
                queue_position: queue_positions.get(&run.job_id).cloned(),
                state: state.into(),
                progress: ProgressValue {
                    current: run.processed.to_string(),
                    total: linked_job.total.map(|total| total.to_string()),
                },
                phase: (!linked_job.phase.is_empty()).then(|| linked_job.phase.clone()),
                message: (!run.message.is_empty())
                    .then(|| run.message.clone())
                    .or_else(|| run.error.clone()),
                created_at: run.created_at.clone(),
                started_at: run.started_at.clone(),
                finished_at: run.completed_at.clone(),
                cancellable: false,
                retryable: false,
            });
        }
    }

    if let Some(mut child_jobs) = children.remove(&job.id) {
        child_jobs.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        for child in child_jobs {
            if !append_job_progress_tree(
                items,
                &child,
                &job_item_id,
                children,
                runs_by_job,
                queue_positions,
                technique_names,
                jobs_by_id,
                plans_by_job,
                active_analysis_jobs,
            ) {
                return false;
            }
        }
    }
    true
}

#[derive(Debug, Default)]
struct ProgressCounter {
    queued: u64,
    running: u64,
    complete: u64,
    skipped: u64,
    failed: u64,
    cancelled: u64,
}

impl ProgressCounter {
    fn record(&mut self, state: &str) {
        match state {
            "queued" => self.queued = self.queued.saturating_add(1),
            "running" => self.running = self.running.saturating_add(1),
            "complete" => self.complete = self.complete.saturating_add(1),
            "skipped" => self.skipped = self.skipped.saturating_add(1),
            "failed" => self.failed = self.failed.saturating_add(1),
            "cancelled" => self.cancelled = self.cancelled.saturating_add(1),
            _ => self.failed = self.failed.saturating_add(1),
        }
    }

    fn aggregate_state(&self) -> &'static str {
        if self.running > 0 {
            "running"
        } else if self.queued > 0 {
            "queued"
        } else if self.failed > 0 {
            "failed"
        } else if self.cancelled > 0 {
            "cancelled"
        } else if self.complete > 0 {
            "complete"
        } else {
            "skipped"
        }
    }

    fn into_model(self) -> ProgressCounts {
        ProgressCounts {
            queued: self.queued.to_string(),
            running: self.running.to_string(),
            complete: self.complete.to_string(),
            skipped: self.skipped.to_string(),
            failed: self.failed.to_string(),
            cancelled: self.cancelled.to_string(),
        }
    }
}

fn normalize_progress_state(status: &str) -> &'static str {
    match status {
        "queued" | "pending" => "queued",
        "running" | "analyzing" | "ingesting" => "running",
        "complete" | "completed" | "ready" => "complete",
        "skipped" => "skipped",
        "cancelled" | "canceled" => "cancelled",
        "failed" | "error" => "failed",
        _ => "failed",
    }
}

fn normalize_source_progress_state(status: &str) -> &'static str {
    normalize_progress_state(status)
}

fn progress_state_rank(state: &str) -> u8 {
    match state {
        "running" => 0,
        "queued" => 1,
        "failed" => 2,
        "cancelled" => 3,
        "skipped" => 4,
        _ => 5,
    }
}

fn update_min_timestamp(target: &mut Option<String>, value: Option<&str>) {
    let Some(value) = value else { return };
    if target.as_deref().is_none_or(|current| value < current) {
        *target = Some(value.to_owned());
    }
}

fn update_max_timestamp(target: &mut String, value: &str) {
    if value > target.as_str() {
        *target = value.to_owned();
    }
}

fn update_max_optional_timestamp(target: &mut Option<String>, value: Option<&str>) {
    let Some(value) = value else { return };
    if target.as_deref().is_none_or(|current| value > current) {
        *target = Some(value.to_owned());
    }
}

fn mime_family_label(family: &str) -> String {
    match family {
        "application" => "Applications",
        "audio" => "Audio",
        "font" => "Fonts",
        "image" => "Images",
        "message" => "Messages",
        "model" => "Models",
        "multipart" => "Multipart",
        "text" => "Text",
        "video" => "Video",
        _ => "Other",
    }
    .into()
}

fn encode_file_type_cursor(cursor: &FileTypeCursor) -> AppResult<String> {
    Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(cursor)?))
}

fn decode_file_type_cursor(encoded: &str, scope: &FileTypeCursor) -> AppResult<usize> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| AppError::BadRequest("invalid file type cursor".into()))?;
    let cursor: FileTypeCursor = serde_json::from_slice(&bytes)
        .map_err(|_| AppError::BadRequest("invalid file type cursor".into()))?;
    if cursor.version != scope.version
        || cursor.case_id != scope.case_id
        || cursor.data_source_id != scope.data_source_id
        || cursor.watermark != scope.watermark
    {
        return Err(AppError::BadRequest(
            "file type cursor belongs to another snapshot or query".into(),
        ));
    }
    Ok(cursor.offset)
}

#[cfg(test)]
mod secret_slot_tests {
    use super::*;
    use crate::plugins::{ResourceLimits, TechniqueDefinition, TechniqueManifest, TechniqueMode};

    fn fake_definition(id: &str) -> TechniqueDefinition {
        TechniqueDefinition {
            manifest: TechniqueManifest {
                protocol: "martyrdom.plugin/v1".into(),
                id: id.into(),
                name: id.into(),
                version: "0.1.0".into(),
                license: "GPL-3.0-only".into(),
                executable: vec!["worker".into()],
                mode: TechniqueMode::File,
                selectors: Vec::new(),
                outputs: vec!["file.decrypted".into()],
                network: false,
                limits: ResourceLimits {
                    memory_mb: 128,
                    timeout_seconds: 60,
                    max_output_mb: 8,
                },
            },
            description: String::new(),
            category: "Test".into(),
            enabled_by_default: false,
            supported_source_kinds: vec!["directory".into(), "disk-image".into()],
            package_directory: PathBuf::new(),
        }
    }

    fn secret(technique_id: &str, slot: &str, kind: AnalysisSecretKind, value: &str) -> AnalysisSecretInput {
        AnalysisSecretInput {
            technique_id: technique_id.into(),
            slot: slot.into(),
            kind,
            value: EphemeralSecret::new(value.into()),
        }
    }

    #[test]
    fn wireguard_accepts_optional_dpapi_slots() {
        let selected = [fake_definition("org.martyrdom.windows.wireguard-recovery")];
        assert!(validate_analysis_secrets(Vec::new(), &selected).unwrap().is_empty());

        let grouped = validate_analysis_secrets(
            vec![
                secret("org.martyrdom.windows.wireguard-recovery", "password", AnalysisSecretKind::Password, "pw"),
                secret("org.martyrdom.windows.wireguard-recovery", "ntHashHex", AnalysisSecretKind::RawKeyHex, &"aa".repeat(16)),
                secret("org.martyrdom.windows.wireguard-recovery", "prekeyHex", AnalysisSecretKind::RawKeyHex, &"bb".repeat(20)),
                secret("org.martyrdom.windows.wireguard-recovery", "systemMachineKeyHex", AnalysisSecretKind::RawKeyHex, &"cc".repeat(20)),
                secret("org.martyrdom.windows.wireguard-recovery", "systemUserKeyHex", AnalysisSecretKind::RawKeyHex, &"dd".repeat(20)),
            ],
            &selected,
        )
        .unwrap();
        let slots = grouped.get("org.martyrdom.windows.wireguard-recovery").unwrap();
        assert_eq!(slots.len(), 5);
        assert!(slots.contains_key("dpapiPassword"));
        assert!(slots.contains_key("dpapiNtHashHex"));
        assert!(slots.contains_key("dpapiPrekeyHex"));
        assert!(slots.contains_key("dpapiSystemMachineKeyHex"));
        assert!(slots.contains_key("dpapiSystemUserKeyHex"));
    }

    #[test]
    fn dropbox_validates_mutually_exclusive_raw_key_and_dpapi_slots() {
        let selected = [fake_definition("org.martyrdom.cloud.dropbox-dbx-recovery")];
        // Empty secrets -> inventory-only mode is allowed.
        assert!(validate_analysis_secrets(Vec::new(), &selected).unwrap().is_empty());

        // Direct 64-hex key succeeds.
        let direct = validate_analysis_secrets(
            vec![secret(
                "org.martyrdom.cloud.dropbox-dbx-recovery",
                "dbxKeyHex",
                AnalysisSecretKind::RawKeyHex,
                &"11".repeat(32),
            )],
            &selected,
        )
        .unwrap();
        assert!(direct["org.martyrdom.cloud.dropbox-dbx-recovery"].contains_key("dropboxDbxKeyHex"));

        // DPAPI + ksBlobHex succeeds.
        let dpapi = validate_analysis_secrets(
            vec![
                secret("org.martyrdom.cloud.dropbox-dbx-recovery", "password", AnalysisSecretKind::Password, "pw"),
                secret("org.martyrdom.cloud.dropbox-dbx-recovery", "ksBlobHex", AnalysisSecretKind::RawKeyHex, "0a010203"),
            ],
            &selected,
        )
        .unwrap();
        assert!(dpapi["org.martyrdom.cloud.dropbox-dbx-recovery"].contains_key("dpapiPassword"));
        assert!(dpapi["org.martyrdom.cloud.dropbox-dbx-recovery"].contains_key("dropboxKsBlobHex"));

        // Mutual exclusivity: raw key + DPAPI fails.
        assert!(
            validate_analysis_secrets(
                vec![
                    secret("org.martyrdom.cloud.dropbox-dbx-recovery", "dbxKeyHex", AnalysisSecretKind::RawKeyHex, &"11".repeat(32)),
                    secret("org.martyrdom.cloud.dropbox-dbx-recovery", "password", AnalysisSecretKind::Password, "pw"),
                ],
                &selected,
            )
            .is_err()
        );

        // Mutual exclusivity: raw key + ksBlobHex fails.
        assert!(
            validate_analysis_secrets(
                vec![
                    secret("org.martyrdom.cloud.dropbox-dbx-recovery", "dbxKeyHex", AnalysisSecretKind::RawKeyHex, &"11".repeat(32)),
                    secret("org.martyrdom.cloud.dropbox-dbx-recovery", "ksBlobHex", AnalysisSecretKind::RawKeyHex, "0a010203"),
                ],
                &selected,
            )
            .is_err()
        );

        // ksBlobHex alone without DPAPI fails.
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    "org.martyrdom.cloud.dropbox-dbx-recovery",
                    "ksBlobHex",
                    AnalysisSecretKind::RawKeyHex,
                    "0a010203",
                )],
                &selected,
            )
            .is_err()
        );

        // Invalid length dbxKeyHex fails.
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    "org.martyrdom.cloud.dropbox-dbx-recovery",
                    "dbxKeyHex",
                    AnalysisSecretKind::RawKeyHex,
                    "abcd",
                )],
                &selected,
            )
            .is_err()
        );
    }

    #[test]
    fn chromium_validates_v20_and_abe_key_slots() {
        let selected = [fake_definition("org.martyrdom.browser.chromium")];
        let grouped = validate_analysis_secrets(
            vec![
                secret("org.martyrdom.browser.chromium", "v20MasterKeyHex", AnalysisSecretKind::RawKeyHex, &"22".repeat(32)),
                secret("org.martyrdom.browser.chromium", "abeKeyHex", AnalysisSecretKind::RawKeyHex, &"33".repeat(32)),
            ],
            &selected,
        )
        .unwrap();
        let slots = grouped.get("org.martyrdom.browser.chromium").unwrap();
        assert!(slots.contains_key("chromiumV20MasterKeyHex"));
        assert!(slots.contains_key("chromiumAbeKeyHex"));

        assert!(
            validate_analysis_secrets(
                vec![secret(
                    "org.martyrdom.browser.chromium",
                    "v20MasterKeyHex",
                    AnalysisSecretKind::RawKeyHex,
                    "deadbeef",
                )],
                &selected,
            )
            .is_err()
        );
    }

    #[test]
    fn batch2_recovery_secret_slots_are_optional_and_strictly_validated() {
        for (technique_id, alias_slot, canonical_slot) in [
            (
                "org.martyrdom.remote.winscp-recovery",
                "masterPassword",
                "winscpMasterPassword",
            ),
            (
                "org.martyrdom.remote.mremoteng-recovery",
                "masterPassword",
                "mremotengMasterPassword",
            ),
            (
                "org.martyrdom.cloud.rclone-recovery",
                "configPassword",
                "rcloneConfigPassword",
            ),
        ] {
            let selected = [fake_definition(technique_id)];

            // Optional: selecting the technique without a password succeeds.
            let empty = validate_analysis_secrets(vec![], &selected).unwrap();
            assert!(empty.is_empty());

            // Both alias and canonical slot names map to the canonical worker key.
            for slot in [alias_slot, canonical_slot] {
                let grouped = validate_analysis_secrets(
                    vec![secret(
                        technique_id,
                        slot,
                        AnalysisSecretKind::Password,
                        "ephemeral-pass",
                    )],
                    &selected,
                )
                .unwrap();
                let slots = grouped.get(technique_id).unwrap();
                assert_eq!(slots.len(), 1);
                assert_eq!(slots[canonical_slot].expose(), "ephemeral-pass");
            }

            // Duplicate alias + canonical slot is rejected.
            assert!(
                validate_analysis_secrets(
                    vec![
                        secret(technique_id, alias_slot, AnalysisSecretKind::Password, "a"),
                        secret(
                            technique_id,
                            canonical_slot,
                            AnalysisSecretKind::Password,
                            "b",
                        ),
                    ],
                    &selected,
                )
                .is_err()
            );

            // Empty, NUL, oversize (>1024), and wrong kind are rejected.
            assert!(
                validate_analysis_secrets(
                    vec![secret(
                        technique_id,
                        canonical_slot,
                        AnalysisSecretKind::Password,
                        "",
                    )],
                    &selected,
                )
                .is_err()
            );
            assert!(
                validate_analysis_secrets(
                    vec![secret(
                        technique_id,
                        canonical_slot,
                        AnalysisSecretKind::Password,
                        "bad\0pass",
                    )],
                    &selected,
                )
                .is_err()
            );
            assert!(
                validate_analysis_secrets(
                    vec![secret(
                        technique_id,
                        canonical_slot,
                        AnalysisSecretKind::Password,
                        &"x".repeat(1_025),
                    )],
                    &selected,
                )
                .is_err()
            );
            assert!(
                validate_analysis_secrets(
                    vec![secret(
                        technique_id,
                        canonical_slot,
                        AnalysisSecretKind::RawKeyHex,
                        "deadbeef",
                    )],
                    &selected,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn batch3_telegram_and_whatsapp_secret_slots_are_strictly_validated() {
        let telegram_id = "org.martyrdom.chat.telegram-tdata-recovery";
        let tg_selected = [fake_definition(telegram_id)];
        assert!(validate_analysis_secrets(vec![], &tg_selected).unwrap().is_empty());

        for slot in ["passcode", "telegramPasscode"] {
            let grouped = validate_analysis_secrets(
                vec![
                    secret(telegram_id, slot, AnalysisSecretKind::Password, "tg-secret"),
                    secret(
                        telegram_id,
                        "telegramRecoverAuthKeys",
                        AnalysisSecretKind::Text,
                        "true",
                    ),
                ],
                &tg_selected,
            )
            .unwrap();
            let slots = grouped.get(telegram_id).unwrap();
            assert_eq!(slots["telegramPasscode"].expose(), "tg-secret");
            assert_eq!(slots["telegramRecoverAuthKeys"].expose(), "true");
        }
        // Invalid boolean flag or NUL/oversize passcode rejected.
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    telegram_id,
                    "recoverAuthKeys",
                    AnalysisSecretKind::Text,
                    "yes",
                )],
                &tg_selected,
            )
            .is_err()
        );
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    telegram_id,
                    "telegramPasscode",
                    AnalysisSecretKind::Password,
                    "bad\0pass",
                )],
                &tg_selected,
            )
            .is_err()
        );
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    telegram_id,
                    "telegramPasscode",
                    AnalysisSecretKind::Password,
                    &"p".repeat(1_025),
                )],
                &tg_selected,
            )
            .is_err()
        );

        let whatsapp_id = "org.martyrdom.chat.whatsapp-crypt-recovery";
        let wa_selected = [fake_definition(whatsapp_id)];
        assert!(validate_analysis_secrets(vec![], &wa_selected).unwrap().is_empty());

        // Opt-in decrypt without hex key (for companion keyfile) succeeds.
        let companion_only = validate_analysis_secrets(
            vec![secret(
                whatsapp_id,
                "whatsappDecrypt",
                AnalysisSecretKind::Text,
                "true",
            )],
            &wa_selected,
        )
        .unwrap();
        assert_eq!(
            companion_only[whatsapp_id]["whatsappDecrypt"].expose(),
            "true"
        );

        // E2EE key and raw AES key each succeed individually (alias or canonical).
        let key64 = "ab".repeat(32);
        for (slot, canonical) in [
            ("e2eeKeyHex", "whatsappE2eeKeyHex"),
            ("whatsappE2eeKeyHex", "whatsappE2eeKeyHex"),
            ("keyHex", "whatsappKeyHex"),
            ("whatsappKeyHex", "whatsappKeyHex"),
        ] {
            let grouped = validate_analysis_secrets(
                vec![secret(
                    whatsapp_id,
                    slot,
                    AnalysisSecretKind::RawKeyHex,
                    &key64,
                )],
                &wa_selected,
            )
            .unwrap();
            assert_eq!(grouped[whatsapp_id][canonical].expose(), key64);
        }

        // Mutually exclusive E2EE + raw key rejected.
        assert!(
            validate_analysis_secrets(
                vec![
                    secret(
                        whatsapp_id,
                        "whatsappE2eeKeyHex",
                        AnalysisSecretKind::RawKeyHex,
                        &key64,
                    ),
                    secret(
                        whatsapp_id,
                        "whatsappKeyHex",
                        AnalysisSecretKind::RawKeyHex,
                        &key64,
                    ),
                ],
                &wa_selected,
            )
            .is_err()
        );
        // Key with explicit whatsappDecrypt=false rejected.
        assert!(
            validate_analysis_secrets(
                vec![
                    secret(
                        whatsapp_id,
                        "whatsappDecrypt",
                        AnalysisSecretKind::Text,
                        "false",
                    ),
                    secret(
                        whatsapp_id,
                        "whatsappKeyHex",
                        AnalysisSecretKind::RawKeyHex,
                        &key64,
                    ),
                ],
                &wa_selected,
            )
            .is_err()
        );
        // Wrong length or non-hex rejected.
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    whatsapp_id,
                    "whatsappKeyHex",
                    AnalysisSecretKind::RawKeyHex,
                    "deadbeef",
                )],
                &wa_selected,
            )
            .is_err()
        );
    }

    #[test]
    fn phase_a_and_batch4_secret_slots_validate_correctly() {
        // Archive & Document password recovery: optional password slot.
        for id in [
            "org.martyrdom.archive.password-recovery",
            "org.martyrdom.document.password-recovery",
        ] {
            let selected = [fake_definition(id)];
            assert!(validate_analysis_secrets(Vec::new(), &selected).unwrap().is_empty());
            let grouped = validate_analysis_secrets(
                vec![secret(id, "password", AnalysisSecretKind::Password, "pw")],
                &selected,
            )
            .unwrap();
            assert_eq!(grouped[id]["password"].expose(), "pw");
            assert!(
                validate_analysis_secrets(
                    vec![secret(id, "password", AnalysisSecretKind::Password, "")],
                    &selected,
                )
                .is_err()
            );
            assert!(
                validate_analysis_secrets(
                    vec![secret(
                        id,
                        "password",
                        AnalysisSecretKind::Password,
                        &"x".repeat(1025),
                    )],
                    &selected,
                )
                .is_err()
            );
        }

        // PowerShell credential recovery: all 5 DPAPI slots (both short and canonical names).
        let ps_id = "org.martyrdom.windows.powershell-credential-recovery";
        let ps_selected = [fake_definition(ps_id)];
        assert!(validate_analysis_secrets(Vec::new(), &ps_selected).unwrap().is_empty());
        let ps_grouped = validate_analysis_secrets(
            vec![
                secret(ps_id, "password", AnalysisSecretKind::Password, "pw"),
                secret(ps_id, "ntHashHex", AnalysisSecretKind::RawKeyHex, &"aa".repeat(16)),
                secret(ps_id, "prekeyHex", AnalysisSecretKind::RawKeyHex, &"bb".repeat(20)),
                secret(
                    ps_id,
                    "systemMachineKeyHex",
                    AnalysisSecretKind::RawKeyHex,
                    &"cc".repeat(20),
                ),
                secret(
                    ps_id,
                    "systemUserKeyHex",
                    AnalysisSecretKind::RawKeyHex,
                    &"dd".repeat(20),
                ),
            ],
            &ps_selected,
        )
        .unwrap();
        assert_eq!(ps_grouped[ps_id]["dpapiPassword"].expose(), "pw");
        assert!(ps_grouped[ps_id].contains_key("dpapiNtHashHex"));
        assert!(ps_grouped[ps_id].contains_key("dpapiPrekeyHex"));
        assert!(ps_grouped[ps_id].contains_key("dpapiSystemMachineKeyHex"));
        assert!(ps_grouped[ps_id].contains_key("dpapiSystemUserKeyHex"));

        // EFS recovery: encrypted PKCS#8 PEM + password, and PFX (empty or non-empty), mutually exclusive.
        let efs_id = "org.martyrdom.windows.efs-recovery";
        let efs_selected = [fake_definition(efs_id)];
        let enc_pem = validate_analysis_secrets(
            vec![
                secret(
                    efs_id,
                    "privateKeyPkcs8Pem",
                    AnalysisSecretKind::Text,
                    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
                ),
                secret(
                    efs_id,
                    "privateKeyPassword",
                    AnalysisSecretKind::Password,
                    "pem-pass",
                ),
            ],
            &efs_selected,
        )
        .unwrap();
        assert_eq!(enc_pem[efs_id]["privateKeyPassword"].expose(), "pem-pass");
        // privateKeyPassword without privateKeyPkcs8Pem rejected.
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    efs_id,
                    "privateKeyPassword",
                    AnalysisSecretKind::Password,
                    "pem-pass",
                )],
                &efs_selected,
            )
            .is_err()
        );
        // Empty pfxPassword allowed for passwordless PFX.
        let empty_pfx = validate_analysis_secrets(
            vec![secret(
                efs_id,
                "pfxPassword",
                AnalysisSecretKind::Password,
                "",
            )],
            &efs_selected,
        )
        .unwrap();
        assert_eq!(empty_pfx[efs_id]["pfxPassword"].expose(), "");
        // Non-empty pfxPassword allowed.
        let non_empty_pfx = validate_analysis_secrets(
            vec![secret(
                efs_id,
                "pfxPassword",
                AnalysisSecretKind::Password,
                "pfx-pass",
            )],
            &efs_selected,
        )
        .unwrap();
        assert_eq!(non_empty_pfx[efs_id]["pfxPassword"].expose(), "pfx-pass");
        // PFX + PEM rejected.
        assert!(
            validate_analysis_secrets(
                vec![
                    secret(
                        efs_id,
                        "privateKeyPkcs8Pem",
                        AnalysisSecretKind::Text,
                        "-----BEGIN PRIVATE KEY-----",
                    ),
                    secret(efs_id, "pfxPassword", AnalysisSecretKind::Password, "pfx"),
                ],
                &efs_selected,
            )
            .is_err()
        );

        // Batch 4 password managers & crypto wallet vault.
        for (id, alias, canonical) in [
            (
                "org.martyrdom.password.pwsafe-recovery",
                "password",
                "pwsafePassword",
            ),
            (
                "org.martyrdom.password.bitwarden-recovery",
                "password",
                "bitwardenPassword",
            ),
            (
                "org.martyrdom.password.onepassword-recovery",
                "password",
                "onepasswordPassword",
            ),
            (
                "org.martyrdom.crypto.wallet-vault-recovery",
                "password",
                "walletPassword",
            ),
        ] {
            let selected = [fake_definition(id)];
            assert!(validate_analysis_secrets(Vec::new(), &selected).unwrap().is_empty());
            for slot in [alias, canonical] {
                let grouped = validate_analysis_secrets(
                    vec![secret(id, slot, AnalysisSecretKind::Password, "vault-pw")],
                    &selected,
                )
                .unwrap();
                assert_eq!(grouped[id][canonical].expose(), "vault-pw");
            }
        }
        // Bitwarden email override slot (accepts email / bitwardenEmail, rejects control chars / blank / >512B).
        let bw_id = "org.martyrdom.password.bitwarden-recovery";
        let bw_selected = [fake_definition(bw_id)];
        for slot in ["email", "bitwardenEmail"] {
            let grouped = validate_analysis_secrets(
                vec![secret(
                    bw_id,
                    slot,
                    AnalysisSecretKind::Text,
                    "alice@example.test",
                )],
                &bw_selected,
            )
            .unwrap();
            assert_eq!(grouped[bw_id]["bitwardenEmail"].expose(), "alice@example.test");
        }
        assert!(
            validate_analysis_secrets(
                vec![secret(bw_id, "bitwardenEmail", AnalysisSecretKind::Text, "   ")],
                &bw_selected,
            )
            .is_err()
        );
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    bw_id,
                    "bitwardenEmail",
                    AnalysisSecretKind::Text,
                    "alice@example.test\n",
                )],
                &bw_selected,
            )
            .is_err()
        );

        // Batch 5: OneDrive ODL, RDCMan, FileZilla, and CLI credentials.
        let od_id = "org.martyrdom.cloud.onedrive-odl-recovery";
        let od_selected = [fake_definition(od_id)];
        assert!(validate_analysis_secrets(Vec::new(), &od_selected).unwrap().is_empty());
        for (slot, hex_key) in [
            ("onedriveKeyHex", "00112233445566778899aabbccddeeff"),
            (
                "keyHex",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
        ] {
            let grouped = validate_analysis_secrets(
                vec![secret(od_id, slot, AnalysisSecretKind::RawKeyHex, hex_key)],
                &od_selected,
            )
            .unwrap();
            assert_eq!(grouped[od_id]["onedriveKeyHex"].expose(), hex_key);
        }
        // Reject unsupported byte length (24 bytes = 48 hex) or non-hex.
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    od_id,
                    "onedriveKeyHex",
                    AnalysisSecretKind::RawKeyHex,
                    "00112233445566778899aabbccddeeff0011223344556677",
                )],
                &od_selected,
            )
            .is_err()
        );
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    od_id,
                    "onedriveKeyHex",
                    AnalysisSecretKind::RawKeyHex,
                    "00112233445566778899aabbccddeefz",
                )],
                &od_selected,
            )
            .is_err()
        );

        let fz_id = "org.martyrdom.remote.filezilla-recovery";
        let fz_selected = [fake_definition(fz_id)];
        assert!(validate_analysis_secrets(Vec::new(), &fz_selected).unwrap().is_empty());
        for slot in ["masterPassword", "filezillaMasterPassword"] {
            let grouped = validate_analysis_secrets(
                vec![secret(fz_id, slot, AnalysisSecretKind::Password, "fz-master")],
                &fz_selected,
            )
            .unwrap();
            assert_eq!(grouped[fz_id]["filezillaMasterPassword"].expose(), "fz-master");
        }
        assert!(
            validate_analysis_secrets(
                vec![secret(fz_id, "filezillaMasterPassword", AnalysisSecretKind::Password, "bad\0pw")],
                &fz_selected,
            )
            .is_err()
        );

        for dpapi_id in [
            "org.martyrdom.remote.rdcman-recovery",
            "org.martyrdom.cloud.cli-credentials",
        ] {
            let selected = [fake_definition(dpapi_id)];
            assert!(validate_analysis_secrets(Vec::new(), &selected).unwrap().is_empty());
            let grouped = validate_analysis_secrets(
                vec![
                    secret(dpapi_id, "dpapiPassword", AnalysisSecretKind::Password, "win-pass"),
                    secret(dpapi_id, "ntHashHex", AnalysisSecretKind::RawKeyHex, &"aa".repeat(16)),
                    secret(dpapi_id, "prekeyHex", AnalysisSecretKind::RawKeyHex, &"bb".repeat(20)),
                    secret(
                        dpapi_id,
                        "systemMachineKeyHex",
                        AnalysisSecretKind::RawKeyHex,
                        &"cc".repeat(20),
                    ),
                    secret(
                        dpapi_id,
                        "systemUserKeyHex",
                        AnalysisSecretKind::RawKeyHex,
                        &"dd".repeat(20),
                    ),
                ],
                &selected,
            )
            .unwrap();
            assert_eq!(grouped[dpapi_id]["dpapiPassword"].expose(), "win-pass");
            assert_eq!(grouped[dpapi_id]["dpapiNtHashHex"].expose(), "aa".repeat(16));
            assert_eq!(grouped[dpapi_id]["dpapiPrekeyHex"].expose(), "bb".repeat(20));
            assert_eq!(
                grouped[dpapi_id]["dpapiSystemMachineKeyHex"].expose(),
                "cc".repeat(20)
            );
            assert_eq!(
                grouped[dpapi_id]["dpapiSystemUserKeyHex"].expose(),
                "dd".repeat(20)
            );
        }

        let cli_id = "org.martyrdom.cloud.cli-credentials";
        let cli_selected = [fake_definition(cli_id)];
        let moba = validate_analysis_secrets(
            vec![
                secret(
                    cli_id,
                    "mobaxtermMasterPassword",
                    AnalysisSecretKind::Password,
                    "moba-master",
                ),
                secret(
                    cli_id,
                    "mobaxtermSessionP",
                    AnalysisSecretKind::Password,
                    "moba-sessionp",
                ),
            ],
            &cli_selected,
        )
        .unwrap();
        assert_eq!(moba[cli_id]["mobaxtermMasterPassword"].expose(), "moba-master");
        assert_eq!(moba[cli_id]["mobaxtermSessionP"].expose(), "moba-sessionp");
    }

    #[test]
    fn batch7_defender_quarantine_extract_slot_validation() {
        let id = "org.martyrdom.windows.defender-quarantine";
        let selected = [fake_definition(id)];
        assert!(validate_analysis_secrets(Vec::new(), &selected).unwrap().is_empty());

        for valid in ["true", "false"] {
            let grouped = validate_analysis_secrets(
                vec![secret(
                    id,
                    "extractQuarantinedSample",
                    AnalysisSecretKind::Text,
                    valid,
                )],
                &selected,
            )
            .unwrap();
            assert_eq!(grouped[id]["extractQuarantinedSample"].expose(), valid);
        }

        // Reject non-boolean text values and wrong secret kind.
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    id,
                    "extractQuarantinedSample",
                    AnalysisSecretKind::Text,
                    "yes",
                )],
                &selected,
            )
            .is_err()
        );
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    id,
                    "extractQuarantinedSample",
                    AnalysisSecretKind::Password,
                    "true",
                )],
                &selected,
            )
            .is_err()
        );
    }

    #[test]
    fn batch8_recovery_analysis_secret_slots_validate_strictly() {
        // 1. PDF password recovery allows empty password (for explicit empty-user-password unlock) and non-empty password.
        let pdf_id = "org.martyrdom.document.pdf-password-recovery";
        let pdf_selected = [fake_definition(pdf_id)];
        let pdf_empty = validate_analysis_secrets(
            vec![secret(pdf_id, "password", AnalysisSecretKind::Password, "")],
            &pdf_selected,
        )
        .unwrap();
        assert_eq!(pdf_empty[pdf_id]["password"].expose(), "");
        let pdf_pw = validate_analysis_secrets(
            vec![secret(
                pdf_id,
                "password",
                AnalysisSecretKind::Password,
                "pdf-pass",
            )],
            &pdf_selected,
        )
        .unwrap();
        assert_eq!(pdf_pw[pdf_id]["password"].expose(), "pdf-pass");

        // 2. 7-Zip recovery accepts non-empty password and rejects empty password.
        let sz_id = "org.martyrdom.archive.sevenzip-recovery";
        let sz_selected = [fake_definition(sz_id)];
        assert!(
            validate_analysis_secrets(
                vec![secret(sz_id, "password", AnalysisSecretKind::Password, "")],
                &sz_selected,
            )
            .is_err()
        );
        let sz_pw = validate_analysis_secrets(
            vec![secret(
                sz_id,
                "password",
                AnalysisSecretKind::Password,
                "7z-secret",
            )],
            &sz_selected,
        )
        .unwrap();
        assert_eq!(sz_pw[sz_id]["password"].expose(), "7z-secret");

        // 3. DB client credentials accepts pgadminMasterPassword and alias masterPassword.
        let db_id = "org.martyrdom.db.client-credentials";
        let db_selected = [fake_definition(db_id)];
        for slot in ["pgadminMasterPassword", "masterPassword"] {
            let grouped = validate_analysis_secrets(
                vec![secret(
                    db_id,
                    slot,
                    AnalysisSecretKind::Password,
                    "pg-master",
                )],
                &db_selected,
            )
            .unwrap();
            assert_eq!(grouped[db_id]["pgadminMasterPassword"].expose(), "pg-master");
        }

        // 4. SSH/PGP key audit accepts keyPassphrase and alias passphrase.
        let key_id = "org.martyrdom.crypto.ssh-pgp-keys";
        let key_selected = [fake_definition(key_id)];
        for slot in ["keyPassphrase", "passphrase"] {
            let grouped = validate_analysis_secrets(
                vec![secret(
                    key_id,
                    slot,
                    AnalysisSecretKind::Password,
                    "ssh-pass",
                )],
                &key_selected,
            )
            .unwrap();
            assert_eq!(grouped[key_id]["keyPassphrase"].expose(), "ssh-pass");
        }

        // 5. Volume encryption headers accepts passphrase, format, PIM, hash, iterations and rejects invalid combinations.
        let vol_id = "org.martyrdom.crypto.volume-headers";
        let vol_selected = [fake_definition(vol_id)];
        let vol = validate_analysis_secrets(
            vec![
                secret(
                    vol_id,
                    "volumePassphrase",
                    AnalysisSecretKind::Password,
                    "vol-pass",
                ),
                secret(vol_id, "volumeFormat", AnalysisSecretKind::Text, "veracrypt"),
                secret(vol_id, "veracryptPim", AnalysisSecretKind::Text, "485"),
                secret(vol_id, "veracryptHash", AnalysisSecretKind::Text, "sha512"),
                secret(
                    vol_id,
                    "veracryptIterations",
                    AnalysisSecretKind::Text,
                    "500000",
                ),
            ],
            &vol_selected,
        )
        .unwrap();
        assert_eq!(vol[vol_id]["volumePassphrase"].expose(), "vol-pass");
        assert_eq!(vol[vol_id]["volumeFormat"].expose(), "veracrypt");
        assert_eq!(vol[vol_id]["veracryptPim"].expose(), "485");
        assert_eq!(vol[vol_id]["veracryptHash"].expose(), "sha512");
        assert_eq!(vol[vol_id]["veracryptIterations"].expose(), "500000");

        // Reject out-of-range PIM, invalid format, and PIM combined with luks/truecrypt.
        assert!(
            validate_analysis_secrets(
                vec![secret(vol_id, "veracryptPim", AnalysisSecretKind::Text, "0")],
                &vol_selected,
            )
            .is_err()
        );
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    vol_id,
                    "veracryptPim",
                    AnalysisSecretKind::Text,
                    "5001",
                )],
                &vol_selected,
            )
            .is_err()
        );
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    vol_id,
                    "volumeFormat",
                    AnalysisSecretKind::Text,
                    "bitlocker",
                )],
                &vol_selected,
            )
            .is_err()
        );
        assert!(
            validate_analysis_secrets(
                vec![
                    secret(vol_id, "volumeFormat", AnalysisSecretKind::Text, "luks"),
                    secret(vol_id, "veracryptPim", AnalysisSecretKind::Text, "485"),
                ],
                &vol_selected,
            )
            .is_err()
        );

        // 6. Apple Notes recovery accepts appleNotesPassword and alias password.
        let notes_id = "org.martyrdom.apple.notes-recovery";
        let notes_selected = [fake_definition(notes_id)];
        for slot in ["appleNotesPassword", "password"] {
            let grouped = validate_analysis_secrets(
                vec![secret(
                    notes_id,
                    slot,
                    AnalysisSecretKind::Password,
                    "notes-pw",
                )],
                &notes_selected,
            )
            .unwrap();
            assert_eq!(grouped[notes_id]["appleNotesPassword"].expose(), "notes-pw");
        }
    }

    #[test]
    fn batch9_ai_ide_capture_secret_env_slot_validation() {
        let id = "org.martyrdom.ai.ide-artifacts";
        let selected = [fake_definition(id)];
        assert!(validate_analysis_secrets(Vec::new(), &selected).unwrap().is_empty());

        for valid in ["true", "false"] {
            let grouped = validate_analysis_secrets(
                vec![secret(
                    id,
                    "captureSecretEnv",
                    AnalysisSecretKind::Text,
                    valid,
                )],
                &selected,
            )
            .unwrap();
            assert_eq!(grouped[id]["captureSecretEnv"].expose(), valid);
        }

        // Reject non-boolean text values, wrong secret kind, and unknown slots.
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    id,
                    "captureSecretEnv",
                    AnalysisSecretKind::Text,
                    "yes",
                )],
                &selected,
            )
            .is_err()
        );
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    id,
                    "captureSecretEnv",
                    AnalysisSecretKind::Password,
                    "true",
                )],
                &selected,
            )
            .is_err()
        );
        assert!(
            validate_analysis_secrets(
                vec![secret(
                    id,
                    "unknownSlot",
                    AnalysisSecretKind::Text,
                    "true",
                )],
                &selected,
            )
            .is_err()
        );
    }

    #[test]
    fn batch12_secret_slots_and_typed_option_validation() {
        // 1. Authenticator backup recovery: authenticatorPassword (+ alias password).
        let auth_id = "org.martyrdom.auth.backup-recovery";
        let auth_selected = [fake_definition(auth_id)];
        for slot in ["authenticatorPassword", "password"] {
            let grouped = validate_analysis_secrets(
                vec![secret(auth_id, slot, AnalysisSecretKind::Password, "aegis-pass")],
                &auth_selected,
            )
            .unwrap();
            assert_eq!(grouped[auth_id]["authenticatorPassword"].expose(), "aegis-pass");
        }

        // 2. Tier-2 password managers: vaultPassword, vaultEmail, lastpassIterations, keyfileHex.
        let pm_id = "org.martyrdom.password.managers-tier2-recovery";
        let pm_selected = [fake_definition(pm_id)];
        let pm = validate_analysis_secrets(
            vec![
                secret(pm_id, "vaultPassword", AnalysisSecretKind::Password, "vault-pw"),
                secret(pm_id, "vaultEmail", AnalysisSecretKind::Text, "alice@example.test"),
                secret(pm_id, "lastpassIterations", AnalysisSecretKind::Text, "100100"),
                secret(pm_id, "keyfileHex", AnalysisSecretKind::Password, "deadbeef0102"),
            ],
            &pm_selected,
        )
        .unwrap();
        assert_eq!(pm[pm_id]["vaultPassword"].expose(), "vault-pw");
        assert_eq!(pm[pm_id]["vaultEmail"].expose(), "alice@example.test");
        assert_eq!(pm[pm_id]["lastpassIterations"].expose(), "100100");
        assert_eq!(pm[pm_id]["keyfileHex"].expose(), "deadbeef0102");
        assert!(
            validate_analysis_secrets(
                vec![secret(pm_id, "lastpassIterations", AnalysisSecretKind::Text, "0")],
                &pm_selected,
            )
            .is_err()
        );
        assert!(
            validate_analysis_secrets(
                vec![secret(pm_id, "lastpassIterations", AnalysisSecretKind::Text, "2000001")],
                &pm_selected,
            )
            .is_err()
        );
        assert!(
            validate_analysis_secrets(
                vec![secret(pm_id, "keyfileHex", AnalysisSecretKind::Password, "not-hex")],
                &pm_selected,
            )
            .is_err()
        );
        assert!(
            validate_analysis_secrets(
                vec![secret(pm_id, "keyfileHex", AnalysisSecretKind::Password, "abc")],
                &pm_selected,
            )
            .is_err()
        );

        // 3. Desktop crypto wallets: walletPassword (+ alias password).
        let wallet_id = "org.martyrdom.crypto.desktop-wallets";
        let wallet_selected = [fake_definition(wallet_id)];
        for slot in ["walletPassword", "password"] {
            let grouped = validate_analysis_secrets(
                vec![secret(wallet_id, slot, AnalysisSecretKind::Password, "wallet-pw")],
                &wallet_selected,
            )
            .unwrap();
            assert_eq!(grouped[wallet_id]["walletPassword"].expose(), "wallet-pw");
        }

        // 4. Cloud vault recovery: vaultPassword (+ alias password).
        let cloud_id = "org.martyrdom.cloud.vault-recovery";
        let cloud_selected = [fake_definition(cloud_id)];
        for slot in ["vaultPassword", "password"] {
            let grouped = validate_analysis_secrets(
                vec![secret(cloud_id, slot, AnalysisSecretKind::Password, "cloud-pw")],
                &cloud_selected,
            )
            .unwrap();
            assert_eq!(grouped[cloud_id]["vaultPassword"].expose(), "cloud-pw");
        }

        // 5. Backup container recovery: backupPassword (+ alias password).
        let backup_id = "org.martyrdom.archive.backup-container-recovery";
        let backup_selected = [fake_definition(backup_id)];
        for slot in ["backupPassword", "password"] {
            let grouped = validate_analysis_secrets(
                vec![secret(backup_id, slot, AnalysisSecretKind::Password, "backup-pw")],
                &backup_selected,
            )
            .unwrap();
            assert_eq!(grouped[backup_id]["backupPassword"].expose(), "backup-pw");
        }

        // 6. Apple DMG recovery: dmgPassphrase (+ alias passphrase) + opt-in extractDecryptedDmg.
        let dmg_id = "org.martyrdom.apple.dmg-recovery";
        let dmg_selected = [fake_definition(dmg_id)];
        let dmg = validate_analysis_secrets(
            vec![
                secret(dmg_id, "dmgPassphrase", AnalysisSecretKind::Password, "dmg-pass"),
                secret(dmg_id, "extractDecryptedDmg", AnalysisSecretKind::Text, "true"),
            ],
            &dmg_selected,
        )
        .unwrap();
        assert_eq!(dmg[dmg_id]["dmgPassphrase"].expose(), "dmg-pass");
        assert_eq!(dmg[dmg_id]["extractDecryptedDmg"].expose(), "true");
        assert!(
            validate_analysis_secrets(
                vec![secret(dmg_id, "extractDecryptedDmg", AnalysisSecretKind::Text, "yes")],
                &dmg_selected,
            )
            .is_err()
        );
    }

    #[test]
    fn batch13_secret_slots_and_strict_validation() {
        let nt_hash = "00112233445566778899aabbccddeeff";
        let prekey = "00112233445566778899aabbccddeeff00112233";

        // 1. Mail client credentials recovery: primaryPassword + shared User DPAPI only.
        let mail_id = "org.martyrdom.mail.credentials-recovery";
        let mail_selected = [fake_definition(mail_id)];
        let mail = validate_analysis_secrets(
            vec![
                secret(mail_id, "primaryPassword", AnalysisSecretKind::Password, "tb-pass"),
                secret(mail_id, "dpapiPassword", AnalysisSecretKind::Password, "win-pass"),
                secret(mail_id, "dpapiNtHashHex", AnalysisSecretKind::RawKeyHex, nt_hash),
                secret(mail_id, "dpapiPrekeyHex", AnalysisSecretKind::RawKeyHex, prekey),
            ],
            &mail_selected,
        )
        .unwrap();
        assert_eq!(mail[mail_id]["primaryPassword"].expose(), "tb-pass");
        assert_eq!(mail[mail_id]["dpapiPassword"].expose(), "win-pass");
        assert_eq!(mail[mail_id]["dpapiNtHashHex"].expose(), nt_hash);
        assert_eq!(mail[mail_id]["dpapiPrekeyHex"].expose(), prekey);
        assert!(
            validate_analysis_secrets(
                vec![secret(mail_id, "systemMachineKeyHex", AnalysisSecretKind::RawKeyHex, prekey)],
                &mail_selected,
            )
            .is_err()
        );

        // 2. Encrypted notes & chat recovery: notesPassword (+ alias password) + sessionDbKeyHex (64-hex Password).
        let notes_id = "org.martyrdom.notes.encrypted-recovery";
        let notes_selected = [fake_definition(notes_id)];
        let key64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let notes = validate_analysis_secrets(
            vec![
                secret(notes_id, "notesPassword", AnalysisSecretKind::Password, "sn-pass"),
                secret(notes_id, "sessionDbKeyHex", AnalysisSecretKind::Password, key64),
            ],
            &notes_selected,
        )
        .unwrap();
        assert_eq!(notes[notes_id]["notesPassword"].expose(), "sn-pass");
        assert_eq!(notes[notes_id]["sessionDbKeyHex"].expose(), key64);
        assert!(
            validate_analysis_secrets(
                vec![secret(notes_id, "sessionDbKeyHex", AnalysisSecretKind::Password, "deadbeef")],
                &notes_selected,
            )
            .is_err()
        );

        // 3. Terminal / SFTP / Subversion recovery: SecureCRT, Xshell user/SID, Royal TS, User DPAPI.
        let term_id = "org.martyrdom.remote.terminal-sftp-recovery";
        let term_selected = [fake_definition(term_id)];
        let term = validate_analysis_secrets(
            vec![
                secret(term_id, "securecrtPassphrase", AnalysisSecretKind::Password, "crt-pw"),
                secret(term_id, "windowsUsername", AnalysisSecretKind::Text, "Alice"),
                secret(term_id, "windowsUserSid", AnalysisSecretKind::Text, "S-1-5-21-100-200-300-1001"),
                secret(term_id, "royaltsPassword", AnalysisSecretKind::Password, "royal-pw"),
                secret(term_id, "dpapiPassword", AnalysisSecretKind::Password, "win-pass"),
                secret(term_id, "ntHashHex", AnalysisSecretKind::RawKeyHex, nt_hash),
                secret(term_id, "prekeyHex", AnalysisSecretKind::RawKeyHex, prekey),
            ],
            &term_selected,
        )
        .unwrap();
        assert_eq!(term[term_id]["securecrtPassphrase"].expose(), "crt-pw");
        assert_eq!(term[term_id]["windowsUsername"].expose(), "Alice");
        assert_eq!(term[term_id]["windowsUserSid"].expose(), "S-1-5-21-100-200-300-1001");
        assert_eq!(term[term_id]["royaltsPassword"].expose(), "royal-pw");
        assert_eq!(term[term_id]["dpapiPassword"].expose(), "win-pass");
        assert_eq!(term[term_id]["dpapiNtHashHex"].expose(), nt_hash);
        assert_eq!(term[term_id]["dpapiPrekeyHex"].expose(), prekey);
        assert!(
            validate_analysis_secrets(
                vec![secret(term_id, "windowsUserSid", AnalysisSecretKind::Text, "not-a-sid")],
                &term_selected,
            )
            .is_err()
        );

        // 4. Enterprise VPN / RMM recovery: rejects any unknown secret slot.
        let vpn_id = "org.martyrdom.remote.enterprise-vpn-rmm";
        let vpn_selected = [fake_definition(vpn_id)];
        assert!(
            validate_analysis_secrets(
                vec![secret(vpn_id, "password", AnalysisSecretKind::Password, "nope")],
                &vpn_selected,
            )
            .is_err()
        );

        // 5. DevOps secrets recovery: ansibleVaultPassword + shared User DPAPI.
        let devops_id = "org.martyrdom.dev.devops-secrets-recovery";
        let devops_selected = [fake_definition(devops_id)];
        let devops = validate_analysis_secrets(
            vec![
                secret(devops_id, "ansibleVaultPassword", AnalysisSecretKind::Password, "vault-pw"),
                secret(devops_id, "dpapiPassword", AnalysisSecretKind::Password, "win-pass"),
                secret(devops_id, "dpapiNtHashHex", AnalysisSecretKind::RawKeyHex, nt_hash),
                secret(devops_id, "dpapiPrekeyHex", AnalysisSecretKind::RawKeyHex, prekey),
            ],
            &devops_selected,
        )
        .unwrap();
        assert_eq!(devops[devops_id]["ansibleVaultPassword"].expose(), "vault-pw");
        assert_eq!(devops[devops_id]["dpapiPassword"].expose(), "win-pass");
        assert_eq!(devops[devops_id]["dpapiNtHashHex"].expose(), nt_hash);
        assert_eq!(devops[devops_id]["dpapiPrekeyHex"].expose(), prekey);
    }
}
