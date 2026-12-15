//! Transport-independent coordinator commands shared by HTTP and the native GUI.
//!
//! `create_source_command` performs blocking validation and persistence. Its caller
//! must hold the deletion admission guard and enter a Tokio runtime before calling
//! it: ingest scheduling spawns bounded background workers on that runtime.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use serde::Serialize;
use serde_json::json;
use ulid::Ulid;

use crate::{
    AppState, Config,
    control::now,
    error::{AppError, AppResult},
    image::validate_disk_image,
    ingest::{ScheduledTechnique, TechniqueRunConfig, validate_directory_root},
    models::{
        AnalysisJobActionResponse, AnalysisPlanRecord, AnalysisRunResponse, AnalysisSecretKind,
        ArtifactDeclarationFacet, ArtifactFacetsResponse, ArtifactObservedFacet, CaseRecord,
        CreateAnalysisRun, CreateDataSource, DataSourceRecord, JobRecord, ModuleRunRecord,
        UpdateCase,
    },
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
    let mut declarations =
        BTreeMap::<String, (BTreeSet<String>, BTreeSet<String>, Vec<String>)>::new();
    for declaration in state.techniques.artifact_output_declarations() {
        let entry = declarations
            .entry(declaration.artifact_type)
            .or_insert_with(|| (BTreeSet::new(), BTreeSet::new(), Vec::new()));
        entry.0.insert(declaration.technique_id);
        entry.1.insert(declaration.platform);
        if !declaration.technique_description.trim().is_empty() {
            entry.2.push(declaration.technique_description);
        }
    }
    for row in &observed {
        declarations
            .entry(row.artifact_type.clone())
            .or_insert_with(|| (BTreeSet::new(), BTreeSet::new(), Vec::new()));
    }
    let declared = declarations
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
        .collect();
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
    let selected_techniques = state
        .techniques
        .resolve_selection(input.technique_ids.as_deref(), &kind)?;
    let volatility = crate::ingest::memory::validated_config(&kind, config)?;
    let canonical = match kind.as_str() {
        "memory-dump" => crate::ingest::memory::validate_path(Path::new(&input.path)),
        "directory" => validate_directory_root(Path::new(&input.path)),
        "disk-image" => validate_disk_image(Path::new(&input.path)).map(|spec| spec.primary),
        _ => Err(AppError::BadRequest(format!(
            "unsupported data-source kind '{kind}'"
        ))),
    }?;
    validate_source_workspace_separation(&state.config, &canonical)?;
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
    let source = DataSourceRecord {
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
    let stored_technique_jobs = scheduled
        .iter()
        .map(|technique| technique.job.clone())
        .collect::<Vec<_>>();
    let stored_runs = scheduled
        .iter()
        .map(|technique| technique.run.clone())
        .collect::<Vec<_>>();
    state
        .control
        .create_source_with_plan(&source, &job, &stored_technique_jobs, &stored_runs)?;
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
        "directory" | "memory-dump" => state
            .ingest
            .start_logical_source(source.clone(), job, scheduled)?,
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
    let zoom_selected = selected_techniques.iter().any(|definition| definition.manifest.id == "org.martyrdom.chat.zoom-native-db");
    let zoom_decrypt = input.zoom_decrypt.unwrap_or(false);
    if input.zoom_decrypt.is_some() && !zoom_selected {
        return Err(AppError::BadRequest("zoomDecrypt requires the Zoom native database technique to be selected".into()));
    }
    if input.analysis_secrets.len() > 1 {
        return Err(AppError::BadRequest("Zoom accepts exactly one recovery secret".into()));
    }
    let mut zoom_secrets = BTreeMap::new();
    for secret in std::mem::take(&mut input.analysis_secrets) {
        if !zoom_selected || secret.technique_id != "org.martyrdom.chat.zoom-native-db" {
            return Err(AppError::BadRequest("analysisSecrets must target a selected Zoom native database technique".into()));
        }
        if !zoom_decrypt {
            return Err(AppError::BadRequest("Zoom analysis secrets require zoomDecrypt to be explicitly enabled".into()));
        }
        let value = secret.value.expose();
        let worker_key = match (secret.slot.as_str(), secret.kind) {
            ("passphrase", AnalysisSecretKind::Password) if value.len() == 44
                && value.is_ascii()
                && value.as_bytes()[..43].iter().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
                && value.as_bytes()[43] == b'='
                && b"AEIMQUYcgkosw048".contains(&value.as_bytes()[42]) => "zoomPassphrase",
            ("password", AnalysisSecretKind::Password) if !value.is_empty() && value.len() <= 1024 && !value.contains('\0') => "dpapiPassword",
            ("prekeyHex", AnalysisSecretKind::RawKeyHex) if value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) => "dpapiPrekeyHex",
            _ => return Err(AppError::BadRequest("Zoom recovery secret has an unsupported slot, kind, or value format".into())),
        };
        zoom_secrets.insert(worker_key.to_owned(), secret.value);
    }
    if zoom_decrypt && zoom_secrets.is_empty() {
        return Err(AppError::BadRequest("zoomDecrypt requires exactly one Zoom passphrase, password, or prekeyHex analysis secret".into()));
    }
    // Recovered plaintext is persisted as secret case evidence. Keep recovery
    // explicitly opt-in for API clients that omit both the flag and a secret;
    // supplying a decryption secret is itself an explicit recovery request.
    let firefox_decrypt_logins = input
        .firefox_decrypt_logins
        .unwrap_or(input.firefox_primary_password.is_some());
    let chromium_decrypt_secrets = input.chromium_decrypt_secrets.unwrap_or(
        input.chromium_safe_storage_password.is_some() || input.chromium_master_key_hex.is_some(),
    );
    let electron_decrypt_supplied = input.electron_decrypt_secrets.is_some();
    let electron_decrypt_secrets = input.electron_decrypt_secrets.unwrap_or(
        input.electron_safe_storage_password.is_some() || input.electron_master_key_hex.is_some(),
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
    let mut firefox_primary_password = input.firefox_primary_password;
    let mut chromium_safe_storage_password = input.chromium_safe_storage_password;
    let mut chromium_master_key_hex = input.chromium_master_key_hex;
    let mut electron_safe_storage_password = input.electron_safe_storage_password;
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
                "chromiumSafeStoragePassword must contain at most 1024 bytes and no NUL characters".into(),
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
                "chromiumMasterKeyHex cannot be supplied when Chromium decryption is disabled".into(),
            ));
        }
        let key = secret.expose();
        if !key.is_empty()
            && (key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(AppError::BadRequest(
                "chromiumMasterKeyHex must be exactly 64 hexadecimal characters".into(),
            ));
        }
        if key.is_empty() {
            chromium_master_key_hex = None;
        }
    }
    if chromium_safe_storage_password.is_some() && chromium_platform == "windows" {
        return Err(AppError::BadRequest(
            "chromiumSafeStoragePassword is not valid for the Windows Chromium platform".into(),
        ));
    }
    if chromium_master_key_hex.is_some()
        && matches!(chromium_platform.as_str(), "linux" | "macos")
    {
        return Err(AppError::BadRequest(
            "chromiumMasterKeyHex is only valid for the Windows Chromium platform or auto detection"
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
                "electronSafeStoragePassword must contain at most 1024 bytes and no NUL characters".into(),
            ));
        }
        if secret.is_empty() {
            electron_safe_storage_password = None;
        }
    }
    if let Some(secret) = electron_master_key_hex.as_ref() {
        if !electron_selected {
            return Err(AppError::BadRequest(
                "electronMasterKeyHex requires the Electron chat secrets technique to be selected".into(),
            ));
        }
        if !electron_decrypt_secrets {
            return Err(AppError::BadRequest(
                "electronMasterKeyHex cannot be supplied when Electron decryption is disabled".into(),
            ));
        }
        let key = secret.expose();
        if !key.is_empty()
            && (key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(AppError::BadRequest(
                "electronMasterKeyHex must be exactly 64 hexadecimal characters".into(),
            ));
        }
        if key.is_empty() {
            electron_master_key_hex = None;
        }
    }
    if electron_safe_storage_password.is_some() && electron_platform == "windows" {
        return Err(AppError::BadRequest(
            "electronSafeStoragePassword is not valid for the Windows Electron platform".into(),
        ));
    }
    if electron_master_key_hex.is_some()
        && matches!(electron_platform.as_str(), "linux" | "macos")
    {
        return Err(AppError::BadRequest(
            "electronMasterKeyHex is only valid for the Windows Electron platform or auto detection"
                .into(),
        ));
    }
    let custom_memory = volatility.contains_key("plugins") || volatility.contains_key("profile");
    let replayable = !custom_memory && firefox_primary_password.is_none()
        && chromium_safe_storage_password.is_none()
        && chromium_master_key_hex.is_none()
        && electron_safe_storage_password.is_none()
        && electron_master_key_hex.is_none()
        && zoom_secrets.is_empty();
    let replay_block_reason = (!replayable).then(|| {
        if custom_memory {
            return "Memory inventory settings were not persisted; start a new analysis with the original settings".into();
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
    };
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
        };
        let run_config = if definition.manifest.id == "org.martyrdom.browser.firefox" {
            TechniqueRunConfig::firefox(firefox_primary_password.take(), firefox_decrypt_logins)
        } else if definition.manifest.id == "org.martyrdom.browser.chromium" {
            TechniqueRunConfig::chromium(
                chromium_safe_storage_password.take(),
                chromium_master_key_hex.take(),
                chromium_decrypt_secrets,
                chromium_platform.clone(),
            )
        } else if definition.manifest.id == "org.martyrdom.chat.electron-secrets" {
            TechniqueRunConfig::electron(
                electron_safe_storage_password.take(),
                electron_master_key_hex.take(),
                electron_decrypt_secrets,
                electron_platform.clone(),
            )
        } else if definition.manifest.id == "org.martyrdom.chat.zoom-native-db" {
            TechniqueRunConfig::zoom(zoom_decrypt, std::mem::take(&mut zoom_secrets))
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
    start_analysis_command(
        state,
        case_id,
        source_id,
        CreateAnalysisRun {
            technique_ids: Some(technique_ids.clone()),
            analysis_secrets: Vec::new(),
            firefox_primary_password: None,
            firefox_decrypt_logins: firefox_selected.then_some(plan.firefox_decrypt_logins),
            chromium_safe_storage_password: None,
            chromium_master_key_hex: None,
            chromium_decrypt_secrets: chromium_selected.then_some(plan.chromium_decrypt_secrets),
            chromium_platform: (chromium_selected && plan.chromium_decrypt_secrets)
                .then(|| plan.chromium_platform.clone()),
            electron_safe_storage_password: None,
            electron_master_key_hex: None,
            electron_decrypt_secrets: electron_selected.then_some(plan.electron_decrypt_secrets),
            electron_platform: (electron_selected && plan.electron_decrypt_secrets)
                .then(|| plan.electron_platform.clone()),
            zoom_decrypt: technique_ids.iter().any(|id| id == "org.martyrdom.chat.zoom-native-db")
                .then_some(plan.zoom_decrypt),
        },
    )
}
