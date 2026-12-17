use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ulid::Ulid;

use crate::{
    error::{AppError, AppResult},
    models::{ArtifactRecord, CaseRecord, DataSourceRecord, FileRecord},
};

pub const PACKAGE_FORMAT: &str = "martyrdom-indexed-case";
pub const PACKAGE_VERSION: u32 = 1;
pub const PACKAGE_MEDIA_TYPE: &str = "application/vnd.martyrdom.case+json";
pub const MAX_PACKAGE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_PORTABLE_SOURCES: usize = 500;
pub const MAX_PORTABLE_FILES: usize = 200_000;
pub const MAX_PORTABLE_ARTIFACTS: usize = 200_000;
const MAX_ID_CHARS: usize = 160;
const MAX_NAME_CHARS: usize = 2_000;
const MAX_PATH_CHARS: usize = 8_192;
const MAX_VALUE_CHARS: usize = 32_768;
const MAX_JSON_NODES: usize = 200_000;
const MAX_JSON_DEPTH: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortableCasePackage {
    pub format: String,
    pub version: u32,
    pub integrity: PortableIntegrity,
    pub payload: PortableCasePayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortableIntegrity {
    pub algorithm: String,
    pub payload_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortableCasePayload {
    pub case: PortableCaseMetadata,
    pub sources: Vec<PortableSource>,
    pub files: Vec<PortableFile>,
    pub artifacts: Vec<PortableArtifact>,
    pub summary: PortableSummary,
    pub provenance: PortableProvenanceSummary,
    pub analytics_watermark: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortableCaseMetadata {
    pub id: String,
    pub name: String,
    pub number: String,
    pub examiner: String,
    pub description: String,
    pub created_at: String,
    pub updated_at: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortableSource {
    pub id: String,
    pub case_id: String,
    pub name: String,
    pub kind: String,
    pub original_status: String,
    pub file_count: u64,
    pub artifact_count: u64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortableFile {
    pub id: String,
    pub case_id: String,
    pub data_source_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub path: String,
    pub extension: String,
    pub mime_type: String,
    pub acquisition_mime_type: String,
    pub detected_mime_type: Option<String>,
    pub detected_mime_confidence: Option<u64>,
    pub detected_mime_parser: Option<String>,
    pub detected_mime_version: Option<String>,
    pub size: Option<u64>,
    pub modified_at: Option<String>,
    pub created_at: Option<String>,
    pub accessed_at: Option<String>,
    pub hash: Option<String>,
    pub kind: String,
    pub allocation: String,
    pub artifact_count: u64,
    pub tags: Vec<String>,
    pub owner: Option<String>,
    pub permissions: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortableArtifact {
    pub id: String,
    pub case_id: String,
    pub data_source_id: String,
    pub file_id: Option<String>,
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub title: String,
    pub value: String,
    pub source: String,
    pub timestamp: Option<String>,
    pub domain: Option<String>,
    pub details: Value,
    pub parser_id: String,
    pub parser_version: String,
    pub provenance: Value,
    pub secret_fields_redacted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortableSummary {
    pub source_count: u64,
    pub file_count: u64,
    pub artifact_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortableProvenanceSummary {
    pub exported_at: String,
    pub producer: String,
    pub audit_event_count: u64,
    pub audit_actions: BTreeMap<String, u64>,
    pub last_audit_event_at: Option<String>,
    pub secret_artifact_count: u64,
    pub exclusions: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PortableControlSnapshot {
    pub case: CaseRecord,
    pub sources: Vec<DataSourceRecord>,
    pub audit_event_count: u64,
    pub audit_actions: BTreeMap<String, u64>,
    pub last_audit_event_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PortableAnalyticsSnapshot {
    pub files: Vec<FileRecord>,
    pub artifacts: Vec<ArtifactRecord>,
    pub watermark: u64,
    pub artifacts_redacted: Option<Vec<bool>>,
}

#[derive(Debug, Clone)]
pub struct PortableImportPlan {
    pub case: CaseRecord,
    pub sources: Vec<DataSourceRecord>,
    pub files: Vec<FileRecord>,
    pub artifacts: Vec<ArtifactRecord>,
    pub package_digest: String,
    pub original_case_id: String,
    pub original_case_name: String,
    pub original_analytics_watermark: u64,
}

pub fn build_package(
    control: PortableControlSnapshot,
    analytics: PortableAnalyticsSnapshot,
    exported_at: String,
) -> AppResult<PortableCasePackage> {
    if control.sources.len() > MAX_PORTABLE_SOURCES
        || analytics.files.len() > MAX_PORTABLE_FILES
        || analytics.artifacts.len() > MAX_PORTABLE_ARTIFACTS
    {
        return Err(AppError::PayloadTooLarge(
            "case exceeds portable package record limits".into(),
        ));
    }
    let case_id = control.case.id.clone();
    let mut file_counts = HashMap::<String, u64>::new();
    for file in &analytics.files {
        *file_counts.entry(file.data_source_id.clone()).or_default() += 1;
    }
    let mut artifact_counts = HashMap::<String, u64>::new();
    for artifact in &analytics.artifacts {
        *artifact_counts
            .entry(artifact.data_source_id.clone())
            .or_default() += 1;
    }
    let sources = control
        .sources
        .into_iter()
        .map(|source| PortableSource {
            file_count: file_counts.get(&source.id).copied().unwrap_or(0),
            artifact_count: artifact_counts.get(&source.id).copied().unwrap_or(0),
            id: source.id,
            case_id: source.case_id,
            name: source.name,
            kind: source.kind,
            original_status: source.status,
            created_at: source.created_at,
            updated_at: source.updated_at,
        })
        .collect::<Vec<_>>();
    let files = analytics
        .files
        .into_iter()
        .map(|file| PortableFile {
            id: file.id,
            case_id: file.case_id,
            data_source_id: file.data_source_id,
            parent_id: file.parent_id,
            name: file.name,
            path: file.path,
            extension: file.extension,
            mime_type: file.mime_type,
            acquisition_mime_type: file.acquisition_mime_type,
            detected_mime_type: file.detected_mime_type,
            detected_mime_confidence: file.detected_mime_confidence,
            detected_mime_parser: file.detected_mime_parser,
            detected_mime_version: file.detected_mime_version,
            size: file.size,
            modified_at: file.modified_at,
            created_at: file.created_at,
            accessed_at: file.accessed_at,
            hash: file.hash,
            kind: file.kind,
            allocation: file.allocation,
            artifact_count: file.artifact_count,
            tags: file.tags,
            owner: file.owner,
            permissions: file.permissions,
        })
        .collect::<Vec<_>>();
    let mut secret_artifact_count = 0_u64;
    let pre_redacted = analytics
        .artifacts_redacted
        .filter(|flags| flags.len() == analytics.artifacts.len());
    let artifacts = if let Some(flags) = pre_redacted {
        analytics
            .artifacts
            .into_iter()
            .zip(flags)
            .map(|(artifact, already_redacted)| {
                let (artifact, sensitive) = sanitize_artifact(artifact, Some(already_redacted));
                secret_artifact_count += u64::from(sensitive);
                artifact
            })
            .collect::<Vec<_>>()
    } else {
        analytics
            .artifacts
            .into_iter()
            .map(|artifact| {
                let (artifact, sensitive) = sanitize_artifact(artifact, None);
                secret_artifact_count += u64::from(sensitive);
                artifact
            })
            .collect::<Vec<_>>()
    };
    let payload = PortableCasePayload {
        case: PortableCaseMetadata {
            id: control.case.id,
            name: control.case.name,
            number: control.case.number,
            examiner: control.case.examiner,
            description: control.case.description,
            created_at: control.case.created_at,
            updated_at: control.case.updated_at,
            status: control.case.status,
        },
        summary: PortableSummary {
            source_count: sources.len() as u64,
            file_count: files.len() as u64,
            artifact_count: artifacts.len() as u64,
        },
        sources,
        files,
        artifacts,
        provenance: PortableProvenanceSummary {
            exported_at,
            producer: format!("martyrdom-api/{}", env!("CARGO_PKG_VERSION")),
            audit_event_count: control.audit_event_count,
            audit_actions: control.audit_actions,
            last_audit_event_at: control.last_audit_event_at,
            secret_artifact_count,
            exclusions: vec![
                "original evidence bytes".into(),
                "coordinator derived-content bytes and backing paths".into(),
                "source host paths and canonical paths".into(),
                "jobs, analysis configuration, event payloads, and historical audit details".into(),
                "file previews and declared recovered-secret field values".into(),
            ],
        },
        analytics_watermark: analytics.watermark,
    };
    let digest = payload_digest(&payload)?;
    let package = PortableCasePackage {
        format: PACKAGE_FORMAT.into(),
        version: PACKAGE_VERSION,
        integrity: PortableIntegrity {
            algorithm: "sha256".into(),
            payload_sha256: digest,
        },
        payload,
    };
    // The caller applies the byte-size limit to the actual serialized response.
    debug_assert_eq!(package.payload.case.id, case_id);
    Ok(package)
}

pub fn validate_and_remap_package(
    package: PortableCasePackage,
    timestamp: &str,
) -> AppResult<PortableImportPlan> {
    if package.format != PACKAGE_FORMAT || package.version != PACKAGE_VERSION {
        return Err(AppError::BadRequest(
            "unsupported portable case format or version".into(),
        ));
    }
    if package.integrity.algorithm != "sha256"
        || package.integrity.payload_sha256.len() != 64
        || !package
            .integrity
            .payload_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(AppError::BadRequest(
            "portable case integrity metadata is invalid".into(),
        ));
    }
    let actual_digest = payload_digest(&package.payload)?;
    if !constant_time_ascii_eq(
        package.integrity.payload_sha256.as_bytes(),
        actual_digest.as_bytes(),
    ) {
        return Err(AppError::BadRequest(
            "portable case payload digest does not match".into(),
        ));
    }
    validate_payload(&package.payload)?;

    let original_case_id = package.payload.case.id.clone();
    let original_case_name = package.payload.case.name.clone();
    let new_case_id = Ulid::new().to_string();
    let source_ids = package
        .payload
        .sources
        .iter()
        .map(|source| (source.id.clone(), Ulid::new().to_string()))
        .collect::<HashMap<_, _>>();
    let file_ids = package
        .payload
        .files
        .iter()
        .map(|file| (file.id.clone(), Ulid::new().to_string()))
        .collect::<HashMap<_, _>>();

    let sources = package
        .payload
        .sources
        .into_iter()
        .map(|source| {
            let id = source_ids[&source.id].clone();
            DataSourceRecord {
                id: id.clone(),
                case_id: new_case_id.clone(),
                name: source.name,
                path: format!("portable://detached/{id}"),
                canonical_path: format!("portable://detached/{id}"),
                kind: source.kind,
                status: "detached".into(),
                file_count: source.file_count,
                artifact_count: source.artifact_count,
                technique_ids: Vec::new(),
                error: Some(
                    "Portable index only; original evidence bytes were not included. Reattach equivalent evidence in a separate workflow before analysis."
                        .into(),
                ),
                created_at: source.created_at,
                updated_at: timestamp.to_owned(),
            }
        })
        .collect::<Vec<_>>();
    let files = package
        .payload
        .files
        .into_iter()
        .map(|file| FileRecord {
            id: file_ids[&file.id].clone(),
            case_id: new_case_id.clone(),
            data_source_id: source_ids[&file.data_source_id].clone(),
            parent_id: file.parent_id.map(|id| file_ids[&id].clone()),
            name: file.name,
            path: file.path,
            extension: file.extension,
            mime_type: file.mime_type,
            acquisition_mime_type: file.acquisition_mime_type,
            detected_mime_type: file.detected_mime_type,
            detected_mime_confidence: file.detected_mime_confidence,
            detected_mime_parser: file.detected_mime_parser,
            detected_mime_version: file.detected_mime_version,
            size: file.size,
            modified_at: file.modified_at,
            created_at: file.created_at,
            accessed_at: file.accessed_at,
            hash: file.hash,
            kind: file.kind,
            allocation: file.allocation,
            artifact_count: file.artifact_count,
            tags: file.tags,
            owner: file.owner,
            permissions: file.permissions,
            preview_text: None,
            content_path: None,
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: Vec::new(),
        })
        .collect::<Vec<_>>();
    let artifacts = package
        .payload
        .artifacts
        .into_iter()
        .map(|artifact| ArtifactRecord {
            id: Ulid::new().to_string(),
            case_id: new_case_id.clone(),
            data_source_id: source_ids[&artifact.data_source_id].clone(),
            file_id: artifact.file_id.map(|id| file_ids[&id].clone()),
            artifact_type: artifact.artifact_type,
            title: artifact.title,
            value: artifact.value,
            source: artifact.source,
            timestamp: artifact.timestamp,
            domain: artifact.domain,
            details: artifact.details,
            parser_id: artifact.parser_id,
            parser_version: artifact.parser_version,
            provenance: artifact.provenance,
        })
        .collect::<Vec<_>>();
    Ok(PortableImportPlan {
        case: CaseRecord {
            id: new_case_id,
            name: original_case_name.clone(),
            number: package.payload.case.number,
            examiner: package.payload.case.examiner,
            description: package.payload.case.description,
            created_at: package.payload.case.created_at,
            updated_at: timestamp.to_owned(),
            status: package.payload.case.status,
            data_source_count: sources.len() as u64,
        },
        sources,
        files,
        artifacts,
        package_digest: actual_digest,
        original_case_id,
        original_case_name,
        original_analytics_watermark: package.payload.analytics_watermark,
    })
}

struct Sha256Writer(Sha256);

impl std::io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn payload_digest(payload: &PortableCasePayload) -> AppResult<String> {
    let mut writer = Sha256Writer(Sha256::new());
    serde_json::to_writer(&mut writer, payload)?;
    Ok(format!("{:x}", writer.0.finalize()))
}

fn validate_payload(payload: &PortableCasePayload) -> AppResult<()> {
    if payload.sources.len() > MAX_PORTABLE_SOURCES
        || payload.files.len() > MAX_PORTABLE_FILES
        || payload.artifacts.len() > MAX_PORTABLE_ARTIFACTS
    {
        return Err(AppError::PayloadTooLarge(
            "portable case exceeds record limits".into(),
        ));
    }
    if payload.summary.source_count != payload.sources.len() as u64
        || payload.summary.file_count != payload.files.len() as u64
        || payload.summary.artifact_count != payload.artifacts.len() as u64
    {
        return Err(AppError::BadRequest(
            "portable case summary counts do not match its records".into(),
        ));
    }
    validate_id(&payload.case.id, "case ID")?;
    validate_text(&payload.case.name, 1, 160, "case name")?;
    validate_text(&payload.case.number, 0, 160, "case number")?;
    validate_text(&payload.case.examiner, 0, 160, "examiner")?;
    validate_text(&payload.case.description, 0, 16_384, "case description")?;
    validate_timestamp(&payload.case.created_at, "case createdAt")?;
    validate_timestamp(&payload.case.updated_at, "case updatedAt")?;
    if !matches!(payload.case.status.as_str(), "open" | "closed") {
        return Err(AppError::BadRequest(
            "portable case status is invalid".into(),
        ));
    }
    validate_timestamp(&payload.provenance.exported_at, "exportedAt")?;
    if let Some(value) = payload.provenance.last_audit_event_at.as_deref() {
        validate_timestamp(value, "lastAuditEventAt")?;
    }

    let mut source_ids = HashSet::with_capacity(payload.sources.len());
    for source in &payload.sources {
        validate_id(&source.id, "source ID")?;
        if !source_ids.insert(source.id.as_str()) {
            return Err(AppError::BadRequest("duplicate portable source ID".into()));
        }
        if source.case_id != payload.case.id {
            return Err(AppError::BadRequest(
                "portable source references a different case".into(),
            ));
        }
        validate_text(&source.name, 1, 512, "source name")?;
        validate_text(&source.kind, 1, 64, "source kind")?;
        validate_text(&source.original_status, 1, 64, "source status")?;
        validate_timestamp(&source.created_at, "source createdAt")?;
        validate_timestamp(&source.updated_at, "source updatedAt")?;
    }
    let mut file_ids = HashSet::with_capacity(payload.files.len());
    let mut files_by_id = HashMap::with_capacity(payload.files.len());
    let mut file_counts = HashMap::<&str, u64>::new();
    for file in &payload.files {
        validate_id(&file.id, "file ID")?;
        if !file_ids.insert(file.id.as_str()) {
            return Err(AppError::BadRequest("duplicate portable file ID".into()));
        }
        if file.case_id != payload.case.id || !source_ids.contains(file.data_source_id.as_str()) {
            return Err(AppError::BadRequest(
                "portable file has an unknown case or source reference".into(),
            ));
        }
        validate_text(&file.name, 1, MAX_NAME_CHARS, "file name")?;
        validate_evidence_path(&file.path)?;
        validate_text(&file.extension, 0, 256, "file extension")?;
        validate_text(&file.mime_type, 1, 512, "file MIME")?;
        validate_text(&file.acquisition_mime_type, 1, 512, "acquisition MIME")?;
        validate_text(&file.kind, 1, 64, "file kind")?;
        validate_text(&file.allocation, 1, 64, "file allocation")?;
        for tag in &file.tags {
            validate_text(tag, 1, 256, "file tag")?;
        }
        files_by_id.insert(file.id.as_str(), file);
        *file_counts.entry(file.data_source_id.as_str()).or_default() += 1;
    }
    // A valid parent chain is immutable within this package. Reuse validated
    // suffixes rather than walking a long ancestor chain for every descendant.
    // Flat packages need no parent-chain cache. Grow it only for linked files;
    // roots are cached when a child first reaches them.
    let mut validated_chains = HashSet::new();
    for file in &payload.files {
        if let Some(parent_id) = file.parent_id.as_deref() {
            let parent = files_by_id.get(parent_id).ok_or_else(|| {
                AppError::BadRequest("portable file has an unknown parent reference".into())
            })?;
            if parent.data_source_id != file.data_source_id || parent_id == file.id {
                return Err(AppError::BadRequest(
                    "portable file parent crosses sources or forms a self-cycle".into(),
                ));
            }
            let mut cursor = Some(parent_id);
            let mut seen = HashSet::new();
            while let Some(id) = cursor {
                if id == file.id {
                    return Err(AppError::BadRequest(
                        "portable file hierarchy contains a cycle".into(),
                    ));
                }
                if validated_chains.contains(id) {
                    break;
                }
                if !seen.insert(id) {
                    return Err(AppError::BadRequest(
                        "portable file hierarchy contains a cycle".into(),
                    ));
                }
                cursor = files_by_id
                    .get(id)
                    .and_then(|parent| parent.parent_id.as_deref());
            }
            validated_chains.extend(seen);
            validated_chains.insert(file.id.as_str());
        }
    }
    let mut artifact_ids = HashSet::with_capacity(payload.artifacts.len());
    let mut artifact_counts = HashMap::<&str, u64>::new();
    for artifact in &payload.artifacts {
        validate_id(&artifact.id, "artifact ID")?;
        if !artifact_ids.insert(artifact.id.as_str()) {
            return Err(AppError::BadRequest(
                "duplicate portable artifact ID".into(),
            ));
        }
        if artifact.case_id != payload.case.id
            || !source_ids.contains(artifact.data_source_id.as_str())
        {
            return Err(AppError::BadRequest(
                "portable artifact has an unknown case or source reference".into(),
            ));
        }
        if let Some(file_id) = artifact.file_id.as_deref() {
            let file = files_by_id.get(file_id).ok_or_else(|| {
                AppError::BadRequest("portable artifact has an unknown file reference".into())
            })?;
            if file.data_source_id != artifact.data_source_id {
                return Err(AppError::BadRequest(
                    "portable artifact file reference crosses sources".into(),
                ));
            }
        }
        validate_text(&artifact.artifact_type, 1, 512, "artifact type")?;
        validate_text(&artifact.title, 0, 2_000, "artifact title")?;
        validate_text(&artifact.value, 0, MAX_VALUE_CHARS, "artifact value")?;
        validate_text(&artifact.source, 0, MAX_PATH_CHARS, "artifact source")?;
        validate_text(&artifact.parser_id, 1, 512, "parser ID")?;
        validate_text(&artifact.parser_version, 1, 256, "parser version")?;
        validate_json(&artifact.details, "artifact details")?;
        validate_json(&artifact.provenance, "artifact provenance")?;
        *artifact_counts
            .entry(artifact.data_source_id.as_str())
            .or_default() += 1;
    }
    for source in &payload.sources {
        if source.file_count != file_counts.get(source.id.as_str()).copied().unwrap_or(0)
            || source.artifact_count
                != artifact_counts
                    .get(source.id.as_str())
                    .copied()
                    .unwrap_or(0)
        {
            return Err(AppError::BadRequest(
                "portable source counts do not match its records".into(),
            ));
        }
    }
    Ok(())
}

fn validate_id(value: &str, label: &str) -> AppResult<()> {
    if value.is_empty()
        || value.chars().count() > MAX_ID_CHARS
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(AppError::BadRequest(format!("portable {label} is invalid")));
    }
    Ok(())
}

fn validate_text(value: &str, minimum: usize, maximum: usize, label: &str) -> AppResult<()> {
    let count = value.chars().count();
    if count < minimum || count > maximum || value.contains('\0') {
        return Err(AppError::BadRequest(format!("portable {label} is invalid")));
    }
    Ok(())
}

fn validate_timestamp(value: &str, label: &str) -> AppResult<()> {
    if value.len() > 128 || DateTime::parse_from_rfc3339(value).is_err() {
        return Err(AppError::BadRequest(format!("portable {label} is invalid")));
    }
    Ok(())
}

fn validate_evidence_path(value: &str) -> AppResult<()> {
    validate_text(value, 0, MAX_PATH_CHARS, "file path")?;
    let normalized = value.replace('\\', "/");
    if normalized.starts_with('/')
        || normalized
            .as_bytes()
            .get(1)
            .is_some_and(|byte| *byte == b':')
        || normalized.split('/').any(|part| part == "..")
    {
        return Err(AppError::BadRequest(
            "portable file path must be evidence-relative".into(),
        ));
    }
    Ok(())
}

fn validate_json(value: &Value, label: &str) -> AppResult<()> {
    let mut stack = vec![(value, 0_usize)];
    let mut nodes = 0_usize;
    while let Some((value, depth)) = stack.pop() {
        nodes += 1;
        if nodes > MAX_JSON_NODES || depth > MAX_JSON_DEPTH {
            return Err(AppError::PayloadTooLarge(format!(
                "portable {label} exceeds structural limits"
            )));
        }
        match value {
            Value::String(text) => validate_text(text, 0, MAX_VALUE_CHARS, label)?,
            Value::Array(values) => stack.extend(values.iter().map(|value| (value, depth + 1))),
            Value::Object(values) => {
                for (key, value) in values {
                    validate_text(key, 1, 512, label)?;
                    stack.push((value, depth + 1));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn sanitize_artifact(
    mut artifact: ArtifactRecord,
    already_redacted: Option<bool>,
) -> (PortableArtifact, bool) {
    let sensitivity = artifact
        .details
        .get("sensitivity")
        .and_then(Value::as_str)
        .unwrap_or("normal")
        .to_ascii_lowercase();
    let sensitive_evidence = artifact.artifact_type == "web.cookie"
        || artifact.artifact_type.contains("credential")
        || sensitivity.contains("secret")
        || sensitivity.contains("sensitive")
        || sensitivity.contains("restricted");
    let secret_fields_redacted = already_redacted
        .unwrap_or_else(|| crate::artifact_secrets::redact_artifact_for_generic_read(&mut artifact));
    let mut details = artifact.details;
    let mut provenance = artifact.provenance;
    sanitize_operational_paths(&mut details);
    sanitize_operational_paths(&mut provenance);
    let mut host_path_redacted = false;
    let source = sanitize_host_path(artifact.source, &mut host_path_redacted);
    (
        PortableArtifact {
            id: artifact.id,
            case_id: artifact.case_id,
            data_source_id: artifact.data_source_id,
            file_id: artifact.file_id,
            artifact_type: artifact.artifact_type,
            title: artifact.title,
            value: artifact.value,
            source,
            timestamp: artifact.timestamp,
            domain: artifact.domain,
            details,
            parser_id: artifact.parser_id,
            parser_version: artifact.parser_version,
            provenance,
            secret_fields_redacted,
        },
        sensitive_evidence,
    )
}

fn is_operational_path_key(key: &str) -> bool {
    const TARGETS: &[&[u8]] = &[
        b"contentpath",
        b"canonicalpath",
        b"hostpath",
        b"stagedpath",
        b"sourceroot",
        b"rootpath",
        b"originalpath",
    ];
    TARGETS.iter().any(|target| {
        let mut expected = target.iter().copied();
        for byte in key.bytes() {
            if matches!(byte, b'-' | b'_') {
                continue;
            }
            if expected.next() != Some(byte.to_ascii_lowercase()) {
                return false;
            }
        }
        expected.next().is_none()
    })
}

fn sanitize_operational_paths(value: &mut Value) {
    match value {
        Value::Array(values) => {
            for value in values {
                sanitize_operational_paths(value);
            }
        }
        Value::Object(values) => {
            values.retain(|key, _| !is_operational_path_key(key));
            for child in values.values_mut() {
                sanitize_operational_paths(child);
            }
        }
        _ => {}
    }
}

fn sanitize_host_path(value: String, redacted: &mut bool) -> String {
    let bytes = value.as_bytes();
    if matches!(bytes.first(), Some(b'/' | b'\\')) || matches!(bytes.get(1), Some(b':')) {
        *redacted = true;
        "[host path redacted from portable export]".into()
    } else {
        value
    }
}

fn constant_time_ascii_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

pub fn import_audit_details(plan: &PortableImportPlan) -> Value {
    json!({
        "packageDigest": plan.package_digest,
        "originalCaseId": plan.original_case_id,
        "originalCaseName": plan.original_case_name,
        "originalAnalyticsWatermark": plan.original_analytics_watermark,
        "sourceCount": plan.sources.len(),
        "fileCount": plan.files.len(),
        "artifactCount": plan.artifacts.len(),
        "evidenceBytesIncluded": false,
        "sourceState": "detached"
    })
}

pub fn export_audit_details(package: &PortableCasePackage, byte_length: usize) -> Value {
    json!({
        "packageDigest": package.integrity.payload_sha256,
        "byteLength": byte_length,
        "sourceCount": package.payload.summary.source_count,
        "fileCount": package.payload.summary.file_count,
        "artifactCount": package.payload.summary.artifact_count,
        "secretArtifactCount": package.payload.provenance.secret_artifact_count,
        "evidenceBytesIncluded": false
    })
}
