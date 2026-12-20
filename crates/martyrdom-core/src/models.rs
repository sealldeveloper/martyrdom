use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthCapabilities {
    #[serde(default)]
    pub delete_cases: bool,
    #[serde(default)]
    pub delete_data_sources: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateCase {
    pub name: String,
    #[serde(default)]
    pub number: String,
    #[serde(default)]
    pub examiner: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseRecord {
    pub id: String,
    pub name: String,
    pub number: String,
    pub examiner: String,
    pub description: String,
    pub created_at: String,
    pub updated_at: String,
    pub status: String,
    pub data_source_count: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateCase {
    /// Optimistic-concurrency token returned by the last case read.
    pub updated_at: String,
    pub name: Option<String>,
    pub number: Option<String>,
    pub examiner: Option<String>,
    pub description: Option<String>,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventRecord {
    pub id: u64,
    pub case_id: Option<String>,
    pub action: String,
    pub subject_id: Option<String>,
    pub details: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateDataSource {
    #[serde(default, alias = "display_name")]
    pub name: Option<String>,
    pub path: String,
    #[serde(default = "default_source_kind", alias = "type")]
    pub kind: String,
    /// Omitted selects every compatible technique enabled by default. An explicit
    /// empty array indexes the source without scheduling parser techniques.
    #[serde(default)]
    pub technique_ids: Option<Vec<String>>,
    /// Optional one-shot BitLocker unlock. The recovery password is accepted only
    /// for disk-image admission and is never serializable into a source record,
    /// job, event, plan, or restart state.
    #[serde(default)]
    pub bitlocker_unlock: Option<BitlockerSourceUnlock>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BitlockerSourceUnlock {
    pub volume_object_id: String,
    pub recovery_password: EphemeralSecret,
}

impl fmt::Debug for BitlockerSourceUnlock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BitlockerSourceUnlock")
            .field("volume_object_id", &self.volume_object_id)
            .field("recovery_password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProbeBitlockerSource {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BitlockerProbeResponse {
    pub available: bool,
    pub random_access_only: bool,
    pub detected_format: String,
    pub source_id: String,
    pub volumes: Vec<BitlockerVolume>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BitlockerVolume {
    pub object_id: String,
    pub name: String,
    pub path: String,
    pub offset: u64,
    pub length: u64,
    pub description: String,
    pub allocated: bool,
}

fn default_source_kind() -> String {
    "directory".to_owned()
}

#[derive(Clone)]
pub struct EphemeralSecret(Zeroizing<String>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AnalysisSecretKind {
    Password,
    RecoveryPassword,
    RawKeyHex,
    Text,
}

/// One named secret supplied to one selected technique for the current run.
/// The value is deliberately non-serializable and must be projected only into
/// that worker's start frame after coordinator validation.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisSecretInput {
    pub technique_id: String,
    pub slot: String,
    pub kind: AnalysisSecretKind,
    pub value: EphemeralSecret,
}

impl fmt::Debug for AnalysisSecretInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnalysisSecretInput")
            .field("technique_id", &self.technique_id)
            .field("slot", &self.slot)
            .field("kind", &self.kind)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

impl<'de> Deserialize<'de> for EphemeralSecret {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(|value| Self(Zeroizing::new(value)))
    }
}

impl EphemeralSecret {
    /// Take ownership of a transient native-dialog secret. The owned bytes
    /// are zeroized when the request and worker run release them; never place
    /// the plaintext in a persistent case model, event, or log.
    pub fn new(plaintext: String) -> Self {
        Self(Zeroizing::new(plaintext))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for EphemeralSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EphemeralSecret([REDACTED])")
    }
}

/// A request to use one exact sensitive artifact field as transient worker
/// input. The reference contains identity only; plaintext is resolved inside
/// the coordinator and is never added to a durable analysis plan or event.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnalysisSecretReference {
    pub technique_id: String,
    pub slot: String,
    pub artifact_id: String,
    pub field_path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateAnalysisRun {
    /// Omitted selects every compatible technique enabled by default. An explicit
    /// empty array is rejected because an analysis run must schedule work.
    #[serde(default)]
    pub technique_ids: Option<Vec<String>>,
    /// Generic, technique-scoped per-run secrets. Values remain in zeroizing
    /// request/run memory, are never persisted, and make the plan non-replayable.
    #[serde(default)]
    pub analysis_secrets: Vec<AnalysisSecretInput>,
    /// References to reveal-gated artifact fields that are resolved directly
    /// into transient, zeroizing worker input. References and resolved values
    /// are intentionally omitted from persistent plans and events.
    #[serde(default)]
    pub analysis_secret_references: Vec<AnalysisSecretReference>,
    /// Optional Firefox primary password. This value exists only in request/run
    /// memory and is never persisted, logged, placed in URLs, or passed in argv.
    #[serde(default)]
    pub firefox_primary_password: Option<EphemeralSecret>,
    /// Defaults to false because recovered plaintext becomes persistent secret
    /// case evidence. Setting true explicitly requests offline NSS decryption.
    #[serde(default)]
    pub firefox_decrypt_logins: Option<bool>,
    /// Optional Chromium Safe Storage/keyring secret. This value exists only in
    /// request/run memory and is never persisted, logged, or passed in argv.
    #[serde(default)]
    pub chromium_safe_storage_password: Option<EphemeralSecret>,
    /// Optional already-unwrapped 32-byte Chromium Windows profile key encoded
    /// as exactly 64 hexadecimal characters. It is handled as an ephemeral secret.
    #[serde(default)]
    pub chromium_master_key_hex: Option<EphemeralSecret>,
    /// Defaults to false because recovered plaintext becomes persistent secret
    /// case evidence. Linux v10 can be attempted without an examiner secret;
    /// other supported envelopes require one of the ephemeral values above.
    #[serde(default)]
    pub chromium_decrypt_secrets: Option<bool>,
    /// Explicit source platform for Chromium protected-value envelopes. Omitted
    /// requests use `auto`, which requires the worker to infer a trusted platform
    /// from the evidence path rather than guessing encryption schemes.
    #[serde(default)]
    pub chromium_platform: Option<String>,
    /// Resolve one exact newly recovered legacy Keychain Safe Storage item
    /// after the selected Keychain technique completes in this same run.
    #[serde(default)]
    pub chromium_use_recovered_keychain_secret: bool,
    /// Optional Electron Safe Storage/keyring secret. This value exists only in
    /// request/run memory and is never persisted, logged, or passed in argv.
    #[serde(default)]
    pub electron_safe_storage_password: Option<EphemeralSecret>,
    /// Optional already-unwrapped 32-byte Electron Windows profile key encoded
    /// as exactly 64 hexadecimal characters. It is handled as an ephemeral secret.
    #[serde(default)]
    pub electron_master_key_hex: Option<EphemeralSecret>,
    /// Defaults to false because recovered Electron tokens, cookies, logins, and
    /// Signal database content become persistent secret case evidence.
    #[serde(default)]
    pub electron_decrypt_secrets: Option<bool>,
    /// Explicit source platform for Electron protected-value envelopes. Omitted
    /// requests use `auto`, which requires trusted path/config evidence.
    #[serde(default)]
    pub electron_platform: Option<String>,
    /// Resolve one exact newly recovered app Safe Storage item after the
    /// selected Keychain technique completes in this same run.
    #[serde(default)]
    pub electron_use_recovered_keychain_secret: bool,
    /// Opt in to offline Zoom native database decryption. Inventory remains
    /// available without recovery; recovered plaintext is restricted evidence.
    #[serde(default)]
    pub zoom_decrypt: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisRunResponse {
    pub job: JobRecord,
    pub technique_runs: Vec<ModuleRunRecord>,
}

/// Durable, non-secret configuration required to reconstruct an analysis plan.
/// Examiner-supplied secrets are never included; plans that used one are marked
/// non-replayable with a human-readable reason.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisPlanRecord {
    pub job_id: String,
    pub case_id: String,
    pub data_source_id: String,
    pub technique_ids: Vec<String>,
    pub technique_versions: std::collections::BTreeMap<String, String>,
    pub firefox_decrypt_logins: bool,
    pub chromium_decrypt_secrets: bool,
    #[serde(default = "default_secret_platform")]
    pub chromium_platform: String,
    #[serde(default)]
    pub electron_decrypt_secrets: bool,
    #[serde(default = "default_secret_platform")]
    pub electron_platform: String,
    #[serde(default)]
    pub zoom_decrypt: bool,
    pub replayable: bool,
    pub replay_block_reason: Option<String>,
    pub created_at: String,
}

fn default_secret_platform() -> String {
    "auto".into()
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisJobActionResponse {
    pub job: JobRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataSourceRecord {
    pub id: String,
    pub case_id: String,
    pub name: String,
    pub path: String,
    #[serde(skip_serializing)]
    pub canonical_path: String,
    pub kind: String,
    pub status: String,
    pub file_count: u64,
    pub artifact_count: u64,
    pub technique_ids: Vec<String>,
    pub error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobRecord {
    pub id: String,
    pub case_id: String,
    pub data_source_id: String,
    pub technique_id: Option<String>,
    pub technique_version: Option<String>,
    pub parent_job_id: Option<String>,
    pub status: String,
    pub phase: String,
    pub processed: u64,
    pub total: Option<u64>,
    pub warning_count: u64,
    pub message: String,
    pub error: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    /// Accumulated active execution time in milliseconds across sessions.
    /// Excludes idle time while the application was closed between resumes.
    #[serde(default)]
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleRunRecord {
    pub id: String,
    pub case_id: String,
    pub data_source_id: String,
    pub job_id: String,
    pub technique_id: String,
    pub technique_version: String,
    pub status: String,
    pub processed: u64,
    pub artifact_count: u64,
    pub warning_count: u64,
    pub message: String,
    pub error: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    /// Accumulated active execution time in milliseconds across sessions.
    /// Excludes idle time while the application was closed between resumes.
    #[serde(default)]
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TechniqueSummary {
    pub id: String,
    pub name: String,
    pub description: String,
    pub version: String,
    pub category: String,
    pub enabled_by_default: bool,
    pub supported_source_kinds: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TechniquesResponse {
    pub techniques: Vec<TechniqueSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileRecord {
    pub id: String,
    #[serde(skip_serializing)]
    pub case_id: String,
    pub data_source_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub path: String,
    pub extension: String,
    /// Effective MIME used by selectors and normal file views. This is the
    /// trusted detected MIME when available, otherwise the acquisition MIME.
    pub mime_type: String,
    /// MIME assigned during acquisition/cataloguing. It is never overwritten
    /// by later byte-signature analysis.
    pub acquisition_mime_type: String,
    /// Trusted byte-signature projection (`file.type`, confidence >= 80).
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview_text: Option<String>,
    /// Coordinator-owned backing path for imported derived content. It is never
    /// serialized to clients and never contains an original evidence path.
    #[serde(skip)]
    pub content_path: Option<String>,
    /// Recursive derivation depth used to enforce the coordinator's cycle and
    /// nesting bounds.
    #[serde(skip)]
    pub derivation_depth: u32,
    /// SHA-256 of coordinator-imported content, when the bytes were verified.
    #[serde(skip)]
    pub content_sha256: Option<String>,
    /// Verified ancestor hashes used to prevent repeated extraction loops.
    #[serde(skip)]
    pub ancestry_hashes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DerivedRelationshipRecord {
    pub id: String,
    pub case_id: String,
    pub data_source_id: String,
    pub parent_file_id: String,
    pub child_file_id: String,
    pub relationship: String,
    pub original_name: String,
    pub relative_path: String,
    pub parser_id: String,
    pub parser_version: String,
    pub module_run_id: String,
    pub worker_run_id: String,
    pub input_id: String,
    pub source_offset: Option<u64>,
    pub source_length: Option<u64>,
    pub metadata: Value,
}

#[derive(Debug, Clone)]
pub struct DerivedFileBatch {
    pub case_id: String,
    pub source_id: String,
    pub files: Vec<FileRecord>,
    pub relationships: Vec<DerivedRelationshipRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DerivedImportRecord {
    pub id: String,
    pub case_id: String,
    pub data_source_id: String,
    pub parent_file_id: String,
    pub child_file_id: String,
    pub module_run_id: String,
    pub worker_run_id: String,
    pub input_id: String,
    pub relationship: String,
    pub original_name: String,
    pub relative_path: String,
    pub source_path: String,
    pub final_path: String,
    pub size: u64,
    pub sha256: String,
    pub source_offset: Option<u64>,
    pub source_length: Option<u64>,
    pub depth: u32,
    pub ancestry_hashes: Vec<String>,
    pub status: String,
    pub metadata: Value,
    pub created_at: String,
    pub updated_at: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactRecord {
    pub id: String,
    #[serde(skip_serializing)]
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
}

/// One explicitly requested sensitive artifact value. Serialization is
/// lossless for the exact reveal response, while Debug is always redacted so
/// routine tracing and error formatting cannot disclose recovered material.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ArtifactSecretValue(Value);

impl ArtifactSecretValue {
    pub fn new(value: Value) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &Value {
        &self.0
    }

    /// Consume an exact reveal value without cloning the secret-bearing JSON.
    pub fn into_value(self) -> Value {
        self.0
    }
}

impl fmt::Debug for ArtifactSecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted artifact secret>")
    }
}

/// Exact, case/source/current-artifact-scoped reveal result. It intentionally
/// contains no title, summary, raw record, provenance envelope, or sibling
/// fields from the source artifact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactSecretReveal {
    pub artifact_id: String,
    pub data_source_id: String,
    pub field_path: String,
    pub value: ArtifactSecretValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: u64,
    pub page: u64,
    pub page_size: u64,
    pub next_cursor: Option<String>,
    pub previous_cursor: Option<String>,
    pub as_of_watermark: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FileQuery {
    pub cursor: Option<String>,
    pub page: Option<u64>,
    pub limit: Option<u64>,
    pub page_size: Option<u64>,
    pub search: Option<String>,
    #[serde(alias = "dataSourceId")]
    pub data_source_id: Option<String>,
    #[serde(default, alias = "dataSourceIds")]
    pub data_source_ids: Option<Vec<String>>,
    pub parent_id: Option<String>,
    pub allocation: Option<String>,
    /// Exact derived-depth scope; `Some(true)` means depth > 0, independent of allocation.
    pub derived: Option<bool>,
    pub kind: Option<String>,
    pub tag: Option<String>,
    pub browser_only: Option<bool>,
    pub path_prefix: Option<String>,
    pub web_category: Option<String>,
    /// Exact trusted detected MIME. Acquisition-only guesses are excluded.
    #[serde(alias = "detectedMimeType", alias = "mimeType")]
    pub detected_mime_type: Option<String>,
    /// Stable top-level MIME family (for example `image`). This also selects
    /// trusted byte-signature projections only.
    #[serde(alias = "detectedMimeFamily", alias = "mimeFamily", alias = "family")]
    pub detected_mime_family: Option<String>,
    pub sort_by: Option<String>,
    pub sort_direction: Option<String>,
}

impl FileQuery {
    pub fn bounded_page_size(&self) -> u64 {
        self.limit.or(self.page_size).unwrap_or(100).clamp(1, 500)
    }

    pub fn page_number(&self) -> u64 {
        self.page.unwrap_or(1).max(1)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FileHierarchyQuery {
    pub cursor: Option<String>,
    pub page: Option<u64>,
    pub limit: Option<u64>,
    pub page_size: Option<u64>,
    pub data_source_id: Option<String>,
}

impl FileHierarchyQuery {
    pub fn bounded_page_size(&self) -> u64 {
        self.limit.or(self.page_size).unwrap_or(100).clamp(1, 500)
    }

    pub fn requested_page(&self) -> Option<u64> {
        self.page.map(|page| page.max(1))
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ArtifactQuery {
    pub cursor: Option<String>,
    pub page: Option<u64>,
    pub limit: Option<u64>,
    pub page_size: Option<u64>,
    pub search: Option<String>,
    pub data_source_id: Option<String>,
    #[serde(default, alias = "dataSourceIds")]
    pub data_source_ids: Option<Vec<String>>,
    pub artifact_type: Option<String>,
    pub profile_path: Option<String>,
    pub analysis_reason: Option<String>,
    pub sort_by: Option<String>,
    pub sort_direction: Option<String>,
}

impl ArtifactQuery {
    pub fn bounded_page_size(&self) -> u64 {
        self.limit.or(self.page_size).unwrap_or(100).clamp(1, 500)
    }

    pub fn page_number(&self) -> u64 {
        self.page.unwrap_or(1).max(1)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebArtifactTree {
    pub profiles: Vec<WebArtifactProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebArtifactProfile {
    pub id: String,
    pub data_source_id: String,
    pub browser_family: String,
    pub browser_name: String,
    pub profile_name: String,
    pub profile_path: String,
    pub profile_paths: Vec<String>,
    pub artifact_count: u64,
    pub evidence_count: u64,
    pub categories: Vec<WebArtifactCategory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebArtifactCategory {
    pub id: String,
    pub label: String,
    pub web_category: String,
    pub artifact_type: Option<String>,
    pub artifact_count: u64,
    pub evidence_count: u64,
    pub view: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseEvent {
    #[serde(rename = "type")]
    pub event_type: String,
    pub sequence: u64,
    pub payload: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgressValue {
    pub current: String,
    pub total: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgressCounts {
    pub queued: String,
    pub running: String,
    pub complete: String,
    pub skipped: String,
    pub failed: String,
    pub cancelled: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisProgressAggregate {
    pub state: String,
    pub progress: ProgressValue,
    pub counts: ProgressCounts,
    pub started_at: Option<String>,
    pub updated_at: String,
    pub finished_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisProgressItem {
    pub id: String,
    pub parent_id: Option<String>,
    pub kind: String,
    pub label: String,
    pub detail: Option<String>,
    pub order: String,
    pub queue_position: Option<String>,
    pub state: String,
    pub progress: ProgressValue,
    pub phase: Option<String>,
    pub message: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub cancellable: bool,
    pub retryable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisProgressSnapshot {
    pub schema_version: String,
    pub watermark: String,
    pub display: String,
    pub connection: String,
    pub connection_message: Option<String>,
    pub aggregate: AnalysisProgressAggregate,
    pub items: Vec<AnalysisProgressItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactDeclarationFacet {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub label: Option<String>,
    pub description: Option<String>,
    pub technique_ids: Vec<String>,
    pub platforms: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactObservedFacet {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub count: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactFacetsResponse {
    pub schema_version: String,
    pub watermark: String,
    pub declared: Vec<ArtifactDeclarationFacet>,
    pub observed: Vec<ArtifactObservedFacet>,
    pub total: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileTypeQueryLink {
    pub family: String,
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileTypeFacetItem {
    pub id: String,
    pub family: String,
    pub label: String,
    pub mime_type: Option<String>,
    pub count: String,
    pub size_bytes: Option<String>,
    pub query: FileTypeQueryLink,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileTypeFacetsResponse {
    pub schema_version: String,
    pub watermark: String,
    pub items: Vec<FileTypeFacetItem>,
    pub next_cursor: Option<String>,
    pub total_items: String,
    pub total_files: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailIdentityProjection {
    pub id: String,
    pub address: String,
    pub normalized_address: String,
    pub display_name: Option<String>,
    pub message_count: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailFolderProjection {
    pub id: String,
    pub name: String,
    pub key: String,
    pub message_count: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailAccountProjection {
    pub id: String,
    pub key: String,
    pub display_name: Option<String>,
    pub addresses: Vec<String>,
    pub server_hostname: Option<String>,
    pub message_count: String,
    pub attachment_count: String,
    pub identities: Vec<EmailIdentityProjection>,
    pub folders: Vec<EmailFolderProjection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailProfileProjection {
    pub id: String,
    pub name: String,
    pub path: String,
    pub message_count: String,
    pub attachment_count: String,
    pub accounts: Vec<EmailAccountProjection>,
    pub identities: Vec<EmailIdentityProjection>,
    pub folders: Vec<EmailFolderProjection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailClientProjection {
    pub id: String,
    pub data_source_id: String,
    pub name: String,
    pub key: String,
    pub message_count: String,
    pub attachment_count: String,
    pub profiles: Vec<EmailProfileProjection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailProjectionTotals {
    pub clients: String,
    pub profiles: String,
    pub accounts: String,
    pub identities: String,
    pub folders: String,
    pub messages: String,
    pub attachments: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailClientsResponse {
    pub schema_version: String,
    pub watermark: String,
    pub clients: Vec<EmailClientProjection>,
    pub totals: EmailProjectionTotals,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct FileBatch {
    pub case_id: String,
    pub source_id: String,
    pub rows: Vec<FileRecord>,
    pub batch_sequence: u64,
}

#[derive(Debug, Clone)]
pub struct ArtifactBatch {
    pub case_id: String,
    pub source_id: String,
    pub rows: Vec<ArtifactRecord>,
    pub batch_sequence: u64,
    /// Coordinator module-run identity. `None` is reserved for legacy imports and
    /// storage-focused tests whose rows are immediately visible.
    pub module_run_id: Option<String>,
    /// Stable technique identity across parser versions. Current-result
    /// supersession is scoped by case, data source, and this value.
    pub technique_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shared_models_preserve_defaults_and_aliases() {
        let capabilities: HealthCapabilities = serde_json::from_value(json!({})).unwrap();
        assert!(!capabilities.delete_cases && !capabilities.delete_data_sources);

        let source: CreateDataSource = serde_json::from_value(json!({
            "display_name": "Evidence",
            "path": "/sample"
        }))
        .unwrap();
        assert_eq!(source.name.as_deref(), Some("Evidence"));
        assert_eq!(source.kind, "directory");
        assert!(source.technique_ids.is_none());
        assert!(source.bitlocker_unlock.is_none());

        let query: FileQuery = serde_json::from_value(json!({
            "dataSourceId": "source",
            "mimeFamily": "image",
            "limit": 9999
        }))
        .unwrap();
        assert_eq!(query.data_source_id.as_deref(), Some("source"));
        assert_eq!(query.detected_mime_family.as_deref(), Some("image"));
        assert_eq!(query.bounded_page_size(), 500);
        assert_eq!(query.page_number(), 1);
        assert_eq!(query.derived, None);
        for (value, expected) in [(true, Some(true)), (false, Some(false))] {
            let query: FileQuery = serde_json::from_value(json!({ "derived": value })).unwrap();
            assert_eq!(query.derived, expected);
        }

        let update: Result<UpdateCase, _> = serde_json::from_value(json!({
            "updatedAt": "2026-01-01T00:00:00Z",
            "unexpected": true
        }));
        assert!(update.is_err());

        let analysis: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": ["org.martyrdom.browser.chromium", "org.martyrdom.chat.electron-secrets"],
            "analysisSecretReferences": [{
                "techniqueId": "org.martyrdom.browser.chromium",
                "slot": "safeStoragePassword",
                "artifactId": "keychain-item",
                "fieldPath": "/attributes/secret"
            }],
            "chromiumPlatform": "linux",
            "chromiumUseRecoveredKeychainSecret": true,
            "electronPlatform": "macos",
            "electronUseRecoveredKeychainSecret": true,
            "zoomDecrypt": true
        }))
        .unwrap();
        assert_eq!(analysis.chromium_platform.as_deref(), Some("linux"));
        assert_eq!(analysis.electron_platform.as_deref(), Some("macos"));
        assert!(analysis.chromium_use_recovered_keychain_secret);
        assert!(analysis.electron_use_recovered_keychain_secret);
        assert_eq!(analysis.zoom_decrypt, Some(true));
        assert_eq!(
            analysis.analysis_secret_references[0].artifact_id,
            "keychain-item"
        );
        let secret = ArtifactSecretValue::new(json!("DEBUG-MUST-NOT-CONTAIN-SECRET"));
        assert!(!format!("{secret:?}").contains("DEBUG-MUST-NOT-CONTAIN-SECRET"));
        let reveal = ArtifactSecretReveal {
            artifact_id: "artifact".into(),
            data_source_id: "source".into(),
            field_path: "/attributes/value".into(),
            value: secret,
        };
        assert!(!format!("{reveal:?}").contains("DEBUG-MUST-NOT-CONTAIN-SECRET"));

        let legacy_plan: AnalysisPlanRecord = serde_json::from_value(json!({
            "jobId": "job",
            "caseId": "case",
            "dataSourceId": "source",
            "techniqueIds": [],
            "techniqueVersions": {},
            "firefoxDecryptLogins": true,
            "chromiumDecryptSecrets": true,
            "replayable": true,
            "replayBlockReason": null,
            "createdAt": "2026-01-01T00:00:00Z"
        }))
        .unwrap();
        assert_eq!(legacy_plan.chromium_platform, "auto");
        assert!(!legacy_plan.electron_decrypt_secrets);
        assert_eq!(legacy_plan.electron_platform, "auto");
        assert!(!legacy_plan.zoom_decrypt);
        let mut zoom_plan = legacy_plan;
        zoom_plan.zoom_decrypt = true;
        assert_eq!(serde_json::to_value(&zoom_plan).unwrap()["zoomDecrypt"], true);
    }

    #[test]
    fn bitlocker_source_unlock_is_camel_case_and_redacted() {
        let source: CreateDataSource = serde_json::from_value(json!({
            "path": "/evidence/image.raw",
            "kind": "disk-image",
            "bitlockerUnlock": {
                "volumeObjectId": "volume:0:1:2048",
                "recoveryPassword": "000000-000000-000000-000000-000000-000000-000000-000000"
            }
        }))
        .unwrap();
        let unlock = source.bitlocker_unlock.unwrap();
        let rendered = format!("{unlock:?}");
        assert_eq!(unlock.volume_object_id, "volume:0:1:2048");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("000000-"));
        assert!(
            serde_json::from_value::<BitlockerSourceUnlock>(json!({
                "volumeObjectId": "volume:0:1:2048",
                "recoveryPassword": "secret",
                "unexpected": true
            }))
            .is_err()
        );
    }

    #[test]
    fn transient_secret_debug_never_discloses_plaintext() {
        let secret: EphemeralSecret = serde_json::from_value(json!("private fixture")).unwrap();
        assert_eq!(secret.expose(), "private fixture");
        assert_eq!(format!("{secret:?}"), "EphemeralSecret([REDACTED])");
        let input: AnalysisSecretInput = serde_json::from_value(json!({
            "techniqueId":"org.martyrdom.fixture",
            "slot":"password",
            "kind":"password",
            "value":"SECOND-PRIVATE-FIXTURE"
        }))
        .unwrap();
        let debug = format!("{input:?}");
        assert!(!debug.contains("SECOND-PRIVATE-FIXTURE"));
        assert!(debug.contains("[REDACTED]"));

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "analysisSecretReferences": [{
                "techniqueId": "org.martyrdom.browser.chromium",
                "slot": "safeStoragePassword",
                "artifactId": "artifact",
                "fieldPath": "/attributes/secret"
            }],
            "chromiumSafeStoragePassword": "REFERENCE-DEBUG-FIXTURE"
        }))
        .unwrap();
        assert!(!format!("{request:?}").contains("REFERENCE-DEBUG-FIXTURE"));
        assert!(
            serde_json::from_value::<AnalysisSecretReference>(json!({
                "techniqueId": "org.martyrdom.browser.chromium",
                "slot": "safeStoragePassword",
                "artifactId": "artifact",
                "fieldPath": "/attributes/secret",
                "value": "MUST-NOT-BE-ACCEPTED"
            }))
            .is_err()
        );
        // Zeroizing<String> clears owned bytes on drop; it is never serialized.
    }
}
