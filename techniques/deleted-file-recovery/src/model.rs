use std::{collections::BTreeMap, io, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

pub const TECHNIQUE_ID: &str = "org.postmortem.filesystem.deleted-recovery";
pub const TECHNIQUE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RELATIONSHIP: &str = "recovered_deleted_file";
pub const RECOVERY_METHOD: &str = "coordinator_tsk_icat_recover_v1";
pub const HARD_MAX_CANDIDATE_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;
pub const HARD_MAX_CANDIDATES: usize = 100_000;
pub const HARD_MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;
pub const HARD_MAX_PATH_BYTES: usize = 16 * 1024;
pub const HARD_MAX_NAME_BYTES: usize = 1_024;
pub const HARD_MAX_STREAMS: usize = 128;
pub const HARD_MAX_LABEL_BYTES: usize = 4_096;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AllocationState {
    Deleted,
    Allocated,
    Unallocated,
    Derived,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    RegularFile,
    Directory,
    Symlink,
    Device,
    Socket,
    Fifo,
    Metadata,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    Data,
    ResourceFork,
    ExtendedAttribute,
    Metadata,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct StreamIdentity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute_type: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute_id: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeletedStream {
    pub kind: StreamKind,
    #[serde(flatten)]
    pub identity: StreamIdentity,
    pub logical_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resident: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeletedRecord {
    pub source_object_id: Value,
    pub filesystem_id: String,
    pub filesystem_offset_sectors: u64,
    pub metadata_address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_metadata_address: Option<u64>,
    pub logical_path: String,
    pub name: String,
    pub allocation: AllocationState,
    pub kind: EntryKind,
    pub logical_size: u64,
    pub streams: Vec<DeletedStream>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SelectionRequest {
    pub record: DeletedRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<StreamIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelectionPolicy {
    pub max_candidate_bytes: u64,
    pub max_candidates: usize,
    pub max_total_bytes: u64,
    pub max_path_bytes: usize,
    pub max_name_bytes: usize,
}

impl Default for SelectionPolicy {
    fn default() -> Self {
        Self {
            max_candidate_bytes: 4 * 1024 * 1024 * 1024,
            max_candidates: 10_000,
            max_total_bytes: 4 * 1024 * 1024 * 1024,
            max_path_bytes: 4_096,
            max_name_bytes: 255,
        }
    }
}

impl SelectionPolicy {
    pub fn bounded(mut self) -> Self {
        self.max_candidate_bytes = self
            .max_candidate_bytes
            .clamp(1, HARD_MAX_CANDIDATE_BYTES);
        self.max_candidates = self.max_candidates.clamp(1, HARD_MAX_CANDIDATES);
        self.max_total_bytes = self.max_total_bytes.clamp(1, HARD_MAX_TOTAL_BYTES);
        self.max_path_bytes = self.max_path_bytes.clamp(1, HARD_MAX_PATH_BYTES);
        self.max_name_bytes = self.max_name_bytes.clamp(1, HARD_MAX_NAME_BYTES);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RecoveryPlan {
    pub contract: String,
    pub candidate_digest: String,
    pub source_object_id: Value,
    pub filesystem_id: String,
    pub filesystem_offset_sectors: u64,
    pub metadata_address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_sequence: Option<u64>,
    pub original_path: String,
    pub original_name: String,
    pub stream: StreamIdentity,
    pub expected_size: u64,
    pub output_relative_path: String,
    pub relationship: String,
    pub recovery_method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DerivedFileClaim {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub relationship: String,
    pub size: u64,
    pub sha256: String,
    pub relationship_metadata: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub attributes: BTreeMap<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Provenance {
    pub source_object_id: Value,
    pub filesystem_id: String,
    pub filesystem_offset_sectors: u64,
    pub metadata_address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_sequence: Option<u64>,
    pub original_path: String,
    pub stream: StreamIdentity,
    pub recovery_method: String,
    pub candidate_digest: String,
    pub parser: String,
    pub parser_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RecoveryOutcome {
    pub artifact: Artifact,
    pub derived_file: DerivedFileClaim,
}

#[derive(Debug, Error)]
pub enum RecoveryError {
    #[error("candidate is not marked deleted")]
    NotDeleted,
    #[error("candidate is not a regular file ({0:?})")]
    UnsafeEntryKind(EntryKind),
    #[error("candidate path is invalid: {0}")]
    InvalidPath(String),
    #[error("candidate name is invalid: {0}")]
    InvalidName(String),
    #[error("candidate field {field} is invalid: {details}")]
    InvalidField { field: &'static str, details: String },
    #[error("candidate declares {0} streams; the hard limit is {HARD_MAX_STREAMS}")]
    TooManyStreams(usize),
    #[error("candidate has no recoverable data stream")]
    NoDataStream,
    #[error("candidate data stream is ambiguous; an exact stream identity is required")]
    AmbiguousStream,
    #[error("requested stream identity does not match exactly one data stream")]
    StreamNotUnique,
    #[error("record logical size {record_size} differs from selected stream size {stream_size}")]
    StreamSizeMismatch { record_size: u64, stream_size: u64 },
    #[error("candidate size {actual} exceeds configured limit {limit}")]
    CandidateTooLarge { actual: u64, limit: u64 },
    #[error("candidate batch contains {actual} records; limit is {limit}")]
    CandidateCountLimit { actual: usize, limit: usize },
    #[error("candidate batch size {actual} exceeds configured limit {limit}")]
    TotalBytesLimit { actual: u64, limit: u64 },
    #[error("duplicate candidate identity in recovery batch")]
    DuplicateCandidate,
    #[error("candidate contract digest mismatch")]
    CandidateDigestMismatch,
    #[error("controlled output root is invalid: {0}")]
    InvalidOutputRoot(String),
    #[error("recovered output path differs from the planned path")]
    UnexpectedOutputPath,
    #[error("recovered output contains a symbolic link or non-directory component")]
    UnsafeOutputPath,
    #[error("recovered output is not a regular file")]
    NonRegularOutput,
    #[error("recovered output size {actual} differs from expected size {expected}")]
    OutputSizeMismatch { actual: u64, expected: u64 },
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl RecoveryError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotDeleted => "NOT_DELETED",
            Self::UnsafeEntryKind(_) => "UNSAFE_ENTRY_KIND",
            Self::InvalidPath(_) => "INVALID_PATH",
            Self::InvalidName(_) => "INVALID_NAME",
            Self::InvalidField { .. } => "INVALID_FIELD",
            Self::TooManyStreams(_) => "TOO_MANY_STREAMS",
            Self::NoDataStream => "NO_DATA_STREAM",
            Self::AmbiguousStream => "AMBIGUOUS_STREAM",
            Self::StreamNotUnique => "STREAM_NOT_UNIQUE",
            Self::StreamSizeMismatch { .. } => "STREAM_SIZE_MISMATCH",
            Self::CandidateTooLarge { .. } => "CANDIDATE_TOO_LARGE",
            Self::CandidateCountLimit { .. } => "CANDIDATE_COUNT_LIMIT",
            Self::TotalBytesLimit { .. } => "TOTAL_BYTES_LIMIT",
            Self::DuplicateCandidate => "DUPLICATE_CANDIDATE",
            Self::CandidateDigestMismatch => "CANDIDATE_DIGEST_MISMATCH",
            Self::InvalidOutputRoot(_) => "INVALID_OUTPUT_ROOT",
            Self::UnexpectedOutputPath => "UNEXPECTED_OUTPUT_PATH",
            Self::UnsafeOutputPath => "UNSAFE_OUTPUT_PATH",
            Self::NonRegularOutput => "NON_REGULAR_OUTPUT",
            Self::OutputSizeMismatch { .. } => "OUTPUT_SIZE_MISMATCH",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }
}
