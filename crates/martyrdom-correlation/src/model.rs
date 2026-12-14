use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Correlation namespaces are deliberately separate. A domain can never collide
/// with an email address or a file digest even when their text is identical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PropertyType {
    FileMd5,
    FileSha1,
    FileSha256,
    FilePath,
    Domain,
    Email,
    Phone,
    Account,
}

impl PropertyType {
    pub(crate) const fn as_db(self) -> &'static str {
        match self {
            Self::FileMd5 => "file_md5",
            Self::FileSha1 => "file_sha1",
            Self::FileSha256 => "file_sha256",
            Self::FilePath => "file_path",
            Self::Domain => "domain",
            Self::Email => "email",
            Self::Phone => "phone",
            Self::Account => "account",
        }
    }

    pub(crate) fn from_db(value: &str) -> Option<Self> {
        Some(match value {
            "file_md5" => Self::FileMd5,
            "file_sha1" => Self::FileSha1,
            "file_sha256" => Self::FileSha256,
            "file_path" => Self::FilePath,
            "domain" => Self::Domain,
            "email" => Self::Email,
            "phone" => Self::Phone,
            "account" => Self::Account,
            _ => return None,
        })
    }

    #[must_use]
    pub const fn is_sensitive(self) -> bool {
        matches!(
            self,
            Self::Email | Self::Phone | Self::Account | Self::FilePath
        )
    }
}

/// File identity can produce several independent correlation keys. This avoids
/// silently making SHA-256-only and MD5-only observations incomparable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FileProperty {
    pub md5: Option<String>,
    pub sha1: Option<String>,
    pub sha256: Option<String>,
    /// Source-relative path. It is metadata, not a host path to evidence.
    pub path: Option<String>,
    /// If true, ASCII path components are compared case-insensitively. Use for
    /// a case-insensitive source filesystem only; the default is exact.
    #[serde(default)]
    pub case_insensitive_path: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountProperty {
    /// Provider/application namespace, preferably a DNS name or stable product ID.
    pub service: String,
    /// User/account identifier. It is preserved exactly unless the caller opts in.
    pub identifier: String,
    #[serde(default)]
    pub case_insensitive_identifier: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum PropertyInput {
    File(FileProperty),
    Domain(String),
    Email(String),
    Phone(String),
    Account(AccountProperty),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseRecord {
    pub case_id: String,
    /// Optional human-readable label. Privacy policy decides whether it is retained.
    pub display_name: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataSourceRecord {
    pub case_id: String,
    pub data_source_id: String,
    /// Optional human-readable label. Privacy policy decides whether it is retained.
    pub display_name: Option<String>,
}

/// One source item can expand into multiple properties (for example MD5,
/// SHA-256, and path for a file). `external_item_id` must be stable inside its
/// data source and is used for idempotency.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OccurrenceInput {
    pub property: PropertyInput,
    pub external_item_id: String,
    pub observed_at: Option<DateTime<Utc>>,
    pub path_hint: Option<String>,
    #[serde(default)]
    pub context: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngestBatch {
    pub batch_id: String,
    pub case_id: String,
    pub data_source_id: String,
    pub occurrences: Vec<OccurrenceInput>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngestDisposition {
    Applied,
    AlreadyApplied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestOutcome {
    pub disposition: IngestDisposition,
    pub input_count: usize,
    pub properties_touched: usize,
    pub occurrences_inserted: usize,
    pub occurrences_existing: usize,
}

/// Mirrors Autopsy's operational distinction: "known" is generally ignorable,
/// while "notable" is suspicious. "Known bad" is exposed as `Notable` rather
/// than treating every non-known item as malicious.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownStatus {
    Unknown,
    Known,
    Notable,
}

impl KnownStatus {
    pub(crate) const fn as_db(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Known => "known",
            Self::Notable => "notable",
        }
    }

    pub(crate) fn from_db(value: &str) -> Option<Self> {
        Some(match value {
            "unknown" => Self::Unknown,
            "known" => Self::Known,
            "notable" => Self::Notable,
            _ => return None,
        })
    }
}

/// One repository-wide assessment per property, with optimistic concurrency.
/// Scores are intentionally generic: positive is more interesting, negative is
/// less interesting, and status remains authoritative for known/notable UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyAssessment {
    pub status: KnownStatus,
    pub score: i16,
    pub comment: Option<String>,
    pub provenance: String,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
    pub version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssessmentUpdate {
    pub status: KnownStatus,
    pub score: i16,
    pub comment: Option<String>,
    pub provenance: String,
    pub updated_by: String,
    /// `None` creates only if absent. `Some(n)` updates only version `n`.
    pub expected_version: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyRef {
    pub property_id: i64,
    pub property_type: PropertyType,
    /// Present only when policy permits canonical plaintext storage.
    pub canonical_value: Option<String>,
    /// A deliberately lossy hint suitable for lists and logs.
    pub display_hint: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PropertySummary {
    pub property: PropertyRef,
    pub occurrence_count: u64,
    pub data_source_count: u64,
    pub case_count: u64,
    /// Percentage of repository case/data-source tuples containing the property.
    pub frequency_percent: f64,
    pub assessment: Option<PropertyAssessment>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OccurrenceRecord {
    pub occurrence_id: i64,
    pub property: PropertyRef,
    pub case_id: String,
    pub case_name: Option<String>,
    pub data_source_id: String,
    pub data_source_name: Option<String>,
    pub external_item_id: String,
    pub observed_at: Option<DateTime<Utc>>,
    pub path_hint: Option<String>,
    pub context: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRequest {
    pub limit: usize,
    pub cursor: Option<String>,
}

impl Default for PageRequest {
    fn default() -> Self {
        Self {
            limit: 100,
            cursor: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommonPropertyQuery {
    #[serde(default)]
    pub property_types: Vec<PropertyType>,
    pub minimum_data_sources: u32,
    pub maximum_frequency_percent: Option<f64>,
    /// If set, every result must occur in this case.
    pub required_case_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StatusCounts {
    pub known_properties: u64,
    pub known_occurrences: u64,
    pub notable_properties: u64,
    pub notable_occurrences: u64,
    pub unknown_properties: u64,
    pub unknown_occurrences: u64,
}
