use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::{fmt, str::FromStr};

pub const REGISTRY_SCHEMA_VERSION: &str = "1";
pub const DEFAULT_PAGE_LIMIT: u16 = 100;
pub const MAX_PAGE_LIMIT: u16 = 250;
pub const MAX_CURSOR_BYTES: usize = 4_096;
pub const MAX_IDENTIFIER_BYTES: usize = 512;
pub const MAX_PATH_BYTES: usize = 16_384;
pub const MAX_SEARCH_BYTES: usize = 512;

/// Proposed API routes. The API owns authorization and path-parameter decoding;
/// this crate owns the camel-cased response contracts and bounded queries.
pub mod api_routes {
    pub const HIVE: &str =
        "/cases/{case_id}/data-sources/{data_source_id}/registry-hives/{file_id}";
    pub const SUBKEYS: &str =
        "/cases/{case_id}/data-sources/{data_source_id}/registry-hives/{file_id}/keys";
    pub const VALUES: &str =
        "/cases/{case_id}/data-sources/{data_source_id}/registry-hives/{file_id}/values";
    pub const SEARCH: &str =
        "/cases/{case_id}/data-sources/{data_source_id}/registry-hives/{file_id}/search";
}

/// JSON-safe unsigned integer. Registry offsets, lengths, counts, sequence
/// numbers, and numeric values serialize as decimal strings.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DecimalU64(pub u64);

impl fmt::Display for DecimalU64 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl Serialize for DecimalU64 {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for DecimalU64 {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = DecimalU64;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an unsigned integer or decimal string")
            }

            fn visit_u64<E>(self, value: u64) -> std::result::Result<Self::Value, E> {
                Ok(DecimalU64(value))
            }

            fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E>
            where
                E: de::Error,
            {
                u64::from_str(value)
                    .map(DecimalU64)
                    .map_err(|_| E::custom("invalid unsigned decimal integer"))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DecimalI64(pub i64);

impl Serialize for DecimalI64 {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for DecimalI64 {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value
            .parse()
            .map(DecimalI64)
            .map_err(|_| de::Error::custom("invalid signed decimal integer"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HiveLocator {
    pub case_id: String,
    pub data_source_id: String,
    pub file_id: String,
}

impl HiveLocator {
    pub fn new(
        case_id: impl Into<String>,
        data_source_id: impl Into<String>,
        file_id: impl Into<String>,
    ) -> Self {
        Self {
            case_id: case_id.into(),
            data_source_id: data_source_id.into(),
            file_id: file_id.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceAllocation {
    Allocated,
    Derived,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceIdentity {
    pub locator: HiveLocator,
    pub object_id: Option<String>,
    pub allocation: EvidenceAllocation,
    pub display_name: String,
    pub source_path: String,
    pub byte_length: DecimalU64,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HiveKind {
    System,
    Software,
    Sam,
    Security,
    NtUser,
    UsrClass,
    Components,
    Bcd,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecoveryState {
    NotRequired,
    AttemptedWithTransactionLogs,
    RequiredButLogsUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryTimestamp {
    /// Unsigned Windows FILETIME as a lossless decimal string.
    pub raw_filetime: DecimalU64,
    /// RFC 3339 UTC, absent for zero/out-of-range FILETIMEs.
    pub utc: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionLogSummary {
    pub display_name: String,
    pub source_path: String,
    pub byte_length: DecimalU64,
    pub sha256: Option<String>,
    /// Supplying a log is not represented as proof that every log entry applied.
    pub supplied_to_parser: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HiveMetadata {
    pub schema_version: String,
    pub identity: EvidenceIdentity,
    pub hive_kind: HiveKind,
    pub internal_filename: Option<String>,
    pub primary_sequence_number: DecimalU64,
    pub secondary_sequence_number: DecimalU64,
    pub dirty: bool,
    pub checksum_valid: bool,
    pub root_cell_offset: DecimalU64,
    pub hive_bins_data_size: DecimalU64,
    pub last_written: RegistryTimestamp,
    pub recovery_state: RecoveryState,
    pub transaction_logs: Vec<TransactionLogSummary>,
    pub deleted_recovery_enabled: bool,
    pub snapshot_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ByteRange {
    pub offset: DecimalU64,
    pub length: DecimalU64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryProvenance {
    pub evidence: EvidenceIdentity,
    pub hive_kind: HiveKind,
    pub key_path: String,
    pub value_name: Option<String>,
    pub key_cell: ByteRange,
    pub value_cell: Option<ByteRange>,
    #[serde(default)]
    pub data_ranges: Vec<ByteRange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryKeySummary {
    pub name: String,
    pub path: String,
    pub depth: u16,
    pub subkey_count: DecimalU64,
    pub value_count: DecimalU64,
    pub last_written: RegistryTimestamp,
    pub cell: ByteRange,
    pub values_restricted: bool,
    pub provenance: RegistryProvenance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RegistryValueKind {
    None,
    String,
    ExpandString,
    MultiString,
    Dword,
    DwordBigEndian,
    Qword,
    Binary,
    Link,
    ResourceList,
    FullResourceDescriptor,
    ResourceRequirementsList,
    Filetime,
    Composite,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundedText {
    pub text: String,
    pub byte_length: DecimalU64,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum RegistryValueData {
    Unset,
    String {
        value: BoundedText,
    },
    /// The raw expression is returned; environment variables are never expanded.
    ExpandString {
        value: BoundedText,
        expanded: bool,
    },
    MultiString {
        values: Vec<BoundedText>,
        original_count: DecimalU64,
        truncated: bool,
    },
    Integer {
        unsigned_decimal: String,
        signed_decimal: Option<String>,
        hexadecimal: String,
        bits: u8,
        big_endian: bool,
    },
    Binary {
        byte_length: DecimalU64,
        preview_hex: Option<String>,
        preview_length: DecimalU64,
        truncated: bool,
    },
    Restricted {
        byte_length: DecimalU64,
        reason: String,
    },
    DecodeError {
        byte_length: DecimalU64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryValue {
    pub name: String,
    pub display_name: String,
    pub registry_type: String,
    pub value_kind: RegistryValueKind,
    pub data: RegistryValueData,
    pub cell: ByteRange,
    pub provenance: RegistryProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OpaqueCursor(String);

impl OpaqueCursor {
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub(crate) fn from_validated(value: String) -> Self {
        Self(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CursorPage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<OpaqueCursor>,
    pub previous_cursor: Option<OpaqueCursor>,
    pub total: DecimalU64,
    pub as_of: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HiveOpenResponse {
    pub metadata: HiveMetadata,
    pub root: RegistryKeySummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageQuery {
    pub cursor: Option<OpaqueCursor>,
    pub limit: u16,
}

impl Default for PageQuery {
    fn default() -> Self {
        Self {
            cursor: None,
            limit: DEFAULT_PAGE_LIMIT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPageRequest {
    pub locator: HiveLocator,
    /// Empty means the hive root.
    pub parent_path: String,
    #[serde(flatten)]
    pub page: PageQuery,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValuePageRequest {
    pub locator: HiveLocator,
    /// Empty means the hive root.
    pub key_path: String,
    #[serde(flatten)]
    pub page: PageQuery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SearchScope {
    Keys,
    ValueNames,
    SafeText,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchRequest {
    pub locator: HiveLocator,
    pub query: String,
    pub scope: SearchScope,
    #[serde(flatten)]
    pub page: PageQuery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SearchHitKind {
    Key,
    ValueName,
    ValueData,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrySearchHit {
    pub kind: SearchHitKind,
    pub key: RegistryKeySummary,
    pub value: Option<RegistryValue>,
    /// Always bounded and derived only from non-restricted display text.
    pub matched_text: BoundedText,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryLimits {
    pub max_hive_bytes: DecimalU64,
    pub max_transaction_log_bytes: DecimalU64,
    pub max_keys: DecimalU64,
    pub max_depth: u16,
    pub max_values: DecimalU64,
    pub max_values_per_key: DecimalU64,
    pub max_text_bytes: DecimalU64,
    pub max_multi_string_items: DecimalU64,
    pub max_binary_preview_bytes: DecimalU64,
    pub max_search_results: DecimalU64,
    pub max_output_bytes: DecimalU64,
}

impl Default for RegistryLimits {
    fn default() -> Self {
        Self {
            max_hive_bytes: DecimalU64(512 * 1024 * 1024),
            max_transaction_log_bytes: DecimalU64(256 * 1024 * 1024),
            max_keys: DecimalU64(1_000_000),
            max_depth: 256,
            max_values: DecimalU64(4_000_000),
            max_values_per_key: DecimalU64(100_000),
            max_text_bytes: DecimalU64(256 * 1024),
            max_multi_string_items: DecimalU64(4_096),
            max_binary_preview_bytes: DecimalU64(256),
            max_search_results: DecimalU64(10_000),
            max_output_bytes: DecimalU64(4 * 1024 * 1024),
        }
    }
}
