//! Watermark-consistent, storage-neutral Data Source Summary contracts.
//!
//! A UI request must resolve from one materialized snapshot. [`read_snapshot`]
//! first reads one current watermark, honors an opaque conditional token, and
//! then asks the store for a snapshot pinned to that watermark. This avoids an
//! N+1 query per dashboard section and prevents counts from different ingest
//! commits being presented as one state.

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::{fmt, str::FromStr};
use thiserror::Error;

pub const DEFAULT_FACET_LIMIT: u16 = 12;
pub const MIN_FACET_LIMIT: u16 = 4;
pub const MAX_FACET_LIMIT: u16 = 64;
pub const MAX_TOKEN_BYTES: usize = 2_048;
pub const MAX_REASON_BYTES: usize = 2_048;
pub const MAX_INCOMPLETE_REASONS: usize = 32;

/// A JSON-safe unsigned 64-bit value. It serializes as a decimal string so web
/// clients cannot silently lose precision.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DecimalCount(pub u64);

impl fmt::Display for DecimalCount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl Serialize for DecimalCount {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for DecimalCount {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = DecimalCount;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an unsigned 64-bit integer or decimal string")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(DecimalCount(value))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                u64::from_str(value)
                    .map(DecimalCount)
                    .map_err(|_| E::custom("invalid unsigned decimal count"))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotWatermark {
    pub token: String,
    pub sequence: DecimalCount,
    pub generated_at: String,
    pub source_updated_at: String,
    pub complete: bool,
    pub incomplete_reasons: Vec<String>,
}

impl SnapshotWatermark {
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_required("watermark.token", &self.token, MAX_TOKEN_BYTES)?;
        validate_required("watermark.generatedAt", &self.generated_at, 128)?;
        validate_required("watermark.sourceUpdatedAt", &self.source_updated_at, 128)?;
        if self.incomplete_reasons.len() > MAX_INCOMPLETE_REASONS {
            return Err(ValidationError::TooManyItems("watermark.incompleteReasons"));
        }
        for reason in &self.incomplete_reasons {
            validate_required("watermark.incompleteReasons", reason, MAX_REASON_BYTES)?;
        }
        if self.complete && !self.incomplete_reasons.is_empty() {
            return Err(ValidationError::Inconsistent(
                "a complete watermark cannot have incomplete reasons",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundedFacet<T> {
    pub items: Vec<T>,
    pub total_items: DecimalCount,
    pub other_count: DecimalCount,
    pub limit: u16,
    pub truncated: bool,
}

impl<T> BoundedFacet<T> {
    pub fn validate_shape(&self, field: &'static str) -> Result<(), ValidationError> {
        if !(MIN_FACET_LIMIT..=MAX_FACET_LIMIT).contains(&self.limit) {
            return Err(ValidationError::FacetLimit {
                field,
                value: self.limit,
            });
        }
        if self.items.len() > usize::from(self.limit) {
            return Err(ValidationError::TooManyItems(field));
        }
        if self.total_items.0 < self.items.len() as u64 {
            return Err(ValidationError::Inconsistent(
                "facet totalItems is smaller than its returned item count",
            ));
        }
        if !self.truncated && self.total_items.0 > self.items.len() as u64 {
            return Err(ValidationError::Inconsistent(
                "an untruncated facet omitted distinct values",
            ));
        }
        if !self.truncated && self.other_count.0 != 0 {
            return Err(ValidationError::Inconsistent(
                "an untruncated facet cannot contain grouped observations",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceState {
    Queued,
    Ingesting,
    Ready,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceKind {
    Directory,
    DiskImage,
    PhysicalDrive,
    MemoryImage,
    LogicalFiles,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceIdentity {
    pub id: String,
    pub case_id: String,
    pub name: String,
    pub display_path: String,
    pub kind: SourceKind,
    pub state: SourceState,
    pub acquisition_tool: Option<String>,
    pub acquired_at: Option<String>,
    pub added_at: String,
    pub examiner: Option<String>,
    pub host_name: Option<String>,
    pub time_zone: Option<String>,
}

impl SourceIdentity {
    fn validate(&self) -> Result<(), ValidationError> {
        validate_required("identity.id", &self.id, 512)?;
        validate_required("identity.caseId", &self.case_id, 512)?;
        validate_required("identity.name", &self.name, 4_096)?;
        validate_required("identity.displayPath", &self.display_path, 16_384)?;
        validate_required("identity.addedAt", &self.added_at, 128)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceGeometry {
    pub size_bytes: Option<DecimalCount>,
    pub sector_size_bytes: Option<DecimalCount>,
    pub sector_count: Option<DecimalCount>,
    pub image_type: Option<String>,
    pub device_model: Option<String>,
    pub device_serial: Option<String>,
    pub partition_table: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HashState {
    Match,
    Mismatch,
    Computed,
    MissingExpected,
    Pending,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HashScope {
    LogicalStream,
    ContainerBytes,
    SourceTree,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceHash {
    pub algorithm: HashAlgorithm,
    pub expected: Option<String>,
    pub computed: Option<String>,
    pub state: HashState,
    pub scope: HashScope,
    pub verified_at: Option<String>,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AllocationState {
    Allocated,
    Deleted,
    Unallocated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NavigationTarget {
    pub kind: String,
    pub data_source_id: String,
    pub object_id: Option<String>,
    #[serde(default)]
    pub filter: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeSummary {
    pub id: String,
    pub label: String,
    pub description: Option<String>,
    pub offset_bytes: DecimalCount,
    pub length_bytes: DecimalCount,
    pub partition_type: Option<String>,
    pub allocation: AllocationState,
    pub navigation: Option<NavigationTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileSystemSummary {
    pub id: String,
    pub volume_id: Option<String>,
    pub fs_type: String,
    pub label: Option<String>,
    pub mount_point: Option<String>,
    pub block_size_bytes: Option<DecimalCount>,
    pub size_bytes: Option<DecimalCount>,
    pub file_count: DecimalCount,
    pub deleted_file_count: DecimalCount,
    pub navigation: Option<NavigationTarget>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileCounts {
    pub files: DecimalCount,
    pub directories: DecimalCount,
    pub allocated: DecimalCount,
    pub deleted: DecimalCount,
    pub unallocated: DecimalCount,
    pub slack: DecimalCount,
    pub artifacts: DecimalCount,
    pub derived_files: DecimalCount,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileTypeBucket {
    pub mime_type: String,
    pub label: String,
    pub count: DecimalCount,
    pub size_bytes: Option<DecimalCount>,
    pub navigation: Option<NavigationTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OsFamily {
    Windows,
    Macos,
    Linux,
    Android,
    Ios,
    Other,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Confidence {
    Certain,
    Likely,
    Inferred,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperatingSystemSummary {
    pub id: String,
    pub family: OsFamily,
    pub product_name: String,
    pub version: Option<String>,
    pub architecture: Option<String>,
    pub install_id: Option<String>,
    pub host_name: Option<String>,
    pub confidence: Confidence,
    pub evidence_count: DecimalCount,
    pub navigation: Option<NavigationTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountBucket {
    pub id: String,
    pub display_name: String,
    pub identifier: Option<String>,
    pub occurrence_count: DecimalCount,
    pub navigation: Option<NavigationTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSummary {
    pub total: DecimalCount,
    pub users: DecimalCount,
    pub groups: DecimalCount,
    pub service_accounts: DecimalCount,
    pub disabled: DecimalCount,
    pub top_accounts: BoundedFacet<AccountBucket>,
    pub navigation: Option<NavigationTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentActivityBucket {
    pub id: String,
    pub label: String,
    pub artifact_type: String,
    pub count: DecimalCount,
    pub latest_at: Option<String>,
    pub navigation: Option<NavigationTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserCategoryBucket {
    pub key: String,
    pub label: String,
    pub artifact_count: DecimalCount,
    pub evidence_count: DecimalCount,
    pub navigation: Option<NavigationTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserFamilySummary {
    pub family: String,
    pub display_name: String,
    pub profile_count: DecimalCount,
    pub artifact_count: DecimalCount,
    pub evidence_count: DecimalCount,
    pub categories: BoundedFacet<BrowserCategoryBucket>,
    pub navigation: Option<NavigationTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModuleState {
    Queued,
    Running,
    Complete,
    Skipped,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngestModuleSummary {
    pub id: String,
    pub name: String,
    pub version: Option<String>,
    pub state: ModuleState,
    pub phase: Option<String>,
    pub processed: DecimalCount,
    pub total: Option<DecimalCount>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub warning_count: DecimalCount,
    pub error: Option<String>,
    pub navigation: Option<NavigationTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TimelinePrecision {
    Exact,
    Mixed,
    DateOnly,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineSummary {
    pub earliest: Option<String>,
    pub latest: Option<String>,
    pub event_count: DecimalCount,
    pub undated_count: DecimalCount,
    pub precision: TimelinePrecision,
    pub navigation: Option<NavigationTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NotableSeverity {
    Critical,
    High,
    Medium,
    Low,
    Informational,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotableResultSummary {
    pub id: String,
    pub title: String,
    pub reason: String,
    pub severity: NotableSeverity,
    pub result_type: String,
    pub count: DecimalCount,
    pub observed_at: Option<String>,
    pub navigation: Option<NavigationTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataSourceSummarySnapshot {
    pub schema_version: String,
    pub watermark: SnapshotWatermark,
    pub identity: SourceIdentity,
    pub geometry: SourceGeometry,
    pub hashes: Vec<SourceHash>,
    pub counts: FileCounts,
    pub volumes: BoundedFacet<VolumeSummary>,
    pub file_systems: BoundedFacet<FileSystemSummary>,
    pub file_types: BoundedFacet<FileTypeBucket>,
    pub operating_systems: BoundedFacet<OperatingSystemSummary>,
    pub accounts: AccountSummary,
    pub recent_activity: BoundedFacet<RecentActivityBucket>,
    pub browsers: BoundedFacet<BrowserFamilySummary>,
    pub ingest_modules: BoundedFacet<IngestModuleSummary>,
    pub timeline: TimelineSummary,
    pub notable_results: BoundedFacet<NotableResultSummary>,
}

impl DataSourceSummarySnapshot {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.schema_version != "1" {
            return Err(ValidationError::UnsupportedSchema(
                self.schema_version.clone(),
            ));
        }
        self.watermark.validate()?;
        self.identity.validate()?;
        self.volumes.validate_shape("volumes")?;
        self.file_systems.validate_shape("fileSystems")?;
        self.file_types.validate_shape("fileTypes")?;
        self.operating_systems.validate_shape("operatingSystems")?;
        self.accounts
            .top_accounts
            .validate_shape("accounts.topAccounts")?;
        self.recent_activity.validate_shape("recentActivity")?;
        self.browsers.validate_shape("browsers")?;
        self.ingest_modules.validate_shape("ingestModules")?;
        self.notable_results.validate_shape("notableResults")?;
        for browser in &self.browsers.items {
            browser.categories.validate_shape("browsers.categories")?;
        }
        if self.hashes.iter().any(|hash| {
            hash.warning
                .as_ref()
                .is_some_and(|value| value.len() > MAX_REASON_BYTES)
        }) {
            return Err(ValidationError::TooLong("hashes.warning"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRequest {
    pub data_source_id: String,
    pub if_none_match: Option<String>,
    pub facet_limit: u16,
}

impl SnapshotRequest {
    pub fn normalized(mut self) -> Result<Self, ValidationError> {
        validate_required("dataSourceId", &self.data_source_id, 512)?;
        if let Some(token) = &self.if_none_match {
            validate_required("ifNoneMatch", token, MAX_TOKEN_BYTES)?;
        }
        self.facet_limit = self.facet_limit.clamp(MIN_FACET_LIMIT, MAX_FACET_LIMIT);
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotResponse {
    Snapshot(Box<DataSourceSummarySnapshot>),
    NotModified(SnapshotWatermark),
}

/// Store seam for a materialized read model. `load_snapshot` must pin every
/// section to the supplied watermark and apply the facet limit in storage.
pub trait MaterializedSummaryStore {
    type Error;

    fn current_watermark(
        &self,
        data_source_id: &str,
    ) -> Result<Option<SnapshotWatermark>, Self::Error>;

    fn load_snapshot(
        &self,
        data_source_id: &str,
        watermark: &SnapshotWatermark,
        facet_limit: u16,
    ) -> Result<Option<DataSourceSummarySnapshot>, Self::Error>;
}

#[derive(Debug, Error)]
pub enum ReadError<E> {
    #[error(transparent)]
    InvalidRequest(#[from] ValidationError),
    #[error("summary store failed")]
    Store(E),
    #[error("data source summary does not exist")]
    NotFound,
    #[error("materialized snapshot watermark did not match the pinned request")]
    WatermarkChanged,
}

/// Executes a maximum of two store calls and never assembles the dashboard by
/// querying each section independently.
pub fn read_snapshot<S>(
    store: &S,
    request: SnapshotRequest,
) -> Result<SnapshotResponse, ReadError<S::Error>>
where
    S: MaterializedSummaryStore,
{
    let request = request.normalized()?;
    let watermark = store
        .current_watermark(&request.data_source_id)
        .map_err(ReadError::Store)?
        .ok_or(ReadError::NotFound)?;
    watermark.validate()?;
    if request.if_none_match.as_deref() == Some(watermark.token.as_str()) {
        return Ok(SnapshotResponse::NotModified(watermark));
    }
    let snapshot = store
        .load_snapshot(&request.data_source_id, &watermark, request.facet_limit)
        .map_err(ReadError::Store)?
        .ok_or(ReadError::NotFound)?;
    snapshot.validate()?;
    if snapshot.identity.id != request.data_source_id || snapshot.watermark != watermark {
        return Err(ReadError::WatermarkChanged);
    }
    Ok(SnapshotResponse::Snapshot(Box::new(snapshot)))
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    #[error("{0} is empty or contains invalid control characters")]
    InvalidField(&'static str),
    #[error("{0} is too long")]
    TooLong(&'static str),
    #[error("{field} facet limit {value} is outside the supported range")]
    FacetLimit { field: &'static str, value: u16 },
    #[error("{0} exceeds its bounded item count")]
    TooManyItems(&'static str),
    #[error("inconsistent summary: {0}")]
    Inconsistent(&'static str),
    #[error("unsupported summary schema {0}")]
    UnsupportedSchema(String),
}

fn validate_required(
    field: &'static str,
    value: &str,
    max_bytes: usize,
) -> Result<(), ValidationError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(ValidationError::InvalidField(field));
    }
    if value.len() > max_bytes {
        return Err(ValidationError::TooLong(field));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, convert::Infallible};

    fn facet<T>(items: Vec<T>) -> BoundedFacet<T> {
        BoundedFacet {
            total_items: DecimalCount(items.len() as u64),
            other_count: DecimalCount(0),
            limit: DEFAULT_FACET_LIMIT,
            truncated: false,
            items,
        }
    }

    fn snapshot() -> DataSourceSummarySnapshot {
        DataSourceSummarySnapshot {
            schema_version: "1".into(),
            watermark: SnapshotWatermark {
                token: "summary:source-1:42".into(),
                sequence: DecimalCount(42),
                generated_at: "2026-12-10T00:00:00Z".into(),
                source_updated_at: "2026-12-10T00:00:00Z".into(),
                complete: true,
                incomplete_reasons: vec![],
            },
            identity: SourceIdentity {
                id: "source-1".into(),
                case_id: "case-1".into(),
                name: "Disk image".into(),
                display_path: "/evidence/disk.E01".into(),
                kind: SourceKind::DiskImage,
                state: SourceState::Ready,
                acquisition_tool: None,
                acquired_at: None,
                added_at: "2026-12-10T00:00:00Z".into(),
                examiner: None,
                host_name: None,
                time_zone: None,
            },
            geometry: SourceGeometry {
                size_bytes: Some(DecimalCount(1_000)),
                sector_size_bytes: Some(DecimalCount(512)),
                sector_count: None,
                image_type: Some("EWF".into()),
                device_model: None,
                device_serial: None,
                partition_table: None,
            },
            hashes: vec![],
            counts: FileCounts::default(),
            volumes: facet(vec![]),
            file_systems: facet(vec![]),
            file_types: facet(vec![]),
            operating_systems: facet(vec![]),
            accounts: AccountSummary {
                total: DecimalCount(0),
                users: DecimalCount(0),
                groups: DecimalCount(0),
                service_accounts: DecimalCount(0),
                disabled: DecimalCount(0),
                top_accounts: facet(vec![]),
                navigation: None,
            },
            recent_activity: facet(vec![]),
            browsers: facet(vec![]),
            ingest_modules: facet(vec![]),
            timeline: TimelineSummary {
                earliest: None,
                latest: None,
                event_count: DecimalCount(0),
                undated_count: DecimalCount(0),
                precision: TimelinePrecision::Unknown,
                navigation: None,
            },
            notable_results: facet(vec![]),
        }
    }

    struct Store {
        snapshot: DataSourceSummarySnapshot,
        watermark_calls: Cell<usize>,
        snapshot_calls: Cell<usize>,
    }

    impl MaterializedSummaryStore for Store {
        type Error = Infallible;
        fn current_watermark(&self, _: &str) -> Result<Option<SnapshotWatermark>, Self::Error> {
            self.watermark_calls.set(self.watermark_calls.get() + 1);
            Ok(Some(self.snapshot.watermark.clone()))
        }
        fn load_snapshot(
            &self,
            _: &str,
            _: &SnapshotWatermark,
            _: u16,
        ) -> Result<Option<DataSourceSummarySnapshot>, Self::Error> {
            self.snapshot_calls.set(self.snapshot_calls.get() + 1);
            Ok(Some(self.snapshot.clone()))
        }
    }

    #[test]
    fn decimal_counts_round_trip_as_strings() {
        let encoded = serde_json::to_string(&DecimalCount(u64::MAX)).unwrap();
        assert_eq!(encoded, format!("\"{}\"", u64::MAX));
        assert_eq!(
            serde_json::from_str::<DecimalCount>(&encoded).unwrap(),
            DecimalCount(u64::MAX)
        );
        assert_eq!(
            serde_json::from_str::<DecimalCount>("42").unwrap(),
            DecimalCount(42)
        );
    }

    #[test]
    fn conditional_read_uses_only_the_watermark_call() {
        let store = Store {
            snapshot: snapshot(),
            watermark_calls: Cell::new(0),
            snapshot_calls: Cell::new(0),
        };
        let response = read_snapshot(
            &store,
            SnapshotRequest {
                data_source_id: "source-1".into(),
                if_none_match: Some("summary:source-1:42".into()),
                facet_limit: 400,
            },
        )
        .unwrap();
        assert!(matches!(response, SnapshotResponse::NotModified(_)));
        assert_eq!(store.watermark_calls.get(), 1);
        assert_eq!(store.snapshot_calls.get(), 0);
    }

    #[test]
    fn full_read_is_pinned_and_bounded() {
        let store = Store {
            snapshot: snapshot(),
            watermark_calls: Cell::new(0),
            snapshot_calls: Cell::new(0),
        };
        let response = read_snapshot(
            &store,
            SnapshotRequest {
                data_source_id: "source-1".into(),
                if_none_match: None,
                facet_limit: 400,
            },
        )
        .unwrap();
        assert!(matches!(response, SnapshotResponse::Snapshot(_)));
        assert_eq!(store.watermark_calls.get(), 1);
        assert_eq!(store.snapshot_calls.get(), 1);
    }

    #[test]
    fn facets_reject_unbounded_or_inconsistent_results() {
        let mut value = snapshot();
        value.file_types.limit = 4;
        value.file_types.items = (0..5)
            .map(|index| FileTypeBucket {
                mime_type: format!("type/{index}"),
                label: format!("Type {index}"),
                count: DecimalCount(1),
                size_bytes: None,
                navigation: None,
            })
            .collect();
        value.file_types.total_items = DecimalCount(5);
        assert!(matches!(
            value.validate(),
            Err(ValidationError::TooManyItems("fileTypes"))
        ));

        value.file_types.items.truncate(4);
        value.file_types.truncated = false;
        assert!(matches!(
            value.validate(),
            Err(ValidationError::Inconsistent(_))
        ));
    }

    #[test]
    fn complete_watermark_cannot_claim_incomplete_reasons() {
        let mut value = snapshot();
        value
            .watermark
            .incomplete_reasons
            .push("still running".into());
        assert!(matches!(
            value.validate(),
            Err(ValidationError::Inconsistent(_))
        ));
    }

    #[test]
    fn stale_store_snapshot_is_rejected() {
        struct Stale(Store);
        impl MaterializedSummaryStore for Stale {
            type Error = Infallible;
            fn current_watermark(
                &self,
                id: &str,
            ) -> Result<Option<SnapshotWatermark>, Self::Error> {
                self.0.current_watermark(id)
            }
            fn load_snapshot(
                &self,
                id: &str,
                watermark: &SnapshotWatermark,
                limit: u16,
            ) -> Result<Option<DataSourceSummarySnapshot>, Self::Error> {
                let mut snapshot = self.0.load_snapshot(id, watermark, limit)?.unwrap();
                snapshot.watermark.token = "summary:source-1:41".into();
                Ok(Some(snapshot))
            }
        }
        let store = Stale(Store {
            snapshot: snapshot(),
            watermark_calls: Cell::new(0),
            snapshot_calls: Cell::new(0),
        });
        assert!(matches!(
            read_snapshot(
                &store,
                SnapshotRequest {
                    data_source_id: "source-1".into(),
                    if_none_match: None,
                    facet_limit: 12
                }
            ),
            Err(ReadError::WatermarkChanged)
        ));
    }
}
