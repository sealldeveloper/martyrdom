//! Storage-neutral contracts for a watermark-consistent forensic timeline.
//!
//! Bucket aggregation and event paging are separate calls, but both are pinned
//! to one opaque case watermark. Stores aggregate buckets server-side and page
//! timestamp clusters with a stable cursor; clients never receive a complete
//! event collection merely to draw a chart.

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::{collections::HashSet, fmt, str::FromStr};
use thiserror::Error;

pub const DEFAULT_BUCKET_LIMIT: u16 = 120;
pub const MAX_BUCKET_LIMIT: u16 = 400;
pub const DEFAULT_PAGE_LIMIT: u16 = 100;
pub const MAX_PAGE_LIMIT: u16 = 250;
pub const DEFAULT_FACET_LIMIT: u16 = 24;
pub const MAX_FACET_LIMIT: u16 = 64;
pub const MAX_FILTER_VALUES: usize = 128;
pub const MAX_QUERY_BYTES: usize = 512;
pub const MAX_TOKEN_BYTES: usize = 2_048;
pub const MAX_CURSOR_BYTES: usize = 4_096;
pub const MAX_EVENT_ATTRIBUTES: usize = 128;
pub const MAX_CLUSTER_EVENTS: usize = 64;

/// JSON-safe unsigned count serialized as a decimal string.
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
        impl de::Visitor<'_> for Visitor {
            type Value = DecimalCount;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an unsigned integer or decimal string")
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Interval {
    Year,
    Quarter,
    Month,
    Week,
    Day,
    SixHour,
    Hour,
    FifteenMinute,
    Minute,
}

impl Interval {
    /// Approximation is used only for zoom selection. Stores own exact calendar
    /// boundaries in UTC when producing buckets.
    pub fn approximate_millis(self) -> u64 {
        match self {
            Self::Year => 31_556_952_000,
            Self::Quarter => 7_889_238_000,
            Self::Month => 2_629_746_000,
            Self::Week => 604_800_000,
            Self::Day => 86_400_000,
            Self::SixHour => 21_600_000,
            Self::Hour => 3_600_000,
            Self::FifteenMinute => 900_000,
            Self::Minute => 60_000,
        }
    }
}

/// Selects the finest interval whose approximate bucket count fits the cap.
pub fn choose_interval(duration_millis: u64, maximum_buckets: u16) -> Interval {
    let cap = maximum_buckets.clamp(1, MAX_BUCKET_LIMIT) as u64;
    [
        Interval::Minute,
        Interval::FifteenMinute,
        Interval::Hour,
        Interval::SixHour,
        Interval::Day,
        Interval::Week,
        Interval::Month,
        Interval::Quarter,
        Interval::Year,
    ]
    .into_iter()
    .find(|interval| duration_millis.div_ceil(interval.approximate_millis()) <= cap)
    .unwrap_or(Interval::Year)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeRange {
    pub start: String,
    pub end: String,
}

impl TimeRange {
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_utc_instant("range.start", &self.start)?;
        validate_utc_instant("range.end", &self.end)?;
        if self.start >= self.end {
            return Err(ValidationError::InvalidRange);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Precision {
    Second,
    Minute,
    Hour,
    Day,
    Month,
    Year,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventTimestamp {
    pub instant: String,
    pub raw: Option<String>,
    pub source_timezone: Option<String>,
    pub source_field: String,
    pub precision: Precision,
    pub inferred: bool,
}

impl EventTimestamp {
    fn validate(&self) -> Result<(), ValidationError> {
        validate_utc_instant("event.timestamp.instant", &self.instant)?;
        validate_required("event.timestamp.sourceField", &self.source_field, 1_024)?;
        validate_optional("event.timestamp.raw", self.raw.as_deref(), 4_096)?;
        validate_optional(
            "event.timestamp.sourceTimezone",
            self.source_timezone.as_deref(),
            256,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CategoryTone {
    File,
    Web,
    Communication,
    System,
    Location,
    Analysis,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Category {
    pub id: String,
    pub label: String,
    pub tone: CategoryTone,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Allocation {
    Allocated,
    Deleted,
    Unallocated,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileTimeField {
    Created,
    Modified,
    Accessed,
    MetadataChanged,
    Deleted,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Provenance {
    Filesystem {
        object_id: String,
        data_source_id: String,
        data_source_name: String,
        path: String,
        allocation: Allocation,
        timestamp_field: FileTimeField,
        parser: String,
        parser_version: Option<String>,
        run_id: Option<String>,
    },
    Artifact {
        artifact_id: String,
        artifact_type: String,
        object_id: Option<String>,
        data_source_id: String,
        data_source_name: String,
        evidence_path: String,
        source_table: Option<String>,
        source_row: Option<String>,
        json_pointer: Option<String>,
        parser: String,
        parser_version: Option<String>,
        run_id: Option<String>,
    },
}

impl Provenance {
    pub fn data_source_id(&self) -> &str {
        match self {
            Self::Filesystem { data_source_id, .. } | Self::Artifact { data_source_id, .. } => {
                data_source_id
            }
        }
    }
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Filesystem {
                object_id,
                data_source_id,
                data_source_name,
                path,
                parser,
                parser_version,
                run_id,
                ..
            } => {
                validate_required("event.provenance.objectId", object_id, 512)?;
                validate_required("event.provenance.dataSourceId", data_source_id, 512)?;
                validate_required("event.provenance.dataSourceName", data_source_name, 4_096)?;
                validate_required("event.provenance.path", path, 16_384)?;
                validate_required("event.provenance.parser", parser, 1_024)?;
                validate_optional(
                    "event.provenance.parserVersion",
                    parser_version.as_deref(),
                    256,
                )?;
                validate_optional("event.provenance.runId", run_id.as_deref(), 512)
            }
            Self::Artifact {
                artifact_id,
                artifact_type,
                data_source_id,
                data_source_name,
                evidence_path,
                source_table,
                source_row,
                json_pointer,
                parser,
                parser_version,
                run_id,
                ..
            } => {
                validate_required("event.provenance.artifactId", artifact_id, 512)?;
                validate_required("event.provenance.artifactType", artifact_type, 1_024)?;
                validate_required("event.provenance.dataSourceId", data_source_id, 512)?;
                validate_required("event.provenance.dataSourceName", data_source_name, 4_096)?;
                validate_required("event.provenance.evidencePath", evidence_path, 16_384)?;
                validate_optional(
                    "event.provenance.sourceTable",
                    source_table.as_deref(),
                    1_024,
                )?;
                validate_optional("event.provenance.sourceRow", source_row.as_deref(), 1_024)?;
                validate_optional(
                    "event.provenance.jsonPointer",
                    json_pointer.as_deref(),
                    8_192,
                )?;
                validate_required("event.provenance.parser", parser, 1_024)?;
                validate_optional(
                    "event.provenance.parserVersion",
                    parser_version.as_deref(),
                    256,
                )?;
                validate_optional("event.provenance.runId", run_id.as_deref(), 512)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AttributeValue {
    String(String),
    Number(f64),
    Boolean(bool),
    Null,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub id: String,
    pub category_id: String,
    pub title: String,
    pub description: Option<String>,
    pub timestamp: EventTimestamp,
    pub provenance: Provenance,
    pub attributes: Vec<(String, AttributeValue)>,
    pub notable: bool,
    pub sensitivity: String,
}

impl Event {
    fn validate(&self) -> Result<(), ValidationError> {
        validate_required("event.id", &self.id, 512)?;
        validate_required("event.categoryId", &self.category_id, 512)?;
        validate_required("event.title", &self.title, 8_192)?;
        validate_optional("event.description", self.description.as_deref(), 32_768)?;
        validate_required("event.sensitivity", &self.sensitivity, 128)?;
        self.timestamp.validate()?;
        self.provenance.validate()?;
        if self.attributes.len() > MAX_EVENT_ATTRIBUTES {
            return Err(ValidationError::TooManyItems("event.attributes"));
        }
        let mut keys = HashSet::new();
        for (key, _) in &self.attributes {
            validate_required("event.attributes.key", key, 1_024)?;
            if !keys.insert(key) {
                return Err(ValidationError::DuplicateValue("event.attributes.key"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventCluster {
    pub id: String,
    pub instant: String,
    pub events: Vec<Event>,
    pub total_events: DecimalCount,
    pub truncated: bool,
}

impl EventCluster {
    fn validate(&self) -> Result<(), ValidationError> {
        validate_required("cluster.id", &self.id, 1_024)?;
        validate_utc_instant("cluster.instant", &self.instant)?;
        if self.events.len() > MAX_CLUSTER_EVENTS || self.events.len() as u64 > self.total_events.0
        {
            return Err(ValidationError::TooManyItems("cluster.events"));
        }
        if !self.truncated && self.events.len() as u64 != self.total_events.0 {
            return Err(ValidationError::Inconsistent(
                "untruncated cluster omitted events",
            ));
        }
        for event in &self.events {
            event.validate()?;
            if event.timestamp.instant != self.instant {
                return Err(ValidationError::Inconsistent(
                    "cluster contains an event with a different instant",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Watermark {
    pub token: String,
    pub sequence: DecimalCount,
    pub generated_at: String,
    pub complete: bool,
    pub incomplete_reasons: Vec<String>,
}

impl Watermark {
    fn validate(&self) -> Result<(), ValidationError> {
        validate_required("watermark.token", &self.token, MAX_TOKEN_BYTES)?;
        validate_utc_instant("watermark.generatedAt", &self.generated_at)?;
        if self.incomplete_reasons.len() > 32 {
            return Err(ValidationError::TooManyItems("watermark.incompleteReasons"));
        }
        if self.complete && !self.incomplete_reasons.is_empty() {
            return Err(ValidationError::Inconsistent(
                "complete watermark has incomplete reasons",
            ));
        }
        for reason in &self.incomplete_reasons {
            validate_required("watermark.incompleteReasons", reason, 2_048)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    pub category_ids: Vec<String>,
    pub source_ids: Vec<String>,
    pub notable_only: bool,
    pub query: String,
}

impl Filter {
    pub fn normalized(mut self) -> Result<Self, ValidationError> {
        self.query = self.query.trim().chars().take(MAX_QUERY_BYTES).collect();
        normalize_values("filter.categoryIds", &mut self.category_ids)?;
        normalize_values("filter.sourceIds", &mut self.source_ids)?;
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketQuery {
    pub case_id: String,
    pub range: TimeRange,
    pub interval: Interval,
    pub filter: Filter,
    pub facet_limit: u16,
    pub maximum_buckets: u16,
    pub requested_watermark: Option<String>,
}

impl BucketQuery {
    pub fn normalized(mut self) -> Result<Self, ValidationError> {
        validate_required("caseId", &self.case_id, 512)?;
        self.range.validate()?;
        self.filter = self.filter.normalized()?;
        self.facet_limit = self.facet_limit.clamp(1, MAX_FACET_LIMIT);
        self.maximum_buckets = self.maximum_buckets.clamp(1, MAX_BUCKET_LIMIT);
        validate_optional(
            "requestedWatermark",
            self.requested_watermark.as_deref(),
            MAX_TOKEN_BYTES,
        )?;
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BucketCategoryCount {
    pub category_id: String,
    pub count: DecimalCount,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Bucket {
    pub start: String,
    pub end: String,
    pub total: DecimalCount,
    pub categories: Vec<BucketCategoryCount>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FacetValue {
    pub id: String,
    pub label: String,
    pub count: DecimalCount,
    pub tone: Option<CategoryTone>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Facet {
    pub values: Vec<FacetValue>,
    pub total_values: DecimalCount,
    pub other_count: DecimalCount,
    pub truncated: bool,
    pub limit: u16,
}

impl Facet {
    fn validate(&self, field: &'static str) -> Result<(), ValidationError> {
        if self.limit == 0 || self.limit > MAX_FACET_LIMIT {
            return Err(ValidationError::Limit(field));
        }
        if self.values.len() > self.limit as usize || self.values.len() as u64 > self.total_values.0
        {
            return Err(ValidationError::TooManyItems(field));
        }
        if !self.truncated
            && (self.values.len() as u64 != self.total_values.0 || self.other_count.0 != 0)
        {
            return Err(ValidationError::Inconsistent(
                "untruncated facet omitted values",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Facets {
    pub categories: Facet,
    pub sources: Facet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BucketResponse {
    pub range: TimeRange,
    pub interval: Interval,
    pub buckets: Vec<Bucket>,
    pub total_events: DecimalCount,
    pub undated_events: DecimalCount,
    pub facets: Facets,
    pub categories: Vec<Category>,
    pub watermark: Watermark,
}

impl BucketResponse {
    fn validate(&self, query: &BucketQuery) -> Result<(), ValidationError> {
        self.range.validate()?;
        self.watermark.validate()?;
        if self.range != query.range || self.interval != query.interval {
            return Err(ValidationError::Inconsistent(
                "bucket response does not match its query",
            ));
        }
        if self.buckets.len() > query.maximum_buckets as usize {
            return Err(ValidationError::TooManyItems("buckets"));
        }
        self.facets.categories.validate("facets.categories")?;
        self.facets.sources.validate("facets.sources")?;
        let category_ids: HashSet<_> = self
            .categories
            .iter()
            .map(|category| category.id.as_str())
            .collect();
        let mut previous_end: Option<&str> = None;
        for bucket in &self.buckets {
            validate_utc_instant("bucket.start", &bucket.start)?;
            validate_utc_instant("bucket.end", &bucket.end)?;
            if bucket.start >= bucket.end {
                return Err(ValidationError::InvalidRange);
            }
            if previous_end.is_some_and(|end| end > bucket.start.as_str()) {
                return Err(ValidationError::Inconsistent(
                    "timeline buckets overlap or are not ordered",
                ));
            }
            previous_end = Some(&bucket.end);
            let mut sum = 0u64;
            for count in &bucket.categories {
                if !category_ids.contains(count.category_id.as_str()) {
                    return Err(ValidationError::Inconsistent(
                        "bucket references an unknown category",
                    ));
                }
                sum = sum
                    .checked_add(count.count.0)
                    .ok_or(ValidationError::CountOverflow)?;
            }
            if sum > bucket.total.0 {
                return Err(ValidationError::Inconsistent(
                    "bucket category counts exceed total",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventPageQuery {
    pub case_id: String,
    pub range: TimeRange,
    pub filter: Filter,
    pub ascending: bool,
    pub cursor: Option<String>,
    pub watermark: String,
    pub limit: u16,
}

impl EventPageQuery {
    pub fn normalized(mut self) -> Result<Self, ValidationError> {
        validate_required("caseId", &self.case_id, 512)?;
        self.range.validate()?;
        self.filter = self.filter.normalized()?;
        validate_required("watermark", &self.watermark, MAX_TOKEN_BYTES)?;
        validate_optional("cursor", self.cursor.as_deref(), MAX_CURSOR_BYTES)?;
        self.limit = self.limit.clamp(1, MAX_PAGE_LIMIT);
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventPage {
    pub clusters: Vec<EventCluster>,
    pub next_cursor: Option<String>,
    pub total_events: Option<DecimalCount>,
    pub watermark: String,
}

impl EventPage {
    fn validate(&self, query: &EventPageQuery) -> Result<(), ValidationError> {
        if self.clusters.len() > query.limit as usize {
            return Err(ValidationError::TooManyItems("clusters"));
        }
        validate_optional("nextCursor", self.next_cursor.as_deref(), MAX_CURSOR_BYTES)?;
        validate_required("page.watermark", &self.watermark, MAX_TOKEN_BYTES)?;
        for cluster in &self.clusters {
            cluster.validate()?;
        }
        for pair in self.clusters.windows(2) {
            let ordered = if query.ascending {
                pair[0].instant <= pair[1].instant
            } else {
                pair[0].instant >= pair[1].instant
            };
            if !ordered {
                return Err(ValidationError::Inconsistent(
                    "event clusters are not sorted",
                ));
            }
        }
        Ok(())
    }
}

/// Cooperative cancellation seam. Stores must check it while scanning.
pub trait Cancellation {
    fn is_cancelled(&self) -> bool;
}

pub struct NeverCancelled;
impl Cancellation for NeverCancelled {
    fn is_cancelled(&self) -> bool {
        false
    }
}

/// A store must execute aggregation and paging against the supplied watermark.
pub trait TimelineStore {
    type Error;
    fn current_watermark(&self, case_id: &str) -> Result<Option<Watermark>, Self::Error>;
    fn buckets(
        &self,
        query: &BucketQuery,
        watermark: &Watermark,
        cancellation: &dyn Cancellation,
    ) -> Result<BucketResponse, Self::Error>;
    fn event_page(
        &self,
        query: &EventPageQuery,
        watermark: &Watermark,
        cancellation: &dyn Cancellation,
    ) -> Result<EventPage, Self::Error>;
}

#[derive(Debug, Error)]
pub enum QueryError<E> {
    #[error(transparent)]
    Invalid(#[from] ValidationError),
    #[error("timeline store failed")]
    Store(E),
    #[error("timeline snapshot does not exist")]
    NotFound,
    #[error("timeline query was cancelled")]
    Cancelled,
    #[error("timeline watermark changed while reading")]
    WatermarkChanged,
}

pub fn query_buckets<S: TimelineStore>(
    store: &S,
    query: BucketQuery,
    cancellation: &dyn Cancellation,
) -> Result<BucketResponse, QueryError<S::Error>> {
    let query = query.normalized()?;
    if cancellation.is_cancelled() {
        return Err(QueryError::Cancelled);
    }
    let watermark = store
        .current_watermark(&query.case_id)
        .map_err(QueryError::Store)?
        .ok_or(QueryError::NotFound)?;
    watermark.validate()?;
    if let Some(requested) = &query.requested_watermark {
        if requested != &watermark.token {
            return Err(QueryError::WatermarkChanged);
        }
    }
    let response = store
        .buckets(&query, &watermark, cancellation)
        .map_err(QueryError::Store)?;
    if cancellation.is_cancelled() {
        return Err(QueryError::Cancelled);
    }
    response.validate(&query)?;
    if response.watermark != watermark {
        return Err(QueryError::WatermarkChanged);
    }
    Ok(response)
}

pub fn query_event_page<S: TimelineStore>(
    store: &S,
    query: EventPageQuery,
    cancellation: &dyn Cancellation,
) -> Result<EventPage, QueryError<S::Error>> {
    let query = query.normalized()?;
    if cancellation.is_cancelled() {
        return Err(QueryError::Cancelled);
    }
    let watermark = store
        .current_watermark(&query.case_id)
        .map_err(QueryError::Store)?
        .ok_or(QueryError::NotFound)?;
    watermark.validate()?;
    if query.watermark != watermark.token {
        return Err(QueryError::WatermarkChanged);
    }
    let page = store
        .event_page(&query, &watermark, cancellation)
        .map_err(QueryError::Store)?;
    if cancellation.is_cancelled() {
        return Err(QueryError::Cancelled);
    }
    page.validate(&query)?;
    if page.watermark != watermark.token {
        return Err(QueryError::WatermarkChanged);
    }
    Ok(page)
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    #[error("{0} is empty or contains control characters")]
    InvalidField(&'static str),
    #[error("{0} is too long")]
    TooLong(&'static str),
    #[error("timeline range is invalid")]
    InvalidRange,
    #[error("{0} exceeds its bounded item count")]
    TooManyItems(&'static str),
    #[error("{0} has an unsupported limit")]
    Limit(&'static str),
    #[error("{0} contains a duplicate value")]
    DuplicateValue(&'static str),
    #[error("inconsistent timeline response: {0}")]
    Inconsistent(&'static str),
    #[error("timeline count overflow")]
    CountOverflow,
}

fn normalize_values(field: &'static str, values: &mut Vec<String>) -> Result<(), ValidationError> {
    let mut seen = HashSet::new();
    values.retain_mut(|value| {
        *value = value.trim().to_owned();
        !value.is_empty() && seen.insert(value.clone())
    });
    if values.len() > MAX_FILTER_VALUES {
        return Err(ValidationError::TooManyItems(field));
    }
    for value in values {
        validate_required(field, value, 512)?;
    }
    Ok(())
}

fn validate_utc_instant(field: &'static str, value: &str) -> Result<(), ValidationError> {
    validate_required(field, value, 64)?;
    if !value.ends_with('Z') || !value.contains('T') {
        return Err(ValidationError::InvalidField(field));
    }
    Ok(())
}

fn validate_optional(
    field: &'static str,
    value: Option<&str>,
    maximum: usize,
) -> Result<(), ValidationError> {
    if let Some(value) = value {
        validate_required(field, value, maximum)?;
    }
    Ok(())
}

fn validate_required(
    field: &'static str,
    value: &str,
    maximum: usize,
) -> Result<(), ValidationError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(ValidationError::InvalidField(field));
    }
    if value.len() > maximum {
        return Err(ValidationError::TooLong(field));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, convert::Infallible};

    fn watermark() -> Watermark {
        Watermark {
            token: "timeline:case-1:42".into(),
            sequence: DecimalCount(42),
            generated_at: "2026-12-10T00:00:00Z".into(),
            complete: true,
            incomplete_reasons: vec![],
        }
    }
    fn range() -> TimeRange {
        TimeRange {
            start: "2026-01-01T00:00:00Z".into(),
            end: "2026-02-01T00:00:00Z".into(),
        }
    }
    fn filter() -> Filter {
        Filter {
            category_ids: vec![],
            source_ids: vec![],
            notable_only: false,
            query: String::new(),
        }
    }
    fn facet() -> Facet {
        Facet {
            values: vec![],
            total_values: DecimalCount(0),
            other_count: DecimalCount(0),
            truncated: false,
            limit: DEFAULT_FACET_LIMIT,
        }
    }
    fn bucket_response() -> BucketResponse {
        BucketResponse {
            range: range(),
            interval: Interval::Day,
            buckets: vec![Bucket {
                start: "2026-01-01T00:00:00Z".into(),
                end: "2026-01-02T00:00:00Z".into(),
                total: DecimalCount(2),
                categories: vec![],
            }],
            total_events: DecimalCount(2),
            undated_events: DecimalCount(0),
            facets: Facets {
                categories: facet(),
                sources: facet(),
            },
            categories: vec![],
            watermark: watermark(),
        }
    }

    struct Store {
        watermark_calls: Cell<usize>,
    }
    impl TimelineStore for Store {
        type Error = Infallible;
        fn current_watermark(&self, _: &str) -> Result<Option<Watermark>, Self::Error> {
            self.watermark_calls.set(self.watermark_calls.get() + 1);
            Ok(Some(watermark()))
        }
        fn buckets(
            &self,
            _: &BucketQuery,
            _: &Watermark,
            _: &dyn Cancellation,
        ) -> Result<BucketResponse, Self::Error> {
            Ok(bucket_response())
        }
        fn event_page(
            &self,
            _: &EventPageQuery,
            _: &Watermark,
            _: &dyn Cancellation,
        ) -> Result<EventPage, Self::Error> {
            Ok(EventPage {
                clusters: vec![],
                next_cursor: None,
                total_events: Some(DecimalCount(0)),
                watermark: watermark().token,
            })
        }
    }

    #[test]
    fn decimal_counts_round_trip_without_javascript_precision_loss() {
        let encoded = serde_json::to_string(&DecimalCount(u64::MAX)).unwrap();
        assert_eq!(encoded, format!("\"{}\"", u64::MAX));
        assert_eq!(
            serde_json::from_str::<DecimalCount>(&encoded).unwrap(),
            DecimalCount(u64::MAX)
        );
    }

    #[test]
    fn adaptive_interval_is_bounded() {
        assert_eq!(choose_interval(60 * 60 * 1_000, 120), Interval::Minute);
        assert_eq!(choose_interval(365 * 86_400_000, 120), Interval::Week);
        assert_eq!(
            choose_interval(30 * 365 * 86_400_000, 120),
            Interval::Quarter
        );
    }

    #[test]
    fn filters_are_trimmed_deduplicated_and_limited() {
        let normalized = Filter {
            category_ids: vec![" web ".into(), "web".into()],
            source_ids: vec!["source-1".into()],
            notable_only: false,
            query: format!(" {} ", "x".repeat(800)),
        }
        .normalized()
        .unwrap();
        assert_eq!(normalized.category_ids, vec!["web"]);
        assert_eq!(normalized.query.len(), MAX_QUERY_BYTES);
    }

    #[test]
    fn bucket_query_is_pinned_to_one_watermark() {
        let store = Store {
            watermark_calls: Cell::new(0),
        };
        let response = query_buckets(
            &store,
            BucketQuery {
                case_id: "case-1".into(),
                range: range(),
                interval: Interval::Day,
                filter: filter(),
                facet_limit: 999,
                maximum_buckets: 999,
                requested_watermark: None,
            },
            &NeverCancelled,
        )
        .unwrap();
        assert_eq!(response.watermark.token, "timeline:case-1:42");
        assert_eq!(store.watermark_calls.get(), 1);
    }

    #[test]
    fn stale_detail_watermark_is_rejected_before_store_page_read() {
        let store = Store {
            watermark_calls: Cell::new(0),
        };
        let result = query_event_page(
            &store,
            EventPageQuery {
                case_id: "case-1".into(),
                range: range(),
                filter: filter(),
                ascending: false,
                cursor: None,
                watermark: "timeline:case-1:41".into(),
                limit: 100,
            },
            &NeverCancelled,
        );
        assert!(matches!(result, Err(QueryError::WatermarkChanged)));
    }

    #[test]
    fn complete_watermark_cannot_have_incomplete_reasons() {
        let mut value = watermark();
        value.incomplete_reasons.push("still running".into());
        assert!(matches!(
            value.validate(),
            Err(ValidationError::Inconsistent(_))
        ));
    }

    struct Cancelled;
    impl Cancellation for Cancelled {
        fn is_cancelled(&self) -> bool {
            true
        }
    }

    #[test]
    fn cancellation_stops_before_storage_work() {
        let store = Store {
            watermark_calls: Cell::new(0),
        };
        let result = query_buckets(
            &store,
            BucketQuery {
                case_id: "case-1".into(),
                range: range(),
                interval: Interval::Day,
                filter: filter(),
                facet_limit: 24,
                maximum_buckets: 120,
                requested_watermark: None,
            },
            &Cancelled,
        );
        assert!(matches!(result, Err(QueryError::Cancelled)));
        assert_eq!(store.watermark_calls.get(), 0);
    }
}
