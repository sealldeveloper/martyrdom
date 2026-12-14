//! Storage-neutral, snapshot-stable primitives for the Martyrdom Image Gallery.
//!
//! The crate deliberately does not read evidence bytes or generate thumbnails.
//! It indexes normalized image metadata, produces bounded facets and opaque
//! cursors, coordinates review state, and derives cache identities for a
//! separately sandboxed thumbnail service.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_PAGE_SIZE: usize = 500;
pub const MAX_QUERY_BYTES: usize = 512;
pub const MAX_TAG_BYTES: usize = 128;
pub const MAX_FACET_VALUES: usize = 100;
pub const MAX_BULK_REVIEW: usize = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStatus {
    Unreviewed,
    Reviewed,
    Flagged,
    Excluded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateKind {
    Exact,
    Perceptual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupBy {
    None,
    Source,
    Path,
    Month,
    Type,
    Duplicates,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortField {
    CaptureTime,
    Path,
    Name,
    Score,
    Type,
    Size,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortDirection {
    Ascending,
    Descending,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SortSpec {
    pub field: SortField,
    pub direction: SortDirection,
}

impl Default for SortSpec {
    fn default() -> Self {
        Self {
            field: SortField::CaptureTime,
            direction: SortDirection::Descending,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpsPoint {
    pub latitude: f64,
    pub longitude: f64,
    pub altitude_meters: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ExifSummary {
    pub make: Option<String>,
    pub model: Option<String>,
    pub lens: Option<String>,
    pub exposure: Option<String>,
    pub aperture: Option<String>,
    pub iso: Option<u32>,
    pub focal_length: Option<String>,
    pub orientation: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImageRecord {
    pub id: String,
    pub case_id: String,
    pub data_source_id: String,
    pub data_source_name: String,
    pub file_id: String,
    pub name: String,
    pub path: String,
    pub mime_type: String,
    pub size_bytes: Option<u64>,
    /// UTC epoch microseconds only when source timezone semantics support normalization.
    pub capture_time_micros: Option<i64>,
    pub capture_time_raw: Option<String>,
    pub modified_time_micros: Option<i64>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub exif: Option<ExifSummary>,
    pub gps: Option<GpsPoint>,
    pub score: Option<u8>,
    pub tags: BTreeSet<String>,
    pub review_status: ReviewStatus,
    pub sensitivity: String,
    pub sha256: Option<String>,
    pub duplicate_group_id: Option<String>,
    pub duplicate_kind: Option<DuplicateKind>,
    pub thumbnail_revision: String,
}

impl ImageRecord {
    pub fn validate(&self) -> Result<(), GalleryError> {
        if self.id.is_empty()
            || self.case_id.is_empty()
            || self.data_source_id.is_empty()
            || self.file_id.is_empty()
        {
            return Err(GalleryError::InvalidRecord("IDs must not be empty"));
        }
        if self.name.len() > 4_096 || self.path.len() > 16_384 || self.mime_type.len() > 255 {
            return Err(GalleryError::InvalidRecord(
                "text field exceeds index bounds",
            ));
        }
        if let Some(gps) = &self.gps
            && (!gps.latitude.is_finite()
                || !gps.longitude.is_finite()
                || !(-90.0..=90.0).contains(&gps.latitude)
                || !(-180.0..=180.0).contains(&gps.longitude))
        {
            return Err(GalleryError::InvalidRecord("GPS is outside WGS84 bounds"));
        }
        if let Some(digest) = &self.sha256
            && (digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(GalleryError::InvalidRecord(
                "SHA-256 must be 64 hexadecimal characters",
            ));
        }
        if self.tags.len() > 128
            || self
                .tags
                .iter()
                .any(|tag| tag.is_empty() || tag.len() > MAX_TAG_BYTES)
        {
            return Err(GalleryError::InvalidRecord("tag bounds exceeded"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GalleryFilter {
    pub query: String,
    pub source_ids: BTreeSet<String>,
    pub media_families: BTreeSet<String>,
    pub review_statuses: BTreeSet<ReviewStatus>,
    pub tags: BTreeSet<String>,
    pub gps: Option<bool>,
    pub duplicates: Option<bool>,
    pub minimum_score: Option<u8>,
}

impl GalleryFilter {
    fn validate(&self) -> Result<(), GalleryError> {
        if self.query.len() > MAX_QUERY_BYTES {
            return Err(GalleryError::InvalidQuery("search query exceeds 512 bytes"));
        }
        if self.source_ids.len() > MAX_FACET_VALUES
            || self.media_families.len() > MAX_FACET_VALUES
            || self.review_statuses.len() > MAX_FACET_VALUES
            || self.tags.len() > MAX_FACET_VALUES
        {
            return Err(GalleryError::InvalidQuery("too many filter values"));
        }
        if self.tags.iter().any(|tag| tag.len() > MAX_TAG_BYTES) {
            return Err(GalleryError::InvalidQuery("tag filter exceeds 128 bytes"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GalleryQuery {
    pub filter: GalleryFilter,
    pub group_by: GroupBy,
    pub sort: SortSpec,
}

impl Default for GalleryQuery {
    fn default() -> Self {
        Self {
            filter: GalleryFilter::default(),
            group_by: GroupBy::Month,
            sort: SortSpec::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageRequest {
    pub cursor: Option<String>,
    pub expected_watermark: Option<u64>,
    pub limit: usize,
    pub query: GalleryQuery,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FacetValue {
    pub value: String,
    pub label: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GalleryFacets {
    pub sources: Vec<FacetValue>,
    pub media_families: Vec<FacetValue>,
    pub review_statuses: Vec<FacetValue>,
    pub tags: Vec<FacetValue>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GalleryPage {
    pub items: Vec<ImageRecord>,
    pub next_cursor: Option<String>,
    pub total: u64,
    pub watermark: u64,
    pub facets: GalleryFacets,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewResult {
    pub updated_ids: Vec<String>,
    pub watermark: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GalleryError {
    #[error("invalid record: {0}")]
    InvalidRecord(&'static str),
    #[error("invalid gallery query: {0}")]
    InvalidQuery(&'static str),
    #[error("invalid or corrupt gallery cursor")]
    InvalidCursor,
    #[error("cursor query does not match the requested filters, grouping, or sort")]
    CursorQueryMismatch,
    #[error("gallery snapshot changed; expected watermark {expected}, current watermark {actual}")]
    SnapshotMismatch { expected: u64, actual: u64 },
    #[error("bulk review exceeds the {MAX_BULK_REVIEW} item limit")]
    BulkReviewLimit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CursorEnvelope {
    watermark: u64,
    query_fingerprint: String,
    offset: usize,
}

#[derive(Debug, Default)]
pub struct ImageGalleryIndex {
    watermark: u64,
    records: BTreeMap<String, ImageRecord>,
}

impl ImageGalleryIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn watermark(&self) -> u64 {
        self.watermark
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn upsert(&mut self, record: ImageRecord) -> Result<u64, GalleryError> {
        record.validate()?;
        let changed = self.records.get(&record.id) != Some(&record);
        if changed {
            self.records.insert(record.id.clone(), record);
            self.watermark = self.watermark.saturating_add(1);
        }
        Ok(self.watermark)
    }

    /// Applies one committed ingest batch under a single new watermark.
    pub fn upsert_batch<I>(&mut self, records: I) -> Result<u64, GalleryError>
    where
        I: IntoIterator<Item = ImageRecord>,
    {
        let mut staged = Vec::new();
        for record in records {
            record.validate()?;
            staged.push(record);
        }
        let mut changed = false;
        for record in staged {
            if self.records.get(&record.id) != Some(&record) {
                self.records.insert(record.id.clone(), record);
                changed = true;
            }
        }
        if changed {
            self.watermark = self.watermark.saturating_add(1);
        }
        Ok(self.watermark)
    }

    pub fn query(&self, request: PageRequest) -> Result<GalleryPage, GalleryError> {
        request.query.filter.validate()?;
        let limit = request.limit.clamp(1, MAX_PAGE_SIZE);
        if let Some(expected) = request.expected_watermark
            && expected != self.watermark
        {
            return Err(GalleryError::SnapshotMismatch {
                expected,
                actual: self.watermark,
            });
        }
        let fingerprint = query_fingerprint(&request.query)?;
        let offset = if let Some(cursor) = request.cursor {
            let envelope = decode_cursor(&cursor)?;
            if envelope.watermark != self.watermark {
                return Err(GalleryError::SnapshotMismatch {
                    expected: envelope.watermark,
                    actual: self.watermark,
                });
            }
            if envelope.query_fingerprint != fingerprint {
                return Err(GalleryError::CursorQueryMismatch);
            }
            envelope.offset
        } else {
            0
        };

        let duplicate_counts = duplicate_counts(self.records.values());
        let mut matches: Vec<&ImageRecord> = self
            .records
            .values()
            .filter(|record| matches_filter(record, &request.query.filter, &duplicate_counts))
            .collect();
        matches
            .sort_by(|left, right| compare_records(left, right, &request.query, &duplicate_counts));
        let total = matches.len();
        let items = matches
            .iter()
            .skip(offset)
            .take(limit)
            .map(|record| (*record).clone())
            .collect();
        let next_offset = offset.saturating_add(limit);
        let next_cursor = (next_offset < total)
            .then(|| {
                encode_cursor(&CursorEnvelope {
                    watermark: self.watermark,
                    query_fingerprint: fingerprint,
                    offset: next_offset,
                })
            })
            .transpose()?;
        Ok(GalleryPage {
            items,
            next_cursor,
            total: total as u64,
            watermark: self.watermark,
            facets: aggregate_facets(matches.into_iter()),
        })
    }

    pub fn apply_review<I>(
        &mut self,
        ids: I,
        status: ReviewStatus,
        expected_watermark: u64,
    ) -> Result<ReviewResult, GalleryError>
    where
        I: IntoIterator<Item = String>,
    {
        if expected_watermark != self.watermark {
            return Err(GalleryError::SnapshotMismatch {
                expected: expected_watermark,
                actual: self.watermark,
            });
        }
        let unique: BTreeSet<String> = ids.into_iter().collect();
        if unique.len() > MAX_BULK_REVIEW {
            return Err(GalleryError::BulkReviewLimit);
        }
        let mut updated_ids = Vec::new();
        for id in unique {
            let Some(record) = self.records.get_mut(&id) else {
                continue;
            };
            if record.review_status != status {
                record.review_status = status;
                updated_ids.push(id);
            }
        }
        if !updated_ids.is_empty() {
            self.watermark = self.watermark.saturating_add(1);
        }
        Ok(ReviewResult {
            updated_ids,
            watermark: self.watermark,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThumbnailSpec<'a> {
    pub target_pixels: u16,
    pub fit: &'a str,
    pub renderer_version: &'a str,
    pub policy_revision: &'a str,
}

/// Returns a content-addressed cache identity without exposing an evidence path.
pub fn thumbnail_cache_key(
    record: &ImageRecord,
    spec: &ThumbnailSpec<'_>,
) -> Result<String, GalleryError> {
    if !(64..=2_048).contains(&spec.target_pixels)
        || spec.fit != "contain"
        || spec.renderer_version.is_empty()
        || spec.policy_revision.is_empty()
    {
        return Err(GalleryError::InvalidQuery(
            "invalid thumbnail specification",
        ));
    }
    let mut hasher = blake3::Hasher::new();
    for value in [
        record.case_id.as_str(),
        record.data_source_id.as_str(),
        record.file_id.as_str(),
        record.sha256.as_deref().unwrap_or("no-content-digest"),
        record.thumbnail_revision.as_str(),
        spec.fit,
        spec.renderer_version,
        spec.policy_revision,
    ] {
        hasher.update(&(value.len() as u64).to_le_bytes());
        hasher.update(value.as_bytes());
    }
    hasher.update(&spec.target_pixels.to_le_bytes());
    Ok(format!("thumb-v1-{}", hasher.finalize().to_hex()))
}

fn query_fingerprint(query: &GalleryQuery) -> Result<String, GalleryError> {
    let serialized = serde_json::to_vec(query)
        .map_err(|_| GalleryError::InvalidQuery("query cannot be serialized"))?;
    Ok(blake3::hash(&serialized).to_hex().to_string())
}

fn encode_cursor(envelope: &CursorEnvelope) -> Result<String, GalleryError> {
    let bytes = serde_json::to_vec(envelope).map_err(|_| GalleryError::InvalidCursor)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn decode_cursor(cursor: &str) -> Result<CursorEnvelope, GalleryError> {
    if cursor.len() > 2_048 {
        return Err(GalleryError::InvalidCursor);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(cursor)
        .map_err(|_| GalleryError::InvalidCursor)?;
    serde_json::from_slice(&bytes).map_err(|_| GalleryError::InvalidCursor)
}

fn duplicate_counts<'a>(records: impl Iterator<Item = &'a ImageRecord>) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for record in records {
        if let Some(key) = duplicate_key(record) {
            *counts.entry(key).or_insert(0) += 1;
        }
    }
    counts
}

fn duplicate_key(record: &ImageRecord) -> Option<String> {
    record
        .duplicate_group_id
        .as_ref()
        .map(|value| format!("group:{value}"))
        .or_else(|| {
            record
                .sha256
                .as_ref()
                .map(|value| format!("sha256:{}", value.to_ascii_lowercase()))
        })
}

fn duplicate_count(record: &ImageRecord, counts: &BTreeMap<String, usize>) -> usize {
    duplicate_key(record)
        .and_then(|key| counts.get(&key).copied())
        .unwrap_or(1)
}

fn media_family(mime: &str) -> &'static str {
    match mime.to_ascii_lowercase().as_str() {
        "image/jpeg" | "image/jpg" => "jpeg",
        "image/png" => "png",
        "image/gif" => "gif",
        "image/tiff" => "tiff",
        "image/webp" => "webp",
        "image/heif" | "image/heic" | "image/avif" => "heif",
        "image/bmp" | "image/x-ms-bmp" => "bmp",
        _ => "other",
    }
}

fn matches_filter(
    record: &ImageRecord,
    filter: &GalleryFilter,
    counts: &BTreeMap<String, usize>,
) -> bool {
    if !filter.source_ids.is_empty() && !filter.source_ids.contains(&record.data_source_id) {
        return false;
    }
    if !filter.media_families.is_empty()
        && !filter
            .media_families
            .contains(media_family(&record.mime_type))
    {
        return false;
    }
    if !filter.review_statuses.is_empty() && !filter.review_statuses.contains(&record.review_status)
    {
        return false;
    }
    if !filter.tags.is_empty() && !filter.tags.iter().all(|tag| record.tags.contains(tag)) {
        return false;
    }
    if let Some(has_gps) = filter.gps
        && record.gps.is_some() != has_gps
    {
        return false;
    }
    if let Some(wants_duplicates) = filter.duplicates
        && (duplicate_count(record, counts) > 1) != wants_duplicates
    {
        return false;
    }
    if let Some(minimum) = filter.minimum_score
        && record.score.is_none_or(|score| score < minimum)
    {
        return false;
    }
    let query = filter.query.trim().to_lowercase();
    if query.is_empty() {
        return true;
    }
    let in_tags = record
        .tags
        .iter()
        .any(|tag| tag.to_lowercase().contains(&query));
    let in_exif = record.exif.as_ref().is_some_and(|exif| {
        [&exif.make, &exif.model, &exif.lens]
            .into_iter()
            .flatten()
            .any(|value| value.to_lowercase().contains(&query))
    });
    [
        record.name.as_str(),
        record.path.as_str(),
        record.data_source_name.as_str(),
        record.mime_type.as_str(),
    ]
    .into_iter()
    .any(|value| value.to_lowercase().contains(&query))
        || in_tags
        || in_exif
}

fn group_key(record: &ImageRecord, group_by: GroupBy, counts: &BTreeMap<String, usize>) -> String {
    match group_by {
        GroupBy::None => String::new(),
        GroupBy::Source => format!("source:{}", record.data_source_id),
        GroupBy::Path => format!(
            "path:{}:{}",
            record.data_source_id,
            parent_path(&record.path)
        ),
        GroupBy::Month => record
            .capture_time_micros
            .or(record.modified_time_micros)
            .and_then(chrono::DateTime::from_timestamp_micros)
            .map(|timestamp| format!("month:{}", timestamp.format("%Y-%m")))
            .unwrap_or_else(|| "month:unknown".to_owned()),
        GroupBy::Type => format!("type:{}", media_family(&record.mime_type)),
        GroupBy::Duplicates => {
            if duplicate_count(record, counts) > 1 {
                duplicate_key(record).unwrap_or_else(|| "duplicates:unknown".to_owned())
            } else {
                "duplicates:unique".to_owned()
            }
        }
    }
}

fn parent_path(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn compare_records(
    left: &ImageRecord,
    right: &ImageRecord,
    query: &GalleryQuery,
    counts: &BTreeMap<String, usize>,
) -> Ordering {
    let group =
        group_key(left, query.group_by, counts).cmp(&group_key(right, query.group_by, counts));
    if group != Ordering::Equal {
        return group;
    }
    let order = match query.sort.field {
        SortField::CaptureTime => left
            .capture_time_micros
            .or(left.modified_time_micros)
            .cmp(&right.capture_time_micros.or(right.modified_time_micros)),
        SortField::Path => left.path.to_lowercase().cmp(&right.path.to_lowercase()),
        SortField::Name => left.name.to_lowercase().cmp(&right.name.to_lowercase()),
        SortField::Score => left.score.cmp(&right.score),
        SortField::Type => left.mime_type.cmp(&right.mime_type),
        SortField::Size => left.size_bytes.cmp(&right.size_bytes),
    };
    let directed = match query.sort.direction {
        SortDirection::Ascending => order,
        SortDirection::Descending => order.reverse(),
    };
    directed.then_with(|| left.id.cmp(&right.id))
}

fn aggregate_facets<'a>(records: impl Iterator<Item = &'a ImageRecord>) -> GalleryFacets {
    let mut sources = BTreeMap::<String, (String, u64)>::new();
    let mut media = BTreeMap::<String, u64>::new();
    let mut reviews = BTreeMap::<String, u64>::new();
    let mut tags = BTreeMap::<String, u64>::new();
    for record in records {
        let source = sources
            .entry(record.data_source_id.clone())
            .or_insert_with(|| (record.data_source_name.clone(), 0));
        source.1 += 1;
        *media
            .entry(media_family(&record.mime_type).to_owned())
            .or_default() += 1;
        *reviews
            .entry(format!("{:?}", record.review_status).to_lowercase())
            .or_default() += 1;
        for tag in &record.tags {
            *tags.entry(tag.clone()).or_default() += 1;
        }
    }
    let source_values = sources
        .into_iter()
        .map(|(value, (label, count))| FacetValue {
            value,
            label,
            count,
        })
        .collect::<Vec<_>>();
    let media_values = media
        .into_iter()
        .map(|(value, count)| FacetValue {
            label: value.to_ascii_uppercase(),
            value,
            count,
        })
        .collect::<Vec<_>>();
    let review_values = reviews
        .into_iter()
        .map(|(value, count)| FacetValue {
            label: value.clone(),
            value,
            count,
        })
        .collect::<Vec<_>>();
    let tag_values = tags
        .into_iter()
        .map(|(value, count)| FacetValue {
            label: value.clone(),
            value,
            count,
        })
        .collect::<Vec<_>>();
    let truncated = [
        source_values.len(),
        media_values.len(),
        review_values.len(),
        tag_values.len(),
    ]
    .into_iter()
    .any(|length| length > MAX_FACET_VALUES);
    GalleryFacets {
        sources: bounded_facets(source_values),
        media_families: bounded_facets(media_values),
        review_statuses: bounded_facets(review_values),
        tags: bounded_facets(tag_values),
        truncated,
    }
}

fn bounded_facets(mut values: Vec<FacetValue>) -> Vec<FacetValue> {
    values.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.label.cmp(&right.label))
    });
    values.truncate(MAX_FACET_VALUES);
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(index: usize) -> ImageRecord {
        ImageRecord {
            id: format!("image-{index:04}"),
            case_id: "case-1".into(),
            data_source_id: format!("source-{}", index % 2),
            data_source_name: format!("Source {}", index % 2),
            file_id: format!("file-{index}"),
            name: format!("IMG_{index:04}.jpg"),
            path: format!("/Photos/{}/IMG_{index:04}.jpg", index % 3),
            mime_type: if index % 3 == 0 {
                "image/png"
            } else {
                "image/jpeg"
            }
            .into(),
            size_bytes: Some(1_000_000 + index as u64),
            capture_time_micros: Some(1_700_000_000_000_000 + index as i64 * 1_000_000),
            capture_time_raw: None,
            modified_time_micros: None,
            width: Some(4_032),
            height: Some(3_024),
            exif: Some(ExifSummary {
                make: Some("Canon".into()),
                model: Some("R5".into()),
                ..Default::default()
            }),
            gps: (index % 4 == 0).then_some(GpsPoint {
                latitude: -33.8,
                longitude: 151.2,
                altitude_meters: None,
            }),
            score: Some((index % 100) as u8),
            tags: if index % 5 == 0 {
                BTreeSet::from(["incident".into()])
            } else {
                BTreeSet::new()
            },
            review_status: ReviewStatus::Unreviewed,
            sensitivity: "internal".into(),
            sha256: Some(format!("{:064x}", index / 3)),
            duplicate_group_id: (index < 6).then(|| format!("group-{}", index / 3)),
            duplicate_kind: (index < 6).then_some(DuplicateKind::Exact),
            thumbnail_revision: "metadata-v3-orientation-1".into(),
        }
    }

    #[test]
    fn cursor_chain_is_stable_and_query_bound() {
        let mut index = ImageGalleryIndex::new();
        index.upsert_batch((0..12).map(record)).unwrap();
        let query = GalleryQuery::default();
        let first = index
            .query(PageRequest {
                cursor: None,
                expected_watermark: None,
                limit: 5,
                query: query.clone(),
            })
            .unwrap();
        assert_eq!(first.items.len(), 5);
        let second = index
            .query(PageRequest {
                cursor: first.next_cursor.clone(),
                expected_watermark: Some(first.watermark),
                limit: 5,
                query: query.clone(),
            })
            .unwrap();
        assert_eq!(second.items.len(), 5);
        assert!(
            first
                .items
                .iter()
                .all(|item| !second.items.iter().any(|next| next.id == item.id))
        );

        let mut changed = query;
        changed.group_by = GroupBy::Source;
        assert_eq!(
            index
                .query(PageRequest {
                    cursor: first.next_cursor,
                    expected_watermark: Some(first.watermark),
                    limit: 5,
                    query: changed
                })
                .unwrap_err(),
            GalleryError::CursorQueryMismatch
        );
    }

    #[test]
    fn updates_invalidate_old_watermarks_and_cursors() {
        let mut index = ImageGalleryIndex::new();
        index.upsert_batch((0..4).map(record)).unwrap();
        let page = index
            .query(PageRequest {
                cursor: None,
                expected_watermark: None,
                limit: 2,
                query: GalleryQuery::default(),
            })
            .unwrap();
        index.upsert(record(99)).unwrap();
        assert!(matches!(
            index.query(PageRequest {
                cursor: page.next_cursor,
                expected_watermark: Some(page.watermark),
                limit: 2,
                query: GalleryQuery::default()
            }),
            Err(GalleryError::SnapshotMismatch { .. })
        ));
    }

    #[test]
    fn filters_and_facets_are_bounded() {
        let mut index = ImageGalleryIndex::new();
        index.upsert_batch((0..40).map(record)).unwrap();
        let mut query = GalleryQuery::default();
        query.filter.query = "canon".into();
        query.filter.gps = Some(true);
        query.filter.tags.insert("incident".into());
        let page = index
            .query(PageRequest {
                cursor: None,
                expected_watermark: None,
                limit: 500,
                query,
            })
            .unwrap();
        assert!(!page.items.is_empty());
        assert!(
            page.items
                .iter()
                .all(|item| item.gps.is_some() && item.tags.contains("incident"))
        );
        assert!(!page.facets.sources.is_empty());
        assert!(page.facets.tags.len() <= MAX_FACET_VALUES);
    }

    #[test]
    fn duplicate_filter_uses_cluster_or_digest_counts() {
        let mut index = ImageGalleryIndex::new();
        index.upsert_batch((0..9).map(record)).unwrap();
        let mut query = GalleryQuery::default();
        query.group_by = GroupBy::Duplicates;
        query.filter.duplicates = Some(true);
        let page = index
            .query(PageRequest {
                cursor: None,
                expected_watermark: None,
                limit: 100,
                query,
            })
            .unwrap();
        assert!(page.items.len() >= 6);
        assert!(page.items.iter().all(|item| item.sha256.is_some()));
    }

    #[test]
    fn bulk_review_is_conflict_checked_and_advances_watermark_once() {
        let mut index = ImageGalleryIndex::new();
        let watermark = index.upsert_batch((0..4).map(record)).unwrap();
        let result = index
            .apply_review(
                ["image-0001".into(), "image-0002".into(), "missing".into()],
                ReviewStatus::Flagged,
                watermark,
            )
            .unwrap();
        assert_eq!(result.updated_ids, ["image-0001", "image-0002"]);
        assert_eq!(result.watermark, watermark + 1);
        assert!(matches!(
            index.apply_review(["image-0003".into()], ReviewStatus::Reviewed, watermark),
            Err(GalleryError::SnapshotMismatch { .. })
        ));
    }

    #[test]
    fn thumbnail_key_is_policy_and_size_specific_without_path_disclosure() {
        let record = record(1);
        let key = thumbnail_cache_key(
            &record,
            &ThumbnailSpec {
                target_pixels: 384,
                fit: "contain",
                renderer_version: "2",
                policy_revision: "redaction-4",
            },
        )
        .unwrap();
        let other = thumbnail_cache_key(
            &record,
            &ThumbnailSpec {
                target_pixels: 512,
                fit: "contain",
                renderer_version: "2",
                policy_revision: "redaction-4",
            },
        )
        .unwrap();
        assert_ne!(key, other);
        assert!(!key.contains("Photos"));
        assert!(key.starts_with("thumb-v1-"));
    }

    #[test]
    fn rejects_invalid_gps_digest_and_unbounded_queries() {
        let mut invalid = record(1);
        invalid.gps = Some(GpsPoint {
            latitude: 100.0,
            longitude: 0.0,
            altitude_meters: None,
        });
        assert!(invalid.validate().is_err());
        invalid = record(1);
        invalid.sha256 = Some("not-a-digest".into());
        assert!(invalid.validate().is_err());
        let index = ImageGalleryIndex::new();
        let mut query = GalleryQuery::default();
        query.filter.query = "x".repeat(MAX_QUERY_BYTES + 1);
        assert!(matches!(
            index.query(PageRequest {
                cursor: None,
                expected_watermark: None,
                limit: 10,
                query
            }),
            Err(GalleryError::InvalidQuery(_))
        ));
    }
}
