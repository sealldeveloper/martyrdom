//! Storage-neutral domain and query primitives for Martyrdom's Geolocation workspace.
//!
//! This crate validates normalized WGS84 point, track, and route records and
//! provides a bounded in-memory reference index with snapshot-bound cursors.
//! It does not fetch map tiles, contact external services, read evidence, or
//! assume that source timestamps have a timezone.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_PAGE_SIZE: usize = 500;
pub const MAX_QUERY_BYTES: usize = 512;
pub const MAX_FILTER_VALUES: usize = 100;
pub const MAX_CLUSTERS: usize = 2_000;
pub const MAX_PATH_VERTICES: usize = 2_000;
pub const MAX_EXPORT_RECORDS: usize = 1_000_000;
pub const MAX_ATTRIBUTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Coordinate {
    pub latitude: f64,
    pub longitude: f64,
    pub altitude_meters: Option<f64>,
}

impl Coordinate {
    pub fn validate(&self) -> Result<(), GeoError> {
        if !self.latitude.is_finite()
            || !self.longitude.is_finite()
            || !(-90.0..=90.0).contains(&self.latitude)
            || !(-180.0..=180.0).contains(&self.longitude)
            || self.altitude_meters.is_some_and(|value| !value.is_finite())
        {
            return Err(GeoError::InvalidCoordinate);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Bounds {
    pub north: f64,
    pub south: f64,
    /// West may exceed east when the viewport crosses the antimeridian.
    pub west: f64,
    pub east: f64,
}

impl Bounds {
    pub fn validate(&self) -> Result<(), GeoError> {
        if !self.north.is_finite()
            || !self.south.is_finite()
            || !self.west.is_finite()
            || !self.east.is_finite()
            || !(-90.0..=90.0).contains(&self.north)
            || !(-90.0..=90.0).contains(&self.south)
            || !(-180.0..=180.0).contains(&self.west)
            || !(-180.0..=180.0).contains(&self.east)
            || self.north < self.south
        {
            return Err(GeoError::InvalidBounds);
        }
        Ok(())
    }

    pub fn crosses_antimeridian(&self) -> bool {
        self.west > self.east
    }

    pub fn longitude_span(&self) -> f64 {
        if self.west <= self.east {
            self.east - self.west
        } else {
            360.0 - self.west + self.east
        }
    }

    pub fn contains(&self, coordinate: Coordinate) -> bool {
        if self.validate().is_err() || coordinate.validate().is_err() {
            return false;
        }
        if coordinate.latitude < self.south || coordinate.latitude > self.north {
            return false;
        }
        if self.crosses_antimeridian() {
            coordinate.longitude >= self.west || coordinate.longitude <= self.east
        } else {
            coordinate.longitude >= self.west && coordinate.longitude <= self.east
        }
    }

    fn project(&self, coordinate: Coordinate) -> Option<(f64, f64)> {
        if !self.contains(coordinate) {
            return None;
        }
        let longitude_offset = if !self.crosses_antimeridian() {
            coordinate.longitude - self.west
        } else if coordinate.longitude >= self.west {
            coordinate.longitude - self.west
        } else {
            180.0 - self.west + coordinate.longitude + 180.0
        };
        let x = longitude_offset / self.longitude_span().max(f64::EPSILON);
        let y = (self.north - coordinate.latitude) / (self.north - self.south).max(f64::EPSILON);
        Some((x.clamp(0.0, 1.0), y.clamp(0.0, 1.0)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    Public,
    Internal,
    Unknown,
    Sensitive,
    Restricted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Precision {
    Second,
    Minute,
    Hour,
    Day,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceTime {
    /// UTC epoch microseconds only when evidence timezone semantics support it.
    pub normalized_micros: Option<i64>,
    pub raw: Option<String>,
    pub source_timezone: Option<String>,
    pub source_field: Option<String>,
    pub precision: Precision,
    pub inferred: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Motion {
    pub accuracy_meters: Option<f64>,
    pub speed_meters_per_second: Option<f64>,
    pub heading_degrees: Option<f64>,
}

impl Motion {
    fn validate(&self) -> Result<(), GeoError> {
        if self
            .accuracy_meters
            .is_some_and(|value| !value.is_finite() || value < 0.0)
            || self
                .speed_meters_per_second
                .is_some_and(|value| !value.is_finite() || value < 0.0)
            || self
                .heading_degrees
                .is_some_and(|value| !value.is_finite() || !(0.0..=360.0).contains(&value))
        {
            return Err(GeoError::InvalidMotion);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRef {
    pub data_source_id: String,
    pub data_source_name: String,
    pub category_id: String,
    pub category_label: String,
    pub object_id: Option<String>,
    pub file_id: Option<String>,
    pub artifact_id: Option<String>,
    pub evidence_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub parser: String,
    pub parser_version: Option<String>,
    pub run_id: Option<String>,
    pub method: String,
    pub source_field: Option<String>,
    pub source_record: Option<String>,
    pub json_pointer: Option<String>,
    pub byte_offset: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PointRecord {
    pub id: String,
    pub label: String,
    pub coordinate: Coordinate,
    pub motion: Motion,
    pub timestamp: EvidenceTime,
    pub source: SourceRef,
    pub provenance: Provenance,
    pub sensitivity: Sensitivity,
    pub attributes: BTreeMap<String, serde_json::Value>,
}

impl PointRecord {
    pub fn validate(&self) -> Result<(), GeoError> {
        self.coordinate.validate()?;
        self.motion.validate()?;
        if self.id.is_empty()
            || self.label.is_empty()
            || self.source.data_source_id.is_empty()
            || self.source.category_id.is_empty()
            || self.source.evidence_path.is_empty()
            || self.provenance.parser.is_empty()
            || self.provenance.method.is_empty()
        {
            return Err(GeoError::InvalidRecord("required text field is empty"));
        }
        if self.id.len() > 512
            || self.label.len() > 4_096
            || self.source.evidence_path.len() > 16_384
            || self.attributes.len() > MAX_ATTRIBUTES
        {
            return Err(GeoError::InvalidRecord(
                "record exceeds text or attribute bounds",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    Track,
    Route,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathRecord {
    pub id: String,
    pub kind: PathKind,
    pub label: String,
    pub source: SourceRef,
    /// Bounded, server-simplified geometry; not implied to contain every point.
    pub geometry: Vec<Coordinate>,
    pub point_count: u64,
    pub geometry_truncated: bool,
    pub start_micros: Option<i64>,
    pub end_micros: Option<i64>,
    pub distance_meters: Option<f64>,
    pub sensitivity: Sensitivity,
}

impl PathRecord {
    pub fn validate(&self) -> Result<(), GeoError> {
        if self.id.is_empty()
            || self.label.is_empty()
            || self.geometry.len() < 2
            || self.geometry.len() > MAX_PATH_VERTICES
        {
            return Err(GeoError::InvalidPath);
        }
        for coordinate in &self.geometry {
            coordinate.validate()?;
        }
        if self
            .distance_meters
            .is_some_and(|value| !value.is_finite() || value < 0.0)
        {
            return Err(GeoError::InvalidPath);
        }
        if self
            .start_micros
            .zip(self.end_micros)
            .is_some_and(|(start, end)| start > end)
        {
            return Err(GeoError::InvalidPath);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct GeoFilter {
    pub query: String,
    pub source_ids: BTreeSet<String>,
    pub category_ids: BTreeSet<String>,
    pub sensitivities: BTreeSet<Sensitivity>,
    pub start_micros: Option<i64>,
    pub end_micros: Option<i64>,
    /// Despite the historical UI name, this is a maximum accepted accuracy radius.
    pub maximum_accuracy_meters: Option<f64>,
}

impl GeoFilter {
    fn validate(&self) -> Result<(), GeoError> {
        if self.query.len() > MAX_QUERY_BYTES {
            return Err(GeoError::InvalidQuery("query exceeds 512 bytes"));
        }
        if self.source_ids.len() > MAX_FILTER_VALUES
            || self.category_ids.len() > MAX_FILTER_VALUES
            || self.sensitivities.len() > MAX_FILTER_VALUES
        {
            return Err(GeoError::InvalidQuery("too many filter values"));
        }
        if self
            .start_micros
            .zip(self.end_micros)
            .is_some_and(|(start, end)| start >= end)
        {
            return Err(GeoError::InvalidQuery("time range is empty or reversed"));
        }
        if self
            .maximum_accuracy_meters
            .is_some_and(|value| !value.is_finite() || value < 0.0)
        {
            return Err(GeoError::InvalidQuery("accuracy bound is invalid"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ViewportRequest {
    pub bounds: Bounds,
    pub zoom: u8,
    pub filter: GeoFilter,
    pub max_clusters: usize,
    pub expected_watermark: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CategoryCount {
    pub category_id: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cluster {
    pub id: String,
    pub centroid: Coordinate,
    pub bounds: Bounds,
    pub point_count: u64,
    pub category_counts: Vec<CategoryCount>,
    pub maximum_sensitivity: Sensitivity,
    pub earliest_micros: Option<i64>,
    pub latest_micros: Option<i64>,
    pub sample: PointRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FacetValue {
    pub id: String,
    pub label: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GeoFacets {
    pub sources: Vec<FacetValue>,
    pub categories: Vec<FacetValue>,
    pub sensitivities: Vec<FacetValue>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewportPage {
    pub clusters: Vec<Cluster>,
    pub total_matching_points: u64,
    pub points_in_viewport: u64,
    pub watermark: u64,
    pub truncated: bool,
    pub facets: GeoFacets,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointSort {
    TimeAscending,
    TimeDescending,
    Label,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PointPageRequest {
    pub bounds: Bounds,
    pub filter: GeoFilter,
    pub cluster_id: Option<String>,
    pub sort: PointSort,
    pub cursor: Option<String>,
    pub expected_watermark: u64,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PointPage {
    pub items: Vec<PointRecord>,
    pub next_cursor: Option<String>,
    pub total: u64,
    pub watermark: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CursorEnvelope {
    watermark: u64,
    query_fingerprint: String,
    offset: usize,
}

#[derive(Debug, Default)]
pub struct GeolocationIndex {
    watermark: u64,
    points: BTreeMap<String, PointRecord>,
    paths: BTreeMap<String, PathRecord>,
}

impl GeolocationIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn watermark(&self) -> u64 {
        self.watermark
    }

    pub fn point_count(&self) -> usize {
        self.points.len()
    }

    pub fn upsert_points<I>(&mut self, points: I) -> Result<u64, GeoError>
    where
        I: IntoIterator<Item = PointRecord>,
    {
        let mut staged = Vec::new();
        for point in points {
            point.validate()?;
            staged.push(point);
        }
        let mut changed = false;
        for point in staged {
            if self.points.get(&point.id) != Some(&point) {
                self.points.insert(point.id.clone(), point);
                changed = true;
            }
        }
        if changed {
            self.watermark = self.watermark.saturating_add(1);
        }
        Ok(self.watermark)
    }

    pub fn upsert_paths<I>(&mut self, paths: I) -> Result<u64, GeoError>
    where
        I: IntoIterator<Item = PathRecord>,
    {
        let mut staged = Vec::new();
        for path in paths {
            path.validate()?;
            staged.push(path);
        }
        let mut changed = false;
        for path in staged {
            if self.paths.get(&path.id) != Some(&path) {
                self.paths.insert(path.id.clone(), path);
                changed = true;
            }
        }
        if changed {
            self.watermark = self.watermark.saturating_add(1);
        }
        Ok(self.watermark)
    }

    pub fn query_viewport(&self, request: ViewportRequest) -> Result<ViewportPage, GeoError> {
        request.bounds.validate()?;
        request.filter.validate()?;
        self.check_watermark(request.expected_watermark)?;
        let maximum = request.max_clusters.clamp(1, MAX_CLUSTERS);
        let matches: Vec<&PointRecord> = self
            .points
            .values()
            .filter(|point| matches_filter(point, &request.filter))
            .collect();
        let visible: Vec<&PointRecord> = matches
            .iter()
            .copied()
            .filter(|point| request.bounds.contains(point.coordinate))
            .collect();
        let cells = usize::from(request.zoom.clamp(1, 20))
            .saturating_mul(2)
            .clamp(2, 64);
        let mut groups: BTreeMap<(usize, usize), Vec<&PointRecord>> = BTreeMap::new();
        for point in &visible {
            let Some((x, y)) = request.bounds.project(point.coordinate) else {
                continue;
            };
            let cell_x = ((x * cells as f64).floor() as usize).min(cells - 1);
            let cell_y = ((y * cells as f64).floor() as usize).min(cells - 1);
            groups.entry((cell_x, cell_y)).or_default().push(point);
        }
        let truncated = groups.len() > maximum;
        let clusters = groups
            .into_iter()
            .take(maximum)
            .map(|((x, y), points)| build_cluster(cells, x, y, &points))
            .collect();
        Ok(ViewportPage {
            clusters,
            total_matching_points: matches.len() as u64,
            points_in_viewport: visible.len() as u64,
            watermark: self.watermark,
            truncated,
            facets: aggregate_facets(matches.into_iter()),
        })
    }

    pub fn list_points(&self, request: PointPageRequest) -> Result<PointPage, GeoError> {
        request.bounds.validate()?;
        request.filter.validate()?;
        self.check_watermark(Some(request.expected_watermark))?;
        let limit = request.limit.clamp(1, MAX_PAGE_SIZE);
        let fingerprint = point_query_fingerprint(&request)?;
        let offset = if let Some(cursor) = request.cursor.as_deref() {
            let envelope = decode_cursor(cursor)?;
            if envelope.watermark != self.watermark {
                return Err(GeoError::SnapshotMismatch {
                    expected: envelope.watermark,
                    actual: self.watermark,
                });
            }
            if envelope.query_fingerprint != fingerprint {
                return Err(GeoError::CursorQueryMismatch);
            }
            envelope.offset
        } else {
            0
        };
        let mut matches: Vec<&PointRecord> = self
            .points
            .values()
            .filter(|point| {
                request.bounds.contains(point.coordinate) && matches_filter(point, &request.filter)
            })
            .filter(|point| {
                request.cluster_id.as_ref().is_none_or(|cluster| {
                    point_cluster_id(point, request.bounds, cluster).as_deref() == Some(cluster)
                })
            })
            .collect();
        matches.sort_by(|left, right| compare_points(left, right, request.sort));
        let total = matches.len();
        let items = matches
            .iter()
            .skip(offset)
            .take(limit)
            .map(|point| (*point).clone())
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
        Ok(PointPage {
            items,
            next_cursor,
            total: total as u64,
            watermark: self.watermark,
        })
    }

    pub fn paths_in_viewport(
        &self,
        bounds: Bounds,
        maximum: usize,
    ) -> Result<Vec<PathRecord>, GeoError> {
        bounds.validate()?;
        Ok(self
            .paths
            .values()
            .filter(|path| {
                path.geometry
                    .iter()
                    .any(|coordinate| bounds.contains(*coordinate))
            })
            .take(maximum.min(1_000))
            .cloned()
            .collect())
    }

    fn check_watermark(&self, expected: Option<u64>) -> Result<(), GeoError> {
        if let Some(expected) = expected
            && expected != self.watermark
        {
            return Err(GeoError::SnapshotMismatch {
                expected,
                actual: self.watermark,
            });
        }
        Ok(())
    }
}

fn point_cluster_id(point: &PointRecord, bounds: Bounds, requested: &str) -> Option<String> {
    let prefix = requested.strip_prefix("cluster:")?;
    let mut parts = prefix.split(':');
    let cells = parts.next()?.parse::<usize>().ok()?;
    let _expected_x = parts.next()?.parse::<usize>().ok()?;
    let _expected_y = parts.next()?.parse::<usize>().ok()?;
    let (x, y) = bounds.project(point.coordinate)?;
    let cell_x = ((x * cells as f64).floor() as usize).min(cells.saturating_sub(1));
    let cell_y = ((y * cells as f64).floor() as usize).min(cells.saturating_sub(1));
    Some(format!("cluster:{cells}:{cell_x}:{cell_y}"))
}

fn build_cluster(cells: usize, cell_x: usize, cell_y: usize, points: &[&PointRecord]) -> Cluster {
    let latitude = points
        .iter()
        .map(|point| point.coordinate.latitude)
        .sum::<f64>()
        / points.len() as f64;
    let longitude = points
        .iter()
        .map(|point| point.coordinate.longitude)
        .sum::<f64>()
        / points.len() as f64;
    let altitude_values: Vec<f64> = points
        .iter()
        .filter_map(|point| point.coordinate.altitude_meters)
        .collect();
    let mut categories = BTreeMap::<String, u64>::new();
    for point in points {
        *categories
            .entry(point.source.category_id.clone())
            .or_default() += 1;
    }
    let (west, east) = minimal_longitude_bounds(points);
    Cluster {
        id: format!("cluster:{cells}:{cell_x}:{cell_y}"),
        centroid: Coordinate {
            latitude,
            longitude,
            altitude_meters: (!altitude_values.is_empty())
                .then(|| altitude_values.iter().sum::<f64>() / altitude_values.len() as f64),
        },
        bounds: Bounds {
            north: points
                .iter()
                .map(|point| point.coordinate.latitude)
                .fold(f64::NEG_INFINITY, f64::max),
            south: points
                .iter()
                .map(|point| point.coordinate.latitude)
                .fold(f64::INFINITY, f64::min),
            west,
            east,
        },
        point_count: points.len() as u64,
        category_counts: categories
            .into_iter()
            .map(|(category_id, count)| CategoryCount { category_id, count })
            .collect(),
        maximum_sensitivity: points
            .iter()
            .map(|point| point.sensitivity)
            .max()
            .unwrap_or(Sensitivity::Unknown),
        earliest_micros: points
            .iter()
            .filter_map(|point| point.timestamp.normalized_micros)
            .min(),
        latest_micros: points
            .iter()
            .filter_map(|point| point.timestamp.normalized_micros)
            .max(),
        sample: points[0].clone(),
    }
}

fn minimal_longitude_bounds(points: &[&PointRecord]) -> (f64, f64) {
    let mut longitudes: Vec<f64> = points
        .iter()
        .map(|point| point.coordinate.longitude)
        .collect();
    longitudes.sort_by(f64::total_cmp);
    if longitudes.len() < 2 {
        let value = longitudes.first().copied().unwrap_or(0.0);
        return (value, value);
    }
    let mut largest_gap = (
        longitudes[0] + 360.0 - longitudes[longitudes.len() - 1],
        longitudes.len() - 1,
    );
    for index in 0..longitudes.len() - 1 {
        let gap = longitudes[index + 1] - longitudes[index];
        if gap > largest_gap.0 {
            largest_gap = (gap, index);
        }
    }
    let east = longitudes[largest_gap.1];
    let west = longitudes[(largest_gap.1 + 1) % longitudes.len()];
    (west, east)
}

fn matches_filter(point: &PointRecord, filter: &GeoFilter) -> bool {
    if !filter.source_ids.is_empty() && !filter.source_ids.contains(&point.source.data_source_id) {
        return false;
    }
    if !filter.category_ids.is_empty() && !filter.category_ids.contains(&point.source.category_id) {
        return false;
    }
    if !filter.sensitivities.is_empty() && !filter.sensitivities.contains(&point.sensitivity) {
        return false;
    }
    if let Some(maximum) = filter.maximum_accuracy_meters
        && point
            .motion
            .accuracy_meters
            .is_none_or(|accuracy| accuracy > maximum)
    {
        return false;
    }
    if let Some(start) = filter.start_micros
        && point
            .timestamp
            .normalized_micros
            .is_none_or(|time| time < start)
    {
        return false;
    }
    if let Some(end) = filter.end_micros
        && point
            .timestamp
            .normalized_micros
            .is_none_or(|time| time >= end)
    {
        return false;
    }
    let query = filter.query.trim().to_lowercase();
    if query.is_empty() {
        return true;
    }
    [
        point.label.as_str(),
        point.source.data_source_name.as_str(),
        point.source.category_label.as_str(),
        point.source.evidence_path.as_str(),
        point.provenance.parser.as_str(),
    ]
    .into_iter()
    .any(|value| value.to_lowercase().contains(&query))
}

fn compare_points(left: &PointRecord, right: &PointRecord, sort: PointSort) -> Ordering {
    let order = match sort {
        PointSort::TimeAscending => left
            .timestamp
            .normalized_micros
            .cmp(&right.timestamp.normalized_micros),
        PointSort::TimeDescending => right
            .timestamp
            .normalized_micros
            .cmp(&left.timestamp.normalized_micros),
        PointSort::Label => left.label.to_lowercase().cmp(&right.label.to_lowercase()),
    };
    order.then_with(|| left.id.cmp(&right.id))
}

fn aggregate_facets<'a>(points: impl Iterator<Item = &'a PointRecord>) -> GeoFacets {
    let mut sources = BTreeMap::<(String, String), u64>::new();
    let mut categories = BTreeMap::<(String, String), u64>::new();
    let mut sensitivities = BTreeMap::<Sensitivity, u64>::new();
    for point in points {
        *sources
            .entry((
                point.source.data_source_id.clone(),
                point.source.data_source_name.clone(),
            ))
            .or_default() += 1;
        *categories
            .entry((
                point.source.category_id.clone(),
                point.source.category_label.clone(),
            ))
            .or_default() += 1;
        *sensitivities.entry(point.sensitivity).or_default() += 1;
    }
    GeoFacets {
        sources: sources
            .into_iter()
            .map(|((id, label), count)| FacetValue { id, label, count })
            .take(MAX_FILTER_VALUES)
            .collect(),
        categories: categories
            .into_iter()
            .map(|((id, label), count)| FacetValue { id, label, count })
            .take(MAX_FILTER_VALUES)
            .collect(),
        sensitivities: sensitivities
            .into_iter()
            .map(|(value, count)| FacetValue {
                id: format!("{value:?}").to_lowercase(),
                label: format!("{value:?}"),
                count,
            })
            .collect(),
    }
}

fn point_query_fingerprint(request: &PointPageRequest) -> Result<String, GeoError> {
    let serialized = serde_json::to_vec(&(
        request.bounds,
        &request.filter,
        &request.cluster_id,
        format!("{:?}", request.sort),
    ))
    .map_err(|_| GeoError::InvalidQuery("query cannot be serialized"))?;
    Ok(blake3::hash(&serialized).to_hex().to_string())
}

fn encode_cursor(envelope: &CursorEnvelope) -> Result<String, GeoError> {
    let bytes = serde_json::to_vec(envelope).map_err(|_| GeoError::InvalidCursor)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn decode_cursor(cursor: &str) -> Result<CursorEnvelope, GeoError> {
    if cursor.len() > 2_048 {
        return Err(GeoError::InvalidCursor);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(cursor)
        .map_err(|_| GeoError::InvalidCursor)?;
    serde_json::from_slice(&bytes).map_err(|_| GeoError::InvalidCursor)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Csv,
    GeoJson,
    Gpx,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExportRequest {
    pub format: ExportFormat,
    pub filter: GeoFilter,
    pub bounds: Option<Bounds>,
    pub selected_point_ids: BTreeSet<String>,
    pub include_provenance: bool,
    pub expected_watermark: u64,
    pub maximum_records: usize,
}

impl ExportRequest {
    pub fn validate(&self, current_watermark: u64) -> Result<(), GeoError> {
        self.filter.validate()?;
        if let Some(bounds) = self.bounds {
            bounds.validate()?;
        }
        if self.expected_watermark != current_watermark {
            return Err(GeoError::SnapshotMismatch {
                expected: self.expected_watermark,
                actual: current_watermark,
            });
        }
        if self.maximum_records == 0 || self.maximum_records > MAX_EXPORT_RECORDS {
            return Err(GeoError::ExportLimit);
        }
        if self.selected_point_ids.len() > self.maximum_records {
            return Err(GeoError::ExportLimit);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TilePolicy {
    Schematic,
    Local {
        label: String,
        allowed_url_prefix: String,
        attribution: String,
    },
}

impl TilePolicy {
    pub fn validate(&self) -> Result<(), GeoError> {
        match self {
            Self::Schematic => Ok(()),
            Self::Local {
                label,
                allowed_url_prefix,
                attribution,
            } => {
                if label.is_empty()
                    || attribution.is_empty()
                    || !allowed_url_prefix.starts_with('/')
                    || allowed_url_prefix.starts_with("//")
                    || allowed_url_prefix.contains("..")
                    || allowed_url_prefix.contains(['?', '#'])
                {
                    Err(GeoError::UnsafeTilePolicy)
                } else {
                    Ok(())
                }
            }
        }
    }
}

#[derive(Debug, Error, PartialEq)]
pub enum GeoError {
    #[error("coordinate is outside valid WGS84 bounds")]
    InvalidCoordinate,
    #[error("viewport bounds are invalid")]
    InvalidBounds,
    #[error("motion or accuracy metadata is invalid")]
    InvalidMotion,
    #[error("invalid point record: {0}")]
    InvalidRecord(&'static str),
    #[error("track or route geometry is invalid or exceeds the vertex limit")]
    InvalidPath,
    #[error("invalid geolocation query: {0}")]
    InvalidQuery(&'static str),
    #[error("invalid or corrupt geolocation cursor")]
    InvalidCursor,
    #[error("cursor does not match this geolocation query")]
    CursorQueryMismatch,
    #[error("geolocation snapshot changed; expected {expected}, current {actual}")]
    SnapshotMismatch { expected: u64, actual: u64 },
    #[error("geolocation export exceeds its configured record limit")]
    ExportLimit,
    #[error("map tile policy must be relative, local, and traversal-free")]
    UnsafeTilePolicy,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_point(index: usize, latitude: f64, longitude: f64) -> PointRecord {
        PointRecord {
            id: format!("point-{index:04}"),
            label: format!("Location {index}"),
            coordinate: Coordinate {
                latitude,
                longitude,
                altitude_meters: Some(index as f64),
            },
            motion: Motion {
                accuracy_meters: Some(3.0 + index as f64),
                speed_meters_per_second: None,
                heading_degrees: None,
            },
            timestamp: EvidenceTime {
                normalized_micros: Some(1_700_000_000_000_000 + index as i64 * 1_000_000),
                raw: Some(format!("raw-{index}")),
                source_timezone: Some("UTC".into()),
                source_field: Some("recorded_at".into()),
                precision: Precision::Second,
                inferred: false,
            },
            source: SourceRef {
                data_source_id: if index % 2 == 0 {
                    "source-a"
                } else {
                    "source-b"
                }
                .into(),
                data_source_name: "Phone".into(),
                category_id: if index % 3 == 0 { "photo" } else { "mobile" }.into(),
                category_label: "Location".into(),
                object_id: Some(format!("object-{index}")),
                file_id: None,
                artifact_id: Some(format!("artifact-{index}")),
                evidence_path: format!("/evidence/location-{index}.json"),
            },
            provenance: Provenance {
                parser: "fixture".into(),
                parser_version: Some("1".into()),
                run_id: Some("run-1".into()),
                method: "test".into(),
                source_field: Some("latitude/longitude".into()),
                source_record: Some(format!("row {index}")),
                json_pointer: None,
                byte_offset: None,
            },
            sensitivity: if index % 7 == 0 {
                Sensitivity::Restricted
            } else {
                Sensitivity::Internal
            },
            attributes: BTreeMap::new(),
        }
    }

    #[test]
    fn coordinates_and_motion_fail_closed() {
        let mut point = fixture_point(0, -33.86, 151.2);
        assert_eq!(point.validate(), Ok(()));
        point.coordinate.latitude = 91.0;
        assert_eq!(point.validate(), Err(GeoError::InvalidCoordinate));
        point.coordinate.latitude = 0.0;
        point.motion.accuracy_meters = Some(-1.0);
        assert_eq!(point.validate(), Err(GeoError::InvalidMotion));
    }

    #[test]
    fn bounds_support_the_antimeridian() {
        let bounds = Bounds {
            north: 20.0,
            south: -20.0,
            west: 170.0,
            east: -170.0,
        };
        assert!(bounds.contains(Coordinate {
            latitude: 0.0,
            longitude: 179.0,
            altitude_meters: None
        }));
        assert!(bounds.contains(Coordinate {
            latitude: 0.0,
            longitude: -179.0,
            altitude_meters: None
        }));
        assert!(!bounds.contains(Coordinate {
            latitude: 0.0,
            longitude: 0.0,
            altitude_meters: None
        }));
        assert_eq!(bounds.longitude_span(), 20.0);
        let east = fixture_point(1, 0.0, 179.0);
        let west = fixture_point(2, 0.0, -179.0);
        assert_eq!(minimal_longitude_bounds(&[&east, &west]), (179.0, -179.0));
    }

    #[test]
    fn batch_upsert_is_atomic_and_advances_one_watermark() {
        let mut index = GeolocationIndex::new();
        assert_eq!(
            index.upsert_points([
                fixture_point(0, -33.86, 151.2),
                fixture_point(1, -33.861, 151.201)
            ]),
            Ok(1)
        );
        let invalid = fixture_point(2, 200.0, 0.0);
        assert_eq!(
            index.upsert_points([fixture_point(3, -33.862, 151.202), invalid]),
            Err(GeoError::InvalidCoordinate)
        );
        assert_eq!(index.point_count(), 2);
        assert_eq!(index.watermark(), 1);
    }

    #[test]
    fn viewport_queries_cluster_and_bound_results() {
        let mut index = GeolocationIndex::new();
        index
            .upsert_points((0..300).map(|value| {
                fixture_point(
                    value,
                    -33.9 + value as f64 * 0.0001,
                    151.1 + value as f64 * 0.0001,
                )
            }))
            .unwrap();
        let page = index
            .query_viewport(ViewportRequest {
                bounds: Bounds {
                    north: -33.0,
                    south: -34.5,
                    west: 150.0,
                    east: 152.0,
                },
                zoom: 12,
                filter: GeoFilter::default(),
                max_clusters: 10,
                expected_watermark: Some(1),
            })
            .unwrap();
        assert_eq!(page.total_matching_points, 300);
        assert_eq!(page.points_in_viewport, 300);
        assert!(page.clusters.len() <= 10);
        assert!(!page.facets.sources.is_empty());
        let cluster_id = page.clusters[0].id.clone();
        let detail = index
            .list_points(PointPageRequest {
                bounds: Bounds {
                    north: -33.0,
                    south: -34.5,
                    west: 150.0,
                    east: 152.0,
                },
                filter: GeoFilter::default(),
                cluster_id: Some(cluster_id),
                sort: PointSort::TimeDescending,
                cursor: None,
                expected_watermark: 1,
                limit: 500,
            })
            .unwrap();
        assert_eq!(detail.items.len() as u64, page.clusters[0].point_count);
    }

    #[test]
    fn cursors_are_query_and_watermark_bound() {
        let mut index = GeolocationIndex::new();
        index
            .upsert_points(
                (0..20).map(|value| fixture_point(value, -33.9 + value as f64 * 0.001, 151.1)),
            )
            .unwrap();
        let bounds = Bounds {
            north: -33.0,
            south: -34.5,
            west: 150.0,
            east: 152.0,
        };
        let first = index
            .list_points(PointPageRequest {
                bounds,
                filter: GeoFilter::default(),
                cluster_id: None,
                sort: PointSort::Label,
                cursor: None,
                expected_watermark: 1,
                limit: 5,
            })
            .unwrap();
        assert_eq!(first.items.len(), 5);
        let cursor = first.next_cursor.unwrap();
        let second = index
            .list_points(PointPageRequest {
                bounds,
                filter: GeoFilter::default(),
                cluster_id: None,
                sort: PointSort::Label,
                cursor: Some(cursor.clone()),
                expected_watermark: 1,
                limit: 5,
            })
            .unwrap();
        assert_eq!(second.items.len(), 5);
        assert_ne!(first.items[0].id, second.items[0].id);
        assert_eq!(
            index.list_points(PointPageRequest {
                bounds,
                filter: GeoFilter {
                    query: "different".into(),
                    ..GeoFilter::default()
                },
                cluster_id: None,
                sort: PointSort::Label,
                cursor: Some(cursor),
                expected_watermark: 1,
                limit: 5
            }),
            Err(GeoError::CursorQueryMismatch)
        );
        index
            .upsert_points([fixture_point(99, -33.8, 151.3)])
            .unwrap();
        assert_eq!(
            index.list_points(PointPageRequest {
                bounds,
                filter: GeoFilter::default(),
                cluster_id: None,
                sort: PointSort::Label,
                cursor: None,
                expected_watermark: 1,
                limit: 5
            }),
            Err(GeoError::SnapshotMismatch {
                expected: 1,
                actual: 2
            })
        );
    }

    #[test]
    fn filters_require_normalized_time_and_known_accuracy_when_requested() {
        let mut index = GeolocationIndex::new();
        let mut unknown = fixture_point(0, -33.86, 151.2);
        unknown.timestamp.normalized_micros = None;
        unknown.motion.accuracy_meters = None;
        index
            .upsert_points([unknown, fixture_point(1, -33.861, 151.201)])
            .unwrap();
        let page = index
            .query_viewport(ViewportRequest {
                bounds: Bounds {
                    north: -33.0,
                    south: -34.5,
                    west: 150.0,
                    east: 152.0,
                },
                zoom: 10,
                filter: GeoFilter {
                    start_micros: Some(1),
                    maximum_accuracy_meters: Some(10.0),
                    ..GeoFilter::default()
                },
                max_clusters: 100,
                expected_watermark: Some(1),
            })
            .unwrap();
        assert_eq!(page.total_matching_points, 1);
    }

    #[test]
    fn paths_are_bounded_and_validated() {
        let mut index = GeolocationIndex::new();
        let point = fixture_point(0, -33.86, 151.2);
        let path = PathRecord {
            id: "track-1".into(),
            kind: PathKind::Track,
            label: "Flight".into(),
            source: point.source,
            geometry: vec![
                Coordinate {
                    latitude: -33.86,
                    longitude: 151.2,
                    altitude_meters: None,
                },
                Coordinate {
                    latitude: -33.85,
                    longitude: 151.21,
                    altitude_meters: None,
                },
            ],
            point_count: 200,
            geometry_truncated: true,
            start_micros: Some(1),
            end_micros: Some(2),
            distance_meters: Some(1_200.0),
            sensitivity: Sensitivity::Sensitive,
        };
        assert_eq!(index.upsert_paths([path]), Ok(1));
        assert_eq!(
            index
                .paths_in_viewport(
                    Bounds {
                        north: -33.0,
                        south: -34.5,
                        west: 150.0,
                        east: 152.0
                    },
                    10
                )
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn export_and_tile_policies_are_fail_closed() {
        let request = ExportRequest {
            format: ExportFormat::GeoJson,
            filter: GeoFilter::default(),
            bounds: None,
            selected_point_ids: BTreeSet::new(),
            include_provenance: true,
            expected_watermark: 7,
            maximum_records: 100_000,
        };
        assert_eq!(request.validate(7), Ok(()));
        assert_eq!(
            request.validate(8),
            Err(GeoError::SnapshotMismatch {
                expected: 7,
                actual: 8
            })
        );
        assert_eq!(
            TilePolicy::Local {
                label: "Local".into(),
                allowed_url_prefix: "/api/map-tiles/".into(),
                attribution: "Natural Earth".into()
            }
            .validate(),
            Ok(())
        );
        assert_eq!(
            TilePolicy::Local {
                label: "Remote".into(),
                allowed_url_prefix: "https://tiles.example/".into(),
                attribution: "Remote".into()
            }
            .validate(),
            Err(GeoError::UnsafeTilePolicy)
        );
    }
}
