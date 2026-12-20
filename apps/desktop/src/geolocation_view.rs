//! Offline, bounded native geolocation workspace for indexed `geo.location` artifacts.
//!
//! This module does not read storage, make HTTP requests, draw network tiles, or
//! manufacture tracks from point order. The host queues each `GeoRequest` on its
//! coordinator worker, calls `NativeCore::list_artifacts(&request.case_id,
//! request.query())` there, and returns the *same request* and page to
//! `apply_page` on the UI thread. Queue its optional next request until done.
//! The host validates the active case/source catalog before selecting a scope
//! and before routing `GeoSelection` to the existing bounded Artifacts view.
//! The legacy live adapter loads at most 5,000 raw geo.location artifacts;
//! invalid coordinates count towards that cap, never towards map points.

use std::collections::HashSet;

use eframe::egui::{self, Align, Color32, CornerRadius, FontId, Pos2, RichText, Sense, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};
use martyrdom_api::models::{ArtifactQuery, ArtifactRecord, Page};
use serde_json::{Map, Value};

use crate::theme;

const PAGE_SIZE: u64 = 500;
const MAX_RECORDS: u64 = 5_000;
const MAX_ROWS_PER_FRAME: usize = 100;
const MAX_FACETS: usize = 100;
const GRID_X: u32 = 20;
const GRID_Y: u32 = 15;
const WARNING: Color32 = Color32::from_rgb(225, 174, 83);
const ERROR: Color32 = Color32::from_rgb(225, 101, 101);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeoRequest {
    /// Monotonic even across case/source A → B → A and repeated refreshes.
    pub generation: u128,
    pub case_id: String,
    /// `None` means all sources in *this case*, never an unscoped query.
    pub source_id: Option<String>,
    pub page: u64,
    pub cursor: Option<String>,
}

impl GeoRequest {
    /// The indexed type restriction belongs in the storage query, not in a
    /// client-side scan of all case artifacts. Cursor and page are paired.
    pub fn query(&self) -> ArtifactQuery {
        ArtifactQuery {
            page: Some(self.page),
            page_size: Some(PAGE_SIZE),
            cursor: self.cursor.clone(),
            data_source_id: self.source_id.clone(),
            artifact_type: Some("geo.location".into()),
            // The existing analytics store has no ID sort; its default is the
            // stable event-timestamp + ID tie-breaker under the opaque cursor.
            sort_by: None,
            sort_direction: Some("asc".into()),
            ..ArtifactQuery::default()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeoSelection {
    pub case_id: String,
    pub source_id: String,
    pub artifact_id: String,
}

impl GeoSelection {
    /// Navigating does not authorize opening an evidence pathname. The host
    /// must verify this exact ID in the case/source-scoped artifact page.
    pub fn query(&self) -> ArtifactQuery {
        ArtifactQuery {
            data_source_id: Some(self.source_id.clone()),
            artifact_type: Some("geo.location".into()),
            ..ArtifactQuery::default()
        }
    }
}

#[derive(Debug, Default)]
pub struct GeoUiOutcome {
    pub request: Option<GeoRequest>,
    pub navigate: Option<GeoSelection>,
}

#[derive(Debug, Clone)]
pub struct GeoPoint {
    pub id: String,
    pub case_id: String,
    pub source_id: String,
    pub label: String,
    pub latitude: f64,
    pub longitude: f64,
    pub altitude_m: Option<f64>,
    pub accuracy_m: Option<f64>,
    pub category: String,
    pub sensitivity: String,
    /// Retained exactly as indexed. Only timestamps with explicit RFC3339
    /// offsets participate in UTC filters; local-time text is not inferred.
    pub timestamp: Option<String>,
    timestamp_epoch: Option<i64>,
    pub raw_timestamp: Option<String>,
    pub source_timezone: Option<String>,
    pub evidence_path: String,
    pub parser: String,
    pub parser_version: String,
}

fn object(value: &Value) -> Option<&Map<String, Value>> {
    value.as_object()
}

fn text(map: &Map<String, Value>, names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        map.get(*name)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    })
}

fn numeric(map: &Map<String, Value>, names: &[&str], strict: bool) -> Option<f64> {
    names.iter().find_map(|name| {
        let value = map.get(*name)?;
        let parsed = if strict {
            value.as_f64()
        } else {
            value
                .as_f64()
                .or_else(|| value.as_str()?.trim().parse().ok())
        }?;
        parsed.is_finite().then_some(parsed)
    })
}

impl GeoPoint {
    pub fn from_artifact(artifact: &ArtifactRecord) -> Option<Self> {
        if artifact.artifact_type != "geo.location" {
            return None;
        }
        let details = object(&artifact.details)?;
        let attributes = object(details.get("attributes")?)?;
        // Coordinates must be actual JSON numbers. Strings, null, NaN and
        // out-of-range WGS84 values are not silently coerced into positions.
        let latitude = numeric(attributes, &["latitude", "lat"], true)?;
        let longitude = numeric(attributes, &["longitude", "lon", "lng"], true)?;
        if !(-90.0..=90.0).contains(&latitude) || !(-180.0..=180.0).contains(&longitude) {
            return None;
        }
        let altitude_m = numeric(
            attributes,
            &[
                "altitude_m",
                "altitudeMeters",
                "elevation_m",
                "altitude_msl_m",
                "absolute_altitude_m",
                "relative_altitude_m",
            ],
            false,
        );
        let category = text(
            attributes,
            &[
                "location_kind",
                "locationKind",
                "context_type",
                "contextType",
            ],
        )
        .or_else(|| text(details, &["category"]))
        .unwrap_or_else(|| "location".into());
        let sensitivity = match text(details, &["sensitivity"])
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "private" | "sensitive" => "sensitive",
            "restricted" => "restricted",
            "internal" => "internal",
            "public" | "none" => "public",
            _ => "unknown",
        }
        .to_owned();
        let raw_timestamp = text(
            attributes,
            &[
                "timestamp_raw",
                "timestampRaw",
                "captured_at_raw",
                "capturedAtRaw",
                "event_time_raw",
                "eventTimeRaw",
                "raw_timestamp",
                "rawTimestamp",
            ],
        );
        let source_timezone = text(
            attributes,
            &[
                "source_timezone",
                "sourceTimezone",
                "timestamp_timezone",
                "timestampTimezone",
                "timezone",
                "timestamp_assumption",
                "timestampAssumption",
            ],
        )
        .or_else(|| {
            raw_timestamp.as_ref().and_then(|raw| {
                raw.trim()
                    .ends_with('Z')
                    .then(|| "UTC (explicit Z)".to_owned())
            })
        });
        Some(Self {
            id: artifact.id.clone(),
            case_id: artifact.case_id.clone(),
            source_id: artifact.data_source_id.clone(),
            label: if artifact.title.trim().is_empty() {
                format!("{category} location")
            } else {
                artifact.title.clone()
            },
            latitude,
            longitude,
            altitude_m,
            accuracy_m: numeric(
                attributes,
                &["accuracy_m", "accuracyMeters", "horizontal_accuracy_m"],
                false,
            ),
            category,
            sensitivity,
            timestamp_epoch: artifact.timestamp.as_deref().and_then(parse_rfc3339_epoch),
            timestamp: artifact.timestamp.clone(),
            raw_timestamp,
            source_timezone,
            evidence_path: artifact.source.clone(),
            parser: artifact.parser_id.clone(),
            parser_version: artifact.parser_version.clone(),
        })
    }

    pub fn selection(&self) -> GeoSelection {
        GeoSelection {
            case_id: self.case_id.clone(),
            source_id: self.source_id.clone(),
            artifact_id: self.id.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Bounds {
    pub north: f64,
    pub south: f64,
    pub west: f64,
    pub east: f64,
}

impl Bounds {
    const WORLD: Self = Self {
        north: 85.0,
        south: -85.0,
        west: -180.0,
        east: 180.0,
    };

    fn longitude_span(self) -> f64 {
        if self.west <= self.east {
            self.east - self.west
        } else {
            360.0 - self.west + self.east
        }
    }

    /// Normalized percentages. Crossing the antimeridian retains each side.
    fn project(self, latitude: f64, longitude: f64) -> Option<(f32, f32)> {
        if latitude < self.south || latitude > self.north || !(-180.0..=180.0).contains(&longitude)
        {
            return None;
        }
        let longitude_offset = if self.west <= self.east {
            if longitude < self.west || longitude > self.east {
                return None;
            }
            longitude - self.west
        } else if longitude >= self.west {
            longitude - self.west
        } else if longitude <= self.east {
            180.0 - self.west + longitude + 180.0
        } else {
            return None;
        };
        Some((
            (longitude_offset / self.longitude_span().max(0.000_001)) as f32,
            ((self.north - latitude) / (self.north - self.south).max(0.000_001)) as f32,
        ))
    }

    fn move_view(&mut self, direction: Move) {
        let lat_span = (self.north - self.south).max(0.02);
        let lon_span = self.longitude_span().max(0.02);
        let zoom = match direction {
            Move::ZoomIn => 0.5,
            Move::ZoomOut => 2.0,
            _ => 1.0,
        };
        let next_lat = (lat_span * zoom).clamp(0.01, 170.0);
        let next_lon = (lon_span * zoom).clamp(0.01, 360.0);
        let shift_lat = match direction {
            Move::North => lat_span * 0.25,
            Move::South => -lat_span * 0.25,
            _ => 0.0,
        };
        let shift_lon = match direction {
            Move::East => lon_span * 0.25,
            Move::West => -lon_span * 0.25,
            _ => 0.0,
        };
        let center_lat = ((self.north + self.south) * 0.5 + shift_lat)
            .clamp(-85.0 + next_lat * 0.5, 85.0 - next_lat * 0.5);
        let center_lon = wrap_longitude(self.west + lon_span * 0.5 + shift_lon);
        self.north = center_lat + next_lat * 0.5;
        self.south = center_lat - next_lat * 0.5;
        if next_lon >= 359.999 {
            self.west = -180.0;
            self.east = 180.0;
        } else {
            self.west = wrap_longitude(center_lon - next_lon * 0.5);
            self.east = wrap_longitude(center_lon + next_lon * 0.5);
        }
    }

    fn pan_by_fraction(&mut self, dx_frac: f64, dy_frac: f64) {
        let lat_span = (self.north - self.south).max(0.01);
        let lon_span = self.longitude_span().max(0.01);
        let center_lat = ((self.north + self.south) * 0.5 + dy_frac * lat_span)
            .clamp(-85.0 + lat_span * 0.5, 85.0 - lat_span * 0.5);
        self.north = center_lat + lat_span * 0.5;
        self.south = center_lat - lat_span * 0.5;
        if lon_span < 359.999 {
            let center_lon = wrap_longitude(self.west + lon_span * 0.5 - dx_frac * lon_span);
            self.west = wrap_longitude(center_lon - lon_span * 0.5);
            self.east = wrap_longitude(center_lon + lon_span * 0.5);
        }
    }

    fn zoom_by(&mut self, factor: f64) {
        let lat_span = (self.north - self.south).max(0.01);
        let lon_span = self.longitude_span().max(0.01);
        let next_lat = (lat_span * factor).clamp(0.01, 170.0);
        let next_lon = (lon_span * factor).clamp(0.01, 360.0);
        let center_lat = ((self.north + self.south) * 0.5)
            .clamp(-85.0 + next_lat * 0.5, 85.0 - next_lat * 0.5);
        let center_lon = wrap_longitude(self.west + lon_span * 0.5);
        self.north = center_lat + next_lat * 0.5;
        self.south = center_lat - next_lat * 0.5;
        if next_lon >= 359.999 {
            self.west = -180.0;
            self.east = 180.0;
        } else {
            self.west = wrap_longitude(center_lon - next_lon * 0.5);
            self.east = wrap_longitude(center_lon + next_lon * 0.5);
        }
    }

    fn fit_points(&mut self, points: &[GeoPoint], indices: &[usize]) {
        if indices.is_empty() {
            *self = Self::WORLD;
            return;
        }
        let mut min_lat = f64::INFINITY;
        let mut max_lat = f64::NEG_INFINITY;
        let mut min_lon = f64::INFINITY;
        let mut max_lon = f64::NEG_INFINITY;
        for &idx in indices {
            if let Some(p) = points.get(idx) {
                min_lat = min_lat.min(p.latitude);
                max_lat = max_lat.max(p.latitude);
                min_lon = min_lon.min(p.longitude);
                max_lon = max_lon.max(p.longitude);
            }
        }
        if !min_lat.is_finite() {
            *self = Self::WORLD;
            return;
        }
        let lat_span = (max_lat - min_lat).max(0.25);
        let lon_span = (max_lon - min_lon).max(0.4);
        let pad_lat = (lat_span * 0.25).clamp(0.08, 15.0);
        let pad_lon = (lon_span * 0.25).clamp(0.12, 25.0);
        self.north = (max_lat + pad_lat).min(85.0);
        self.south = (min_lat - pad_lat).max(-85.0);
        self.west = (min_lon - pad_lon).max(-180.0);
        self.east = (max_lon + pad_lon).min(180.0);
    }
}

fn wrap_longitude(value: f64) -> f64 {
    let normalized = (value + 180.0).rem_euclid(360.0) - 180.0;
    if normalized == -180.0 && value > 0.0 {
        180.0
    } else {
        normalized
    }
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
enum Move {
    North,
    South,
    East,
    West,
    ZoomIn,
    ZoomOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    Map,
    Split,
    Table,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Filter {
    query: String,
    source: String,
    category: String,
    sensitivity: String,
    accuracy_max: Option<f64>,
    /// Exact UTC `YYYY-MM-DDTHH:MM:SSZ` bounds; empty means unfiltered.
    start_utc: String,
    end_utc: String,
}

impl Filter {
    fn predicate(&self) -> impl Fn(&GeoPoint) -> bool + '_ {
        let start = parse_rfc3339_epoch(&self.start_utc);
        let end = parse_rfc3339_epoch(&self.end_utc);
        let query = self.query.to_lowercase();
        move |point| self.matches(point, start, end, &query)
    }

    fn matches(&self, point: &GeoPoint, start: Option<i64>, end: Option<i64>, query: &str) -> bool {
        if !self.source.is_empty() && point.source_id != self.source {
            return false;
        }
        if !self.category.is_empty() && point.category != self.category {
            return false;
        }
        if !self.sensitivity.is_empty() && point.sensitivity != self.sensitivity {
            return false;
        }
        if self
            .accuracy_max
            .is_some_and(|max| point.accuracy_m.is_none_or(|value| value > max))
        {
            return false;
        }
        if !self.start_utc.is_empty() || !self.end_utc.is_empty() {
            let Some(timestamp) = point.timestamp_epoch else {
                return false;
            };
            // Convert only explicit Z/offset timestamps to UTC; raw local
            // clock text with absent timezone is never treated as an instant.
            if start.is_some_and(|start| timestamp < start)
                || end.is_some_and(|end| timestamp >= end)
            {
                return false;
            }
        }
        if !self.query.is_empty() {
            if ![
                &point.label,
                &point.evidence_path,
                &point.category,
                &point.source_id,
            ]
            .iter()
            .any(|field| field.to_lowercase().contains(query))
            {
                return false;
            }
        }
        true
    }
}

#[derive(Debug)]
struct LocationFacets {
    sources: Vec<String>,
    categories: Vec<String>,
    truncated: bool,
}

#[derive(Debug, Default)]
struct MatchingCache {
    key: Option<(u128, usize, Filter)>,
    version: u64,
    indices: Vec<usize>,
}

#[derive(Debug, Default)]
struct ViewportCache {
    key: Option<(u64, Bounds, Option<(u32, u32)>, bool)>,
    rows: Vec<usize>,
    visible_count: usize,
}

#[derive(Debug)]
struct ClusterCache {
    key: Option<(u64, Bounds)>,
    clusters: [(usize, f32, f32); (GRID_X * GRID_Y) as usize],
}

impl Default for ClusterCache {
    fn default() -> Self {
        Self {
            key: None,
            clusters: [(0, 0.0, 0.0); (GRID_X * GRID_Y) as usize],
        }
    }
}

#[derive(Debug)]
pub struct GeolocationView {
    facets: Option<LocationFacets>,
    scope: Option<(String, Option<String>)>,
    generation: u128,
    pending: Option<GeoRequest>,
    points: Vec<GeoPoint>,
    seen_ids: HashSet<String>,
    seen_cursors: HashSet<String>,
    watermark: Option<u64>,
    total: Option<u64>,
    scanned: u64,
    invalid: u64,
    capped: bool,
    complete: bool,
    error: Option<String>,
    bounds: Bounds,
    mode: ViewMode,
    filters_open: bool,
    filter: Filter,
    draft_query: String,
    selected_id: Option<String>,
    selected_cluster: Option<(u32, u32)>,
    row_page: usize,
    matching_cache: MatchingCache,
    viewport_cache: ViewportCache,
    cluster_cache: ClusterCache,
}

impl Default for GeolocationView {
    fn default() -> Self {
        Self {
            scope: None,
            generation: 0,
            pending: None,
            facets: None,
            points: vec![],
            seen_ids: HashSet::new(),
            seen_cursors: HashSet::new(),
            watermark: None,
            total: None,
            scanned: 0,
            invalid: 0,
            capped: false,
            complete: false,
            error: None,
            bounds: Bounds::WORLD,
            mode: ViewMode::Split,
            filters_open: false,
            filter: Filter::default(),
            draft_query: String::new(),
            selected_id: None,
            selected_cluster: None,
            row_page: 0,
            matching_cache: MatchingCache::default(),
            viewport_cache: ViewportCache::default(),
            cluster_cache: ClusterCache::default(),
        }
    }
}

impl GeolocationView {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn scope(&self) -> Option<(&str, Option<&str>)> {
        self.scope
            .as_ref()
            .map(|(case, source)| (case.as_str(), source.as_deref()))
    }

    pub fn points(&self) -> &[GeoPoint] {
        &self.points
    }
    pub fn invalid_count(&self) -> u64 {
        self.invalid
    }
    pub fn scanned_count(&self) -> u64 {
        self.scanned
    }
    pub fn is_capped(&self) -> bool {
        self.capped
    }
    pub fn is_complete(&self) -> bool {
        self.complete && self.error.is_none() && self.pending.is_none()
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
    pub fn pending_request(&self) -> Option<&GeoRequest> {
        self.pending.as_ref()
    }

    fn bump_generation(&mut self) {
        self.generation = self
            .generation
            .checked_add(1)
            .expect("geolocation request generation exhausted");
    }

    /// Must also be invoked before deleting a case or changing workspaces.
    pub fn clear(&mut self) {
        self.bump_generation();
        self.scope = None;
        self.reset_snapshot();
        self.bounds = Bounds::WORLD;
        self.filter = Filter::default();
        self.draft_query.clear();
    }

    fn reset_snapshot(&mut self) {
        self.pending = None;
        self.points.clear();
        self.facets = None;
        self.seen_ids.clear();
        self.seen_cursors.clear();
        self.watermark = None;
        self.total = None;
        self.scanned = 0;
        self.invalid = 0;
        self.capped = false;
        self.complete = false;
        self.error = None;
        self.selected_id = None;
        self.selected_cluster = None;
        self.row_page = 0;
        self.matching_cache.key = None;
        self.matching_cache.indices.clear();
        self.viewport_cache.key = None;
        self.viewport_cache.rows.clear();
        self.viewport_cache.visible_count = 0;
        self.cluster_cache.key = None;
    }

    pub fn select_scope(&mut self, case_id: &str, source_id: Option<&str>) -> Option<GeoRequest> {
        let requested = (case_id.to_owned(), source_id.map(str::to_owned));
        if self.scope.as_ref() == Some(&requested) {
            return None;
        }
        self.clear();
        if case_id.is_empty() || source_id.is_some_and(str::is_empty) {
            self.error = Some("Select a valid case and source.".into());
            return None;
        }
        self.scope = Some(requested);
        self.refresh()
    }

    pub fn refresh(&mut self) -> Option<GeoRequest> {
        let (case_id, source_id) = self.scope.as_ref()?.clone();
        self.bump_generation();
        self.reset_snapshot();
        let request = GeoRequest {
            generation: self.generation,
            case_id,
            source_id,
            page: 1,
            cursor: None,
        };
        self.pending = Some(request.clone());
        Some(request)
    }

    fn reject_current(&mut self, message: impl Into<String>) {
        let message = message.into();
        self.reset_snapshot();
        self.error = Some(message);
    }

    /// Echo the exact request. Returns a bounded next page, never an all-record
    /// UI read. Any inconsistent page fails closed rather than displaying a
    /// fabricated complete/empty snapshot.
    pub fn apply_page(
        &mut self,
        request: &GeoRequest,
        page: Page<ArtifactRecord>,
    ) -> Option<GeoRequest> {
        if self.pending.as_ref() != Some(request)
            || self.scope.as_ref() != Some(&(request.case_id.clone(), request.source_id.clone()))
        {
            return None;
        }
        self.pending = None;
        let remaining = MAX_RECORDS.saturating_sub(self.scanned);
        if page.page != request.page
            || page.page_size != PAGE_SIZE
            || page.items.len() as u64 > PAGE_SIZE
            || page.items.len() as u64 > remaining
            || page.total < self.scanned + page.items.len() as u64
            || page.items.is_empty() && page.next_cursor.is_some()
            || page
                .next_cursor
                .as_ref()
                .is_some_and(|cursor| cursor.is_empty() || cursor.len() > 8192)
            || self
                .watermark
                .is_some_and(|watermark| watermark != page.as_of_watermark)
            || self.total.is_some_and(|total| total != page.total)
            || page.as_of_watermark == 0 && page.next_cursor.is_some()
            || page.next_cursor.is_none() && self.scanned + (page.items.len() as u64) < page.total
            || page.next_cursor.is_some() && self.scanned + (page.items.len() as u64) >= page.total
        {
            self.reject_current("Geolocation artifact pages changed, were incomplete, or lacked a stable watermark. Retry from a new snapshot.");
            return None;
        }
        self.watermark = Some(page.as_of_watermark);
        self.total = Some(page.total);
        self.facets = None;
        for artifact in page.items {
            if artifact.case_id != request.case_id
                || request
                    .source_id
                    .as_ref()
                    .is_some_and(|source| source != &artifact.data_source_id)
                || artifact.artifact_type != "geo.location"
                || artifact.id.is_empty()
                || !self.seen_ids.insert(artifact.id.clone())
            {
                self.reject_current(
                    "Geolocation artifact had the wrong case, source, type, or a duplicate ID.",
                );
                return None;
            }
            self.scanned += 1;
            match GeoPoint::from_artifact(&artifact) {
                Some(point) => self.points.push(point),
                None => self.invalid += 1,
            }
        }
        if self.scanned >= MAX_RECORDS {
            self.capped = page.next_cursor.is_some() || page.total > self.scanned;
            self.complete = true;
            return None;
        }
        if let Some(cursor) = page.next_cursor {
            if !self.seen_cursors.insert(cursor.clone()) {
                self.reject_current("Geolocation artifact pagination repeated a cursor.");
                return None;
            }
            self.bump_generation();
            let next = GeoRequest {
                generation: self.generation,
                case_id: request.case_id.clone(),
                source_id: request.source_id.clone(),
                page: request.page + 1,
                cursor: Some(cursor),
            };
            self.pending = Some(next.clone());
            Some(next)
        } else {
            self.complete = true;
            None
        }
    }

    pub fn apply_error(&mut self, request: &GeoRequest, error: impl ToString) -> bool {
        if self.pending.as_ref() != Some(request) {
            return false;
        }
        self.reject_current(format!(
            "Geolocation snapshot unavailable: {}",
            error.to_string()
        ));
        true
    }

    pub fn selected(&self) -> Option<&GeoPoint> {
        if !self.is_complete() {
            return None;
        }
        let id = self.selected_id.as_deref()?;
        self.points.iter().find(|point| point.id == id)
    }

    pub fn select_point(&mut self, id: &str) -> Option<GeoSelection> {
        if !self.is_complete() {
            return None;
        }
        let point = self.points.iter().find(|point| point.id == id)?;
        self.selected_id = Some(point.id.clone());
        Some(point.selection())
    }

    fn matching_points(&self) -> Vec<usize> {
        let matches = self.filter.predicate();
        self.points
            .iter()
            .enumerate()
            .filter_map(|(index, point)| matches(point).then_some(index))
            .collect()
    }

    #[cfg(test)]
    fn visible_points(&self) -> Vec<usize> {
        self.viewport_rows(&self.matching_points())
    }

    fn viewport_indices<'a>(&'a self, matching: &'a [usize]) -> impl Iterator<Item = usize> + 'a {
        matching
            .iter()
            .map(|&index| (index, &self.points[index]))
            .filter(|(_, point)| {
                self.bounds
                    .project(point.latitude, point.longitude)
                    .is_some()
            })
            .filter(|(_, point)| {
                self.selected_cluster
                    .is_none_or(|cell| self.cell(point) == Some(cell))
            })
            .map(|(index, _)| index)
    }

    fn viewport_rows(&self, matching: &[usize]) -> Vec<usize> {
        let mut rows = self.viewport_indices(matching).collect::<Vec<_>>();
        rows.sort_unstable_by(|left, right| {
            let left = &self.points[*left];
            let right = &self.points[*right];
            right
                .timestamp
                .cmp(&left.timestamp)
                .then_with(|| left.id.cmp(&right.id))
        });
        rows
    }

    fn ensure_matching_cache(&mut self) -> u64 {
        let hit = self
            .matching_cache
            .key
            .as_ref()
            .is_some_and(|(gen_id, len, filter)| {
                *gen_id == self.generation && *len == self.points.len() && *filter == self.filter
            });
        if !hit {
            self.matching_cache.indices = self.matching_points();
            self.matching_cache.version = self.matching_cache.version.wrapping_add(1);
            self.matching_cache.key = Some((self.generation, self.points.len(), self.filter.clone()));
            self.viewport_cache.key = None;
            self.cluster_cache.key = None;
        }
        self.matching_cache.version
    }

    fn ensure_viewport_cache(&mut self, matching_version: u64, need_rows: bool) {
        let hit = self
            .viewport_cache
            .key
            .is_some_and(|(ver, bounds, cluster, has_rows)| {
                ver == matching_version
                    && bounds == self.bounds
                    && cluster == self.selected_cluster
                    && (!need_rows || has_rows)
            });
        if hit {
            return;
        }
        if need_rows {
            let rows = self.viewport_rows(&self.matching_cache.indices);
            self.viewport_cache.visible_count = rows.len();
            self.viewport_cache.rows = rows;
        } else {
            self.viewport_cache.visible_count =
                self.viewport_indices(&self.matching_cache.indices).count();
            self.viewport_cache.rows.clear();
        }
        self.viewport_cache.key = Some((
            matching_version,
            self.bounds,
            self.selected_cluster,
            need_rows,
        ));
    }

    fn cell(&self, point: &GeoPoint) -> Option<(u32, u32)> {
        let (x, y) = self.bounds.project(point.latitude, point.longitude)?;
        Some((
            ((x * GRID_X as f32).floor() as u32).min(GRID_X - 1),
            ((y * GRID_Y as f32).floor() as u32).min(GRID_Y - 1),
        ))
    }

    fn facet_values(&self, field: fn(&GeoPoint) -> &str) -> (Vec<String>, bool) {
        let mut values = self.points.iter().map(field).collect::<Vec<_>>();
        values.sort_unstable();
        values.dedup();
        let truncated = values.len() > MAX_FACETS;
        (
            values
                .into_iter()
                .take(MAX_FACETS)
                .map(str::to_owned)
                .collect(),
            truncated,
        )
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) -> GeoUiOutcome {
        let pane = ui.available_size();
        egui::ScrollArea::vertical()
            .id_salt("geo-workspace")
            .auto_shrink([false, false])
            .show(ui, |ui| self.content(ui, pane))
            .inner
    }

    fn content(&mut self, ui: &mut egui::Ui, pane: Vec2) -> GeoUiOutcome {
        let compact = pane.x < 700. || pane.y < 580.;
        let mut outcome = GeoUiOutcome::default();

        // Top action strip matching the rest of the native workbench
        let filters_active = self.filter != Filter::default();
        let mut fit_points_clicked = false;
        theme::strip(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.strong("Geolocation");
                if self.complete && self.error.is_none() && self.pending.is_none() {
                    let stats = format!(
                        "{} located · {} invalid · {} raw · watermark {}",
                        self.points.len(),
                        self.invalid,
                        self.scanned,
                        self.watermark.unwrap_or(0)
                    );
                    ui.weak(format!("{} located", self.points.len()))
                        .on_hover_text(stats);
                }
                ui.separator();
                for (mode, label) in [
                    (ViewMode::Split, "Split"),
                    (ViewMode::Map, "Map"),
                    (ViewMode::Table, "Table"),
                ] {
                    ui.selectable_value(&mut self.mode, mode, label);
                }
                ui.separator();
                let filter_label = if filters_active {
                    "Filters · active"
                } else {
                    "Filters"
                };
                if ui
                    .add(egui::Button::selectable(
                        self.filters_open || filters_active,
                        filter_label,
                    ))
                    .on_hover_text("Show or hide location filters (search, category, sensitivity, accuracy, UTC window)")
                    .clicked()
                {
                    self.filters_open = !self.filters_open;
                }
                if self.mode != ViewMode::Table && !self.points.is_empty() {
                    if ui
                        .button("Fit points")
                        .on_hover_text("Zoom map to frame all matching points")
                        .clicked()
                    {
                        fit_points_clicked = true;
                    }
                }
                if ui
                    .button("Refresh")
                    .on_hover_text("Reload location snapshot from the index")
                    .clicked()
                {
                    outcome.request = self.refresh();
                }
            });
        });

        if self.scope.is_none() {
            theme::placeholder(
                ui,
                "Select a verified case",
                "Open a case to inspect indexed geo.location coordinates and map clusters.",
                true,
                24.,
            );
            return outcome;
        }
        if let Some(error) = self.error.clone() {
            let mut retry_clicked = false;
            theme::panel().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.colored_label(ERROR, &error);
                if ui.button("Retry from a new snapshot").clicked() {
                    retry_clicked = true;
                }
            });
            if retry_clicked {
                outcome.request = self.refresh();
            }
            return outcome;
        }
        if self.pending.is_some() {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(16.));
                ui.label(format!(
                    "Loading bounded geo.location pages: {} / {} raw records...",
                    self.scanned, MAX_RECORDS
                ));
            });
            return outcome;
        }
        if !self.complete {
            theme::placeholder(
                ui,
                "Geolocation snapshot not loaded",
                "Press Refresh to load indexed location records.",
                true,
                24.,
            );
            return outcome;
        }

        if self.capped || self.invalid > 0 || (self.watermark == Some(0) && self.scanned > 0) {
            theme::panel().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                if self.capped {
                    ui.colored_label(
                        WARNING,
                        format!(
                            "Incomplete coverage: retained the first {MAX_RECORDS} of {} geo.location records.",
                            self.total.unwrap_or(0)
                        ),
                    );
                }
                if self.invalid > 0 {
                    ui.colored_label(
                        WARNING,
                        format!(
                            "{} geo.location records had invalid or out-of-range WGS84 coordinates and were omitted from the map.",
                            self.invalid
                        ),
                    );
                }
                if self.watermark == Some(0) && self.scanned > 0 {
                    ui.colored_label(
                        WARNING,
                        "Single-page response has no nonzero watermark; use Refresh for current data.",
                    );
                }
            });
        }

        let original = self.filter.clone();
        if self.filters_open {
            theme::panel().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                self.filters_ui(ui);
            });
        }
        if original != self.filter {
            self.selected_cluster = None;
            self.selected_id = None;
            self.row_page = 0;
        }
        let invalid_time = [&self.filter.start_utc, &self.filter.end_utc]
            .iter()
            .any(|time| !time.is_empty() && !utc_filter_time(time))
            || (!self.filter.start_utc.is_empty()
                && !self.filter.end_utc.is_empty()
                && self.filter.start_utc >= self.filter.end_utc);
        if invalid_time {
            ui.colored_label(
                ERROR,
                "Use UTC timestamps YYYY-MM-DDTHH:MM:SSZ with start before end.",
            );
            return outcome;
        }

        let matching_version = self.ensure_matching_cache();
        if fit_points_clicked {
            self.bounds
                .fit_points(&self.points, &self.matching_cache.indices);
            self.selected_cluster = None;
            self.row_page = 0;
            self.viewport_cache.key = None;
            self.cluster_cache.key = None;
        }
        let total_matching = self.matching_cache.indices.len();
        self.ensure_viewport_cache(matching_version, self.mode != ViewMode::Map);
        let visible = self.viewport_cache.visible_count;

        if self.mode != ViewMode::Table {
            self.render_map(ui, pane.y, compact, None, Some(matching_version));
        }
        if self.mode != ViewMode::Map {
            self.ensure_viewport_cache(matching_version, true);
            self.table_ui(ui, total_matching, visible, &mut outcome);
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.weak(format!(
                    "{total_matching} matching · {visible} in viewport · Offline schematic only (no network tiles)"
                ));
            });
        }
        outcome
    }

    fn filters_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            let entry = ui.add(
                egui::TextEdit::singleline(&mut self.draft_query)
                    .hint_text("Search label, path, category or source")
                    .desired_width(240.0),
            );
            let apply = ui.button("Apply").clicked();
            if apply
                || (entry.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter)))
            {
                self.filter.query = self.draft_query.chars().take(512).collect();
                self.selected_cluster = None;
                self.selected_id = None;
                self.row_page = 0;
            }
            if ui
                .add_enabled(
                    self.filter != Filter::default() || !self.draft_query.is_empty(),
                    egui::Button::new("Clear filters"),
                )
                .clicked()
            {
                self.filter = Filter::default();
                self.draft_query.clear();
                self.selected_cluster = None;
                self.selected_id = None;
                self.row_page = 0;
            }
        });
        // Dropdowns describe all retained points, independent of filters and zoom.
        if self.facets.is_none() {
            let (sources, source_truncated) = self.facet_values(|point| &point.source_id);
            let (categories, category_truncated) = self.facet_values(|point| &point.category);
            self.facets = Some(LocationFacets {
                sources,
                categories,
                truncated: source_truncated || category_truncated,
            });
        }
        let facets = self.facets.as_ref().unwrap();
        ui.horizontal_wrapped(|ui| {
            if self
                .scope
                .as_ref()
                .is_some_and(|(_, source)| source.is_none())
            {
                egui::ComboBox::from_label("Source")
                    .width(120.)
                    .truncate()
                    .selected_text(if self.filter.source.is_empty() {
                        "All"
                    } else {
                        &self.filter.source
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.filter.source, String::new(), "All");
                        for source in &facets.sources {
                            ui.selectable_value(&mut self.filter.source, source.clone(), source);
                        }
                    });
            }
            egui::ComboBox::from_label("Category")
                .width(120.)
                .truncate()
                .selected_text(if self.filter.category.is_empty() {
                    "All"
                } else {
                    &self.filter.category
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.filter.category, String::new(), "All");
                    for category in &facets.categories {
                        ui.selectable_value(&mut self.filter.category, category.clone(), category);
                    }
                });
            egui::ComboBox::from_label("Sensitivity")
                .width(96.)
                .selected_text(if self.filter.sensitivity.is_empty() {
                    "All"
                } else {
                    &self.filter.sensitivity
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.filter.sensitivity, String::new(), "All");
                    for sensitivity in ["public", "internal", "sensitive", "restricted", "unknown"]
                    {
                        ui.selectable_value(
                            &mut self.filter.sensitivity,
                            sensitivity.into(),
                            sensitivity,
                        );
                    }
                });
            egui::ComboBox::from_label("Max accuracy")
                .width(96.)
                .selected_text(
                    self.filter
                        .accuracy_max
                        .map_or("Any".into(), |max| format!("{max} m")),
                )
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.filter.accuracy_max, None, "Any");
                    for max in [5.0, 20.0, 100.0, 1_000.0] {
                        ui.selectable_value(
                            &mut self.filter.accuracy_max,
                            Some(max),
                            format!("{max} m"),
                        );
                    }
                });
        });
        if facets.truncated {
            ui.colored_label(
                WARNING,
                "More than 100 distinct source/category values; showing the first 100.",
            );
        }
        ui.horizontal_wrapped(|ui| {
            ui.small("UTC start:");
            ui.add(
                egui::TextEdit::singleline(&mut self.filter.start_utc)
                    .hint_text("YYYY-MM-DDTHH:MM:SSZ")
                    .desired_width(172.),
            );
            ui.small("UTC end:");
            ui.add(
                egui::TextEdit::singleline(&mut self.filter.end_utc)
                    .hint_text("YYYY-MM-DDTHH:MM:SSZ")
                    .desired_width(172.),
            );
        });
    }

    #[cfg(test)]
    fn map_ui(&mut self, ui: &mut egui::Ui, pane_height: f32, compact: bool, matching: &[usize]) {
        self.render_map(ui, pane_height, compact, Some(matching), None);
    }

    fn render_map(
        &mut self,
        ui: &mut egui::Ui,
        pane_height: f32,
        compact: bool,
        explicit_matching: Option<&[usize]>,
        matching_version: Option<u64>,
    ) {
        theme::panel().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                for (direction, label, tip) in [
                    (Move::ZoomIn, "+", "Zoom in"),
                    (Move::ZoomOut, "-", "Zoom out"),
                ] {
                    if ui.button(label).on_hover_text(tip).clicked() {
                        self.bounds.move_view(direction);
                        self.selected_cluster = None;
                        self.selected_id = None;
                        self.row_page = 0;
                        self.viewport_cache.key = None;
                        self.cluster_cache.key = None;
                    }
                }
                if ui.button("World").on_hover_text("Reset map to full world extent").clicked() {
                    self.bounds = Bounds::WORLD;
                    self.selected_cluster = None;
                    self.selected_id = None;
                    self.row_page = 0;
                    self.viewport_cache.key = None;
                    self.cluster_cache.key = None;
                }
                let extent = format!(
                    "Lat {:.2} to {:.2} · Lon {:.2} to {:.2}",
                    self.bounds.south, self.bounds.north, self.bounds.west, self.bounds.east
                );
                if compact {
                    ui.weak("Drag to pan · Scroll to zoom").on_hover_text(extent);
                } else {
                    ui.weak(extent);
                    ui.separator();
                    ui.weak("Drag to pan · Scroll to zoom · Offline schematic");
                }
            });

            let width = ui.available_width().max(220.0);
            let height = if compact && self.mode == ViewMode::Split {
                (pane_height - 290.).clamp(120., 210.)
            } else if compact {
                (pane_height - 190.).clamp(160., 360.)
            } else if self.mode == ViewMode::Split {
                250.0
            } else {
                (pane_height - 160.).clamp(280., 540.)
            };
            let (rect, response) =
                ui.allocate_exact_size(Vec2::new(width, height), Sense::click_and_drag());

            // Interactive mouse drag pan + wheel zoom
            if response.dragged_by(egui::PointerButton::Primary) {
                let delta = response.drag_delta();
                if delta.length_sq() > 0.01 && rect.width() > 1.0 && rect.height() > 1.0 {
                    self.bounds.pan_by_fraction(
                        f64::from(delta.x / rect.width()),
                        f64::from(delta.y / rect.height()),
                    );
                    self.selected_cluster = None;
                    self.row_page = 0;
                    self.viewport_cache.key = None;
                    self.cluster_cache.key = None;
                }
            }
            if response.hovered() {
                let scroll_y = ui.input(|i| i.smooth_scroll_delta.y);
                if scroll_y.abs() > 0.2 {
                    let factor = if scroll_y > 0.0 { 0.82 } else { 1.22 };
                    self.bounds.zoom_by(factor);
                    self.selected_cluster = None;
                    self.row_page = 0;
                    self.viewport_cache.key = None;
                    self.cluster_cache.key = None;
                }
            }

            let painter = ui.painter_at(rect);
            painter.rect_filled(rect, CornerRadius::same(4), Color32::from_rgb(23, 33, 42));

            // Graticule lines with degree labels
            let grid_stroke = Stroke::new(1.0, Color32::from_rgb(37, 52, 65));
            let label_font = FontId::proportional(9.5);
            let label_color = Color32::from_rgb(104, 126, 145);
            for lat in [-60.0, -30.0, 0.0, 30.0, 60.0] {
                if lat > self.bounds.south && lat < self.bounds.north {
                    let y = rect.top()
                        + rect.height()
                            * ((self.bounds.north - lat) / (self.bounds.north - self.bounds.south))
                                as f32;
                    let stroke = if lat == 0.0 {
                        Stroke::new(1.0, Color32::from_rgb(52, 72, 89))
                    } else {
                        grid_stroke
                    };
                    painter.line_segment([Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)], stroke);
                    let txt = if lat > 0.0 {
                        format!("{}N", lat as i32)
                    } else if lat < 0.0 {
                        format!("{}S", (-lat) as i32)
                    } else {
                        "0".into()
                    };
                    painter.text(
                        Pos2::new(rect.left() + 4.0, y - 2.0),
                        egui::Align2::LEFT_BOTTOM,
                        txt,
                        label_font.clone(),
                        label_color,
                    );
                }
            }
            for lon in [-120.0, -60.0, 0.0, 60.0, 120.0] {
                if let Some((fx, _)) = self.bounds.project((self.bounds.north + self.bounds.south) * 0.5, lon) {
                    let x = rect.left() + rect.width() * fx;
                    painter.line_segment([Pos2::new(x, rect.top()), Pos2::new(x, rect.bottom())], grid_stroke);
                    let txt = if lon > 0.0 {
                        format!("{}E", lon as i32)
                    } else if lon < 0.0 {
                        format!("{}W", (-lon) as i32)
                    } else {
                        "0".into()
                    };
                    painter.text(
                        Pos2::new(x + 3.0, rect.top() + 3.0),
                        egui::Align2::LEFT_TOP,
                        txt,
                        label_font.clone(),
                        label_color,
                    );
                }
            }

            // Offline schematic continent coastlines (100% static, zero network calls)
            draw_offline_continents(&painter, rect, self.bounds);

            let recompute = match matching_version {
                Some(ver) => self.cluster_cache.key != Some((ver, self.bounds)),
                None => true,
            };
            if recompute {
                let matching = explicit_matching.unwrap_or(&self.matching_cache.indices);
                let mut clusters = [(0usize, 0f32, 0f32); (GRID_X * GRID_Y) as usize];
                for &index in matching {
                    let point = &self.points[index];
                    let Some((x, y)) = self.bounds.project(point.latitude, point.longitude) else {
                        continue;
                    };
                    let cell = (
                        ((x * GRID_X as f32).floor() as u32).min(GRID_X - 1),
                        ((y * GRID_Y as f32).floor() as u32).min(GRID_Y - 1),
                    );
                    let cluster = &mut clusters[(cell.0 * GRID_Y + cell.1) as usize];
                    cluster.0 += 1;
                    cluster.1 += x;
                    cluster.2 += y;
                }
                self.cluster_cache.clusters = clusters;
                self.cluster_cache.key = matching_version.map(|ver| (ver, self.bounds));
            }

            let hover = response.hover_pos();
            let mut nearest: Option<((u32, u32), f32, usize)> = None;
            for (index, &(count, x, y)) in self.cluster_cache.clusters.iter().enumerate() {
                if count == 0 {
                    continue;
                }
                let cell = (index as u32 / GRID_Y, index as u32 % GRID_Y);
                let location = Pos2::new(
                    rect.left() + rect.width() * x / count as f32,
                    rect.top() + rect.height() * y / count as f32,
                );
                let radius = if count >= 10 {
                    10.5
                } else if count > 1 {
                    8.0
                } else {
                    5.0
                };
                let selected_cluster = self.selected_cluster == Some(cell);
                let color = if selected_cluster {
                    Color32::from_rgb(245, 198, 92)
                } else {
                    theme::ACCENT
                };
                painter.circle(
                    location,
                    radius,
                    color,
                    Stroke::new(1.5, Color32::from_rgb(20, 28, 36)),
                );
                if count > 1 {
                    painter.text(
                        location,
                        egui::Align2::CENTER_CENTER,
                        count.to_string(),
                        FontId::proportional(10.0),
                        Color32::from_rgb(16, 22, 28),
                    );
                }
                if let Some(pointer) = hover {
                    let distance = pointer.distance_sq(location);
                    if distance < 22.0_f32.powi(2)
                        && nearest.is_none_or(|(_, current, _)| distance < current)
                    {
                        nearest = Some((cell, distance, count));
                    }
                }
            }
            if let Some((cell, _, count)) = nearest {
                response
                    .clone()
                    .on_hover_text(format!("{count} retained locations · click to filter table"));
                if response.clicked() {
                    self.selected_cluster = if self.selected_cluster == Some(cell) {
                        None
                    } else {
                        Some(cell)
                    };
                    self.selected_id = None;
                    self.row_page = 0;
                    self.viewport_cache.key = None;
                }
            }
            if let Some(point) = self.selected() {
                if let Some((x, y)) = self.bounds.project(point.latitude, point.longitude) {
                    let location = Pos2::new(
                        rect.left() + rect.width() * x,
                        rect.top() + rect.height() * y,
                    );
                    painter.circle_stroke(location, 12.0, Stroke::new(2.0, Color32::WHITE));
                }
            }
            painter.rect_stroke(
                rect,
                CornerRadius::same(4),
                Stroke::new(1.0, theme::BORDER),
                egui::StrokeKind::Inside,
            );
        });
    }

    fn table_ui(
        &mut self,
        ui: &mut egui::Ui,
        total_matching: usize,
        visible: usize,
        outcome: &mut GeoUiOutcome,
    ) {
        let row_count = self.viewport_cache.rows.len();
        let last_page = row_count.saturating_sub(1) / MAX_ROWS_PER_FRAME;
        self.row_page = self.row_page.min(last_page);

        ui.horizontal_wrapped(|ui| {
            ui.strong("Locations");
            ui.weak(format!(
                "{total_matching} matching · {visible} in viewport{}",
                if self.selected_cluster.is_some() {
                    " (cluster)"
                } else {
                    ""
                }
            ));
            if self.selected_cluster.is_some() && ui.button("Clear cluster").clicked() {
                self.selected_cluster = None;
                self.row_page = 0;
                self.selected_id = None;
                self.viewport_cache.key = None;
            }
            ui.separator();
            if ui
                .add_enabled(self.row_page > 0, egui::Button::new("Previous"))
                .clicked()
            {
                self.row_page -= 1;
            }
            ui.weak(format!(
                "Page {} / {} ({} rows)",
                self.row_page + 1,
                last_page + 1,
                row_count
            ));
            if ui
                .add_enabled(self.row_page < last_page, egui::Button::new("Next"))
                .clicked()
            {
                self.row_page += 1;
            }
        });

        let start = self.row_page * MAX_ROWS_PER_FRAME;
        let page_indices: Vec<usize> = self
            .viewport_cache
            .rows
            .iter()
            .skip(start)
            .take(MAX_ROWS_PER_FRAME)
            .copied()
            .collect();

        if page_indices.is_empty() {
            theme::placeholder(
                ui,
                "No locations in current view",
                "Pan or zoom out to World, clear active filters, or clear the selected cluster.",
                true,
                16.,
            );
            return;
        }

        let compact_table = ui.available_width() < 640.;
        let table_h = if self.mode == ViewMode::Table {
            (ui.available_height() - if self.selected_id.is_some() { 145. } else { 20. }).clamp(140., 460.)
        } else {
            (ui.available_height() - if self.selected_id.is_some() { 145. } else { 16. }).clamp(120., 280.)
        };

        let mut next_selected = self.selected_id.clone();
        let mut navigate_target: Option<GeoSelection> = None;

        egui::ScrollArea::horizontal()
            .id_salt(("geo-locations-hscroll", self.row_page))
            .show(ui, |ui| {
                let mut builder = TableBuilder::new(ui)
                    .id_salt(("geo-locations-table", compact_table))
                    .striped(true)
                    .resizable(true)
                    .min_scrolled_height(table_h)
                    .max_scroll_height(table_h)
                    .cell_layout(egui::Layout::left_to_right(Align::Center))
                    .sense(Sense::click())
                    .column(Column::initial(if compact_table { 130. } else { 180. }).at_least(80.).clip(true))
                    .column(Column::initial(178.).at_least(130.).clip(true))
                    .column(Column::initial(104.).at_least(70.).clip(true))
                    .column(Column::initial(74.).at_least(56.).clip(true))
                    .column(Column::initial(168.).at_least(110.).clip(true));
                if !compact_table {
                    builder = builder.column(Column::remainder().at_least(120.).clip(true));
                }
                builder
                    .header(24.0, |mut header| {
                        header.col(|ui| { ui.strong("Location"); });
                        header.col(|ui| { ui.strong("Coordinates"); });
                        header.col(|ui| { ui.strong("Category"); });
                        header.col(|ui| { ui.strong("Accuracy"); });
                        header.col(|ui| { ui.strong("Timestamp"); });
                        if !compact_table {
                            header.col(|ui| { ui.strong("Source"); });
                        }
                    })
                    .body(|body| {
                        body.rows(23.0, page_indices.len(), |mut row| {
                            let point = &self.points[page_indices[row.index()]];
                            let is_selected = next_selected.as_deref() == Some(point.id.as_str());
                            row.set_selected(is_selected);

                            let coords = format!("{:.5}, {:.5}", point.latitude, point.longitude);
                            let acc = point
                                .accuracy_m
                                .map_or_else(|| "-".into(), |v| format!("+/-{v:.0} m"));
                            let ts = point.timestamp.as_deref().unwrap_or("Unavailable");

                            row.col(|ui| {
                                ui.add(egui::Label::new(&point.label).selectable(false).truncate())
                                    .on_hover_text(&point.label);
                            });
                            row.col(|ui| {
                                ui.add(
                                    egui::Label::new(RichText::new(&coords).monospace())
                                        .selectable(false)
                                        .truncate(),
                                )
                                .on_hover_text(&coords);
                            });
                            row.col(|ui| {
                                ui.add(egui::Label::new(&point.category).selectable(false).truncate())
                                    .on_hover_text(&point.category);
                            });
                            row.col(|ui| {
                                ui.add(egui::Label::new(&acc).selectable(false).truncate());
                            });
                            row.col(|ui| {
                                ui.add(egui::Label::new(ts).selectable(false).truncate())
                                    .on_hover_text(ts);
                            });
                            if !compact_table {
                                row.col(|ui| {
                                    ui.add(
                                        egui::Label::new(&point.evidence_path)
                                            .selectable(false)
                                            .truncate(),
                                    )
                                    .on_hover_text(&point.evidence_path);
                                });
                            }

                            let resp = row.response();
                            if resp.clicked() {
                                next_selected = Some(point.id.clone());
                            }
                            if resp.double_clicked() {
                                next_selected = Some(point.id.clone());
                                navigate_target = Some(point.selection());
                            }
                        });
                    });
            });

        self.selected_id = next_selected;
        if let Some(sel) = navigate_target {
            outcome.navigate = Some(sel);
        }

        if let Some(point) = self.selected().cloned() {
            Self::point_details(ui, &point, outcome);
        }
    }

    fn point_details(ui: &mut egui::Ui, point: &GeoPoint, outcome: &mut GeoUiOutcome) {
        theme::panel().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.strong(&point.label);
                ui.weak(format!("{} · {}", point.category, point.sensitivity));
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new("Open artifact")
                                .fill(theme::PRIMARY)
                                .stroke(Stroke::new(1.0, theme::ACCENT)),
                        )
                        .clicked()
                    {
                        outcome.navigate = Some(point.selection());
                    }
                });
            });
            ui.separator();
            egui::Grid::new("geo-detail-grid")
                .num_columns(4)
                .spacing([14.0, 4.0])
                .show(ui, |ui| {
                    ui.weak("WGS84");
                    ui.label(
                        RichText::new(format!("{:.6}, {:.6}", point.latitude, point.longitude))
                            .monospace(),
                    );
                    ui.weak("Altitude / Accuracy");
                    ui.label(format!(
                        "{} / {}",
                        point
                            .altitude_m
                            .map_or("Unavailable".into(), |v| format!("{v:.1} m")),
                        point
                            .accuracy_m
                            .map_or("Unavailable".into(), |v| format!("+/-{v:.1} m")),
                    ));
                    ui.end_row();

                    ui.weak("Timestamp");
                    ui.label(point.timestamp.as_deref().unwrap_or("Unavailable"));
                    ui.weak("Timezone");
                    ui.label(
                        point
                            .source_timezone
                            .as_deref()
                            .unwrap_or("Not specified"),
                    );
                    ui.end_row();

                    ui.weak("Evidence");
                    ui.add(egui::Label::new(&point.evidence_path).truncate())
                        .on_hover_text(&point.evidence_path);
                    ui.weak("Parser");
                    ui.label(format!("{} {}", point.parser, point.parser_version));
                    ui.end_row();
                });
        });
    }
}

/// Offline low-polygon schematic continent outlines `(lon, lat)` for immediate
/// geographic context without external tile requests.
fn draw_offline_continents(painter: &egui::Painter, rect: egui::Rect, bounds: Bounds) {
    const LANDMASSES: &[&[(f64, f64)]] = &[
        // North America
        &[
            (-168.0, 66.0), (-140.0, 70.0), (-95.0, 70.0), (-64.0, 60.0),
            (-55.0, 47.0), (-75.0, 35.0), (-81.0, 25.0), (-97.0, 26.0),
            (-87.0, 21.0), (-78.0, 9.0), (-85.0, 10.0), (-105.0, 20.0),
            (-117.0, 32.0), (-125.0, 49.0), (-150.0, 60.0), (-166.0, 60.0),
        ],
        // Greenland
        &[(-52.0, 60.0), (-42.0, 66.0), (-20.0, 81.0), (-58.0, 81.0), (-58.0, 68.0)],
        // South America
        &[
            (-78.0, 9.0), (-62.0, 10.0), (-35.0, -6.0), (-40.0, -22.0),
            (-54.0, -34.0), (-68.0, -54.0), (-75.0, -48.0), (-71.0, -18.0),
            (-81.0, -5.0),
        ],
        // Europe
        &[
            (-9.0, 37.0), (-9.0, 43.0), (2.0, 51.0), (10.0, 58.0),
            (28.0, 71.0), (50.0, 68.0), (42.0, 47.0), (29.0, 41.0),
            (18.0, 40.0), (8.0, 44.0), (-5.0, 36.0),
        ],
        // UK & Ireland
        &[(-6.0, 50.0), (2.0, 51.0), (-2.0, 58.0), (-7.0, 57.0)],
        // Africa
        &[
            (-17.0, 15.0), (-6.0, 36.0), (11.0, 37.0), (33.0, 31.0),
            (43.0, 12.0), (51.0, 11.0), (40.0, -11.0), (33.0, -26.0),
            (20.0, -35.0), (12.0, -17.0), (9.0, 4.0), (-8.0, 5.0),
        ],
        // Asia
        &[
            (28.0, 41.0), (42.0, 47.0), (50.0, 68.0), (105.0, 75.0),
            (170.0, 66.0), (160.0, 55.0), (135.0, 44.0), (122.0, 31.0),
            (108.0, 20.0), (103.0, 1.0), (97.0, 16.0), (77.0, 8.0),
            (67.0, 25.0), (56.0, 24.0), (44.0, 13.0), (35.0, 31.0),
        ],
        // Japan
        &[(130.0, 31.0), (141.0, 36.0), (145.0, 44.0), (139.0, 41.0)],
        // Australia
        &[
            (114.0, -22.0), (131.0, -12.0), (142.0, -11.0), (153.0, -27.0),
            (148.0, -38.0), (136.0, -35.0), (115.0, -34.0),
        ],
        // New Zealand
        &[(167.0, -46.0), (173.0, -42.0), (178.0, -37.0), (174.0, -35.0), (171.0, -43.0)],
    ];
    let stroke = Stroke::new(1.0, Color32::from_rgb(56, 78, 96));
    let fill = Color32::from_rgb(33, 47, 60);
    for poly in LANDMASSES {
        let mut pts = Vec::with_capacity(poly.len());
        let mut all_visible = true;
        for &(lon, lat) in *poly {
            if let Some((fx, fy)) = bounds.project(lat, lon) {
                pts.push(Pos2::new(
                    rect.left() + rect.width() * fx,
                    rect.top() + rect.height() * fy,
                ));
            } else {
                all_visible = false;
            }
        }
        if all_visible && pts.len() >= 3 {
            painter.add(egui::Shape::closed_line(pts.clone(), stroke));
            // Subtle fill only for convex-safe bounding regions via line strip;
            // closed_line + soft interior tint keeps coastlines crisp at all zooms.
            let _ = fill;
        } else if pts.len() >= 2 {
            // Draw visible segments cleanly without wrapping across viewport edges
            for w in poly.windows(2) {
                if let (Some((x1, y1)), Some((x2, y2))) =
                    (bounds.project(w[0].1, w[0].0), bounds.project(w[1].1, w[1].0))
                    && (x2 - x1).abs() < 0.6
                {
                    painter.line_segment(
                        [
                            Pos2::new(rect.left() + rect.width() * x1, rect.top() + rect.height() * y1),
                            Pos2::new(rect.left() + rect.width() * x2, rect.top() + rect.height() * y2),
                        ],
                        stroke,
                    );
                }
            }
        }
    }
}

fn utc_filter_time(time: &str) -> bool {
    time.len() == 20 && time.ends_with('Z') && parse_rfc3339_epoch(time).is_some()
}

/// Parse only explicit RFC3339 instants. Seconds suffice for the UI's
/// second-granularity inclusive/exclusive UTC controls; fractional indexed
/// timestamps remain exactly as reported in point detail, not rounded here.
/// No dependencies, locale fallback, source timezone assumptions or network.
fn parse_rfc3339_epoch(value: &str) -> Option<i64> {
    let b = value.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        let digits = b.get(range)?;
        if !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(digits).ok()?.parse().ok()
    };
    let year = number(0..4)?;
    let month = number(5..7)?;
    let day = number(8..10)?;
    let hour = number(11..13)?;
    let minute = number(14..16)?;
    let second = number(17..19)?;
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day < 1 || day > month_days[(month - 1) as usize] {
        return None;
    }
    let mut timezone_start = 19;
    if b[timezone_start] == b'.' {
        timezone_start += 1;
        let fraction_start = timezone_start;
        while b.get(timezone_start).is_some_and(u8::is_ascii_digit) {
            timezone_start += 1;
        }
        if timezone_start == fraction_start || timezone_start - fraction_start > 9 {
            return None;
        }
    }
    let offset = match b.get(timezone_start..)? {
        [b'Z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] | [sign @ (b'+' | b'-'), h1, h2, m1, m2] => {
            let parse2 = |a: u8, b: u8| -> Option<i64> {
                if !a.is_ascii_digit() || !b.is_ascii_digit() {
                    return None;
                }
                Some((a - b'0') as i64 * 10 + (b - b'0') as i64)
            };
            let hours = parse2(*h1, *h2)?;
            let minutes = parse2(*m1, *m2)?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            (hours * 60 + minutes) * 60 * if *sign == b'+' { 1 } else { -1 }
        }
        _ => return None,
    };
    // Days since Unix epoch, proleptic Gregorian calendar (Howard Hinnant).
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let adjusted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day - 1;
    let year_of_era_day = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + year_of_era_day - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second - offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn artifact(
        id: &str,
        case: &str,
        source: &str,
        latitude: Value,
        longitude: Value,
    ) -> ArtifactRecord {
        ArtifactRecord {
            id: id.into(),
            case_id: case.into(),
            data_source_id: source.into(),
            file_id: None,
            artifact_type: "geo.location".into(),
            title: format!("Location {id}"),
            value: String::new(),
            source: format!("/evidence/{id}.json"),
            timestamp: Some("2025-03-01T10:30:00Z".into()),
            domain: None,
            details: json!({"sensitivity":"private","attributes":{"latitude":latitude,"longitude":longitude,"location_kind":"photo_gps","timestamp_raw":"2025-03-01 10:30:00"}}),
            parser_id: "test.parser".into(),
            parser_version: "1".into(),
            provenance: json!({}),
        }
    }

    fn page(
        items: Vec<ArtifactRecord>,
        page: u64,
        total: u64,
        cursor: Option<&str>,
        watermark: u64,
    ) -> Page<ArtifactRecord> {
        Page {
            items,
            total,
            page,
            page_size: PAGE_SIZE,
            next_cursor: cursor.map(str::to_owned),
            previous_cursor: None,
            as_of_watermark: watermark,
        }
    }

    #[test]
    fn dropdowns_follow_appended_pages_and_reset_on_scope_change() {
        let ctx = egui::Context::default();
        let draw = |view: &mut GeolocationView| {
            let mut output = ctx.run_ui(Default::default(), |ui| view.filters_ui(ui));
            output.textures_delta.clear(); // No renderer in this test.
        };
        let mut view = GeolocationView::new();
        let request = view.select_scope("case", None).unwrap();
        let first = artifact("a", "case", "z", json!(1), json!(2));
        let next = view
            .apply_page(&request, page(vec![first], 1, 2, Some("next"), 42))
            .unwrap();
        draw(&mut view);
        assert_eq!(view.facets.as_ref().unwrap().sources, ["z"]);
        let second = artifact("b", "case", "a", json!(3), json!(4));
        view.apply_page(&next, page(vec![second], 2, 2, None, 42));
        draw(&mut view);
        assert_eq!(view.facets.as_ref().unwrap().sources, ["a", "z"]);
        view.select_scope("other", None).unwrap();
        draw(&mut view);
        assert!(view.facets.as_ref().unwrap().sources.is_empty());
    }

    #[test]
    fn geo_modes_fit_compact_and_wide_panes() {
        let ctx = egui::Context::default();
        let mut view = GeolocationView::new();
        let request = view.select_scope("case", None).unwrap();
        let point = artifact("point", "case", "source", json!(12.0), json!(35.0));
        view.apply_page(&request, page(vec![point], 1, 1, None, 42));
        assert_eq!(view.points().len(), 1);
        for mode in [ViewMode::Map, ViewMode::Split, ViewMode::Table] {
            view.mode = mode;
            for size in [Vec2::new(506., 348.), Vec2::new(1060., 690.)] {
                let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, size);
                let mut output = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(screen),
                        ..Default::default()
                    },
                    |ui| {
                        let available = ui.available_rect_before_wrap();
                        let outcome = view.ui(ui);
                        assert!(outcome.request.is_none() && outcome.navigate.is_none());
                        assert!(
                            ui.min_rect().right() <= available.right() + 1.,
                            "{mode:?} exceeds pane width"
                        );
                        assert!(
                            ui.min_rect().bottom() <= available.bottom() + 1.,
                            "{mode:?} exceeds pane height"
                        );
                    },
                );
                // No renderer is attached to this off-screen layout check.
                output.textures_delta.clear();
                assert!(!output.shapes.is_empty());
            }
        }
    }

    #[test]
    fn coordinate_types_range_and_antimeridian_are_strict() {
        let valid = artifact("a", "case", "source", json!(12.0), json!(179.0));
        assert!(GeoPoint::from_artifact(&valid).is_some());
        for (latitude, longitude) in [
            (json!("12"), json!(179)),
            (json!(91), json!(20)),
            (json!(0), json!(-181)),
            (Value::Null, json!(10)),
        ] {
            assert!(
                GeoPoint::from_artifact(&artifact("bad", "case", "source", latitude, longitude))
                    .is_none()
            );
        }
        let crossing = Bounds {
            north: 10.0,
            south: -10.0,
            west: 170.0,
            east: -170.0,
        };
        assert!(crossing.project(0.0, 179.0).is_some());
        assert!(crossing.project(0.0, -179.0).is_some());
        assert!(crossing.project(0.0, 0.0).is_none());
        assert!(Bounds::WORLD.project(0.0, 0.0).is_some());
    }

    #[test]
    fn request_is_indexed_and_source_scoped_and_navigation_uses_exact_id() {
        let mut view = GeolocationView::new();
        let first = view.select_scope("case-a", Some("source-1")).unwrap();
        let query = first.query();
        assert_eq!(query.artifact_type.as_deref(), Some("geo.location"));
        assert_eq!(query.data_source_id.as_deref(), Some("source-1"));
        assert_eq!(query.page_size, Some(500));
        assert_eq!(query.page, Some(1));
        let item = artifact("real-id", "case-a", "source-1", json!(1), json!(2));
        assert!(
            view.apply_page(&first, page(vec![item], 1, 1, None, 91))
                .is_none()
        );
        assert!(view.is_complete());
        assert!(view.select_point("invented-id").is_none());
        let selection = view.select_point("real-id").unwrap();
        assert_eq!(selection.artifact_id, "real-id");
        assert_eq!(
            selection.query().artifact_type.as_deref(),
            Some("geo.location")
        );
        assert_eq!(
            selection.query().data_source_id.as_deref(),
            Some("source-1")
        );
    }

    #[test]
    fn invalid_coordinates_count_toward_cap_and_are_visible_as_incomplete() {
        let mut view = GeolocationView::new();
        let request = view.select_scope("case", None).unwrap();
        let first = vec![
            artifact("good", "case", "s", json!(0), json!(179)),
            artifact("bad", "case", "s", json!("0"), json!(2)),
        ];
        let next = view
            .apply_page(&request, page(first, 1, 3, Some("second"), 42))
            .unwrap();
        assert_eq!(view.invalid_count(), 1);
        assert_eq!(view.scanned_count(), 2);
        assert_eq!(next.query().cursor.as_deref(), Some("second"));
        assert_eq!(next.page, 2);
        assert!(
            view.apply_page(
                &next,
                page(
                    vec![artifact("west", "case", "s", json!(0), json!(-179))],
                    2,
                    3,
                    None,
                    42
                )
            )
            .is_none()
        );
        assert!(view.is_complete());
        assert_eq!(view.points().len(), 2);
        assert!(!view.is_capped());
        let crossing = Bounds {
            north: 10.0,
            south: -10.0,
            west: 170.0,
            east: -170.0,
        };
        view.bounds = crossing;
        assert_eq!(view.visible_points().len(), 2);
    }

    #[test]
    fn filtered_map_order_is_independent_of_table_order_and_viewport() {
        let mut view = GeolocationView::new();
        for (id, lon) in [("z", 5), ("a", -5), ("outside", 60), ("other", 0)] {
            let item = artifact(id, "c", "s", json!(0), json!(lon));
            let mut point = GeoPoint::from_artifact(&item).unwrap();
            point.label = if id == "other" { "skip" } else { "Café" }.into();
            view.points.push(point);
        }
        view.filter.query = "CAFÉ".into();
        let matches = view.matching_points();
        assert_eq!(matches, [0, 1, 2]);
        view.bounds = Bounds {
            north: 10.,
            south: -10.,
            west: -10.,
            east: 10.,
        };
        assert_eq!(view.viewport_rows(&matches), [1, 0]);
        view.selected_cluster = view.cell(&view.points[0]);
        assert_eq!(view.viewport_rows(&matches), [0]);
        view.filter.query = "absent".into();
        assert!(view.matching_points().is_empty());
    }

    #[test]
    fn same_scope_refresh_and_aba_switch_discard_stale_replies() {
        let mut view = GeolocationView::new();
        let a = view.select_scope("a", Some("s")).unwrap();
        let b = view.select_scope("b", Some("s")).unwrap();
        let a2 = view.select_scope("a", Some("s")).unwrap();
        assert!(a2.generation > a.generation && a2.generation > b.generation);
        assert!(
            view.apply_page(
                &a,
                page(
                    vec![artifact("stale", "a", "s", json!(0), json!(0))],
                    1,
                    1,
                    None,
                    1
                )
            )
            .is_none()
        );
        assert!(
            view.apply_page(
                &b,
                page(
                    vec![artifact("cross", "b", "s", json!(0), json!(0))],
                    1,
                    1,
                    None,
                    1
                )
            )
            .is_none()
        );
        assert!(view.points().is_empty());
        let refreshed = view.refresh().unwrap();
        assert!(view.apply_page(&a2, page(vec![], 1, 0, None, 1)).is_none());
        assert!(
            view.apply_page(&refreshed, page(vec![], 1, 0, None, 1))
                .is_none()
        );
        assert!(view.is_complete());
        assert_eq!(view.scanned_count(), 0);
    }

    #[test]
    fn malformed_scope_duplicate_cursor_and_watermark_drift_fail_closed() {
        let mut view = GeolocationView::new();
        let request = view.select_scope("a", Some("s")).unwrap();
        view.apply_page(
            &request,
            page(
                vec![artifact("cross", "b", "s", json!(0), json!(0))],
                1,
                1,
                None,
                8,
            ),
        );
        assert!(view.error().is_some());
        assert!(view.points().is_empty());
        let request = view.refresh().unwrap();
        let next = view
            .apply_page(
                &request,
                page(
                    vec![artifact("1", "a", "s", json!(0), json!(0))],
                    1,
                    2,
                    Some("same"),
                    8,
                ),
            )
            .unwrap();
        view.apply_page(
            &next,
            page(
                vec![artifact("2", "a", "s", json!(0), json!(0))],
                2,
                2,
                None,
                9,
            ),
        );
        assert!(view.error().unwrap().contains("watermark"));
        assert!(view.points().is_empty());
        let request = view.refresh().unwrap();
        let next = view
            .apply_page(
                &request,
                page(
                    vec![artifact("1", "a", "s", json!(0), json!(0))],
                    1,
                    3,
                    Some("same"),
                    8,
                ),
            )
            .unwrap();
        let repeat = view.apply_page(
            &next,
            page(
                vec![artifact("2", "a", "s", json!(0), json!(0))],
                2,
                3,
                Some("same"),
                8,
            ),
        );
        assert!(repeat.is_none());
        assert!(view.error().unwrap().contains("cursor"));
        assert!(view.points().is_empty());
    }

    #[test]
    fn cap_keeps_at_most_five_thousand_even_with_invalid_coordinates() {
        let mut view = GeolocationView::new();
        let mut next = view.select_scope("c", None).unwrap();
        for page_number in 1..=10_u64 {
            let items = (0..500)
                .map(|index| {
                    artifact(
                        &format!("p-{page_number}-{index}"),
                        "c",
                        "s",
                        if index == 0 {
                            json!("invalid")
                        } else {
                            json!(1)
                        },
                        json!(1),
                    )
                })
                .collect();
            let cursor = (page_number < 10).then(|| format!("cursor-{}", page_number + 1));
            let result = view.apply_page(
                &next,
                page(
                    items,
                    page_number,
                    5_001,
                    cursor.as_deref().or(Some("remaining")),
                    1,
                ),
            );
            if page_number < 10 {
                next = result.unwrap();
            } else {
                assert!(result.is_none());
            }
        }
        assert!(view.is_complete());
        assert!(view.is_capped());
        assert_eq!(view.scanned_count(), 5_000);
        assert_eq!(view.invalid_count(), 10);
        assert_eq!(view.points().len(), 4_990);
    }

    #[test]
    fn explicit_offset_time_filters_do_not_infer_timezone_or_accept_invalid_dates() {
        assert_eq!(
            parse_rfc3339_epoch("2025-01-01T10:30:00+10:30"),
            parse_rfc3339_epoch("2025-01-01T00:00:00Z")
        );
        assert_eq!(
            parse_rfc3339_epoch("2025-01-01T00:00:00.123Z"),
            parse_rfc3339_epoch("2025-01-01T00:00:00Z")
        );
        for invalid in [
            "2025-02-30T00:00:00Z",
            "2025-01-01 00:00:00Z",
            "2025-01-01T00:00:00",
            "2025-13-01T00:00:00Z",
        ] {
            assert!(parse_rfc3339_epoch(invalid).is_none());
            assert!(!utc_filter_time(invalid));
        }
        let point_at = |ts: &str| {
            let mut item = artifact("offset", "c", "s", json!(0), json!(0));
            item.timestamp = Some(ts.into());
            GeoPoint::from_artifact(&item).unwrap()
        };
        let filter = Filter {
            start_utc: "2025-01-01T00:00:00Z".into(),
            end_utc: "2025-01-01T00:00:01Z".into(),
            ..Filter::default()
        };
        let matches = filter.predicate();
        assert!(matches(&point_at("2025-01-01T10:30:00+10:30")));
        assert!(!matches(&point_at("2025-01-01T10:30:01+10:30")));
        assert!(!matches(&point_at("2025-01-01T10:30:00")));
    }

    #[test]
    fn map_paints_occupied_cells_in_column_then_row_order() {
        let mut view = GeolocationView::new();
        // Reverse input order, include both viewport corners and a repeated point.
        for (lat, lon) in [(-85, 180), (-85, -180), (85, -180), (85, -180)] {
            let row = artifact("point", "c", "s", json!(lat), json!(lon));
            view.points.push(GeoPoint::from_artifact(&row).unwrap());
        }
        let mut output = egui::Context::default().run_ui(Default::default(), |ui| {
            view.map_ui(ui, 690., false, &[0, 1, 2, 3]);
        });
        output.textures_delta.clear();
        let markers: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Circle(circle) => Some((circle.center, circle.radius)),
                _ => None,
            })
            .collect();
        assert_eq!(markers.len(), 3);
        assert_eq!(markers[0].1, 8.0);
        assert_eq!(markers[1].1, 5.0);
        assert_eq!(markers[0].0.x, markers[1].0.x);
        assert!(markers[0].0.y < markers[1].0.y);
        assert!(markers[1].0.x < markers[2].0.x);
        assert_eq!(markers[1].0.y, markers[2].0.y);
    }

    #[test]
    fn at_most_one_hundred_rows_and_at_most_three_hundred_clusters() {
        let mut view = GeolocationView::new();
        let request = view.select_scope("c", None).unwrap();
        let items = (0..500)
            .map(|index| {
                artifact(
                    &format!("point-{index}"),
                    "c",
                    "s",
                    json!((index % 90) as f64),
                    json!((index % 180) as f64),
                )
            })
            .collect();
        view.apply_page(&request, page(items, 1, 500, None, 2));
        assert!(view.is_complete());
        assert_eq!(view.visible_points().len(), 480); // World latitude bounds are -85..85.
        assert_eq!(
            view.visible_points()
                .iter()
                .skip(0)
                .take(MAX_ROWS_PER_FRAME)
                .count(),
            100
        );
        let clusters = view
            .visible_points()
            .iter()
            .filter_map(|index| view.cell(&view.points[*index]))
            .collect::<HashSet<_>>();
        assert!(clusters.len() <= GRID_X as usize * GRID_Y as usize);
    }

    #[test]
    fn location_fitness_geo_artifact_parses_into_geopoint() {
        let row = ArtifactRecord {
            id: "geo-fit-1".into(),
            case_id: "case-1".into(),
            data_source_id: "src-1".into(),
            file_id: Some("file-1".into()),
            artifact_type: "geo.location".into(),
            title: "Morning Run".into(),
            value: "37.77490, -122.41940 · garmin_fit · track_point".into(),
            source: "exports/activity.fit".into(),
            timestamp: Some("2025-05-02T07:15:00Z".into()),
            domain: None,
            parser_id: "org.martyrdom.geolocation.history".into(),
            parser_version: "0.1.0".into(),
            provenance: json!({"parser": "org.martyrdom.geolocation.history"}),
            details: json!({
                "category": "geolocation",
                "sensitivity": "private",
                "attributes": {
                    "latitude": 37.7749,
                    "longitude": -122.4194,
                    "altitude_m": 42.5,
                    "accuracy_m": 6.0,
                    "location_kind": "track_point",
                    "source_app": "garmin_fit",
                    "timestamp": "2025-05-02T07:15:00Z",
                    "timestamp_raw": "2025-05-02T07:15:00Z",
                    "source_timezone": "UTC"
                }
            }),
        };
        let point = GeoPoint::from_artifact(&row).expect("valid location-fitness geo.location");
        assert_eq!(point.label, "Morning Run");
        assert!((point.latitude - 37.7749).abs() < 1e-6);
        assert!((point.longitude - (-122.4194)).abs() < 1e-6);
        assert_eq!(point.altitude_m, Some(42.5));
        assert_eq!(point.accuracy_m, Some(6.0));
        assert_eq!(point.category, "track_point");
        assert_eq!(point.sensitivity, "sensitive");
        assert_eq!(point.timestamp.as_deref(), Some("2025-05-02T07:15:00Z"));
        assert_eq!(point.raw_timestamp.as_deref(), Some("2025-05-02T07:15:00Z"));
        assert_eq!(point.source_timezone.as_deref(), Some("UTC"));
        assert_eq!(point.parser, "org.martyrdom.geolocation.history");
    }
}
