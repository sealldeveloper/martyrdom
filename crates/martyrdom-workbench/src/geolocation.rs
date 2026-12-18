//! Headless offline, bounded geolocation extraction, filtering, and clustering
//! engine for indexed `geo.location` artifacts.

use std::collections::HashSet;

use crate::error::WorkbenchError;
use martyrdom_api::{
    NativeCore,
    models::{ArtifactQuery, ArtifactRecord},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const PAGE_SIZE: u64 = 500;
pub const MAX_RECORDS: u64 = 5_000;
pub const MAX_FACETS: usize = 100;
pub const DEFAULT_GRID_X: u32 = 20;
pub const DEFAULT_GRID_Y: u32 = 15;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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
    #[serde(skip)]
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

    pub fn timestamp_epoch(&self) -> Option<i64> {
        self.timestamp_epoch
            .or_else(|| self.timestamp.as_deref().and_then(parse_rfc3339_epoch))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoBounds {
    pub north: f64,
    pub south: f64,
    pub west: f64,
    pub east: f64,
}

impl GeoBounds {
    pub const WORLD: Self = Self {
        north: 85.0,
        south: -85.0,
        west: -180.0,
        east: 180.0,
    };

    pub fn validate(self) -> Result<(), String> {
        if !self.north.is_finite()
            || !self.south.is_finite()
            || !self.west.is_finite()
            || !self.east.is_finite()
            || !(-90.0..=90.0).contains(&self.south)
            || !(-90.0..=90.0).contains(&self.north)
            || self.south > self.north
            || !(-180.0..=180.0).contains(&self.west)
            || !(-180.0..=180.0).contains(&self.east)
        {
            return Err("Invalid WGS84 geographic bounding box".into());
        }
        Ok(())
    }

    pub fn longitude_span(self) -> f64 {
        if self.west <= self.east {
            self.east - self.west
        } else {
            360.0 - self.west + self.east
        }
    }

    /// Normalized `[0, 1]` coordinates. Crossing the antimeridian retains each side.
    pub fn project(self, latitude: f64, longitude: f64) -> Option<(f32, f32)> {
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

    pub fn contains(self, latitude: f64, longitude: f64) -> bool {
        self.project(latitude, longitude).is_some()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoRadiusFilter {
    pub latitude: f64,
    pub longitude: f64,
    pub radius_km: f64,
}

impl GeoRadiusFilter {
    pub fn validate(self) -> Result<(), String> {
        if !self.latitude.is_finite()
            || !self.longitude.is_finite()
            || !self.radius_km.is_finite()
            || !(-90.0..=90.0).contains(&self.latitude)
            || !(-180.0..=180.0).contains(&self.longitude)
            || self.radius_km < 0.0
        {
            return Err("Invalid geographic radius filter".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoQuery {
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub sensitivity: Option<String>,
    #[serde(default)]
    pub accuracy_max_m: Option<f64>,
    #[serde(default)]
    pub start_utc: Option<String>,
    #[serde(default)]
    pub end_utc: Option<String>,
    #[serde(default)]
    pub bounds: Option<GeoBounds>,
    #[serde(default)]
    pub radius: Option<GeoRadiusFilter>,
    #[serde(default)]
    pub grid_x: Option<u32>,
    #[serde(default)]
    pub grid_y: Option<u32>,
    #[serde(default)]
    pub cluster_radius_km: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoCluster {
    pub cell: Option<(u32, u32)>,
    pub center_latitude: f64,
    pub center_longitude: f64,
    pub normalized_x: Option<f32>,
    pub normalized_y: Option<f32>,
    pub count: usize,
    pub point_ids: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoFacets {
    pub sources: Vec<String>,
    pub categories: Vec<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeolocationReport {
    pub case_id: String,
    pub source_id: Option<String>,
    pub points: Vec<GeoPoint>,
    pub clusters: Vec<GeoCluster>,
    pub facets: GeoFacets,
    pub total_retained: usize,
    pub total_reported: u64,
    pub scanned: u64,
    pub invalid: u64,
    pub capped: bool,
    pub watermark: u64,
}

/// Great-circle Haversine distance in kilometers between two WGS84 `(lat, lon)` points.
pub fn haversine_km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (lat_a, lat_b) = (a.0.to_radians(), b.0.to_radians());
    let d_lon = (a.1 - b.1).to_radians();
    let h = ((lat_a - lat_b) / 2.0).sin().powi(2)
        + lat_a.cos() * lat_b.cos() * (d_lon / 2.0).sin().powi(2);
    12_742.0 * h.clamp(0.0, 1.0).sqrt().asin()
}

/// Parse only explicit RFC3339 instants. No locale fallback or timezone assumptions.
pub fn parse_rfc3339_epoch(value: &str) -> Option<i64> {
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
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let adjusted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day - 1;
    let year_of_era_day = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + year_of_era_day - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second - offset)
}

fn facet_values(points: &[GeoPoint], field: fn(&GeoPoint) -> &str) -> (Vec<String>, bool) {
    let mut values = points.iter().map(field).collect::<Vec<_>>();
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

/// Grid clustering in column-then-row (X-major) order matching the schematic map.
pub fn grid_cluster(
    points: &[GeoPoint],
    bounds: GeoBounds,
    grid_x: u32,
    grid_y: u32,
) -> Vec<GeoCluster> {
    let gx = grid_x.clamp(1, 200);
    let gy = grid_y.clamp(1, 200);
    struct Accum {
        sum_x: f32,
        sum_y: f32,
        sum_lat: f64,
        sum_lon: f64,
        ids: Vec<String>,
    }
    let mut cells: Vec<Option<Accum>> = (0..(gx as usize * gy as usize)).map(|_| None).collect();
    for point in points {
        let Some((x, y)) = bounds.project(point.latitude, point.longitude) else {
            continue;
        };
        let cx = ((x * gx as f32).floor() as u32).min(gx - 1);
        let cy = ((y * gy as f32).floor() as u32).min(gy - 1);
        let idx = (cx * gy + cy) as usize;
        let entry = cells[idx].get_or_insert_with(|| Accum {
            sum_x: 0.0,
            sum_y: 0.0,
            sum_lat: 0.0,
            sum_lon: 0.0,
            ids: Vec::new(),
        });
        entry.sum_x += x;
        entry.sum_y += y;
        entry.sum_lat += point.latitude;
        entry.sum_lon += point.longitude;
        entry.ids.push(point.id.clone());
    }
    let mut out = Vec::new();
    for (idx, cell) in cells.into_iter().enumerate() {
        let Some(acc) = cell else { continue };
        let count = acc.ids.len();
        let cx = idx as u32 / gy;
        let cy = idx as u32 % gy;
        out.push(GeoCluster {
            cell: Some((cx, cy)),
            center_latitude: acc.sum_lat / count as f64,
            center_longitude: acc.sum_lon / count as f64,
            normalized_x: Some(acc.sum_x / count as f32),
            normalized_y: Some(acc.sum_y / count as f32),
            count,
            point_ids: acc.ids,
        });
    }
    out
}

/// Greedy Haversine proximity clustering within `radius_km`.
pub fn proximity_cluster(points: &[GeoPoint], radius_km: f64) -> Vec<GeoCluster> {
    if radius_km <= 0.0 || !radius_km.is_finite() {
        return Vec::new();
    }
    struct Accum {
        anchor: (f64, f64),
        sum_lat: f64,
        sum_lon: f64,
        ids: Vec<String>,
    }
    let mut groups: Vec<Accum> = Vec::new();
    for point in points {
        let coord = (point.latitude, point.longitude);
        if let Some(group) = groups
            .iter_mut()
            .find(|g| haversine_km(g.anchor, coord) <= radius_km)
        {
            group.sum_lat += point.latitude;
            group.sum_lon += point.longitude;
            group.ids.push(point.id.clone());
        } else {
            groups.push(Accum {
                anchor: coord,
                sum_lat: point.latitude,
                sum_lon: point.longitude,
                ids: vec![point.id.clone()],
            });
        }
    }
    groups
        .into_iter()
        .map(|g| {
            let count = g.ids.len();
            GeoCluster {
                cell: None,
                center_latitude: g.sum_lat / count as f64,
                center_longitude: g.sum_lon / count as f64,
                normalized_x: None,
                normalized_y: None,
                count,
                point_ids: g.ids,
            }
        })
        .collect()
}

pub fn extract(
    core: &NativeCore,
    case_id: &str,
    query: &GeoQuery,
) -> Result<GeolocationReport, String> {
    extract_cancellable(core, case_id, query, None).map_err(|e| e.to_string())
}

pub fn extract_cancellable(
    core: &NativeCore,
    case_id: &str,
    query: &GeoQuery,
    canceled: Option<&dyn Fn() -> bool>,
) -> Result<GeolocationReport, WorkbenchError> {
    if canceled.is_some_and(|check| check()) {
        return Err(WorkbenchError::canceled());
    }
    if case_id.is_empty() || query.source_id.as_deref().is_some_and(str::is_empty) {
        return Err(WorkbenchError::invalid_arg(
            "Select a valid case and source.",
        ));
    }
    if let Some(bounds) = query.bounds {
        bounds.validate().map_err(WorkbenchError::invalid_arg)?;
    }
    if let Some(radius) = query.radius {
        radius.validate().map_err(WorkbenchError::invalid_arg)?;
    }
    if let Some(max_acc) = query.accuracy_max_m
        && (!max_acc.is_finite() || max_acc < 0.0)
    {
        return Err(WorkbenchError::invalid_arg(
            "Maximum accuracy must be a non-negative finite number",
        ));
    }
    if let Some(cluster_r) = query.cluster_radius_km
        && (!cluster_r.is_finite() || cluster_r < 0.0)
    {
        return Err(WorkbenchError::invalid_arg(
            "Cluster radius must be a non-negative finite number",
        ));
    }
    let start_epoch = match query.start_utc.as_deref().filter(|s| !s.is_empty()) {
        Some(raw) => Some(
            parse_rfc3339_epoch(raw)
                .ok_or_else(|| WorkbenchError::invalid_arg("Invalid RFC3339 startUtc timestamp"))?,
        ),
        None => None,
    };
    let end_epoch = match query.end_utc.as_deref().filter(|s| !s.is_empty()) {
        Some(raw) => Some(
            parse_rfc3339_epoch(raw)
                .ok_or_else(|| WorkbenchError::invalid_arg("Invalid RFC3339 endUtc timestamp"))?,
        ),
        None => None,
    };
    if let (Some(s), Some(e)) = (start_epoch, end_epoch)
        && s >= e
    {
        return Err(WorkbenchError::invalid_arg(
            "startUtc must be earlier than endUtc",
        ));
    }

    let mut all_points = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut seen_cursors = HashSet::new();
    let mut watermark: Option<u64> = None;
    let mut total: Option<u64> = None;
    let mut scanned: u64 = 0;
    let mut invalid: u64 = 0;
    let mut capped = false;
    let mut page_num: u64 = 1;
    let mut cursor: Option<String> = None;

    loop {
        if canceled.is_some_and(|check| check()) {
            return Err(WorkbenchError::canceled());
        }
        let page = core
            .list_artifacts(
                case_id,
                ArtifactQuery {
                    page: Some(page_num),
                    page_size: Some(PAGE_SIZE),
                    cursor: cursor.take(),
                    data_source_id: query.source_id.clone(),
                    artifact_type: Some("geo.location".into()),
                    sort_by: None,
                    sort_direction: Some("asc".into()),
                    ..ArtifactQuery::default()
                },
            )
            .map_err(|e| {
                let mut err = WorkbenchError::from(e);
                err.message = format!("Geolocation snapshot unavailable: {}", err.message);
                err
            })?;

        let remaining = MAX_RECORDS.saturating_sub(scanned);
        if page.page != page_num
            || page.page_size != PAGE_SIZE
            || page.items.len() as u64 > PAGE_SIZE
            || page.items.len() as u64 > remaining
            || page.total < scanned + page.items.len() as u64
            || page.items.is_empty() && page.next_cursor.is_some()
            || page
                .next_cursor
                .as_ref()
                .is_some_and(|c| c.is_empty() || c.len() > 8192)
            || watermark.is_some_and(|w| w != page.as_of_watermark)
            || total.is_some_and(|t| t != page.total)
            || page.as_of_watermark == 0 && page.next_cursor.is_some()
            || page.next_cursor.is_none() && scanned + (page.items.len() as u64) < page.total
            || page.next_cursor.is_some() && scanned + (page.items.len() as u64) >= page.total
        {
            return Err(WorkbenchError::conflict(
                "Geolocation artifact pages changed, were incomplete, or lacked a stable watermark. Retry from a new snapshot.",
            ));
        }
        watermark = Some(page.as_of_watermark);
        total = Some(page.total);

        for artifact in page.items {
            if artifact.case_id != case_id
                || query
                    .source_id
                    .as_ref()
                    .is_some_and(|source| source != &artifact.data_source_id)
                || artifact.artifact_type != "geo.location"
                || artifact.id.is_empty()
                || !seen_ids.insert(artifact.id.clone())
            {
                return Err(WorkbenchError::conflict(
                    "Geolocation artifact had the wrong case, source, type, or a duplicate ID.",
                ));
            }
            scanned += 1;
            match GeoPoint::from_artifact(&artifact) {
                Some(point) => all_points.push(point),
                None => invalid += 1,
            }
        }

        if scanned >= MAX_RECORDS {
            capped = page.next_cursor.is_some() || page.total > scanned;
            break;
        }
        if let Some(next_cursor) = page.next_cursor {
            if !seen_cursors.insert(next_cursor.clone()) {
                return Err(WorkbenchError::conflict(
                    "Geolocation artifact pagination repeated a cursor.",
                ));
            }
            cursor = Some(next_cursor);
            page_num += 1;
        } else {
            break;
        }
    }

    let (sources, src_trunc) = facet_values(&all_points, |p| &p.source_id);
    let (categories, cat_trunc) = facet_values(&all_points, |p| &p.category);
    let facets = GeoFacets {
        sources,
        categories,
        truncated: src_trunc || cat_trunc,
    };
    let total_retained = all_points.len();

    let needle = query
        .query
        .as_deref()
        .map(|q| q.chars().take(512).collect::<String>().to_lowercase())
        .unwrap_or_default();
    let category_filter = query.category.as_deref().filter(|s| !s.is_empty());
    let sensitivity_filter = query.sensitivity.as_deref().filter(|s| !s.is_empty());

    let mut filtered: Vec<GeoPoint> = all_points
        .into_iter()
        .filter(|point| {
            if let Some(cat) = category_filter
                && point.category != cat
            {
                return false;
            }
            if let Some(sens) = sensitivity_filter
                && point.sensitivity != sens
            {
                return false;
            }
            if query
                .accuracy_max_m
                .is_some_and(|max| point.accuracy_m.is_none_or(|v| v > max))
            {
                return false;
            }
            if start_epoch.is_some() || end_epoch.is_some() {
                let Some(ts) = point.timestamp_epoch() else {
                    return false;
                };
                if start_epoch.is_some_and(|s| ts < s) || end_epoch.is_some_and(|e| ts >= e) {
                    return false;
                }
            }
            if let Some(bounds) = query.bounds
                && !bounds.contains(point.latitude, point.longitude)
            {
                return false;
            }
            if let Some(radius) = query.radius
                && radius.radius_km > 0.0
                && haversine_km(
                    (point.latitude, point.longitude),
                    (radius.latitude, radius.longitude),
                ) > radius.radius_km
            {
                return false;
            }
            if !needle.is_empty()
                && ![
                    &point.label,
                    &point.evidence_path,
                    &point.category,
                    &point.source_id,
                ]
                .iter()
                .any(|field| field.to_lowercase().contains(&needle))
            {
                return false;
            }
            true
        })
        .collect();

    filtered.sort_unstable_by(|left, right| {
        right
            .timestamp
            .cmp(&left.timestamp)
            .then_with(|| left.id.cmp(&right.id))
    });

    let clusters = if let Some(radius_km) = query.cluster_radius_km.filter(|r| *r > 0.0) {
        proximity_cluster(&filtered, radius_km)
    } else {
        grid_cluster(
            &filtered,
            query.bounds.unwrap_or(GeoBounds::WORLD),
            query.grid_x.unwrap_or(DEFAULT_GRID_X),
            query.grid_y.unwrap_or(DEFAULT_GRID_Y),
        )
    };

    Ok(GeolocationReport {
        case_id: case_id.to_owned(),
        source_id: query.source_id.clone(),
        points: filtered,
        clusters,
        facets,
        total_retained,
        total_reported: total.unwrap_or(0),
        scanned,
        invalid,
        capped,
        watermark: watermark.unwrap_or(0),
    })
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
        let crossing = GeoBounds {
            north: 10.0,
            south: -10.0,
            west: 170.0,
            east: -170.0,
        };
        assert!(crossing.project(0.0, 179.0).is_some());
        assert!(crossing.project(0.0, -179.0).is_some());
        assert!(crossing.project(0.0, 0.0).is_none());
        assert!(GeoBounds::WORLD.project(0.0, 0.0).is_some());
    }

    #[test]
    fn rfc3339_parsing_and_clustering() {
        assert_eq!(
            parse_rfc3339_epoch("2025-01-01T10:30:00+10:30"),
            parse_rfc3339_epoch("2025-01-01T00:00:00Z")
        );
        assert!(parse_rfc3339_epoch("2025-02-30T00:00:00Z").is_none());
        assert!(parse_rfc3339_epoch("2025-01-01T00:00:00").is_none());

        let pts: Vec<_> = [
            ("p1", 37.7749, -122.4194),
            ("p2", 37.7755, -122.4190),
            ("p3", 51.5074, -0.1278),
        ]
        .into_iter()
        .map(|(id, lat, lon)| {
            GeoPoint::from_artifact(&artifact(id, "c", "s", json!(lat), json!(lon))).unwrap()
        })
        .collect();
        let prox = proximity_cluster(&pts, 1.0);
        assert_eq!(prox.len(), 2);
        assert_eq!(prox[0].count, 2);
        assert_eq!(prox[1].count, 1);

        let grid = grid_cluster(&pts, GeoBounds::WORLD, DEFAULT_GRID_X, DEFAULT_GRID_Y);
        assert_eq!(grid.len(), 2);
    }
}
