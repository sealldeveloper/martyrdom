use std::{fmt, io::Read};

use serde::{
    Deserialize, Deserializer,
    de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};

use crate::{
    geo::{e7_to_coords, insert_f64, insert_str, parse_coord_string, validate_coords},
    model::{Emitter, PluginError},
    time::{ParsedTime, duration_seconds, from_unix_ms, parse_flexible_timestamp},
};

/// Result of extracting coordinates from a Google JSON location object.
enum CoordExtract {
    Valid(f64, f64),
    Invalid,
    Missing,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StringOrInt {
    Int(i64),
    Str(String),
}

impl StringOrInt {
    fn to_parsed_time(&self) -> Option<ParsedTime> {
        match self {
            Self::Int(n) => from_unix_ms(*n, n.to_string()),
            Self::Str(s) => parse_flexible_timestamp(s),
        }
    }

    fn as_tag_string(&self) -> String {
        match self {
            Self::Int(n) => n.to_string(),
            Self::Str(s) => s.clone(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCoords {
    latitude_e7: Option<i64>,
    longitude_e7: Option<i64>,
    lat_e7: Option<i64>,
    lng_e7: Option<i64>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    #[serde(alias = "LatLng")]
    lat_lng: Option<String>,
    point: Option<String>,
}

impl RawCoords {
    fn extract(&self) -> CoordExtract {
        let lat_e7 = self.latitude_e7.or(self.lat_e7);
        let lon_e7 = self.longitude_e7.or(self.lng_e7);
        if lat_e7.is_some() || lon_e7.is_some() {
            return match (lat_e7, lon_e7) {
                (Some(la), Some(lo)) => match e7_to_coords(la, lo) {
                    Some((lat, lon)) => CoordExtract::Valid(lat, lon),
                    None => CoordExtract::Invalid,
                },
                _ => CoordExtract::Invalid,
            };
        }

        if self.latitude.is_some() || self.longitude.is_some() {
            return match (self.latitude, self.longitude) {
                (Some(la), Some(lo)) => match validate_coords(la, lo) {
                    Some((lat, lon)) => CoordExtract::Valid(lat, lon),
                    None => CoordExtract::Invalid,
                },
                _ => CoordExtract::Invalid,
            };
        }

        if let Some(ref s) = self.lat_lng.as_deref().or(self.point.as_deref()) {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return CoordExtract::Missing;
            }
            return match parse_coord_string(trimmed) {
                Some((lat, lon)) => CoordExtract::Valid(lat, lon),
                None => CoordExtract::Invalid,
            };
        }

        CoordExtract::Missing
    }
}

#[derive(Debug, Deserialize)]
struct ActivityCandidate {
    #[serde(rename = "type")]
    activity_type: Option<String>,
    confidence: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct ActivityReading {
    #[serde(default)]
    activity: Vec<ActivityCandidate>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoogleLocationRecord {
    #[serde(flatten)]
    coords: RawCoords,
    timestamp: Option<String>,
    timestamp_ms: Option<StringOrInt>,
    accuracy: Option<f64>,
    altitude: Option<f64>,
    velocity: Option<f64>,
    source: Option<String>,
    device_tag: Option<StringOrInt>,
    #[serde(default)]
    activity: Vec<ActivityReading>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DurationRange {
    start_timestamp: Option<String>,
    start_timestamp_ms: Option<StringOrInt>,
    end_timestamp: Option<String>,
    end_timestamp_ms: Option<StringOrInt>,
}

impl DurationRange {
    fn start(&self) -> Option<ParsedTime> {
        self.start_timestamp
            .as_deref()
            .and_then(parse_flexible_timestamp)
            .or_else(|| self.start_timestamp_ms.as_ref().and_then(StringOrInt::to_parsed_time))
    }

    fn end(&self) -> Option<ParsedTime> {
        self.end_timestamp
            .as_deref()
            .and_then(parse_flexible_timestamp)
            .or_else(|| self.end_timestamp_ms.as_ref().and_then(StringOrInt::to_parsed_time))
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SemanticLocation {
    #[serde(flatten)]
    coords: RawCoords,
    name: Option<String>,
    address: Option<String>,
    place_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlaceVisit {
    location: Option<SemanticLocation>,
    duration: Option<DurationRange>,
    place_confidence: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WaypointPath {
    #[serde(default)]
    waypoints: Vec<RawCoords>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPathPoint {
    #[serde(flatten)]
    coords: RawCoords,
    timestamp: Option<String>,
    timestamp_ms: Option<StringOrInt>,
    accuracy_meters: Option<f64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SimplifiedRawPath {
    #[serde(default)]
    points: Vec<RawPathPoint>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActivitySegment {
    start_location: Option<RawCoords>,
    end_location: Option<RawCoords>,
    duration: Option<DurationRange>,
    activity_type: Option<String>,
    distance: Option<f64>,
    waypoint_path: Option<WaypointPath>,
    simplified_raw_path: Option<SimplifiedRawPath>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimelineObject {
    place_visit: Option<PlaceVisit>,
    activity_segment: Option<ActivitySegment>,
}

// --- Modern on-device Google Timeline.json structures ---

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimelinePlaceLocation {
    #[serde(alias = "LatLng")]
    lat_lng: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimelineVisitCandidate {
    place_id: Option<String>,
    semantic_type: Option<String>,
    place_location: Option<TimelinePlaceLocation>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimelineVisit {
    top_candidate: Option<TimelineVisitCandidate>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimelineActivityCandidate {
    #[serde(rename = "type")]
    activity_type: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimelineActivity {
    start: Option<TimelinePlaceLocation>,
    end: Option<TimelinePlaceLocation>,
    distance_meters: Option<f64>,
    top_candidate: Option<TimelineActivityCandidate>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimelinePathEntry {
    point: Option<String>,
    time: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SemanticSegment {
    start_time: Option<String>,
    end_time: Option<String>,
    visit: Option<TimelineVisit>,
    activity: Option<TimelineActivity>,
    #[serde(default)]
    timeline_path: Vec<TimelinePathEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSignalPosition {
    #[serde(alias = "LatLng")]
    lat_lng: Option<String>,
    timestamp: Option<String>,
    accuracy_meters: Option<f64>,
    altitude_meters: Option<f64>,
    speed_meters_per_second: Option<f64>,
    source: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSignal {
    position: Option<RawSignalPosition>,
}

/// Stream-parse a Google Takeout `Records.json`, Semantic Location History JSON, or
/// modern on-device `Timeline.json` file without materializing the full array in memory.
pub fn parse_google_json<R: Read>(
    reader: R,
    emitter: &mut Emitter<'_>,
) -> Result<(), PluginError> {
    let mut de = serde_json::Deserializer::from_reader(reader);
    let mut state = StreamState {
        emitter,
        point_index: 0,
        matched_section: false,
        stopped_by_cap: false,
        fatal_error: None,
    };

    let seed = RootSeed { state: &mut state };
    let de_result = seed.deserialize(&mut de);

    if let Some(err) = state.fatal_error {
        return Err(err);
    }
    if state.stopped_by_cap {
        return Ok(());
    }
    if let Err(err) = de_result {
        return Err(PluginError::Json(err));
    }
    if !state.matched_section {
        return Err(PluginError::UnsupportedInput);
    }
    Ok(())
}

struct StreamState<'a, 'b> {
    emitter: &'a mut Emitter<'b>,
    point_index: u64,
    matched_section: bool,
    stopped_by_cap: bool,
    fatal_error: Option<PluginError>,
}

impl StreamState<'_, '_> {
    fn check_continue(&mut self) -> bool {
        if self.fatal_error.is_some() || self.stopped_by_cap {
            return false;
        }
        if let Err(e) = self.emitter.check_cancelled() {
            self.fatal_error = Some(e);
            return false;
        }
        true
    }

    fn handle_emit(&mut self, res: Result<bool, PluginError>) -> bool {
        match res {
            Ok(true) => true,
            Ok(false) => {
                if self.emitter.records_capped() {
                    self.stopped_by_cap = true;
                }
                false
            }
            Err(e) => {
                self.fatal_error = Some(e);
                false
            }
        }
    }

    fn handle_location_record(&mut self, idx: usize, rec: GoogleLocationRecord) -> bool {
        if !self.check_continue() {
            return false;
        }
        let (lat, lon) = match rec.coords.extract() {
            CoordExtract::Valid(lat, lon) => (lat, lon),
            CoordExtract::Invalid => {
                self.emitter.warn();
                return true;
            }
            CoordExtract::Missing => return true,
        };

        let time = rec
            .timestamp
            .as_deref()
            .and_then(parse_flexible_timestamp)
            .or_else(|| rec.timestamp_ms.as_ref().and_then(StringOrInt::to_parsed_time));

        let mut attrs = Map::new();
        insert_str(&mut attrs, "source_app", "google_takeout");
        if let Some(alt) = rec.altitude.filter(|v| v.is_finite()) {
            insert_f64(&mut attrs, "altitude_m", alt);
        }
        if let Some(acc) = rec.accuracy.filter(|v| v.is_finite() && *v >= 0.0) {
            insert_f64(&mut attrs, "accuracy_m", acc);
        }
        if let Some(vel) = rec.velocity.filter(|v| v.is_finite() && *v >= 0.0) {
            insert_f64(&mut attrs, "speed_mps", vel);
        }
        if let Some(ref src) = rec.source {
            insert_str(&mut attrs, "location_source", src);
        }
        if let Some(ref tag) = rec.device_tag {
            insert_str(&mut attrs, "device_tag", &tag.as_tag_string());
        }
        if let Some(act) = best_activity(&rec.activity) {
            insert_str(&mut attrs, "activity_type", &act);
        }
        attrs.insert("point_index".to_owned(), Value::from(self.point_index));
        self.point_index = self.point_index.saturating_add(1);

        let res = self.emitter.emit_geo(
            "google_records_parse",
            Some(format!("locations[{idx}]")),
            "google_location_record",
            lat,
            lon,
            time.as_ref(),
            attrs,
        );
        self.handle_emit(res)
    }

    fn handle_timeline_object(&mut self, idx: usize, obj: TimelineObject) -> bool {
        if !self.check_continue() {
            return false;
        }
        if let Some(visit) = obj.place_visit {
            if !self.handle_place_visit(idx, visit) {
                return false;
            }
        }
        if let Some(seg) = obj.activity_segment {
            if !self.handle_activity_segment(idx, seg) {
                return false;
            }
        }
        true
    }

    fn handle_place_visit(&mut self, idx: usize, visit: PlaceVisit) -> bool {
        let start_time = visit.duration.as_ref().and_then(DurationRange::start);
        let end_time = visit.duration.as_ref().and_then(DurationRange::end);
        let dur_secs = match (start_time.as_ref(), end_time.as_ref()) {
            (Some(s), Some(e)) => duration_seconds(s, e),
            _ => None,
        };

        let coord_status = visit
            .location
            .as_ref()
            .map_or(CoordExtract::Missing, |l| l.coords.extract());

        let name = visit.location.as_ref().and_then(|l| l.name.as_deref());
        let address = visit.location.as_ref().and_then(|l| l.address.as_deref());
        let place_id = visit.location.as_ref().and_then(|l| l.place_id.as_deref());

        match coord_status {
            CoordExtract::Valid(lat, lon) => {
                let mut attrs = Map::new();
                insert_str(&mut attrs, "source_app", "google_takeout");
                if let Some(n) = name {
                    insert_str(&mut attrs, "place_name", n);
                }
                if let Some(a) = address {
                    insert_str(&mut attrs, "address", a);
                }
                if let Some(p) = place_id {
                    insert_str(&mut attrs, "place_id", p);
                }
                if let Some(ref c) = visit.place_confidence {
                    insert_str(&mut attrs, "place_confidence", c);
                }
                if let Some(ref e) = end_time.as_ref().and_then(|t| t.utc.as_deref()) {
                    insert_str(&mut attrs, "end_time", e);
                }
                if let Some(d) = dur_secs {
                    insert_f64(&mut attrs, "duration_seconds", d);
                }
                attrs.insert("point_index".to_owned(), Value::from(self.point_index));
                self.point_index = self.point_index.saturating_add(1);

                let res = self.emitter.emit_geo(
                    "google_semantic_parse",
                    Some(format!("timelineObjects[{idx}].placeVisit")),
                    "google_place_visit",
                    lat,
                    lon,
                    start_time.as_ref(),
                    attrs,
                );
                self.handle_emit(res)
            }
            CoordExtract::Invalid => {
                self.emitter.warn();
                true
            }
            CoordExtract::Missing => {
                // Emit a health.activity_record summary for place visits without coordinates.
                if name.is_none()
                    && address.is_none()
                    && place_id.is_none()
                    && start_time.is_none()
                {
                    return true;
                }
                let mut attrs = Map::new();
                insert_str(&mut attrs, "source_app", "google_takeout");
                insert_str(&mut attrs, "record_type", "place_visit");
                if let Some(n) = name {
                    insert_str(&mut attrs, "place_name", n);
                }
                if let Some(a) = address {
                    insert_str(&mut attrs, "address", a);
                }
                if let Some(p) = place_id {
                    insert_str(&mut attrs, "place_id", p);
                }
                if let Some(s) = start_time.as_ref().and_then(|t| t.utc.as_deref()) {
                    insert_str(&mut attrs, "start_time", s);
                }
                if let Some(e) = end_time.as_ref().and_then(|t| t.utc.as_deref()) {
                    insert_str(&mut attrs, "end_time", e);
                }
                if let Some(d) = dur_secs {
                    insert_f64(&mut attrs, "duration_seconds", d);
                }
                let res = self.emitter.emit_health(
                    "google_semantic_parse",
                    Some(format!("timelineObjects[{idx}].placeVisit")),
                    start_time.as_ref(),
                    attrs,
                );
                self.handle_emit(res);
                !self.stopped_by_cap && self.fatal_error.is_none()
            }
        }
    }

    fn handle_activity_segment(&mut self, idx: usize, seg: ActivitySegment) -> bool {
        let start_time = seg.duration.as_ref().and_then(DurationRange::start);
        let end_time = seg.duration.as_ref().and_then(DurationRange::end);
        let dur_secs = match (start_time.as_ref(), end_time.as_ref()) {
            (Some(s), Some(e)) => duration_seconds(s, e),
            _ => None,
        };
        let activity_type = seg.activity_type.as_deref();
        let distance_m = seg.distance.filter(|v| v.is_finite() && *v >= 0.0);

        if let Some(ref start_loc) = seg.start_location {
            match start_loc.extract() {
                CoordExtract::Valid(lat, lon) => {
                    let mut attrs = Map::new();
                    insert_str(&mut attrs, "source_app", "google_takeout");
                    insert_str(&mut attrs, "segment_role", "start");
                    if let Some(act) = activity_type {
                        insert_str(&mut attrs, "activity_type", act);
                    }
                    if let Some(d) = distance_m {
                        insert_f64(&mut attrs, "distance_m", d);
                    }
                    attrs.insert("point_index".to_owned(), Value::from(self.point_index));
                    self.point_index = self.point_index.saturating_add(1);
                    let res = self.emitter.emit_geo(
                        "google_semantic_parse",
                        Some(format!("timelineObjects[{idx}].activitySegment.startLocation")),
                        "google_activity_segment",
                        lat,
                        lon,
                        start_time.as_ref(),
                        attrs,
                    );
                    if !self.handle_emit(res) {
                        return false;
                    }
                }
                CoordExtract::Invalid => self.emitter.warn(),
                CoordExtract::Missing => {}
            }
        }

        if let Some(ref wp) = seg.waypoint_path {
            for (wp_idx, pt) in wp.waypoints.iter().enumerate() {
                if !self.check_continue() {
                    return false;
                }
                match pt.extract() {
                    CoordExtract::Valid(lat, lon) => {
                        let mut attrs = Map::new();
                        insert_str(&mut attrs, "source_app", "google_takeout");
                        insert_str(&mut attrs, "segment_role", "waypoint");
                        if let Some(act) = activity_type {
                            insert_str(&mut attrs, "activity_type", act);
                        }
                        attrs.insert("point_index".to_owned(), Value::from(self.point_index));
                        self.point_index = self.point_index.saturating_add(1);
                        let res = self.emitter.emit_geo(
                            "google_semantic_parse",
                            Some(format!(
                                "timelineObjects[{idx}].activitySegment.waypointPath[{wp_idx}]"
                            )),
                            "google_activity_segment",
                            lat,
                            lon,
                            start_time.as_ref(),
                            attrs,
                        );
                        if !self.handle_emit(res) {
                            return false;
                        }
                    }
                    CoordExtract::Invalid => self.emitter.warn(),
                    CoordExtract::Missing => {}
                }
            }
        }

        if let Some(ref raw_path) = seg.simplified_raw_path {
            for (rp_idx, pt) in raw_path.points.iter().enumerate() {
                if !self.check_continue() {
                    return false;
                }
                match pt.coords.extract() {
                    CoordExtract::Valid(lat, lon) => {
                        let pt_time = pt
                            .timestamp
                            .as_deref()
                            .and_then(parse_flexible_timestamp)
                            .or_else(|| {
                                pt.timestamp_ms
                                    .as_ref()
                                    .and_then(StringOrInt::to_parsed_time)
                            });
                        let mut attrs = Map::new();
                        insert_str(&mut attrs, "source_app", "google_takeout");
                        insert_str(&mut attrs, "segment_role", "raw_path_point");
                        if let Some(act) = activity_type {
                            insert_str(&mut attrs, "activity_type", act);
                        }
                        if let Some(acc) = pt.accuracy_meters.filter(|v| v.is_finite() && *v >= 0.0)
                        {
                            insert_f64(&mut attrs, "accuracy_m", acc);
                        }
                        attrs.insert("point_index".to_owned(), Value::from(self.point_index));
                        self.point_index = self.point_index.saturating_add(1);
                        let res = self.emitter.emit_geo(
                            "google_semantic_parse",
                            Some(format!(
                                "timelineObjects[{idx}].activitySegment.simplifiedRawPath[{rp_idx}]"
                            )),
                            "google_activity_segment",
                            lat,
                            lon,
                            pt_time.as_ref().or(start_time.as_ref()),
                            attrs,
                        );
                        if !self.handle_emit(res) {
                            return false;
                        }
                    }
                    CoordExtract::Invalid => self.emitter.warn(),
                    CoordExtract::Missing => {}
                }
            }
        }

        if let Some(ref end_loc) = seg.end_location {
            match end_loc.extract() {
                CoordExtract::Valid(lat, lon) => {
                    let mut attrs = Map::new();
                    insert_str(&mut attrs, "source_app", "google_takeout");
                    insert_str(&mut attrs, "segment_role", "end");
                    if let Some(act) = activity_type {
                        insert_str(&mut attrs, "activity_type", act);
                    }
                    if let Some(d) = distance_m {
                        insert_f64(&mut attrs, "distance_m", d);
                    }
                    attrs.insert("point_index".to_owned(), Value::from(self.point_index));
                    self.point_index = self.point_index.saturating_add(1);
                    let res = self.emitter.emit_geo(
                        "google_semantic_parse",
                        Some(format!("timelineObjects[{idx}].activitySegment.endLocation")),
                        "google_activity_segment",
                        lat,
                        lon,
                        end_time.as_ref(),
                        attrs,
                    );
                    if !self.handle_emit(res) {
                        return false;
                    }
                }
                CoordExtract::Invalid => self.emitter.warn(),
                CoordExtract::Missing => {}
            }
        }

        if activity_type.is_some() || distance_m.is_some() || dur_secs.is_some() {
            let mut attrs = Map::new();
            insert_str(&mut attrs, "source_app", "google_takeout");
            insert_str(&mut attrs, "record_type", "activity_segment");
            if let Some(act) = activity_type {
                insert_str(&mut attrs, "activity_type", act);
            }
            if let Some(s) = start_time.as_ref().and_then(|t| t.utc.as_deref()) {
                insert_str(&mut attrs, "start_time", s);
            }
            if let Some(e) = end_time.as_ref().and_then(|t| t.utc.as_deref()) {
                insert_str(&mut attrs, "end_time", e);
            }
            if let Some(d) = dur_secs {
                insert_f64(&mut attrs, "duration_seconds", d);
            }
            if let Some(dist) = distance_m {
                insert_f64(&mut attrs, "distance_m", dist);
            }
            let res = self.emitter.emit_health(
                "google_semantic_parse",
                Some(format!("timelineObjects[{idx}].activitySegment")),
                start_time.as_ref(),
                attrs,
            );
            self.handle_emit(res);
            if self.stopped_by_cap || self.fatal_error.is_some() {
                return false;
            }
        }

        true
    }

    fn handle_semantic_segment(&mut self, idx: usize, seg: SemanticSegment) -> bool {
        if !self.check_continue() {
            return false;
        }
        let start_time = seg
            .start_time
            .as_deref()
            .and_then(parse_flexible_timestamp);
        let end_time = seg.end_time.as_deref().and_then(parse_flexible_timestamp);
        let dur_secs = match (start_time.as_ref(), end_time.as_ref()) {
            (Some(s), Some(e)) => duration_seconds(s, e),
            _ => None,
        };

        if let Some(visit) = seg.visit {
            if let Some(cand) = visit.top_candidate {
                let lat_lng_str = cand
                    .place_location
                    .as_ref()
                    .and_then(|p| p.lat_lng.as_deref());
                match lat_lng_str {
                    Some(raw) if !raw.trim().is_empty() => match parse_coord_string(raw) {
                        Some((lat, lon)) => {
                            let mut attrs = Map::new();
                            insert_str(&mut attrs, "source_app", "google_timeline");
                            if let Some(ref pid) = cand.place_id {
                                insert_str(&mut attrs, "place_id", pid);
                            }
                            if let Some(ref st) = cand.semantic_type {
                                insert_str(&mut attrs, "place_name", st);
                            }
                            if let Some(e) = end_time.as_ref().and_then(|t| t.utc.as_deref()) {
                                insert_str(&mut attrs, "end_time", e);
                            }
                            if let Some(d) = dur_secs {
                                insert_f64(&mut attrs, "duration_seconds", d);
                            }
                            attrs.insert("point_index".to_owned(), Value::from(self.point_index));
                            self.point_index = self.point_index.saturating_add(1);
                            let res = self.emitter.emit_geo(
                                "google_timeline_parse",
                                Some(format!("semanticSegments[{idx}].visit")),
                                "google_place_visit",
                                lat,
                                lon,
                                start_time.as_ref(),
                                attrs,
                            );
                            if !self.handle_emit(res) {
                                return false;
                            }
                        }
                        None => self.emitter.warn(),
                    },
                    _ => {
                        let mut attrs = Map::new();
                        insert_str(&mut attrs, "source_app", "google_timeline");
                        insert_str(&mut attrs, "record_type", "place_visit");
                        if let Some(ref pid) = cand.place_id {
                            insert_str(&mut attrs, "place_id", pid);
                        }
                        if let Some(ref st) = cand.semantic_type {
                            insert_str(&mut attrs, "place_name", st);
                        }
                        if let Some(s) = start_time.as_ref().and_then(|t| t.utc.as_deref()) {
                            insert_str(&mut attrs, "start_time", s);
                        }
                        if let Some(e) = end_time.as_ref().and_then(|t| t.utc.as_deref()) {
                            insert_str(&mut attrs, "end_time", e);
                        }
                        if let Some(d) = dur_secs {
                            insert_f64(&mut attrs, "duration_seconds", d);
                        }
                        let res = self.emitter.emit_health(
                            "google_timeline_parse",
                            Some(format!("semanticSegments[{idx}].visit")),
                            start_time.as_ref(),
                            attrs,
                        );
                        self.handle_emit(res);
                        if self.stopped_by_cap || self.fatal_error.is_some() {
                            return false;
                        }
                    }
                }
            }
        }

        if let Some(act) = seg.activity {
            let act_type = act
                .top_candidate
                .as_ref()
                .and_then(|c| c.activity_type.as_deref());
            let dist = act.distance_meters.filter(|v| v.is_finite() && *v >= 0.0);

            if let Some(raw) = act.start.as_ref().and_then(|p| p.lat_lng.as_deref()) {
                match parse_coord_string(raw) {
                    Some((lat, lon)) => {
                        let mut attrs = Map::new();
                        insert_str(&mut attrs, "source_app", "google_timeline");
                        insert_str(&mut attrs, "segment_role", "start");
                        if let Some(t) = act_type {
                            insert_str(&mut attrs, "activity_type", t);
                        }
                        if let Some(d) = dist {
                            insert_f64(&mut attrs, "distance_m", d);
                        }
                        attrs.insert("point_index".to_owned(), Value::from(self.point_index));
                        self.point_index = self.point_index.saturating_add(1);
                        let res = self.emitter.emit_geo(
                            "google_timeline_parse",
                            Some(format!("semanticSegments[{idx}].activity.start")),
                            "google_activity_segment",
                            lat,
                            lon,
                            start_time.as_ref(),
                            attrs,
                        );
                        if !self.handle_emit(res) {
                            return false;
                        }
                    }
                    None => self.emitter.warn(),
                }
            }

            if let Some(raw) = act.end.as_ref().and_then(|p| p.lat_lng.as_deref()) {
                match parse_coord_string(raw) {
                    Some((lat, lon)) => {
                        let mut attrs = Map::new();
                        insert_str(&mut attrs, "source_app", "google_timeline");
                        insert_str(&mut attrs, "segment_role", "end");
                        if let Some(t) = act_type {
                            insert_str(&mut attrs, "activity_type", t);
                        }
                        if let Some(d) = dist {
                            insert_f64(&mut attrs, "distance_m", d);
                        }
                        attrs.insert("point_index".to_owned(), Value::from(self.point_index));
                        self.point_index = self.point_index.saturating_add(1);
                        let res = self.emitter.emit_geo(
                            "google_timeline_parse",
                            Some(format!("semanticSegments[{idx}].activity.end")),
                            "google_activity_segment",
                            lat,
                            lon,
                            end_time.as_ref(),
                            attrs,
                        );
                        if !self.handle_emit(res) {
                            return false;
                        }
                    }
                    None => self.emitter.warn(),
                }
            }

            if act_type.is_some() || dist.is_some() || dur_secs.is_some() {
                let mut attrs = Map::new();
                insert_str(&mut attrs, "source_app", "google_timeline");
                insert_str(&mut attrs, "record_type", "activity_segment");
                if let Some(t) = act_type {
                    insert_str(&mut attrs, "activity_type", t);
                }
                if let Some(s) = start_time.as_ref().and_then(|t| t.utc.as_deref()) {
                    insert_str(&mut attrs, "start_time", s);
                }
                if let Some(e) = end_time.as_ref().and_then(|t| t.utc.as_deref()) {
                    insert_str(&mut attrs, "end_time", e);
                }
                if let Some(d) = dur_secs {
                    insert_f64(&mut attrs, "duration_seconds", d);
                }
                if let Some(d) = dist {
                    insert_f64(&mut attrs, "distance_m", d);
                }
                let res = self.emitter.emit_health(
                    "google_timeline_parse",
                    Some(format!("semanticSegments[{idx}].activity")),
                    start_time.as_ref(),
                    attrs,
                );
                self.handle_emit(res);
                if self.stopped_by_cap || self.fatal_error.is_some() {
                    return false;
                }
            }
        }

        for (p_idx, entry) in seg.timeline_path.iter().enumerate() {
            if !self.check_continue() {
                return false;
            }
            if let Some(ref raw) = entry.point {
                match parse_coord_string(raw) {
                    Some((lat, lon)) => {
                        let t = entry.time.as_deref().and_then(parse_flexible_timestamp);
                        let mut attrs = Map::new();
                        insert_str(&mut attrs, "source_app", "google_timeline");
                        insert_str(&mut attrs, "segment_role", "timeline_path");
                        attrs.insert("point_index".to_owned(), Value::from(self.point_index));
                        self.point_index = self.point_index.saturating_add(1);
                        let res = self.emitter.emit_geo(
                            "google_timeline_parse",
                            Some(format!("semanticSegments[{idx}].timelinePath[{p_idx}]")),
                            "google_activity_segment",
                            lat,
                            lon,
                            t.as_ref().or(start_time.as_ref()),
                            attrs,
                        );
                        if !self.handle_emit(res) {
                            return false;
                        }
                    }
                    None => self.emitter.warn(),
                }
            }
        }

        true
    }

    fn handle_raw_signal(&mut self, idx: usize, sig: RawSignal) -> bool {
        if !self.check_continue() {
            return false;
        }
        let Some(pos) = sig.position else {
            return true;
        };
        let Some(ref raw) = pos.lat_lng else {
            return true;
        };
        let (lat, lon) = match parse_coord_string(raw) {
            Some(c) => c,
            None => {
                self.emitter.warn();
                return true;
            }
        };
        let time = pos.timestamp.as_deref().and_then(parse_flexible_timestamp);
        let mut attrs = Map::new();
        insert_str(&mut attrs, "source_app", "google_timeline");
        if let Some(acc) = pos.accuracy_meters.filter(|v| v.is_finite() && *v >= 0.0) {
            insert_f64(&mut attrs, "accuracy_m", acc);
        }
        if let Some(alt) = pos.altitude_meters.filter(|v| v.is_finite()) {
            insert_f64(&mut attrs, "altitude_m", alt);
        }
        if let Some(spd) = pos
            .speed_meters_per_second
            .filter(|v| v.is_finite() && *v >= 0.0)
        {
            insert_f64(&mut attrs, "speed_mps", spd);
        }
        if let Some(ref src) = pos.source {
            insert_str(&mut attrs, "location_source", src);
        }
        attrs.insert("point_index".to_owned(), Value::from(self.point_index));
        self.point_index = self.point_index.saturating_add(1);

        let res = self.emitter.emit_geo(
            "google_timeline_parse",
            Some(format!("rawSignals[{idx}].position")),
            "google_location_record",
            lat,
            lon,
            time.as_ref(),
            attrs,
        );
        self.handle_emit(res)
    }
}

fn best_activity(readings: &[ActivityReading]) -> Option<String> {
    let mut best: Option<(i64, &str)> = None;
    for reading in readings {
        for cand in &reading.activity {
            let Some(ref t) = cand.activity_type else {
                continue;
            };
            let t = t.trim();
            if t.is_empty() {
                continue;
            }
            let conf = cand.confidence.unwrap_or(0);
            if best.is_none_or(|(b_conf, _)| conf > b_conf) {
                best = Some((conf, t));
            }
        }
    }
    best.map(|(_, t)| t.to_owned())
}

// --- Streaming serde::de::DeserializeSeed visitors ---

struct RootSeed<'r, 'a, 'b> {
    state: &'r mut StreamState<'a, 'b>,
}

impl<'de> DeserializeSeed<'de> for RootSeed<'_, '_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for RootSeed<'_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Google Location History JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if !self.state.check_continue() {
                return Err(serde::de::Error::custom("stopped"));
            }
            match key.as_str() {
                "locations" => {
                    self.state.matched_section = true;
                    map.next_value_seed(LocationsSeqSeed { state: self.state })?;
                }
                "timelineObjects" => {
                    self.state.matched_section = true;
                    map.next_value_seed(TimelineObjectsSeqSeed { state: self.state })?;
                }
                "semanticSegments" => {
                    self.state.matched_section = true;
                    map.next_value_seed(SemanticSegmentsSeqSeed { state: self.state })?;
                }
                "rawSignals" => {
                    self.state.matched_section = true;
                    map.next_value_seed(RawSignalsSeqSeed { state: self.state })?;
                }
                _ => {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
            if self.state.fatal_error.is_some() || self.state.stopped_by_cap {
                return Err(serde::de::Error::custom("stopped"));
            }
        }
        Ok(())
    }
}

macro_rules! impl_seq_seed {
    ($seed_name:ident, $item_ty:ty, $handler:ident) => {
        struct $seed_name<'r, 'a, 'b> {
            state: &'r mut StreamState<'a, 'b>,
        }

        impl<'de> DeserializeSeed<'de> for $seed_name<'_, '_, '_> {
            type Value = ();

            fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
                deserializer.deserialize_seq(self)
            }
        }

        impl<'de> Visitor<'de> for $seed_name<'_, '_, '_> {
            type Value = ();

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON array")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
                let mut idx: usize = 0;
                while let Some(item) = seq.next_element::<$item_ty>()? {
                    let keep_going = self.state.$handler(idx, item);
                    idx = idx.saturating_add(1);
                    if !keep_going {
                        return Err(serde::de::Error::custom("stopped"));
                    }
                }
                Ok(())
            }
        }
    };
}

impl_seq_seed!(LocationsSeqSeed, GoogleLocationRecord, handle_location_record);
impl_seq_seed!(TimelineObjectsSeqSeed, TimelineObject, handle_timeline_object);
impl_seq_seed!(SemanticSegmentsSeqSeed, SemanticSegment, handle_semantic_segment);
impl_seq_seed!(RawSignalsSeqSeed, RawSignal, handle_raw_signal);
