use std::{
    collections::BTreeMap,
    fs::File,
    io::BufReader,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use chrono::Utc;
use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};
use serde_json::{Map, Number, Value};

use crate::{
    model::{
        Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
        Provenance, Warning,
    },
    time::{TimestampEvidence, normalize as normalize_timestamp},
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress.push((completed, total, message.into()));
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PointKind {
    Waypoint {
        index: u64,
    },
    RoutePoint {
        route_index: u64,
        point_index: u64,
    },
    TrackPoint {
        track_index: u64,
        segment_index: u64,
        point_index: u64,
    },
}

#[derive(Debug)]
struct PointBuilder {
    kind: PointKind,
    depth: usize,
    start: u64,
    xml_path: String,
    latitude_raw: Option<String>,
    longitude_raw: Option<String>,
    fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct PointData {
    latitude: f64,
    longitude: f64,
    elevation_m: Option<f64>,
    explicit_speed_mps: Option<f64>,
    derived_speed_mps: Option<f64>,
    timestamp: Option<TimestampEvidence>,
    fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct PreviousPoint {
    latitude: f64,
    longitude: f64,
    instant: Option<chrono::DateTime<Utc>>,
}

#[derive(Debug, Default)]
struct PathSummary {
    point_count: u64,
    timestamped_count: u64,
    total_distance_m: f64,
    max_speed_mps: Option<f64>,
    min_latitude: Option<f64>,
    max_latitude: Option<f64>,
    min_longitude: Option<f64>,
    max_longitude: Option<f64>,
    min_elevation_m: Option<f64>,
    max_elevation_m: Option<f64>,
    first_timestamp: Option<TimestampEvidence>,
    last_timestamp: Option<TimestampEvidence>,
    previous: Option<PreviousPoint>,
}

impl PathSummary {
    fn start_segment(&mut self) {
        self.previous = None;
    }

    fn observe(&mut self, point: &mut PointData) {
        self.point_count += 1;
        update_min(&mut self.min_latitude, point.latitude);
        update_max(&mut self.max_latitude, point.latitude);
        update_min(&mut self.min_longitude, point.longitude);
        update_max(&mut self.max_longitude, point.longitude);
        if let Some(elevation) = point.elevation_m {
            update_min(&mut self.min_elevation_m, elevation);
            update_max(&mut self.max_elevation_m, elevation);
        }
        if let Some(timestamp) = &point.timestamp {
            self.timestamped_count += 1;
            if self.first_timestamp.is_none() {
                self.first_timestamp = Some(timestamp.clone());
            }
            self.last_timestamp = Some(timestamp.clone());
        }
        if let Some(previous) = &self.previous {
            let distance = haversine_m(
                previous.latitude,
                previous.longitude,
                point.latitude,
                point.longitude,
            );
            self.total_distance_m += distance;
            if point.explicit_speed_mps.is_none() {
                if let (Some(left), Some(right)) = (
                    previous.instant.as_ref(),
                    point
                        .timestamp
                        .as_ref()
                        .and_then(|value| value.instant.as_ref()),
                ) {
                    let milliseconds = right.signed_duration_since(left).num_milliseconds();
                    if milliseconds > 0 {
                        point.derived_speed_mps = Some(distance / (milliseconds as f64 / 1_000.0));
                    }
                }
            }
        }
        if let Some(speed) = point.explicit_speed_mps.or(point.derived_speed_mps) {
            update_max(&mut self.max_speed_mps, speed);
        }
        self.previous = Some(PreviousPoint {
            latitude: point.latitude,
            longitude: point.longitude,
            instant: point.timestamp.as_ref().and_then(|value| value.instant),
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathKind {
    Route,
    Track,
}

#[derive(Debug)]
struct PathBuilder {
    kind: PathKind,
    index: u64,
    depth: usize,
    start: u64,
    xml_path: String,
    fields: BTreeMap<String, String>,
    summary: PathSummary,
    segment_count: u64,
    current_segment: u64,
    current_segment_points: u64,
    route_points: u64,
}

#[derive(Debug)]
struct Capture {
    depth: usize,
    name: String,
    value: String,
}

#[derive(Debug, Clone)]
struct RootInfo {
    version: String,
    format_label: String,
    creator: Option<String>,
}

pub fn parse_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let metadata = std::fs::metadata(&input.staged_path)?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }

    let file = File::open(&input.staged_path)?;
    let mut reader = Reader::from_reader(BufReader::with_capacity(64 * 1024, file));
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = true;
    let mut buffer = Vec::with_capacity(64 * 1024);
    let mut stack: Vec<String> = Vec::new();
    let mut root: Option<RootInfo> = None;
    let mut root_closed = false;
    let mut point: Option<PointBuilder> = None;
    let mut route: Option<PathBuilder> = None;
    let mut track: Option<PathBuilder> = None;
    let mut capture: Option<Capture> = None;
    let mut waypoint_index = 0_u64;
    let mut route_index = 0_u64;
    let mut track_index = 0_u64;
    let mut stats = ParseStats::default();
    let source = source_path(input);

    loop {
        check_cancelled(&cancelled)?;
        if stats.xml_events >= config.max_xml_events {
            return Err(PluginError::XmlEventLimit(config.max_xml_events));
        }
        let event_start = reader.buffer_position();
        let event = reader.read_event_into(&mut buffer)?;
        let event_end = reader.buffer_position();
        stats.xml_events += 1;
        if stats
            .xml_events
            .is_multiple_of(config.progress_interval_events)
        {
            sink.progress(event_end, Some(metadata.len()), "Parsing bounded GPX XML")?;
        }

        match event {
            Event::Start(element) => {
                let name = local_name(element.name().as_ref())?;
                if stack.len() + 1 > config.max_xml_depth {
                    return Err(PluginError::XmlDepthLimit(config.max_xml_depth));
                }
                if stack.is_empty() {
                    if root.is_some() || root_closed {
                        return Err(PluginError::MalformedGpx(
                            "multiple document elements are not allowed".into(),
                        ));
                    }
                    root = Some(parse_root(&reader, &element)?);
                    stack.push(name);
                    buffer.clear();
                    continue;
                }
                let parent = stack.last().map(String::as_str).unwrap_or_default();
                start_container(
                    &reader,
                    &element,
                    &name,
                    parent,
                    stack.len() + 1,
                    event_start,
                    config,
                    &mut point,
                    &mut route,
                    &mut track,
                    &mut waypoint_index,
                    &mut route_index,
                    &mut track_index,
                    &mut stats,
                )?;
                let next_depth = stack.len() + 1;
                if capture.is_none() {
                    capture = capture_for(
                        &name,
                        next_depth,
                        point.as_ref(),
                        route.as_ref(),
                        track.as_ref(),
                    );
                }
                stack.push(name);
            }
            Event::Empty(element) => {
                let name = local_name(element.name().as_ref())?;
                if stack.is_empty() {
                    return Err(PluginError::UnsupportedGpx(
                        "an empty GPX document has no usable location records".into(),
                    ));
                }
                let parent = stack.last().map(String::as_str).unwrap_or_default();
                start_container(
                    &reader,
                    &element,
                    &name,
                    parent,
                    stack.len() + 1,
                    event_start,
                    config,
                    &mut point,
                    &mut route,
                    &mut track,
                    &mut waypoint_index,
                    &mut route_index,
                    &mut track_index,
                    &mut stats,
                )?;
                finish_container(
                    &name,
                    stack.len() + 1,
                    event_end,
                    input,
                    root.as_ref()
                        .ok_or_else(|| PluginError::MalformedGpx("missing gpx root".into()))?,
                    config,
                    &source,
                    &mut point,
                    &mut route,
                    &mut track,
                    &mut stats,
                    sink,
                )?;
            }
            Event::Text(text) => {
                if capture.is_some() || stack.is_empty() {
                    let decoded = text.decode().map_err(|error| {
                        PluginError::MalformedGpx(format!("invalid XML text encoding: {error}"))
                    })?;
                    let decoded = quick_xml::escape::unescape(&decoded).map_err(|error| {
                        PluginError::MalformedGpx(format!("invalid XML entity reference: {error}"))
                    })?;
                    if stack.is_empty() && !decoded.trim().is_empty() {
                        return Err(PluginError::MalformedGpx(
                            "text outside the GPX document element is not allowed".into(),
                        ));
                    }
                    if let Some(capture) = capture.as_mut() {
                        append_text(capture, &decoded, config.max_text_bytes)?;
                    }
                }
            }
            Event::CData(text) => {
                let decoded = text.decode().map_err(|error| {
                    PluginError::MalformedGpx(format!("invalid CDATA encoding: {error}"))
                })?;
                if stack.is_empty() {
                    return Err(PluginError::MalformedGpx(
                        "CDATA outside the GPX document element is not allowed".into(),
                    ));
                }
                if let Some(capture) = capture.as_mut() {
                    append_text(capture, &decoded, config.max_text_bytes)?;
                }
            }
            Event::GeneralRef(reference) => {
                let decoded = reference.decode().map_err(|error| {
                    PluginError::MalformedGpx(format!("invalid XML reference: {error}"))
                })?;
                let value = if let Some(character) = reference.resolve_char_ref()? {
                    character.to_string()
                } else if let Some(value) = quick_xml::escape::resolve_xml_entity(&decoded) {
                    value.to_owned()
                } else {
                    return Err(PluginError::UnsafeXml);
                };
                if stack.is_empty() {
                    return Err(PluginError::MalformedGpx(
                        "character references outside the GPX document element are not allowed"
                            .into(),
                    ));
                }
                if let Some(capture) = capture.as_mut() {
                    append_text(capture, &value, config.max_text_bytes)?;
                }
            }
            Event::End(element) => {
                let name = local_name(element.name().as_ref())?;
                if let Some(active) = capture.as_ref() {
                    if active.depth == stack.len() && active.name == name {
                        let finished = capture.take().expect("capture was present");
                        apply_capture(finished, point.as_mut(), route.as_mut(), track.as_mut());
                    }
                }
                finish_container(
                    &name,
                    stack.len(),
                    event_end,
                    input,
                    root.as_ref()
                        .ok_or_else(|| PluginError::MalformedGpx("missing gpx root".into()))?,
                    config,
                    &source,
                    &mut point,
                    &mut route,
                    &mut track,
                    &mut stats,
                    sink,
                )?;
                let opened = stack.pop().ok_or_else(|| {
                    PluginError::MalformedGpx(format!("unexpected closing element {name}"))
                })?;
                if opened != name {
                    return Err(PluginError::MalformedGpx(format!(
                        "closing element {name} does not match {opened}"
                    )));
                }
                if stack.is_empty() {
                    if name != "gpx" {
                        return Err(PluginError::UnsupportedGpx(
                            "document element must be gpx".into(),
                        ));
                    }
                    root_closed = true;
                }
            }
            Event::DocType(_) => return Err(PluginError::UnsafeXml),
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
            Event::Eof => {
                stats.bytes_read = event_end;
                break;
            }
        }
        buffer.clear();
    }

    if root.is_none() {
        return Err(PluginError::UnsupportedGpx(
            "missing gpx document element".into(),
        ));
    }
    if !root_closed || !stack.is_empty() {
        return Err(PluginError::MalformedGpx(
            "GPX document ended before the root element closed".into(),
        ));
    }
    if point.is_some() || route.is_some() || track.is_some() {
        return Err(PluginError::MalformedGpx(
            "GPX document ended with an incomplete location record".into(),
        ));
    }
    sink.progress(
        metadata.len(),
        Some(metadata.len()),
        "GPX analysis complete",
    )?;
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn start_container(
    reader: &Reader<BufReader<File>>,
    element: &BytesStart<'_>,
    name: &str,
    parent: &str,
    depth: usize,
    start: u64,
    config: &ParseConfig,
    point: &mut Option<PointBuilder>,
    route: &mut Option<PathBuilder>,
    track: &mut Option<PathBuilder>,
    waypoint_index: &mut u64,
    route_index: &mut u64,
    track_index: &mut u64,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    match (parent, name) {
        ("gpx", "wpt") => {
            if point.is_some() {
                return Err(PluginError::MalformedGpx("nested GPX point".into()));
            }
            count_point(config, stats)?;
            *waypoint_index += 1;
            *point = Some(new_point(
                reader,
                element,
                PointKind::Waypoint {
                    index: *waypoint_index,
                },
                depth,
                start,
                format!("/gpx/wpt[{}]", *waypoint_index),
            )?);
        }
        ("gpx", "rte") => {
            if route.is_some() || track.is_some() || point.is_some() {
                return Err(PluginError::MalformedGpx("nested GPX route".into()));
            }
            *route_index += 1;
            *route = Some(PathBuilder {
                kind: PathKind::Route,
                index: *route_index,
                depth,
                start,
                xml_path: format!("/gpx/rte[{}]", *route_index),
                fields: BTreeMap::new(),
                summary: PathSummary::default(),
                segment_count: 0,
                current_segment: 0,
                current_segment_points: 0,
                route_points: 0,
            });
        }
        ("rte", "rtept") => {
            let active = route.as_mut().ok_or_else(|| {
                PluginError::MalformedGpx("route point appeared outside a route".into())
            })?;
            if point.is_some() {
                return Err(PluginError::MalformedGpx("nested GPX point".into()));
            }
            count_point(config, stats)?;
            active.route_points += 1;
            *point = Some(new_point(
                reader,
                element,
                PointKind::RoutePoint {
                    route_index: active.index,
                    point_index: active.route_points,
                },
                depth,
                start,
                format!("{}/rtept[{}]", active.xml_path, active.route_points),
            )?);
        }
        ("gpx", "trk") => {
            if track.is_some() || route.is_some() || point.is_some() {
                return Err(PluginError::MalformedGpx("nested GPX track".into()));
            }
            *track_index += 1;
            *track = Some(PathBuilder {
                kind: PathKind::Track,
                index: *track_index,
                depth,
                start,
                xml_path: format!("/gpx/trk[{}]", *track_index),
                fields: BTreeMap::new(),
                summary: PathSummary::default(),
                segment_count: 0,
                current_segment: 0,
                current_segment_points: 0,
                route_points: 0,
            });
        }
        ("trk", "trkseg") => {
            let active = track.as_mut().ok_or_else(|| {
                PluginError::MalformedGpx("track segment appeared outside a track".into())
            })?;
            active.segment_count += 1;
            active.current_segment = active.segment_count;
            active.current_segment_points = 0;
            active.summary.start_segment();
        }
        ("trkseg", "trkpt") => {
            let active = track.as_mut().ok_or_else(|| {
                PluginError::MalformedGpx("track point appeared outside a track".into())
            })?;
            if active.current_segment == 0 {
                return Err(PluginError::MalformedGpx(
                    "track point appeared outside a track segment".into(),
                ));
            }
            if point.is_some() {
                return Err(PluginError::MalformedGpx("nested GPX point".into()));
            }
            count_point(config, stats)?;
            active.current_segment_points += 1;
            *point = Some(new_point(
                reader,
                element,
                PointKind::TrackPoint {
                    track_index: active.index,
                    segment_index: active.current_segment,
                    point_index: active.current_segment_points,
                },
                depth,
                start,
                format!(
                    "{}/trkseg[{}]/trkpt[{}]",
                    active.xml_path, active.current_segment, active.current_segment_points
                ),
            )?);
        }
        _ => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finish_container(
    name: &str,
    depth: usize,
    end: u64,
    input: &InputMessage,
    root: &RootInfo,
    config: &ParseConfig,
    source: &str,
    point: &mut Option<PointBuilder>,
    route: &mut Option<PathBuilder>,
    track: &mut Option<PathBuilder>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    match name {
        "wpt" | "rtept" | "trkpt"
            if point.as_ref().is_some_and(|builder| builder.depth == depth) =>
        {
            let builder = point.take().expect("point was present");
            finish_point(
                builder, end, input, root, config, source, route, track, stats, sink,
            )?;
        }
        "rte" if route.as_ref().is_some_and(|builder| builder.depth == depth) => {
            let builder = route.take().expect("route was present");
            emit_path(builder, end, input, root, source, stats, sink)?;
        }
        "trk" if track.as_ref().is_some_and(|builder| builder.depth == depth) => {
            let builder = track.take().expect("track was present");
            emit_path(builder, end, input, root, source, stats, sink)?;
        }
        "trkseg"
            if track
                .as_ref()
                .is_some_and(|builder| builder.depth + 1 == depth) =>
        {
            if let Some(builder) = track.as_mut() {
                builder.current_segment = 0;
                builder.current_segment_points = 0;
            }
        }
        _ => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finish_point(
    builder: PointBuilder,
    end: u64,
    input: &InputMessage,
    root: &RootInfo,
    config: &ParseConfig,
    source: &str,
    route: &mut Option<PathBuilder>,
    track: &mut Option<PathBuilder>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let latitude = parse_coordinate(builder.latitude_raw.as_deref(), true);
    let longitude = parse_coordinate(builder.longitude_raw.as_deref(), false);
    let (Some(latitude), Some(longitude)) = (latitude, longitude) else {
        warning(
            sink,
            stats,
            "INVALID_COORDINATE",
            format!(
                "{} has missing, non-finite, or out-of-range coordinates",
                builder.xml_path
            ),
        )?;
        return Ok(());
    };
    let timestamp = builder
        .fields
        .get("time")
        .and_then(|value| normalize_timestamp(value, config.default_timezone_offset_minutes));
    if builder.fields.contains_key("time") && timestamp.is_none() {
        warning(
            sink,
            stats,
            "INVALID_TIMESTAMP",
            format!("{} contains an invalid GPX timestamp", builder.xml_path),
        )?;
    }
    let mut data = PointData {
        latitude,
        longitude,
        elevation_m: finite_field(&builder.fields, "ele"),
        explicit_speed_mps: non_negative_field(&builder.fields, "speed"),
        derived_speed_mps: None,
        timestamp,
        fields: builder.fields,
    };
    match builder.kind {
        PointKind::RoutePoint { .. } => {
            route
                .as_mut()
                .ok_or_else(|| PluginError::MalformedGpx("route point lost parent route".into()))?
                .summary
                .observe(&mut data);
        }
        PointKind::TrackPoint { .. } => {
            track
                .as_mut()
                .ok_or_else(|| PluginError::MalformedGpx("track point lost parent track".into()))?
                .summary
                .observe(&mut data);
        }
        PointKind::Waypoint { .. } => {}
    }

    let provenance = point_provenance(root, source, builder.xml_path, builder.start, end, &data);
    if matches!(builder.kind, PointKind::Waypoint { .. }) {
        let mut attributes = point_attributes(&data, source, input, root);
        attributes.insert(
            "bookmark_index".into(),
            Value::from(point_index(builder.kind)),
        );
        attributes.insert("geolocation_ready".into(), Value::Bool(true));
        emit(
            sink,
            stats,
            Artifact {
                artifact_type: "gps.bookmark".into(),
                category: "data".into(),
                timestamp: data.timestamp.as_ref().and_then(|value| value.utc.clone()),
                attributes,
                provenance: provenance.clone(),
                sensitivity: "private".into(),
            },
        )?;
        stats.waypoints += 1;
    }

    let mut attributes = point_attributes(&data, source, input, root);
    attributes.insert(
        "location_kind".into(),
        Value::String(
            match builder.kind {
                PointKind::Waypoint { .. } => "gpx_waypoint",
                PointKind::RoutePoint { .. } => "gpx_route_point",
                PointKind::TrackPoint { .. } => "gpx_track_point",
            }
            .into(),
        ),
    );
    match builder.kind {
        PointKind::Waypoint { index } => {
            attributes.insert("bookmark_index".into(), Value::from(index));
        }
        PointKind::RoutePoint {
            route_index,
            point_index,
        } => {
            attributes.insert("route_index".into(), Value::from(route_index));
            attributes.insert("point_index".into(), Value::from(point_index));
        }
        PointKind::TrackPoint {
            track_index,
            segment_index,
            point_index,
        } => {
            attributes.insert("track_index".into(), Value::from(track_index));
            attributes.insert("segment_index".into(), Value::from(segment_index));
            attributes.insert("point_index".into(), Value::from(point_index));
        }
    }
    emit(
        sink,
        stats,
        Artifact {
            artifact_type: "geo.location".into(),
            category: "data".into(),
            timestamp: data.timestamp.as_ref().and_then(|value| value.utc.clone()),
            attributes,
            provenance,
            sensitivity: "private".into(),
        },
    )?;
    stats.points += 1;
    Ok(())
}

fn emit_path(
    builder: PathBuilder,
    end: u64,
    input: &InputMessage,
    root: &RootInfo,
    source: &str,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let mut attributes = Map::new();
    attributes.insert("source_path".into(), Value::String(source.into()));
    attributes.insert("gpx_version".into(), Value::String(root.version.clone()));
    attributes.insert("path_index".into(), Value::from(builder.index));
    attributes.insert(
        "point_count".into(),
        Value::from(builder.summary.point_count),
    );
    attributes.insert(
        "timestamped_point_count".into(),
        Value::from(builder.summary.timestamped_count),
    );
    attributes.insert("coordinate_system".into(), Value::String("WGS84".into()));
    attributes.insert(
        "geolocation_ready".into(),
        Value::Bool(builder.summary.point_count > 0),
    );
    insert_number(
        &mut attributes,
        "distance_m",
        builder.summary.total_distance_m,
    );
    insert_optional_number(
        &mut attributes,
        "max_speed_mps",
        builder.summary.max_speed_mps,
    );
    insert_optional_number(
        &mut attributes,
        "min_latitude",
        builder.summary.min_latitude,
    );
    insert_optional_number(
        &mut attributes,
        "max_latitude",
        builder.summary.max_latitude,
    );
    insert_optional_number(
        &mut attributes,
        "min_longitude",
        builder.summary.min_longitude,
    );
    insert_optional_number(
        &mut attributes,
        "max_longitude",
        builder.summary.max_longitude,
    );
    insert_optional_number(
        &mut attributes,
        "min_elevation_m",
        builder.summary.min_elevation_m,
    );
    insert_optional_number(
        &mut attributes,
        "max_elevation_m",
        builder.summary.max_elevation_m,
    );
    copy_fields(&mut attributes, &builder.fields);
    if let Some(creator) = &root.creator {
        attributes.insert("creator".into(), Value::String(creator.clone()));
    }
    if let Some(object_id) = &input.object_id {
        attributes.insert("source_object_id".into(), object_id.clone());
    }
    if let Some(timestamp) = &builder.summary.first_timestamp {
        attributes.insert(
            "started_at_raw".into(),
            Value::String(timestamp.raw.clone()),
        );
        attributes.insert(
            "started_at_normalized".into(),
            Value::String(timestamp.normalized.clone()),
        );
        attributes.insert(
            "started_at_timezone_known".into(),
            Value::Bool(timestamp.timezone_known),
        );
    }
    if let Some(timestamp) = &builder.summary.last_timestamp {
        attributes.insert("ended_at_raw".into(), Value::String(timestamp.raw.clone()));
        attributes.insert(
            "ended_at_normalized".into(),
            Value::String(timestamp.normalized.clone()),
        );
        attributes.insert(
            "ended_at_timezone_known".into(),
            Value::Bool(timestamp.timezone_known),
        );
    }
    if let (Some(first), Some(last)) = (
        builder
            .summary
            .first_timestamp
            .as_ref()
            .and_then(|value| value.instant),
        builder
            .summary
            .last_timestamp
            .as_ref()
            .and_then(|value| value.instant),
    ) {
        let milliseconds = last.signed_duration_since(first).num_milliseconds();
        if milliseconds >= 0 {
            insert_number(
                &mut attributes,
                "duration_seconds",
                milliseconds as f64 / 1_000.0,
            );
            if milliseconds > 0 {
                insert_number(
                    &mut attributes,
                    "average_speed_mps",
                    builder.summary.total_distance_m / (milliseconds as f64 / 1_000.0),
                );
            }
        }
    }
    if builder.kind == PathKind::Track {
        attributes.insert("segment_count".into(), Value::from(builder.segment_count));
    }
    let mut fields = builder
        .fields
        .keys()
        .map(|key| key.to_owned())
        .collect::<Vec<_>>();
    fields.extend([
        "point/@lat".into(),
        "point/@lon".into(),
        "point/ele".into(),
        "point/time".into(),
    ]);
    fields.sort();
    fields.dedup();
    let artifact_type = if builder.kind == PathKind::Route {
        "gps.route"
    } else {
        "gps.track"
    };
    let timestamp = builder
        .summary
        .first_timestamp
        .as_ref()
        .and_then(|value| value.utc.clone());
    emit(
        sink,
        stats,
        Artifact {
            artifact_type: artifact_type.into(),
            category: "data".into(),
            timestamp,
            attributes,
            provenance: Provenance {
                source: source.into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                format: root.format_label.clone(),
                gpx_version: root.version.clone(),
                xml_path: builder.xml_path,
                byte_offset: builder.start,
                byte_length: end.saturating_sub(builder.start),
                fields,
            },
            sensitivity: "private".into(),
        },
    )?;
    if builder.kind == PathKind::Route {
        stats.routes += 1;
    } else {
        stats.tracks += 1;
    }
    Ok(())
}

fn parse_root(
    reader: &Reader<BufReader<File>>,
    element: &BytesStart<'_>,
) -> Result<RootInfo, PluginError> {
    if local_name(element.name().as_ref())? != "gpx" {
        return Err(PluginError::UnsupportedGpx(
            "document element must be gpx".into(),
        ));
    }
    let attributes = attributes(reader, element)?;
    let version = attributes
        .get("version")
        .ok_or_else(|| PluginError::UnsupportedGpx("gpx version attribute is required".into()))?;
    if version != "1.0" && version != "1.1" {
        return Err(PluginError::UnsupportedGpx(format!(
            "only GPX 1.0 and 1.1 are supported, not {version:?}"
        )));
    }
    if let Some(namespace) = attributes.get("xmlns") {
        let expected = format!(
            "http://www.topografix.com/GPX/1/{}",
            if version == "1.0" { "0" } else { "1" }
        );
        if namespace.trim_end_matches('/') != expected {
            return Err(PluginError::UnsupportedGpx(format!(
                "GPX {version} namespace {namespace:?} does not match {expected:?}"
            )));
        }
    }
    Ok(RootInfo {
        format_label: format!("GPX {version}"),
        version: version.clone(),
        creator: attributes.get("creator").cloned(),
    })
}

fn new_point(
    reader: &Reader<BufReader<File>>,
    element: &BytesStart<'_>,
    kind: PointKind,
    depth: usize,
    start: u64,
    xml_path: String,
) -> Result<PointBuilder, PluginError> {
    let mut latitude_raw = None;
    let mut longitude_raw = None;
    for attribute in element.attributes().with_checks(true) {
        let attribute = attribute.map_err(|error| PluginError::MalformedGpx(error.to_string()))?;
        let key_bytes = attribute.key.as_ref();
        let local = key_bytes
            .rsplit(|byte| *byte == b':')
            .next()
            .unwrap_or(key_bytes);
        let value = attribute
            .decode_and_unescape_value(reader.decoder())
            .map_err(|error| {
                let key = String::from_utf8_lossy(local).to_ascii_lowercase();
                PluginError::MalformedGpx(format!("invalid {key} attribute: {error}"))
            })?;
        if value.len() > 2_048 {
            let key = String::from_utf8_lossy(local).to_ascii_lowercase();
            return Err(PluginError::MalformedGpx(format!(
                "{key} attribute exceeds 2048 bytes"
            )));
        }
        if local.eq_ignore_ascii_case(b"lat") {
            latitude_raw = Some(value.into_owned());
        } else if local.eq_ignore_ascii_case(b"lon") {
            longitude_raw = Some(value.into_owned());
        }
    }
    Ok(PointBuilder {
        kind,
        depth,
        start,
        xml_path,
        latitude_raw,
        longitude_raw,
        fields: BTreeMap::new(),
    })
}

fn attributes(
    reader: &Reader<BufReader<File>>,
    element: &BytesStart<'_>,
) -> Result<BTreeMap<String, String>, PluginError> {
    let mut output = BTreeMap::new();
    for attribute in element.attributes().with_checks(true) {
        let attribute = attribute.map_err(|error| PluginError::MalformedGpx(error.to_string()))?;
        let key = String::from_utf8_lossy(attribute.key.as_ref()).into_owned();
        let key = if key == "xmlns" {
            key
        } else {
            key.rsplit(':').next().unwrap_or(&key).to_ascii_lowercase()
        };
        let value = attribute
            .decode_and_unescape_value(reader.decoder())
            .map_err(|error| {
                PluginError::MalformedGpx(format!("invalid {key} attribute: {error}"))
            })?;
        if value.len() > 2_048 {
            return Err(PluginError::MalformedGpx(format!(
                "{key} attribute exceeds 2048 bytes"
            )));
        }
        output.insert(key, value.into_owned());
    }
    Ok(output)
}

fn capture_for(
    name: &str,
    depth: usize,
    point: Option<&PointBuilder>,
    route: Option<&PathBuilder>,
    track: Option<&PathBuilder>,
) -> Option<Capture> {
    const POINT_FIELDS: &[&str] = &[
        "ele",
        "time",
        "name",
        "cmt",
        "desc",
        "src",
        "sym",
        "type",
        "fix",
        "sat",
        "hdop",
        "vdop",
        "pdop",
        "ageofdgpsdata",
        "dgpsid",
        "speed",
        "course",
    ];
    const PATH_FIELDS: &[&str] = &["name", "cmt", "desc", "src", "number", "type"];
    let recognized = point
        .filter(|value| depth == value.depth + 1)
        .map(|_| POINT_FIELDS.contains(&name))
        .or_else(|| {
            route
                .filter(|value| depth == value.depth + 1)
                .map(|_| PATH_FIELDS.contains(&name))
        })
        .or_else(|| {
            track
                .filter(|value| depth == value.depth + 1)
                .map(|_| PATH_FIELDS.contains(&name))
        })
        .unwrap_or(false);
    recognized.then(|| Capture {
        depth,
        name: name.into(),
        value: String::new(),
    })
}

fn append_text(capture: &mut Capture, value: &str, limit: usize) -> Result<(), PluginError> {
    if capture.value.len().saturating_add(value.len()) > limit {
        return Err(PluginError::MalformedGpx(format!(
            "{} text exceeds configured {} byte limit",
            capture.name, limit
        )));
    }
    capture.value.push_str(value);
    Ok(())
}

fn apply_capture(
    capture: Capture,
    point: Option<&mut PointBuilder>,
    route: Option<&mut PathBuilder>,
    track: Option<&mut PathBuilder>,
) {
    let value = clean_text(&capture.value);
    let Some(value) = value else { return };
    if let Some(point) = point.filter(|value| capture.depth == value.depth + 1) {
        point.fields.insert(capture.name, value);
    } else if let Some(route) = route.filter(|value| capture.depth == value.depth + 1) {
        route.fields.insert(capture.name, value);
    } else if let Some(track) = track.filter(|value| capture.depth == value.depth + 1) {
        track.fields.insert(capture.name, value);
    }
}

fn point_attributes(
    data: &PointData,
    source: &str,
    input: &InputMessage,
    root: &RootInfo,
) -> Map<String, Value> {
    let mut attributes = Map::new();
    attributes.insert("source_path".into(), Value::String(source.to_owned()));
    attributes.insert("gpx_version".into(), Value::String(root.version.clone()));
    attributes.insert("latitude".into(), number(data.latitude));
    attributes.insert("longitude".into(), number(data.longitude));
    attributes.insert("coordinate_system".into(), Value::String("WGS84".into()));
    insert_optional_number(&mut attributes, "elevation_m", data.elevation_m);
    if let Some(speed) = data.explicit_speed_mps {
        insert_number(&mut attributes, "speed_mps", speed);
        attributes.insert("speed_source".into(), Value::String("gpx_speed".into()));
    } else if let Some(speed) = data.derived_speed_mps {
        insert_number(&mut attributes, "speed_mps", speed);
        attributes.insert(
            "speed_source".into(),
            Value::String("distance_over_time".into()),
        );
    }
    copy_fields(&mut attributes, &data.fields);
    if let Some(timestamp) = &data.timestamp {
        attributes.insert("timestamp_raw".into(), Value::String(timestamp.raw.clone()));
        attributes.insert(
            "timestamp_normalized".into(),
            Value::String(timestamp.normalized.clone()),
        );
        attributes.insert(
            "timestamp_timezone_known".into(),
            Value::Bool(timestamp.timezone_known),
        );
    }
    if let Some(creator) = &root.creator {
        attributes.insert("creator".into(), Value::String(creator.clone()));
    }
    if let Some(object_id) = &input.object_id {
        attributes.insert("source_object_id".into(), object_id.clone());
    }
    attributes
}

fn point_provenance(
    root: &RootInfo,
    source: &str,
    xml_path: String,
    start: u64,
    end: u64,
    data: &PointData,
) -> Provenance {
    let mut fields = vec!["@lat".into(), "@lon".into()];
    fields.extend(data.fields.keys().cloned());
    fields.sort();
    fields.dedup();
    Provenance {
        source: source.into(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        format: root.format_label.clone(),
        gpx_version: root.version.clone(),
        xml_path,
        byte_offset: start,
        byte_length: end.saturating_sub(start),
        fields,
    }
}

fn emit(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    artifact: Artifact,
) -> Result<(), PluginError> {
    *stats
        .artifact_types
        .entry(artifact.artifact_type.clone())
        .or_default() += 1;
    stats.artifacts += 1;
    sink.artifact(artifact)
}

fn warning(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    code: &str,
    message: String,
) -> Result<(), PluginError> {
    stats.warnings += 1;
    sink.warning(Warning {
        code: code.into(),
        message,
    })
}

fn count_point(config: &ParseConfig, stats: &mut ParseStats) -> Result<(), PluginError> {
    if stats.point_records_seen >= config.max_points {
        Err(PluginError::PointLimit(config.max_points))
    } else {
        stats.point_records_seen += 1;
        Ok(())
    }
}

fn parse_coordinate(raw: Option<&str>, latitude: bool) -> Option<f64> {
    let value = raw?.trim().parse::<f64>().ok()?;
    let valid = value.is_finite()
        && if latitude {
            (-90.0..=90.0).contains(&value)
        } else {
            (-180.0..=180.0).contains(&value)
        };
    valid.then_some(value)
}

fn finite_field(fields: &BTreeMap<String, String>, key: &str) -> Option<f64> {
    fields
        .get(key)?
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
}

fn non_negative_field(fields: &BTreeMap<String, String>, key: &str) -> Option<f64> {
    finite_field(fields, key).filter(|value| *value >= 0.0)
}

fn copy_fields(target: &mut Map<String, Value>, fields: &BTreeMap<String, String>) {
    for key in ["name", "cmt", "desc", "src", "sym", "type", "fix"] {
        if let Some(value) = fields.get(key) {
            target.insert(key.into(), Value::String(value.clone()));
        }
    }
    for key in ["sat", "dgpsid", "number"] {
        if let Some(value) = fields.get(key).and_then(|value| value.parse::<u64>().ok()) {
            target.insert(key.into(), Value::from(value));
        }
    }
    for key in ["hdop", "vdop", "pdop", "ageofdgpsdata", "course"] {
        if let Some(value) = finite_field(fields, key) {
            insert_number(target, key, value);
        }
    }
}

fn source_path(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            input
                .staged_path
                .to_str()
                .unwrap_or("<non-utf8-staged-path>")
        })
        .replace('\\', "/")
}

fn local_name(bytes: &[u8]) -> Result<String, PluginError> {
    let name = std::str::from_utf8(bytes)
        .map_err(|_| PluginError::MalformedGpx("element name is not UTF-8".into()))?;
    Ok(name.rsplit(':').next().unwrap_or(name).to_ascii_lowercase())
}

fn clean_text(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn point_index(kind: PointKind) -> u64 {
    match kind {
        PointKind::Waypoint { index } => index,
        PointKind::RoutePoint { point_index, .. } | PointKind::TrackPoint { point_index, .. } => {
            point_index
        }
    }
}

fn insert_number(target: &mut Map<String, Value>, key: &str, value: f64) {
    if let Some(value) = Number::from_f64(value) {
        target.insert(key.into(), Value::Number(value));
    }
}

fn insert_optional_number(target: &mut Map<String, Value>, key: &str, value: Option<f64>) {
    if let Some(value) = value {
        insert_number(target, key, value);
    }
}

fn number(value: f64) -> Value {
    Number::from_f64(value)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

fn update_min(target: &mut Option<f64>, value: f64) {
    *target = Some(target.map_or(value, |current| current.min(value)));
}

fn update_max(target: &mut Option<f64>, value: f64) {
    *target = Some(target.map_or(value, |current| current.max(value)));
}

fn haversine_m(left_lat: f64, left_lon: f64, right_lat: f64, right_lon: f64) -> f64 {
    const EARTH_RADIUS_M: f64 = 6_371_008.8;
    let left_lat_radians = left_lat.to_radians();
    let right_lat_radians = right_lat.to_radians();
    let delta_latitude = (right_lat - left_lat).to_radians();
    let delta_longitude = (right_lon - left_lon).to_radians();
    let a = (delta_latitude / 2.0).sin().powi(2)
        + left_lat_radians.cos() * right_lat_radians.cos() * (delta_longitude / 2.0).sin().powi(2);
    2.0 * EARTH_RADIUS_M * a.sqrt().asin()
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
