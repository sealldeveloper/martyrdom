use std::io::BufRead;

use quick_xml::{Reader, events::Event};
use serde_json::{Map, Value};

use crate::{
    geo::{insert_f64, insert_str, validate_coords},
    model::{Emitter, PluginError},
    time::parse_timestamp_str,
    xml_util::{
        MAX_TEXT_BYTES, MAX_XML_DEPTH, append_bounded, decode_attributes, local_name,
        resolve_general_ref, validate_doctype,
    },
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum GpxPointKind {
    TrackPoint,
    Waypoint,
    RoutePoint,
}

#[derive(Default)]
struct GpxPointState {
    kind: Option<GpxPointKind>,
    lat: Option<f64>,
    lon: Option<f64>,
    has_raw_lat_or_lon: bool,
    ele: Option<f64>,
    time: Option<String>,
    name: Option<String>,
    speed_mps: Option<f64>,
    accuracy_m: Option<f64>,
    heart_rate_bpm: Option<u64>,
    has_apple_ext: bool,
}

/// Stream-parse GPX 1.0/1.1 files (`<trkpt>`, `<wpt>`, `<rtept>`), including Apple Health
/// `workout-routes/*.gpx` files with `<speed>`, `<hAcc>`, `<vAcc>`, `<course>` extensions.
pub fn parse_gpx<R: BufRead>(
    reader: R,
    source_path: &str,
    emitter: &mut Emitter<'_>,
) -> Result<(), PluginError> {
    let mut xml = Reader::from_reader(reader);
    xml.config_mut().trim_text(false);

    let lower_path = source_path.to_ascii_lowercase();
    let mut is_apple_health_route =
        lower_path.contains("workout-routes") || lower_path.contains("apple_health_export");

    let mut buf = Vec::with_capacity(4096);
    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut capturing = false;

    let mut creator: Option<String> = None;
    let mut track_name: Option<String> = None;
    let mut route_name: Option<String> = None;
    let mut point: Option<GpxPointState> = None;
    let mut point_index: u64 = 0;
    let mut events: u64 = 0;

    loop {
        events = events.saturating_add(1);
        if events % 256 == 0 {
            emitter.check_cancelled()?;
        }
        buf.clear();
        match xml.read_event_into(&mut buf)? {
            Event::DocType(e) => {
                validate_doctype(e.as_ref(), false)?;
            }
            Event::Start(e) => {
                if stack.len() >= MAX_XML_DEPTH {
                    return Err(PluginError::XmlDepthLimit);
                }
                let name = local_name(e.name().as_ref())?;
                match name.as_str() {
                    "gpx" => {
                        for (k, v) in decode_attributes(&e)? {
                            if k.eq_ignore_ascii_case("creator") && !v.trim().is_empty() {
                                let c = v.trim().to_owned();
                                if c.to_ascii_lowercase().contains("apple health") {
                                    is_apple_health_route = true;
                                }
                                creator = Some(c);
                            }
                        }
                    }
                    "trk" => track_name = None,
                    "rte" => route_name = None,
                    "trkpt" | "wpt" | "rtept" => {
                        point = Some(start_gpx_point(&name, &e)?);
                    }
                    _ => {}
                }
                stack.push(name);
                capturing = should_capture_gpx(&stack);
                if capturing {
                    text_buf.clear();
                }
            }
            Event::Empty(e) => {
                let name = local_name(e.name().as_ref())?;
                if matches!(name.as_str(), "trkpt" | "wpt" | "rtept") {
                    let pt = start_gpx_point(&name, &e)?;
                    if !emit_gpx_point(
                        pt,
                        is_apple_health_route,
                        creator.as_deref(),
                        track_name.as_deref(),
                        route_name.as_deref(),
                        &mut point_index,
                        emitter,
                    )? {
                        return Ok(());
                    }
                }
            }
            Event::Text(t) => {
                if capturing {
                    let decoded = t.decode().map_err(|e| {
                        PluginError::MalformedInput(format!("invalid GPX XML text: {e}"))
                    })?;
                    let unescaped = quick_xml::escape::unescape(&decoded).map_err(|e| {
                        PluginError::MalformedInput(format!("invalid GPX XML escape: {e}"))
                    })?;
                    append_bounded(&mut text_buf, &unescaped, MAX_TEXT_BYTES);
                }
            }
            Event::CData(c) => {
                if capturing {
                    let decoded = c.decode().map_err(|e| {
                        PluginError::MalformedInput(format!("invalid GPX CDATA: {e}"))
                    })?;
                    append_bounded(&mut text_buf, &decoded, MAX_TEXT_BYTES);
                }
            }
            Event::GeneralRef(r) => {
                let resolved = resolve_general_ref(&r)?;
                if capturing {
                    append_bounded(&mut text_buf, &resolved, MAX_TEXT_BYTES);
                }
            }
            Event::End(e) => {
                let name = local_name(e.name().as_ref())?;
                if capturing {
                    apply_gpx_text(
                        &stack,
                        text_buf.trim(),
                        &mut track_name,
                        &mut route_name,
                        point.as_mut(),
                    );
                    text_buf.clear();
                    capturing = false;
                }

                if matches!(name.as_str(), "trkpt" | "wpt" | "rtept") {
                    if let Some(pt) = point.take() {
                        let apple = is_apple_health_route || pt.has_apple_ext;
                        if !emit_gpx_point(
                            pt,
                            apple,
                            creator.as_deref(),
                            track_name.as_deref(),
                            route_name.as_deref(),
                            &mut point_index,
                            emitter,
                        )? {
                            return Ok(());
                        }
                    }
                } else if name == "trk" {
                    track_name = None;
                } else if name == "rte" {
                    route_name = None;
                }

                stack.pop();
            }
            Event::Eof => break,
            _ => {}
        }
    }

    Ok(())
}

fn start_gpx_point(
    tag: &str,
    element: &quick_xml::events::BytesStart<'_>,
) -> Result<GpxPointState, PluginError> {
    let kind = match tag {
        "trkpt" => GpxPointKind::TrackPoint,
        "wpt" => GpxPointKind::Waypoint,
        "rtept" => GpxPointKind::RoutePoint,
        _ => GpxPointKind::TrackPoint,
    };
    let mut pt = GpxPointState {
        kind: Some(kind),
        ..Default::default()
    };
    for (k, v) in decode_attributes(element)? {
        if k.eq_ignore_ascii_case("lat") {
            pt.has_raw_lat_or_lon = true;
            pt.lat = v.trim().parse::<f64>().ok();
        } else if k.eq_ignore_ascii_case("lon") {
            pt.has_raw_lat_or_lon = true;
            pt.lon = v.trim().parse::<f64>().ok();
        }
    }
    Ok(pt)
}

fn emit_gpx_point(
    pt: GpxPointState,
    is_apple_health_route: bool,
    creator: Option<&str>,
    track_name: Option<&str>,
    route_name: Option<&str>,
    point_index: &mut u64,
    emitter: &mut Emitter<'_>,
) -> Result<bool, PluginError> {
    let (Some(lat), Some(lon)) = (pt.lat, pt.lon) else {
        if pt.has_raw_lat_or_lon {
            emitter.warn();
        }
        return Ok(true);
    };
    let Some((vlat, vlon)) = validate_coords(lat, lon) else {
        emitter.warn();
        return Ok(true);
    };

    let parsed_time = pt.time.as_deref().and_then(parse_timestamp_str);
    let kind_label = if is_apple_health_route {
        "apple_health_route"
    } else {
        "gpx_trackpoint"
    };
    let source_app = if is_apple_health_route {
        "apple_health"
    } else {
        "gpx"
    };
    let gpx_elem = match pt.kind.unwrap_or(GpxPointKind::TrackPoint) {
        GpxPointKind::TrackPoint => "trkpt",
        GpxPointKind::Waypoint => "wpt",
        GpxPointKind::RoutePoint => "rtept",
    };

    let mut attrs = Map::new();
    insert_str(&mut attrs, "source_app", source_app);
    insert_str(&mut attrs, "gpx_element", gpx_elem);
    if let Some(alt) = pt.ele.filter(|v| v.is_finite()) {
        insert_f64(&mut attrs, "altitude_m", alt);
    }
    if let Some(acc) = pt.accuracy_m.filter(|v| v.is_finite() && *v >= 0.0) {
        insert_f64(&mut attrs, "accuracy_m", acc);
    }
    if let Some(spd) = pt.speed_mps.filter(|v| v.is_finite() && *v >= 0.0) {
        insert_f64(&mut attrs, "speed_mps", spd);
    }
    if let Some(hr) = pt.heart_rate_bpm {
        attrs.insert("heart_rate_bpm".to_owned(), Value::from(hr));
    }
    if let Some(ref pt_name) = pt.name {
        insert_str(&mut attrs, "place_name", pt_name);
    }
    if let Some(tn) = track_name.or(route_name) {
        insert_str(&mut attrs, "track_name", tn);
    }
    if let Some(c) = creator {
        insert_str(&mut attrs, "device_tag", c);
    }
    let idx = *point_index;
    attrs.insert("point_index".to_owned(), Value::from(idx));
    *point_index = point_index.saturating_add(1);

    emitter.emit_geo(
        if is_apple_health_route {
            "apple_health_route_parse"
        } else {
            "gpx_parse"
        },
        Some(format!("gpx:{gpx_elem}#{idx}")),
        kind_label,
        vlat,
        vlon,
        parsed_time.as_ref(),
        attrs,
    )
}

fn should_capture_gpx(stack: &[String]) -> bool {
    let Some(leaf) = stack.last().map(String::as_str) else {
        return false;
    };
    let parent = stack
        .len()
        .checked_sub(2)
        .and_then(|i| stack.get(i))
        .map(String::as_str);
    matches!(
        (parent, leaf),
        (Some("trk"), "name")
            | (Some("rte"), "name")
            | (Some("trkpt" | "wpt" | "rtept"), "ele" | "time" | "name" | "speed" | "hdop")
            | (_, "hAcc" | "accuracy" | "hr" | "speed")
    )
}

fn apply_gpx_text(
    stack: &[String],
    text: &str,
    track_name: &mut Option<String>,
    route_name: &mut Option<String>,
    point: Option<&mut GpxPointState>,
) {
    if text.is_empty() {
        return;
    }
    let Some(leaf) = stack.last().map(String::as_str) else {
        return;
    };
    let parent = stack
        .len()
        .checked_sub(2)
        .and_then(|i| stack.get(i))
        .map(String::as_str);

    if let Some(pt) = point {
        match leaf {
            "ele" if matches!(parent, Some("trkpt" | "wpt" | "rtept")) => {
                pt.ele = text.parse::<f64>().ok();
            }
            "time" if matches!(parent, Some("trkpt" | "wpt" | "rtept")) => {
                pt.time = Some(text.to_owned());
            }
            "name" if matches!(parent, Some("trkpt" | "wpt" | "rtept")) => {
                pt.name = Some(text.to_owned());
            }
            "speed" => {
                if let Ok(v) = text.parse::<f64>() {
                    if v.is_finite() && v >= 0.0 {
                        pt.speed_mps = Some(v);
                    }
                }
            }
            "hAcc" => {
                pt.has_apple_ext = true;
                if let Ok(v) = text.parse::<f64>() {
                    if v.is_finite() && v >= 0.0 {
                        pt.accuracy_m = Some(v);
                    }
                }
            }
            "accuracy" | "hdop" => {
                if pt.accuracy_m.is_none() {
                    if let Ok(v) = text.parse::<f64>() {
                        if v.is_finite() && v >= 0.0 {
                            pt.accuracy_m = Some(v);
                        }
                    }
                }
            }
            "hr" => {
                pt.heart_rate_bpm = text
                    .parse::<u64>()
                    .ok()
                    .or_else(|| text.parse::<f64>().ok().filter(|v| *v >= 0.0).map(|v| v.round() as u64));
            }
            _ => {}
        }
        return;
    }

    match (parent, leaf) {
        (Some("trk"), "name") => *track_name = Some(text.to_owned()),
        (Some("rte"), "name") => *route_name = Some(text.to_owned()),
        _ => {}
    }
}
