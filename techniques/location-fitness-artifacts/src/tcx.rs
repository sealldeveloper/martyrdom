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

#[derive(Default)]
struct ActivityState {
    sport: Option<String>,
    id: Option<String>,
    creator_name: Option<String>,
    total_time_s: f64,
    total_distance_m: f64,
    total_calories: f64,
    has_lap_time: bool,
    has_lap_distance: bool,
    has_lap_calories: bool,
    hr_weighted_sum: f64,
    hr_count: u64,
    hr_max: Option<f64>,
    first_lap_start: Option<String>,
}

#[derive(Default)]
struct TrackpointState {
    time: Option<String>,
    lat: Option<f64>,
    lon: Option<f64>,
    altitude_m: Option<f64>,
    distance_m: Option<f64>,
    heart_rate_bpm: Option<u64>,
    speed_mps: Option<f64>,
}

/// Stream-parse a Garmin Training Center XML (`.tcx`) file, emitting `geo.location`
/// for each valid `<Trackpoint>` and `health.activity_record` for each `<Activity>`.
pub fn parse_tcx<R: BufRead>(reader: R, emitter: &mut Emitter<'_>) -> Result<(), PluginError> {
    let mut xml = Reader::from_reader(reader);
    xml.config_mut().trim_text(false);

    let mut buf = Vec::with_capacity(4096);
    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut capturing = false;

    let mut activity: Option<ActivityState> = None;
    let mut trackpoint: Option<TrackpointState> = None;
    let mut activity_index: u64 = 0;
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
                    "Activity" => {
                        let mut act = ActivityState::default();
                        for (k, v) in decode_attributes(&e)? {
                            if k.eq_ignore_ascii_case("sport") && !v.trim().is_empty() {
                                act.sport = Some(v.trim().to_owned());
                            }
                        }
                        activity = Some(act);
                    }
                    "Lap" => {
                        if let Some(act) = activity.as_mut() {
                            if act.first_lap_start.is_none() {
                                for (k, v) in decode_attributes(&e)? {
                                    if k.eq_ignore_ascii_case("starttime") && !v.trim().is_empty() {
                                        act.first_lap_start = Some(v.trim().to_owned());
                                    }
                                }
                            }
                        }
                    }
                    "Trackpoint" => {
                        trackpoint = Some(TrackpointState::default());
                    }
                    _ => {}
                }
                stack.push(name);
                capturing = should_capture_tcx(&stack);
                if capturing {
                    text_buf.clear();
                }
            }
            Event::Empty(_) => {}
            Event::Text(t) => {
                if capturing {
                    let decoded = t.decode().map_err(|e| {
                        PluginError::MalformedInput(format!("invalid TCX XML text: {e}"))
                    })?;
                    let unescaped = quick_xml::escape::unescape(&decoded).map_err(|e| {
                        PluginError::MalformedInput(format!("invalid TCX XML escape: {e}"))
                    })?;
                    append_bounded(&mut text_buf, &unescaped, MAX_TEXT_BYTES);
                }
            }
            Event::CData(c) => {
                if capturing {
                    let decoded = c.decode().map_err(|e| {
                        PluginError::MalformedInput(format!("invalid TCX CDATA: {e}"))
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
                    apply_tcx_text(&stack, text_buf.trim(), activity.as_mut(), trackpoint.as_mut());
                    text_buf.clear();
                    capturing = false;
                }

                if name == "Trackpoint" {
                    if let Some(tp) = trackpoint.take() {
                        if let (Some(lat), Some(lon)) = (tp.lat, tp.lon) {
                            if let Some((vlat, vlon)) = validate_coords(lat, lon) {
                                let parsed_time =
                                    tp.time.as_deref().and_then(parse_timestamp_str);
                                let mut attrs = Map::new();
                                insert_str(&mut attrs, "source_app", "tcx");
                                if let Some(act) = activity.as_ref() {
                                    if let Some(ref sport) = act.sport {
                                        insert_str(&mut attrs, "activity_type", sport);
                                    }
                                    if let Some(ref id) = act.id {
                                        insert_str(&mut attrs, "track_name", id);
                                    }
                                    if let Some(ref dev) = act.creator_name {
                                        insert_str(&mut attrs, "device_tag", dev);
                                    }
                                }
                                if let Some(alt) = tp.altitude_m.filter(|v| v.is_finite()) {
                                    insert_f64(&mut attrs, "altitude_m", alt);
                                }
                                if let Some(dist) =
                                    tp.distance_m.filter(|v| v.is_finite() && *v >= 0.0)
                                {
                                    insert_f64(&mut attrs, "distance_m", dist);
                                }
                                if let Some(hr) = tp.heart_rate_bpm {
                                    attrs.insert("heart_rate_bpm".to_owned(), Value::from(hr));
                                }
                                if let Some(spd) =
                                    tp.speed_mps.filter(|v| v.is_finite() && *v >= 0.0)
                                {
                                    insert_f64(&mut attrs, "speed_mps", spd);
                                }
                                attrs.insert("point_index".to_owned(), Value::from(point_index));
                                point_index = point_index.saturating_add(1);

                                if !emitter.emit_geo(
                                    "tcx_parse",
                                    Some(format!("tcx:Trackpoint#{point_index}")),
                                    "tcx_trackpoint",
                                    vlat,
                                    vlon,
                                    parsed_time.as_ref(),
                                    attrs,
                                )? {
                                    return Ok(());
                                }
                            } else {
                                emitter.warn();
                            }
                        } else if tp.lat.is_some() || tp.lon.is_some() {
                            emitter.warn();
                        }
                    }
                } else if name == "Activity" {
                    if let Some(act) = activity.take() {
                        activity_index = activity_index.saturating_add(1);
                        let start_str = act.id.as_deref().or(act.first_lap_start.as_deref());
                        let start_time = start_str.and_then(parse_timestamp_str);
                        let mut attrs = Map::new();
                        insert_str(&mut attrs, "source_app", "tcx");
                        insert_str(&mut attrs, "record_type", "tcx_activity");
                        if let Some(ref sport) = act.sport {
                            insert_str(&mut attrs, "activity_type", sport);
                        }
                        if let Some(s) = start_time.as_ref().and_then(|t| t.utc.as_deref()) {
                            insert_str(&mut attrs, "start_time", s);
                        }
                        if act.has_lap_time {
                            insert_f64(&mut attrs, "duration_seconds", act.total_time_s);
                        }
                        if act.has_lap_distance {
                            insert_f64(&mut attrs, "distance_m", act.total_distance_m);
                        }
                        if act.has_lap_calories {
                            insert_f64(&mut attrs, "energy_kcal", act.total_calories);
                        }
                        if act.hr_count > 0 {
                            insert_f64(
                                &mut attrs,
                                "heart_rate_avg",
                                act.hr_weighted_sum / (act.hr_count as f64),
                            );
                        }
                        if let Some(mx) = act.hr_max {
                            insert_f64(&mut attrs, "heart_rate_max", mx);
                        }
                        if let Some(ref dev) = act.creator_name {
                            insert_str(&mut attrs, "device", dev);
                        }

                        let _ = emitter.emit_health(
                            "tcx_parse",
                            Some(format!("tcx:Activity#{activity_index}")),
                            start_time.as_ref(),
                            attrs,
                        )?;
                        if emitter.records_capped() {
                            return Ok(());
                        }
                    }
                }

                stack.pop();
            }
            Event::Eof => break,
            _ => {}
        }
    }

    Ok(())
}

fn should_capture_tcx(stack: &[String]) -> bool {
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
        (Some("Activity"), "Id")
            | (Some("Creator"), "Name")
            | (Some("Lap"), "TotalTimeSeconds")
            | (Some("Lap"), "DistanceMeters")
            | (Some("Lap"), "Calories")
            | (Some("AverageHeartRateBpm"), "Value")
            | (Some("MaximumHeartRateBpm"), "Value")
            | (Some("Trackpoint"), "Time")
            | (Some("Position"), "LatitudeDegrees")
            | (Some("Position"), "LongitudeDegrees")
            | (Some("Trackpoint"), "AltitudeMeters")
            | (Some("Trackpoint"), "DistanceMeters")
            | (Some("HeartRateBpm"), "Value")
            | (_, "Speed")
    )
}

fn apply_tcx_text(
    stack: &[String],
    text: &str,
    activity: Option<&mut ActivityState>,
    trackpoint: Option<&mut TrackpointState>,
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

    if let Some(tp) = trackpoint {
        match (parent, leaf) {
            (Some("Trackpoint"), "Time") => tp.time = Some(text.to_owned()),
            (Some("Position"), "LatitudeDegrees") => tp.lat = text.parse::<f64>().ok(),
            (Some("Position"), "LongitudeDegrees") => tp.lon = text.parse::<f64>().ok(),
            (Some("Trackpoint"), "AltitudeMeters") => tp.altitude_m = text.parse::<f64>().ok(),
            (Some("Trackpoint"), "DistanceMeters") => tp.distance_m = text.parse::<f64>().ok(),
            (Some("HeartRateBpm"), "Value") => {
                tp.heart_rate_bpm = text
                    .parse::<u64>()
                    .ok()
                    .or_else(|| text.parse::<f64>().ok().filter(|v| *v >= 0.0).map(|v| v.round() as u64));
            }
            (_, "Speed") => tp.speed_mps = text.parse::<f64>().ok(),
            _ => {}
        }
        return;
    }

    if let Some(act) = activity {
        match (parent, leaf) {
            (Some("Activity"), "Id") => act.id = Some(text.to_owned()),
            (Some("Creator"), "Name") => act.creator_name = Some(text.to_owned()),
            (Some("Lap"), "TotalTimeSeconds") => {
                if let Ok(v) = text.parse::<f64>() {
                    if v.is_finite() && v >= 0.0 {
                        act.total_time_s += v;
                        act.has_lap_time = true;
                    }
                }
            }
            (Some("Lap"), "DistanceMeters") => {
                if let Ok(v) = text.parse::<f64>() {
                    if v.is_finite() && v >= 0.0 {
                        act.total_distance_m += v;
                        act.has_lap_distance = true;
                    }
                }
            }
            (Some("Lap"), "Calories") => {
                if let Ok(v) = text.parse::<f64>() {
                    if v.is_finite() && v >= 0.0 {
                        act.total_calories += v;
                        act.has_lap_calories = true;
                    }
                }
            }
            (Some("AverageHeartRateBpm"), "Value") => {
                if let Ok(v) = text.parse::<f64>() {
                    if v.is_finite() && v > 0.0 {
                        act.hr_weighted_sum += v;
                        act.hr_count = act.hr_count.saturating_add(1);
                    }
                }
            }
            (Some("MaximumHeartRateBpm"), "Value") => {
                if let Ok(v) = text.parse::<f64>() {
                    if v.is_finite() && v > 0.0 {
                        act.hr_max = Some(act.hr_max.map_or(v, |prev| prev.max(v)));
                    }
                }
            }
            _ => {}
        }
    }
}
