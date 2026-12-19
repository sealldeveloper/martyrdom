use std::io::BufRead;

use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};
use serde_json::{Map, Value};

use crate::{
    geo::{insert_f64, insert_str},
    model::{Emitter, PluginError},
    time::{duration_seconds, parse_timestamp_str},
    xml_util::{
        MAX_XML_DEPTH, decode_attributes, local_name, resolve_general_ref, validate_doctype,
    },
};

const KEY_HEALTH_RECORDS: &[&str] = &[
    "HKQuantityTypeIdentifierHeartRate",
    "HKQuantityTypeIdentifierRestingHeartRate",
    "HKQuantityTypeIdentifierStepCount",
    "HKQuantityTypeIdentifierDistanceWalkingRunning",
    "HKQuantityTypeIdentifierDistanceCycling",
    "HKQuantityTypeIdentifierActiveEnergyBurned",
    "HKQuantityTypeIdentifierFlightsClimbed",
    "HKQuantityTypeIdentifierOxygenSaturation",
    "HKQuantityTypeIdentifierVO2Max",
    "HKCategoryTypeIdentifierSleepAnalysis",
    "HKCategoryTypeIdentifierAppleStandHour",
];

#[derive(Default)]
struct WorkoutBuilder {
    activity_type: Option<String>,
    duration_seconds: Option<f64>,
    distance_m: Option<f64>,
    energy_kcal: Option<f64>,
    heart_rate_avg: Option<f64>,
    heart_rate_max: Option<f64>,
    source_name: Option<String>,
    device: Option<String>,
    start_date: Option<String>,
    end_date: Option<String>,
}

/// Stream-parse an Apple Health `export.xml` file, extracting `<Workout>` elements and
/// bounded key `<Record>` items into `health.activity_record` artifacts while strictly
/// respecting `maxRecords`, `maxHealthRecords`, cancellation, and DTD safety.
pub fn parse_apple_health_export<R: BufRead>(
    reader: R,
    emitter: &mut Emitter<'_>,
) -> Result<(), PluginError> {
    let mut xml = Reader::from_reader(reader);
    xml.config_mut().trim_text(false);

    let mut buf = Vec::with_capacity(8192);
    let mut depth: usize = 0;
    let mut active_workout: Option<WorkoutBuilder> = None;
    let mut workout_index: u64 = 0;
    let mut record_index: u64 = 0;
    let mut events: u64 = 0;

    loop {
        events = events.saturating_add(1);
        if events % 256 == 0 {
            emitter.check_cancelled()?;
        }
        buf.clear();
        match xml.read_event_into(&mut buf)? {
            Event::DocType(e) => {
                validate_doctype(e.as_ref(), true)?;
            }
            Event::GeneralRef(r) => {
                let _ = resolve_general_ref(&r)?;
            }
            Event::Start(e) => {
                depth = depth.saturating_add(1);
                if depth > MAX_XML_DEPTH {
                    return Err(PluginError::XmlDepthLimit);
                }
                let name = local_name(e.name().as_ref())?;
                match name.as_str() {
                    "Workout" => {
                        active_workout = Some(parse_workout_attrs(&e)?);
                    }
                    "WorkoutStatistics" => {
                        if let Some(w) = active_workout.as_mut() {
                            apply_workout_statistics(&e, w)?;
                        }
                    }
                    "Record" => {
                        if !emit_record_element(&e, &mut record_index, emitter)? {
                            return Ok(());
                        }
                    }
                    _ => {}
                }
            }
            Event::Empty(e) => {
                let name = local_name(e.name().as_ref())?;
                match name.as_str() {
                    "Workout" => {
                        let w = parse_workout_attrs(&e)?;
                        if !emit_workout(w, &mut workout_index, emitter)? {
                            return Ok(());
                        }
                    }
                    "WorkoutStatistics" => {
                        if let Some(w) = active_workout.as_mut() {
                            apply_workout_statistics(&e, w)?;
                        }
                    }
                    "Record" => {
                        if !emit_record_element(&e, &mut record_index, emitter)? {
                            return Ok(());
                        }
                    }
                    _ => {}
                }
            }
            Event::End(e) => {
                let name = local_name(e.name().as_ref())?;
                if name == "Workout" {
                    if let Some(w) = active_workout.take() {
                        if !emit_workout(w, &mut workout_index, emitter)? {
                            return Ok(());
                        }
                    }
                }
                depth = depth.saturating_sub(1);
            }
            Event::Eof => break,
            _ => {}
        }
    }

    Ok(())
}

fn parse_workout_attrs(element: &BytesStart<'_>) -> Result<WorkoutBuilder, PluginError> {
    let mut w = WorkoutBuilder::default();
    let mut raw_duration: Option<f64> = None;
    let mut duration_unit: Option<String> = None;
    let mut raw_distance: Option<f64> = None;
    let mut distance_unit: Option<String> = None;
    let mut raw_energy: Option<f64> = None;
    let mut energy_unit: Option<String> = None;

    for (k, v) in decode_attributes(element)? {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            continue;
        }
        match k.as_str() {
            "workoutActivityType" => w.activity_type = Some(trimmed.to_owned()),
            "duration" => raw_duration = trimmed.parse::<f64>().ok(),
            "durationUnit" => duration_unit = Some(trimmed.to_owned()),
            "totalDistance" => raw_distance = trimmed.parse::<f64>().ok(),
            "totalDistanceUnit" => distance_unit = Some(trimmed.to_owned()),
            "totalEnergyBurned" => raw_energy = trimmed.parse::<f64>().ok(),
            "totalEnergyBurnedUnit" => energy_unit = Some(trimmed.to_owned()),
            "sourceName" => w.source_name = Some(trimmed.to_owned()),
            "device" => w.device = Some(trimmed.to_owned()),
            "startDate" => w.start_date = Some(trimmed.to_owned()),
            "endDate" => w.end_date = Some(trimmed.to_owned()),
            _ => {}
        }
    }

    if let Some(dur) = raw_duration.filter(|v| v.is_finite() && *v >= 0.0) {
        w.duration_seconds = Some(convert_duration_to_seconds(
            dur,
            duration_unit.as_deref().unwrap_or("min"),
        ));
    }
    if let Some(dist) = raw_distance.filter(|v| v.is_finite() && *v >= 0.0) {
        w.distance_m = Some(convert_distance_to_meters(
            dist,
            distance_unit.as_deref().unwrap_or("km"),
        ));
    }
    if let Some(energy) = raw_energy.filter(|v| v.is_finite() && *v >= 0.0) {
        w.energy_kcal = Some(convert_energy_to_kcal(
            energy,
            energy_unit.as_deref().unwrap_or("kcal"),
        ));
    }

    Ok(w)
}

fn apply_workout_statistics(
    element: &BytesStart<'_>,
    w: &mut WorkoutBuilder,
) -> Result<(), PluginError> {
    let mut stat_type: Option<String> = None;
    let mut sum_val: Option<f64> = None;
    let mut avg_val: Option<f64> = None;
    let mut max_val: Option<f64> = None;
    let mut unit: Option<String> = None;

    for (k, v) in decode_attributes(element)? {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            continue;
        }
        match k.as_str() {
            "type" => stat_type = Some(trimmed.to_owned()),
            "sum" => sum_val = trimmed.parse::<f64>().ok(),
            "average" => avg_val = trimmed.parse::<f64>().ok(),
            "maximum" => max_val = trimmed.parse::<f64>().ok(),
            "unit" => unit = Some(trimmed.to_owned()),
            _ => {}
        }
    }

    let Some(ref st) = stat_type else {
        return Ok(());
    };
    match st.as_str() {
        "HKQuantityTypeIdentifierHeartRate" => {
            if let Some(a) = avg_val.filter(|v| v.is_finite() && *v > 0.0) {
                w.heart_rate_avg = Some(a);
            }
            if let Some(m) = max_val.filter(|v| v.is_finite() && *v > 0.0) {
                w.heart_rate_max = Some(m);
            }
        }
        "HKQuantityTypeIdentifierActiveEnergyBurned" => {
            if w.energy_kcal.is_none() {
                if let Some(s) = sum_val.filter(|v| v.is_finite() && *v >= 0.0) {
                    w.energy_kcal = Some(convert_energy_to_kcal(
                        s,
                        unit.as_deref().unwrap_or("kcal"),
                    ));
                }
            }
        }
        "HKQuantityTypeIdentifierDistanceWalkingRunning"
        | "HKQuantityTypeIdentifierDistanceCycling"
        | "HKQuantityTypeIdentifierDistanceSwimming" => {
            if w.distance_m.is_none() {
                if let Some(s) = sum_val.filter(|v| v.is_finite() && *v >= 0.0) {
                    w.distance_m = Some(convert_distance_to_meters(
                        s,
                        unit.as_deref().unwrap_or("km"),
                    ));
                }
            }
        }
        _ => {}
    }

    Ok(())
}

fn emit_workout(
    w: WorkoutBuilder,
    workout_index: &mut u64,
    emitter: &mut Emitter<'_>,
) -> Result<bool, PluginError> {
    let start_time = w.start_date.as_deref().and_then(parse_timestamp_str);
    let end_time = w.end_date.as_deref().and_then(parse_timestamp_str);
    let computed_dur = w.duration_seconds.or_else(|| {
        start_time
            .as_ref()
            .zip(end_time.as_ref())
            .and_then(|(s, e)| duration_seconds(s, e))
    });

    let mut attrs = Map::new();
    insert_str(&mut attrs, "source_app", "apple_health");
    insert_str(&mut attrs, "record_type", "workout");
    if let Some(ref act) = w.activity_type {
        insert_str(&mut attrs, "activity_type", act);
    }
    if let Some(s) = start_time.as_ref().and_then(|t| t.utc.as_deref()) {
        insert_str(&mut attrs, "start_time", s);
    }
    if let Some(e) = end_time.as_ref().and_then(|t| t.utc.as_deref()) {
        insert_str(&mut attrs, "end_time", e);
    }
    if let Some(d) = computed_dur {
        insert_f64(&mut attrs, "duration_seconds", d);
    }
    if let Some(dist) = w.distance_m {
        insert_f64(&mut attrs, "distance_m", dist);
    }
    if let Some(kcal) = w.energy_kcal {
        insert_f64(&mut attrs, "energy_kcal", kcal);
    }
    if let Some(hr) = w.heart_rate_avg {
        insert_f64(&mut attrs, "heart_rate_avg", hr);
    }
    if let Some(hr) = w.heart_rate_max {
        insert_f64(&mut attrs, "heart_rate_max", hr);
    }
    if let Some(ref src) = w.source_name {
        insert_str(&mut attrs, "source_name", src);
    }
    if let Some(ref dev) = w.device {
        insert_str(&mut attrs, "device", dev);
    }

    let idx = *workout_index;
    *workout_index = workout_index.saturating_add(1);
    emitter.emit_health(
        "apple_health_export_parse",
        Some(format!("xml:Workout#{idx}")),
        start_time.as_ref().or(end_time.as_ref()),
        attrs,
    )
}

fn emit_record_element(
    element: &BytesStart<'_>,
    record_index: &mut u64,
    emitter: &mut Emitter<'_>,
) -> Result<bool, PluginError> {
    let mut rec_type: Option<String> = None;
    let mut value_raw: Option<String> = None;
    let mut unit: Option<String> = None;
    let mut source_name: Option<String> = None;
    let mut device: Option<String> = None;
    let mut start_date: Option<String> = None;
    let mut end_date: Option<String> = None;

    for (k, v) in decode_attributes(element)? {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            continue;
        }
        match k.as_str() {
            "type" => rec_type = Some(trimmed.to_owned()),
            "value" => value_raw = Some(trimmed.to_owned()),
            "unit" => unit = Some(trimmed.to_owned()),
            "sourceName" => source_name = Some(trimmed.to_owned()),
            "device" => device = Some(trimmed.to_owned()),
            "startDate" => start_date = Some(trimmed.to_owned()),
            "endDate" => end_date = Some(trimmed.to_owned()),
            _ => {}
        }
    }

    let Some(ref rt) = rec_type else {
        return Ok(true);
    };
    if !KEY_HEALTH_RECORDS.contains(&rt.as_str()) {
        return Ok(true);
    }

    let start_time = start_date.as_deref().and_then(parse_timestamp_str);
    let end_time = end_date.as_deref().and_then(parse_timestamp_str);
    let dur = start_time
        .as_ref()
        .zip(end_time.as_ref())
        .and_then(|(s, e)| duration_seconds(s, e));

    let mut attrs = Map::new();
    insert_str(&mut attrs, "source_app", "apple_health");
    insert_str(&mut attrs, "record_type", "health_record");
    insert_str(&mut attrs, "activity_type", rt);
    insert_str(&mut attrs, "metric_type", rt);

    if let Some(ref val_str) = value_raw {
        if let Ok(num) = val_str.parse::<f64>() {
            if num.is_finite() {
                insert_f64(&mut attrs, "value", num);
                match rt.as_str() {
                    "HKQuantityTypeIdentifierHeartRate"
                    | "HKQuantityTypeIdentifierRestingHeartRate" => {
                        insert_f64(&mut attrs, "heart_rate_avg", num);
                    }
                    "HKQuantityTypeIdentifierDistanceWalkingRunning"
                    | "HKQuantityTypeIdentifierDistanceCycling" => {
                        let meters =
                            convert_distance_to_meters(num, unit.as_deref().unwrap_or("km"));
                        insert_f64(&mut attrs, "distance_m", meters);
                    }
                    "HKQuantityTypeIdentifierActiveEnergyBurned" => {
                        let kcal = convert_energy_to_kcal(num, unit.as_deref().unwrap_or("kcal"));
                        insert_f64(&mut attrs, "energy_kcal", kcal);
                    }
                    _ => {}
                }
            } else {
                insert_str(&mut attrs, "value", val_str);
            }
        } else {
            attrs.insert("value".to_owned(), Value::String(val_str.clone()));
        }
    }
    if let Some(ref u) = unit {
        insert_str(&mut attrs, "unit", u);
    }
    if let Some(s) = start_time.as_ref().and_then(|t| t.utc.as_deref()) {
        insert_str(&mut attrs, "start_time", s);
    }
    if let Some(e) = end_time.as_ref().and_then(|t| t.utc.as_deref()) {
        insert_str(&mut attrs, "end_time", e);
    }
    if let Some(d) = dur {
        insert_f64(&mut attrs, "duration_seconds", d);
    }
    if let Some(ref src) = source_name {
        insert_str(&mut attrs, "source_name", src);
    }
    if let Some(ref dev) = device {
        insert_str(&mut attrs, "device", dev);
    }

    let idx = *record_index;
    *record_index = record_index.saturating_add(1);
    emitter.emit_health(
        "apple_health_export_parse",
        Some(format!("xml:Record#{idx}")),
        start_time.as_ref().or(end_time.as_ref()),
        attrs,
    )
}

fn convert_duration_to_seconds(val: f64, unit: &str) -> f64 {
    match unit.trim().to_ascii_lowercase().as_str() {
        "s" | "sec" | "second" | "seconds" => val,
        "min" | "minute" | "minutes" => val * 60.0,
        "hr" | "h" | "hour" | "hours" => val * 3600.0,
        "ms" => val / 1000.0,
        _ => val * 60.0,
    }
}

fn convert_distance_to_meters(val: f64, unit: &str) -> f64 {
    match unit.trim().to_ascii_lowercase().as_str() {
        "m" | "meter" | "meters" => val,
        "km" | "kilometer" | "kilometers" => val * 1000.0,
        "mi" | "mile" | "miles" => val * 1609.344,
        "yd" | "yard" | "yards" => val * 0.9144,
        "ft" | "foot" | "feet" => val * 0.3048,
        _ => val * 1000.0,
    }
}

fn convert_energy_to_kcal(val: f64, unit: &str) -> f64 {
    match unit.trim() {
        "kcal" | "Cal" | "Kcal" => val,
        "kJ" | "kj" => val / 4.184,
        "cal" => val / 1000.0,
        _ => val,
    }
}
