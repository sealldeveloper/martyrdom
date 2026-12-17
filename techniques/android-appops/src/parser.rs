use crate::{
    abx::{self, AbxValue, Node},
    model::*,
};
use chrono::{DateTime, SecondsFormat, Utc};
use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufReader, Read},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

pub trait ArtifactSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, w: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let meta = fs::symlink_metadata(&input.staged_path)?;
    if meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput(
            "symbolic links are not accepted".into(),
        ));
    }
    if !meta.is_file() {
        return Err(PluginError::UnsupportedInput(
            "input is not a regular file".into(),
        ));
    }
    if meta.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: meta.len(),
            limit: config.max_input_bytes,
        });
    }
    if cancelled.load(Ordering::Relaxed) {
        return Err(PluginError::Cancelled);
    }
    let name = input
        .staged_path
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let source = source_name(input).replace('\\', "/").to_ascii_lowercase();
    let mut stats = if name == "app_idle_stats.xml" || source.ends_with("/app_idle_stats.xml") {
        parse_idle(input, config, cancelled, sink)?
    } else {
        let mut file = fs::File::open(&input.staged_path)?;
        let mut magic = [0u8; 4];
        if file.read_exact(&mut magic).is_err() || &magic != b"ABX\0" {
            return Err(PluginError::UnsupportedInput(
                "expected Android ABX binary XML for AppOps input".into(),
            ));
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        bytes.extend_from_slice(&magic);
        file.take(config.max_input_bytes.saturating_sub(4) + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: bytes.len() as u64,
                limit: config.max_input_bytes,
            });
        }
        let root = abx::parse(&bytes, config.max_nodes, config.max_depth)?;
        match root.name.as_str() {
            "app-ops" => parse_accesses(input, &root, config, cancelled, sink)?,
            "history" => parse_history(input, &root, config, cancelled, sink)?,
            other => {
                return Err(PluginError::UnsupportedInput(format!(
                    "unsupported ABX root {other:?}"
                )));
            }
        }
    };
    stats.inputs = 1;
    Ok(stats)
}
fn check(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
fn emit(
    input: &InputMessage,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    node: &Node,
    kind: &str,
    timestamp: Option<String>,
    mut attributes: Map<String, Value>,
    path: String,
) -> Result<(), PluginError> {
    if stats.artifacts >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    extend_context(&mut attributes, input);
    sink.artifact(Artifact {
        artifact_type: kind.into(),
        category: "Mobile / Permission operations".into(),
        timestamp,
        attributes,
        provenance: provenance(input, Some(node.offset), Some(path)),
        sensitivity: "sensitive".into(),
    })?;
    stats.record(kind);
    if stats.artifacts % config.progress_interval == 0 {
        sink.progress(stats.artifacts, None, "Parsed Android AppOps records")?
    }
    Ok(())
}
fn parse_accesses(
    input: &InputMessage,
    root: &Node,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut s = ParseStats::default();
    let version = ival(root, "v");
    for (pi, pkg) in root.children.iter().filter(|n| n.name == "pkg").enumerate() {
        check(&cancelled)?;
        let package = text(pkg, "n").unwrap_or_default();
        for (ui, uidn) in pkg.children.iter().filter(|n| n.name == "uid").enumerate() {
            let uid = ival(uidn, "n");
            for (oi, op) in uidn.children.iter().filter(|n| n.name == "op").enumerate() {
                let code = ival(op, "n");
                let mode = ival(op, "m");
                for (si, state) in op.children.iter().filter(|n| n.name == "st").enumerate() {
                    let accessed = ival(state, "t");
                    let rejected = ival(state, "r");
                    if accessed.is_none() && rejected.is_none() {
                        continue;
                    }
                    let packed = ival(state, "n");
                    let mut base = Map::new();
                    base.insert("record_kind".into(), json!("access_state"));
                    base.insert("package_name".into(), json!(package));
                    insert_i(&mut base, "uid", uid);
                    insert_i(&mut base, "op_code", code);
                    if let Some((name, basis)) = code.and_then(op_name) {
                        base.insert("op_name".into(), json!(name));
                        base.insert("op_name_mapping".into(), json!(basis));
                    }
                    insert_i(&mut base, "op_mode_raw", mode);
                    if let Some(v) = mode.and_then(mode_name) {
                        base.insert("op_mode_name".into(), json!(v));
                    }
                    insert_i(&mut base, "state_key_raw", packed);
                    if let Some(v) = packed {
                        let bits = v as u64;
                        base.insert("uid_state_raw".into(), json!((bits >> 32) as u32));
                        base.insert("flags_raw".into(), json!(bits as u32));
                    }
                    insert_s(&mut base, "attribution_tag", text(state, "id"));
                    insert_s(&mut base, "proxy_package_name", text(state, "pp"));
                    insert_i(&mut base, "proxy_uid", ival(state, "pu"));
                    insert_s(&mut base, "proxy_attribution_tag", text(state, "pc"));
                    insert_i(&mut base, "duration_millis", ival(state, "d"));
                    insert_i(&mut base, "format_version", version);
                    base.insert("raw_state_attributes".into(), raw_attrs(state));
                    let path = format!("/app-ops/pkg[{pi}]/uid[{ui}]/op[{oi}]/st[{si}]");
                    match (accessed, rejected) {
                        (Some(t), Some(r)) => {
                            let mut a = base.clone();
                            a.insert("outcome".into(), json!("accessed"));
                            a.insert("event_time_unix_millis".into(), json!(t));
                            emit(
                                input,
                                config,
                                sink,
                                &mut s,
                                state,
                                "mobile.permission_access",
                                timestamp(t),
                                a,
                                path.clone(),
                            )?;
                            base.insert("outcome".into(), json!("rejected"));
                            base.insert("event_time_unix_millis".into(), json!(r));
                            base.remove("duration_millis");
                            emit(
                                input,
                                config,
                                sink,
                                &mut s,
                                state,
                                "mobile.permission_access",
                                timestamp(r),
                                base,
                                path,
                            )?;
                        }
                        (Some(t), None) => {
                            base.insert("outcome".into(), json!("accessed"));
                            base.insert("event_time_unix_millis".into(), json!(t));
                            emit(
                                input,
                                config,
                                sink,
                                &mut s,
                                state,
                                "mobile.permission_access",
                                timestamp(t),
                                base,
                                path,
                            )?;
                        }
                        (None, Some(r)) => {
                            base.insert("outcome".into(), json!("rejected"));
                            base.insert("event_time_unix_millis".into(), json!(r));
                            base.remove("duration_millis");
                            emit(
                                input,
                                config,
                                sink,
                                &mut s,
                                state,
                                "mobile.permission_access",
                                timestamp(r),
                                base,
                                path,
                            )?;
                        }
                        (None, None) => unreachable!(),
                    }
                }
            }
        }
    }
    Ok(s)
}
fn parse_history(
    input: &InputMessage,
    root: &Node,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut s = ParseStats::default();
    let ver = ival(root, "ver");
    let overflow = ival(root, "ov");
    for (bi, bucket) in root.children.iter().filter(|n| n.name == "ops").enumerate() {
        check(&cancelled)?;
        let begin = ival(bucket, "beg");
        let end = ival(bucket, "end");
        for (ui, uidn) in bucket
            .children
            .iter()
            .filter(|n| n.name == "uid")
            .enumerate()
        {
            let uid = ival(uidn, "na");
            for (pi, pkg) in uidn.children.iter().filter(|n| n.name == "pkg").enumerate() {
                let package = text(pkg, "na").unwrap_or_default();
                for (fi, feature) in pkg.children.iter().filter(|n| n.name == "ftr").enumerate() {
                    let attribution = text(feature, "na");
                    for (oi, op) in feature
                        .children
                        .iter()
                        .filter(|n| n.name == "op")
                        .enumerate()
                    {
                        let code = ival(op, "na");
                        for (si, state) in op.children.iter().filter(|n| n.name == "st").enumerate()
                        {
                            let mut a = Map::new();
                            a.insert("record_kind".into(), json!("historical_aggregate"));
                            a.insert("time_basis".into(), json!("relative_interval_offsets"));
                            a.insert("package_name".into(), json!(package));
                            insert_i(&mut a, "uid", uid);
                            insert_s(&mut a, "attribution_tag", attribution.clone());
                            insert_i(&mut a, "op_code", code);
                            if let Some((name, basis)) = code.and_then(op_name) {
                                a.insert("op_name".into(), json!(name));
                                a.insert("op_name_mapping".into(), json!(basis));
                            }
                            let packed = ival(state, "na");
                            insert_i(&mut a, "state_key_raw", packed);
                            if let Some(v) = packed {
                                let bits = v as u64;
                                a.insert("uid_state_raw".into(), json!((bits >> 32) as u32));
                                a.insert("flags_raw".into(), json!(bits as u32));
                            }
                            insert_i(&mut a, "access_count", ival(state, "ac"));
                            insert_i(&mut a, "rejection_count", ival(state, "rc"));
                            insert_i(&mut a, "access_duration_millis", ival(state, "du"));
                            insert_i(&mut a, "interval_begin_offset_millis", begin);
                            insert_i(&mut a, "interval_end_offset_millis", end);
                            insert_i(&mut a, "history_version", ver);
                            insert_i(&mut a, "history_overflow_millis", overflow);
                            a.insert("raw_state_attributes".into(), raw_attrs(state));
                            let path = format!(
                                "/history/ops[{bi}]/uid[{ui}]/pkg[{pi}]/ftr[{fi}]/op[{oi}]/st[{si}]"
                            );
                            emit(
                                input,
                                config,
                                sink,
                                &mut s,
                                state,
                                "mobile.permission_usage_summary",
                                None,
                                a,
                                path,
                            )?
                        }
                    }
                }
            }
        }
    }
    Ok(s)
}
fn parse_idle(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let file = fs::File::open(&input.staged_path)?;
    let mut r = Reader::from_reader(BufReader::with_capacity(64 * 1024, file));
    r.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut s = ParseStats::default();
    let mut package: Option<(u64, BTreeMap<String, String>, Vec<BTreeMap<String, String>>)> = None;
    let mut depth = 0usize;
    loop {
        check(&cancelled)?;
        let pos = r.buffer_position();
        match r.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                depth += 1;
                if depth > config.max_depth {
                    return Err(PluginError::MalformedXml(format!(
                        "depth exceeds {}",
                        config.max_depth
                    )));
                }
                match e.name().as_ref() {
                    b"package" => package = Some((pos, attrs(&e, &r)?, Vec::new())),
                    b"item" => {
                        if let Some((_, _, items)) = &mut package {
                            items.push(attrs(&e, &r)?)
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) => match e.name().as_ref() {
                b"package" => {
                    let a = attrs(&e, &r)?;
                    emit_idle(input, config, sink, &mut s, pos, a, Vec::new())?
                }
                b"item" => {
                    if let Some((_, _, items)) = &mut package {
                        items.push(attrs(&e, &r)?)
                    }
                }
                _ => {}
            },
            Ok(Event::End(e)) => {
                if e.name().as_ref() == b"package" {
                    if let Some((off, a, items)) = package.take() {
                        emit_idle(input, config, sink, &mut s, off, a, items)?
                    }
                }
                depth = depth.saturating_sub(1)
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(PluginError::MalformedXml(format!("at byte {pos}: {e}"))),
        }
        buf.clear()
    }
    Ok(s)
}
fn emit_idle(
    input: &InputMessage,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
    s: &mut ParseStats,
    offset: u64,
    raw: BTreeMap<String, String>,
    expiries: Vec<BTreeMap<String, String>>,
) -> Result<(), PluginError> {
    if s.artifacts >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    let mut a = Map::new();
    a.insert("record_kind".into(), json!("application_idle_state"));
    for (src, dst) in [
        ("name", "package_name"),
        ("elapsedIdleTime", "elapsed_idle_time_millis"),
        (
            "lastUsedByUserElapsedTime",
            "last_used_by_user_elapsed_time_millis",
        ),
        ("screenIdleTime", "screen_idle_time_millis"),
        ("lastPredictedTime", "last_predicted_elapsed_time_millis"),
        ("lastJobRunTime", "last_job_run_elapsed_time_millis"),
        (
            "nextEstimatedAppLaunchTime",
            "next_estimated_launch_unix_millis",
        ),
        ("appLimitBucket", "app_limit_bucket_raw"),
        ("bucketReason", "bucket_reason_raw"),
        (
            "lastRestrictionAttemptReason",
            "last_restriction_attempt_reason_raw",
        ),
    ] {
        if let Some(v) = raw.get(src) {
            a.insert(
                dst.into(),
                v.parse::<i64>()
                    .map(Value::from)
                    .unwrap_or_else(|_| Value::String(v.clone())),
            );
        }
    }
    if let Some(v) = raw
        .get("appLimitBucket")
        .and_then(|v| v.parse::<i64>().ok())
        .and_then(bucket_name)
    {
        a.insert("app_limit_bucket_name".into(), json!(v));
    }
    if let Some(ms) = raw
        .get("nextEstimatedAppLaunchTime")
        .and_then(|v| v.parse().ok())
    {
        if let Some(t) = timestamp(ms) {
            a.insert("next_estimated_launch_utc".into(), json!(t));
        }
    }
    a.insert("expiry_times".into(), json!(expiries));
    a.insert("raw_attributes".into(), json!(raw));
    extend_context(&mut a, input);
    sink.artifact(Artifact {
        artifact_type: "mobile.application_idle_state".into(),
        category: "Mobile / Application state".into(),
        timestamp: None,
        attributes: a,
        provenance: provenance(input, Some(offset), Some("/packages/package".into())),
        sensitivity: "sensitive".into(),
    })?;
    s.record("mobile.application_idle_state");
    if s.artifacts % config.progress_interval == 0 {
        sink.progress(s.artifacts, None, "Parsed Android application-idle records")?
    }
    Ok(())
}
fn attrs<R: std::io::BufRead>(
    e: &BytesStart<'_>,
    r: &Reader<R>,
) -> Result<BTreeMap<String, String>, PluginError> {
    let mut out = BTreeMap::new();
    for a in e.attributes().with_checks(true) {
        let a = a.map_err(|e| PluginError::MalformedXml(e.to_string()))?;
        let k = String::from_utf8_lossy(a.key.as_ref()).into_owned();
        let v = a
            .decode_and_unescape_value(r.decoder())
            .map_err(|e| PluginError::MalformedXml(e.to_string()))?
            .into_owned();
        out.insert(k, v);
    }
    Ok(out)
}
fn text(n: &Node, k: &str) -> Option<String> {
    n.attr(k).map(AbxValue::display)
}
fn ival(n: &Node, k: &str) -> Option<i64> {
    n.attr(k).and_then(AbxValue::i64)
}
fn raw_attrs(n: &Node) -> Value {
    Value::Object(
        n.attributes
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.display())))
            .collect(),
    )
}
fn insert_i(a: &mut Map<String, Value>, k: &str, v: Option<i64>) {
    if let Some(v) = v {
        a.insert(k.into(), json!(v));
    }
}
fn insert_s(a: &mut Map<String, Value>, k: &str, v: Option<String>) {
    if let Some(v) = v {
        a.insert(k.into(), json!(v));
    }
}
fn timestamp(ms: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .map(|v| v.to_rfc3339_opts(SecondsFormat::Millis, true))
}
fn mode_name(v: i64) -> Option<&'static str> {
    Some(match v {
        0 => "allowed",
        1 => "ignored",
        2 => "errored",
        3 => "default",
        4 => "foreground",
        5 => "ask",
        _ => return None,
    })
}
fn bucket_name(v: i64) -> Option<&'static str> {
    Some(match v {
        5 => "exempted",
        10 => "active",
        20 => "working_set",
        30 => "frequent",
        40 => "rare",
        45 => "restricted",
        50 => "never",
        _ => return None,
    })
}
fn op_name(v: i64) -> Option<(&'static str, &'static str)> {
    let n = match v {
        0 => "coarse_location",
        1 => "fine_location",
        2 => "gps",
        3 => "vibrate",
        4 => "read_contacts",
        5 => "write_contacts",
        6 => "read_call_log",
        7 => "write_call_log",
        8 => "read_calendar",
        9 => "write_calendar",
        10 => "wifi_scan",
        11 => "post_notification",
        13 => "call_phone",
        14 => "read_sms",
        15 => "write_sms",
        16 => "receive_sms",
        18 => "receive_mms",
        20 => "send_sms",
        23 => "write_settings",
        24 => "system_alert_window",
        25 => "access_notifications",
        26 => "camera",
        27 => "record_audio",
        40 => "wake_lock",
        41 => "monitor_location",
        42 => "monitor_high_power_location",
        43 => "get_usage_stats",
        46 => "project_media",
        47 => "activate_vpn",
        51 => "read_phone_state",
        59 => "read_external_storage",
        60 => "write_external_storage",
        63 => "run_in_background",
        66 => "request_install_packages",
        69 => "start_foreground",
        71 => "change_wifi_state",
        72 => "request_delete_packages",
        75 => "manage_ipsec_tunnels",
        79 => "activity_recognition",
        87 => "manage_external_storage",
        90 => "access_media_location",
        92 => "legacy_storage",
        93 => "access_accessibility",
        _ => return None,
    };
    Some((n, "conservative_aosp_numeric_code"))
}
