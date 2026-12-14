use std::collections::{BTreeMap, HashMap};

use serde_json::{Map, Value};

use crate::{
    model::{Artifact, InputMessage, ParseConfig, PluginError, Provenance, Warning, source_name},
    timestamp::TimestampValue,
};

#[derive(Debug)]
pub struct NormalizedRecord {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Default)]
struct FieldIndex {
    values: BTreeMap<String, Value>,
    paths: BTreeMap<String, String>,
    omitted_fields: usize,
    oversized_fields: usize,
}

#[derive(Debug, Clone, Copy)]
struct Specialization {
    artifact_type: &'static str,
    event_kind: &'static str,
}

pub fn normalize_record(
    input: &InputMessage,
    header_record_id: u64,
    recovered: bool,
    record: &Value,
    config: ParseConfig,
) -> Result<NormalizedRecord, PluginError> {
    let event = record
        .get("Event")
        .and_then(Value::as_object)
        .ok_or_else(|| PluginError::Malformed("rendered record has no Event object".into()))?;
    let system = event
        .get("System")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            PluginError::Malformed("rendered record has no Event.System object".into())
        })?;

    let mut attributes = Map::new();
    let mut provenance_fields = BTreeMap::new();
    let record_id = header_record_id.to_string();
    attributes.insert("event_record_id".into(), Value::String(record_id.clone()));
    provenance_fields.insert(
        "event_record_id".into(),
        Value::String("EVTX record header EventRecordID".into()),
    );

    let provider =
        system_attribute(system, "Provider", "Name").or_else(|| system_scalar(system, "Provider"));
    insert_system_field(
        &mut attributes,
        &mut provenance_fields,
        "provider",
        provider.clone(),
        "$.Event.System.Provider.#attributes.Name",
    );
    insert_system_field(
        &mut attributes,
        &mut provenance_fields,
        "provider_guid",
        system_attribute(system, "Provider", "Guid"),
        "$.Event.System.Provider.#attributes.Guid",
    );

    let event_id_raw = system_scalar(system, "EventID");
    let event_id = event_id_raw.as_deref().and_then(parse_u32);
    insert_system_field(
        &mut attributes,
        &mut provenance_fields,
        "event_id",
        event_id_raw.clone(),
        "$.Event.System.EventID",
    );
    insert_system_field(
        &mut attributes,
        &mut provenance_fields,
        "event_id_qualifiers",
        system_attribute(system, "EventID", "Qualifiers"),
        "$.Event.System.EventID.#attributes.Qualifiers",
    );

    for (attribute, element) in [
        ("version", "Version"),
        ("level", "Level"),
        ("task", "Task"),
        ("opcode", "Opcode"),
        ("keywords", "Keywords"),
        ("channel", "Channel"),
        ("computer", "Computer"),
    ] {
        insert_system_field(
            &mut attributes,
            &mut provenance_fields,
            attribute,
            system_scalar(system, element),
            &format!("$.Event.System.{element}"),
        );
    }
    for (attribute, element, source_attribute) in [
        ("activity_id", "Correlation", "ActivityID"),
        ("related_activity_id", "Correlation", "RelatedActivityID"),
        ("execution_process_id", "Execution", "ProcessID"),
        ("execution_thread_id", "Execution", "ThreadID"),
        ("system_user_sid", "Security", "UserID"),
    ] {
        insert_system_field(
            &mut attributes,
            &mut provenance_fields,
            attribute,
            system_attribute(system, element, source_attribute),
            &format!("$.Event.System.{element}.#attributes.{source_attribute}"),
        );
    }

    if let Some(xml_record_id) = system_scalar(system, "EventRecordID") {
        attributes.insert(
            "xml_event_record_id".into(),
            Value::String(xml_record_id.clone()),
        );
        provenance_fields.insert(
            "xml_event_record_id".into(),
            Value::String("$.Event.System.EventRecordID".into()),
        );
    }

    let mut timestamps = Map::new();
    let mut primary_timestamp = None;
    if let Some(raw) = system_attribute(system, "TimeCreated", "SystemTime") {
        let timestamp = TimestampValue::from_evtx(
            raw,
            "$.Event.System.TimeCreated.#attributes.SystemTime",
            false,
        );
        primary_timestamp = timestamp.normalized_utc.clone();
        timestamps.insert("event_created".into(), timestamp.to_json());
        provenance_fields.insert(
            "timestamps.event_created".into(),
            Value::String("$.Event.System.TimeCreated.#attributes.SystemTime".into()),
        );
    }

    let mut data = FieldIndex::default();
    if let Some(event_data) = event.get("EventData") {
        collect_event_data(
            event_data,
            "$.Event.EventData",
            &mut data,
            config.max_event_fields,
            config.max_field_bytes,
        );
    }
    if let Some(user_data) = event.get("UserData") {
        collect_nested_fields(
            user_data,
            &[],
            "$.Event.UserData",
            &mut data,
            config.max_event_fields,
            config.max_field_bytes,
            0,
        );
    }

    for (name, value) in &data.values {
        if is_timestamp_field(name) {
            let raw = scalar_string(value);
            if let Some(raw) = raw {
                let role = timestamp_role(name);
                let source_field = data
                    .paths
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| format!("$.Event.EventData.{name}"));
                let utc_hint = last_segment(name).to_ascii_lowercase().contains("utc");
                let parsed = TimestampValue::from_evtx(raw, source_field.clone(), utc_hint);
                insert_unique_timestamp(&mut timestamps, &role, parsed.to_json());
                provenance_fields.insert(format!("timestamps.{role}"), Value::String(source_field));
            }
        }
    }
    if !timestamps.is_empty() {
        attributes.insert("timestamps".into(), Value::Object(timestamps));
    }

    let event_data = data
        .values
        .iter()
        .filter(|(name, _)| !is_timestamp_field(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect::<Map<String, Value>>();
    if !event_data.is_empty() {
        attributes.insert("event_data".into(), Value::Object(event_data));
        for (name, path) in &data.paths {
            if !is_timestamp_field(name) {
                provenance_fields.insert(format!("event_data.{name}"), Value::String(path.clone()));
            }
        }
    }

    let specialization = classify(provider.as_deref(), event_id, &data);
    // For large records, resolve aliases once by folded last segment. BTreeMap
    // iteration preserves the old lexical first-match rule for collisions.
    let alias_index = (data.values.len() >= 64).then(|| {
        let mut index = HashMap::with_capacity(data.values.len());
        for (name, value) in &data.values {
            index
                .entry(last_segment(name).to_ascii_lowercase())
                .or_insert((name, value));
        }
        index
    });
    for (canonical, aliases) in canonical_aliases() {
        copy_alias(
            &mut attributes,
            &mut provenance_fields,
            canonical,
            &data,
            aliases,
            alias_index.as_ref(),
        );
    }
    if let Some(specialization) = specialization {
        for (canonical, aliases) in specialized_aliases(specialization.artifact_type) {
            copy_alias(
                &mut attributes,
                &mut provenance_fields,
                canonical,
                &data,
                aliases,
                alias_index.as_ref(),
            );
        }
        attributes.insert(
            "action".into(),
            Value::String(specialization.event_kind.into()),
        );
        provenance_fields.insert(
            "action".into(),
            Value::String("classification from exact Provider + EventID".into()),
        );
    }

    let mut warnings = Vec::new();
    if data.omitted_fields > 0 {
        warnings.push(Warning {
            code: "EVENT_FIELD_LIMIT".into(),
            message: format!(
                "record {record_id} omitted {} fields after reaching maxEventFields={}",
                data.omitted_fields, config.max_event_fields
            ),
        });
    }
    if data.oversized_fields > 0 {
        warnings.push(Warning {
            code: "EVENT_FIELD_TOO_LARGE".into(),
            message: format!(
                "record {record_id} omitted {} fields larger than maxFieldBytes={}",
                data.oversized_fields, config.max_field_bytes
            ),
        });
    }
    if let Some(xml_record_id) = attributes
        .get("xml_event_record_id")
        .and_then(Value::as_str)
        && xml_record_id != record_id
    {
        warnings.push(Warning {
            code: "RECORD_ID_MISMATCH".into(),
            message: format!(
                "EVTX header record ID {record_id} differs from Event.System.EventRecordID {xml_record_id}"
            ),
        });
    }

    let base_provenance = Provenance {
        source: source_name(input),
        source_object_id: input.object_id.clone(),
        parser: crate::model::PLUGIN_ID.into(),
        parser_version: crate::model::PLUGIN_VERSION.into(),
        format: "windows-evtx".into(),
        locator: format!("EventRecordID={record_id}"),
        record_id,
        fields: provenance_fields,
        recovered,
    };

    let base = Artifact {
        artifact_type: "os.event_log_record".into(),
        category: "data".into(),
        timestamp: primary_timestamp.clone(),
        attributes: attributes.clone(),
        provenance: base_provenance.clone(),
        sensitivity: "private".into(),
    };

    let artifacts = match specialization {
        Some(specialization) if config.include_base_event_for_specialized => vec![
            base,
            Artifact {
                artifact_type: specialization.artifact_type.into(),
                category: "data".into(),
                timestamp: primary_timestamp,
                attributes,
                provenance: base_provenance,
                sensitivity: "private".into(),
            },
        ],
        Some(specialization) => vec![Artifact {
            artifact_type: specialization.artifact_type.into(),
            category: "data".into(),
            timestamp: primary_timestamp,
            attributes,
            provenance: base_provenance,
            sensitivity: "private".into(),
        }],
        None => vec![base],
    };

    Ok(NormalizedRecord {
        artifacts,
        warnings,
    })
}

fn canonical_aliases() -> &'static [(&'static str, &'static [&'static str])] {
    &[
        ("subject_user_sid", &["SubjectUserSid"]),
        ("subject_user_name", &["SubjectUserName"]),
        ("subject_domain_name", &["SubjectDomainName"]),
        ("target_user_sid", &["TargetUserSid", "TargetSid"]),
        ("target_user_name", &["TargetUserName", "User", "UserName"]),
        ("target_domain_name", &["TargetDomainName", "DomainName"]),
        ("logon_id", &["TargetLogonId", "LogonId", "SubjectLogonId"]),
        ("logon_type", &["LogonType"]),
        ("authentication_package", &["AuthenticationPackageName"]),
        ("workstation_name", &["WorkstationName"]),
        (
            "source_ip",
            &["IpAddress", "SourceNetworkAddress", "Address"],
        ),
        ("source_port", &["IpPort", "SourcePort"]),
        ("process_id", &["NewProcessId", "ProcessId", "ProcessID"]),
        ("process_path", &["NewProcessName", "Image", "ProcessName"]),
        ("command_line", &["CommandLine", "ProcessCommandLine"]),
    ]
}

fn specialized_aliases(artifact_type: &str) -> &'static [(&'static str, &'static [&'static str])] {
    match artifact_type {
        "os.program_execution" => &[
            (
                "parent_process_id",
                &["ParentProcessId", "CreatorProcessId", "ProcessId"],
            ),
            ("parent_process_path", &["ParentProcessName", "ParentImage"]),
        ],
        "os.service" => &[
            ("service_name", &["ServiceName"]),
            ("service_path", &["ServiceFileName", "ImagePath"]),
            ("service_type", &["ServiceType"]),
            ("service_start_type", &["StartType", "ServiceStartType"]),
            ("service_account", &["AccountName", "ServiceAccount"]),
        ],
        "os.rdp_session" => &[("session_id", &["SessionID", "SessionId"])],
        "os.device_connection" => &[
            (
                "device_instance_id",
                &["DeviceInstanceId", "DeviceInstanceID", "InstanceId"],
            ),
            ("device_id", &["DeviceId", "DeviceID"]),
            ("device_description", &["DeviceDescription", "DeviceName"]),
        ],
        _ => &[],
    }
}

fn insert_system_field(
    attributes: &mut Map<String, Value>,
    provenance: &mut BTreeMap<String, Value>,
    name: &str,
    value: Option<String>,
    path: &str,
) {
    if let Some(value) = value {
        attributes.insert(name.into(), Value::String(value));
        provenance.insert(name.into(), Value::String(path.into()));
    }
}

fn system_scalar(system: &Map<String, Value>, name: &str) -> Option<String> {
    system.get(name).and_then(scalar_string)
}

fn system_attribute(system: &Map<String, Value>, element: &str, attribute: &str) -> Option<String> {
    system
        .get(element)
        .and_then(Value::as_object)
        .and_then(|value| value.get("#attributes"))
        .and_then(Value::as_object)
        .and_then(|value| value.get(attribute))
        .and_then(scalar_string)
        .or_else(|| {
            system
                .get(&format!("{element}_attributes"))
                .and_then(Value::as_object)
                .and_then(|value| value.get(attribute))
                .and_then(scalar_string)
        })
}

fn scalar_string(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        Value::Object(value) => value.get("#text").and_then(scalar_string),
        _ => None,
    }
}

fn parse_u32(value: &str) -> Option<u32> {
    value.parse::<u32>().ok().or_else(|| {
        value
            .strip_prefix("0x")
            .and_then(|value| u32::from_str_radix(value, 16).ok())
    })
}

fn collect_event_data(
    value: &Value,
    path: &str,
    output: &mut FieldIndex,
    max_fields: usize,
    max_field_bytes: usize,
) {
    let Some(object) = value.as_object() else {
        return;
    };
    if let Some(data) = object.get("Data") {
        collect_named_data(
            data,
            &format!("{path}.Data"),
            output,
            max_fields,
            max_field_bytes,
        );
    }
    for (name, value) in object {
        if name == "Data" || name == "#attributes" {
            continue;
        }
        collect_nested_fields(
            value,
            std::slice::from_ref(name),
            &json_path_child(path, name),
            output,
            max_fields,
            max_field_bytes,
            0,
        );
    }
}

fn collect_named_data(
    value: &Value,
    path: &str,
    output: &mut FieldIndex,
    max_fields: usize,
    max_field_bytes: usize,
) {
    let values = value
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_else(|| std::slice::from_ref(value));
    for (index, value) in values.iter().enumerate() {
        let item_path = if values.len() == 1 {
            path.to_owned()
        } else {
            format!("{path}[{index}]")
        };
        if let Some(object) = value.as_object() {
            let name = object
                .get("#attributes")
                .and_then(Value::as_object)
                .and_then(|attributes| attributes.get("Name"))
                .and_then(scalar_string)
                .unwrap_or_else(|| format!("Data[{index}]"));
            if let Some(text) = object.get("#text") {
                insert_field(
                    output,
                    name,
                    text.clone(),
                    format!("{item_path}.#text"),
                    max_fields,
                    max_field_bytes,
                );
                continue;
            }
        }
        insert_field(
            output,
            format!("Data[{index}]"),
            value.clone(),
            item_path,
            max_fields,
            max_field_bytes,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_nested_fields(
    value: &Value,
    relative: &[String],
    path: &str,
    output: &mut FieldIndex,
    max_fields: usize,
    max_field_bytes: usize,
    depth: usize,
) {
    if depth > 64 {
        output.omitted_fields += 1;
        return;
    }
    match value {
        Value::Object(object) => {
            if let Some(text) = object.get("#text") {
                let name = relative.join(".");
                insert_field(
                    output,
                    name,
                    text.clone(),
                    format!("{path}.#text"),
                    max_fields,
                    max_field_bytes,
                );
                return;
            }
            for (name, value) in object {
                if name == "#attributes" {
                    continue;
                }
                let mut relative = relative.to_vec();
                relative.push(name.clone());
                collect_nested_fields(
                    value,
                    &relative,
                    &json_path_child(path, name),
                    output,
                    max_fields,
                    max_field_bytes,
                    depth + 1,
                );
            }
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                collect_nested_fields(
                    value,
                    relative,
                    &format!("{path}[{index}]"),
                    output,
                    max_fields,
                    max_field_bytes,
                    depth + 1,
                );
            }
        }
        _ => insert_field(
            output,
            relative.join("."),
            value.clone(),
            path.into(),
            max_fields,
            max_field_bytes,
        ),
    }
}

fn insert_field(
    output: &mut FieldIndex,
    mut name: String,
    value: Value,
    path: String,
    max_fields: usize,
    max_field_bytes: usize,
) {
    if name.is_empty() {
        name = "value".into();
    }
    let size = match &value {
        Value::String(value) => value.len(),
        _ => value.to_string().len(),
    };
    if size > max_field_bytes {
        output.oversized_fields += 1;
        return;
    }
    if output.values.len() >= max_fields {
        output.omitted_fields += 1;
        return;
    }
    let unique = unique_name(&output.values, &name);
    output.values.insert(unique.clone(), value);
    output.paths.insert(unique, path);
}

fn unique_name(values: &BTreeMap<String, Value>, name: &str) -> String {
    if !values.contains_key(name) {
        return name.into();
    }
    for suffix in 2..=usize::MAX {
        let candidate = format!("{name}[{suffix}]");
        if !values.contains_key(&candidate) {
            return candidate;
        }
    }
    unreachable!()
}

fn json_path_child(path: &str, value: &str) -> String {
    if value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        format!("{path}.{value}")
    } else {
        format!(
            "{path}['{}']",
            value.replace('\\', "\\\\").replace('\'', "\\'")
        )
    }
}

fn last_segment(value: &str) -> &str {
    value.rsplit('.').next().unwrap_or(value)
}

fn is_timestamp_field(name: &str) -> bool {
    let name = last_segment(name);
    let lowercase = name.to_ascii_lowercase();
    lowercase == "time"
        || lowercase.ends_with("time")
        || lowercase.ends_with("timestamp")
        || matches!(lowercase.as_str(), "date" | "datetime")
}

fn timestamp_role(name: &str) -> String {
    let mut output = String::new();
    for (index, character) in last_segment(name).chars().enumerate() {
        if character.is_ascii_uppercase() && index > 0 {
            output.push('_');
        }
        if character.is_ascii_alphanumeric() {
            output.push(character.to_ascii_lowercase());
        } else if !output.ends_with('_') {
            output.push('_');
        }
    }
    output.trim_matches('_').to_owned()
}

fn insert_unique_timestamp(timestamps: &mut Map<String, Value>, role: &str, value: Value) {
    if !timestamps.contains_key(role) {
        timestamps.insert(role.into(), value);
        return;
    }
    for suffix in 2..=usize::MAX {
        let candidate = format!("{role}_{suffix}");
        if !timestamps.contains_key(&candidate) {
            timestamps.insert(candidate, value);
            return;
        }
    }
}

fn copy_alias(
    attributes: &mut Map<String, Value>,
    provenance: &mut BTreeMap<String, Value>,
    canonical: &str,
    fields: &FieldIndex,
    aliases: &[&str],
    index: Option<&HashMap<String, (&String, &Value)>>,
) {
    for alias in aliases {
        let found = if let Some(index) = index {
            index.get(&alias.to_ascii_lowercase()).copied()
        } else {
            fields
                .values
                .iter()
                .find(|(name, _)| last_segment(name).eq_ignore_ascii_case(alias))
        };
        if let Some((name, value)) = found {
            attributes.insert(canonical.into(), value.clone());
            if let Some(path) = fields.paths.get(name) {
                provenance.insert(canonical.into(), Value::String(path.clone()));
            }
            return;
        }
    }
}

fn classify(
    provider: Option<&str>,
    event_id: Option<u32>,
    data: &FieldIndex,
) -> Option<Specialization> {
    let provider = provider?.trim().to_ascii_lowercase();
    let event_id = event_id?;
    if provider == "microsoft-windows-security-auditing" {
        return match event_id {
            4624 => Some(Specialization {
                artifact_type: "os.logon_event",
                event_kind: "successful_logon",
            }),
            4634 => Some(Specialization {
                artifact_type: "os.logon_event",
                event_kind: "logoff",
            }),
            4647 => Some(Specialization {
                artifact_type: "os.logon_event",
                event_kind: "user_initiated_logoff",
            }),
            4720 => Some(Specialization {
                artifact_type: "os.account",
                event_kind: "created",
            }),
            4697 => Some(Specialization {
                artifact_type: "os.service",
                event_kind: "installed",
            }),
            4688 => Some(Specialization {
                artifact_type: "os.program_execution",
                event_kind: "process_created",
            }),
            4616 => Some(Specialization {
                artifact_type: "os.system_time_change",
                event_kind: "system_time_changed",
            }),
            _ => None,
        };
    }
    if provider == "service control manager" && event_id == 7045 {
        return Some(Specialization {
            artifact_type: "os.service",
            event_kind: "installed",
        });
    }
    if provider == "microsoft-windows-sysmon" && event_id == 1 {
        return Some(Specialization {
            artifact_type: "os.program_execution",
            event_kind: "process_created",
        });
    }
    if provider == "microsoft-windows-kernel-general" && event_id == 1 {
        return Some(Specialization {
            artifact_type: "os.system_time_change",
            event_kind: "system_time_changed",
        });
    }
    if provider == "microsoft-windows-terminalservices-localsessionmanager" {
        let event_kind = match event_id {
            21 => "session_logon",
            22 => "shell_started",
            23 => "session_logoff",
            24 => "session_disconnected",
            25 => "session_reconnected",
            _ => return None,
        };
        return Some(Specialization {
            artifact_type: "os.rdp_session",
            event_kind,
        });
    }
    if provider == "microsoft-windows-terminalservices-remoteconnectionmanager" && event_id == 1149
    {
        return Some(Specialization {
            artifact_type: "os.rdp_session",
            event_kind: "user_authentication_succeeded",
        });
    }
    let known_usb_provider_event = matches!(
        (provider.as_str(), event_id),
        (
            "microsoft-windows-kernel-pnp",
            400 | 410 | 420 | 430 | 440 | 442
        ) | ("microsoft-windows-userpnp", 20001 | 20003 | 20004)
            | (
                "microsoft-windows-driverframeworks-usermode",
                2003 | 2004 | 2006 | 2100 | 2102
            )
            | ("microsoft-windows-partition/diagnostic", 1006)
    );
    if known_usb_provider_event && contains_usb_indicator(data) {
        return Some(Specialization {
            artifact_type: "os.device_connection",
            event_kind: "usb_device_event",
        });
    }
    None
}

fn contains_usb_indicator(data: &FieldIndex) -> bool {
    data.values.values().any(|value| {
        scalar_string(value).is_some_and(|value| {
            let value = value.to_ascii_uppercase();
            value.contains("USB\\")
                || value.contains("USBSTOR\\")
                || value.contains("SWD\\WPDBUSENUM\\")
                || value.contains("VID_") && value.contains("PID_")
        })
    })
}

#[cfg(test)]
mod tests {
    use super::{
        FieldIndex, canonical_aliases, contains_usb_indicator, copy_alias, last_segment,
        specialized_aliases,
    };
    use serde_json::{Map, Value};
    use std::collections::{BTreeMap, HashMap};

    #[test]
    fn requires_a_usb_identifier_for_usb_specialization() {
        let mut fields = FieldIndex::default();
        fields.values.insert(
            "DeviceInstanceId".into(),
            Value::String("USBSTOR\\Disk&Ven_Test".into()),
        );
        assert!(contains_usb_indicator(&fields));
    }

    #[test]
    fn indexed_aliases_match_ordered_scan_at_the_threshold_and_with_collisions() {
        // The None path is the original BTreeMap scan. Compare all canonical and
        // specialized projections, including missing aliases and their provenance.
        for field_count in [0, 1, 16, 63, 64, 65, 128, 512] {
            for seed in 0..16 {
                let mut fields = FieldIndex::default();
                for number in 0..field_count {
                    let name = match (number + seed) % 19 {
                        0 => format!("A{number:04}.TargetUserName"),
                        1 => format!("B{number:04}.targetusername"),
                        2 => format!("C{number:04}.SourceNetworkAddress"),
                        3 => format!("D{number:04}.PROCESSid"),
                        4 => format!("E{number:04}.ÜserName"),
                        5 => format!("F{number:04}.UserName"),
                        6 => format!("G{number:04}.ServiceName"),
                        7 => format!("H{number:04}.DeviceInstanceID"),
                        _ => format!("Z{number:04}.Unmatched{seed}"),
                    };
                    fields
                        .paths
                        .insert(name.clone(), format!("$.Event.EventData['{name}']"));
                    fields.values.insert(name, Value::from(number as u64));
                }
                let mut index = HashMap::with_capacity(fields.values.len());
                for (name, value) in &fields.values {
                    index
                        .entry(last_segment(name).to_ascii_lowercase())
                        .or_insert((name, value));
                }
                for (canonical, aliases) in canonical_aliases().iter().chain(
                    [
                        "os.program_execution",
                        "os.service",
                        "os.rdp_session",
                        "os.device_connection",
                    ]
                    .into_iter()
                    .flat_map(specialized_aliases),
                ) {
                    let mut scanned = Map::new();
                    let mut scanned_provenance = BTreeMap::new();
                    copy_alias(
                        &mut scanned,
                        &mut scanned_provenance,
                        canonical,
                        &fields,
                        aliases,
                        None,
                    );
                    let mut indexed = Map::new();
                    let mut indexed_provenance = BTreeMap::new();
                    copy_alias(
                        &mut indexed,
                        &mut indexed_provenance,
                        canonical,
                        &fields,
                        aliases,
                        Some(&index),
                    );
                    assert_eq!(
                        (indexed, indexed_provenance),
                        (scanned, scanned_provenance),
                        "field_count={field_count}, seed={seed}, canonical={canonical}"
                    );
                }
            }
        }
    }
}
