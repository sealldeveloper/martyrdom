use std::sync::atomic::AtomicBool;

use roxmltree::{Document, Node};
use serde_json::{Map, Value, json};

use crate::{
    model::{
        Artifact, InputMessage, ParseConfig, ParseStats, PluginError, provenance, source_name,
    },
    parser::{ArtifactSink, check_cancelled, emit_artifact, emit_warning},
    time::{primary_timestamp, xml_time_json},
};

const HARD_MAX_TASK_BYTES: u64 = (i64::MAX - 1) as u64;

struct XmlBuffer {
    text: String,
    exact_utf8_offsets: bool,
}

pub fn parse_scheduled_task(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let task_limit = config.max_input_bytes.min(HARD_MAX_TASK_BYTES);
    let input_bytes = std::fs::metadata(&input.staged_path)?.len();
    if input_bytes > task_limit {
        return Err(PluginError::InputTooLarge {
            actual: input_bytes,
            limit: task_limit,
        });
    }
    let data = std::fs::read(&input.staged_path)?;
    let buffer = decode_xml(&data)?;
    let document =
        Document::parse(&buffer.text).map_err(|error| PluginError::Xml(error.to_string()))?;
    let root = document.root_element();
    if root.tag_name().name() != "Task" {
        return Err(PluginError::UnsupportedInput(
            "XML root element is not Task".into(),
        ));
    }
    let node_count = document.descendants().count() as u64;
    if node_count > config.max_records {
        return Err(PluginError::RecordLimit(config.max_records));
    }
    check_cancelled(cancelled)?;

    let mut stats = ParseStats {
        records_seen: node_count,
        bytes_read: data.len() as u64,
        ..ParseStats::default()
    };
    let mut attributes = Map::new();
    attributes.insert("platform".into(), Value::String("windows".into()));
    attributes.insert(
        "semantic_type".into(),
        Value::String("os.scheduled_task".into()),
    );
    attributes.insert(
        "evidence_kind".into(),
        Value::String("scheduled_task_xml".into()),
    );
    attributes.insert("confidence".into(), Value::String("high".into()));
    attributes.insert("execution_claim".into(), Value::Bool(false));
    attributes.insert(
        "configuration_kind".into(),
        Value::String("persistence".into()),
    );
    attributes.insert(
        "xml_encoding".into(),
        Value::String(
            if buffer.exact_utf8_offsets {
                "utf-8"
            } else {
                "utf-16le"
            }
            .into(),
        ),
    );

    let source = source_name(input).replace('\\', "/");
    if let Some(position) = source.to_ascii_lowercase().find("windows/system32/tasks/") {
        attributes.insert(
            "task_path".into(),
            Value::String(source[position + "windows/system32/tasks".len()..].replace('/', "\\")),
        );
    }

    let mut fields = Map::new();
    let mut timestamps = Map::new();
    for (role, path) in [
        ("task_uri", &["RegistrationInfo", "URI"][..]),
        ("author", &["RegistrationInfo", "Author"][..]),
        ("description", &["RegistrationInfo", "Description"][..]),
        ("source", &["RegistrationInfo", "Source"][..]),
        ("version", &["RegistrationInfo", "Version"][..]),
        ("enabled", &["Settings", "Enabled"][..]),
        ("hidden", &["Settings", "Hidden"][..]),
        (
            "multiple_instances_policy",
            &["Settings", "MultipleInstancesPolicy"][..],
        ),
        (
            "execution_time_limit",
            &["Settings", "ExecutionTimeLimit"][..],
        ),
        (
            "start_when_available",
            &["Settings", "StartWhenAvailable"][..],
        ),
        ("run_only_if_idle", &["Settings", "RunOnlyIfIdle"][..]),
        ("wake_to_run", &["Settings", "WakeToRun"][..]),
        (
            "allow_start_on_demand",
            &["Settings", "AllowStartOnDemand"][..],
        ),
        (
            "disallow_start_if_on_batteries",
            &["Settings", "DisallowStartIfOnBatteries"][..],
        ),
        (
            "stop_if_going_on_batteries",
            &["Settings", "StopIfGoingOnBatteries"][..],
        ),
        (
            "run_only_if_network_available",
            &["Settings", "RunOnlyIfNetworkAvailable"][..],
        ),
        (
            "use_unified_scheduling_engine",
            &["Settings", "UseUnifiedSchedulingEngine"][..],
        ),
        ("priority", &["Settings", "Priority"][..]),
    ] {
        if let Some(node) = find_path(root, path) {
            if let Some(value) = bounded_text(node, config.max_text_bytes) {
                attributes.insert(role.into(), scalar_value(&value));
                fields.insert(role.into(), node_source(node, &buffer, path_locator(path)));
            }
        }
    }
    if let Some(node) = find_path(root, &["RegistrationInfo", "Date"]) {
        if let Some(raw) = bounded_text(node, config.max_text_bytes) {
            let source = node_source(node, &buffer, "xml:/Task/RegistrationInfo/Date".into());
            timestamps.insert("registration_date".into(), xml_time_json(&raw, source));
        }
    }

    check_cancelled(cancelled)?;
    let principals = root
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "Principals")
        .map(|container| {
            container
                .children()
                .filter(|node| node.is_element() && node.tag_name().name() == "Principal")
                .enumerate()
                .map(|(index, principal)| {
                    let mut item = Map::new();
                    for field in ["UserId", "GroupId", "LogonType", "RunLevel", "DisplayName"] {
                        if let Some(node) = direct_child(principal, field) {
                            if let Some(value) = bounded_text(node, config.max_text_bytes) {
                                item.insert(to_snake(field).into(), Value::String(value));
                                fields.insert(
                                    format!("principals[{index}].{}", to_snake(field)),
                                    node_source(
                                        node,
                                        &buffer,
                                        format!("xml:/Task/Principals/Principal[{index}]/{field}"),
                                    ),
                                );
                            }
                        }
                    }
                    Value::Object(item)
                })
                .filter(|value| value.as_object().is_some_and(|item| !item.is_empty()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if !principals.is_empty() {
        attributes.insert("principals".into(), Value::Array(principals));
    }

    check_cancelled(cancelled)?;
    let triggers = root
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "Triggers")
        .map(|container| {
            container
                .children()
                .filter(Node::is_element)
                .enumerate()
                .map(|(index, trigger)| {
                    let mut item = Map::new();
                    item.insert(
                        "trigger_type".into(),
                        Value::String(trigger.tag_name().name().to_owned()),
                    );
                    for field in [
                        "Enabled",
                        "Delay",
                        "RandomDelay",
                        "UserId",
                        "StateChange",
                        "Subscription",
                    ] {
                        if let Some(node) = direct_child(trigger, field) {
                            if let Some(value) = bounded_text(node, config.max_text_bytes) {
                                item.insert(to_snake(field).into(), scalar_value(&value));
                                fields.insert(
                                    format!("triggers[{index}].{}", to_snake(field)),
                                    node_source(
                                        node,
                                        &buffer,
                                        format!(
                                            "xml:/Task/Triggers/{}[{index}]/{field}",
                                            trigger.tag_name().name()
                                        ),
                                    ),
                                );
                            }
                        }
                    }
                    for (field, role) in [
                        ("StartBoundary", "start_boundary"),
                        ("EndBoundary", "end_boundary"),
                    ] {
                        if let Some(node) = direct_child(trigger, field) {
                            if let Some(raw) = bounded_text(node, config.max_text_bytes) {
                                let source = node_source(
                                    node,
                                    &buffer,
                                    format!(
                                        "xml:/Task/Triggers/{}[{index}]/{field}",
                                        trigger.tag_name().name()
                                    ),
                                );
                                let canonical = xml_time_json(&raw, source);
                                timestamps
                                    .insert(format!("trigger_{index}_{role}"), canonical.clone());
                                item.insert(role.into(), canonical);
                            }
                        }
                    }
                    if let Some(repetition) = parse_repetition(
                        trigger,
                        index,
                        &buffer,
                        &mut fields,
                        config.max_text_bytes,
                    ) {
                        item.insert("repetition".into(), repetition);
                    }
                    if let Some(schedule) = parse_calendar_schedule(
                        trigger,
                        index,
                        &buffer,
                        &mut fields,
                        config.max_text_bytes,
                    ) {
                        item.insert("schedule".into(), schedule);
                    }
                    Value::Object(item)
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if !triggers.is_empty() {
        attributes.insert("triggers".into(), Value::Array(triggers));
    }

    check_cancelled(cancelled)?;
    let actions = root
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "Actions")
        .map(|container| {
            container
                .children()
                .filter(Node::is_element)
                .enumerate()
                .map(|(index, action)| {
                    let action_type = action.tag_name().name();
                    let mut item = Map::new();
                    item.insert("action_type".into(), Value::String(action_type.to_owned()));
                    let allowed: &[&str] = match action_type {
                        "Exec" => &["Command", "Arguments", "WorkingDirectory"],
                        "ComHandler" => &["ClassId"],
                        "SendEmail" => &["Server", "Subject", "To", "From"],
                        "ShowMessage" => &["Title"],
                        _ => &[],
                    };
                    for field in allowed {
                        if let Some(node) = direct_child(action, field) {
                            if let Some(value) = bounded_text(node, config.max_text_bytes) {
                                item.insert(to_snake(field).into(), Value::String(value));
                                fields.insert(
                                    format!("actions[{index}].{}", to_snake(field)),
                                    node_source(
                                        node,
                                        &buffer,
                                        format!("xml:/Task/Actions/{action_type}[{index}]/{field}"),
                                    ),
                                );
                            }
                        }
                    }
                    if action_type == "ComHandler" && direct_child(action, "Data").is_some() {
                        item.insert("data_present".into(), Value::Bool(true));
                    }
                    Value::Object(item)
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if actions.is_empty() {
        emit_warning(
            "TASK_WITHOUT_ACTIONS",
            "scheduled task XML contained no supported Actions",
            &mut stats,
            sink,
        )?;
    } else {
        attributes.insert("actions".into(), Value::Array(actions));
    }

    check_cancelled(cancelled)?;
    if !timestamps.is_empty() {
        attributes.insert("timestamps".into(), Value::Object(timestamps.clone()));
    }
    attributes.insert("field_provenance".into(), Value::Object(fields));

    let timestamp = timestamps
        .get("registration_date")
        .and_then(primary_timestamp);
    let mut prov = provenance(
        input,
        "windows-scheduled-task-xml",
        "xml:/Task",
        Some("TaskSchedulerSchema"),
    );
    prov.byte_offset = Some(0);
    prov.byte_length = Some(data.len() as u64);
    emit_artifact(
        Artifact {
            artifact_type: "os.scheduled_task".into(),
            category: "data".into(),
            timestamp,
            attributes,
            provenance: prov,
            sensitivity: "private".into(),
        },
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

fn parse_repetition(
    trigger: Node<'_, '_>,
    index: usize,
    buffer: &XmlBuffer,
    fields: &mut Map<String, Value>,
    max_text_bytes: usize,
) -> Option<Value> {
    let repetition = direct_child(trigger, "Repetition")?;
    let mut output = Map::new();
    for field in ["Interval", "Duration", "StopAtDurationEnd"] {
        let Some(node) = direct_child(repetition, field) else {
            continue;
        };
        let Some(value) = bounded_text(node, max_text_bytes) else {
            continue;
        };
        let role = to_snake(field);
        output.insert(role.clone(), scalar_value(&value));
        fields.insert(
            format!("triggers[{index}].repetition.{role}"),
            node_source(
                node,
                buffer,
                format!(
                    "xml:/Task/Triggers/{}[{index}]/Repetition/{field}",
                    trigger.tag_name().name()
                ),
            ),
        );
    }
    (!output.is_empty()).then_some(Value::Object(output))
}

fn parse_calendar_schedule(
    trigger: Node<'_, '_>,
    index: usize,
    buffer: &XmlBuffer,
    fields: &mut Map<String, Value>,
    max_text_bytes: usize,
) -> Option<Value> {
    let (schedule_node, schedule_type) = [
        ("ScheduleByDay", "daily"),
        ("ScheduleByWeek", "weekly"),
        ("ScheduleByMonth", "monthly"),
        ("ScheduleByMonthDayOfWeek", "monthly_day_of_week"),
    ]
    .into_iter()
    .find_map(|(name, kind)| direct_child(trigger, name).map(|node| (node, kind)))?;
    let schedule_name = schedule_node.tag_name().name();
    let mut output = Map::new();
    output.insert("schedule_type".into(), Value::String(schedule_type.into()));

    for field in ["DaysInterval", "WeeksInterval"] {
        let Some(node) = direct_child(schedule_node, field) else {
            continue;
        };
        let Some(value) = bounded_text(node, max_text_bytes) else {
            continue;
        };
        let role = to_snake(field);
        output.insert(role.clone(), Value::String(value));
        fields.insert(
            format!("triggers[{index}].schedule.{role}"),
            node_source(
                node,
                buffer,
                format!(
                    "xml:/Task/Triggers/{}[{index}]/{schedule_name}/{field}",
                    trigger.tag_name().name()
                ),
            ),
        );
    }

    for (container_name, role) in [
        ("DaysOfWeek", "days_of_week"),
        ("DaysOfMonth", "days_of_month"),
        ("Months", "months"),
        ("Weeks", "weeks_of_month"),
    ] {
        let Some(container) = direct_child(schedule_node, container_name) else {
            continue;
        };
        let values = container
            .children()
            .filter(Node::is_element)
            .filter_map(|node| {
                bounded_text(node, max_text_bytes)
                    .or_else(|| Some(node.tag_name().name().to_owned()))
            })
            .take(64)
            .map(Value::String)
            .collect::<Vec<_>>();
        if values.is_empty() {
            continue;
        }
        output.insert(role.into(), Value::Array(values));
        fields.insert(
            format!("triggers[{index}].schedule.{role}"),
            node_source(
                container,
                buffer,
                format!(
                    "xml:/Task/Triggers/{}[{index}]/{schedule_name}/{container_name}",
                    trigger.tag_name().name()
                ),
            ),
        );
    }
    Some(Value::Object(output))
}

fn decode_xml(data: &[u8]) -> Result<XmlBuffer, PluginError> {
    if data.starts_with(&[0xff, 0xfe]) {
        let words = data[2..]
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect::<Vec<_>>();
        return Ok(XmlBuffer {
            text: String::from_utf16(&words)
                .map_err(|_| PluginError::Malformed("task XML is invalid UTF-16LE".into()))?,
            exact_utf8_offsets: false,
        });
    }
    let text = std::str::from_utf8(data)
        .map_err(|_| PluginError::Malformed("task XML is neither UTF-8 nor UTF-16LE".into()))?;
    Ok(XmlBuffer {
        text: text.trim_start_matches('\u{feff}').to_owned(),
        exact_utf8_offsets: true,
    })
}

fn find_path<'a, 'input>(mut node: Node<'a, 'input>, path: &[&str]) -> Option<Node<'a, 'input>> {
    for component in path {
        node = direct_child(node, component)?;
    }
    Some(node)
}

fn direct_child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    node.children()
        .find(|child| child.is_element() && child.tag_name().name() == name)
}

fn bounded_text(node: Node<'_, '_>, max: usize) -> Option<String> {
    let value = node.text()?.trim();
    if value.is_empty() || value.len() > max {
        None
    } else {
        Some(value.to_owned())
    }
}

fn scalar_value(value: &str) -> Value {
    match value.to_ascii_lowercase().as_str() {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ => Value::String(value.to_owned()),
    }
}

fn path_locator(path: &[&str]) -> String {
    format!("xml:/Task/{}", path.join("/"))
}

fn node_source(node: Node<'_, '_>, buffer: &XmlBuffer, locator: String) -> Value {
    let range = node.range();
    if buffer.exact_utf8_offsets {
        json!({
            "locator": locator,
            "byte_offset": range.start.to_string(),
            "byte_length": (range.end - range.start).to_string()
        })
    } else {
        json!({
            "locator": locator,
            "byte_offset": Value::Null,
            "byte_length": Value::Null,
            "note": "UTF-16LE decoded for XML parsing; locator is exact but decoded character offsets are not mislabeled as source byte offsets"
        })
    }
}

fn to_snake(value: &str) -> String {
    let mut out = String::new();
    for (index, character) in value.chars().enumerate() {
        if character.is_ascii_uppercase() && index > 0 {
            out.push('_');
        }
        out.push(character.to_ascii_lowercase());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{decode_xml, to_snake};

    #[test]
    fn supports_utf16le_tasks_without_false_offsets() {
        let text = "<Task><Actions/></Task>";
        let mut bytes = vec![0xff, 0xfe];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded = decode_xml(&bytes).unwrap();
        assert_eq!(decoded.text, text);
        assert!(!decoded.exact_utf8_offsets);
    }

    #[test]
    fn converts_task_field_names() {
        assert_eq!(to_snake("WorkingDirectory"), "working_directory");
    }
}
