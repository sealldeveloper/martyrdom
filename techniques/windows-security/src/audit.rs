use std::{fs::File, sync::atomic::AtomicBool};

use csv::{ReaderBuilder, StringRecord};
use serde_json::{Map, Value, json};

use crate::{
    model::{
        Artifact, InputMessage, ParseConfig, ParseStats, PluginError, provenance, source_name,
    },
    parser::{ArtifactSink, check_cancelled, emit_artifact},
};

pub fn is_audit_policy_csv(name: &str, path: &str) -> bool {
    let lower_path = path.to_ascii_lowercase();
    (name.eq_ignore_ascii_case("audit.csv") || name.eq_ignore_ascii_case("auditpol.csv"))
        && (lower_path.contains("/grouppolicy/")
            || lower_path.contains("\\grouppolicy\\")
            || lower_path.ends_with("audit.csv")
            || lower_path.ends_with("auditpol.csv"))
}

pub fn parse_audit_policy_csv(
    input: &InputMessage,
    size: u64,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    const MAX_AUDIT_CSV_BYTES: u64 = (i64::MAX - 1) as u64;
    let limit = config.max_input_bytes.min(MAX_AUDIT_CSV_BYTES);
    if size > limit {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit,
        });
    }
    let mut reader = ReaderBuilder::new()
        .buffer_capacity(64 * 1024)
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(File::open(&input.staged_path)?);
    let headers = reader.headers()?.clone();
    let normalized = headers.iter().map(normalize_header).collect::<Vec<_>>();
    let idx_subcategory = column_index(&normalized, &["subcategory", "subcategoryname"]);
    let idx_guid = column_index(&normalized, &["subcategoryguid", "guid"]);
    let idx_inclusion = column_index(&normalized, &["inclusionsetting", "inclusion"]);
    let idx_exclusion = column_index(&normalized, &["exclusionsetting", "exclusion"]);
    let idx_raw_setting = column_index(&normalized, &["settingvalue", "setting"]);
    let idx_machine = column_index(&normalized, &["machinename"]);
    let idx_policy_target = column_index(&normalized, &["policytarget"]);
    let truncated_source = truncate(&source_name(input), config.max_text_bytes);
    let mut stats = ParseStats {
        bytes_read: size,
        ..ParseStats::default()
    };
    for result in reader.records() {
        check_cancelled(cancelled)?;
        if stats.records_seen >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        stats.records_seen += 1;
        let record = result?;
        let subcategory = field_at(&record, idx_subcategory);
        let guid = field_at(&record, idx_guid);
        let inclusion = field_at(&record, idx_inclusion);
        let exclusion = field_at(&record, idx_exclusion);
        let raw_setting = field_at(&record, idx_raw_setting);
        if [subcategory, guid, inclusion, exclusion, raw_setting]
            .iter()
            .all(|value| value.is_none())
        {
            continue;
        }
        let position = record.position();
        let byte = position.map(|value| value.byte()).unwrap_or_default();
        let line = position
            .map(|value| value.line())
            .unwrap_or(stats.records_seen + 1);
        let mut attributes = Map::new();
        attributes.insert(
            "policy_kind".into(),
            Value::String("advanced_audit_policy_csv".into()),
        );
        attributes.insert(
            "source_path".into(),
            Value::String(truncated_source.clone()),
        );
        put(
            &mut attributes,
            "machine_name",
            field_at(&record, idx_machine),
            config.max_text_bytes,
        );
        put(
            &mut attributes,
            "policy_target",
            field_at(&record, idx_policy_target),
            config.max_text_bytes,
        );
        put(
            &mut attributes,
            "subcategory",
            subcategory,
            config.max_text_bytes,
        );
        put(
            &mut attributes,
            "subcategory_guid",
            guid,
            config.max_text_bytes,
        );
        put(
            &mut attributes,
            "inclusion_setting",
            inclusion,
            config.max_text_bytes,
        );
        put(
            &mut attributes,
            "exclusion_setting",
            exclusion,
            config.max_text_bytes,
        );
        put(
            &mut attributes,
            "setting_value_raw",
            raw_setting,
            config.max_text_bytes,
        );
        attributes.insert("csv_line_raw".into(), Value::String(line.to_string()));
        attributes.insert(
            "field_provenance".into(),
            json!({"csv_line":line.to_string(),"byte_offset":byte.to_string()}),
        );
        emit_artifact(
            Artifact {
                artifact_type: "os.audit_policy".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: provenance(
                    input,
                    "windows-audit-policy-csv",
                    format!("csv line {line}"),
                    "auditpol-csv/v1",
                    Some(byte),
                    None,
                ),
                sensitivity: "internal".into(),
            },
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn normalize_header(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn column_index(headers: &[String], names: &[&str]) -> Option<usize> {
    headers
        .iter()
        .position(|header| names.iter().any(|name| header == name))
}

fn field_at<'a>(record: &'a StringRecord, index: Option<usize>) -> Option<&'a str> {
    record
        .get(index?)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn put(attributes: &mut Map<String, Value>, name: &str, value: Option<&str>, max: usize) {
    if let Some(value) = value {
        attributes.insert(name.into(), Value::String(truncate(value, max)));
    }
}

fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flexible_header_names_are_normalized() {
        assert_eq!(normalize_header("Subcategory GUID"), "subcategoryguid");
        assert!(is_audit_policy_csv(
            "Audit.csv",
            "/Windows/System32/GroupPolicy/Machine/Microsoft/Windows NT/Audit/Audit.csv"
        ));
    }
}
