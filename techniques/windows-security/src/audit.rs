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
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    const MAX_AUDIT_CSV_BYTES: u64 = 16 * 1024 * 1024;
    let size = std::fs::metadata(&input.staged_path)?.len();
    let limit = config.max_input_bytes.min(MAX_AUDIT_CSV_BYTES);
    if size > limit {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit,
        });
    }
    let mut reader = ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(File::open(&input.staged_path)?);
    let headers = reader.headers()?.clone();
    let normalized = headers.iter().map(normalize_header).collect::<Vec<_>>();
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
        let subcategory = field(&record, &normalized, &["subcategory", "subcategoryname"]);
        let guid = field(&record, &normalized, &["subcategoryguid", "guid"]);
        let inclusion = field(&record, &normalized, &["inclusionsetting", "inclusion"]);
        let exclusion = field(&record, &normalized, &["exclusionsetting", "exclusion"]);
        let raw_setting = field(&record, &normalized, &["settingvalue", "setting"]);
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
        let source = source_name(input);
        let mut attributes = Map::new();
        attributes.insert(
            "policy_kind".into(),
            Value::String("advanced_audit_policy_csv".into()),
        );
        attributes.insert(
            "source_path".into(),
            Value::String(truncate(&source, config.max_text_bytes)),
        );
        put(
            &mut attributes,
            "machine_name",
            field(&record, &normalized, &["machinename"]),
            config.max_text_bytes,
        );
        put(
            &mut attributes,
            "policy_target",
            field(&record, &normalized, &["policytarget"]),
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

fn field<'a>(record: &'a StringRecord, headers: &[String], names: &[&str]) -> Option<&'a str> {
    let index = headers
        .iter()
        .position(|header| names.iter().any(|name| header == name))?;
    record
        .get(index)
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
