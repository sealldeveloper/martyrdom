use super::{
    AdapterCapabilities, AdapterRow, Artifact, InputMessage, column, provenance, srum_timestamp,
    unwrap_value,
};
use serde_json::{Map, Value, json};

fn unsigned(value: &Value) -> Option<u64> {
    let value = unwrap_value(value);
    value.as_u64().or_else(|| value.as_str()?.parse().ok())
}

pub(super) fn artifact(
    input: &InputMessage,
    row: &AdapterRow,
    capabilities: &AdapterCapabilities,
    ordinal: u64,
) -> Option<Artifact> {
    if !row.table.eq_ignore_ascii_case("CLIENTS") {
        return None;
    }
    let count = column(&row.columns, "TotalAccesses").and_then(unsigned);
    let mut timestamps = Map::new();
    let mut timestamp = None;
    for (field, role) in [
        ("LastAccess", "lastAccess"),
        ("FirstAccess", "firstAccess"),
        ("InsertDate", "inserted"),
    ] {
        let Some(value) = column(&row.columns, field).map(unwrap_value) else {
            continue;
        };
        // Never preserve arbitrary text or structured blobs as raw time evidence.
        if !(value.is_number() || value.as_str().is_some_and(|v| v.len() <= 64))
            || unsigned(value) == Some(0)
        {
            continue;
        }
        if let Some(evidence) = srum_timestamp(value, field)
            && let Some(utc) = &evidence.normalized_utc
        {
            timestamp.get_or_insert_with(|| utc.clone());
            timestamps.insert(role.into(), json!(evidence));
        }
    }
    if count.is_none() && timestamps.is_empty() {
        return None;
    }
    let (row_id, locator) = match row.row.as_ref().and_then(unsigned) {
        Some(id) => (id.to_string(), format!("ese:table=CLIENTS;row={id}")),
        None => (
            format!("export:{ordinal}"),
            format!("ese:table=CLIENTS;exportRecord={ordinal}"),
        ),
    };
    let kind = "os.user_access_logging";
    let mut attributes = Map::new();
    attributes.insert("semantic_type".into(), json!(kind));
    attributes.insert("source_table".into(), json!("CLIENTS"));
    attributes.insert("source_row_id".into(), json!(row_id));
    attributes.insert("evidence_scope".into(), json!("usage-accounting"));
    attributes.insert("execution_inference".into(), json!(false));
    attributes.insert("timestamps".into(), Value::Object(timestamps));
    if let Some(count) = count {
        attributes.insert("total_accesses".into(), json!(count.to_string()));
    }
    Some(Artifact {
        artifact_type: kind.into(),
        category: "data".into(),
        timestamp,
        attributes,
        provenance: provenance(
            input,
            "ESE/SUM via libesedb adapter",
            locator,
            Some(&capabilities.backend_version),
        ),
        sensitivity: "private".into(),
    })
}
