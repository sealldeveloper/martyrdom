use std::{collections::BTreeMap, sync::atomic::AtomicBool};

use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    parser::{check_cancelled, emit_artifact, emit_warning},
    provenance,
    sqlite::{Schema, column, expr, integer, open, q, string, table, value},
    time::add_timestamp,
};

pub fn parse_calls(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let (connection, schema, version) = open(input)?;
    let mut stats = ParseStats::default();
    let Some(calls) = table(&schema, &["calls", "call_log", "logs"]) else {
        return Ok(stats);
    };
    if column(calls, &["number", "phone_number", "normalized_number"]).is_none() {
        return Ok(stats);
    }
    let sql = format!(
        "SELECT rowid, {}, {}, {}, {}, {}, {}, {}, {}, {}, {} FROM {} ORDER BY rowid",
        expr(
            calls,
            &["number", "phone_number", "normalized_number"],
            "number"
        ),
        expr(calls, &["date", "timestamp", "call_date"], "date"),
        expr(calls, &["duration", "duration_seconds"], "duration"),
        expr(calls, &["type", "call_type"], "type"),
        expr(calls, &["name", "cached_name", "contact_name"], "name"),
        expr(calls, &["countryiso", "country_iso"], "country_iso"),
        expr(
            calls,
            &["geocoded_location", "location"],
            "geocoded_location"
        ),
        expr(
            calls,
            &["phone_account_id", "subscription_id", "sub_id"],
            "account_id"
        ),
        expr(calls, &["via_number"], "via_number"),
        expr(calls, &["features"], "features"),
        q(&calls.name)
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let rowid = integer(row, 0)?;
        let number = string(row, 1)?;
        let raw_date = integer(row, 2)?;
        let duration = integer(row, 3)?;
        let call_type = integer(row, 4)?;
        let name = string(row, 5)?;
        let country = string(row, 6)?;
        let location = string(row, 7)?;
        let account = value(row, 8)?;
        let via = string(row, 9)?;
        let features = integer(row, 10)?;
        if number.is_none() && raw_date.is_none() {
            continue;
        }
        let mut attributes = Map::new();
        if let Some(value) = number {
            attributes.insert("phone_number".into(), Value::String(value));
        }
        if let Some(value) = duration {
            attributes.insert("duration_seconds".into(), value.into());
        }
        if let Some(value) = call_type {
            attributes.insert("call_type_raw".into(), value.into());
            attributes.insert(
                "direction".into(),
                Value::String(call_direction(value).into()),
            );
        }
        insert_string(&mut attributes, "contact_name", name);
        insert_string(&mut attributes, "country_iso", country);
        insert_string(&mut attributes, "geocoded_location", location);
        insert_string(&mut attributes, "via_number", via);
        if let Some(value) = account {
            attributes.insert("phone_account_id".into(), value);
        }
        if let Some(value) = features {
            attributes.insert("features_raw".into(), value.into());
        }
        let timestamp = add_timestamp(&mut attributes, "call_time", raw_date);
        emit_artifact(
            Artifact {
                artifact_type: "communications.call".into(),
                category: "call".into(),
                timestamp,
                attributes,
                provenance: provenance(
                    input,
                    Some(&calls.name),
                    rowid.map(Value::from),
                    version,
                    None,
                ),
                sensitivity: "sensitive".into(),
            },
            "communications.call",
            input,
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

pub fn parse_messages(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let (connection, schema, version) = open(input)?;
    let mut stats = ParseStats::default();
    if let Some(sms) = table(&schema, &["sms"]) {
        let sql = format!(
            "SELECT rowid, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {} FROM {} ORDER BY rowid",
            expr(sms, &["address", "recipient_id"], "address"),
            expr(sms, &["date"], "date"),
            expr(sms, &["date_sent"], "date_sent"),
            expr(sms, &["type"], "type"),
            expr(sms, &["body", "text"], "body"),
            expr(sms, &["read"], "read"),
            expr(sms, &["status"], "status"),
            expr(sms, &["thread_id"], "thread_id"),
            expr(sms, &["sub_id", "subscription_id"], "sub_id"),
            expr(sms, &["service_center", "servicecenter"], "service_center"),
            expr(sms, &["creator"], "creator"),
            q(&sms.name)
        );
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            check_cancelled(cancelled)?;
            let rowid = integer(row, 0)?;
            let address = string(row, 1)?;
            let date = integer(row, 2)?;
            let date_sent = integer(row, 3)?;
            let kind = integer(row, 4)?;
            let body = string(row, 5)?.map(|value| truncate(&value, 1_048_576));
            let read = integer(row, 6)?;
            let status = integer(row, 7)?;
            let thread = value(row, 8)?;
            let sub_id = value(row, 9)?;
            let service_center = string(row, 10)?;
            let creator = string(row, 11)?;
            if address.is_none() && body.is_none() && date.is_none() {
                continue;
            }
            let mut attributes = Map::new();
            attributes.insert("message_kind".into(), Value::String("sms".into()));
            insert_string(&mut attributes, "address", address);
            insert_string(&mut attributes, "body", body);
            if let Some(value) = kind {
                attributes.insert("message_box_raw".into(), value.into());
                attributes.insert(
                    "direction".into(),
                    Value::String(message_direction(value).into()),
                );
            }
            if let Some(value) = read {
                attributes.insert("read".into(), Value::Bool(value != 0));
            }
            if let Some(value) = status {
                attributes.insert("status_raw".into(), value.into());
            }
            if let Some(value) = thread {
                attributes.insert("thread_id".into(), value);
            }
            if let Some(value) = sub_id {
                attributes.insert("subscription_id".into(), value);
            }
            insert_string(&mut attributes, "service_center", service_center);
            insert_string(&mut attributes, "creator", creator);
            let timestamp = add_timestamp(&mut attributes, "received_time", date);
            add_timestamp(&mut attributes, "sent_time", date_sent);
            emit_artifact(
                Artifact {
                    artifact_type: "communications.message".into(),
                    category: "message".into(),
                    timestamp,
                    attributes,
                    provenance: provenance(
                        input,
                        Some(&sms.name),
                        rowid.map(Value::from),
                        version,
                        None,
                    ),
                    sensitivity: "sensitive".into(),
                },
                "communications.message",
                input,
                config,
                &mut stats,
                sink,
            )?;
        }
    }
    if let Some(pdu) = table(&schema, &["pdu"]) {
        let addresses = load_mms_addresses(&connection, &schema, cancelled)?;
        let parts = load_mms_parts(&connection, &schema, cancelled)?;
        let sql = format!(
            "SELECT rowid, {}, {}, {}, {}, {}, {}, {}, {}, {} FROM {} ORDER BY rowid",
            expr(pdu, &["_id", "id"], "id"),
            expr(pdu, &["date"], "date"),
            expr(pdu, &["date_sent"], "date_sent"),
            expr(pdu, &["msg_box"], "msg_box"),
            expr(pdu, &["read"], "read"),
            expr(pdu, &["m_type"], "m_type"),
            expr(pdu, &["sub", "subject"], "subject"),
            expr(pdu, &["thread_id"], "thread_id"),
            expr(pdu, &["ct_t", "content_type"], "content_type"),
            q(&pdu.name)
        );
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            check_cancelled(cancelled)?;
            let rowid = integer(row, 0)?;
            let id = integer(row, 1)?.or(rowid).unwrap_or_default();
            let date = integer(row, 2)?.map(|value| {
                if value < 100_000_000_000 {
                    value.saturating_mul(1000)
                } else {
                    value
                }
            });
            let date_sent = integer(row, 3)?.map(|value| {
                if value < 100_000_000_000 {
                    value.saturating_mul(1000)
                } else {
                    value
                }
            });
            let msg_box = integer(row, 4)?;
            let read = integer(row, 5)?;
            let m_type = integer(row, 6)?;
            let subject = string(row, 7)?;
            let thread = value(row, 8)?;
            let content_type = string(row, 9)?;
            let mut attributes = Map::new();
            attributes.insert("message_kind".into(), Value::String("mms".into()));
            if let Some(value) = msg_box {
                attributes.insert("message_box_raw".into(), value.into());
                attributes.insert(
                    "direction".into(),
                    Value::String(message_direction(value).into()),
                );
            }
            if let Some(value) = read {
                attributes.insert("read".into(), Value::Bool(value != 0));
            }
            if let Some(value) = m_type {
                attributes.insert("mms_message_type_raw".into(), value.into());
            }
            insert_string(
                &mut attributes,
                "subject",
                subject.map(|value| truncate(&value, 65_536)),
            );
            insert_string(&mut attributes, "content_type", content_type);
            if let Some(value) = thread {
                attributes.insert("thread_id".into(), value);
            }
            if let Some(records) = addresses.get(&id) {
                let mut from = Vec::new();
                let mut to = Vec::new();
                let mut cc = Vec::new();
                let mut bcc = Vec::new();
                for (kind, address) in records {
                    match *kind {
                        137 => from.push(address.clone()),
                        151 => to.push(address.clone()),
                        130 => cc.push(address.clone()),
                        129 => bcc.push(address.clone()),
                        _ => {}
                    }
                }
                insert_array(&mut attributes, "from", from);
                insert_array(&mut attributes, "to", to);
                insert_array(&mut attributes, "cc", cc);
                insert_array(&mut attributes, "bcc", bcc);
            }
            if let Some(records) = parts.get(&id) {
                let text = records
                    .iter()
                    .filter_map(|part| part.text.as_deref())
                    .collect::<Vec<_>>()
                    .join("\n");
                if !text.is_empty() {
                    attributes.insert("body".into(), Value::String(truncate(&text, 1_048_576)));
                }
                attributes.insert(
                    "parts".into(),
                    Value::Array(records.iter().map(MmsPart::json).collect()),
                );
                attributes.insert(
                    "attachment_count".into(),
                    Value::from(
                        records
                            .iter()
                            .filter(|part| {
                                part.data_path.is_some() || !part.content_type.starts_with("text/")
                            })
                            .count() as u64,
                    ),
                );
            }
            let timestamp = add_timestamp(&mut attributes, "received_time", date);
            add_timestamp(&mut attributes, "sent_time", date_sent);
            emit_artifact(
                Artifact {
                    artifact_type: "communications.message".into(),
                    category: "message".into(),
                    timestamp,
                    attributes,
                    provenance: provenance(
                        input,
                        Some(&pdu.name),
                        rowid.map(Value::from),
                        version,
                        None,
                    ),
                    sensitivity: "sensitive".into(),
                },
                "communications.message",
                input,
                config,
                &mut stats,
                sink,
            )?;
        }
    }
    if stats.artifacts == 0 {
        emit_warning(
            "PARTIAL_SCHEMA",
            "no supported SMS or MMS tables were present",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn load_mms_addresses(
    connection: &rusqlite::Connection,
    schema: &Schema,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<i64, Vec<(i64, String)>>, PluginError> {
    let mut result = BTreeMap::new();
    let Some(addr) = table(schema, &["addr"]) else {
        return Ok(result);
    };
    if column(addr, &["msg_id", "message_id"]).is_none() || column(addr, &["address"]).is_none() {
        return Ok(result);
    }
    let sql = format!(
        "SELECT {}, {}, {} FROM {} ORDER BY rowid",
        expr(addr, &["msg_id", "message_id"], "msg_id"),
        expr(addr, &["type"], "type"),
        expr(addr, &["address"], "address"),
        q(&addr.name)
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if let (Some(id), Some(kind), Some(address)) =
            (integer(row, 0)?, integer(row, 1)?, string(row, 2)?)
        {
            if !address.eq_ignore_ascii_case("insert-address-token") {
                result
                    .entry(id)
                    .or_insert_with(Vec::new)
                    .push((kind, truncate(&address, 8_192)));
            }
        }
    }
    Ok(result)
}

#[derive(Debug)]
struct MmsPart {
    content_type: String,
    name: Option<String>,
    text: Option<String>,
    data_path: Option<String>,
    sequence: Option<i64>,
}
impl MmsPart {
    fn json(&self) -> Value {
        serde_json::json!({"content_type":self.content_type,"name":self.name,"text":self.text,"data_path":self.data_path,"sequence":self.sequence,"payload_omitted":self.data_path.is_some()})
    }
}

fn load_mms_parts(
    connection: &rusqlite::Connection,
    schema: &Schema,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<i64, Vec<MmsPart>>, PluginError> {
    let mut result = BTreeMap::new();
    let Some(part) = table(schema, &["part"]) else {
        return Ok(result);
    };
    if column(part, &["mid", "msg_id"]).is_none() {
        return Ok(result);
    }
    let sql = format!(
        "SELECT {}, {}, {}, {}, {}, {} FROM {} ORDER BY rowid",
        expr(part, &["mid", "msg_id"], "mid"),
        expr(part, &["ct", "content_type"], "content_type"),
        expr(part, &["name", "fn", "cl"], "name"),
        expr(part, &["text"], "text"),
        expr(part, &["_data", "data"], "data_path"),
        expr(part, &["seq"], "seq"),
        q(&part.name)
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let Some(id) = integer(row, 0)? else { continue };
        result.entry(id).or_insert_with(Vec::new).push(MmsPart {
            content_type: string(row, 1)?.unwrap_or_else(|| "application/octet-stream".into()),
            name: string(row, 2)?.map(|v| truncate(&v, 8_192)),
            text: string(row, 3)?.map(|v| truncate(&v, 262_144)),
            data_path: string(row, 4)?.map(|v| truncate(&v, 8_192)),
            sequence: integer(row, 5)?,
        });
    }
    Ok(result)
}

fn call_direction(value: i64) -> &'static str {
    match value {
        1 => "incoming",
        2 => "outgoing",
        3 => "missed",
        4 => "voicemail",
        5 => "rejected",
        6 => "blocked",
        7 => "answered_externally",
        _ => "unknown",
    }
}
fn message_direction(value: i64) -> &'static str {
    match value {
        1 => "incoming",
        2 => "outgoing",
        3 => "draft",
        4 => "outbox",
        5 => "failed",
        6 => "queued",
        _ => "unknown",
    }
}
fn insert_string(attributes: &mut Map<String, Value>, key: &str, value: Option<String>) {
    if let Some(value) = value {
        attributes.insert(key.into(), Value::String(value));
    }
}
fn insert_array(attributes: &mut Map<String, Value>, key: &str, values: Vec<String>) {
    if !values.is_empty() {
        attributes.insert(
            key.into(),
            Value::Array(values.into_iter().map(Value::String).collect()),
        );
    }
}
fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        value.to_owned()
    } else {
        let mut end = max;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &value[..end])
    }
}
