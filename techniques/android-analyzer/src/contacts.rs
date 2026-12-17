use std::{collections::BTreeMap, sync::atomic::AtomicBool};

use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    parser::{check_cancelled, emit_artifact, emit_warning},
    provenance,
    sqlite::{Schema, column, expr, integer, open, q, string, table},
    time::add_timestamp,
};

#[derive(Default)]
struct Contact {
    name: Option<String>,
    phones: Vec<String>,
    emails: Vec<String>,
    addresses: Vec<String>,
    organizations: Vec<String>,
    titles: Vec<String>,
    notes: Vec<String>,
    nicknames: Vec<String>,
    times_contacted: Option<i64>,
    last_contacted: Option<i64>,
    starred: Option<bool>,
    deleted: Option<bool>,
}

pub fn parse_contacts(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let (connection, schema, version) = open(input)?;
    let mut stats = ParseStats::default();
    let mut contacts: BTreeMap<i64, Contact> = BTreeMap::new();
    let provenance_table;

    if let Some(table_schema) = table(&schema, &["contacts"]) {
        provenance_table = table_schema.name.clone();
        let sql = format!(
            "SELECT {}, {}, {}, {}, {}, {} FROM {} ORDER BY 1",
            expr(table_schema, &["_id", "id"], "id"),
            expr(
                table_schema,
                &["display_name", "display_name_alt", "name"],
                "name"
            ),
            expr(table_schema, &["times_contacted"], "times_contacted"),
            expr(table_schema, &["last_time_contacted"], "last_contacted"),
            expr(table_schema, &["starred"], "starred"),
            expr(table_schema, &["deleted"], "deleted"),
            q(&table_schema.name)
        );
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            check_cancelled(cancelled)?;
            let Some(id) = integer(row, 0)? else { continue };
            contacts.insert(
                id,
                Contact {
                    name: string(row, 1)?,
                    times_contacted: integer(row, 2)?,
                    last_contacted: integer(row, 3)?,
                    starred: integer(row, 4)?.map(|v| v != 0),
                    deleted: integer(row, 5)?.map(|v| v != 0),
                    ..Contact::default()
                },
            );
        }
        enrich_modern_data(&connection, &schema, cancelled, &mut contacts)?;
    } else if let Some(people) = table(&schema, &["people"]) {
        provenance_table = people.name.clone();
        let sql = format!(
            "SELECT {}, {}, {}, {}, {}, {} FROM {} ORDER BY 1",
            expr(people, &["_id", "id"], "id"),
            expr(people, &["name", "display_name"], "name"),
            expr(people, &["notes"], "notes"),
            expr(people, &["times_contacted"], "times_contacted"),
            expr(people, &["last_time_contacted"], "last_contacted"),
            expr(people, &["starred"], "starred"),
            q(&people.name)
        );
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            check_cancelled(cancelled)?;
            let Some(id) = integer(row, 0)? else { continue };
            let mut contact = Contact {
                name: string(row, 1)?,
                times_contacted: integer(row, 3)?,
                last_contacted: integer(row, 4)?,
                starred: integer(row, 5)?.map(|v| v != 0),
                ..Contact::default()
            };
            if let Some(note) = string(row, 2)? {
                contact.notes.push(truncate(&note, 65_536));
            }
            contacts.insert(id, contact);
        }
        enrich_legacy(&connection, &schema, cancelled, &mut contacts)?;
    } else {
        emit_warning(
            "PARTIAL_SCHEMA",
            "no supported contacts or people table was present",
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    }

    for (id, contact) in contacts {
        check_cancelled(cancelled)?;
        if contact.name.is_none() && contact.phones.is_empty() && contact.emails.is_empty() {
            continue;
        }
        let mut attributes = Map::new();
        insert_string(&mut attributes, "display_name", contact.name);
        insert_array(&mut attributes, "phone_numbers", contact.phones);
        insert_array(&mut attributes, "email_addresses", contact.emails);
        insert_array(&mut attributes, "postal_addresses", contact.addresses);
        insert_array(&mut attributes, "organizations", contact.organizations);
        insert_array(&mut attributes, "job_titles", contact.titles);
        insert_array(&mut attributes, "notes", contact.notes);
        insert_array(&mut attributes, "nicknames", contact.nicknames);
        if let Some(value) = contact.times_contacted {
            attributes.insert("times_contacted".into(), value.into());
        }
        if let Some(value) = contact.starred {
            attributes.insert("starred".into(), Value::Bool(value));
        }
        if let Some(value) = contact.deleted {
            attributes.insert("deleted".into(), Value::Bool(value));
        }
        let timestamp = add_timestamp(&mut attributes, "last_contacted", contact.last_contacted);
        emit_artifact(
            Artifact {
                artifact_type: "communications.contact".into(),
                category: "contact".into(),
                timestamp,
                attributes,
                provenance: provenance(
                    input,
                    Some(&provenance_table),
                    Some(id.into()),
                    version,
                    None,
                ),
                sensitivity: "sensitive".into(),
            },
            "communications.contact",
            input,
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn enrich_modern_data(
    connection: &rusqlite::Connection,
    schema: &Schema,
    cancelled: &AtomicBool,
    contacts: &mut BTreeMap<i64, Contact>,
) -> Result<(), PluginError> {
    let Some(data) = table(schema, &["data"]) else {
        return Ok(());
    };
    let mimetypes = load_mimetypes(connection, schema)?;
    if column(data, &["contact_id", "raw_contact_id"]).is_none() {
        return Ok(());
    }
    let sql = format!(
        "SELECT {}, {}, {}, {}, {}, {}, {} FROM {} ORDER BY rowid",
        expr(data, &["contact_id", "raw_contact_id"], "contact_id"),
        expr(data, &["mimetype_id"], "mimetype_id"),
        expr(data, &["mimetype"], "mimetype"),
        expr(data, &["data1"], "data1"),
        expr(data, &["data2"], "data2"),
        expr(data, &["data3"], "data3"),
        expr(data, &["data4"], "data4"),
        q(&data.name)
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let Some(id) = integer(row, 0)? else { continue };
        let mime_id = integer(row, 1)?;
        let mime_col = string(row, 2)?;
        let mime_owned;
        let mime: &str = if let Some(value) = mime_col {
            mime_owned = value.to_ascii_lowercase();
            &mime_owned
        } else if let Some(value) = mime_id.and_then(|id| mimetypes.get(&id)) {
            value.as_str()
        } else {
            ""
        };
        let d1 = string(row, 3)?;
        let d2 = string(row, 4)?;
        let d3 = string(row, 5)?;
        let d4 = string(row, 6)?;
        let contact = contacts.entry(id).or_default();
        if mime.contains("phone") {
            push(&mut contact.phones, d1, 8_192);
        } else if mime.contains("email") {
            push(&mut contact.emails, d1, 8_192);
        } else if mime.contains("/name") {
            if contact.name.is_none() {
                contact.name = d1.or_else(|| combine_name(d2, d3));
            }
        } else if mime.contains("organization") {
            push(&mut contact.organizations, d1, 16_384);
            push(&mut contact.titles, d4, 16_384);
        } else if mime.contains("postal") {
            push(&mut contact.addresses, d1, 65_536);
        } else if mime.contains("note") {
            push(&mut contact.notes, d1, 65_536);
        } else if mime.contains("nickname") {
            push(&mut contact.nicknames, d1, 16_384);
        }
    }
    Ok(())
}

fn load_mimetypes(
    connection: &rusqlite::Connection,
    schema: &Schema,
) -> Result<BTreeMap<i64, String>, PluginError> {
    let mut result = BTreeMap::new();
    let Some(table_schema) = table(schema, &["mimetypes"]) else {
        return Ok(result);
    };
    let sql = format!(
        "SELECT {}, {} FROM {}",
        expr(table_schema, &["_id", "id"], "id"),
        expr(table_schema, &["mimetype"], "mimetype"),
        q(&table_schema.name)
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        if let (Some(id), Some(value)) = (integer(row, 0)?, string(row, 1)?) {
            result.insert(id, value.to_ascii_lowercase());
        }
    }
    Ok(result)
}

fn enrich_legacy(
    connection: &rusqlite::Connection,
    schema: &Schema,
    cancelled: &AtomicBool,
    contacts: &mut BTreeMap<i64, Contact>,
) -> Result<(), PluginError> {
    if let Some(phones) = table(schema, &["phones"]) {
        let sql = format!(
            "SELECT {}, {} FROM {}",
            expr(phones, &["person", "person_id"], "person"),
            expr(phones, &["number"], "number"),
            q(&phones.name)
        );
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            check_cancelled(cancelled)?;
            if let (Some(id), value) = (integer(row, 0)?, string(row, 1)?) {
                if let Some(contact) = contacts.get_mut(&id) {
                    push(&mut contact.phones, value, 8192);
                }
            }
        }
    }
    if let Some(methods) = table(schema, &["contact_methods"]) {
        let sql = format!(
            "SELECT {}, {}, {} FROM {}",
            expr(methods, &["person", "person_id"], "person"),
            expr(methods, &["kind"], "kind"),
            expr(methods, &["data"], "data"),
            q(&methods.name)
        );
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            check_cancelled(cancelled)?;
            let Some(id) = integer(row, 0)? else { continue };
            let kind = integer(row, 1)?;
            let data = string(row, 2)?;
            if let Some(contact) = contacts.get_mut(&id) {
                if kind == Some(1) {
                    push(&mut contact.emails, data, 8192)
                } else {
                    push(&mut contact.addresses, data, 65536)
                }
            }
        }
    }
    Ok(())
}

fn combine_name(given: Option<String>, family: Option<String>) -> Option<String> {
    let value = format!(
        "{} {}",
        given.unwrap_or_default(),
        family.unwrap_or_default()
    )
    .trim()
    .to_owned();
    (!value.is_empty()).then_some(value)
}
fn push(target: &mut Vec<String>, value: Option<String>, max: usize) {
    if let Some(value) = value {
        let value = truncate(&value, max);
        if !value.is_empty() && !target.contains(&value) {
            target.push(value)
        }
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
            end -= 1
        }
        format!("{}…", &value[..end])
    }
}
