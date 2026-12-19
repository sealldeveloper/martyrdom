use std::{collections::BTreeMap, sync::atomic::AtomicBool};

use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    parser::{check_cancelled, emit_artifact, emit_warning},
    provenance,
    sqlite::{Schema, column, expr, integer, open, q, string, table},
    time::add_timestamp,
};

pub fn parse_accounts(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let (connection, schema, version) = open(input)?;
    let mut stats = ParseStats::default();
    let Some(accounts) = table(&schema, &["accounts"]) else {
        emit_warning(
            "PARTIAL_SCHEMA",
            "accounts table was not present",
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    };
    let Some(name_column) = column(accounts, &["name", "account_name"]) else {
        emit_warning(
            "PARTIAL_SCHEMA",
            "accounts table omitted account name",
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    };
    let authtokens = load_authtokens(&connection, &schema, cancelled)?;
    let extras = load_extras(&connection, &schema, cancelled)?;
    let timestamp_column = column(
        accounts,
        &[
            "last_password_entry_time_millis_epoch",
            "last_authenticated_time",
        ],
    );
    let timestamp_expr = timestamp_column
        .map(q)
        .unwrap_or_else(|| "NULL AS \"account_time\"".into());
    let timestamp_field = if timestamp_column
        .is_some_and(|name| name.eq_ignore_ascii_case("last_password_entry_time_millis_epoch"))
    {
        "last_password_entry_time"
    } else {
        "last_authenticated_time"
    };
    let sql = format!(
        "SELECT rowid, {}, {}, {}, {}, {}, {}, {} FROM {} ORDER BY rowid",
        expr(accounts, &["_id", "id"], "id"),
        q(name_column),
        expr(accounts, &["type", "account_type"], "type"),
        expr(accounts, &["password"], "password"),
        expr(accounts, &["previous_name"], "previous_name"),
        timestamp_expr,
        expr(accounts, &["authenticator_id"], "authenticator_id"),
        q(&accounts.name)
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let rowid = integer(row, 0)?;
        let account_id = integer(row, 1)?.or(rowid);
        let Some(name) = string(row, 2)? else {
            continue;
        };
        let account_type = string(row, 3)?;
        let password = string(row, 4)?;
        let previous_name = string(row, 5)?;
        let last_auth = integer(row, 6)?;
        let authenticator_id = integer(row, 7)?;
        let mut attributes = Map::new();
        attributes.insert("account_name".into(), Value::String(name));
        if let Some(value) = account_type {
            attributes.insert("account_type".into(), Value::String(value));
        }
        if let Some(value) = password {
            attributes.insert("password".into(), Value::String(truncate(&value, 65_536)));
        }
        if let Some(value) = previous_name {
            attributes.insert("previous_name".into(), Value::String(value));
        }
        if let Some(value) = authenticator_id {
            attributes.insert("authenticator_id".into(), value.into());
        }
        if let Some(id) = account_id {
            if let Some(tokens) = authtokens.get(&id) {
                if !tokens.is_empty() {
                    attributes.insert("authtokens".into(), Value::Array(tokens.clone()));
                }
            }
            if let Some(extra_map) = extras.get(&id) {
                if !extra_map.is_empty() {
                    attributes.insert("extras".into(), Value::Object(extra_map.clone()));
                }
            }
        }
        attributes.insert("credential_material_redacted".into(), Value::Bool(false));
        let timestamp = add_timestamp(&mut attributes, timestamp_field, last_auth);
        emit_artifact(
            Artifact {
                artifact_type: "mobile.account".into(),
                category: "account".into(),
                timestamp,
                attributes,
                provenance: provenance(
                    input,
                    Some(&accounts.name),
                    rowid.map(Value::from),
                    version,
                    None,
                ),
                sensitivity: "sensitive".into(),
            },
            "mobile.account",
            input,
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn load_authtokens(
    connection: &rusqlite::Connection,
    schema: &Schema,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<i64, Vec<Value>>, PluginError> {
    let mut result = BTreeMap::new();
    let Some(tokens) = table(schema, &["authtokens"]) else {
        return Ok(result);
    };
    if column(tokens, &["accounts_id", "account_id"]).is_none()
        || column(tokens, &["authtoken", "token"]).is_none()
    {
        return Ok(result);
    }
    let sql = format!(
        "SELECT {}, {}, {} FROM {} ORDER BY rowid",
        expr(tokens, &["accounts_id", "account_id"], "accounts_id"),
        expr(tokens, &["type", "token_type"], "type"),
        expr(tokens, &["authtoken", "token"], "authtoken"),
        q(&tokens.name)
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let Some(account_id) = integer(row, 0)? else {
            continue;
        };
        let mut entry = Map::new();
        if let Some(token_type) = string(row, 1)? {
            entry.insert("type".into(), Value::String(truncate(&token_type, 8_192)));
        }
        if let Some(authtoken) = string(row, 2)? {
            entry.insert(
                "authtoken".into(),
                Value::String(truncate(&authtoken, 65_536)),
            );
        }
        if !entry.is_empty() {
            result
                .entry(account_id)
                .or_insert_with(Vec::new)
                .push(Value::Object(entry));
        }
    }
    Ok(result)
}

fn load_extras(
    connection: &rusqlite::Connection,
    schema: &Schema,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<i64, Map<String, Value>>, PluginError> {
    let mut result = BTreeMap::new();
    let Some(extras) = table(schema, &["extras"]) else {
        return Ok(result);
    };
    if column(extras, &["accounts_id", "account_id"]).is_none()
        || column(extras, &["key"]).is_none()
    {
        return Ok(result);
    }
    let sql = format!(
        "SELECT {}, {}, {} FROM {} ORDER BY rowid",
        expr(extras, &["accounts_id", "account_id"], "accounts_id"),
        expr(extras, &["key"], "key"),
        expr(extras, &["value"], "value"),
        q(&extras.name)
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let (Some(account_id), Some(key)) = (integer(row, 0)?, string(row, 1)?) else {
            continue;
        };
        let value = string(row, 2)?
            .map(|text| Value::String(truncate(&text, 65_536)))
            .unwrap_or(Value::Null);
        result
            .entry(account_id)
            .or_insert_with(Map::new)
            .insert(truncate(&key, 8_192), value);
    }
    Ok(result)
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
