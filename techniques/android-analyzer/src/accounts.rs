use std::sync::atomic::AtomicBool;

use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    parser::{check_cancelled, emit_artifact, emit_warning},
    provenance,
    sqlite::{column, expr, integer, open, q, string, table},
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
        "SELECT rowid, {}, {}, {}, {}, {} FROM {} ORDER BY rowid",
        q(name_column),
        expr(accounts, &["type", "account_type"], "type"),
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
        let Some(name) = string(row, 1)? else {
            continue;
        };
        let account_type = string(row, 2)?;
        let previous_name = string(row, 3)?;
        let last_auth = integer(row, 4)?;
        let authenticator_id = integer(row, 5)?;
        let mut attributes = Map::new();
        attributes.insert("account_name".into(), Value::String(name));
        if let Some(value) = account_type {
            attributes.insert("account_type".into(), Value::String(value));
        }
        if let Some(value) = previous_name {
            attributes.insert("previous_name".into(), Value::String(value));
        }
        if let Some(value) = authenticator_id {
            attributes.insert("authenticator_id".into(), value.into());
        }
        attributes.insert("credential_material_redacted".into(), Value::Bool(true));
        attributes.insert(
            "excluded_secret_tables".into(),
            serde_json::json!(["authtokens", "extras.password", "accounts.password"]),
        );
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
