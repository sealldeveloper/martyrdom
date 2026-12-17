use std::{
    collections::HashSet,
    sync::{Arc, atomic::AtomicBool},
};

use rusqlite::Connection;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    decrypt::{ChromiumDecryptConfig, DecryptFailure, DecryptedValue, PreparedDecryptor},
    model::{browser_context, provenance},
    parser::{check_cancelled, emit_artifact, emit_warning, maybe_progress},
    sqlite::{
        Schema, blob_presence_expr, column, expr, has_columns, insert_i64, insert_string, open,
        warn_missing_companions, warn_missing_optional,
    },
    timestamp::{Encoding, add_i64_timestamp},
};

const MAX_ENCRYPTED_SECRET_BYTES: usize = 1024 * 1024 + 64;
const MAX_DECRYPTED_SECRET_BYTES: usize = 1024 * 1024;

pub(crate) fn parse_web_data(
    input: &InputMessage,
    config: ParseConfig,
    decrypt: ChromiumDecryptConfig<'_>,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let (connection, schema, schema_version) = open(input)?;
    let context = browser_context(input);
    let decryptor = PreparedDecryptor::new_with_cancel(input, decrypt, cancelled);
    let mut decryption_warnings = HashSet::new();
    let mut stats = ParseStats::default();
    let mut supported_table = false;

    if has_columns(&schema, "autofill", &["name", "value"]) {
        supported_table = true;
        parse_autofill(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    if schema.contains_key("credit_cards") {
        supported_table = true;
        parse_credit_cards(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            &decryptor,
            &mut decryption_warnings,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    if schema.contains_key("masked_credit_cards") {
        supported_table = true;
        parse_masked_credit_cards(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    if has_columns(&schema, "autofill_profiles", &["guid"]) {
        supported_table = true;
        parse_address_base(
            &connection,
            &schema,
            "autofill_profiles",
            "legacy_address",
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
        for (table, value_column, kind) in [
            ("autofill_profile_names", "first_name", "address_name"),
            ("autofill_profile_emails", "email", "address_email"),
            ("autofill_profile_phones", "number", "address_phone"),
        ] {
            if has_columns(&schema, table, &["guid", value_column]) {
                parse_address_values(
                    &connection,
                    &schema,
                    table,
                    value_column,
                    kind,
                    schema_version,
                    input,
                    &context,
                    config,
                    cancelled,
                    sink,
                    &mut stats,
                )?;
            }
        }
    }
    if has_columns(&schema, "addresses", &["guid"]) {
        supported_table = true;
        parse_address_base(
            &connection,
            &schema,
            "addresses",
            "address",
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    if has_columns(&schema, "address_type_tokens", &["guid", "value"]) {
        supported_table = true;
        parse_address_tokens(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    for table in ["local_ibans", "ibans"] {
        if schema.contains_key(table) {
            supported_table = true;
            parse_local_ibans(
                &connection,
                &schema,
                table,
                schema_version,
                input,
                &context,
                &decryptor,
                &mut decryption_warnings,
                config,
                cancelled,
                sink,
                &mut stats,
            )?;
        }
    }
    for (table, id_column, record_kind, value_field) in [
        ("local_stored_cvc", "guid", "local_cvc", "cvc"),
        ("server_stored_cvc", "instrument_id", "server_cvc", "cvc"),
    ] {
        if schema.contains_key(table) {
            supported_table = true;
            parse_stored_cvc(
                &connection,
                &schema,
                table,
                id_column,
                record_kind,
                value_field,
                schema_version,
                input,
                &context,
                &decryptor,
                &mut decryption_warnings,
                config,
                cancelled,
                sink,
                &mut stats,
            )?;
        }
    }
    if schema.contains_key("token_service") {
        supported_table = true;
        parse_token_service(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            &decryptor,
            &mut decryption_warnings,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    if schema.contains_key("autofill_ai_attributes") {
        supported_table = true;
        parse_autofill_ai_attributes(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            &decryptor,
            &mut decryption_warnings,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    for (table, id_column, record_kind) in [
        (
            "generic_payment_instruments",
            "instrument_id",
            "generic_payment_instrument",
        ),
        (
            "payment_instrument_creation_options",
            "id",
            "payment_instrument_creation_option",
        ),
    ] {
        if schema.contains_key(table) {
            supported_table = true;
            parse_opaque_encrypted_values(
                &connection,
                &schema,
                table,
                id_column,
                record_kind,
                schema_version,
                input,
                &context,
                &decryptor,
                &mut decryption_warnings,
                config,
                cancelled,
                sink,
                &mut stats,
            )?;
        }
    }

    if !supported_table {
        emit_warning(
            "PARTIAL_SCHEMA",
            "Web Data database had no supported autofill, address, or payment metadata tables",
            &mut stats,
            sink,
        )?;
    }
    warn_missing_companions(input, &mut stats, sink)?;
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn parse_autofill(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    warn_missing_optional(
        schema,
        "autofill",
        &["count", "date_created", "date_last_used"],
        stats,
        sink,
    )?;
    let row_id = "a.rowid";
    let sql = format!(
        "SELECT {row_id},a.name,a.value,{},{},{} FROM autofill a ORDER BY {row_id}",
        expr(schema, "autofill", "count", "a"),
        expr(schema, "autofill", "date_created", "a"),
        expr(schema, "autofill", "date_last_used", "a"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let name: Option<String> = row.get(1)?;
        let value: Option<String> = row.get(2)?;
        let raw_created: Option<i64> = row.get(4)?;
        let raw_last_used: Option<i64> = row.get(5)?;
        let (Some(name), Some(value)) = (name, value) else {
            emit_warning(
                "MALFORMED_ROW",
                format!("autofill row {id} had a NULL name or value and was skipped"),
                stats,
                sink,
            )?;
            continue;
        };
        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String("form_value".into()));
        attributes.insert("name".into(), Value::String(name));
        attributes.insert("value".into(), Value::String(value));
        insert_i64(&mut attributes, "count", row.get(3)?);
        let timestamp = add_i64_timestamp(
            &mut attributes,
            "created",
            raw_created,
            "autofill.date_created",
            Encoding::UnixSeconds,
            Some("raw_date_created"),
        );
        let normalized_last_used = add_i64_timestamp(
            &mut attributes,
            "last_used",
            raw_last_used,
            "autofill.date_last_used",
            Encoding::UnixSeconds,
            Some("raw_date_last_used"),
        );
        if let Some(value) = &timestamp {
            attributes.insert("date_created".into(), Value::String(value.clone()));
        }
        if let Some(value) = normalized_last_used {
            attributes.insert("date_last_used".into(), Value::String(value));
        }
        emit_web_data(
            input,
            "autofill",
            id.into(),
            schema_version,
            timestamp,
            attributes,
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium autofill values", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_credit_cards(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    decryptor: &PreparedDecryptor,
    decryption_warnings: &mut HashSet<DecryptFailure>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let fields = [
        "guid",
        "name_on_card",
        "expiration_month",
        "expiration_year",
        "date_modified",
        "origin",
        "use_count",
        "use_date",
        "nickname",
        "billing_address_id",
    ];
    warn_missing_optional(schema, "credit_cards", &fields, stats, sink)?;
    if !column(schema, "credit_cards", "card_number_encrypted")
        && !column(schema, "credit_cards", "card_number")
    {
        warn_missing_optional(
            schema,
            "credit_cards",
            &["card_number_encrypted", "card_number"],
            stats,
            sink,
        )?;
    }
    let row_id = "c.rowid";
    let selected = fields
        .iter()
        .map(|field| expr(schema, "credit_cards", field, "c"))
        .collect::<Vec<_>>()
        .join(",");
    let plaintext_value = bounded_text_expr(
        schema,
        "credit_cards",
        "card_number",
        "c",
        MAX_DECRYPTED_SECRET_BYTES,
    );
    let secret_value = bounded_blob_expr(
        schema,
        "credit_cards",
        "card_number_encrypted",
        "c",
        MAX_ENCRYPTED_SECRET_BYTES,
    );
    let (secret_present, secret_bytes) =
        blob_presence_expr(schema, "credit_cards", "card_number_encrypted", "c");
    let sql = format!(
        "SELECT {row_id},{selected},{plaintext_value},{secret_value},{secret_present},{secret_bytes} FROM credit_cards c ORDER BY {row_id}"
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let raw_modified: Option<i64> = row.get(5)?;
        let raw_use_date: Option<i64> = row.get(8)?;
        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String("local_card".into()));
        attributes.insert(
            "name".into(),
            Value::String("Saved local payment card".into()),
        );
        insert_string(&mut attributes, "guid", row.get(1)?);
        insert_string(&mut attributes, "name_on_card", row.get(2)?);
        insert_i64(&mut attributes, "expiration_month", row.get(3)?);
        insert_i64(&mut attributes, "expiration_year", row.get(4)?);
        let timestamp = add_i64_timestamp(
            &mut attributes,
            "modified",
            raw_modified,
            "credit_cards.date_modified",
            Encoding::WebkitMicroseconds,
            Some("raw_date_modified"),
        );
        insert_string(&mut attributes, "origin", row.get(6)?);
        insert_i64(&mut attributes, "use_count", row.get(7)?);
        let normalized_use = add_i64_timestamp(
            &mut attributes,
            "last_used",
            raw_use_date,
            "credit_cards.use_date",
            Encoding::WebkitMicroseconds,
            Some("raw_use_date"),
        );
        if let Some(value) = &timestamp {
            attributes.insert("date_modified".into(), Value::String(value.clone()));
        }
        if let Some(value) = normalized_use {
            attributes.insert("use_date".into(), Value::String(value));
        }
        insert_string(&mut attributes, "nickname", row.get(9)?);
        insert_string(&mut attributes, "billing_address_id", row.get(10)?);
        let plaintext: Option<String> = row.get(11)?;
        let encrypted: Option<Vec<u8>> = row.get(12)?;
        let present: Option<i64> = row.get(13)?;
        let bytes: Option<i64> = row.get(14)?;
        insert_secret_metadata(&mut attributes, "card_number_encrypted", present, bytes);
        if let Some(plaintext) = plaintext.filter(|value| !value.is_empty()) {
            attributes.insert("card_number".into(), Value::String(plaintext));
            attributes.insert("secret_fields".into(), serde_json::json!(["card_number"]));
            attributes.insert(
                "decryption_state".into(),
                Value::String("stored_plaintext".into()),
            );
        } else if present.is_some_and(|value| value != 0) {
            decrypt_scalar_secret(
                decryptor,
                encrypted,
                bytes,
                "card_number",
                &mut attributes,
                decryption_warnings,
                stats,
                sink,
            )?;
        }
        emit_web_data(
            input,
            "credit_cards",
            id.into(),
            schema_version,
            timestamp,
            attributes,
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium payment metadata", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_masked_credit_cards(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let fields = [
        "name_on_card",
        "network",
        "last_four",
        "exp_month",
        "exp_year",
        "bank_name",
        "nickname",
        "billing_address_id",
    ];
    warn_missing_optional(schema, "masked_credit_cards", &fields, stats, sink)?;
    let row_id = "c.rowid";
    let selected = fields
        .iter()
        .map(|field| expr(schema, "masked_credit_cards", field, "c"))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!("SELECT {row_id},{selected} FROM masked_credit_cards c ORDER BY {row_id}");
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let mut attributes = context.clone();
        attributes.insert(
            "record_kind".into(),
            Value::String("masked_server_card".into()),
        );
        attributes.insert(
            "name".into(),
            Value::String("Masked server payment card".into()),
        );
        insert_string(&mut attributes, "name_on_card", row.get(1)?);
        insert_string(&mut attributes, "network", row.get(2)?);
        insert_string(&mut attributes, "last_four", row.get(3)?);
        insert_i64(&mut attributes, "expiration_month", row.get(4)?);
        insert_i64(&mut attributes, "expiration_year", row.get(5)?);
        insert_string(&mut attributes, "bank_name", row.get(6)?);
        insert_string(&mut attributes, "nickname", row.get(7)?);
        insert_string(&mut attributes, "billing_address_id", row.get(8)?);
        emit_web_data(
            input,
            "masked_credit_cards",
            id.into(),
            schema_version,
            None,
            attributes,
            config,
            stats,
            sink,
        )?;
        maybe_progress(
            stats,
            config,
            "Parsing Chromium masked payment metadata",
            sink,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_address_base(
    connection: &Connection,
    schema: &Schema,
    table: &str,
    record_kind: &str,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let fields = [
        "guid",
        "company_name",
        "street_address",
        "city",
        "state",
        "zipcode",
        "country_code",
        "language_code",
        "label",
        "date_modified",
        "use_count",
        "use_date",
    ];
    warn_missing_optional(schema, table, &fields[1..], stats, sink)?;
    let row_id = "a.rowid";
    let selected = fields
        .iter()
        .map(|field| expr(schema, table, field, "a"))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!("SELECT {row_id},{selected} FROM \"{table}\" a ORDER BY {row_id}");
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let raw_modified: Option<i64> = row.get(10)?;
        let raw_use_date: Option<i64> = row.get(12)?;
        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String(record_kind.into()));
        attributes.insert("name".into(), Value::String(record_kind.replace('_', " ")));
        insert_string(&mut attributes, "guid", row.get(1)?);
        insert_string(&mut attributes, "company_name", row.get(2)?);
        insert_string(&mut attributes, "street_address", row.get(3)?);
        insert_string(&mut attributes, "city", row.get(4)?);
        insert_string(&mut attributes, "state", row.get(5)?);
        insert_string(&mut attributes, "zipcode", row.get(6)?);
        insert_string(&mut attributes, "country_code", row.get(7)?);
        insert_string(&mut attributes, "language_code", row.get(8)?);
        insert_string(&mut attributes, "label", row.get(9)?);
        let timestamp = add_i64_timestamp(
            &mut attributes,
            "modified",
            raw_modified,
            &format!("{table}.date_modified"),
            Encoding::WebkitMicroseconds,
            Some("raw_date_modified"),
        );
        insert_i64(&mut attributes, "use_count", row.get(11)?);
        let normalized_use = add_i64_timestamp(
            &mut attributes,
            "last_used",
            raw_use_date,
            &format!("{table}.use_date"),
            Encoding::WebkitMicroseconds,
            Some("raw_use_date"),
        );
        if let Some(value) = &timestamp {
            attributes.insert("date_modified".into(), Value::String(value.clone()));
        }
        if let Some(value) = normalized_use {
            attributes.insert("use_date".into(), Value::String(value));
        }
        emit_web_data(
            input,
            table,
            id.into(),
            schema_version,
            timestamp,
            attributes,
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium address metadata", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_address_values(
    connection: &Connection,
    schema: &Schema,
    table: &str,
    value_column: &str,
    record_kind: &str,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let row_id = "a.rowid";
    let mut extra_columns = Vec::new();
    if table == "autofill_profile_names" {
        for field in ["middle_name", "last_name"] {
            extra_columns.push(expr(schema, table, field, "a"));
        }
    }
    let extras = if extra_columns.is_empty() {
        String::new()
    } else {
        format!(",{}", extra_columns.join(","))
    };
    let sql = format!(
        "SELECT {row_id},a.guid,a.\"{value_column}\"{extras} FROM \"{table}\" a ORDER BY {row_id}"
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String(record_kind.into()));
        attributes.insert("name".into(), Value::String(record_kind.replace('_', " ")));
        insert_string(&mut attributes, "guid", row.get(1)?);
        insert_string(&mut attributes, "value", row.get(2)?);
        if table == "autofill_profile_names" {
            insert_string(&mut attributes, "middle_name", row.get(3)?);
            insert_string(&mut attributes, "last_name", row.get(4)?);
        }
        emit_web_data(
            input,
            table,
            id.into(),
            schema_version,
            None,
            attributes,
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium address values", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_address_tokens(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let row_id = "a.rowid";
    let sql = format!(
        "SELECT {row_id},a.guid,{},a.value,{},{} FROM address_type_tokens a ORDER BY {row_id}",
        expr(schema, "address_type_tokens", "type", "a"),
        expr(schema, "address_type_tokens", "verification_status", "a"),
        expr(schema, "address_type_tokens", "observations", "a"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String("address_token".into()));
        attributes.insert("name".into(), Value::String("address token".into()));
        insert_string(&mut attributes, "guid", row.get(1)?);
        insert_i64(&mut attributes, "token_type", row.get(2)?);
        insert_string(&mut attributes, "value", row.get(3)?);
        insert_i64(&mut attributes, "verification_status", row.get(4)?);
        insert_string(&mut attributes, "observations", row.get(5)?);
        emit_web_data(
            input,
            "address_type_tokens",
            id.into(),
            schema_version,
            None,
            attributes,
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium address tokens", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_local_ibans(
    connection: &Connection,
    schema: &Schema,
    table: &str,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    decryptor: &PreparedDecryptor,
    decryption_warnings: &mut HashSet<DecryptFailure>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    warn_missing_optional(
        schema,
        table,
        &[
            "guid",
            "use_count",
            "use_date",
            "nickname",
            "value",
            "value_encrypted",
        ],
        stats,
        sink,
    )?;
    let plaintext = if column(schema, table, "value") {
        format!(
            "CASE WHEN length(CAST(i.\"value\" AS BLOB))<={MAX_DECRYPTED_SECRET_BYTES} THEN CAST(i.\"value\" AS TEXT) ELSE NULL END"
        )
    } else {
        "NULL".into()
    };
    let encrypted = bounded_blob_expr(
        schema,
        table,
        "value_encrypted",
        "i",
        MAX_ENCRYPTED_SECRET_BYTES,
    );
    let (present, bytes) = blob_presence_expr(schema, table, "value_encrypted", "i");
    let sql = format!(
        "SELECT i.rowid,{},{},{},{},{plaintext},{encrypted},{present},{bytes} FROM \"{table}\" i ORDER BY i.rowid",
        expr(schema, table, "guid", "i"),
        expr(schema, table, "use_count", "i"),
        expr(schema, table, "use_date", "i"),
        expr(schema, table, "nickname", "i"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let raw_use_date: Option<i64> = row.get(3)?;
        let plaintext: Option<String> = row.get(5)?;
        let encrypted: Option<Vec<u8>> = row.get(6)?;
        let present: Option<i64> = row.get(7)?;
        let bytes: Option<i64> = row.get(8)?;
        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String("local_iban".into()));
        attributes.insert("name".into(), Value::String("Saved local IBAN".into()));
        insert_string(&mut attributes, "guid", row.get(1)?);
        insert_i64(&mut attributes, "use_count", row.get(2)?);
        let timestamp = add_i64_timestamp(
            &mut attributes,
            "last_used",
            raw_use_date,
            &format!("{table}.use_date"),
            Encoding::WebkitMicroseconds,
            Some("raw_use_date"),
        );
        insert_string(&mut attributes, "nickname", row.get(4)?);
        if let Some(plaintext) = plaintext {
            attributes.insert("iban".into(), Value::String(plaintext));
            attributes.insert("secret_fields".into(), serde_json::json!(["iban"]));
            attributes.insert("plaintext_value_present".into(), Value::Bool(true));
        }
        insert_secret_metadata(&mut attributes, "value_encrypted", present, bytes);
        if !attributes.contains_key("iban") && present.is_some_and(|value| value != 0) {
            decrypt_scalar_secret(
                decryptor,
                encrypted,
                bytes,
                "iban",
                &mut attributes,
                decryption_warnings,
                stats,
                sink,
            )?;
        }
        emit_web_data(
            input,
            table,
            id.into(),
            schema_version,
            timestamp,
            attributes,
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium IBAN data", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_stored_cvc(
    connection: &Connection,
    schema: &Schema,
    table: &str,
    id_column: &str,
    record_kind: &str,
    value_field: &str,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    decryptor: &PreparedDecryptor,
    decryption_warnings: &mut HashSet<DecryptFailure>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    if !column(schema, table, "value_encrypted") {
        emit_warning(
            "PARTIAL_SCHEMA",
            format!("{table} omitted value_encrypted"),
            stats,
            sink,
        )?;
        return Ok(());
    }
    warn_missing_optional(
        schema,
        table,
        &[id_column, "last_updated_timestamp"],
        stats,
        sink,
    )?;
    let encrypted = bounded_blob_expr(
        schema,
        table,
        "value_encrypted",
        "c",
        MAX_ENCRYPTED_SECRET_BYTES,
    );
    let (present, bytes) = blob_presence_expr(schema, table, "value_encrypted", "c");
    let sql = format!(
        "SELECT c.rowid,CAST({} AS TEXT),{},{encrypted},{present},{bytes} FROM \"{table}\" c ORDER BY c.rowid",
        expr(schema, table, id_column, "c"),
        expr(schema, table, "last_updated_timestamp", "c"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let raw_updated: Option<i64> = row.get(2)?;
        let encrypted: Option<Vec<u8>> = row.get(3)?;
        let present: Option<i64> = row.get(4)?;
        let bytes: Option<i64> = row.get(5)?;
        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String(record_kind.into()));
        attributes.insert("name".into(), Value::String(record_kind.replace('_', " ")));
        insert_string(&mut attributes, id_column, row.get(1)?);
        let timestamp = add_i64_timestamp(
            &mut attributes,
            "updated",
            raw_updated,
            &format!("{table}.last_updated_timestamp"),
            Encoding::UnixSeconds,
            Some("raw_last_updated_timestamp"),
        );
        insert_secret_metadata(&mut attributes, "value_encrypted", present, bytes);
        if present.is_some_and(|value| value != 0) {
            decrypt_scalar_secret(
                decryptor,
                encrypted,
                bytes,
                value_field,
                &mut attributes,
                decryption_warnings,
                stats,
                sink,
            )?;
        }
        emit_web_data(
            input,
            table,
            id.into(),
            schema_version,
            timestamp,
            attributes,
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium stored CVC data", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_token_service(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    decryptor: &PreparedDecryptor,
    decryption_warnings: &mut HashSet<DecryptFailure>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    if !column(schema, "token_service", "service") {
        emit_warning(
            "PARTIAL_SCHEMA",
            "token_service omitted service",
            stats,
            sink,
        )?;
        return Ok(());
    }
    let encrypted = bounded_blob_expr(
        schema,
        "token_service",
        "encrypted_token",
        "t",
        MAX_ENCRYPTED_SECRET_BYTES,
    );
    let (present, bytes) = blob_presence_expr(schema, "token_service", "encrypted_token", "t");
    let (binding_present, binding_bytes) =
        blob_presence_expr(schema, "token_service", "binding_key", "t");
    let sql = format!(
        "SELECT t.rowid,t.service,{encrypted},{present},{bytes},{binding_present},{binding_bytes} FROM token_service t ORDER BY t.rowid"
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let encrypted: Option<Vec<u8>> = row.get(2)?;
        let present: Option<i64> = row.get(3)?;
        let bytes: Option<i64> = row.get(4)?;
        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String("token_service".into()));
        attributes.insert(
            "name".into(),
            Value::String("Token service credential".into()),
        );
        insert_string(&mut attributes, "service", row.get(1)?);
        insert_secret_metadata(&mut attributes, "encrypted_token", present, bytes);
        insert_secret_metadata(&mut attributes, "binding_key", row.get(5)?, row.get(6)?);
        attributes.insert(
            "binding_key_decryption_attempted".into(),
            Value::Bool(false),
        );
        if present.is_some_and(|value| value != 0) {
            decrypt_scalar_secret(
                decryptor,
                encrypted,
                bytes,
                "token",
                &mut attributes,
                decryption_warnings,
                stats,
                sink,
            )?;
        }
        emit_web_data(
            input,
            "token_service",
            id.into(),
            schema_version,
            None,
            attributes,
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium token service data", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_autofill_ai_attributes(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    decryptor: &PreparedDecryptor,
    decryption_warnings: &mut HashSet<DecryptFailure>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    if !column(schema, "autofill_ai_attributes", "value_encrypted") {
        emit_warning(
            "PARTIAL_SCHEMA",
            "autofill_ai_attributes omitted value_encrypted",
            stats,
            sink,
        )?;
        return Ok(());
    }
    let encrypted = bounded_blob_expr(
        schema,
        "autofill_ai_attributes",
        "value_encrypted",
        "a",
        MAX_ENCRYPTED_SECRET_BYTES,
    );
    let (present, bytes) =
        blob_presence_expr(schema, "autofill_ai_attributes", "value_encrypted", "a");
    let sql = format!(
        "SELECT a.rowid,{},{},{},{},{encrypted},{present},{bytes} FROM autofill_ai_attributes a ORDER BY a.rowid",
        expr(schema, "autofill_ai_attributes", "entity_guid", "a"),
        expr(schema, "autofill_ai_attributes", "attribute_type", "a"),
        expr(schema, "autofill_ai_attributes", "field_type", "a"),
        expr(schema, "autofill_ai_attributes", "verification_status", "a"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let encrypted: Option<Vec<u8>> = row.get(5)?;
        let present: Option<i64> = row.get(6)?;
        let bytes: Option<i64> = row.get(7)?;
        let mut attributes = context.clone();
        attributes.insert(
            "record_kind".into(),
            Value::String("autofill_ai_attribute".into()),
        );
        attributes.insert("name".into(), Value::String("Autofill AI attribute".into()));
        insert_string(&mut attributes, "entity_guid", row.get(1)?);
        insert_string(&mut attributes, "attribute_type", row.get(2)?);
        insert_i64(&mut attributes, "field_type", row.get(3)?);
        insert_i64(&mut attributes, "verification_status", row.get(4)?);
        insert_secret_metadata(&mut attributes, "value_encrypted", present, bytes);
        if present.is_some_and(|value| value != 0) {
            decrypt_scalar_secret(
                decryptor,
                encrypted,
                bytes,
                "ai_value",
                &mut attributes,
                decryption_warnings,
                stats,
                sink,
            )?;
        }
        emit_web_data(
            input,
            "autofill_ai_attributes",
            id.into(),
            schema_version,
            None,
            attributes,
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium Autofill AI data", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_opaque_encrypted_values(
    connection: &Connection,
    schema: &Schema,
    table: &str,
    id_column: &str,
    record_kind: &str,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    decryptor: &PreparedDecryptor,
    decryption_warnings: &mut HashSet<DecryptFailure>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    if !column(schema, table, "serialized_value_encrypted") {
        emit_warning(
            "PARTIAL_SCHEMA",
            format!("{table} omitted serialized_value_encrypted"),
            stats,
            sink,
        )?;
        return Ok(());
    }
    let encrypted = bounded_blob_expr(
        schema,
        table,
        "serialized_value_encrypted",
        "p",
        MAX_ENCRYPTED_SECRET_BYTES,
    );
    let (present, bytes) = blob_presence_expr(schema, table, "serialized_value_encrypted", "p");
    let sql = format!(
        "SELECT p.rowid,CAST({} AS TEXT),{encrypted},{present},{bytes} FROM \"{table}\" p ORDER BY p.rowid",
        expr(schema, table, id_column, "p"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let encrypted: Option<Vec<u8>> = row.get(2)?;
        let present: Option<i64> = row.get(3)?;
        let bytes: Option<i64> = row.get(4)?;
        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String(record_kind.into()));
        attributes.insert("name".into(), Value::String(record_kind.replace('_', " ")));
        insert_string(&mut attributes, id_column, row.get(1)?);
        insert_secret_metadata(
            &mut attributes,
            "serialized_value_encrypted",
            present,
            bytes,
        );
        if present.is_some_and(|value| value != 0) {
            decrypt_opaque_secret(
                decryptor,
                encrypted,
                bytes,
                &mut attributes,
                decryption_warnings,
                stats,
                sink,
            )?;
        }
        emit_web_data(
            input,
            table,
            id.into(),
            schema_version,
            None,
            attributes,
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium opaque payment data", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn decrypt_scalar_secret(
    decryptor: &PreparedDecryptor,
    encrypted: Option<Vec<u8>>,
    encrypted_bytes: Option<i64>,
    output_field: &str,
    attributes: &mut Map<String, Value>,
    warned: &mut HashSet<DecryptFailure>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<bool, PluginError> {
    let Some(encrypted) = encrypted else {
        record_oversize(encrypted_bytes, attributes);
        return Ok(false);
    };
    match decryptor.decrypt(&encrypted) {
        Ok(value) => Ok(insert_decrypted_scalar(attributes, value, output_field)),
        Err(failure) => {
            record_decryption_failure(failure, attributes, warned, stats, sink)?;
            Ok(false)
        }
    }
}

fn insert_decrypted_scalar(
    attributes: &mut Map<String, Value>,
    decrypted: DecryptedValue,
    output_field: &str,
) -> bool {
    attributes.insert(
        "decryption_method".into(),
        Value::String(decrypted.method.into()),
    );
    attributes.insert(
        "decryption_authenticated".into(),
        Value::Bool(decrypted.authenticated),
    );
    if decrypted.plaintext.len() > MAX_DECRYPTED_SECRET_BYTES {
        attributes.insert(
            "decryption_state".into(),
            Value::String("decrypted_value_omitted".into()),
        );
        attributes.insert("decrypted_value_omitted".into(), Value::Bool(true));
        attributes.insert(
            "decrypted_value_omission_reason".into(),
            Value::String("exceeds_safe_limit".into()),
        );
        return false;
    }
    match std::str::from_utf8(&decrypted.plaintext) {
        Ok(value) => {
            attributes.insert("decryption_state".into(), Value::String("decrypted".into()));
            attributes.insert("secret_value_decrypted".into(), Value::Bool(true));
            attributes.insert(output_field.into(), Value::String(value.to_owned()));
            attributes.insert("secret_fields".into(), serde_json::json!([output_field]));
            true
        }
        Err(_) => {
            attributes.insert(
                "decryption_state".into(),
                Value::String("decrypted_value_omitted".into()),
            );
            attributes.insert("decrypted_value_omitted".into(), Value::Bool(true));
            attributes.insert(
                "decrypted_value_omission_reason".into(),
                Value::String("invalid_utf8".into()),
            );
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn decrypt_opaque_secret(
    decryptor: &PreparedDecryptor,
    encrypted: Option<Vec<u8>>,
    encrypted_bytes: Option<i64>,
    attributes: &mut Map<String, Value>,
    warned: &mut HashSet<DecryptFailure>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let Some(encrypted) = encrypted else {
        record_oversize(encrypted_bytes, attributes);
        return Ok(());
    };
    match decryptor.decrypt(&encrypted) {
        Ok(decrypted) => {
            attributes.insert(
                "decryption_method".into(),
                Value::String(decrypted.method.into()),
            );
            attributes.insert(
                "decryption_authenticated".into(),
                Value::Bool(decrypted.authenticated),
            );
            if decrypted.plaintext.len() > MAX_DECRYPTED_SECRET_BYTES {
                attributes.insert(
                    "decryption_state".into(),
                    Value::String("decrypted_value_omitted".into()),
                );
                attributes.insert("decrypted_value_omitted".into(), Value::Bool(true));
                attributes.insert(
                    "decrypted_value_omission_reason".into(),
                    Value::String("exceeds_safe_limit".into()),
                );
            } else {
                attributes.insert(
                    "decryption_state".into(),
                    Value::String("decrypted_metadata_only".into()),
                );
                attributes.insert(
                    "decrypted_value_bytes".into(),
                    Value::from(decrypted.plaintext.len() as u64),
                );
                attributes.insert(
                    "decrypted_value_sha256".into(),
                    Value::String(hex_digest(&Sha256::digest(&decrypted.plaintext))),
                );
                attributes.insert(
                    "decrypted_value_encoding".into(),
                    Value::String("opaque_binary".into()),
                );
            }
        }
        Err(failure) => {
            record_decryption_failure(failure, attributes, warned, stats, sink)?;
        }
    }
    Ok(())
}

fn record_oversize(encrypted_bytes: Option<i64>, attributes: &mut Map<String, Value>) {
    if encrypted_bytes.is_some_and(|bytes| bytes > MAX_ENCRYPTED_SECRET_BYTES as i64) {
        attributes.insert(
            "decryption_state".into(),
            Value::String("encrypted_value_exceeds_safe_limit".into()),
        );
        attributes.insert(
            "decryption_limit_bytes".into(),
            Value::from(MAX_ENCRYPTED_SECRET_BYTES as u64),
        );
    }
}

fn record_decryption_failure(
    failure: DecryptFailure,
    attributes: &mut Map<String, Value>,
    warned: &mut HashSet<DecryptFailure>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    attributes.insert(
        "decryption_state".into(),
        Value::String(failure.state().into()),
    );
    if warned.insert(failure)
        && let Some((code, message)) = failure.warning()
    {
        emit_warning(code, message, stats, sink)?;
    }
    Ok(())
}

fn bounded_text_expr(
    schema: &Schema,
    table: &str,
    column_name: &str,
    alias: &str,
    limit: usize,
) -> String {
    if column(schema, table, column_name) {
        format!(
            "CASE WHEN length(CAST({alias}.\"{column_name}\" AS BLOB))<={limit} THEN CAST({alias}.\"{column_name}\" AS TEXT) ELSE NULL END"
        )
    } else {
        "NULL".into()
    }
}

fn bounded_blob_expr(
    schema: &Schema,
    table: &str,
    column_name: &str,
    alias: &str,
    limit: usize,
) -> String {
    if column(schema, table, column_name) {
        format!(
            "CASE WHEN length({alias}.\"{column_name}\")<={limit} THEN CAST({alias}.\"{column_name}\" AS BLOB) ELSE NULL END"
        )
    } else {
        "NULL".into()
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[allow(clippy::too_many_arguments)]
fn emit_web_data(
    input: &InputMessage,
    table: &str,
    rowid: Value,
    schema_version: Option<i64>,
    timestamp: Option<String>,
    attributes: Map<String, Value>,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let sensitivity = if attributes
        .get("secret_value_decrypted")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        "highly_sensitive"
    } else {
        "private"
    };
    emit_artifact(
        Artifact {
            artifact_type: "web.autofill".into(),
            category: "data".into(),
            timestamp,
            attributes,
            provenance: provenance(input, Some(table), Some(rowid), schema_version, None),
            sensitivity: sensitivity.into(),
        },
        table,
        config,
        stats,
        sink,
    )
}

fn insert_secret_metadata(
    attributes: &mut Map<String, Value>,
    prefix: &str,
    present: Option<i64>,
    bytes: Option<i64>,
) {
    if let Some(present) = present {
        attributes.insert(format!("{prefix}_present"), Value::Bool(present != 0));
    }
    insert_i64(attributes, &format!("{prefix}_bytes"), bytes);
}
