use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::atomic::AtomicBool,
};

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, types::Value as SqlValue};
use serde_json::{Map, Value, json};

use crate::{
    Artifact, ParseLimits, ParseResult, Provenance, check_cancel, insert_option, output_full,
    timestamp::{add_sqlite_safari_timestamp, add_sqlite_unix_timestamp},
    validate_input, warning,
};

const MAX_TABLES: usize = 128;
const MAX_COLUMNS: usize = 256;
const MAX_TEXT_BYTES: usize = (isize::MAX - 1) as usize;

pub(crate) fn parse_session_database(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let connection = open_sqlite(path, limits, cancelled)?;
    let schema_version = schema_version(&connection);
    let basename = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    match basename.to_ascii_lowercase().as_str() {
        "browserstate.db" => {
            parse_browser_state(&connection, schema_version, limits, cancelled, progress)
        }
        "safaritabs.db" => {
            parse_safari_tabs(&connection, schema_version, limits, cancelled, progress)
        }
        "cloudtabs.db" => {
            parse_cloud_tabs(&connection, schema_version, limits, cancelled, progress)
        }
        _ => Ok(ParseResult {
            artifacts: Vec::new(),
            warnings: vec![warning(
                "UNSUPPORTED_SESSION_DATABASE",
                &format!("no explicit Safari session mapping exists for {basename}"),
            )],
        }),
    }
}

fn parse_browser_state(
    connection: &Connection,
    schema_version: i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let tables = user_tables(connection)?;
    let mut result = ParseResult::default();
    let Some(table) = find_table(&tables, "tabs") else {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "BrowserState.db did not contain the explicitly supported tabs table",
        ));
        warn_unknown_url_tables(connection, &tables, &[], &mut result)?;
        return Ok(result);
    };
    let columns = column_info(connection, table)?;
    let Some(url) = find_column_exact(&columns, "url") else {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "BrowserState.db tabs table lacked the required url column",
        ));
        warn_unknown_url_tables(connection, &tables, &[table], &mut result)?;
        return Ok(result);
    };
    let fields = explicit_columns(
        &columns,
        &[
            "title",
            "user_visible_url",
            "last_viewed_time",
            "opened_from_link",
            "private_browsing",
            "uuid",
            "order_index",
            "browser_window_uuid",
            "browser_window_id",
        ],
    );
    progress(0, None, "Parsing Safari BrowserState tabs");
    parse_explicit_session_table(
        connection,
        table,
        &url,
        &fields,
        None,
        "last_viewed_time",
        schema_version,
        limits,
        cancelled,
        &mut progress,
        &mut result,
    )?;
    warn_unknown_url_tables(connection, &tables, &[table], &mut result)?;
    Ok(result)
}

fn parse_safari_tabs(
    connection: &Connection,
    schema_version: i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let tables = user_tables(connection)?;
    let mut result = ParseResult::default();
    let Some(table) = find_table(&tables, "bookmarks") else {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "SafariTabs.db did not contain the explicitly supported bookmarks table",
        ));
        warn_unknown_url_tables(connection, &tables, &[], &mut result)?;
        return Ok(result);
    };
    let columns = column_info(connection, table)?;
    let Some(url) = find_column_exact(&columns, "url") else {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "SafariTabs.db bookmarks table lacked the required url column",
        ));
        warn_unknown_url_tables(connection, &tables, &[table], &mut result)?;
        return Ok(result);
    };
    let fields = explicit_columns(
        &columns,
        &[
            "id",
            "parent",
            "title",
            "order_index",
            "external_uuid",
            "deleted",
            "last_modified",
            "date_closed",
            "type",
            "subtype",
        ],
    );
    let filter = find_column_exact(&columns, "deleted")
        .map(|deleted| format!("COALESCE({},0)=0", quote_identifier(&deleted)));
    progress(0, None, "Parsing SafariTabs bookmarks");
    parse_explicit_session_table(
        connection,
        table,
        &url,
        &fields,
        filter.as_deref(),
        "last_modified",
        schema_version,
        limits,
        cancelled,
        &mut progress,
        &mut result,
    )?;
    warn_unknown_url_tables(connection, &tables, &[table], &mut result)?;
    Ok(result)
}

fn parse_cloud_tabs(
    connection: &Connection,
    schema_version: i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let tables = user_tables(connection)?;
    let mut result = ParseResult::default();
    let Some(table) = find_table(&tables, "cloud_tabs") else {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "CloudTabs.db did not contain the explicitly supported cloud_tabs table",
        ));
        warn_unknown_url_tables(connection, &tables, &[], &mut result)?;
        return Ok(result);
    };
    let columns = column_info(connection, table)?;
    let Some(url) = find_column_exact(&columns, "url") else {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "CloudTabs.db cloud_tabs table lacked the required url column",
        ));
        warn_unknown_url_tables(connection, &tables, &[table], &mut result)?;
        return Ok(result);
    };
    let fields = explicit_columns(
        &columns,
        &[
            "tab_uuid",
            "device_uuid",
            "title",
            "is_showing_reader",
            "is_pinned",
            "last_viewed_time",
            "scene_id",
        ],
    );
    progress(0, None, "Parsing Safari iCloud tabs");
    parse_explicit_session_table(
        connection,
        table,
        &url,
        &fields,
        None,
        "last_viewed_time",
        schema_version,
        limits,
        cancelled,
        &mut progress,
        &mut result,
    )?;
    warn_unknown_url_tables(connection, &tables, &[table], &mut result)?;
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn parse_explicit_session_table(
    connection: &Connection,
    table: &str,
    url_column: &str,
    fields: &[String],
    additional_filter: Option<&str>,
    preferred_time: &str,
    schema_version: i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    progress: &mut impl FnMut(u64, Option<u64>, &str),
    result: &mut ParseResult,
) -> Result<()> {
    let columns = column_info(connection, table)?;
    let Some(identity) = identity_spec(connection, table, &columns)? else {
        result.warnings.push(warning(
            "UNPROVENANCED_TABLE",
            &format!("Safari session table {table} has neither an accessible SQLite rowid nor a usable declared primary key; rows were not emitted"),
        ));
        return Ok(());
    };
    let identity_select = identity.select_expressions(None);
    let mut select = identity_select.clone();
    select.push(quote_identifier(url_column));
    select.extend(fields.iter().map(|column| quote_identifier(column)));
    let mut where_parts = vec![format!(
        "{} IS NOT NULL AND trim({})<>''",
        quote_identifier(url_column),
        quote_identifier(url_column)
    )];
    if let Some(filter) = additional_filter {
        where_parts.push(filter.to_owned());
    }
    let sql = format!(
        "SELECT {} FROM {} WHERE {}",
        select.join(","),
        quote_identifier(table),
        where_parts.join(" AND ")
    );
    let provenance_columns: Vec<String> = identity
        .provenance_columns()
        .into_iter()
        .chain(std::iter::once(url_column.to_owned()))
        .chain(fields.iter().cloned())
        .collect();
    let mut statement = connection
        .prepare(&sql)
        .with_context(|| format!("prepare explicit Safari session mapping for {table}"))?;
    let mut rows = statement.query([])?;
    let mut scanned = 0_usize;
    let scan_limit = row_scan_limit(limits);
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(result, limits) {
            break;
        }
        scanned += 1;
        if scanned > scan_limit {
            result.warnings.push(warning(
                "ROW_SCAN_LIMIT",
                &format!("Safari session table {table} exceeded the bounded row scan limit"),
            ));
            break;
        }
        let Some(identity_value) = identity.read(row, 0)? else {
            push_identity_warning_once(result, table);
            continue;
        };
        let base = identity_select.len();
        let url: SqlValue = row.get(base)?;
        let Some(url) = sql_text(&url).filter(|value| !value.is_empty()) else {
            continue;
        };
        let field_values = (0..fields.len())
            .map(|index| row.get::<_, SqlValue>(base + 1 + index))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut attributes = Map::new();
        attributes.insert("url".into(), Value::String(url));
        attributes.insert("source_table".into(), Value::String(table.to_owned()));
        if let Some(primary_key) = identity_value.primary_key.clone() {
            attributes.insert("primary_key".into(), primary_key);
        }
        for (column, value) in fields.iter().zip(&field_values) {
            if let Some(value) = sql_scalar_json(value) {
                attributes.insert(normalized_attribute_name(column), value);
            }
        }
        let mut timestamp = None;
        for (column, value) in fields.iter().zip(&field_values) {
            if !is_time_column(column) {
                continue;
            }
            let normalized = add_sqlite_safari_timestamp(
                &mut attributes,
                &timestamp_role(column),
                Some(value),
                &format!("{table}.{column}"),
                column
                    .eq_ignore_ascii_case(preferred_time)
                    .then_some("raw_session_time"),
            );
            if column.eq_ignore_ascii_case(preferred_time) {
                timestamp = normalized;
            }
        }
        result.artifacts.push(Artifact {
            artifact_type: "web.session".into(),
            category: "data".into(),
            timestamp,
            attributes,
            provenance: Provenance {
                table: table.to_owned(),
                rowid: identity_value.provenance,
                schema_version,
                columns: provenance_columns.clone(),
            },
            sensitivity: "private".into(),
        });
        if result.artifacts.len().is_multiple_of(500) {
            progress(
                result.artifacts.len() as u64,
                None,
                "Parsing Safari session database",
            );
        }
    }
    Ok(())
}

fn warn_unknown_url_tables(
    connection: &Connection,
    tables: &[String],
    supported: &[&String],
    result: &mut ParseResult,
) -> Result<()> {
    for table in tables {
        if supported
            .iter()
            .any(|known| known.eq_ignore_ascii_case(table))
        {
            continue;
        }
        let columns = column_info(connection, table)?;
        if columns.iter().any(|column| {
            !column.declared_type.to_ascii_uppercase().contains("BLOB")
                && is_url_column(&column.name)
        }) {
            result.warnings.push(warning(
                "UNSUPPORTED_SESSION_TABLE",
                &format!("URL-bearing table {table} is not part of the explicit schema mapping for this Safari session database and was not parsed"),
            ));
        }
    }
    Ok(())
}

pub(crate) fn parse_favicon_database(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let connection = open_sqlite(path, limits, cancelled)?;
    let schema_version = schema_version(&connection);
    let tables = user_tables(&connection)?;
    progress(
        0,
        Some(tables.len() as u64),
        "Discovering Safari favicon schema",
    );
    if let Some(result) = parse_legacy_webpage_icons(
        &connection,
        &tables,
        schema_version,
        limits,
        cancelled,
        &mut progress,
    )? {
        return Ok(result);
    }
    parse_generic_favicon_tables(
        &connection,
        &tables,
        schema_version,
        limits,
        cancelled,
        &mut progress,
    )
}

fn parse_generic_favicon_tables(
    connection: &Connection,
    tables: &[String],
    schema_version: i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    progress: &mut impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let mut result = ParseResult::default();
    let mut candidate_tables = 0_u64;
    for (table_index, table) in tables.iter().enumerate() {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let columns = column_info(connection, table)?;
        let url_columns = find_columns(&columns, is_url_column);
        if url_columns.is_empty() {
            continue;
        }
        candidate_tables += 1;
        let Some(identity) = identity_spec(connection, table, &columns)? else {
            result.warnings.push(warning(
                "UNPROVENANCED_TABLE",
                &format!("Safari favicon table {table} has neither an accessible SQLite rowid nor a usable declared primary key; rows were not emitted"),
            ));
            continue;
        };
        let time_columns = find_columns(&columns, is_time_column);
        let id_columns = find_columns(&columns, is_identifier_column);
        let dimension_columns = find_columns(&columns, |name| {
            matches!(
                name.to_ascii_lowercase().as_str(),
                "width" | "height" | "size"
            )
        });
        let blob_columns = columns
            .iter()
            .filter(|column| {
                let lower = column.name.to_ascii_lowercase();
                column.declared_type.to_ascii_uppercase().contains("BLOB")
                    || matches!(lower.as_str(), "data" | "icon_data" | "image_data")
            })
            .map(|column| column.name.clone())
            .collect::<Vec<_>>();
        let mut selected = Vec::new();
        extend_unique(&mut selected, &url_columns);
        extend_unique(&mut selected, &time_columns);
        extend_unique(&mut selected, &id_columns);
        extend_unique(&mut selected, &dimension_columns);
        let identity_select = identity.select_expressions(None);
        let select_list = identity_select
            .iter()
            .cloned()
            .chain(selected.iter().map(|column| quote_identifier(column)))
            .chain(
                blob_columns
                    .iter()
                    .map(|column| format!("length({})", quote_identifier(column))),
            )
            .collect::<Vec<_>>();
        let sql = format!(
            "SELECT {} FROM {}",
            select_list.join(","),
            quote_identifier(table)
        );
        let provenance_columns: Vec<String> = identity
            .provenance_columns()
            .into_iter()
            .chain(selected.iter().cloned())
            .chain(
                blob_columns
                    .iter()
                    .map(|column| format!("length({column})")),
            )
            .collect();
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([])?;
        let mut scanned = 0_usize;
        let scan_limit = row_scan_limit(limits);
        while let Some(row) = rows.next()? {
            check_cancel(cancelled)?;
            if output_full(&mut result, limits) {
                break;
            }
            scanned += 1;
            if scanned > scan_limit {
                result.warnings.push(warning(
                    "ROW_SCAN_LIMIT",
                    &format!("Safari favicon table {table} exceeded the bounded row scan limit"),
                ));
                break;
            }
            let Some(identity_value) = identity.read(row, 0)? else {
                push_identity_warning_once(&mut result, table);
                continue;
            };
            let base = identity_select.len();
            let values = (0..selected.len())
                .map(|index| row.get::<_, SqlValue>(base + index))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let Some((primary_column, primary_url)) = first_text(&selected, &values, &url_columns)
            else {
                continue;
            };
            let mut attributes = Map::new();
            attributes.insert("url".into(), Value::String(primary_url));
            attributes.insert("url_column".into(), Value::String(primary_column));
            attributes.insert("source_table".into(), Value::String(table.clone()));
            if let Some(primary_key) = identity_value.primary_key.clone() {
                attributes.insert("primary_key".into(), primary_key);
            }
            for column in url_columns.iter().skip(1) {
                if let Some(value) = value_for(&selected, &values, column).and_then(sql_text) {
                    attributes.insert(normalized_attribute_name(column), Value::String(value));
                }
            }
            for column in id_columns.iter().chain(dimension_columns.iter()) {
                if let Some(value) = value_for(&selected, &values, column).and_then(sql_scalar_json)
                {
                    attributes.insert(normalized_attribute_name(column), value);
                }
            }
            for (blob_index, column) in blob_columns.iter().enumerate() {
                let length: Option<i64> = row.get(base + selected.len() + blob_index)?;
                if let Some(length) = length {
                    attributes.insert(
                        format!("{}_length", normalized_attribute_name(column)),
                        json!(length),
                    );
                    attributes.insert("image_data_present".into(), json!(length > 0));
                }
            }
            let mut timestamp = None;
            for column in &time_columns {
                let Some(value) = value_for(&selected, &values, column) else {
                    continue;
                };
                let normalized = add_sqlite_safari_timestamp(
                    &mut attributes,
                    &normalized_attribute_name(column),
                    Some(value),
                    &format!("{table}.{column}"),
                    timestamp.is_none().then_some("raw_icon_time"),
                );
                if timestamp.is_none() && normalized.is_some() {
                    attributes.insert("time_column".into(), Value::String(column.clone()));
                    timestamp = normalized;
                }
            }
            result.artifacts.push(Artifact {
                artifact_type: "web.favicon".into(),
                category: "data".into(),
                timestamp,
                attributes,
                provenance: Provenance {
                    table: table.clone(),
                    rowid: identity_value.provenance,
                    schema_version,
                    columns: provenance_columns.clone(),
                },
                sensitivity: "private".into(),
            });
        }
        progress(
            (table_index + 1) as u64,
            Some(tables.len() as u64),
            "Parsing Safari favicon database",
        );
    }
    if candidate_tables == 0 {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "Safari favicon database contained no URL-bearing tables recognized by this version",
        ));
    }
    Ok(result)
}

fn parse_legacy_webpage_icons(
    connection: &Connection,
    tables: &[String],
    schema_version: i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    progress: &mut impl FnMut(u64, Option<u64>, &str),
) -> Result<Option<ParseResult>> {
    let Some(page_table) = find_table(tables, "PageURL") else {
        return Ok(None);
    };
    let Some(info_table) = find_table(tables, "IconInfo") else {
        return Ok(None);
    };
    let page_columns = column_info(connection, page_table)?;
    let info_columns = column_info(connection, info_table)?;
    let Some(page_url) = find_column_exact(&page_columns, "url") else {
        return Ok(None);
    };
    let Some(page_icon_id) = find_column_exact(&page_columns, "iconID") else {
        return Ok(None);
    };
    let Some(info_icon_id) = find_column_exact(&info_columns, "iconID") else {
        return Ok(None);
    };
    let Some(identity) = identity_spec(connection, page_table, &page_columns)? else {
        return Ok(Some(ParseResult {
            artifacts: Vec::new(),
            warnings: vec![warning(
                "UNPROVENANCED_TABLE",
                "Safari PageURL table has neither an accessible SQLite rowid nor a usable declared primary key; favicon rows were not emitted",
            )],
        }));
    };
    let info_url = find_column_exact(&info_columns, "url");
    let stamp = find_column_exact(&info_columns, "stamp");
    let data_table = find_table(tables, "IconData");
    let (data_id, data_column) = if let Some(table) = data_table {
        let columns = column_info(connection, table)?;
        (
            find_column_exact(&columns, "iconID"),
            find_column_exact(&columns, "data"),
        )
    } else {
        (None, None)
    };
    let data_join = match (data_table, data_id.as_ref(), data_column.as_ref()) {
        (Some(table), Some(id), Some(_data)) => format!(
            " LEFT JOIN {} d ON d.{}=i.{}",
            quote_identifier(table),
            quote_identifier(id),
            quote_identifier(&info_icon_id)
        ),
        _ => String::new(),
    };
    let data_expr = data_column
        .as_ref()
        .map(|column| format!("length(d.{})", quote_identifier(column)))
        .unwrap_or_else(|| "NULL".into());
    let info_url_expr = info_url
        .as_ref()
        .map(|column| format!("i.{}", quote_identifier(column)))
        .unwrap_or_else(|| "NULL".into());
    let stamp_expr = stamp
        .as_ref()
        .map(|column| format!("i.{}", quote_identifier(column)))
        .unwrap_or_else(|| "NULL".into());
    let identity_select = identity.select_expressions(Some("p"));
    let sql = format!(
        "SELECT {},p.{},p.{},{info_url_expr},{stamp_expr},{data_expr} FROM {} p JOIN {} i ON p.{}=i.{}{}",
        identity_select.join(","),
        quote_identifier(&page_url),
        quote_identifier(&page_icon_id),
        quote_identifier(page_table),
        quote_identifier(info_table),
        quote_identifier(&page_icon_id),
        quote_identifier(&info_icon_id),
        data_join
    );
    let provenance_columns: Vec<String> = identity
        .provenance_columns()
        .into_iter()
        .chain([
            format!("PageURL.{page_url}"),
            format!("PageURL.{page_icon_id}"),
            info_url
                .as_ref()
                .map(|column| format!("IconInfo.{column}"))
                .unwrap_or_else(|| "IconInfo.url(absent)".into()),
            stamp
                .as_ref()
                .map(|column| format!("IconInfo.{column}"))
                .unwrap_or_else(|| "IconInfo.stamp(absent)".into()),
            data_column
                .as_ref()
                .map(|column| format!("length(IconData.{column})"))
                .unwrap_or_else(|| "IconData.data(absent)".into()),
        ])
        .collect();
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut result = ParseResult::default();
    let mut scanned = 0_usize;
    let scan_limit = row_scan_limit(limits);
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        scanned += 1;
        if scanned > scan_limit {
            result.warnings.push(warning(
                "ROW_SCAN_LIMIT",
                "Safari WebpageIcons join exceeded the bounded row scan limit",
            ));
            break;
        }
        let Some(identity_value) = identity.read(row, 0)? else {
            push_identity_warning_once(&mut result, page_table);
            continue;
        };
        let base = identity_select.len();
        let page_url_value: String = row.get(base)?;
        if page_url_value.is_empty() || page_url_value.len() > MAX_TEXT_BYTES {
            continue;
        }
        let icon_id: SqlValue = row.get(base + 1)?;
        let icon_url: Option<String> = row.get(base + 2)?;
        let raw_stamp: SqlValue = row.get(base + 3)?;
        let data_length: Option<i64> = row.get(base + 4)?;
        let mut attributes = Map::new();
        attributes.insert("page_url".into(), Value::String(page_url_value));
        if let Some(primary_key) = identity_value.primary_key.clone() {
            attributes.insert("primary_key".into(), primary_key);
        }
        if let Some(value) = sql_scalar_json(&icon_id) {
            attributes.insert("icon_id".into(), value);
        }
        if let Some(icon_url) = icon_url.filter(|value| value.len() <= MAX_TEXT_BYTES) {
            attributes.insert("icon_url".into(), Value::String(icon_url));
        }
        let timestamp = add_sqlite_safari_timestamp(
            &mut attributes,
            "stamp",
            Some(&raw_stamp),
            &stamp
                .as_ref()
                .map(|column| format!("IconInfo.{column}"))
                .unwrap_or_else(|| "IconInfo.stamp(absent)".into()),
            Some("raw_icon_time"),
        );
        if let Some(data_length) = data_length {
            attributes.insert("image_data_length".into(), json!(data_length));
            attributes.insert("image_data_present".into(), json!(data_length > 0));
        }
        result.artifacts.push(Artifact {
            artifact_type: "web.favicon".into(),
            category: "data".into(),
            timestamp,
            attributes,
            provenance: Provenance {
                table: "PageURL+IconInfo+IconData".into(),
                rowid: identity_value.provenance,
                schema_version,
                columns: provenance_columns.clone(),
            },
            sensitivity: "private".into(),
        });
        if result.artifacts.len().is_multiple_of(500) {
            progress(
                result.artifacts.len() as u64,
                None,
                "Parsing Safari favicon database",
            );
        }
    }
    Ok(Some(result))
}

#[derive(Debug)]
struct ColumnInfo {
    name: String,
    declared_type: String,
    primary_key_ordinal: i64,
}

#[derive(Debug)]
enum IdentitySpec {
    Rowid { alias: &'static str },
    PrimaryKey { columns: Vec<String> },
}

struct IdentityValue {
    provenance: Value,
    primary_key: Option<Value>,
}

impl IdentitySpec {
    fn select_expressions(&self, table_alias: Option<&str>) -> Vec<String> {
        let prefix = table_alias
            .map(|alias| format!("{alias}."))
            .unwrap_or_default();
        match self {
            Self::Rowid { alias } => vec![format!("{prefix}{alias}")],
            Self::PrimaryKey { columns } => columns
                .iter()
                .map(|column| format!("{prefix}{}", quote_identifier(column)))
                .collect(),
        }
    }

    fn provenance_columns(&self) -> Vec<String> {
        match self {
            Self::Rowid { alias } => vec![(*alias).to_owned()],
            Self::PrimaryKey { columns } => columns.clone(),
        }
    }

    fn read(&self, row: &Row<'_>, start: usize) -> Result<Option<IdentityValue>> {
        match self {
            Self::Rowid { .. } => {
                let value: SqlValue = row.get(start)?;
                let Some(value) = sql_scalar_json(&value) else {
                    return Ok(None);
                };
                Ok(Some(IdentityValue {
                    provenance: value,
                    primary_key: None,
                }))
            }
            Self::PrimaryKey { columns } => {
                let mut key = Map::new();
                for (offset, column) in columns.iter().enumerate() {
                    let value: SqlValue = row.get(start + offset)?;
                    let Some(value) = sql_scalar_json(&value) else {
                        return Ok(None);
                    };
                    key.insert(column.clone(), value);
                }
                let primary_key = Value::Object(key);
                Ok(Some(IdentityValue {
                    provenance: json!({"primary_key": primary_key.clone()}),
                    primary_key: Some(primary_key),
                }))
            }
        }
    }
}

fn identity_spec(
    connection: &Connection,
    table: &str,
    columns: &[ColumnInfo],
) -> Result<Option<IdentitySpec>> {
    let table_sql: Option<String> = connection
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",
            [table],
            |row| row.get(0),
        )
        .optional()?;
    let without_rowid = table_sql
        .as_deref()
        .is_some_and(|sql| sql.to_ascii_uppercase().contains("WITHOUT ROWID"));
    if !without_rowid {
        let names = columns
            .iter()
            .map(|column| column.name.to_ascii_lowercase())
            .collect::<HashSet<_>>();
        for alias in ["rowid", "_rowid_", "oid"] {
            if !names.contains(alias) {
                return Ok(Some(IdentitySpec::Rowid { alias }));
            }
        }
    }
    let mut primary = columns
        .iter()
        .filter(|column| column.primary_key_ordinal > 0)
        .collect::<Vec<_>>();
    primary.sort_by_key(|column| column.primary_key_ordinal);
    if primary.is_empty() {
        Ok(None)
    } else {
        Ok(Some(IdentitySpec::PrimaryKey {
            columns: primary.iter().map(|column| column.name.clone()).collect(),
        }))
    }
}

pub(crate) fn parse_observations_database(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let connection = open_sqlite(path, limits, cancelled)?;
    let schema_version = schema_version(&connection);
    let tables = user_tables(&connection)?;
    let mut result = ParseResult::default();
    let Some(table) = find_table(&tables, "ObservedDomains") else {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "observations.db did not contain ObservedDomains; WebKit ResourceLoadStatistics was skipped",
        ));
        return Ok(result);
    };
    let columns = column_info(&connection, table)?;
    let Some(domain_col) = find_column_exact(&columns, "registrableDomain") else {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "ObservedDomains lacked registrableDomain; WebKit ResourceLoadStatistics was skipped",
        ));
        return Ok(result);
    };
    let domain_id_col = find_column_exact(&columns, "domainID");

    let third_party_scripts_loaded = count_by_domain_id(
        &connection,
        &tables,
        "TopFrameLoadedThirdPartyScripts",
        "topFrameDomainID",
    );
    let loaded_as_third_party_script = count_by_domain_id(
        &connection,
        &tables,
        "TopFrameLoadedThirdPartyScripts",
        "subresourceDomainID",
    );
    let subframes_loaded = count_by_domain_id(
        &connection,
        &tables,
        "SubframeUnderTopFrameDomains",
        "topFrameDomainID",
    );
    let subframe_under_top_frames = count_by_domain_id(
        &connection,
        &tables,
        "SubframeUnderTopFrameDomains",
        "subFrameDomainID",
    );
    let redirects_to = count_by_domain_id(
        &connection,
        &tables,
        "TopFrameUniqueRedirectsTo",
        "sourceDomainID",
    );
    let redirects_from = count_by_domain_id(
        &connection,
        &tables,
        "TopFrameUniqueRedirectsTo",
        "toDomainID",
    );
    let subresources_under = count_by_domain_id(
        &connection,
        &tables,
        "SubresourceUnderTopFrameDomains",
        "topFrameDomainID",
    );

    let optional_names = [
        "lastSeen",
        "hadUserInteraction",
        "mostRecentUserInteractionTime",
        "grandfathered",
        "isPrevalent",
        "isVeryPrevalent",
        "dataRecordsRemoved",
        "timesAccessedAsFirstPartyDueToUserInteraction",
        "timesAccessedAsFirstPartyDueToStorageAccessAPI",
        "isScheduledForAllButCookieDataRemoval",
        "mostRecentWebPushInteractionTime",
    ];
    let mut select = Vec::with_capacity(optional_names.len() + 2);
    select.push(
        domain_id_col
            .as_deref()
            .map(quote_identifier)
            .unwrap_or_else(|| "rowid".into()),
    );
    select.push(quote_identifier(&domain_col));
    let mut provenance_columns = Vec::new();
    if let Some(id_col) = &domain_id_col {
        provenance_columns.push(id_col.clone());
    }
    provenance_columns.push(domain_col.clone());
    for name in optional_names {
        if let Some(actual) = find_column_exact(&columns, name) {
            select.push(quote_identifier(&actual));
            provenance_columns.push(actual);
        } else {
            select.push("NULL".into());
        }
    }

    let order_by = domain_id_col
        .as_deref()
        .map(quote_identifier)
        .unwrap_or_else(|| "rowid".into());
    let sql = format!(
        "SELECT {} FROM {} ORDER BY {}",
        select.join(", "),
        quote_identifier(table),
        order_by,
    );
    let total = connection
        .query_row(
            &format!("SELECT count(*) FROM {}", quote_identifier(table)),
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or_default()
        .max(0) as u64;
    progress(0, Some(total), "Parsing WebKit ResourceLoadStatistics");

    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut completed = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let domain_id: i64 = row.get(0)?;
        let domain: Option<String> = row.get(1)?;
        let Some(domain) = domain.filter(|value| !value.trim().is_empty()) else {
            continue;
        };
        let raw_last_seen: SqlValue = row.get(2)?;
        let had_user_interaction: Option<i64> = row.get(3)?;
        let raw_interaction_time: SqlValue = row.get(4)?;
        let grandfathered: Option<i64> = row.get(5)?;
        let is_prevalent: Option<i64> = row.get(6)?;
        let is_very_prevalent: Option<i64> = row.get(7)?;
        let data_records_removed: Option<i64> = row.get(8)?;
        let times_first_party_ui: Option<i64> = row.get(9)?;
        let times_first_party_storage_api: Option<i64> = row.get(10)?;
        let scheduled_removal: Option<i64> = row.get(11)?;
        let raw_web_push_time: SqlValue = row.get(12)?;

        let mut attributes = Map::new();
        attributes.insert(
            "record_kind".into(),
            Value::String("webkit_resource_load_statistics".into()),
        );
        attributes.insert("registrable_domain".into(), Value::String(domain.clone()));
        attributes.insert("domain".into(), Value::String(domain.clone()));
        attributes.insert("url".into(), Value::String(format!("https://{domain}/")));
        attributes.insert("domain_id".into(), json!(domain_id));

        let last_seen = add_sqlite_unix_timestamp(
            &mut attributes,
            "last_seen",
            Some(&raw_last_seen),
            "ObservedDomains.lastSeen",
            Some("raw_last_seen"),
        );
        if let Some(value) = &last_seen {
            attributes.insert("last_seen".into(), Value::String(value.clone()));
        }
        let interaction_time = add_sqlite_unix_timestamp(
            &mut attributes,
            "most_recent_user_interaction",
            Some(&raw_interaction_time),
            "ObservedDomains.mostRecentUserInteractionTime",
            None,
        );
        if let Some(value) = &interaction_time {
            attributes.insert(
                "most_recent_user_interaction_time".into(),
                Value::String(value.clone()),
            );
        }
        let web_push_time = add_sqlite_unix_timestamp(
            &mut attributes,
            "most_recent_web_push_interaction",
            Some(&raw_web_push_time),
            "ObservedDomains.mostRecentWebPushInteractionTime",
            None,
        );
        if let Some(value) = &web_push_time {
            attributes.insert(
                "most_recent_web_push_interaction_time".into(),
                Value::String(value.clone()),
            );
        }
        insert_option(
            &mut attributes,
            "had_user_interaction",
            had_user_interaction.map(|value| value != 0),
        );
        insert_option(
            &mut attributes,
            "grandfathered",
            grandfathered.map(|value| value != 0),
        );
        insert_option(
            &mut attributes,
            "is_prevalent",
            is_prevalent.map(|value| value != 0),
        );
        insert_option(
            &mut attributes,
            "is_very_prevalent",
            is_very_prevalent.map(|value| value != 0),
        );
        insert_option(&mut attributes, "data_records_removed", data_records_removed);
        insert_option(
            &mut attributes,
            "times_accessed_as_first_party_due_to_user_interaction",
            times_first_party_ui,
        );
        insert_option(
            &mut attributes,
            "times_accessed_as_first_party_due_to_storage_access_api",
            times_first_party_storage_api,
        );
        insert_option(
            &mut attributes,
            "is_scheduled_for_all_but_cookie_data_removal",
            scheduled_removal.map(|value| value != 0),
        );
        if let Some(&count) = third_party_scripts_loaded.get(&domain_id) {
            attributes.insert("third_party_scripts_loaded_count".into(), json!(count));
        }
        if let Some(&count) = loaded_as_third_party_script.get(&domain_id) {
            attributes.insert("loaded_as_third_party_script_count".into(), json!(count));
        }
        if let Some(&count) = subframes_loaded.get(&domain_id) {
            attributes.insert("subframe_domains_count".into(), json!(count));
        }
        if let Some(&count) = subframe_under_top_frames.get(&domain_id) {
            attributes.insert("subframe_under_top_frame_count".into(), json!(count));
        }
        if let Some(&count) = redirects_to.get(&domain_id) {
            attributes.insert("unique_redirects_to_count".into(), json!(count));
        }
        if let Some(&count) = redirects_from.get(&domain_id) {
            attributes.insert("unique_redirects_from_count".into(), json!(count));
        }
        if let Some(&count) = subresources_under.get(&domain_id) {
            attributes.insert("subresource_domains_count".into(), json!(count));
        }

        result.artifacts.push(Artifact {
            artifact_type: "web.history".into(),
            category: "data".into(),
            timestamp: last_seen.or(interaction_time),
            attributes,
            provenance: Provenance {
                table: table.clone(),
                rowid: json!(domain_id),
                schema_version,
                columns: provenance_columns.clone(),
            },
            sensitivity: "private".into(),
        });
        completed += 1;
        if completed.is_multiple_of(500) {
            progress(completed, Some(total), "Parsing WebKit ResourceLoadStatistics");
        }
    }
    progress(completed, Some(total), "Parsed WebKit ResourceLoadStatistics");
    Ok(result)
}

fn count_by_domain_id(
    connection: &Connection,
    tables: &[String],
    table_name: &str,
    column_name: &str,
) -> HashMap<i64, u64> {
    let mut counts = HashMap::new();
    let Some(table) = find_table(tables, table_name) else {
        return counts;
    };
    let Ok(columns) = column_info(connection, table) else {
        return counts;
    };
    let Some(col) = find_column_exact(&columns, column_name) else {
        return counts;
    };
    let sql = format!(
        "SELECT {col}, COUNT(*) FROM {table} GROUP BY {col}",
        col = quote_identifier(&col),
        table = quote_identifier(table),
    );
    let Ok(mut statement) = connection.prepare(&sql) else {
        return counts;
    };
    let Ok(rows) = statement.query_map([], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
    }) else {
        return counts;
    };
    for row in rows.flatten() {
        if row.1 > 0 {
            counts.insert(row.0, row.1 as u64);
        }
    }
    counts
}

fn open_sqlite(path: &Path, limits: &ParseLimits, cancelled: &AtomicBool) -> Result<Connection> {
    validate_input(path, limits, cancelled)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let connection = Connection::open_with_flags(path, flags)
        .with_context(|| format!("open staged Safari database {} read-only", path.display()))?;
    connection.pragma_update(None, "query_only", true)?;
    connection.busy_timeout(std::time::Duration::from_secs(2))?;
    Ok(connection)
}

fn schema_version(connection: &Connection) -> i64 {
    connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap_or_default()
}

fn user_tables(connection: &Connection) -> Result<Vec<String>> {
    let mut statement = connection.prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )?;
    let tables = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(tables.into_iter().take(MAX_TABLES).collect())
}

fn column_info(connection: &Connection, table: &str) -> Result<Vec<ColumnInfo>> {
    let sql = format!("PRAGMA table_info({})", quote_identifier(table));
    let mut statement = connection.prepare(&sql)?;
    let columns = statement
        .query_map([], |row| {
            Ok(ColumnInfo {
                name: row.get(1)?,
                declared_type: row.get(2)?,
                primary_key_ordinal: row.get(5)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(columns.into_iter().take(MAX_COLUMNS).collect())
}

fn explicit_columns(columns: &[ColumnInfo], wanted: &[&str]) -> Vec<String> {
    wanted
        .iter()
        .filter_map(|wanted| find_column_exact(columns, wanted))
        .collect()
}

fn find_columns(columns: &[ColumnInfo], predicate: impl Fn(&str) -> bool) -> Vec<String> {
    columns
        .iter()
        .filter(|column| {
            !column.declared_type.to_ascii_uppercase().contains("BLOB") && predicate(&column.name)
        })
        .map(|column| column.name.clone())
        .collect()
}

fn find_column_exact(columns: &[ColumnInfo], wanted: &str) -> Option<String> {
    columns
        .iter()
        .find(|column| column.name.eq_ignore_ascii_case(wanted))
        .map(|column| column.name.clone())
}

fn find_table<'a>(tables: &'a [String], wanted: &str) -> Option<&'a String> {
    tables
        .iter()
        .find(|table| table.eq_ignore_ascii_case(wanted))
}

fn is_url_column(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "url"
        || lower.ends_with("_url")
        || matches!(
            lower.as_str(),
            "urlstring" | "address" | "pageurl" | "webpageurl" | "taburl"
        )
}

fn is_time_column(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("time")
        || lower.contains("date")
        || lower.contains("stamp")
        || lower.contains("modified")
        || lower.contains("created")
        || lower.contains("closed")
}

fn timestamp_role(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.contains("last_viewed") {
        "last_viewed".into()
    } else if lower.contains("last_modified") || lower == "stamp" {
        "modified".into()
    } else if lower.contains("closed") {
        "closed".into()
    } else if lower.contains("created") {
        "created".into()
    } else if lower.contains("expiry") || lower.contains("expires") {
        "expiry".into()
    } else if lower.contains("access") {
        "last_access".into()
    } else {
        normalized_attribute_name(name)
    }
}

fn is_identifier_column(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "id"
        || lower.ends_with("_id")
        || lower.ends_with("uuid")
        || lower == "windowid"
        || lower == "tabid"
        || lower == "iconid"
}

fn extend_unique(target: &mut Vec<String>, source: &[String]) {
    let mut seen = target.iter().cloned().collect::<HashSet<_>>();
    for value in source {
        if seen.insert(value.clone()) {
            target.push(value.clone());
        }
    }
}

fn first_text(
    selected: &[String],
    values: &[SqlValue],
    candidates: &[String],
) -> Option<(String, String)> {
    candidates.iter().find_map(|column| {
        value_for(selected, values, column)
            .and_then(sql_text)
            .filter(|value| !value.is_empty() && value.len() <= MAX_TEXT_BYTES)
            .map(|value| (column.clone(), value))
    })
}

fn value_for<'a>(
    selected: &[String],
    values: &'a [SqlValue],
    column: &str,
) -> Option<&'a SqlValue> {
    selected
        .iter()
        .position(|selected| selected == column)
        .and_then(|index| values.get(index))
}

fn sql_text(value: &SqlValue) -> Option<String> {
    match value {
        SqlValue::Text(value) if value.len() <= MAX_TEXT_BYTES => Some(value.clone()),
        _ => None,
    }
}

fn sql_scalar_json(value: &SqlValue) -> Option<Value> {
    match value {
        SqlValue::Null | SqlValue::Blob(_) => None,
        SqlValue::Integer(value) => Some(json!(value)),
        SqlValue::Real(value) => serde_json::Number::from_f64(*value).map(Value::Number),
        SqlValue::Text(value) if value.len() <= MAX_TEXT_BYTES => {
            Some(Value::String(value.clone()))
        }
        SqlValue::Text(_) => None,
    }
}

fn quote_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn row_scan_limit(limits: &ParseLimits) -> usize {
    limits
        .max_artifacts
        .saturating_mul(10)
        .clamp(10_000, 10_000_000)
}

fn normalized_attribute_name(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for (index, character) in value.chars().enumerate() {
        if character.is_ascii_uppercase() {
            if index > 0 {
                output.push('_');
            }
            output.push(character.to_ascii_lowercase());
        } else if character.is_ascii_alphanumeric() {
            output.push(character.to_ascii_lowercase());
        } else if !output.ends_with('_') {
            output.push('_');
        }
    }
    output.trim_matches('_').to_owned()
}

fn push_identity_warning_once(result: &mut ParseResult, table: &str) {
    if !result
        .warnings
        .iter()
        .any(|item| item.code == "INVALID_ROW_IDENTITY" && item.message.contains(table))
    {
        result.warnings.push(warning(
            "INVALID_ROW_IDENTITY",
            &format!("Safari table {table} had a row whose real rowid/primary key could not be represented safely; that row was skipped"),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use std::sync::atomic::AtomicBool;
    use tempfile::tempdir;

    fn limits() -> ParseLimits {
        ParseLimits::default()
    }

    fn parse(path: &Path) -> ParseResult {
        crate::parse_input(path, &limits(), &AtomicBool::new(false), |_, _, _| {}).unwrap()
    }

    #[test]
    fn browser_state_uses_real_sqlite_rowid() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("bRoWsErStAtE.dB");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA user_version=4;
             CREATE TABLE tabs(uuid TEXT, tab_url TEXT, url TEXT, title TEXT, last_viewed_time REAL, session_blob BLOB);
             INSERT INTO tabs(rowid,uuid,tab_url,url,title,last_viewed_time,session_blob)
             VALUES(42,'tab-1','https://ignored.test/','https://tab.test/','Tab',700000000.0,x'01020304');",
        )
        .unwrap();
        drop(db);
        let parsed = parse(&path);
        assert_eq!(parsed.artifacts.len(), 1);
        assert_eq!(parsed.artifacts[0].provenance.rowid, json!(42));
        assert_eq!(parsed.artifacts[0].attributes["url"], "https://tab.test/");
        let serialized = serde_json::to_string(&parsed).unwrap();
        assert!(!serialized.contains("AQIDBA"));
        assert!(!serialized.contains("ignored.test"));
    }

    #[test]
    fn safari_tabs_without_rowid_records_composite_primary_key() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("sAfArItAbS.dB");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE bookmarks(
                id INTEGER NOT NULL,
                parent INTEGER NOT NULL,
                title TEXT,
                url TEXT,
                deleted INTEGER DEFAULT 0,
                last_modified REAL,
                PRIMARY KEY(id,parent)
             ) WITHOUT ROWID;
             INSERT INTO bookmarks VALUES(7,3,'Tab','https://tab.test/',0,700000000.0);",
        )
        .unwrap();
        drop(db);
        let parsed = parse(&path);
        assert_eq!(parsed.artifacts.len(), 1);
        assert_eq!(
            parsed.artifacts[0].provenance.rowid,
            json!({"primary_key":{"id":7,"parent":3}})
        );
        assert_eq!(
            parsed.artifacts[0].attributes["primary_key"],
            json!({"id":7,"parent":3})
        );
        assert!(
            parsed.artifacts[0]
                .provenance
                .columns
                .starts_with(&["id".into(), "parent".into()])
        );
    }

    #[test]
    fn cloud_tabs_uses_only_explicit_mapping_and_real_rowid() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("cLoUdTaBs.Db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE cloud_tabs(
                tab_uuid TEXT PRIMARY KEY,
                system_fields BLOB,
                device_uuid TEXT,
                title TEXT,
                url TEXT NOT NULL,
                is_pinned INTEGER,
                last_viewed_time REAL
             );
             CREATE TABLE unrelated(url TEXT, payload BLOB);
             INSERT INTO cloud_tabs(rowid,tab_uuid,system_fields,device_uuid,title,url,is_pinned,last_viewed_time)
             VALUES(55,'tab-55',x'010203','device-1','Cloud','https://cloud.test/',1,700000000.0);
             INSERT INTO unrelated VALUES('https://must-not-parse.test/',x'040506');",
        )
        .unwrap();
        drop(db);
        let parsed = parse(&path);
        assert_eq!(parsed.artifacts.len(), 1);
        assert_eq!(parsed.artifacts[0].provenance.rowid, json!(55));
        assert_eq!(parsed.artifacts[0].attributes["url"], "https://cloud.test/");
        assert!(
            parsed
                .warnings
                .iter()
                .any(|item| item.code == "UNSUPPORTED_SESSION_TABLE")
        );
        let serialized = serde_json::to_string(&parsed).unwrap();
        assert!(!serialized.contains("AQID"));
        assert!(!serialized.contains("must-not-parse.test"));
    }

    #[test]
    fn unknown_url_bearing_session_tables_are_warning_only() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("BrowserState.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE mystery(id INTEGER PRIMARY KEY, url TEXT, title TEXT);
             INSERT INTO mystery VALUES(1,'https://must-not-parse.test/','No');",
        )
        .unwrap();
        drop(db);
        let parsed =
            parse_session_database(&path, &limits(), &AtomicBool::new(false), |_, _, _| {})
                .unwrap();
        assert!(parsed.artifacts.is_empty());
        assert!(
            parsed
                .warnings
                .iter()
                .any(|item| item.code == "UNSUPPORTED_SESSION_TABLE")
        );
        assert!(
            !serde_json::to_string(&parsed)
                .unwrap()
                .contains("must-not-parse.test")
        );
    }

    #[test]
    fn generic_favicon_uses_real_rowid() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("wEbPaGeIcOnS.dB");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE icons(icon_url TEXT, width INTEGER, image_data BLOB);
             INSERT INTO icons(rowid,icon_url,width,image_data)
             VALUES(77,'https://icon.test/favicon.ico',32,x'89504E47');",
        )
        .unwrap();
        drop(db);
        let parsed = parse(&path);
        assert_eq!(parsed.artifacts.len(), 1);
        assert_eq!(parsed.artifacts[0].provenance.rowid, json!(77));
    }

    #[test]
    fn generic_favicon_without_rowid_records_declared_primary_key() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("WebpageIcons.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE icons(
                profile_id TEXT NOT NULL,
                icon_id INTEGER NOT NULL,
                icon_url TEXT,
                width INTEGER,
                PRIMARY KEY(profile_id,icon_id)
             ) WITHOUT ROWID;
             INSERT INTO icons VALUES('default',8,'https://icon.test/eight.ico',16);",
        )
        .unwrap();
        drop(db);
        let parsed =
            parse_favicon_database(&path, &limits(), &AtomicBool::new(false), |_, _, _| {})
                .unwrap();
        assert_eq!(parsed.artifacts.len(), 1);
        assert_eq!(
            parsed.artifacts[0].provenance.rowid,
            json!({"primary_key":{"profile_id":"default","icon_id":8}})
        );
        assert_eq!(
            parsed.artifacts[0].attributes["primary_key"],
            json!({"profile_id":"default","icon_id":8})
        );
    }

    #[test]
    fn parses_legacy_webpage_icons_without_blob_body_and_with_real_rowid() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("WebpageIcons.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA user_version=2;
             CREATE TABLE PageURL(url TEXT, iconID INTEGER);
             CREATE TABLE IconInfo(iconID INTEGER, url TEXT, stamp REAL);
             CREATE TABLE IconData(iconID INTEGER, data BLOB);
             INSERT INTO PageURL(rowid,url,iconID) VALUES(99,'https://page.test/',7);
             INSERT INTO IconInfo VALUES(7,'https://page.test/favicon.ico',700000000.0);
             INSERT INTO IconData VALUES(7,x'89504E47000102');",
        )
        .unwrap();
        drop(db);
        let parsed =
            parse_favicon_database(&path, &limits(), &AtomicBool::new(false), |_, _, _| {})
                .unwrap();
        assert_eq!(parsed.artifacts.len(), 1);
        assert_eq!(parsed.artifacts[0].provenance.rowid, json!(99));
        assert_eq!(parsed.artifacts[0].attributes["image_data_length"], 7);
        let serialized = serde_json::to_string(&parsed).unwrap();
        assert!(!serialized.contains("iVBOR"));
    }

    #[test]
    fn parses_webkit_observations_database_with_relationship_counts() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("observations.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE ObservedDomains (
                domainID INTEGER PRIMARY KEY,
                registrableDomain TEXT NOT NULL UNIQUE,
                lastSeen REAL NOT NULL,
                hadUserInteraction INTEGER NOT NULL,
                mostRecentUserInteractionTime REAL NOT NULL,
                grandfathered INTEGER NOT NULL,
                isPrevalent INTEGER NOT NULL,
                isVeryPrevalent INTEGER NOT NULL,
                dataRecordsRemoved INTEGER NOT NULL
             );
             CREATE TABLE TopFrameLoadedThirdPartyScripts (topFrameDomainID INTEGER, subresourceDomainID INTEGER);
             CREATE TABLE SubframeUnderTopFrameDomains (subFrameDomainID INTEGER, lastUpdated REAL, topFrameDomainID INTEGER);
             CREATE TABLE TopFrameUniqueRedirectsTo (sourceDomainID INTEGER, toDomainID INTEGER);
             INSERT INTO ObservedDomains VALUES(1,'google.com',1672663385.0,1,1672663380.164491,0,1,0,0);
             INSERT INTO ObservedDomains VALUES(2,'youtube.com',1672663350.0,0,-1.0,0,0,0,3);
             INSERT INTO TopFrameLoadedThirdPartyScripts VALUES(1,2);
             INSERT INTO SubframeUnderTopFrameDomains VALUES(2,1672663348.0,1);
             INSERT INTO TopFrameUniqueRedirectsTo VALUES(1,2);",
        )
        .unwrap();
        drop(db);
        let parsed = parse(&path);
        assert_eq!(parsed.artifacts.len(), 2);
        let google = &parsed.artifacts[0];
        assert_eq!(google.artifact_type, "web.history");
        assert_eq!(google.attributes["registrable_domain"], "google.com");
        assert_eq!(google.attributes["had_user_interaction"], true);
        assert_eq!(google.attributes["is_prevalent"], true);
        assert_eq!(google.attributes["is_very_prevalent"], false);
        assert_eq!(google.attributes["third_party_scripts_loaded_count"], 1);
        assert_eq!(google.attributes["subframe_domains_count"], 1);
        assert_eq!(google.attributes["unique_redirects_to_count"], 1);
        assert_eq!(
            google.timestamp.as_deref(),
            Some("2023-01-02T12:43:05.000000Z")
        );
        assert!(google
            .attributes
            .get("most_recent_user_interaction_time")
            .is_some());

        let youtube = &parsed.artifacts[1];
        assert_eq!(youtube.attributes["registrable_domain"], "youtube.com");
        assert_eq!(youtube.attributes["had_user_interaction"], false);
        assert_eq!(youtube.attributes["data_records_removed"], 3);
        assert_eq!(youtube.attributes["loaded_as_third_party_script_count"], 1);
        assert_eq!(youtube.attributes["subframe_under_top_frame_count"], 1);
        assert_eq!(youtube.attributes["unique_redirects_from_count"], 1);
        assert!(youtube
            .attributes
            .get("most_recent_user_interaction_time")
            .is_none());
    }
}
