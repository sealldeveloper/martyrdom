//! Offline parser for JetBrains `dataSources.xml` and `dataSources.local.xml`.

use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering},
};

use roxmltree::Node;

use crate::{
    model::{ParseConfig, PluginError, Warning, clamp_text},
    recent_projects::{
        decode_xml_text, ide_family_from_build, infer_ide_family_from_source, parse_xml_strict,
    },
};

/// A single configured JetBrains database data source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JetBrainsDataSource {
    pub uuid: Option<String>,
    pub name: Option<String>,
    pub source_kind: Option<String>,
    pub driver_ref: Option<String>,
    pub provider: Option<String>,
    pub jdbc_driver: Option<String>,
    pub jdbc_url: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub user_name: Option<String>,
    pub auth_provider: Option<String>,
    pub working_dir: Option<String>,
    pub read_only: Option<bool>,
    pub synchronize: Option<bool>,
    pub secret_storage: Option<String>,
    pub database_product: Option<String>,
    pub database_version: Option<String>,
    pub comment: Option<String>,
    pub ssh_enabled: Option<bool>,
    pub ssh_host: Option<String>,
    pub ssh_port: Option<u16>,
    pub ssh_user: Option<String>,
    pub created_in: Option<String>,
    pub ide_family: String,
    pub is_local_only: bool,
    pub companion_correlated: bool,
    pub entry_index: usize,
}

#[derive(Debug, Default)]
pub struct DataSourcesResult {
    pub connections: Vec<JetBrainsDataSource>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Default)]
struct LocalOverride {
    name: Option<String>,
    user_name: Option<String>,
    auth_provider: Option<String>,
    working_dir: Option<String>,
    read_only: Option<bool>,
    secret_storage: Option<String>,
    database_product: Option<String>,
    database_version: Option<String>,
    dbms: Option<String>,
    created_in: Option<String>,
}

/// Parses `dataSources.xml` (optionally correlating a staged `dataSources.local.xml` companion)
/// or a standalone `dataSources.local.xml`.
pub fn parse_data_sources(
    raw: &[u8],
    companion_local_raw: Option<&[u8]>,
    is_local_primary: bool,
    source_path: &str,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<DataSourcesResult, PluginError> {
    check_cancelled(cancelled)?;
    let text = decode_xml_text(raw)?;
    let doc = parse_xml_strict(&text, config.max_xml_nodes)?;
    let root = doc.root_element();

    let mut result = DataSourcesResult::default();
    let source_ide_hint = infer_ide_family_from_source(source_path);

    let mut local_overrides: HashMap<String, LocalOverride> = HashMap::new();
    if let Some(comp_raw) = companion_local_raw {
        match parse_local_overrides(comp_raw, config, cancelled) {
            Ok(map) => local_overrides = map,
            Err(PluginError::Cancelled) => return Err(PluginError::Cancelled),
            Err(err) => result.warnings.push(Warning {
                code: "COMPANION_PARSE_ERROR".into(),
                message: format!("failed to parse companion dataSources.local.xml: {err}"),
            }),
        }
    }

    let created_in_root = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "component")
        .and_then(|c| c.attribute("created-in"))
        .map(|s| clamp_text(s.trim(), 256))
        .filter(|s| !s.is_empty());

    let mut saw_container = matches!(
        root.tag_name().name(),
        "project" | "application" | "component" | "data-source"
    );

    for node in root.descendants().filter(|n| n.is_element()) {
        check_cancelled(cancelled)?;
        if node.tag_name().name() == "component" {
            let cname = node.attribute("name").unwrap_or("");
            if cname.eq_ignore_ascii_case("DataSourceManagerImpl")
                || cname.eq_ignore_ascii_case("dataSourceStorageLocal")
                || cname.to_ascii_lowercase().contains("datasource")
            {
                saw_container = true;
            }
            continue;
        }
        if node.tag_name().name() != "data-source" {
            continue;
        }
        saw_container = true;

        if result.connections.len() >= config.max_records {
            result.warnings.push(Warning {
                code: "RECORD_LIMIT".into(),
                message: format!(
                    "data sources truncated at configured maxRecords ({})",
                    config.max_records
                ),
            });
            break;
        }

        let mut ds = parse_data_source_element(
            node,
            is_local_primary,
            created_in_root.as_deref(),
            source_ide_hint,
            config.max_text_bytes,
            result.connections.len(),
        );

        if let Some(ref uuid) = ds.uuid {
            if let Some(local) = local_overrides.get(uuid) {
                ds.companion_correlated = true;
                if ds.name.is_none() {
                    ds.name = local.name.clone();
                }
                if local.user_name.is_some() {
                    ds.user_name = local.user_name.clone();
                }
                if local.auth_provider.is_some() {
                    ds.auth_provider = local.auth_provider.clone();
                }
                if local.working_dir.is_some() && ds.working_dir.is_none() {
                    ds.working_dir = local.working_dir.clone();
                }
                if local.read_only.is_some() {
                    ds.read_only = local.read_only;
                }
                if local.secret_storage.is_some() {
                    ds.secret_storage = local.secret_storage.clone();
                }
                if local.database_product.is_some() {
                    ds.database_product = local.database_product.clone();
                }
                if local.database_version.is_some() {
                    ds.database_version = local.database_version.clone();
                }
                if ds.provider.is_none() {
                    ds.provider = local.dbms.as_deref().map(normalize_provider);
                }
                if ds.created_in.is_none() {
                    ds.created_in = local.created_in.clone();
                    if let Some(fam) = ds.created_in.as_deref().and_then(ide_family_from_build) {
                        ds.ide_family = fam.to_owned();
                    }
                }
            }
        }

        result.connections.push(ds);
    }

    if !saw_container {
        return Err(PluginError::Malformed(
            "XML root does not look like a JetBrains dataSources document".into(),
        ));
    }

    Ok(result)
}

fn parse_local_overrides(
    raw: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<HashMap<String, LocalOverride>, PluginError> {
    check_cancelled(cancelled)?;
    let text = decode_xml_text(raw)?;
    let doc = parse_xml_strict(&text, config.max_xml_nodes)?;
    let root = doc.root_element();
    let created_in = root
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "component")
        .and_then(|c| c.attribute("created-in"))
        .map(|s| clamp_text(s.trim(), 256))
        .filter(|s| !s.is_empty());

    let mut map = HashMap::new();
    for node in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "data-source")
    {
        check_cancelled(cancelled)?;
        let Some(uuid) = attr_or_child_text(node, "uuid", 256) else {
            continue;
        };
        if map.len() >= config.max_records {
            break;
        }
        let db_info = node
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "database-info");
        map.insert(
            uuid,
            LocalOverride {
                name: attr_or_child_text(node, "name", config.max_text_bytes),
                user_name: attr_or_child_text(node, "user-name", config.max_text_bytes),
                auth_provider: attr_or_child_text(node, "auth-provider", 256),
                working_dir: attr_or_child_text(node, "working-dir", config.max_text_bytes),
                read_only: attr_or_child_bool(node, "read-only"),
                secret_storage: attr_or_child_text(node, "secret-storage", 256),
                database_product: db_info
                    .and_then(|n| n.attribute("product"))
                    .map(|s| clamp_text(s.trim(), 256))
                    .filter(|s| !s.is_empty()),
                database_version: db_info
                    .and_then(|n| n.attribute("version"))
                    .map(|s| clamp_text(s.trim(), 256))
                    .filter(|s| !s.is_empty()),
                dbms: db_info
                    .and_then(|n| n.attribute("dbms"))
                    .map(|s| clamp_text(s.trim(), 128))
                    .filter(|s| !s.is_empty()),
                created_in: created_in.clone(),
            },
        );
    }
    Ok(map)
}

fn parse_data_source_element(
    node: Node<'_, '_>,
    is_local_primary: bool,
    created_in: Option<&str>,
    source_ide_hint: Option<&'static str>,
    max_text_bytes: usize,
    entry_index: usize,
) -> JetBrainsDataSource {
    let uuid = attr_or_child_text(node, "uuid", 256);
    let name = attr_or_child_text(node, "name", max_text_bytes);
    let source_kind = node
        .attribute("source")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| clamp_text(s, 128));
    let driver_ref = attr_or_child_text(node, "driver-ref", 256);
    let jdbc_driver = attr_or_child_text(node, "jdbc-driver", max_text_bytes);
    let jdbc_url = attr_or_child_text(node, "jdbc-url", max_text_bytes);
    let user_name = attr_or_child_text(node, "user-name", max_text_bytes);
    let auth_provider = attr_or_child_text(node, "auth-provider", 256);
    let working_dir = attr_or_child_text(node, "working-dir", max_text_bytes);
    let read_only = attr_or_child_bool(node, "read-only");
    let synchronize = attr_or_child_bool(node, "synchronize");
    let secret_storage = attr_or_child_text(node, "secret-storage", 256);
    let comment = attr_or_child_text(node, "comment", max_text_bytes);

    let db_info = node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "database-info");
    let database_product = db_info
        .and_then(|n| n.attribute("product"))
        .map(|s| clamp_text(s.trim(), 256))
        .filter(|s| !s.is_empty());
    let database_version = db_info
        .and_then(|n| n.attribute("version"))
        .map(|s| clamp_text(s.trim(), 256))
        .filter(|s| !s.is_empty());
    let dbms = db_info
        .and_then(|n| n.attribute("dbms"))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let parsed_url = jdbc_url.as_deref().map(parse_jdbc_url).unwrap_or_default();

    let provider = driver_ref
        .as_deref()
        .map(normalize_provider)
        .or_else(|| dbms.map(normalize_provider))
        .or(parsed_url.provider)
        .or_else(|| jdbc_driver.as_deref().and_then(provider_from_jdbc_driver));

    let ssh_node = node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "ssh-properties");
    let ssh_enabled = ssh_node.and_then(|n| attr_or_child_bool(n, "enabled"));
    let ssh_host = ssh_node.and_then(|n| attr_or_child_text(n, "host", 512));
    let ssh_port = ssh_node
        .and_then(|n| attr_or_child_text(n, "port", 16))
        .and_then(|s| s.parse::<u16>().ok());
    let ssh_user = ssh_node.and_then(|n| attr_or_child_text(n, "user", 256));

    let ide_family = created_in
        .and_then(ide_family_from_build)
        .or(source_ide_hint)
        .unwrap_or("JetBrains")
        .to_owned();

    JetBrainsDataSource {
        uuid,
        name,
        source_kind,
        driver_ref,
        provider,
        jdbc_driver,
        jdbc_url,
        host: parsed_url.host,
        port: parsed_url.port,
        database: parsed_url.database,
        user_name,
        auth_provider,
        working_dir,
        read_only,
        synchronize,
        secret_storage,
        database_product,
        database_version,
        comment,
        ssh_enabled,
        ssh_host,
        ssh_port,
        ssh_user,
        created_in: created_in.map(str::to_owned),
        ide_family,
        is_local_only: is_local_primary,
        companion_correlated: false,
        entry_index,
    }
}

fn attr_or_child_text(node: Node<'_, '_>, key: &str, max_bytes: usize) -> Option<String> {
    if let Some(val) = node.attribute(key).map(str::trim).filter(|s| !s.is_empty()) {
        return Some(clamp_text(val, max_bytes));
    }
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == key)
        .and_then(|child| {
            child
                .text()
                .or_else(|| child.attribute("value"))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| clamp_text(s, max_bytes))
        })
}

fn attr_or_child_bool(node: Node<'_, '_>, key: &str) -> Option<bool> {
    attr_or_child_text(node, key, 16).and_then(|v| {
        if v.eq_ignore_ascii_case("true") || v == "1" {
            Some(true)
        } else if v.eq_ignore_ascii_case("false") || v == "0" {
            Some(false)
        } else {
            None
        }
    })
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ParsedJdbcUrl {
    pub provider: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub database: Option<String>,
}

/// Parses common JDBC URL forms into structured provider, host, port, and database fields.
pub fn parse_jdbc_url(url: &str) -> ParsedJdbcUrl {
    let trimmed = url.trim();
    let Some(rest) = trimmed
        .strip_prefix("jdbc:")
        .or_else(|| trimmed.strip_prefix("JDBC:"))
    else {
        return ParsedJdbcUrl::default();
    };
    let Some((scheme_raw, after_scheme)) = rest.split_once(':') else {
        return ParsedJdbcUrl::default();
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    let provider = Some(normalize_provider(&scheme));

    // SQLite / DuckDB: jdbc:sqlite:/path/to/file.db or jdbc:sqlite:C:\data\app.db
    if scheme == "sqlite" || scheme == "duckdb" {
        let db = after_scheme
            .strip_prefix("file:")
            .unwrap_or(after_scheme)
            .split('?')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        return ParsedJdbcUrl {
            provider,
            host: None,
            port: None,
            database: db,
        };
    }

    // Oracle thin: jdbc:oracle:thin:@//host:port/service or jdbc:oracle:thin:@host:port:sid
    if scheme == "oracle" {
        if let Some((_, at_rest)) = after_scheme.split_once('@') {
            let cleaned = at_rest.strip_prefix("//").unwrap_or(at_rest);
            if let Some((hp, service)) = cleaned.split_once('/') {
                let (host, port) = split_host_port(hp);
                let db = service
                    .split(['?', ';'])
                    .next()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                return ParsedJdbcUrl {
                    provider,
                    host,
                    port,
                    database: db,
                };
            }
            let parts: Vec<&str> = cleaned.split(':').collect();
            if parts.len() == 3 {
                return ParsedJdbcUrl {
                    provider,
                    host: non_empty(parts[0]),
                    port: parts[1].parse::<u16>().ok(),
                    database: non_empty(parts[2]),
                };
            }
        }
        return ParsedJdbcUrl {
            provider,
            ..Default::default()
        };
    }

    // SQL Server: jdbc:sqlserver://host:port;databaseName=foo;...
    if scheme == "sqlserver" {
        let authority_and_params = after_scheme.strip_prefix("//").unwrap_or(after_scheme);
        let mut segments = authority_and_params.split(';');
        let hp_raw = segments.next().unwrap_or("");
        let (host, port) = split_host_port(hp_raw.split('\\').next().unwrap_or(hp_raw));
        let mut database = None;
        for param in segments {
            if let Some((k, v)) = param.split_once('=') {
                if k.eq_ignore_ascii_case("databaseName") || k.eq_ignore_ascii_case("database") {
                    database = non_empty(v);
                }
            }
        }
        return ParsedJdbcUrl {
            provider,
            host,
            port,
            database,
        };
    }

    // Standard URL-like JDBC: jdbc:<subprotocol>://[user:pass@]host[:port][/database][?query]
    // Also handles sub-schemes like jdbc:h2:tcp://host:port/db or jdbc:clickhouse:http://...
    let after_slashes = if let Some(s) = after_scheme.strip_prefix("//") {
        s
    } else if let Some((_, s)) = after_scheme.split_once("://") {
        s
    } else {
        // File-based H2 / Derby / etc.
        let db = after_scheme
            .split([';', '?'])
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        return ParsedJdbcUrl {
            provider,
            host: None,
            port: None,
            database: db,
        };
    };

    let (before_query, query_opt) = match after_slashes.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (after_slashes, None),
    };
    let (authority_raw, path_opt) = match before_query.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (before_query, None),
    };
    // Strip optional userinfo@ from authority without leaking secrets into host.
    let host_port_part = authority_raw
        .rsplit_once('@')
        .map_or(authority_raw, |(_, hp)| hp);
    // Multi-host URLs (e.g. host1:5432,host2:5432): take first host for primary host/port.
    let primary_hp = host_port_part.split(',').next().unwrap_or(host_port_part);
    let (host, port) = split_host_port(primary_hp);

    let mut database = path_opt
        .map(|p| p.split(';').next().unwrap_or(p).trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if database.is_none() {
        if let Some(q) = query_opt {
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k.eq_ignore_ascii_case("db")
                        || k.eq_ignore_ascii_case("database")
                        || k.eq_ignore_ascii_case("databaseName")
                    {
                        database = non_empty(v);
                        break;
                    }
                }
            }
        }
    }

    ParsedJdbcUrl {
        provider,
        host,
        port,
        database,
    }
}

fn split_host_port(raw: &str) -> (Option<String>, Option<u16>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    // IPv6 literal [::1]:5432
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((addr, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok());
            return (non_empty(addr), port);
        }
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (non_empty(h), Some(port));
        }
    }
    (non_empty(trimmed), None)
}

fn non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_owned())
    }
}

fn normalize_provider(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" => "postgresql".into(),
        "mysql" | "mysql8" | "mysql.8" => "mysql".into(),
        "mariadb" => "mariadb".into(),
        "mssql" | "sqlserver" | "sqlserver.ms" => "sqlserver".into(),
        "oracle" => "oracle".into(),
        "sqlite" | "sqlite.xerial" => "sqlite".into(),
        "clickhouse" => "clickhouse".into(),
        "mongodb" | "mongo" => "mongodb".into(),
        "redshift" => "redshift".into(),
        "snowflake" => "snowflake".into(),
        "h2" | "h2.unified" => "h2".into(),
        "db2" => "db2".into(),
        "duckdb" => "duckdb".into(),
        other => other.to_owned(),
    }
}

fn provider_from_jdbc_driver(driver: &str) -> Option<String> {
    let lower = driver.to_ascii_lowercase();
    if lower.contains("postgresql") {
        Some("postgresql".into())
    } else if lower.contains("mariadb") {
        Some("mariadb".into())
    } else if lower.contains("mysql") {
        Some("mysql".into())
    } else if lower.contains("sqlserver") || lower.contains("jtds") {
        Some("sqlserver".into())
    } else if lower.contains("oracle") {
        Some("oracle".into())
    } else if lower.contains("sqlite") {
        Some("sqlite".into())
    } else if lower.contains("clickhouse") {
        Some("clickhouse".into())
    } else if lower.contains("snowflake") {
        Some("snowflake".into())
    } else if lower.contains("redshift") {
        Some("redshift".into())
    } else if lower.contains("h2") {
        Some("h2".into())
    } else {
        None
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_various_jdbc_urls() {
        let pg = parse_jdbc_url("jdbc:postgresql://db.example.com:5432/payments?sslmode=require");
        assert_eq!(pg.provider.as_deref(), Some("postgresql"));
        assert_eq!(pg.host.as_deref(), Some("db.example.com"));
        assert_eq!(pg.port, Some(5432));
        assert_eq!(pg.database.as_deref(), Some("payments"));

        let mssql = parse_jdbc_url(
            "jdbc:sqlserver://sql.corp.local:1433;databaseName=Ledger;encrypt=true",
        );
        assert_eq!(mssql.provider.as_deref(), Some("sqlserver"));
        assert_eq!(mssql.host.as_deref(), Some("sql.corp.local"));
        assert_eq!(mssql.port, Some(1433));
        assert_eq!(mssql.database.as_deref(), Some("Ledger"));

        let sqlite = parse_jdbc_url("jdbc:sqlite:/home/alice/data/app.db");
        assert_eq!(sqlite.provider.as_deref(), Some("sqlite"));
        assert_eq!(sqlite.host, None);
        assert_eq!(sqlite.database.as_deref(), Some("/home/alice/data/app.db"));

        let oracle = parse_jdbc_url("jdbc:oracle:thin:@//ora.internal:1521/ORCLPDB1");
        assert_eq!(oracle.provider.as_deref(), Some("oracle"));
        assert_eq!(oracle.host.as_deref(), Some("ora.internal"));
        assert_eq!(oracle.port, Some(1521));
        assert_eq!(oracle.database.as_deref(), Some("ORCLPDB1"));
    }
}
