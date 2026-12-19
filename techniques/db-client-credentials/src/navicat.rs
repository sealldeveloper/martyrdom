//! Navicat `.ncx` connection export XML parser and shared Navicat helpers.

use crate::{
    DbClient, DecryptionState, PluginError, SavedConnection, StorageFormat, check,
    crypto::{NavicatVersionHint, decrypt_navicat_password},
};
use roxmltree::{Document, ParsingOptions};
use std::sync::atomic::AtomicBool;
use zeroize::Zeroizing;

const MAX_FIELD_LEN: usize = 4096;

/// Parse a Navicat `.ncx` XML connection export file (`allow_dtd: false`).
pub fn parse_ncx(
    raw: &[u8],
    max_connections: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<SavedConnection>, PluginError> {
    check(cancelled)?;
    let text = decode_xml_text(raw)?;
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: 500_000,
    };
    let doc = Document::parse_with_options(&text, options).map_err(|_| PluginError::Malformed)?;
    let root = doc.root_element();
    if !root.tag_name().name().eq_ignore_ascii_case("Connections") {
        return Err(PluginError::Malformed);
    }

    let version_hint = parse_version_hint(root.attribute("Ver"));
    let mut connections = Vec::new();

    for node in root.descendants().filter(|n| n.is_element()) {
        check(cancelled)?;
        if !node.tag_name().name().eq_ignore_ascii_case("Connection") {
            continue;
        }
        if connections.len() >= max_connections {
            return Err(PluginError::ConnectionLimit(max_connections));
        }

        let name = attr_non_empty(&node, &["ConnectionName", "Name"]);
        let conn_type = attr_non_empty(&node, &["ConnType", "Type"]);
        let provider = conn_type.as_deref().map(normalize_navicat_provider);
        let host = attr_non_empty(&node, &["Host", "HostName"]);
        let port = attr_non_empty(&node, &["Port"]).and_then(|s| s.parse::<u16>().ok());
        let database = attr_non_empty(&node, &["Database", "InitialDatabase", "ServiceName", "FileName"]);
        let user = attr_non_empty(&node, &["UserName", "Username"]);
        let ssl_mode = attr_non_empty(&node, &["SSL", "UseSSL", "SSL_Mode"]);

        let raw_password = attr_secret(&node, &["Password", "Pwd"]);
        let save_password = attr_bool(&node, &["SavePassword", "SavePwd"]);

        let ssh_host = attr_non_empty(&node, &["SSH_Host"]);
        let ssh_port = attr_non_empty(&node, &["SSH_Port"]).and_then(|s| s.parse::<u16>().ok());
        let ssh_user = attr_non_empty(&node, &["SSH_UserName", "SSH_Username"]);
        let raw_ssh_password = attr_secret(&node, &["SSH_Password", "SSH_Pwd"]);

        let has_saved_password = raw_password.is_some() || save_password.unwrap_or(false);
        let (password, decryption_state, decryption_method) =
            resolve_navicat_password(raw_password.as_deref().map(String::as_str), version_hint);

        let ssh_password = raw_ssh_password
            .as_deref()
            .and_then(|ct| decrypt_navicat_password(ct, version_hint).ok())
            .map(|(pw, _)| pw);

        connections.push(SavedConnection {
            client: DbClient::Navicat,
            storage_format: StorageFormat::NavicatNcx,
            connection_id: None,
            name,
            provider,
            driver: conn_type,
            host,
            port,
            database,
            maintenance_db: None,
            url: None,
            user,
            ssl_mode,
            comment: None,
            has_saved_password,
            password,
            ssh_host,
            ssh_port,
            ssh_user,
            ssh_password,
            decryption_state,
            decryption_method,
            registry_key_path: None,
            timestamp: None,
            companion_correlated: false,
            pgadmin_user_email: None,
            pgadmin_username: None,
            master_password_verified: None,
        });
    }

    Ok(connections)
}

pub fn resolve_navicat_password(
    encrypted_hex: Option<&str>,
    hint: NavicatVersionHint,
) -> (Option<Zeroizing<String>>, DecryptionState, Option<&'static str>) {
    let Some(ct) = encrypted_hex.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, DecryptionState::NoPassword, None);
    };
    match decrypt_navicat_password(ct, hint) {
        Ok((plain, method)) => (Some(plain), DecryptionState::Recovered, Some(method)),
        Err(_) => (None, DecryptionState::DecryptionFailed, None),
    }
}

pub fn normalize_navicat_provider(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "mysql" | "navicat" => "mysql".to_owned(),
        "pgsql" | "postgresql" | "postgres" | "navicatpg" => "postgresql".to_owned(),
        "mariadb" | "navicatmariadb" => "mariadb".to_owned(),
        "mssql" | "sqlserver" | "navicatmssql" => "mssql".to_owned(),
        "ora" | "oracle" | "navicatora" => "oracle".to_owned(),
        "sqlite" | "navicatsqlite" => "sqlite".to_owned(),
        "mongodb" | "navicatmongodb" => "mongodb".to_owned(),
        "redis" | "navicatredis" => "redis".to_owned(),
        "navicatpremium" => "navicat_premium".to_owned(),
        other => other.to_owned(),
    }
}

fn parse_version_hint(ver: Option<&str>) -> NavicatVersionHint {
    let Some(v) = ver.map(str::trim) else {
        return NavicatVersionHint::Auto;
    };
    if v == "1.1" || v.starts_with("11") {
        NavicatVersionHint::V11
    } else if v.starts_with("1.2") || v.starts_with("12") || v.starts_with("15") || v.starts_with("16") || v.starts_with("17") {
        NavicatVersionHint::V12Plus
    } else {
        NavicatVersionHint::Auto
    }
}

fn attr_non_empty(node: &roxmltree::Node<'_, '_>, names: &[&str]) -> Option<String> {
    for attr in node.attributes() {
        if names.iter().any(|n| attr.name().eq_ignore_ascii_case(n)) {
            let trimmed = attr.value().trim();
            if !trimmed.is_empty() {
                return Some(truncate_str(trimmed));
            }
        }
    }
    None
}

fn attr_secret(node: &roxmltree::Node<'_, '_>, names: &[&str]) -> Option<Zeroizing<String>> {
    for attr in node.attributes() {
        if names.iter().any(|n| attr.name().eq_ignore_ascii_case(n)) {
            let trimmed = attr.value().trim();
            if !trimmed.is_empty() && trimmed.len() <= 32 * 1024 {
                return Some(Zeroizing::new(trimmed.to_owned()));
            }
        }
    }
    None
}

fn attr_bool(node: &roxmltree::Node<'_, '_>, names: &[&str]) -> Option<bool> {
    let val = attr_non_empty(node, names)?;
    match val.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn decode_xml_text(raw: &[u8]) -> Result<String, PluginError> {
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        std::str::from_utf8(&raw[3..])
            .map(str::to_owned)
            .map_err(|_| PluginError::Malformed)
    } else if raw.starts_with(&[0xFF, 0xFE]) && raw.len() % 2 == 0 {
        let units = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]));
        char::decode_utf16(units)
            .collect::<Result<String, _>>()
            .map_err(|_| PluginError::Malformed)
    } else if raw.starts_with(&[0xFE, 0xFF]) && raw.len() % 2 == 0 {
        let units = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]));
        char::decode_utf16(units)
            .collect::<Result<String, _>>()
            .map_err(|_| PluginError::Malformed)
    } else {
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|_| PluginError::Malformed)
    }
}

fn truncate_str(s: &str) -> String {
    if s.len() <= MAX_FIELD_LEN {
        s.to_owned()
    } else {
        s.chars().take(MAX_FIELD_LEN).collect()
    }
}
