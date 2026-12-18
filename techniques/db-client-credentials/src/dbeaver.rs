//! DBeaver `credentials-config.json` and `data-sources.json` parser & correlator.

use crate::{
    DbClient, DecryptionState, InputMessage, PluginError, SavedConnection, StorageFormat, check,
    crypto::{DbeaverDecryptMethod, decrypt_dbeaver_credentials},
    read_bounded,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};
use zeroize::Zeroizing;

const MAX_FIELD_LEN: usize = 4096;

#[derive(Default)]
struct DataSourceMeta {
    name: Option<String>,
    provider: Option<String>,
    driver: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    database: Option<String>,
    url: Option<String>,
    user: Option<String>,
    save_password: Option<bool>,
    ssh_host: Option<String>,
    ssh_port: Option<u16>,
    ssh_user: Option<String>,
}

struct CredentialEntry {
    user: Option<String>,
    password: Option<Zeroizing<String>>,
    ssh_user: Option<String>,
    ssh_password: Option<Zeroizing<String>>,
}

/// Parse a staged DBeaver `credentials-config.json` file and correlate with an
/// optional companion or adjacent `data-sources.json`.
pub fn parse_credentials_config(
    raw: &[u8],
    input: &InputMessage,
    max_file_bytes: u64,
    max_connections: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<SavedConnection>, PluginError> {
    check(cancelled)?;
    let (decrypted_json, method) =
        decrypt_dbeaver_credentials(raw).map_err(|_| PluginError::Malformed)?;

    let parsed_creds: Value =
        serde_json::from_str(&decrypted_json).map_err(|_| PluginError::Malformed)?;
    drop(decrypted_json);

    let creds_obj = parsed_creds.as_object().ok_or(PluginError::Malformed)?;
    let ds_map = load_companion_data_sources(input, max_file_bytes, cancelled)?;

    let mut connections = Vec::new();
    for (conn_id, val) in creds_obj {
        check(cancelled)?;
        if connections.len() >= max_connections {
            return Err(PluginError::ConnectionLimit(max_connections));
        }
        let Some(entry_obj) = val.as_object() else {
            continue;
        };
        let cred = extract_credential_entry(entry_obj);
        let ds = ds_map.get(conn_id);

        let user = cred
            .user
            .or_else(|| ds.and_then(|d| d.user.clone()));
        let ssh_user = cred
            .ssh_user
            .or_else(|| ds.and_then(|d| d.ssh_user.clone()));

        let has_saved_password = cred.password.is_some();
        let (decryption_state, decryption_method) = match (&cred.password, method) {
            (Some(_), DbeaverDecryptMethod::PlaintextJson) => {
                (DecryptionState::Plaintext, Some(method.as_str()))
            }
            (Some(_), _) => (DecryptionState::Recovered, Some(method.as_str())),
            (None, _) => (DecryptionState::NoPassword, Some(method.as_str())),
        };

        connections.push(SavedConnection {
            client: DbClient::DBeaver,
            storage_format: StorageFormat::DbeaverCredentialsConfig,
            connection_id: Some(truncate_str(conn_id)),
            name: ds.and_then(|d| d.name.clone()),
            provider: ds.and_then(|d| d.provider.clone()),
            driver: ds.and_then(|d| d.driver.clone()),
            host: ds.and_then(|d| d.host.clone()),
            port: ds.and_then(|d| d.port),
            database: ds.and_then(|d| d.database.clone()),
            maintenance_db: None,
            url: ds.and_then(|d| d.url.clone()),
            user,
            ssl_mode: None,
            comment: None,
            has_saved_password,
            password: cred.password,
            ssh_host: ds.and_then(|d| d.ssh_host.clone()),
            ssh_port: ds.and_then(|d| d.ssh_port),
            ssh_user,
            ssh_password: cred.ssh_password,
            decryption_state,
            decryption_method,
            registry_key_path: None,
            timestamp: None,
            companion_correlated: ds.is_some(),
            pgadmin_user_email: None,
            pgadmin_username: None,
            master_password_verified: None,
        });
    }

    Ok(connections)
}

/// Parse a staged DBeaver `data-sources.json` file, optionally correlating with
/// a `credentials-config.json` explicitly supplied in `input.companions`.
pub fn parse_data_sources_file(
    raw: &[u8],
    input: &InputMessage,
    max_file_bytes: u64,
    max_connections: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<SavedConnection>, PluginError> {
    check(cancelled)?;
    let ds_map = parse_data_sources_bytes(raw)?;

    let companion_creds = load_explicit_companion_credentials(input, max_file_bytes, cancelled)?;

    let mut connections = Vec::new();
    for (conn_id, ds) in ds_map {
        check(cancelled)?;
        if connections.len() >= max_connections {
            return Err(PluginError::ConnectionLimit(max_connections));
        }

        let matched = companion_creds
            .as_ref()
            .and_then(|(map, method)| map.get(&conn_id).map(|c| (c, *method)));

        let (user, password, ssh_user, ssh_password, has_saved_password, dec_state, dec_method, correlated) =
            if let Some((cred, method)) = matched {
                let pw = cred.password.clone();
                let ssh_pw = cred.ssh_password.clone();
                let has_pw = pw.is_some() || ds.save_password.unwrap_or(false);
                let state = match (&pw, method) {
                    (Some(_), DbeaverDecryptMethod::PlaintextJson) => DecryptionState::Plaintext,
                    (Some(_), _) => DecryptionState::Recovered,
                    (None, _) => DecryptionState::NoPassword,
                };
                (
                    cred.user.clone().or(ds.user),
                    pw,
                    cred.ssh_user.clone().or(ds.ssh_user),
                    ssh_pw,
                    has_pw,
                    state,
                    Some(method.as_str()),
                    true,
                )
            } else {
                let has_pw = ds.save_password.unwrap_or(false);
                let state = if has_pw {
                    DecryptionState::SecretRequired
                } else {
                    DecryptionState::NoPassword
                };
                (ds.user, None, ds.ssh_user, None, has_pw, state, None, false)
            };

        connections.push(SavedConnection {
            client: DbClient::DBeaver,
            storage_format: StorageFormat::DbeaverDataSources,
            connection_id: Some(truncate_str(&conn_id)),
            name: ds.name,
            provider: ds.provider,
            driver: ds.driver,
            host: ds.host,
            port: ds.port,
            database: ds.database,
            maintenance_db: None,
            url: ds.url,
            user,
            ssl_mode: None,
            comment: None,
            has_saved_password,
            password,
            ssh_host: ds.ssh_host,
            ssh_port: ds.ssh_port,
            ssh_user,
            ssh_password,
            decryption_state: dec_state,
            decryption_method: dec_method,
            registry_key_path: None,
            timestamp: None,
            companion_correlated: correlated,
            pgadmin_user_email: None,
            pgadmin_username: None,
            master_password_verified: None,
        });
    }

    Ok(connections)
}

fn extract_credential_entry(obj: &serde_json::Map<String, Value>) -> CredentialEntry {
    let (user, password) = if let Some(conn) = obj.get("#connection").and_then(Value::as_object) {
        (
            non_empty_str(conn.get("user")),
            non_empty_secret(conn.get("password")),
        )
    } else {
        // Fallback for flat connection entries
        (
            non_empty_str(obj.get("user")),
            non_empty_secret(obj.get("password")),
        )
    };

    let mut ssh_user = None;
    let mut ssh_password = None;

    for (k, v) in obj {
        if k.eq_ignore_ascii_case("#handler-ssh_tunnel") || k.to_ascii_lowercase().contains("ssh") {
            if let Some(handler) = v.as_object() {
                if ssh_user.is_none() {
                    ssh_user = non_empty_str(handler.get("user"));
                }
                if ssh_password.is_none() {
                    ssh_password = non_empty_secret(handler.get("password"));
                }
            }
        }
    }

    CredentialEntry {
        user,
        password,
        ssh_user,
        ssh_password,
    }
}

fn load_companion_data_sources(
    input: &InputMessage,
    max_file_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<String, DataSourceMeta>, PluginError> {
    check(cancelled)?;
    if let Some(path) = find_companion_named(&input.companions, "data-sources.json")? {
        let bytes = read_bounded(&path, max_file_bytes)?;
        return Ok(parse_data_sources_bytes(&bytes).unwrap_or_default());
    }

    // Also check adjacent regular non-symlink `data-sources.json` in the same directory.
    if let Some(parent) = input.staged_path.parent() {
        let adjacent = parent.join("data-sources.json");
        if let Ok(meta) = std::fs::symlink_metadata(&adjacent) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(PluginError::UnsupportedInput);
            }
            if meta.len() <= max_file_bytes {
                let bytes = read_bounded(&adjacent, max_file_bytes)?;
                return Ok(parse_data_sources_bytes(&bytes).unwrap_or_default());
            }
        }
    }

    Ok(BTreeMap::new())
}

fn load_explicit_companion_credentials(
    input: &InputMessage,
    max_file_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<Option<(BTreeMap<String, CredentialEntry>, DbeaverDecryptMethod)>, PluginError> {
    check(cancelled)?;
    let Some(path) = find_companion_named(&input.companions, "credentials-config.json")? else {
        return Ok(None);
    };
    let bytes = read_bounded(&path, max_file_bytes)?;
    let Ok((decrypted_json, method)) = decrypt_dbeaver_credentials(&bytes) else {
        return Ok(None);
    };
    let Ok(val) = serde_json::from_str::<Value>(&decrypted_json) else {
        return Ok(None);
    };
    drop(decrypted_json);
    let Some(obj) = val.as_object() else {
        return Ok(None);
    };
    let mut map = BTreeMap::new();
    for (conn_id, entry_val) in obj {
        if let Some(entry_obj) = entry_val.as_object() {
            map.insert(conn_id.clone(), extract_credential_entry(entry_obj));
        }
    }
    Ok(Some((map, method)))
}

fn find_companion_named(
    companions: &[PathBuf],
    expected_basename: &str,
) -> Result<Option<PathBuf>, PluginError> {
    for path in companions {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.eq_ignore_ascii_case(expected_basename) {
            validate_regular_non_symlink(path)?;
            return Ok(Some(path.clone()));
        }
    }
    Ok(None)
}

fn validate_regular_non_symlink(path: &Path) -> Result<(), PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    Ok(())
}

fn parse_data_sources_bytes(raw: &[u8]) -> Result<BTreeMap<String, DataSourceMeta>, PluginError> {
    let text = std::str::from_utf8(raw).map_err(|_| PluginError::Malformed)?;
    let trimmed = text.trim_start_matches('\u{feff}');
    let root: Value = serde_json::from_str(trimmed).map_err(|_| PluginError::Malformed)?;
    let root_obj = root.as_object().ok_or(PluginError::Malformed)?;
    let connections = root_obj
        .get("connections")
        .and_then(Value::as_object)
        .ok_or(PluginError::Malformed)?;

    let mut out = BTreeMap::new();
    for (conn_id, val) in connections {
        let Some(obj) = val.as_object() else {
            continue;
        };
        let cfg = obj.get("configuration").and_then(Value::as_object);
        let mut meta = DataSourceMeta {
            name: non_empty_str(obj.get("name")),
            provider: non_empty_str(obj.get("provider")),
            driver: non_empty_str(obj.get("driver")),
            host: cfg.and_then(|c| non_empty_str(c.get("host"))),
            port: cfg.and_then(|c| parse_port(c.get("port"))),
            database: cfg.and_then(|c| non_empty_str(c.get("database"))),
            url: cfg.and_then(|c| non_empty_str(c.get("url"))),
            user: cfg.and_then(|c| non_empty_str(c.get("user"))),
            save_password: obj.get("save-password").and_then(Value::as_bool),
            ssh_host: None,
            ssh_port: None,
            ssh_user: None,
        };
        if let Some(handlers) = cfg.and_then(|c| c.get("handlers")).and_then(Value::as_object) {
            if let Some(ssh) = handlers.get("ssh_tunnel").and_then(Value::as_object) {
                let props = ssh.get("properties").and_then(Value::as_object);
                meta.ssh_host = props.and_then(|p| non_empty_str(p.get("host")));
                meta.ssh_port = props.and_then(|p| parse_port(p.get("port")));
                meta.ssh_user = non_empty_str(ssh.get("user"))
                    .or_else(|| props.and_then(|p| non_empty_str(p.get("user"))));
            }
        }
        out.insert(conn_id.clone(), meta);
    }

    Ok(out)
}

fn non_empty_str(val: Option<&Value>) -> Option<String> {
    let s = val?.as_str()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(truncate_str(s))
    }
}

fn non_empty_secret(val: Option<&Value>) -> Option<Zeroizing<String>> {
    let s = val?.as_str()?;
    if s.is_empty() || s.len() > MAX_FIELD_LEN {
        None
    } else {
        Some(Zeroizing::new(s.to_owned()))
    }
}

fn parse_port(val: Option<&Value>) -> Option<u16> {
    match val? {
        Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn truncate_str(s: &str) -> String {
    if s.len() <= MAX_FIELD_LEN {
        s.to_owned()
    } else {
        s.chars().take(MAX_FIELD_LEN).collect()
    }
}
