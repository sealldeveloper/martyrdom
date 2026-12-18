//! HeidiSQL `portable_settings.txt` parser and shared HeidiSQL helpers.

use crate::{
    DbClient, DecryptionState, PluginError, SavedConnection, StorageFormat, check,
    crypto::decrypt_heidisql_password,
};
use std::{collections::BTreeMap, sync::atomic::AtomicBool};
use zeroize::Zeroizing;

const MAX_FIELD_LEN: usize = 4096;
const DELIMITER: &str = "<#>";

#[derive(Default)]
pub struct RawHeidiSession {
    pub name: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub password_raw: Option<Zeroizing<String>>,
    pub databases: Option<String>,
    pub net_type: Option<u32>,
    pub comment: Option<String>,
    pub ssl: Option<bool>,
    pub ssh_host: Option<String>,
    pub ssh_port: Option<u16>,
    pub ssh_user: Option<String>,
    pub ssh_password_raw: Option<Zeroizing<String>>,
    pub last_connect: Option<String>,
    pub registry_key_path: Option<String>,
    pub registry_last_written: Option<String>,
}

impl RawHeidiSession {
    pub fn has_connection_data(&self) -> bool {
        self.host.is_some()
            || self.user.is_some()
            || self.password_raw.is_some()
            || self.databases.is_some()
            || self.port.is_some()
    }

    pub fn into_saved_connection(self, storage_format: StorageFormat) -> SavedConnection {
        let (password, decryption_state, decryption_method, has_saved_password) =
            match self.password_raw.as_deref() {
                None => (None, DecryptionState::NoPassword, None, false),
                Some(raw) => match decrypt_heidisql_password(raw) {
                    Ok(Some(plain)) => (
                        Some(plain),
                        DecryptionState::Recovered,
                        Some("heidisql_hex_shift"),
                        true,
                    ),
                    Ok(None) => (None, DecryptionState::NoPassword, None, false),
                    Err(_) => (
                        None,
                        DecryptionState::DecryptionFailed,
                        Some("heidisql_hex_shift"),
                        true,
                    ),
                },
            };

        let ssh_password = self
            .ssh_password_raw
            .as_deref()
            .and_then(|raw| decrypt_heidisql_password(raw).ok().flatten());

        let provider = self.net_type.map(map_heidisql_net_type).map(str::to_owned);
        let ssl_mode = self.ssl.map(|enabled| {
            if enabled {
                "enabled".to_owned()
            } else {
                "disabled".to_owned()
            }
        });
        let timestamp = self
            .last_connect
            .as_deref()
            .and_then(normalize_heidi_timestamp)
            .or(self.registry_last_written);

        SavedConnection {
            client: DbClient::HeidiSql,
            storage_format,
            connection_id: None,
            name: Some(self.name),
            provider,
            driver: self.net_type.map(|n| format!("net_type_{n}")),
            host: self.host,
            port: self.port,
            database: self.databases,
            maintenance_db: None,
            url: None,
            user: self.user,
            ssl_mode,
            comment: self.comment,
            has_saved_password,
            password,
            ssh_host: self.ssh_host,
            ssh_port: self.ssh_port,
            ssh_user: self.ssh_user,
            ssh_password,
            decryption_state,
            decryption_method,
            registry_key_path: self.registry_key_path,
            timestamp,
            companion_correlated: false,
            pgadmin_user_email: None,
            pgadmin_username: None,
            master_password_verified: None,
        }
    }
}

/// Parse HeidiSQL `portable_settings.txt` (`<key><#><type><#><value>`).
pub fn parse_portable_settings(
    raw: &[u8],
    max_connections: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<SavedConnection>, PluginError> {
    check(cancelled)?;
    let text = decode_text(raw)?;
    let mut saw_delimiter = false;
    let mut sessions: BTreeMap<String, RawHeidiSession> = BTreeMap::new();

    for (line_idx, raw_line) in text.lines().enumerate() {
        if line_idx % 256 == 0 {
            check(cancelled)?;
        }
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let Some((key, rest)) = line.split_once(DELIMITER) else {
            continue;
        };
        let Some((_type_code, value)) = rest.split_once(DELIMITER) else {
            continue;
        };
        saw_delimiter = true;

        let trimmed_key = key.trim();
        let Some(after_servers) = strip_prefix_ignore_ascii_case(trimmed_key, "Servers\\") else {
            continue;
        };
        let Some((session_path, field_name)) = after_servers.rsplit_once('\\') else {
            continue;
        };
        if session_path.is_empty() || field_name.is_empty() {
            continue;
        }

        let normalized_name = session_path.replace('\\', "/");
        if !sessions.contains_key(&normalized_name) && sessions.len() >= max_connections {
            return Err(PluginError::ConnectionLimit(max_connections));
        }

        let entry = sessions
            .entry(normalized_name.clone())
            .or_insert_with(|| RawHeidiSession {
                name: truncate_str(&normalized_name),
                ..Default::default()
            });

        apply_heidi_field(entry, field_name, value);
    }

    if !saw_delimiter && !text.trim().is_empty() {
        return Err(PluginError::Malformed);
    }

    let mut out = Vec::with_capacity(sessions.len());
    for (_, session) in sessions {
        check(cancelled)?;
        if session.has_connection_data() {
            out.push(session.into_saved_connection(StorageFormat::HeidiSqlPortableSettings));
        }
    }
    Ok(out)
}

pub fn apply_heidi_field(session: &mut RawHeidiSession, field: &str, value: &str) {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return;
    }
    if field.eq_ignore_ascii_case("Host") {
        session.host = Some(truncate_str(trimmed));
    } else if field.eq_ignore_ascii_case("Port") {
        session.port = trimmed.parse::<u16>().ok();
    } else if field.eq_ignore_ascii_case("User") {
        session.user = Some(truncate_str(trimmed));
    } else if field.eq_ignore_ascii_case("Password") {
        if trimmed.len() <= 32 * 1024 {
            session.password_raw = Some(Zeroizing::new(trimmed.to_owned()));
        }
    } else if field.eq_ignore_ascii_case("Databases") {
        session.databases = Some(truncate_str(trimmed));
    } else if field.eq_ignore_ascii_case("NetType") {
        session.net_type = trimmed.parse::<u32>().ok();
    } else if field.eq_ignore_ascii_case("Comment") {
        session.comment = Some(truncate_str(trimmed));
    } else if field.eq_ignore_ascii_case("wantSSL") || field.eq_ignore_ascii_case("UseSSL") {
        session.ssl = match trimmed.to_ascii_lowercase().as_str() {
            "1" | "true" => Some(true),
            "0" | "false" => Some(false),
            _ => None,
        };
    } else if field.eq_ignore_ascii_case("SSHHost") {
        session.ssh_host = Some(truncate_str(trimmed));
    } else if field.eq_ignore_ascii_case("SSHPort") {
        session.ssh_port = trimmed.parse::<u16>().ok();
    } else if field.eq_ignore_ascii_case("SSHUser") {
        session.ssh_user = Some(truncate_str(trimmed));
    } else if field.eq_ignore_ascii_case("SSHPassword") {
        if trimmed.len() <= 32 * 1024 {
            session.ssh_password_raw = Some(Zeroizing::new(trimmed.to_owned()));
        }
    } else if field.eq_ignore_ascii_case("LastConnect") {
        session.last_connect = Some(truncate_str(trimmed));
    }
}

pub fn map_heidisql_net_type(net_type: u32) -> &'static str {
    match net_type {
        0..=2 => "mysql",
        3..=7 => "mssql",
        8 | 9 | 13 => "postgresql",
        10 => "sqlite",
        11 => "interbase",
        12 => "firebird",
        _ => "unknown",
    }
}

fn normalize_heidi_timestamp(raw: &str) -> Option<String> {
    let s = raw.trim();
    // Common HeidiSQL format: "2026-01-15 10:30:00"
    if s.len() == 19
        && s.as_bytes()[4] == b'-'
        && s.as_bytes()[7] == b'-'
        && s.as_bytes()[10] == b' '
        && s.as_bytes()[13] == b':'
        && s.as_bytes()[16] == b':'
    {
        return Some(format!("{}T{}Z", &s[..10], &s[11..]));
    }
    if s.len() >= 20 && s.contains('T') {
        return Some(s.to_owned());
    }
    None
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn decode_text(raw: &[u8]) -> Result<String, PluginError> {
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
