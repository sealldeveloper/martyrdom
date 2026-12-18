//! Thunderbird and SeaMonkey credential & account inventory parsers:
//! - `logins.json` (+ companion `key4.db` and optional companion `prefs.js`)
//! - `prefs.js` (`mail.server.serverN.*` and `mail.smtpserver.*`)
//! - `openpgp.sqlite` (`acceptance_email` / `acceptance_decision`)

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{
    DecryptionStatus, InputMessage, MailClient, MailCredentialRecord, MailProtocol, PluginError,
    RecoveryConfig, check_cancelled, format_epoch_ms_utc, read_bounded_regular_file,
    stage_sqlite_readonly_copy,
    nss::{NssKey4Vault, NssUnlockResult},
};

const MAX_PREFS_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Deserialize)]
struct LoginsFile {
    #[serde(default)]
    logins: Vec<RawLoginEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLoginEntry {
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    http_realm: Option<String>,
    #[serde(default)]
    encrypted_username: Option<String>,
    #[serde(default)]
    encrypted_password: Option<String>,
    #[serde(default)]
    time_created: Option<i64>,
    #[serde(default)]
    time_last_used: Option<i64>,
    #[serde(default)]
    time_password_changed: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct PrefsServerConfig {
    pub protocol: MailProtocol,
    pub server_host: String,
    pub server_port: Option<u16>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub auth_method: Option<String>,
    pub socket_type: Option<String>,
    pub account_name: Option<String>,
}

pub fn detect_mozilla_client(source_path: &str) -> MailClient {
    if source_path.to_ascii_lowercase().contains("seamonkey") {
        MailClient::SeaMonkey
    } else {
        MailClient::Thunderbird
    }
}

pub fn extract_mozilla_profile_name(source_path: &str) -> Option<String> {
    let normalized = source_path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    for (idx, part) in parts.iter().enumerate() {
        let lower = part.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "profiles" | ".thunderbird" | ".mozilla-thunderbird"
        ) {
            if let Some(next) = parts.get(idx + 1) {
                if !next.eq_ignore_ascii_case("logins.json")
                    && !next.eq_ignore_ascii_case("prefs.js")
                    && !next.eq_ignore_ascii_case("openpgp.sqlite")
                {
                    return Some((*next).to_owned());
                }
            }
        }
        if lower == "seamonkey" && parts.get(idx + 1).is_some_and(|p| !p.eq_ignore_ascii_case("profiles")) {
            let next = parts[idx + 1];
            if !next.eq_ignore_ascii_case("logins.json") && !next.eq_ignore_ascii_case("prefs.js") {
                return Some(next.to_owned());
            }
        }
    }
    None
}

pub fn parse_logins_json(
    input: &InputMessage,
    source_path: &str,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
) -> Result<(Vec<MailCredentialRecord>, Vec<u8>), PluginError> {
    check_cancelled(cancelled)?;
    let bytes = read_bounded_regular_file(&input.staged_path, config.max_input_bytes)?;
    let parsed: LoginsFile = serde_json::from_slice(&bytes).map_err(|_| PluginError::Malformed)?;
    if parsed.logins.len() > config.max_records {
        return Err(PluginError::RecordLimit(config.max_records));
    }

    let client = detect_mozilla_client(source_path);
    let profile_name = extract_mozilla_profile_name(source_path);

    // Optional companion prefs.js for correlation
    let correlated_prefs = find_companion_by_name(&input.companions, "prefs.js")
        .and_then(|prefs_path| {
            read_bounded_regular_file(&prefs_path, MAX_PREFS_BYTES.min(config.max_input_bytes))
                .ok()
        })
        .and_then(|prefs_bytes| std::str::from_utf8(&prefs_bytes).ok().map(str::to_owned))
        .map(|text| extract_prefs_servers(&text))
        .unwrap_or_default();

    // Companion key4.db for NSS unlocking
    let key4_path = find_companion_by_name(&input.companions, "key4.db");
    let unlock_state = if let Some(key4) = key4_path {
        check_cancelled(cancelled)?;
        match NssKey4Vault::unlock(
            &key4,
            &input.companions,
            config.primary_password(),
            config.max_input_bytes,
        ) {
            Ok(state) => Some(state),
            Err(_) => None,
        }
    } else {
        None
    };

    let mut records = Vec::with_capacity(parsed.logins.len());
    for entry in parsed.logins {
        check_cancelled(cancelled)?;
        let hostname = entry.hostname.as_deref().unwrap_or("").trim();
        let (protocol, mut server_host, mut server_port) = parse_mail_uri(hostname);

        let enc_user = entry.encrypted_username.as_deref().unwrap_or("").trim();
        let enc_pass = entry.encrypted_password.as_deref().unwrap_or("").trim();
        let has_saved_password = !enc_pass.is_empty();

        let created_at = entry.time_created.and_then(format_epoch_ms_utc);
        let last_used_at = entry.time_last_used.and_then(format_epoch_ms_utc);
        let password_changed_at = entry.time_password_changed.and_then(format_epoch_ms_utc);
        let timestamp = last_used_at
            .clone()
            .or_else(|| password_changed_at.clone())
            .or_else(|| created_at.clone());

        let mut username: Option<String> = None;
        let mut password: Option<Zeroizing<String>> = None;
        let decryption_status = match &unlock_state {
            Some(NssUnlockResult::Unlocked(vault)) => {
                if !enc_user.is_empty() {
                    if let Ok(u) = vault.decrypt_sdr_field(enc_user) {
                        if !u.is_empty() {
                            username = Some(u.to_string());
                        }
                    }
                }
                if has_saved_password {
                    match vault.decrypt_sdr_field(enc_pass) {
                        Ok(p) if !p.is_empty() => {
                            password = Some(p);
                            DecryptionStatus::Decrypted
                        }
                        Ok(_) => DecryptionStatus::MetadataOnly,
                        Err(_) => DecryptionStatus::Locked,
                    }
                } else {
                    DecryptionStatus::MetadataOnly
                }
            }
            Some(NssUnlockResult::WrongPassword) => {
                if has_saved_password {
                    DecryptionStatus::WrongPassword
                } else {
                    DecryptionStatus::MetadataOnly
                }
            }
            Some(NssUnlockResult::Locked) | None => {
                if has_saved_password {
                    DecryptionStatus::Locked
                } else {
                    DecryptionStatus::MetadataOnly
                }
            }
        };

        // Correlate with prefs.js if available
        let mut email = infer_email(username.as_deref(), entry.http_realm.as_deref());
        let mut auth_method = None;
        let mut socket_type = None;
        if let Some(host) = server_host.as_deref() {
            if let Some(matched) = correlate_pref_server(
                &correlated_prefs,
                protocol,
                host,
                username.as_deref(),
            ) {
                if server_port.is_none() {
                    server_port = matched.server_port;
                }
                if email.is_none() {
                    email = matched.email.clone();
                }
                if username.is_none() {
                    username = matched.username.clone();
                }
                auth_method = matched.auth_method.clone();
                socket_type = matched.socket_type.clone();
            }
        }
        if server_host.is_none() && !hostname.is_empty() {
            server_host = Some(hostname.to_owned());
        }

        records.push(MailCredentialRecord {
            client,
            decryption_status,
            protocol,
            server_host,
            server_port,
            email,
            username,
            password,
            profile_name: profile_name.clone(),
            has_saved_password,
            master_key_guid: None,
            created_at,
            last_used_at,
            timestamp,
            auth_method,
            socket_type,
            openpgp_fingerprint: None,
            openpgp_decision: None,
            account_name: None,
            operation: "offline Thunderbird/SeaMonkey logins.json credential recovery".to_owned(),
        });
    }

    Ok((records, bytes))
}

pub fn parse_prefs_js(
    input: &InputMessage,
    source_path: &str,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
) -> Result<(Vec<MailCredentialRecord>, Vec<u8>), PluginError> {
    check_cancelled(cancelled)?;
    let bytes = read_bounded_regular_file(
        &input.staged_path,
        MAX_PREFS_BYTES.min(config.max_input_bytes),
    )?;
    let text = String::from_utf8_lossy(&bytes);
    let client = detect_mozilla_client(source_path);
    let profile_name = extract_mozilla_profile_name(source_path);

    let servers = extract_prefs_servers(&text);
    if servers.len() > config.max_records {
        return Err(PluginError::RecordLimit(config.max_records));
    }

    let mut records = Vec::with_capacity(servers.len());
    for srv in servers {
        check_cancelled(cancelled)?;
        records.push(MailCredentialRecord {
            client,
            decryption_status: DecryptionStatus::MetadataOnly,
            protocol: srv.protocol,
            server_host: Some(srv.server_host),
            server_port: srv.server_port,
            email: srv.email,
            username: srv.username,
            password: None,
            profile_name: profile_name.clone(),
            has_saved_password: false,
            master_key_guid: None,
            created_at: None,
            last_used_at: None,
            timestamp: None,
            auth_method: srv.auth_method,
            socket_type: srv.socket_type,
            openpgp_fingerprint: None,
            openpgp_decision: None,
            account_name: srv.account_name,
            operation: "offline Thunderbird/SeaMonkey prefs.js mail account inventory".to_owned(),
        });
    }

    Ok((records, bytes))
}

pub fn parse_openpgp_sqlite(
    input: &InputMessage,
    source_path: &str,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
) -> Result<(Vec<MailCredentialRecord>, Vec<u8>), PluginError> {
    check_cancelled(cancelled)?;
    let primary_bytes = read_bounded_regular_file(&input.staged_path, config.max_input_bytes)?;
    let (_temp_dir, staged_db) =
        stage_sqlite_readonly_copy(&input.staged_path, &input.companions, config.max_input_bytes)?;

    let conn = Connection::open_with_flags(
        &staged_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| PluginError::Malformed)?;
    conn.pragma_update(None, "query_only", true)
        .map_err(|_| PluginError::Malformed)?;

    let has_acceptance_email = sqlite_table_exists(&conn, "acceptance_email")?;
    let has_acceptance_decision = sqlite_table_exists(&conn, "acceptance_decision")?;
    if !has_acceptance_email && !has_acceptance_decision {
        return Ok((Vec::new(), primary_bytes));
    }

    let client = detect_mozilla_client(source_path);
    let profile_name = extract_mozilla_profile_name(source_path);
    let mut records = Vec::new();

    if has_acceptance_email {
        let query = if has_acceptance_decision {
            "SELECT e.fpr, e.email, d.decision \
             FROM acceptance_email e \
             LEFT JOIN acceptance_decision d ON e.fpr = d.fpr \
             ORDER BY e.email, e.fpr"
        } else {
            "SELECT fpr, email, NULL FROM acceptance_email ORDER BY email, fpr"
        };
        let mut stmt = conn.prepare(query).map_err(|_| PluginError::Malformed)?;
        let mut rows = stmt.query([]).map_err(|_| PluginError::Malformed)?;
        while let Some(row) = rows.next().map_err(|_| PluginError::Malformed)? {
            check_cancelled(cancelled)?;
            if records.len() >= config.max_records {
                return Err(PluginError::RecordLimit(config.max_records));
            }
            let fpr: String = row.get(0).unwrap_or_default();
            let email: String = row.get(1).unwrap_or_default();
            let decision: Option<String> = row.get(2).ok().flatten();
            if fpr.is_empty() && email.is_empty() {
                continue;
            }
            records.push(MailCredentialRecord {
                client,
                decryption_status: DecryptionStatus::MetadataOnly,
                protocol: MailProtocol::OpenPgp,
                server_host: None,
                server_port: None,
                email: (!email.is_empty()).then_some(email),
                username: None,
                password: None,
                profile_name: profile_name.clone(),
                has_saved_password: false,
                master_key_guid: None,
                created_at: None,
                last_used_at: None,
                timestamp: None,
                auth_method: None,
                socket_type: None,
                openpgp_fingerprint: (!fpr.is_empty()).then_some(fpr),
                openpgp_decision: decision.filter(|d| !d.is_empty()),
                account_name: None,
                operation: "offline Thunderbird openpgp.sqlite key acceptance inventory".to_owned(),
            });
        }
    } else if has_acceptance_decision {
        let mut stmt = conn
            .prepare("SELECT fpr, decision FROM acceptance_decision ORDER BY fpr")
            .map_err(|_| PluginError::Malformed)?;
        let mut rows = stmt.query([]).map_err(|_| PluginError::Malformed)?;
        while let Some(row) = rows.next().map_err(|_| PluginError::Malformed)? {
            check_cancelled(cancelled)?;
            if records.len() >= config.max_records {
                return Err(PluginError::RecordLimit(config.max_records));
            }
            let fpr: String = row.get(0).unwrap_or_default();
            let decision: Option<String> = row.get(1).ok().flatten();
            if fpr.is_empty() {
                continue;
            }
            records.push(MailCredentialRecord {
                client,
                decryption_status: DecryptionStatus::MetadataOnly,
                protocol: MailProtocol::OpenPgp,
                server_host: None,
                server_port: None,
                email: None,
                username: None,
                password: None,
                profile_name: profile_name.clone(),
                has_saved_password: false,
                master_key_guid: None,
                created_at: None,
                last_used_at: None,
                timestamp: None,
                auth_method: None,
                socket_type: None,
                openpgp_fingerprint: Some(fpr),
                openpgp_decision: decision.filter(|d| !d.is_empty()),
                account_name: None,
                operation: "offline Thunderbird openpgp.sqlite key acceptance inventory".to_owned(),
            });
        }
    }

    Ok((records, primary_bytes))
}

fn sqlite_table_exists(conn: &Connection, table: &str) -> Result<bool, PluginError> {
    let exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
            [table],
            |row| row.get(0),
        )
        .map_err(|_| PluginError::Malformed)?;
    Ok(exists > 0)
}

fn find_companion_by_name(companions: &[PathBuf], expected_name: &str) -> Option<PathBuf> {
    companions
        .iter()
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(expected_name))
        })
        .cloned()
}

fn parse_mail_uri(uri: &str) -> (MailProtocol, Option<String>, Option<u16>) {
    let trimmed = uri.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return (
            MailProtocol::Http,
            (!trimmed.is_empty()).then(|| trimmed.to_owned()),
            None,
        );
    };
    let protocol = match scheme.to_ascii_lowercase().as_str() {
        "imap" | "imaps" => MailProtocol::Imap,
        "smtp" | "smtps" => MailProtocol::Smtp,
        "mailbox" | "pop" | "pop3" | "pop3s" => MailProtocol::Pop3,
        "oauth" | "oauth2" => MailProtocol::OAuth2,
        _ => MailProtocol::Http,
    };

    let authority = rest.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = split_host_port(host_port);
    (protocol, host, port)
}

fn split_host_port(authority: &str) -> (Option<String>, Option<u16>) {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return ((!host.is_empty()).then(|| host.to_owned()), port);
        }
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return ((!host.is_empty()).then(|| host.to_owned()), Some(port));
        }
    }
    (Some(trimmed.to_owned()), None)
}

fn infer_email(username: Option<&str>, realm: Option<&str>) -> Option<String> {
    for candidate in [username, realm].into_iter().flatten() {
        let trimmed = candidate.trim();
        if trimmed.contains('@') && !trimmed.contains(' ') && trimmed.len() <= 320 {
            return Some(trimmed.to_owned());
        }
    }
    None
}

fn correlate_pref_server<'a>(
    servers: &'a [PrefsServerConfig],
    protocol: MailProtocol,
    host: &str,
    username: Option<&str>,
) -> Option<&'a PrefsServerConfig> {
    let host_matches: Vec<&PrefsServerConfig> = servers
        .iter()
        .filter(|s| s.server_host.eq_ignore_ascii_case(host) && s.protocol == protocol)
        .collect();
    if let Some(u) = username {
        if let Some(exact) = host_matches.iter().find(|s| {
            s.username
                .as_deref()
                .is_some_and(|su| su.eq_ignore_ascii_case(u))
                || s.email
                    .as_deref()
                    .is_some_and(|se| se.eq_ignore_ascii_case(u))
        }) {
            return Some(*exact);
        }
    }
    host_matches
        .into_iter()
        .next()
        .or_else(|| servers.iter().find(|s| s.server_host.eq_ignore_ascii_case(host)))
}

// --- prefs.js parser ---

#[derive(Debug, Clone)]
enum PrefValue {
    Str(String),
    Int(i64),
    Bool,
}

impl PrefValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }
}

pub fn extract_prefs_servers(text: &str) -> Vec<PrefsServerConfig> {
    let prefs = parse_user_prefs(text);

    // Build server -> email and smtpServer -> email maps via mail.account.* and mail.identity.*
    let mut server_to_email: BTreeMap<String, String> = BTreeMap::new();
    let mut smtp_to_email: BTreeMap<String, String> = BTreeMap::new();

    for (key, val) in &prefs {
        if let Some(rest) = key.strip_prefix("mail.account.") {
            if let Some(acct_id) = rest.strip_suffix(".server") {
                if let Some(server_key) = val.as_str() {
                    let id_key = format!("mail.account.{acct_id}.identities");
                    if let Some(ids_str) = prefs.get(&id_key).and_then(PrefValue::as_str) {
                        for identity in ids_str.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            let email_key = format!("mail.identity.{identity}.useremail");
                            if let Some(email) = prefs.get(&email_key).and_then(PrefValue::as_str) {
                                server_to_email
                                    .entry(server_key.to_owned())
                                    .or_insert_with(|| email.to_owned());
                                let smtp_key = format!("mail.identity.{identity}.smtpServer");
                                if let Some(smtp_id) =
                                    prefs.get(&smtp_key).and_then(PrefValue::as_str)
                                {
                                    smtp_to_email
                                        .entry(smtp_id.to_owned())
                                        .or_insert_with(|| email.to_owned());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // Also map default SMTP server if only one email identity exists
    if let Some(default_smtp) = prefs
        .get("mail.smtp.defaultserver")
        .and_then(PrefValue::as_str)
    {
        if !smtp_to_email.contains_key(default_smtp) {
            if let Some(first_email) = server_to_email.values().next() {
                smtp_to_email.insert(default_smtp.to_owned(), first_email.clone());
            }
        }
    }

    // Group mail.server.<id>.*
    let mut mail_servers: BTreeMap<String, BTreeMap<String, PrefValue>> = BTreeMap::new();
    let mut smtp_servers: BTreeMap<String, BTreeMap<String, PrefValue>> = BTreeMap::new();

    for (key, val) in prefs {
        if let Some(rest) = key.strip_prefix("mail.server.") {
            if let Some((srv_id, field)) = rest.split_once('.') {
                mail_servers
                    .entry(srv_id.to_owned())
                    .or_default()
                    .insert(field.to_owned(), val);
            }
        } else if let Some(rest) = key.strip_prefix("mail.smtpserver.") {
            if let Some((smtp_id, field)) = rest.split_once('.') {
                smtp_servers
                    .entry(smtp_id.to_owned())
                    .or_default()
                    .insert(field.to_owned(), val);
            }
        }
    }

    let mut out = Vec::new();

    for (srv_id, fields) in mail_servers {
        let srv_type = fields
            .get("type")
            .and_then(PrefValue::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(srv_type.as_str(), "none" | "rss" | "nntp" | "im") {
            continue;
        }
        let host = fields
            .get("realhostname")
            .or_else(|| fields.get("hostname"))
            .and_then(PrefValue::as_str)
            .map(str::trim)
            .filter(|h| !h.is_empty() && !h.eq_ignore_ascii_case("nobody"));
        let Some(server_host) = host else {
            continue;
        };
        let protocol = match srv_type.as_str() {
            "imap" => MailProtocol::Imap,
            "pop3" => MailProtocol::Pop3,
            "exquilla" | "ews" | "owl" => MailProtocol::Http,
            _ => MailProtocol::Imap,
        };
        let server_port = fields
            .get("port")
            .and_then(PrefValue::as_i64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0);
        let username = fields
            .get("realuserName")
            .or_else(|| fields.get("userName"))
            .and_then(PrefValue::as_str)
            .map(str::trim)
            .filter(|u| !u.is_empty() && !u.eq_ignore_ascii_case("nobody"))
            .map(str::to_owned);
        let email = server_to_email
            .get(&srv_id)
            .cloned()
            .or_else(|| infer_email(username.as_deref(), None));
        let auth_method = fields
            .get("authMethod")
            .and_then(PrefValue::as_i64)
            .map(thunderbird_auth_method_name);
        let socket_type = fields
            .get("socketType")
            .and_then(PrefValue::as_i64)
            .map(thunderbird_socket_type_name);
        let account_name = fields
            .get("name")
            .and_then(PrefValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        out.push(PrefsServerConfig {
            protocol,
            server_host: server_host.to_owned(),
            server_port,
            username,
            email,
            auth_method,
            socket_type,
            account_name,
        });
    }

    for (smtp_id, fields) in smtp_servers {
        let Some(server_host) = fields
            .get("hostname")
            .and_then(PrefValue::as_str)
            .map(str::trim)
            .filter(|h| !h.is_empty())
        else {
            continue;
        };
        let server_port = fields
            .get("port")
            .and_then(PrefValue::as_i64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0);
        let username = fields
            .get("username")
            .and_then(PrefValue::as_str)
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(str::to_owned);
        let email = smtp_to_email
            .get(&smtp_id)
            .cloned()
            .or_else(|| infer_email(username.as_deref(), None));
        let auth_method = fields
            .get("authMethod")
            .and_then(PrefValue::as_i64)
            .map(thunderbird_auth_method_name);
        let socket_type = fields
            .get("try_ssl")
            .and_then(PrefValue::as_i64)
            .map(thunderbird_socket_type_name);
        let account_name = fields
            .get("description")
            .and_then(PrefValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        out.push(PrefsServerConfig {
            protocol: MailProtocol::Smtp,
            server_host: server_host.to_owned(),
            server_port,
            username,
            email,
            auth_method,
            socket_type,
            account_name,
        });
    }

    out
}

fn thunderbird_auth_method_name(code: i64) -> String {
    match code {
        1 => "none".to_owned(),
        3 => "password_cleartext".to_owned(),
        4 => "password_encrypted".to_owned(),
        5 => "kerberos_gssapi".to_owned(),
        6 => "ntlm".to_owned(),
        7 => "tls_client_cert".to_owned(),
        10 => "oauth2".to_owned(),
        other => format!("code_{other}"),
    }
}

fn thunderbird_socket_type_name(code: i64) -> String {
    match code {
        0 => "plain".to_owned(),
        1 => "try_starttls".to_owned(),
        2 => "starttls".to_owned(),
        3 => "ssl_tls".to_owned(),
        other => format!("code_{other}"),
    }
}

fn parse_user_prefs(input: &str) -> BTreeMap<String, PrefValue> {
    let mut map = BTreeMap::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        // Skip whitespace and comments
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"//") {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }

        if bytes[i..].starts_with(b"user_pref") {
            let mut cur = i + b"user_pref".len();
            skip_ws(bytes, &mut cur);
            if cur < bytes.len() && bytes[cur] == b'(' {
                cur += 1;
                skip_ws(bytes, &mut cur);
                if let Some((key, after_key)) = parse_js_string(input, cur) {
                    cur = after_key;
                    skip_ws(bytes, &mut cur);
                    if cur < bytes.len() && bytes[cur] == b',' {
                        cur += 1;
                        skip_ws(bytes, &mut cur);
                        if let Some((val, after_val)) = parse_js_value(input, cur) {
                            cur = after_val;
                            skip_ws(bytes, &mut cur);
                            if cur < bytes.len() && bytes[cur] == b')' {
                                cur += 1;
                                if key.starts_with("mail.") {
                                    map.insert(key, val);
                                }
                                i = cur;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }

    map
}

fn skip_ws(bytes: &[u8], idx: &mut usize) {
    while *idx < bytes.len() && bytes[*idx].is_ascii_whitespace() {
        *idx += 1;
    }
}

fn parse_js_string(input: &str, start: usize) -> Option<(String, usize)> {
    let bytes = input.as_bytes();
    let quote = *bytes.get(start)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let mut i = start + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == quote {
            return Some((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            let esc = *bytes.get(i)?;
            match esc {
                b'"' => out.push('"'),
                b'\'' => out.push('\''),
                b'\\' => out.push('\\'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let hex_str = input.get(i + 1..i + 5)?;
                    let code = u32::from_str_radix(hex_str, 16).ok()?;
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    }
                    i += 4;
                }
                other => out.push(char::from(other)),
            }
            i += 1;
        } else {
            let ch = input[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

fn parse_js_value(input: &str, start: usize) -> Option<(PrefValue, usize)> {
    let bytes = input.as_bytes();
    let first = *bytes.get(start)?;
    if first == b'"' || first == b'\'' {
        let (s, next) = parse_js_string(input, start)?;
        return Some((PrefValue::Str(s), next));
    }
    if bytes[start..].starts_with(b"true") {
        return Some((PrefValue::Bool, start + 4));
    }
    if bytes[start..].starts_with(b"false") {
        return Some((PrefValue::Bool, start + 5));
    }
    if first == b'-' || first.is_ascii_digit() {
        let mut end = start + 1;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        let num = input[start..end].parse::<i64>().ok()?;
        return Some((PrefValue::Int(num), end));
    }
    None
}

#[allow(dead_code)]
fn _assert_path_ref(_p: &Path) {}
