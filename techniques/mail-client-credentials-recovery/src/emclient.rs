//! eM Client `accounts.dat` SQLite account & DPAPI credential parser.
//!
//! Opens a read-only temporary copy (including `-wal`/`-shm` companions when staged),
//! inspects `AccountData` and `AccountAddresses` tables, and decrypts DPAPI-protected
//! passwords (`CurrentUser` or `LocalMachine`) when matching master-key companions and
//! ephemeral recovery material are supplied.

use std::{
    collections::{BTreeMap, HashMap},
    sync::atomic::AtomicBool,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use zeroize::Zeroizing;

use crate::{
    DecryptionStatus, InputMessage, MailClient, MailCredentialRecord, MailProtocol, PluginError,
    RecoveryConfig, check_cancelled,
    dpapi::{DpapiOutcome, looks_like_dpapi_blob, recover_classic_dpapi_password},
    read_bounded_regular_file, stage_sqlite_readonly_copy,
};

const MAX_BLOB_BYTES: usize = 256 * 1024;

#[derive(Default)]
struct EmAccountDraft {
    account_id: Option<String>,
    account_name: Option<String>,
    email: Option<String>,
    protocol: Option<MailProtocol>,
    host: Option<String>,
    port: Option<u16>,
    username: Option<String>,
    password_blob: Option<Zeroizing<Vec<u8>>>,
    has_raw_password: bool,
}

pub fn parse_emclient_accounts(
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

    let profile_name = extract_emclient_profile(source_path);
    let addresses_by_account = read_account_addresses(&conn)?;

    let drafts = if table_exists(&conn, "AccountData")? {
        read_account_data(&conn, &addresses_by_account, config.max_records, cancelled)?
    } else {
        Vec::new()
    };

    let mut records = Vec::new();
    for draft in drafts {
        check_cancelled(cancelled)?;
        if records.len() >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }

        let email = draft
            .email
            .or_else(|| {
                draft
                    .account_id
                    .as_deref()
                    .and_then(|id| addresses_by_account.get(id).cloned())
            })
            .or_else(|| {
                draft
                    .username
                    .as_deref()
                    .filter(|u| u.contains('@'))
                    .map(str::to_owned)
            });

        let has_saved_password = draft.password_blob.is_some() || draft.has_raw_password;
        let mut password = None;
        let mut master_key_guid = None;

        let decryption_status = if let Some(blob) = draft.password_blob.as_deref() {
            match recover_classic_dpapi_password(blob, None, input, config, true, cancelled) {
                Ok(DpapiOutcome::Decrypted {
                    master_key_guid: guid,
                    password: secret,
                }) => {
                    master_key_guid = Some(guid);
                    password = Some(secret);
                    DecryptionStatus::Decrypted
                }
                Ok(DpapiOutcome::Locked {
                    master_key_guid: guid,
                }) => {
                    master_key_guid = Some(guid);
                    DecryptionStatus::Locked
                }
                Ok(DpapiOutcome::WrongPassword {
                    master_key_guid: guid,
                }) => {
                    master_key_guid = Some(guid);
                    DecryptionStatus::WrongPassword
                }
                Err(PluginError::Cancelled) => return Err(PluginError::Cancelled),
                Err(PluginError::InvalidContext) => return Err(PluginError::InvalidContext),
                Err(_) => DecryptionStatus::Locked,
            }
        } else if draft.has_raw_password {
            DecryptionStatus::Locked
        } else {
            DecryptionStatus::MetadataOnly
        };

        let protocol = draft.protocol.unwrap_or_else(|| {
            infer_protocol_from_port_or_host(draft.port, draft.host.as_deref())
        });

        records.push(MailCredentialRecord {
            client: MailClient::EmClient,
            decryption_status,
            protocol,
            server_host: draft.host,
            server_port: draft.port,
            email,
            username: draft.username,
            password,
            profile_name: profile_name.clone(),
            has_saved_password,
            master_key_guid,
            created_at: None,
            last_used_at: None,
            timestamp: None,
            auth_method: None,
            socket_type: None,
            openpgp_fingerprint: None,
            openpgp_decision: None,
            account_name: draft.account_name,
            operation: "offline eM Client accounts.dat credential recovery".to_owned(),
        });
    }

    Ok((records, primary_bytes))
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, PluginError> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND lower(name)=lower(?1)",
            [table],
            |row| row.get(0),
        )
        .map_err(|_| PluginError::Malformed)?;
    Ok(count > 0)
}

fn table_columns(conn: &Connection, table: &str) -> Result<Vec<String>, PluginError> {
    let sql = format!("PRAGMA table_info(\"{table}\")");
    let mut stmt = conn.prepare(&sql).map_err(|_| PluginError::Malformed)?;
    let mut rows = stmt.query([]).map_err(|_| PluginError::Malformed)?;
    let mut cols = Vec::new();
    while let Some(row) = rows.next().map_err(|_| PluginError::Malformed)? {
        let name: String = row.get(1).unwrap_or_default();
        if !name.is_empty() {
            cols.push(name);
        }
    }
    Ok(cols)
}

fn read_account_addresses(conn: &Connection) -> Result<HashMap<String, String>, PluginError> {
    let mut map = HashMap::new();
    if !table_exists(conn, "AccountAddresses")? {
        return Ok(map);
    }
    let cols = table_columns(conn, "AccountAddresses")?;
    let id_col = cols.iter().find(|c| {
        matches!(
            c.to_ascii_lowercase().as_str(),
            "parentid" | "accountid" | "account_id" | "accountuid" | "id"
        )
    });
    let addr_col = cols.iter().find(|c| {
        matches!(
            c.to_ascii_lowercase().as_str(),
            "address" | "email" | "emailaddress" | "mail"
        )
    });
    let (Some(id_col), Some(addr_col)) = (id_col, addr_col) else {
        return Ok(map);
    };

    let sql = format!("SELECT \"{id_col}\", \"{addr_col}\" FROM AccountAddresses");
    let mut stmt = conn.prepare(&sql).map_err(|_| PluginError::Malformed)?;
    let mut rows = stmt.query([]).map_err(|_| PluginError::Malformed)?;
    while let Some(row) = rows.next().map_err(|_| PluginError::Malformed)? {
        let id = value_ref_to_string(row.get_ref_unwrap(0));
        let addr = value_ref_to_string(row.get_ref_unwrap(1));
        if let (Some(id), Some(addr)) = (id, addr) {
            if !id.is_empty() && !addr.is_empty() {
                map.entry(id).or_insert(addr);
            }
        }
    }
    Ok(map)
}

fn read_account_data(
    conn: &Connection,
    addresses: &HashMap<String, String>,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<EmAccountDraft>, PluginError> {
    let cols = table_columns(conn, "AccountData")?;
    if cols.is_empty() {
        return Ok(Vec::new());
    }
    let lower_cols: Vec<String> = cols.iter().map(|c| c.to_ascii_lowercase()).collect();

    // Detect key-value (EAV) layout: has key/name + value columns and no direct host/server column
    let has_kv_key = lower_cols.iter().any(|c| matches!(c.as_str(), "name" | "key" | "property"));
    let has_kv_val = lower_cols.iter().any(|c| c == "value");
    let has_direct_host = lower_cols
        .iter()
        .any(|c| matches!(c.as_str(), "host" | "server" | "server_host" | "hostname"));

    if has_kv_key && has_kv_val && !has_direct_host {
        read_account_data_eav(conn, &cols, addresses, max_records, cancelled)
    } else {
        read_account_data_relational(conn, &cols, max_records, cancelled)
    }
}

fn read_account_data_eav(
    conn: &Connection,
    cols: &[String],
    addresses: &HashMap<String, String>,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<EmAccountDraft>, PluginError> {
    let id_col = cols
        .iter()
        .find(|c| {
            matches!(
                c.to_ascii_lowercase().as_str(),
                "parentid" | "accountid" | "account_id" | "accountuid" | "id"
            )
        })
        .ok_or(PluginError::Malformed)?;
    let key_col = cols
        .iter()
        .find(|c| matches!(c.to_ascii_lowercase().as_str(), "name" | "key" | "property"))
        .ok_or(PluginError::Malformed)?;
    let val_col = cols
        .iter()
        .find(|c| c.to_ascii_lowercase() == "value")
        .ok_or(PluginError::Malformed)?;

    let sql = format!("SELECT \"{id_col}\", \"{key_col}\", \"{val_col}\" FROM AccountData");
    let mut stmt = conn.prepare(&sql).map_err(|_| PluginError::Malformed)?;
    let mut rows = stmt.query([]).map_err(|_| PluginError::Malformed)?;

    let mut grouped: BTreeMap<String, EmAccountDraft> = BTreeMap::new();
    while let Some(row) = rows.next().map_err(|_| PluginError::Malformed)? {
        check_cancelled(cancelled)?;
        let Some(acct_id) = value_ref_to_string(row.get_ref_unwrap(0)) else {
            continue;
        };
        let Some(key) = value_ref_to_string(row.get_ref_unwrap(1)) else {
            continue;
        };
        if !grouped.contains_key(&acct_id) && grouped.len() >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }
        let draft = grouped.entry(acct_id.clone()).or_insert_with(|| EmAccountDraft {
            account_id: Some(acct_id.clone()),
            email: addresses.get(&acct_id).cloned(),
            ..Default::default()
        });

        let val_ref = row.get_ref_unwrap(2);
        apply_emclient_field(draft, &key, val_ref);
    }

    Ok(grouped.into_values().collect())
}

fn read_account_data_relational(
    conn: &Connection,
    cols: &[String],
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<EmAccountDraft>, PluginError> {
    let select_list = cols
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("SELECT {select_list} FROM AccountData");
    let mut stmt = conn.prepare(&sql).map_err(|_| PluginError::Malformed)?;
    let mut rows = stmt.query([]).map_err(|_| PluginError::Malformed)?;

    let mut drafts = Vec::new();
    while let Some(row) = rows.next().map_err(|_| PluginError::Malformed)? {
        check_cancelled(cancelled)?;
        if drafts.len() >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }
        let mut draft = EmAccountDraft::default();
        for (idx, col) in cols.iter().enumerate() {
            let val_ref = row.get_ref_unwrap(idx);
            apply_emclient_field(&mut draft, col, val_ref);
        }
        if draft.host.is_some()
            || draft.email.is_some()
            || draft.username.is_some()
            || draft.password_blob.is_some()
            || draft.has_raw_password
        {
            drafts.push(draft);
        }
    }
    Ok(drafts)
}

fn apply_emclient_field(draft: &mut EmAccountDraft, field: &str, val: ValueRef<'_>) {
    let lower = field.to_ascii_lowercase();
    match lower.as_str() {
        "id" | "accountid" | "account_id" | "parentid" | "accountuid" => {
            if draft.account_id.is_none() {
                draft.account_id = value_ref_to_string(val);
            }
        }
        "accountname" | "account_name" | "displayname" | "display_name" => {
            draft.account_name = value_ref_to_string(val);
        }
        "email" | "address" | "emailaddress" | "mail" => {
            if let Some(s) = value_ref_to_string(val) {
                draft.email = Some(s);
            }
        }
        "host" | "server" | "server_host" | "hostname" | "imaphost" | "smtphost" | "pop3host" => {
            if let Some(s) = value_ref_to_string(val) {
                draft.host = Some(s);
                if lower == "imaphost" && draft.protocol.is_none() {
                    draft.protocol = Some(MailProtocol::Imap);
                } else if lower == "smtphost" && draft.protocol.is_none() {
                    draft.protocol = Some(MailProtocol::Smtp);
                } else if lower == "pop3host" && draft.protocol.is_none() {
                    draft.protocol = Some(MailProtocol::Pop3);
                }
            }
        }
        "port" | "server_port" => {
            draft.port = value_ref_to_u16(val);
        }
        "protocol" | "type" | "accounttype" | "servicetype" => {
            if let Some(s) = value_ref_to_string(val) {
                if let Some(p) = parse_protocol_name(&s) {
                    draft.protocol = Some(p);
                }
            }
        }
        "username" | "user" | "login" | "accountuser" => {
            if let Some(s) = value_ref_to_string(val) {
                draft.username = Some(s);
            }
        }
        "password" | "passwordblob" | "password_blob" | "encryptedpassword" | "pwd" => {
            if let Some(blob) = extract_dpapi_blob_from_value(val) {
                draft.password_blob = Some(blob);
                draft.has_raw_password = true;
            } else if !matches!(val, ValueRef::Null) {
                let non_empty = match val {
                    ValueRef::Blob(b) => !b.is_empty(),
                    ValueRef::Text(t) => !t.is_empty(),
                    _ => false,
                };
                if non_empty {
                    draft.has_raw_password = true;
                }
            }
        }
        _ => {}
    }
}

fn extract_dpapi_blob_from_value(val: ValueRef<'_>) -> Option<Zeroizing<Vec<u8>>> {
    match val {
        ValueRef::Blob(bytes) if bytes.len() <= MAX_BLOB_BYTES => {
            if looks_like_dpapi_blob(bytes) {
                return Some(Zeroizing::new(bytes.to_vec()));
            }
            // Some eM Client builds store base64 ASCII inside a BLOB column
            if let Ok(text) = std::str::from_utf8(bytes) {
                return decode_dpapi_text(text);
            }
            None
        }
        ValueRef::Text(bytes) if bytes.len() <= MAX_BLOB_BYTES * 2 => {
            let text = std::str::from_utf8(bytes).ok()?;
            decode_dpapi_text(text)
        }
        _ => None,
    }
}

fn decode_dpapi_text(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let trimmed = text.trim();
    let payload = trimmed
        .strip_prefix("dpapi:")
        .or_else(|| trimmed.strip_prefix("DPAPI:"))
        .unwrap_or(trimmed);
    if payload.is_empty() {
        return None;
    }
    if let Ok(decoded) = BASE64.decode(payload) {
        if looks_like_dpapi_blob(&decoded) {
            return Some(Zeroizing::new(decoded));
        }
    }
    if payload.len() % 2 == 0 && payload.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(decoded) = hex::decode(payload) {
            if looks_like_dpapi_blob(&decoded) {
                return Some(Zeroizing::new(decoded));
            }
        }
    }
    None
}

fn value_ref_to_string(val: ValueRef<'_>) -> Option<String> {
    let s = match val {
        ValueRef::Text(b) => std::str::from_utf8(b).ok()?.trim().to_owned(),
        ValueRef::Integer(n) => n.to_string(),
        _ => return None,
    };
    (!s.is_empty()).then_some(s)
}

fn value_ref_to_u16(val: ValueRef<'_>) -> Option<u16> {
    match val {
        ValueRef::Integer(n) => u16::try_from(n).ok().filter(|&p| p > 0),
        ValueRef::Text(b) => std::str::from_utf8(b)
            .ok()?
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0),
        _ => None,
    }
}

fn parse_protocol_name(raw: &str) -> Option<MailProtocol> {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("imap") {
        Some(MailProtocol::Imap)
    } else if lower.contains("smtp") {
        Some(MailProtocol::Smtp)
    } else if lower.contains("pop") {
        Some(MailProtocol::Pop3)
    } else if lower.contains("oauth") {
        Some(MailProtocol::OAuth2)
    } else if lower.contains("http") || lower.contains("ews") || lower.contains("exchange") || lower.contains("caldav") || lower.contains("carddav") {
        Some(MailProtocol::Http)
    } else {
        None
    }
}

fn infer_protocol_from_port_or_host(port: Option<u16>, host: Option<&str>) -> MailProtocol {
    match port {
        Some(143 | 993) => return MailProtocol::Imap,
        Some(25 | 465 | 587) => return MailProtocol::Smtp,
        Some(110 | 995) => return MailProtocol::Pop3,
        Some(80 | 443) => return MailProtocol::Http,
        _ => {}
    }
    if let Some(h) = host {
        let lower = h.to_ascii_lowercase();
        if lower.starts_with("smtp.") {
            return MailProtocol::Smtp;
        }
        if lower.starts_with("pop.") || lower.starts_with("pop3.") {
            return MailProtocol::Pop3;
        }
        if lower.starts_with("http://") || lower.starts_with("https://") {
            return MailProtocol::Http;
        }
    }
    MailProtocol::Imap
}

fn extract_emclient_profile(source_path: &str) -> Option<String> {
    let normalized = source_path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    for (idx, part) in parts.iter().enumerate() {
        if part.eq_ignore_ascii_case("eM Client") {
            if let Some(next) = parts.get(idx + 1) {
                if !next.eq_ignore_ascii_case("accounts.dat") {
                    return Some((*next).to_owned());
                }
            }
        }
    }
    None
}
