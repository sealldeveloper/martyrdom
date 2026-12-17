use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    io::{Cursor, Read},
    sync::{Arc, atomic::AtomicBool},
};

use chrono::{DateTime, Utc};
use plist::{Dictionary, Value as PlistValue};
use serde_json::{Map, Value, json};

use crate::{
    ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    context::{ClientKind, Emitter, MailContext},
    message::{IndexedMessage, MessageState, Occurrence, emit_indexed_message, emit_rfc_message},
    model::source_path,
    sqlite::{ReadOnlySqlite, find, find_table, read_table, row_id, scalar},
};

pub fn parse_accounts(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let bytes = read_bytes(input, config.max_input_bytes, &cancelled)?;
    stats.bytes_read += bytes.len() as u64;
    let plist = PlistValue::from_reader(Cursor::new(&bytes))?;
    let context = MailContext::infer(input, ClientKind::AppleMail);
    let mut emitter = Emitter::new(input, config, sink, stats);
    emitter.base_context(&context, "Apple Mail/Accounts.plist")?;
    let mut dictionaries = Vec::new();
    collect_dicts(&plist, &mut dictionaries, 0);
    let mut emitted = HashSet::new();
    for (index, dict) in dictionaries.into_iter().enumerate() {
        let addresses = plist_strings(
            dict,
            &["EmailAddresses", "EmailAddress", "AccountEmailAddress"],
        );
        let hostname = plist_string(
            dict,
            &[
                "Hostname",
                "HostName",
                "ServerName",
                "IMAPServerName",
                "SMTPServerName",
            ],
        );
        let display = plist_string(
            dict,
            &["AccountName", "DisplayName", "FullUserName", "Description"],
        );
        let key = plist_string(
            dict,
            &["AccountUUID", "UniqueId", "AccountID", "Identifier"],
        )
        .or_else(|| addresses.first().cloned())
        .or_else(|| hostname.clone());
        let Some(key) = key else { continue };
        if addresses.is_empty() && hostname.is_none() {
            continue;
        }
        let account_id = emitter.account(
            &context,
            &key,
            display.as_deref(),
            &addresses,
            hostname.as_deref(),
            "Apple Mail/Accounts.plist",
            &format!("plist:dictionary={index}"),
        )?;
        if emitted.insert(account_id.clone()) {
            for address in &addresses {
                let identity_id = emitter.identity(
                    &context,
                    Some(&account_id),
                    address,
                    display.as_deref(),
                    "Apple Mail/Accounts.plist",
                    &format!("plist:dictionary={index}"),
                )?;
                if !identity_id.is_empty() {
                    emitter.relationship(
                        &context,
                        "account_uses_identity",
                        &account_id,
                        &identity_id,
                        "Apple Mail/Accounts.plist",
                        &format!("plist:dictionary={index}"),
                    )?;
                }
            }
        }
    }
    Ok(())
}

pub fn parse_emlx(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let bytes = read_bytes(input, config.max_input_bytes, &cancelled)?;
    stats.bytes_read += bytes.len() as u64;
    let newline = bytes
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or_else(|| PluginError::Malformed("EMLX length line is missing".into()))?;
    let length_text = std::str::from_utf8(&bytes[..newline])
        .map_err(|_| PluginError::Malformed("EMLX length is not UTF-8 decimal".into()))?
        .trim();
    let message_length = length_text
        .parse::<usize>()
        .map_err(|_| PluginError::Malformed("EMLX length is not decimal".into()))?;
    let start = newline + 1;
    let end = start
        .checked_add(message_length)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| PluginError::Malformed("EMLX message length exceeds the file".into()))?;
    if message_length as u64 > config.max_message_bytes {
        return Err(PluginError::MessageTooLarge {
            actual: message_length as u64,
            limit: config.max_message_bytes,
        });
    }
    let context = MailContext::infer(input, ClientKind::AppleMail);
    let mut emitter = Emitter::new(input, config, sink, stats);
    emitter.base_context(&context, "Apple Mail/EMLX")?;
    let account_id = if let Some(account) = context.account_hint.as_deref() {
        Some(emitter.account(
            &context,
            account,
            Some(account),
            &[],
            None,
            "Apple Mail/EMLX",
            "path-derived-account",
        )?)
    } else {
        None
    };
    let folder_name = context
        .folder_hint
        .clone()
        .unwrap_or_else(|| "Messages".into());
    let folder_id = emitter.folder(
        &context,
        account_id.as_deref(),
        &folder_name,
        Some(&folder_name),
        "Apple Mail/EMLX",
        "path-derived-folder",
    )?;
    let metadata = parse_emlx_metadata(&bytes[end..]);
    let flags = metadata
        .as_ref()
        .and_then(|dict| plist_integer(dict.get("flags")));
    let mut raw_state = Map::new();
    if let Some(flags) = flags {
        raw_state.insert("apple_mail_flags".into(), json!(flags.to_string()));
    }
    if let Some(dict) = metadata.as_ref() {
        for key in ["remote-id", "original-mailbox", "date-received"] {
            if let Some(value) = plist_scalar(dict.get(key)) {
                raw_state.insert(key.replace('-', "_"), json!(value));
            }
        }
    }
    let state = MessageState {
        account_id,
        folder_id: Some(folder_id),
        folder_name: Some(folder_name),
        read: flags.map(|value| value & 1 != 0),
        deleted: flags.map(|value| value & 2 != 0),
        flagged: flags.map(|value| value & 16 != 0),
        draft: flags.map(|value| value & 64 != 0),
        raw_state,
        ..Default::default()
    };
    let occurrence = Occurrence {
        locator: "emlx:rfc5322".into(),
        byte_offset: Some(start as u64),
        byte_length: Some(message_length as u64),
        message_sha256: Some(crate::model::sha256_hex(&bytes[start..end])),
    };
    emit_rfc_message(
        &bytes[start..end],
        &context,
        "Apple Mail/EMLX",
        &[occurrence],
        state,
        &mut emitter,
    )?;
    Ok(())
}

pub fn parse_envelope(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let database = ReadOnlySqlite::open(input, config, cancelled.clone(), stats, "Envelope Index")?;
    let context = MailContext::infer(input, ClientKind::AppleMail);
    let mut emitter = Emitter::new(input, config, sink, stats);
    emitter.base_context(&context, "Apple Mail/Envelope Index")?;
    let addresses = load_lookup(
        &database.connection,
        "addresses",
        &["address", "email"],
        config,
        &cancelled,
    )?;
    let subjects = load_lookup(
        &database.connection,
        "subjects",
        &["subject"],
        config,
        &cancelled,
    )?;
    let mailboxes = load_lookup(
        &database.connection,
        "mailboxes",
        &["url", "path", "name"],
        config,
        &cancelled,
    )?;
    let recipients = load_recipients(&database.connection, &addresses, config, &cancelled)?;
    let table = find_table(&database.connection, "messages")?
        .ok_or_else(|| PluginError::Malformed("Envelope Index has no messages table".into()))?;
    let rows = read_table(
        &database.connection,
        &table,
        config.max_sqlite_rows.min(config.max_messages),
        config.max_text_chars,
        &cancelled,
    )?;
    let total = rows.len() as u64;
    let mut grouped: BTreeMap<String, IndexedMessage> = BTreeMap::new();
    for (index, row) in rows.into_iter().enumerate() {
        let rowid = row_id(&row);
        let message_id = scalar(find(
            &row,
            &["message_id", "messageID", "header_message_id"],
        ))
        .map(|value| value.trim().trim_matches(['<', '>']).to_ascii_lowercase())
        .filter(|value| !value.is_empty());
        let dedupe = message_id
            .as_ref()
            .map(|value| format!("message-id:{value}"))
            .unwrap_or_else(|| format!("apple-envelope:{}:{rowid}", source_path(input)));
        let mailbox = scalar(find(&row, &["mailbox", "mailbox_id"]))
            .and_then(|id| mailboxes.get(&id).cloned())
            .or_else(|| context.folder_hint.clone());
        let account_key = mailbox
            .as_deref()
            .and_then(apple_account_from_mailbox)
            .or_else(|| context.account_hint.clone());
        let account_id = if let Some(account) = account_key.as_deref() {
            Some(emitter.account(
                &context,
                account,
                Some(account),
                &[],
                None,
                "Apple Mail/Envelope Index",
                &format!("sqlite:table={table};rowid={rowid}"),
            )?)
        } else {
            None
        };
        let folder_id = if let Some(folder) = mailbox.as_deref() {
            Some(emitter.folder(
                &context,
                account_id.as_deref(),
                folder,
                Some(folder),
                "Apple Mail/Envelope Index",
                &format!("sqlite:table={table};rowid={rowid}"),
            )?)
        } else {
            None
        };
        let sender = scalar(find(&row, &["sender", "sender_id"])).and_then(|value| {
            addresses
                .get(&value)
                .cloned()
                .or_else(|| value.contains('@').then_some(value))
        });
        let subject = scalar(find(&row, &["subject", "subject_id"]))
            .and_then(|value| subjects.get(&value).cloned().or(Some(value)));
        let raw_date = scalar(find(&row, &["date_sent", "date_received", "date"]));
        let (timestamp, evidence) = raw_date
            .as_deref()
            .map(normalize_apple_time)
            .unwrap_or((None, None));
        let flags = scalar(find(&row, &["flags"])).and_then(|value| value.parse::<u64>().ok());
        let mut raw_state = Map::new();
        if let Some(value) = flags {
            raw_state.insert("apple_mail_flags".into(), json!(value.to_string()));
        }
        let recipients_for = recipients.get(&rowid).cloned().unwrap_or_default();
        let mut source_attributes = Map::new();
        for (field, target) in [
            ("document_id", "document_id"),
            ("remote_id", "remote_id"),
            ("conversation_id", "conversation_id"),
        ] {
            if let Some(value) = scalar(find(&row, &[field])) {
                source_attributes.insert(target.into(), json!(value));
            }
        }
        let item = grouped
            .entry(dedupe.clone())
            .or_insert_with(|| IndexedMessage {
                dedupe_key: dedupe,
                message_id: message_id.clone(),
                subject,
                timestamp: timestamp.clone(),
                timestamp_evidence: evidence.clone(),
                sender,
                recipients: recipients_for,
                size: scalar(find(&row, &["size"])),
                state: MessageState {
                    account_id,
                    folder_id,
                    folder_name: mailbox,
                    thread_id: scalar(find(&row, &["conversation_id", "thread_id"])),
                    read: flags.map(|value| value & 1 != 0),
                    deleted: flags.map(|value| value & 2 != 0),
                    flagged: flags.map(|value| value & 16 != 0),
                    draft: flags.map(|value| value & 64 != 0),
                    raw_state,
                },
                occurrence_locators: Vec::new(),
                source_attributes,
            });
        item.occurrence_locators
            .push(format!("sqlite:table={table};rowid={rowid}"));
        emitter.stats.records_seen += 1;
        let complete = index as u64 + 1;
        if complete % config.progress_interval == 0 || complete == total {
            emitter.progress(complete, Some(total), "Reading Apple Mail envelope index")?;
        }
    }
    for (_, message) in grouped {
        emit_indexed_message(message, &context, "Apple Mail/Envelope Index", &mut emitter)?;
    }
    Ok(())
}

fn load_lookup(
    connection: &rusqlite::Connection,
    table_name: &str,
    value_fields: &[&str],
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<HashMap<String, String>, PluginError> {
    let Some(table) = find_table(connection, table_name)? else {
        return Ok(HashMap::new());
    };
    let mut output = HashMap::new();
    for row in read_table(
        connection,
        &table,
        config.max_sqlite_rows,
        config.max_text_chars,
        cancelled,
    )? {
        if let (Some(id), Some(value)) = (
            scalar(find(&row, &["id", "ROWID", "__pm_rowid"])),
            scalar(find(&row, value_fields)),
        ) {
            output.insert(id, value);
        }
    }
    Ok(output)
}
fn load_recipients(
    connection: &rusqlite::Connection,
    addresses: &HashMap<String, String>,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<HashMap<String, Vec<String>>, PluginError> {
    let Some(table) = find_table(connection, "recipients")? else {
        return Ok(HashMap::new());
    };
    let mut output: HashMap<String, Vec<String>> = HashMap::new();
    for row in read_table(
        connection,
        &table,
        config.max_sqlite_rows,
        config.max_text_chars,
        cancelled,
    )? {
        let Some(message) = scalar(find(&row, &["message_id", "message", "messageID"])) else {
            continue;
        };
        let Some(address_key) = scalar(find(&row, &["address_id", "address", "addressID"])) else {
            continue;
        };
        let address = addresses
            .get(&address_key)
            .cloned()
            .or_else(|| address_key.contains('@').then_some(address_key));
        if let Some(address) = address {
            output.entry(message).or_default().push(address);
        }
    }
    Ok(output)
}
fn apple_account_from_mailbox(value: &str) -> Option<String> {
    let normalized = value.replace('\\', "/");
    if let Some((_, rest)) = normalized.split_once("/Mail/") {
        return rest
            .split('/')
            .find(|part| !part.is_empty() && !part.starts_with('V'))
            .map(ToOwned::to_owned);
    }
    if let Some((_, rest)) = normalized.split_once("://") {
        return rest.split('/').next().map(ToOwned::to_owned);
    }
    None
}
fn normalize_apple_time(raw: &str) -> (Option<String>, Option<Value>) {
    let Ok(value) = raw.parse::<f64>() else {
        return (
            None,
            Some(
                json!({"raw":raw,"epoch":"apple-2001","unit":"unknown","normalizedUtc":Value::Null}),
            ),
        );
    };
    if !value.is_finite() {
        return (None, None);
    }
    let unix = value + 978_307_200_f64;
    let seconds = unix.trunc() as i64;
    let nanos = ((unix.fract().abs()) * 1_000_000_000_f64).round() as u32;
    let normalized = DateTime::<Utc>::from_timestamp(seconds, nanos.min(999_999_999))
        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true));
    (
        normalized.clone(),
        Some(json!({"raw":raw,"epoch":"apple-2001","unit":"seconds","normalizedUtc":normalized})),
    )
}
fn parse_emlx_metadata(bytes: &[u8]) -> Option<Dictionary> {
    let trimmed = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .map(|index| &bytes[index..])?;
    PlistValue::from_reader(Cursor::new(trimmed))
        .ok()?
        .into_dictionary()
}
fn collect_dicts<'a>(value: &'a PlistValue, output: &mut Vec<&'a Dictionary>, depth: usize) {
    if depth > 32 {
        return;
    }
    match value {
        PlistValue::Dictionary(dict) => {
            output.push(dict);
            for value in dict.values() {
                collect_dicts(value, output, depth + 1)
            }
        }
        PlistValue::Array(values) => {
            for value in values {
                collect_dicts(value, output, depth + 1)
            }
        }
        _ => {}
    }
}
fn plist_string(dict: &Dictionary, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| plist_scalar(dict.get(*key)))
}
fn plist_strings(dict: &Dictionary, keys: &[&str]) -> Vec<String> {
    let mut output = Vec::new();
    for key in keys {
        match dict.get(*key) {
            Some(PlistValue::Array(values)) => {
                for value in values {
                    if let Some(value) = plist_scalar(Some(value)) {
                        if value.contains('@') && !output.contains(&value) {
                            output.push(value)
                        }
                    }
                }
            }
            value => {
                if let Some(value) = plist_scalar(value) {
                    if value.contains('@') && !output.contains(&value) {
                        output.push(value)
                    }
                }
            }
        }
    }
    output
}
fn plist_scalar(value: Option<&PlistValue>) -> Option<String> {
    match value? {
        PlistValue::String(value) => Some(value.clone()),
        PlistValue::Integer(value) => Some(value.to_string()),
        PlistValue::Boolean(value) => Some(value.to_string()),
        PlistValue::Real(value) => Some(value.to_string()),
        _ => None,
    }
}
fn plist_integer(value: Option<&PlistValue>) -> Option<u64> {
    match value? {
        PlistValue::Integer(value) => value.as_unsigned(),
        PlistValue::String(value) => value.parse().ok(),
        _ => None,
    }
}
fn read_bytes(
    input: &InputMessage,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<Vec<u8>, PluginError> {
    let metadata = std::fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::Malformed(
            "mail evidence is not a regular file".into(),
        ));
    }
    if metadata.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit,
        });
    }
    let mut file = File::open(&input.staged_path)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..count]);
        if bytes.len() as u64 > limit {
            return Err(PluginError::InputTooLarge {
                actual: bytes.len() as u64,
                limit,
            });
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::normalize_apple_time;
    #[test]
    fn apple_epoch_is_explicit() {
        let (normalized, evidence) = normalize_apple_time("0");
        assert_eq!(normalized.as_deref(), Some("2001-01-01T00:00:00Z"));
        assert_eq!(evidence.unwrap()["raw"], "0");
    }
}
