use std::{
    collections::{BTreeMap, HashMap},
    fs::File,
    io::Read,
    sync::{Arc, atomic::AtomicBool},
};

use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};

use crate::{
    ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    context::{ClientKind, Emitter, MailContext},
    message::{
        IndexedMessage, MessageState, Occurrence, emit_indexed_message, emit_rfc_message,
        message_key_from_bytes,
    },
    model::source_path,
    sqlite::{ReadOnlySqlite, find, find_table, read_table, row_id, scalar},
};

pub fn parse_prefs(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let text = read_text(input, config.max_input_bytes, &cancelled)?;
    stats.bytes_read += text.len() as u64;
    let context = MailContext::infer(input, ClientKind::Thunderbird);
    let mut emitter = Emitter::new(input, config, sink, stats);
    emitter.base_context(&context, "Thunderbird/prefs.js")?;
    let preferences = parse_preferences(&text, config.max_text_chars);
    let account_keys = list_value(preferences.get("mail.accountmanager.accounts"));
    for account_key in account_keys {
        let server_key = preferences
            .get(&format!("mail.account.{account_key}.server"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let identity_keys =
            list_value(preferences.get(&format!("mail.account.{account_key}.identities")));
        let display = preferences
            .get(&format!("mail.server.{server_key}.name"))
            .and_then(Value::as_str);
        let hostname = preferences
            .get(&format!("mail.server.{server_key}.hostname"))
            .and_then(Value::as_str);
        let mut addresses = Vec::new();
        for identity_key in &identity_keys {
            if let Some(address) = preferences
                .get(&format!("mail.identity.{identity_key}.useremail"))
                .and_then(Value::as_str)
            {
                addresses.push(address.to_owned());
            }
        }
        let mut account_preferences = BTreeMap::new();
        let account_prefix = format!("mail.account.{account_key}.");
        let server_prefix = (!server_key.is_empty()).then(|| format!("mail.server.{server_key}."));
        let identity_prefixes = identity_keys
            .iter()
            .map(|identity_key| format!("mail.identity.{identity_key}."))
            .collect::<Vec<_>>();
        for (key, value) in &preferences {
            let matches_account = key.starts_with(&account_prefix)
                || server_prefix
                    .as_deref()
                    .is_some_and(|prefix| key.starts_with(prefix))
                || identity_prefixes
                    .iter()
                    .any(|prefix| key.starts_with(prefix));
            if matches_account {
                account_preferences.insert(key.clone(), value.clone());
            }
        }
        let account_preferences = Map::from_iter(account_preferences);
        let account_id = emitter.account_with_preferences(
            &context,
            &account_key,
            display,
            &addresses,
            hostname,
            Some(account_preferences),
            "Thunderbird/prefs.js",
            &format!("preference:mail.account.{account_key}"),
        )?;
        for identity_key in identity_keys {
            if let Some(address) = preferences
                .get(&format!("mail.identity.{identity_key}.useremail"))
                .and_then(Value::as_str)
            {
                let name = preferences
                    .get(&format!("mail.identity.{identity_key}.fullName"))
                    .and_then(Value::as_str);
                let identity_id = emitter.identity(
                    &context,
                    Some(&account_id),
                    address,
                    name,
                    "Thunderbird/prefs.js",
                    &format!("preference:mail.identity.{identity_key}"),
                )?;
                if !identity_id.is_empty() {
                    emitter.relationship(
                        &context,
                        "account_uses_identity",
                        &account_id,
                        &identity_id,
                        "Thunderbird/prefs.js",
                        &format!("preference:mail.identity.{identity_key}"),
                    )?;
                }
            }
        }
    }
    emitter.progress(
        preferences.len() as u64,
        Some(preferences.len() as u64),
        "Parsed Thunderbird account preferences",
    )?;
    Ok(())
}

pub fn parse_msf(
    input: &InputMessage,
    config: ParseConfig,
    _cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let context = MailContext::infer(input, ClientKind::Thunderbird);
    let mut emitter = Emitter::new(input, config, sink, stats);
    emitter.base_context(&context, "Thunderbird/MSF")?;
    let account_id = if let Some(account) = context.account_hint.as_deref() {
        Some(emitter.account(
            &context,
            account,
            Some(account),
            &[],
            Some(account),
            "Thunderbird/MSF",
            "path-derived-account",
        )?)
    } else {
        None
    };
    let source = source_path(input);
    let folder = source
        .strip_suffix(".msf")
        .unwrap_or(&source)
        .rsplit('/')
        .next()
        .unwrap_or("unknown");
    emitter.folder(
        &context,
        account_id.as_deref(),
        folder,
        Some(folder),
        "Thunderbird/MSF",
        "path-derived-folder",
    )?;
    emitter.warning("MSF_METADATA_ONLY","Thunderbird .msf indexes are used only to map the mailbox folder; message extraction requires the corresponding MBOX file or global-messages-db.sqlite")?;
    Ok(())
}

pub fn parse_mbox(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let bytes = read_bytes(input, config.max_input_bytes, &cancelled)?;
    stats.bytes_read += bytes.len() as u64;
    let entries = split_mbox(&bytes)?;
    let context = MailContext::infer(input, ClientKind::Thunderbird);
    let mut emitter = Emitter::new(input, config, sink, stats);
    emitter.base_context(&context, "Thunderbird/MBOX")?;
    let account_id = if let Some(account) = context.account_hint.as_deref() {
        Some(emitter.account(
            &context,
            account,
            Some(account),
            &[],
            Some(account),
            "Thunderbird/MBOX",
            "path-derived-account",
        )?)
    } else {
        None
    };
    let source_name = source_path(input);
    let folder_name = context
        .folder_hint
        .clone()
        .or_else(|| source_name.rsplit('/').next().map(ToOwned::to_owned))
        .unwrap_or_else(|| "mailbox".into());
    let folder_id = emitter.folder(
        &context,
        account_id.as_deref(),
        &folder_name,
        Some(&folder_name),
        "Thunderbird/MBOX",
        "path-derived-folder",
    )?;
    let mut groups: BTreeMap<String, (usize, Vec<Occurrence>)> = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        if index as u64 >= config.max_messages {
            return Err(PluginError::RecordLimit(config.max_messages));
        }
        let message = unquote_mboxrd(&bytes[entry.start..entry.end]);
        let key = message_key_from_bytes(&message);
        let occurrence = Occurrence {
            locator: format!("mbox:message={index}"),
            byte_offset: Some(entry.start as u64),
            byte_length: Some((entry.end - entry.start) as u64),
            message_sha256: Some(crate::model::sha256_hex(&message)),
        };
        groups
            .entry(key)
            .and_modify(|group| group.1.push(occurrence.clone()))
            .or_insert((index, vec![occurrence]));
    }
    let total = groups.len() as u64;
    for (index, (_, (first_index, occurrences))) in groups.into_iter().enumerate() {
        let entry = &entries[first_index];
        let message = unquote_mboxrd(&bytes[entry.start..entry.end]);
        let state = MessageState {
            account_id: account_id.clone(),
            folder_id: Some(folder_id.clone()),
            folder_name: Some(folder_name.clone()),
            ..Default::default()
        };
        match emit_rfc_message(
            &message,
            &context,
            "Thunderbird/MBOX",
            &occurrences,
            state,
            &mut emitter,
        ) {
            Ok(_) => {}
            Err(error) => {
                emitter.stats.skipped_records += 1;
                emitter.warning(
                    error.code(),
                    format!("MBOX message group {index} was skipped: {error}"),
                )?;
            }
        }
        let complete = index as u64 + 1;
        if complete % config.progress_interval == 0 || complete == total {
            emitter.progress(complete, Some(total), "Parsing Thunderbird mailbox")?;
        }
    }
    Ok(())
}

pub fn parse_gloda(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let database = ReadOnlySqlite::open(
        input,
        config,
        cancelled.clone(),
        stats,
        "global-messages-db.sqlite",
    )?;
    let context = MailContext::infer(input, ClientKind::Thunderbird);
    let mut emitter = Emitter::new(input, config, sink, stats);
    emitter.base_context(&context, "Thunderbird/Gloda")?;
    let mut identities = HashMap::new();
    if let Some(table) = find_table(&database.connection, "identities")? {
        for row in read_table(
            &database.connection,
            &table,
            config.max_sqlite_rows,
            config.max_text_chars,
            &cancelled,
        )? {
            let id = scalar(find(&row, &["id", "__pm_rowid"]));
            let value = scalar(find(&row, &["value", "email", "address"]));
            if let (Some(id), Some(value)) = (id, value) {
                if value.contains('@') {
                    identities.insert(id, value.clone());
                    emitter.identity(
                        &context,
                        None,
                        &value,
                        scalar(find(&row, &["description", "name"])).as_deref(),
                        "Thunderbird/Gloda",
                        &format!("sqlite:table={table};rowid={}", row_id(&row)),
                    )?;
                }
            }
        }
    }
    let mut folders = HashMap::new();
    if let Some(table) = find_table(&database.connection, "folderLocations")? {
        for row in read_table(
            &database.connection,
            &table,
            config.max_sqlite_rows,
            config.max_text_chars,
            &cancelled,
        )? {
            if let (Some(id), Some(uri)) = (
                scalar(find(&row, &["id", "__pm_rowid"])),
                scalar(find(&row, &["folderURI", "uri", "path"])),
            ) {
                folders.insert(id, uri);
            }
        }
    }
    let table = find_table(&database.connection, "messages")?.ok_or_else(|| {
        PluginError::Malformed("global-messages-db.sqlite has no messages table".into())
    })?;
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
        let header_id = scalar(find(&row, &["headerMessageID", "messageID", "message_id"]))
            .map(|value| value.trim().trim_matches(['<', '>']).to_ascii_lowercase())
            .filter(|value| !value.is_empty());
        let dedupe = header_id
            .as_ref()
            .map(|value| format!("message-id:{value}"))
            .unwrap_or_else(|| format!("thunderbird-gloda:{}:{}", source_path(input), rowid));
        let folder_key = scalar(find(&row, &["folderID", "folder_id"]))
            .and_then(|id| folders.get(&id).cloned())
            .or_else(|| context.folder_hint.clone());
        let account_id = folder_key
            .as_deref()
            .and_then(server_from_uri)
            .map(|server| context.account_id(&server));
        let folder_id = if let Some(folder) = folder_key.as_deref() {
            Some(emitter.folder(
                &context,
                account_id.as_deref(),
                folder,
                Some(folder),
                "Thunderbird/Gloda",
                &format!("sqlite:table={table};rowid={rowid}"),
            )?)
        } else {
            None
        };
        if let (Some(id), Some(server)) = (
            account_id.as_deref(),
            folder_key.as_deref().and_then(server_from_uri),
        ) {
            let emitted = emitter.account(
                &context,
                &server,
                Some(&server),
                &[],
                Some(&server),
                "Thunderbird/Gloda",
                &format!("sqlite:table={table};rowid={rowid}"),
            )?;
            debug_assert_eq!(id, emitted);
        }
        let sender = scalar(find(&row, &["sender", "author"])).and_then(|value| {
            identities
                .get(&value)
                .cloned()
                .or_else(|| value.contains('@').then_some(value))
        });
        let raw_date = scalar(find(&row, &["date", "dateReceived", "date_received"]));
        let (timestamp, timestamp_evidence) = raw_date
            .as_deref()
            .map(normalize_unix_time)
            .unwrap_or((None, None));
        let deleted =
            scalar(find(&row, &["deleted", "isDeleted"])).and_then(|value| parse_bool(&value));
        let mut source_attributes = Map::new();
        for (field, target) in [
            ("messageKey", "message_key"),
            ("conversationID", "conversation_id"),
            ("notability", "notability"),
        ] {
            if let Some(value) = scalar(find(&row, &[field])) {
                source_attributes.insert(target.into(), json!(value));
            }
        }
        let entry = grouped
            .entry(dedupe.clone())
            .or_insert_with(|| IndexedMessage {
                dedupe_key: dedupe,
                message_id: header_id.clone(),
                subject: scalar(find(&row, &["subject"])),
                timestamp: timestamp.clone(),
                timestamp_evidence: timestamp_evidence.clone(),
                sender: sender.clone(),
                recipients: Vec::new(),
                size: scalar(find(&row, &["size", "messageSize"])),
                state: MessageState {
                    account_id: account_id.clone(),
                    folder_id: folder_id.clone(),
                    folder_name: folder_key.clone(),
                    thread_id: scalar(find(&row, &["conversationID", "threadID"])),
                    deleted,
                    ..Default::default()
                },
                occurrence_locators: Vec::new(),
                source_attributes,
            });
        entry
            .occurrence_locators
            .push(format!("sqlite:table={table};rowid={rowid}"));
        emitter.stats.records_seen += 1;
        let complete = index as u64 + 1;
        if complete % config.progress_interval == 0 || complete == total {
            emitter.progress(complete, Some(total), "Reading Thunderbird message index")?;
        }
    }
    for (_, message) in grouped {
        emit_indexed_message(message, &context, "Thunderbird/Gloda", &mut emitter)?;
    }
    Ok(())
}

fn parse_preferences(text: &str, max_chars: usize) -> HashMap<String, Value> {
    let mut output = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        let Some(inner) = line
            .strip_prefix("user_pref(")
            .and_then(|value| value.strip_suffix(");"))
        else {
            continue;
        };
        let Some((raw_key, raw_value)) = split_once_unquoted(inner, ',') else {
            continue;
        };
        let Ok(key) = serde_json::from_str::<String>(raw_key.trim()) else {
            continue;
        };
        if !key.starts_with("mail.") {
            continue;
        }
        let raw = raw_value.trim();
        let value = match serde_json::from_str::<Value>(raw) {
            Ok(Value::String(text)) => Value::String(text.chars().take(max_chars).collect()),
            Ok(parsed) => parsed,
            Err(_) => Value::String(raw.chars().take(max_chars).collect()),
        };
        output.insert(key, value);
    }
    output
}
fn split_once_unquoted(value: &str, needle: char) -> Option<(&str, &str)> {
    let mut escaped = false;
    let mut quoted = false;
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            _ if ch == needle && !quoted => {
                return Some((&value[..index], &value[index + ch.len_utf8()..]));
            }
            _ => {}
        }
    }
    None
}
fn list_value(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_str)
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
fn server_from_uri(uri: &str) -> Option<String> {
    let (_, rest) = uri.split_once("://")?;
    let authority = rest.split('/').next()?;
    let host = authority.rsplit('@').next().unwrap_or(authority);
    (!host.is_empty()).then(|| host.to_owned())
}
fn parse_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}
fn normalize_unix_time(raw: &str) -> (Option<String>, Option<Value>) {
    let Ok(value) = raw.parse::<i128>() else {
        return (
            None,
            Some(json!({"raw":raw,"epoch":"unix","unit":"unknown","normalizedUtc":Value::Null})),
        );
    };
    let (seconds, nanos, unit) = if value.abs() > 100_000_000_000_000 {
        (
            value / 1_000_000,
            (value % 1_000_000) * 1_000,
            "microseconds",
        )
    } else if value.abs() > 100_000_000_000 {
        (value / 1_000, (value % 1_000) * 1_000_000, "milliseconds")
    } else {
        (value, 0, "seconds")
    };
    let normalized = DateTime::<Utc>::from_timestamp(seconds as i64, nanos as u32)
        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true));
    (
        normalized.clone(),
        Some(json!({"raw":raw,"epoch":"unix","unit":unit,"normalizedUtc":normalized})),
    )
}
fn read_text(
    input: &InputMessage,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<String, PluginError> {
    let bytes = read_bytes(input, limit, cancelled)?;
    match String::from_utf8(bytes) {
        Ok(text) => Ok(text),
        Err(error) => Ok(String::from_utf8_lossy(error.as_bytes()).into_owned()),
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
#[derive(Debug)]
struct MboxEntry {
    start: usize,
    end: usize,
}
fn split_mbox(bytes: &[u8]) -> Result<Vec<MboxEntry>, PluginError> {
    let mut separators = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        let end = bytes[start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|relative| start + relative + 1)
            .unwrap_or(bytes.len());
        let line = trim_line(&bytes[start..end]);
        if looks_like_separator(line) {
            separators.push((start, end));
        }
        start = end;
    }
    if separators.first().map(|entry| entry.0) != Some(0) {
        return Err(PluginError::Malformed(
            "Thunderbird MBOX does not begin with a valid From_ separator".into(),
        ));
    }
    Ok(separators
        .iter()
        .enumerate()
        .map(|(index, (_, message_start))| MboxEntry {
            start: *message_start,
            end: separators
                .get(index + 1)
                .map(|entry| entry.0)
                .unwrap_or(bytes.len()),
        })
        .collect())
}
fn looks_like_separator(line: &[u8]) -> bool {
    let Ok(line) = std::str::from_utf8(line) else {
        return false;
    };
    if !line.starts_with("From ") || line.len() > 4096 {
        return false;
    }
    let parts = line.split_whitespace().collect::<Vec<_>>();
    parts.len() >= 6
        && parts.iter().skip(2).any(|part| {
            part.bytes().filter(|byte| *byte == b':').count() == 2
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b':')
        })
}
fn trim_line(mut line: &[u8]) -> &[u8] {
    while line
        .last()
        .is_some_and(|byte| matches!(byte, b'\r' | b'\n'))
    {
        line = &line[..line.len() - 1]
    }
    line
}
fn unquote_mboxrd(bytes: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(bytes.len());
    let mut start = 0;
    while start < bytes.len() {
        let end = bytes[start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|relative| start + relative + 1)
            .unwrap_or(bytes.len());
        let line = &bytes[start..end];
        let leading = line.iter().take_while(|byte| **byte == b'>').count();
        if leading > 0 && line[leading..].starts_with(b"From ") {
            output.extend_from_slice(&line[1..])
        } else {
            output.extend_from_slice(line)
        }
        start = end;
    }
    output
}

#[cfg(test)]
mod tests {
    use super::{parse_preferences, server_from_uri};
    #[test]
    fn prefs_preserves_all_mail_keys_bounded() {
        let values = parse_preferences(
            "user_pref(\"mail.identity.id1.useremail\", \"a@example.test\");\nuser_pref(\"mail.server.s1.password\", \"secret\");\nuser_pref(\"mail.server.s1.oauth2.token\", \"abcdef123456\");",
            8,
        );
        assert_eq!(values["mail.identity.id1.useremail"], "a@exampl");
        assert_eq!(values["mail.server.s1.password"], "secret");
        assert_eq!(values["mail.server.s1.oauth2.token"], "abcdef12");
    }
    #[test]
    fn extracts_server() {
        assert_eq!(
            server_from_uri("imap://alice@mail.example.test/INBOX").as_deref(),
            Some("mail.example.test")
        );
    }
}
