//! Microsoft Outlook Windows Registry (`NTUSER.DAT`) mail account & DPAPI password parser.
//!
//! Walks:
//! - `Software\Microsoft\Office\*\Outlook\Profiles\*\9375CFF0413111d3B88A00104B2A6676\*`
//! - `Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\*\9375CFF0413111d3B88A00104B2A6676\*`
//!
//! Strips Outlook's leading `0x02` version prefix byte before classic User DPAPI parsing
//! and authenticated decryption.

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use notatin::{
    cell_key_node::CellKeyNode, cell_value::CellValue, parser::Parser,
    parser_builder::ParserBuilder,
};
use zeroize::Zeroizing;

use crate::{
    DecryptionStatus, InputMessage, MailClient, MailCredentialRecord, MailProtocol, PluginError,
    RecoveryConfig, check_cancelled,
    dpapi::{DpapiOutcome, looks_like_dpapi_blob, recover_classic_dpapi_password},
};

const OUTLOOK_ACCOUNTS_GUID: &str = "9375CFF0413111d3B88A00104B2A6676";
const OFFICE_PATH: &str = r"Software\Microsoft\Office";
const WMS_PROFILES_PATH: &str =
    r"Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles";

const MAX_VALUE_BYTES: usize = 128 * 1024;
const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LOGS: usize = 2;

/// Strip Outlook's leading `0x02` DPAPI version prefix byte if present, returning the raw
/// classic DPAPI blob slice.
pub fn strip_outlook_dpapi_prefix(raw: &[u8]) -> Option<&[u8]> {
    if raw.first() == Some(&0x02) && raw.len() > 1 && looks_like_dpapi_blob(&raw[1..]) {
        return Some(&raw[1..]);
    }
    if looks_like_dpapi_blob(raw) {
        return Some(raw);
    }
    if raw.first() == Some(&0x02) && raw.len() > 24 {
        return Some(&raw[1..]);
    }
    None
}

pub fn parse_outlook_ntuser(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
) -> Result<(Vec<MailCredentialRecord>, u64), PluginError> {
    check_cancelled(cancelled)?;
    let path = &input.staged_path;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::InputLimit);
    }
    let file_size = meta.len();
    if file_size > config.max_input_bytes {
        return Err(PluginError::InputLimit);
    }
    if file_size < 4096 {
        return Err(PluginError::Malformed);
    }

    {
        let mut f = File::open(path)?;
        let mut magic = [0u8; 4];
        f.read_exact(&mut magic)?;
        if &magic != b"regf" {
            return Err(PluginError::Malformed);
        }
    }

    let logs = collect_transaction_logs(&input.companions)?;
    let mut builder = ParserBuilder::from_path(path.to_path_buf());
    for log in logs {
        builder.with_transaction_log(log);
    }
    builder.recover_deleted(false);
    let mut parser = builder.build().map_err(|_| PluginError::Malformed)?;

    let mut records = Vec::new();

    // 1. Software\Microsoft\Office\<ver>\Outlook\Profiles\<profile>\9375CFF0413111d3B88A00104B2A6676\*
    check_cancelled(cancelled)?;
    if let Some(mut office) = parser
        .get_key(OFFICE_PATH, false)
        .map_err(|_| PluginError::Malformed)?
    {
        let versions = office.read_sub_keys(&mut parser);
        for mut ver_key in versions {
            check_cancelled(cancelled)?;
            let ver_children = ver_key.read_sub_keys(&mut parser);
            for mut outlook_key in ver_children {
                if !outlook_key.key_name.eq_ignore_ascii_case("Outlook") {
                    continue;
                }
                let outlook_children = outlook_key.read_sub_keys(&mut parser);
                for mut profiles_key in outlook_children {
                    if !profiles_key.key_name.eq_ignore_ascii_case("Profiles") {
                        continue;
                    }
                    walk_outlook_profiles(
                        &mut parser,
                        &mut profiles_key,
                        input,
                        config,
                        cancelled,
                        &mut records,
                    )?;
                }
            }
        }
    }

    // 2. Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\<profile>\9375CFF0413111d3B88A00104B2A6676\*
    check_cancelled(cancelled)?;
    if let Some(mut wms_profiles) = parser
        .get_key(WMS_PROFILES_PATH, false)
        .map_err(|_| PluginError::Malformed)?
    {
        walk_outlook_profiles(
            &mut parser,
            &mut wms_profiles,
            input,
            config,
            cancelled,
            &mut records,
        )?;
    }

    Ok((records, file_size))
}

fn walk_outlook_profiles(
    parser: &mut Parser,
    profiles_key: &mut CellKeyNode,
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    out: &mut Vec<MailCredentialRecord>,
) -> Result<(), PluginError> {
    let profiles = profiles_key.read_sub_keys(parser);
    for mut profile in profiles {
        check_cancelled(cancelled)?;
        let profile_name = profile.key_name.clone();
        let subkeys = profile.read_sub_keys(parser);
        for mut sub in subkeys {
            if !sub.key_name.eq_ignore_ascii_case(OUTLOOK_ACCOUNTS_GUID) {
                continue;
            }
            let account_keys = sub.read_sub_keys(parser);
            for account_key in account_keys {
                check_cancelled(cancelled)?;
                extract_outlook_account(
                    &account_key,
                    &profile_name,
                    input,
                    config,
                    cancelled,
                    out,
                )?;
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct ProtocolSlot {
    server: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    password_blob: Option<Zeroizing<Vec<u8>>>,
}

impl ProtocolSlot {
    fn is_populated(&self) -> bool {
        self.server.is_some() || self.user.is_some() || self.password_blob.is_some()
    }
}

fn extract_outlook_account(
    key: &CellKeyNode,
    profile_name: &str,
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    out: &mut Vec<MailCredentialRecord>,
) -> Result<(), PluginError> {
    let mut account_name: Option<String> = None;
    let mut email: Option<String> = None;
    let mut imap = ProtocolSlot::default();
    let mut pop3 = ProtocolSlot::default();
    let mut smtp = ProtocolSlot::default();
    let mut http = ProtocolSlot::default();

    for value in key.value_iter() {
        let name = value.detail.value_name();
        let declared = (value.detail.data_size_raw() & 0x7FFF_FFFF) as usize;
        if declared > MAX_VALUE_BYTES {
            continue;
        }
        let content = value.get_content().0;
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "account name" => account_name = cell_to_string(&content),
            "email" => email = cell_to_string(&content),
            "imap server" => imap.server = cell_to_string(&content),
            "imap port" => imap.port = cell_to_u16(&content),
            "imap user" => imap.user = cell_to_string(&content),
            "imap password" => imap.password_blob = cell_to_bytes(&content),
            "pop3 server" => pop3.server = cell_to_string(&content),
            "pop3 port" => pop3.port = cell_to_u16(&content),
            "pop3 user" => pop3.user = cell_to_string(&content),
            "pop3 password" => pop3.password_blob = cell_to_bytes(&content),
            "smtp server" => smtp.server = cell_to_string(&content),
            "smtp port" => smtp.port = cell_to_u16(&content),
            "smtp user" => smtp.user = cell_to_string(&content),
            "smtp password" => smtp.password_blob = cell_to_bytes(&content),
            "http server" => http.server = cell_to_string(&content),
            "http port" => http.port = cell_to_u16(&content),
            "http user" => http.user = cell_to_string(&content),
            "http password" => http.password_blob = cell_to_bytes(&content),
            _ => {}
        }
    }

    let last_written = Some(
        key.last_key_written_date_and_time()
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
    );

    let slots = [
        (MailProtocol::Imap, imap),
        (MailProtocol::Pop3, pop3),
        (MailProtocol::Smtp, smtp),
        (MailProtocol::Http, http),
    ];

    let mut emitted_any = false;
    for (protocol, slot) in slots {
        if !slot.is_populated() {
            continue;
        }
        emitted_any = true;
        if out.len() >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let has_saved_password = slot.password_blob.is_some();
        let mut password = None;
        let mut master_key_guid = None;
        let decryption_status = if let Some(raw_blob) = slot.password_blob.as_deref() {
            if let Some(dpapi_slice) = strip_outlook_dpapi_prefix(raw_blob) {
                match recover_classic_dpapi_password(
                    dpapi_slice,
                    None,
                    input,
                    config,
                    false,
                    cancelled,
                ) {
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
            } else {
                DecryptionStatus::Locked
            }
        } else {
            DecryptionStatus::MetadataOnly
        };

        out.push(MailCredentialRecord {
            client: MailClient::Outlook,
            decryption_status,
            protocol,
            server_host: slot.server,
            server_port: slot.port,
            email: email.clone(),
            username: slot.user.or_else(|| email.clone()),
            password,
            profile_name: Some(profile_name.to_owned()),
            has_saved_password,
            master_key_guid,
            created_at: None,
            last_used_at: None,
            timestamp: last_written.clone(),
            auth_method: None,
            socket_type: None,
            openpgp_fingerprint: None,
            openpgp_decision: None,
            account_name: account_name.clone(),
            operation: "offline Microsoft Outlook NTUSER.DAT registry credential recovery".to_owned(),
        });
    }

    // If the subkey had only Email / Account Name with no protocol-specific values
    if !emitted_any && (email.is_some() || account_name.is_some()) {
        if out.len() >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        out.push(MailCredentialRecord {
            client: MailClient::Outlook,
            decryption_status: DecryptionStatus::MetadataOnly,
            protocol: MailProtocol::Imap,
            server_host: None,
            server_port: None,
            email: email.clone(),
            username: email,
            password: None,
            profile_name: Some(profile_name.to_owned()),
            has_saved_password: false,
            master_key_guid: None,
            created_at: None,
            last_used_at: None,
            timestamp: last_written,
            auth_method: None,
            socket_type: None,
            openpgp_fingerprint: None,
            openpgp_decision: None,
            account_name,
            operation: "offline Microsoft Outlook NTUSER.DAT registry account inventory".to_owned(),
        });
    }

    Ok(())
}

fn collect_transaction_logs(companions: &[PathBuf]) -> Result<Vec<PathBuf>, PluginError> {
    let mut logs = Vec::new();
    for path in companions {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !(lower.ends_with(".log1") || lower.ends_with(".log2")) {
            continue;
        }
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_LOG_BYTES {
            return Err(PluginError::InputLimit);
        }
        if logs.len() < MAX_LOGS {
            logs.push(path.clone());
        }
    }
    Ok(logs)
}

fn cell_to_bytes(val: &CellValue) -> Option<Zeroizing<Vec<u8>>> {
    match val {
        CellValue::Binary(b) if !b.is_empty() && b.len() <= MAX_VALUE_BYTES => {
            Some(Zeroizing::new(b.clone()))
        }
        _ => None,
    }
}

fn cell_to_u16(val: &CellValue) -> Option<u16> {
    match val {
        CellValue::U32(n) => u16::try_from(*n).ok().filter(|&p| p > 0),
        CellValue::I32(n) => u16::try_from(*n).ok().filter(|&p| p > 0),
        CellValue::U64(n) => u16::try_from(*n).ok().filter(|&p| p > 0),
        CellValue::String(s) => s.trim_end_matches('\0').trim().parse::<u16>().ok().filter(|&p| p > 0),
        _ => None,
    }
}

fn cell_to_string(val: &CellValue) -> Option<String> {
    let s = match val {
        CellValue::String(s) => s.trim_end_matches('\0').trim().to_owned(),
        CellValue::Binary(b) => decode_utf16le_or_utf8(b)?,
        _ => return None,
    };
    if s.is_empty() || s.len() > MAX_VALUE_BYTES {
        None
    } else {
        Some(s)
    }
}

fn decode_utf16le_or_utf8(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() > MAX_VALUE_BYTES {
        return None;
    }
    if bytes.len() >= 2 && bytes.len() % 2 == 0 {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if let Ok(s) = String::from_utf16(&units) {
            let trimmed = s.trim_end_matches('\0').trim();
            if !trimmed.is_empty() && !trimmed.contains('\0') {
                return Some(trimmed.to_owned());
            }
        }
    }
    let trimmed = std::str::from_utf8(bytes).ok()?.trim_end_matches('\0').trim();
    (!trimmed.is_empty() && !trimmed.contains('\0')).then(|| trimmed.to_owned())
}

#[allow(dead_code)]
fn _assert_path_ref(_p: &Path) {}
