//! Bounded safe 1Password `.1pux` unencrypted export (ZIP + `export.data`) parser.

use crate::{ConcealedField, RecoveredEntry, format_unix_rfc3339, map_category_code};
use serde::Deserialize;
use serde_json::Value;
use std::{
    fs::File,
    io::Read,
    sync::atomic::{AtomicBool, Ordering},
};
use thiserror::Error;
use zeroize::Zeroizing;
use zip::ZipArchive;

pub const MAX_1PUX_ENTRIES: usize = 10_000;
pub const MAX_1PUX_MEMBER_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_1PUX_ITEMS: usize = 50_000;

#[derive(Debug, Error)]
pub enum OnePuxError {
    #[error("1PUX archive exceeds safety limits")]
    Limit,
    #[error("1PUX archive contains unsafe entry path")]
    UnsafePath,
    #[error("1PUX archive or export.data is malformed")]
    Malformed,
    #[error("operation cancelled")]
    Cancelled,
}

#[derive(Debug, Deserialize)]
struct ExportData {
    #[serde(default)]
    accounts: Vec<ExportAccount>,
}

#[derive(Debug, Deserialize)]
struct ExportAccount {
    #[serde(default)]
    attrs: AccountAttrs,
    #[serde(default)]
    vaults: Vec<ExportVault>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountAttrs {
    #[serde(default)]
    account_name: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExportVault {
    #[serde(default)]
    attrs: VaultAttrs,
    #[serde(default)]
    items: Vec<ExportItem>,
}

#[derive(Debug, Default, Deserialize)]
struct VaultAttrs {
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExportItem {
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    created_at: Option<i64>,
    #[serde(default)]
    updated_at: Option<i64>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    category_uuid: Option<String>,
    #[serde(default)]
    overview: Option<Value>,
    #[serde(default)]
    details: Option<Value>,
}

/// Validate a ZIP member path for traversal, drive prefixes, backslashes, or control characters.
pub fn is_safe_zip_member_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 4096 {
        return false;
    }
    if name.starts_with('/') || name.contains('\\') || name.chars().any(char::is_control) {
        return false;
    }
    // Reject Windows drive prefix (e.g. "C:foo")
    if name.as_bytes().len() >= 2 && name.as_bytes()[1] == b':' {
        return false;
    }
    for segment in name.split('/') {
        if segment == ".." || segment == "." {
            return false;
        }
    }
    true
}

/// Read and parse `export.data` from a bounded `.1pux` ZIP archive.
pub fn parse_onepux_archive(
    file: File,
    cancelled: &AtomicBool,
) -> Result<Vec<RecoveredEntry>, OnePuxError> {
    check(cancelled)?;
    let mut archive = ZipArchive::new(file).map_err(|_| OnePuxError::Malformed)?;
    if archive.len() > MAX_1PUX_ENTRIES {
        return Err(OnePuxError::Limit);
    }

    let mut export_data_index: Option<usize> = None;
    for index in 0..archive.len() {
        check(cancelled)?;
        let entry = archive.by_index(index).map_err(|_| OnePuxError::Malformed)?;
        let raw_name = entry.name().map_err(|_| OnePuxError::UnsafePath)?;
        if !is_safe_zip_member_name(raw_name.as_ref()) || entry.enclosed_name().is_none() {
            return Err(OnePuxError::UnsafePath);
        }
        if raw_name.as_ref() == "export.data" {
            if export_data_index.is_some() {
                return Err(OnePuxError::Malformed);
            }
            if entry.is_dir() {
                return Err(OnePuxError::Malformed);
            }
            if entry.size() > MAX_1PUX_MEMBER_BYTES {
                return Err(OnePuxError::Limit);
            }
            export_data_index = Some(index);
        }
    }

    let index = export_data_index.ok_or(OnePuxError::Malformed)?;
    check(cancelled)?;

    let mut member = archive.by_index(index).map_err(|_| OnePuxError::Malformed)?;
    let mut raw_json = Zeroizing::new(Vec::new());
    let mut limited = (&mut member).take(MAX_1PUX_MEMBER_BYTES.saturating_add(1));
    limited
        .read_to_end(&mut raw_json)
        .map_err(|_| OnePuxError::Malformed)?;
    if raw_json.len() as u64 > MAX_1PUX_MEMBER_BYTES {
        return Err(OnePuxError::Limit);
    }
    drop(member);
    drop(archive);

    check(cancelled)?;
    parse_export_data_json(&raw_json, cancelled)
}

pub fn parse_export_data_json(
    raw_json: &[u8],
    cancelled: &AtomicBool,
) -> Result<Vec<RecoveredEntry>, OnePuxError> {
    let text = std::str::from_utf8(raw_json).map_err(|_| OnePuxError::Malformed)?;
    let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let data: ExportData = serde_json::from_str(trimmed).map_err(|_| OnePuxError::Malformed)?;

    let mut entries = Vec::new();
    for account in data.accounts {
        let account_name = account
            .attrs
            .account_name
            .filter(|s| !s.is_empty())
            .or_else(|| account.attrs.email.filter(|s| !s.is_empty()))
            .or_else(|| account.attrs.name.filter(|s| !s.is_empty()));

        for vault in account.vaults {
            let vault_name = vault.attrs.name.filter(|s| !s.is_empty());
            let vault_uuid = vault.attrs.uuid.filter(|s| !s.is_empty());

            for item in vault.items {
                check(cancelled)?;
                if entries.len() >= MAX_1PUX_ITEMS {
                    return Err(OnePuxError::Limit);
                }
                entries.push(extract_onepux_item(
                    item,
                    account_name.as_deref(),
                    vault_name.as_deref(),
                    vault_uuid.as_deref(),
                ));
            }
        }
    }
    Ok(entries)
}

fn extract_onepux_item(
    item: ExportItem,
    account_name: Option<&str>,
    vault_name: Option<&str>,
    vault_uuid: Option<&str>,
) -> RecoveredEntry {
    let mut title: Option<String> = None;
    let mut subtitle: Option<String> = None;
    let mut url: Option<String> = None;
    let mut urls: Vec<String> = Vec::new();
    let mut tags: Vec<String> = Vec::new();

    if let Some(overview) = item.overview.as_ref().and_then(Value::as_object) {
        title = non_empty_str(overview.get("title"));
        subtitle = non_empty_str(overview.get("subtitle"));
        url = non_empty_str(overview.get("url"));
        if let Some(primary) = url.as_ref() {
            urls.push(primary.clone());
        }
        if let Some(arr) = overview.get("urls").and_then(Value::as_array) {
            for u in arr.iter().take(256) {
                if let Some(link) = non_empty_str(u.get("url")) {
                    if url.is_none() {
                        url = Some(link.clone());
                    }
                    if !urls.contains(&link) {
                        urls.push(link);
                    }
                }
            }
        }
        if let Some(arr) = overview.get("tags").and_then(Value::as_array) {
            for t in arr.iter().take(1024) {
                if let Some(tag) = t.as_str().filter(|s| !s.is_empty()) {
                    tags.push(tag.to_owned());
                }
            }
        }
    }

    let mut username: Option<String> = None;
    let mut password: Option<String> = None;
    let mut notes: Option<String> = None;
    let mut totp: Option<String> = None;
    let mut concealed_fields: Vec<ConcealedField> = Vec::new();

    if let Some(details) = item.details.as_ref().and_then(Value::as_object) {
        if let Some(pw) = non_empty_str(details.get("password")) {
            password = Some(pw);
        }
        if let Some(n) = non_empty_str(details.get("notesPlain")) {
            notes = Some(n);
        }

        // `loginFields[]` (1PUX equivalent of OPVault `fields[]`)
        if let Some(login_fields) = details
            .get("loginFields")
            .or_else(|| details.get("fields"))
            .and_then(Value::as_array)
        {
            for field in login_fields.iter().take(512) {
                let Some(obj) = field.as_object() else {
                    continue;
                };
                let Some(val) = scalar_to_string(obj.get("value")) else {
                    continue;
                };
                let designation = obj
                    .get("designation")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let field_type = obj
                    .get("fieldType")
                    .or_else(|| obj.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let name = obj
                    .get("name")
                    .or_else(|| obj.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("");

                if val.to_ascii_lowercase().starts_with("otpauth://") {
                    if totp.is_none() {
                        totp = Some(val);
                    }
                    continue;
                }

                if designation.eq_ignore_ascii_case("username") {
                    if username.is_none() {
                        username = Some(val);
                    }
                } else if designation.eq_ignore_ascii_case("password") {
                    if password.is_none() {
                        password = Some(val);
                    } else {
                        push_concealed(
                            &mut concealed_fields,
                            None,
                            if name.is_empty() { "password" } else { name },
                            if name.is_empty() { None } else { Some(name) },
                            Some("password"),
                            val,
                        );
                    }
                } else if field_type.eq_ignore_ascii_case("P")
                    || field_type.eq_ignore_ascii_case("C")
                {
                    if password.is_none() && designation.is_empty() {
                        password = Some(val);
                    } else {
                        push_concealed(
                            &mut concealed_fields,
                            None,
                            if name.is_empty() { "concealed" } else { name },
                            if name.is_empty() { None } else { Some(name) },
                            Some("concealed"),
                            val,
                        );
                    }
                }
            }
        }

        // `sections[].fields[]`
        if let Some(sections) = details.get("sections").and_then(Value::as_array) {
            for section in sections.iter().take(256) {
                let Some(sec_obj) = section.as_object() else {
                    continue;
                };
                let section_title = non_empty_str(sec_obj.get("title"))
                    .or_else(|| non_empty_str(sec_obj.get("name")));
                let Some(sec_fields) = sec_obj.get("fields").and_then(Value::as_array) else {
                    continue;
                };
                for field in sec_fields.iter().take(512) {
                    let Some(f_obj) = field.as_object() else {
                        continue;
                    };
                    let id = f_obj.get("id").and_then(Value::as_str).unwrap_or("");
                    let label = f_obj
                        .get("title")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(if !id.is_empty() { id } else { "field" });

                    let Some((kind, val)) = extract_1pux_field_value(f_obj.get("value")) else {
                        continue;
                    };

                    let is_totp = kind.eq_ignore_ascii_case("totp")
                        || (id.len() >= 5 && id[..5].eq_ignore_ascii_case("totp_"))
                        || val.to_ascii_lowercase().starts_with("otpauth://");

                    if is_totp {
                        if totp.is_none() {
                            totp = Some(val);
                        } else {
                            push_concealed(
                                &mut concealed_fields,
                                section_title.as_deref(),
                                label,
                                if id.is_empty() { None } else { Some(id) },
                                Some("totp"),
                                val,
                            );
                        }
                        continue;
                    }

                    if kind.eq_ignore_ascii_case("concealed")
                        || kind.eq_ignore_ascii_case("creditCardNumber")
                        || kind.eq_ignore_ascii_case("password")
                    {
                        if password.is_none()
                            && (label.eq_ignore_ascii_case("password")
                                || id.eq_ignore_ascii_case("password"))
                        {
                            password = Some(val.clone());
                        }
                        push_concealed(
                            &mut concealed_fields,
                            section_title.as_deref(),
                            label,
                            if id.is_empty() { None } else { Some(id) },
                            Some(&kind),
                            val,
                        );
                    } else if username.is_none()
                        && (kind.eq_ignore_ascii_case("email")
                            || label.eq_ignore_ascii_case("username")
                            || id.eq_ignore_ascii_case("username"))
                    {
                        username = Some(val);
                    } else if url.is_none() && kind.eq_ignore_ascii_case("url") {
                        url = Some(val);
                    }
                }
            }
        }
    }

    let category_code = item.category_uuid.filter(|s| !s.is_empty());
    let category_name = category_code
        .as_deref()
        .map(|c| map_category_code(c).to_owned());
    let item_state = item.state.filter(|s| !s.is_empty());
    let trashed = item_state
        .as_deref()
        .map(|s| s.eq_ignore_ascii_case("archived") || s.eq_ignore_ascii_case("trashed"));

    RecoveredEntry {
        vault_format: "1pux",
        decryption_state: "plaintext_export",
        authentication_verified: false,
        profile_name: None,
        profile_uuid: None,
        iterations: None,
        account_name: account_name.map(ToOwned::to_owned),
        vault_name: vault_name.map(ToOwned::to_owned),
        vault_uuid: vault_uuid.map(ToOwned::to_owned),
        folder_name: None,
        folder_uuid: None,
        band_file: None,
        item_uuid: item.uuid.filter(|s| !s.is_empty()),
        category_code,
        category_name,
        title,
        subtitle,
        url,
        urls,
        username,
        password,
        notes,
        totp,
        concealed_fields,
        tags,
        created_at: item.created_at.and_then(format_unix_rfc3339),
        updated_at: item.updated_at.and_then(format_unix_rfc3339),
        trashed,
        item_state,
    }
}

/// 1PUX section field values are typically single-key tagged objects like:
/// `{"totp": "otpauth://..."}`, `{"concealed": "..."}`, `{"string": "..."}`, etc.
fn extract_1pux_field_value(value: Option<&Value>) -> Option<(String, String)> {
    match value? {
        Value::Object(map) => {
            for (k, v) in map {
                if let Some(s) = scalar_to_string(Some(v)) {
                    return Some((k.clone(), s));
                }
            }
            None
        }
        Value::String(s) if !s.is_empty() => Some(("string".to_owned(), s.clone())),
        Value::Number(n) => Some(("number".to_owned(), n.to_string())),
        _ => None,
    }
}

fn push_concealed(
    out: &mut Vec<ConcealedField>,
    section: Option<&str>,
    label: &str,
    name: Option<&str>,
    kind: Option<&str>,
    value: String,
) {
    if out.len() >= 512 {
        return;
    }
    out.push(ConcealedField {
        section: section.map(ToOwned::to_owned),
        label: label.to_owned(),
        name: name.map(ToOwned::to_owned),
        kind: kind.map(ToOwned::to_owned),
        value,
    });
}

fn non_empty_str(val: Option<&Value>) -> Option<String> {
    val.and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn scalar_to_string(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn check(cancelled: &AtomicBool) -> Result<(), OnePuxError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(OnePuxError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zip_member_name_validation_blocks_traversal() {
        assert!(is_safe_zip_member_name("export.data"));
        assert!(is_safe_zip_member_name("export.attributes"));
        assert!(is_safe_zip_member_name("files/doc_123.pdf"));

        assert!(!is_safe_zip_member_name(""));
        assert!(!is_safe_zip_member_name("/etc/passwd"));
        assert!(!is_safe_zip_member_name("../export.data"));
        assert!(!is_safe_zip_member_name("files/../../etc/passwd"));
        assert!(!is_safe_zip_member_name("files\\export.data"));
        assert!(!is_safe_zip_member_name("C:export.data"));
        assert!(!is_safe_zip_member_name("export.data\0.txt"));
    }
}
