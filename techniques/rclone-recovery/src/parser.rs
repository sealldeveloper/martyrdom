//! Bounded INI parser and secret-field classifier for Rclone `rclone.conf` files.

use crate::crypto::reveal_obscured;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use zeroize::Zeroize;

const MAX_SECTIONS: usize = 4096;
const MAX_KEYS_PER_SECTION: usize = 1024;
const MAX_KEY_BYTES: usize = 256;
const MAX_VALUE_BYTES: usize = 1024 * 1024;
const MAX_SECTION_NAME_BYTES: usize = 512;

/// Non-secret remote configuration fields promoted to top-level attributes.
const NON_SECRET_TOP_LEVEL_FIELDS: &[&str] = &[
    "endpoint",
    "provider",
    "region",
    "host",
    "port",
    "user",
    "account",
    "url",
    "remote",
    "bucket",
    "root_folder_id",
];

/// Rclone keys classified as credential/secret material.
const SECRET_KEYS: &[&str] = &[
    "secret_access_key",
    "access_key_id",
    "token",
    "pass",
    "password",
    "password2",
    "key",
    "key_file_pass",
    "crypt_pass",
    "crypt_password",
    "key_pass",
    "user_pass",
    "sas_url",
    "client_secret",
    "refresh_token",
    "service_account_credentials",
    "session_token",
    "app_key",
    "application_key",
    "api_key",
    "auth_token",
    "bearer_token",
    "private_key",
    "ssh_key",
    "passphrase",
    "key_pem",
];

/// Rclone keys stored using `rclone obscure` (AES-256-CTR).
const OBSCURED_KEYS: &[&str] = &[
    "pass",
    "password",
    "password2",
    "key_file_pass",
    "crypt_pass",
    "crypt_password",
    "key_pass",
    "user_pass",
    "passphrase",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Malformed,
    LimitExceeded,
}

#[derive(Debug)]
pub struct ParsedSection {
    pub name: String,
    pub entries: BTreeMap<String, String>,
}

impl Drop for ParsedSection {
    fn drop(&mut self) {
        self.name.zeroize();
        for value in self.entries.values_mut() {
            value.zeroize();
        }
    }
}

pub struct RemoteAttributes {
    pub attributes: Map<String, Value>,
    pub has_secrets: bool,
    pub deobscured_count: usize,
}

/// Parse bounded Rclone INI content into ordered `[remote]` sections.
pub fn parse_rclone_ini(bytes: &[u8]) -> Result<Vec<ParsedSection>, ParseError> {
    let stripped = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    let text = std::str::from_utf8(stripped).map_err(|_| ParseError::Malformed)?;

    let mut sections: Vec<ParsedSection> = Vec::new();
    let mut current: Option<ParsedSection> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') {
                return Err(ParseError::Malformed);
            }
            let name = line[1..line.len() - 1].trim();
            if name.is_empty()
                || name.len() > MAX_SECTION_NAME_BYTES
                || name.chars().any(char::is_control)
            {
                return Err(ParseError::Malformed);
            }
            if let Some(prev) = current.take() {
                sections.push(prev);
            }
            if sections.len() >= MAX_SECTIONS {
                return Err(ParseError::LimitExceeded);
            }
            current = Some(ParsedSection {
                name: name.to_owned(),
                entries: BTreeMap::new(),
            });
            continue;
        }

        let Some(section) = current.as_mut() else {
            return Err(ParseError::Malformed);
        };
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(ParseError::Malformed);
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.is_empty()
            || key.len() > MAX_KEY_BYTES
            || key.chars().any(char::is_control)
            || val.len() > MAX_VALUE_BYTES
            || val.contains('\0')
        {
            return Err(ParseError::Malformed);
        }
        let canonical_key = key.to_ascii_lowercase();
        if !section.entries.contains_key(&canonical_key)
            && section.entries.len() >= MAX_KEYS_PER_SECTION
        {
            return Err(ParseError::LimitExceeded);
        }
        section.entries.insert(canonical_key, val.to_owned());
    }

    if let Some(last) = current {
        sections.push(last);
    }

    Ok(sections)
}

#[inline]
pub fn is_secret_key(key: &str) -> bool {
    SECRET_KEYS.contains(&key)
        || key.ends_with("_secret")
        || key.ends_with("_password")
        || key.ends_with("_pass")
        || key.ends_with("_token")
}

#[inline]
pub fn is_obscured_key(key: &str) -> bool {
    OBSCURED_KEYS.contains(&key)
}

/// Build structured `cloud.rclone_remote` attributes for a single parsed INI section.
pub fn build_remote_attributes(
    section: &ParsedSection,
    config_encrypted: bool,
    decryption_state: &str,
    config_decryption_method: Option<&str>,
    decryption_authenticated: bool,
    deobscure_enabled: bool,
) -> RemoteAttributes {
    let mut attributes = Map::new();
    let mut secret_fields: Vec<String> = Vec::new();
    let mut deobscured_fields: Vec<String> = Vec::new();
    let mut deobscure_failed_fields: Vec<String> = Vec::new();
    let mut extra_options = Map::new();

    attributes.insert("remote_name".into(), json!(section.name));
    let remote_type = section.entries.get("type").cloned();
    attributes.insert(
        "remote_type".into(),
        remote_type.map(Value::String).unwrap_or(Value::Null),
    );

    for (key, value) in &section.entries {
        if key == "type" {
            continue;
        }
        if is_secret_key(key) {
            if deobscure_enabled && is_obscured_key(key) && !value.is_empty() {
                match reveal_obscured(value) {
                    Ok(revealed) => {
                        attributes.insert(key.clone(), Value::String(revealed.to_string()));
                        deobscured_fields.push(key.clone());
                    }
                    Err(_) => {
                        attributes.insert(key.clone(), Value::String(value.clone()));
                        deobscure_failed_fields.push(key.clone());
                    }
                }
            } else {
                attributes.insert(key.clone(), Value::String(value.clone()));
            }
            secret_fields.push(key.clone());
        } else if NON_SECRET_TOP_LEVEL_FIELDS.contains(&key.as_str()) {
            attributes.insert(key.clone(), Value::String(value.clone()));
        } else {
            extra_options.insert(key.clone(), Value::String(value.clone()));
        }
    }

    if !extra_options.is_empty() {
        attributes.insert("options".into(), Value::Object(extra_options));
    }

    let decryption_method = match (config_decryption_method, !deobscured_fields.is_empty()) {
        (Some(method), true) => format!("{method}+rclone_obscure_aes256_ctr"),
        (Some(method), false) => method.to_owned(),
        (None, true) => "rclone_obscure_aes256_ctr".to_owned(),
        (None, false) => "none".to_owned(),
    };

    let deobscured_count = deobscured_fields.len();
    let has_secrets = !secret_fields.is_empty();

    attributes.insert("config_encrypted".into(), json!(config_encrypted));
    attributes.insert("decryption_state".into(), json!(decryption_state));
    attributes.insert("decryption_method".into(), json!(decryption_method));
    attributes.insert(
        "decryption_authenticated".into(),
        json!(decryption_authenticated),
    );
    attributes.insert("deobscure_enabled".into(), json!(deobscure_enabled));
    attributes.insert("deobscured_fields".into(), json!(deobscured_fields));
    if !deobscure_failed_fields.is_empty() {
        attributes.insert(
            "deobscure_failed_fields".into(),
            json!(deobscure_failed_fields),
        );
    }
    attributes.insert("secret_fields".into(), json!(secret_fields));

    RemoteAttributes {
        attributes,
        has_secrets,
        deobscured_count,
    }
}
