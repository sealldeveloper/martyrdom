//! Offline Ansible Vault (`$ANSIBLE_VAULT;1.1;AES256` and `$ANSIBLE_VAULT;1.2;AES256;<vault_id>`)
//! parser and authenticated decryptor.
//!
//! Supports both standalone vault files and inline YAML `!vault |` blocks inside `group_vars/`,
//! `host_vars/`, and `vault.yml`/`vault.yaml` files.

use crate::{
    CredentialClient, CredentialRecord, DecryptionStatus, MAX_SECRET_OUTPUT_BYTES, PluginError,
    check, jenkins::strip_strict_pkcs7, truncate_utf8_secret,
};
use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use std::sync::atomic::AtomicBool;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const ANSIBLE_VAULT_PREFIX: &str = "$ANSIBLE_VAULT;";
pub const ANSIBLE_PBKDF2_ITERATIONS: u32 = 10_000;
const MAX_VAULT_CIPHERTEXT_BYTES: usize = 8 * 1024 * 1024;
const MAX_VAULT_SALT_BYTES: usize = 1024;
const MAX_VAULT_ID_LEN: usize = 256;

#[derive(Default)]
pub struct AnsibleParseResult {
    pub credentials: Vec<CredentialRecord>,
    pub warnings: u64,
}

#[derive(Debug, Clone)]
pub struct ParsedVaultHeader {
    pub version: String,
    pub cipher: String,
    pub vault_id: Option<String>,
}

struct VaultBlock {
    header: ParsedVaultHeader,
    hex_body: String,
    key_name: Option<String>,
    is_inline: bool,
}

struct DecodedVaultEnvelope {
    salt: Vec<u8>,
    expected_hmac: [u8; 32],
    ciphertext: Vec<u8>,
}

/// Parse an Ansible Vault header line (`$ANSIBLE_VAULT;1.1;AES256` or `$ANSIBLE_VAULT;1.2;AES256;<id>`).
pub fn parse_vault_header(line: &str) -> Option<ParsedVaultHeader> {
    let trimmed = line.trim();
    if !trimmed.starts_with(ANSIBLE_VAULT_PREFIX) {
        return None;
    }
    let parts: Vec<&str> = trimmed.split(';').collect();
    match parts.as_slice() {
        ["$ANSIBLE_VAULT", "1.1", "AES256"] => Some(ParsedVaultHeader {
            version: "1.1".into(),
            cipher: "AES256".into(),
            vault_id: None,
        }),
        ["$ANSIBLE_VAULT", "1.2", "AES256", vault_id]
            if !vault_id.is_empty()
                && vault_id.len() <= MAX_VAULT_ID_LEN
                && !vault_id.chars().any(char::is_control) =>
        {
            Some(ParsedVaultHeader {
                version: "1.2".into(),
                cipher: "AES256".into(),
                vault_id: Some((*vault_id).to_owned()),
            })
        }
        _ => None,
    }
}

/// Parse outer hex body into `(salt, expected_hmac, ciphertext)` without decrypting.
fn decode_vault_envelope(hex_body: &str) -> Result<DecodedVaultEnvelope, PluginError> {
    let cleaned: String = hex_body
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() || cleaned.len() > MAX_VAULT_CIPHERTEXT_BYTES * 4 {
        return Err(PluginError::Malformed);
    }
    let outer = hex::decode(cleaned).map_err(|_| PluginError::Malformed)?;
    let inner = std::str::from_utf8(&outer).map_err(|_| PluginError::Malformed)?;
    let lines: Vec<&str> = inner
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() != 3 {
        return Err(PluginError::Malformed);
    }

    let salt = hex::decode(lines[0]).map_err(|_| PluginError::Malformed)?;
    if salt.is_empty() || salt.len() > MAX_VAULT_SALT_BYTES {
        return Err(PluginError::Malformed);
    }

    let hmac_vec = hex::decode(lines[1]).map_err(|_| PluginError::Malformed)?;
    let expected_hmac: [u8; 32] = hmac_vec
        .try_into()
        .map_err(|_| PluginError::Malformed)?;

    let ciphertext = hex::decode(lines[2]).map_err(|_| PluginError::Malformed)?;
    if ciphertext.is_empty()
        || ciphertext.len() > MAX_VAULT_CIPHERTEXT_BYTES
        || !ciphertext.len().is_multiple_of(16)
    {
        return Err(PluginError::Malformed);
    }

    Ok(DecodedVaultEnvelope {
        salt,
        expected_hmac,
        ciphertext,
    })
}

/// Authenticate (constant-time HMAC-SHA256) and decrypt an Ansible Vault AES256 envelope.
///
/// Key derivation: PBKDF2-HMAC-SHA256(password, salt, 10_000) -> 80 bytes:
/// - `derived[0..32]`  = AES-256 cipher key
/// - `derived[32..64]` = HMAC-SHA256 key
/// - `derived[64..80]` = 16-byte big-endian CTR IV
///
/// HMAC-SHA256(hmac_key, ciphertext) is verified in constant time BEFORE decrypting.
pub fn decrypt_vault_payload(
    hex_body: &str,
    password: &str,
) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let envelope = decode_vault_envelope(hex_body)?;

    let mut derived = Zeroizing::new([0u8; 80]);
    pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        &envelope.salt,
        ANSIBLE_PBKDF2_ITERATIONS,
        &mut *derived,
    );

    let cipher_key = &derived[0..32];
    let hmac_key = &derived[32..64];
    let iv = &derived[64..80];

    // Constant-time HMAC-SHA256 verification BEFORE decrypting.
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(hmac_key).map_err(|_| PluginError::Malformed)?;
    mac.update(&envelope.ciphertext);
    let computed = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
    let hmac_ok: bool = computed.ct_eq(&envelope.expected_hmac).into();
    if !hmac_ok {
        return Err(PluginError::DecryptionFailed);
    }

    // Authenticated: decrypt via AES-256-CTR (big-endian 128-bit counter) + strict PKCS#7 unpad.
    let mut buf = Zeroizing::new(envelope.ciphertext);
    let mut cipher =
        ctr::Ctr128BE::<Aes256>::new_from_slices(cipher_key, iv).map_err(|_| PluginError::Malformed)?;
    cipher.apply_keystream(&mut buf);

    let unpadded = strip_strict_pkcs7(&buf).ok_or(PluginError::DecryptionFailed)?;
    Ok(Zeroizing::new(unpadded.to_vec()))
}

/// Parse either a standalone Ansible Vault file or YAML containing inline `!vault |` blocks.
pub fn parse_ansible_vault_bytes(
    bytes: &[u8],
    password: Option<&str>,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<AnsibleParseResult, PluginError> {
    check(cancelled)?;
    let Ok(raw_text) = std::str::from_utf8(bytes) else {
        return Ok(AnsibleParseResult::default());
    };
    let text = raw_text.strip_prefix('\u{feff}').unwrap_or(raw_text);

    // Fast content check: must contain `$ANSIBLE_VAULT;`.
    if !text.contains(ANSIBLE_VAULT_PREFIX) {
        return Ok(AnsibleParseResult::default());
    }

    let blocks = extract_vault_blocks(text, max_records, cancelled)?;
    let mut result = AnsibleParseResult::default();

    for block in blocks {
        check(cancelled)?;
        if result.credentials.len() >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }

        // Validate outer envelope even in locked mode so corrupt files are detected cleanly.
        let envelope_valid = decode_vault_envelope(&block.hex_body).is_ok();
        let credential_kind = if block.is_inline {
            "ansible_vault_inline"
        } else {
            "ansible_vault_file"
        };

        if !envelope_valid {
            result.warnings += 1;
            result.credentials.push(CredentialRecord {
                client: CredentialClient::AnsibleVault,
                decryption_status: DecryptionStatus::DecryptionFailed,
                credential_kind,
                credential_id: None,
                description: None,
                username: None,
                key_name: block.key_name,
                secret: None,
                secret_truncated: false,
                vault_id: block.header.vault_id,
                vault_version: Some(block.header.version),
                resource_address: None,
                resource_type: None,
                resource_name: None,
                provider: None,
                attribute_path: None,
                terraform_version: None,
                state_serial: None,
                state_lineage: None,
                decryption_method: None,
            });
            continue;
        }

        let Some(pw) = password else {
            result.credentials.push(CredentialRecord {
                client: CredentialClient::AnsibleVault,
                decryption_status: DecryptionStatus::Locked,
                credential_kind,
                credential_id: None,
                description: None,
                username: None,
                key_name: block.key_name,
                secret: None,
                secret_truncated: false,
                vault_id: block.header.vault_id,
                vault_version: Some(block.header.version),
                resource_address: None,
                resource_type: None,
                resource_name: None,
                provider: None,
                attribute_path: None,
                terraform_version: None,
                state_serial: None,
                state_lineage: None,
                decryption_method: None,
            });
            continue;
        };

        match decrypt_vault_payload(&block.hex_body, pw) {
            Ok(plain_bytes) => match std::str::from_utf8(&plain_bytes) {
                Ok(plain_str) => {
                    let (bounded, truncated) =
                        truncate_utf8_secret(plain_str, MAX_SECRET_OUTPUT_BYTES);
                    result.credentials.push(CredentialRecord {
                        client: CredentialClient::AnsibleVault,
                        decryption_status: DecryptionStatus::Decrypted,
                        credential_kind,
                        credential_id: None,
                        description: None,
                        username: None,
                        key_name: block.key_name,
                        secret: Some(bounded),
                        secret_truncated: truncated,
                        vault_id: block.header.vault_id,
                        vault_version: Some(block.header.version),
                        resource_address: None,
                        resource_type: None,
                        resource_name: None,
                        provider: None,
                        attribute_path: None,
                        terraform_version: None,
                        state_serial: None,
                        state_lineage: None,
                        decryption_method: Some("ansible_vault_aes256_ctr_hmac_sha256"),
                    });
                }
                Err(_) => {
                    result.warnings += 1;
                    result.credentials.push(CredentialRecord {
                        client: CredentialClient::AnsibleVault,
                        decryption_status: DecryptionStatus::DecryptionFailed,
                        credential_kind,
                        credential_id: None,
                        description: None,
                        username: None,
                        key_name: block.key_name,
                        secret: None,
                        secret_truncated: false,
                        vault_id: block.header.vault_id,
                        vault_version: Some(block.header.version),
                        resource_address: None,
                        resource_type: None,
                        resource_name: None,
                        provider: None,
                        attribute_path: None,
                        terraform_version: None,
                        state_serial: None,
                        state_lineage: None,
                        decryption_method: None,
                    });
                }
            },
            Err(_) => {
                result.warnings += 1;
                result.credentials.push(CredentialRecord {
                    client: CredentialClient::AnsibleVault,
                    decryption_status: DecryptionStatus::DecryptionFailed,
                    credential_kind,
                    credential_id: None,
                    description: None,
                    username: None,
                    key_name: block.key_name,
                    secret: None,
                    secret_truncated: false,
                    vault_id: block.header.vault_id,
                    vault_version: Some(block.header.version),
                    resource_address: None,
                    resource_type: None,
                    resource_name: None,
                    provider: None,
                    attribute_path: None,
                    terraform_version: None,
                    state_serial: None,
                    state_lineage: None,
                    decryption_method: None,
                });
            }
        }
    }

    Ok(result)
}

fn extract_vault_blocks(
    text: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<VaultBlock>, PluginError> {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return Ok(Vec::new());
    }

    // 1. Standalone Ansible Vault file: first non-empty line is `$ANSIBLE_VAULT;...`
    if let Some((first_idx, first_line)) = lines
        .iter()
        .enumerate()
        .find(|(_, l)| !l.trim().is_empty())
        && let Some(header) = parse_vault_header(first_line)
    {
        let mut hex_body = String::new();
        for line in &lines[first_idx + 1..] {
            check(cancelled)?;
            let t = line.trim();
            if !t.is_empty() {
                hex_body.push_str(t);
            }
        }
        return Ok(vec![VaultBlock {
            header,
            hex_body,
            key_name: None,
            is_inline: false,
        }]);
    }

    // 2. YAML with inline `!vault |` blocks
    let mut blocks = Vec::new();
    let mut key_stack: Vec<(usize, String)> = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        check(cancelled)?;
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" || trimmed == "..." {
            i += 1;
            continue;
        }

        let indent = leading_spaces(line);

        if let Some(vault_key) = parse_inline_vault_declaration(trimmed) {
            while key_stack.last().is_some_and(|(ind, _)| *ind >= indent) {
                key_stack.pop();
            }
            let full_key = match vault_key {
                Some(k) => {
                    if key_stack.is_empty() {
                        Some(k)
                    } else {
                        let prefix: Vec<&str> =
                            key_stack.iter().map(|(_, s)| s.as_str()).collect();
                        Some(format!("{}.{k}", prefix.join(".")))
                    }
                }
                None => {
                    if key_stack.is_empty() {
                        None
                    } else {
                        let prefix: Vec<&str> =
                            key_stack.iter().map(|(_, s)| s.as_str()).collect();
                        Some(prefix.join("."))
                    }
                }
            };

            i += 1;
            // Skip leading blank lines inside scalar block
            while i < lines.len() && lines[i].trim().is_empty() {
                i += 1;
            }
            if i >= lines.len() {
                break;
            }
            let header_indent = leading_spaces(lines[i]);
            if header_indent <= indent {
                continue;
            }
            let Some(header) = parse_vault_header(lines[i]) else {
                continue;
            };
            i += 1;

            let mut hex_body = String::new();
            while i < lines.len() {
                check(cancelled)?;
                let body_line = lines[i];
                let body_trimmed = body_line.trim();
                if body_trimmed.is_empty() {
                    i += 1;
                    continue;
                }
                let body_indent = leading_spaces(body_line);
                if body_indent < header_indent {
                    break;
                }
                hex_body.push_str(body_trimmed);
                i += 1;
            }

            if blocks.len() >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            blocks.push(VaultBlock {
                header,
                hex_body,
                key_name: full_key,
                is_inline: true,
            });
            continue;
        }

        // Track normal YAML mapping keys so nested inline `!vault |` blocks get full dotted key_name.
        if let Some(map_key) = parse_yaml_mapping_key(trimmed) {
            while key_stack.last().is_some_and(|(ind, _)| *ind >= indent) {
                key_stack.pop();
            }
            key_stack.push((indent, map_key));
        }

        i += 1;
    }

    Ok(blocks)
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ' || b == b'\t').count()
}

/// If a YAML line declares an inline `!vault` block scalar (e.g. `db_pass: !vault |`,
/// `db_pass: !vault |-`, `- !vault |`), returns `Some(optional_key_name)`.
fn parse_inline_vault_declaration(trimmed: &str) -> Option<Option<String>> {
    // List item form: `- !vault |`
    if let Some(rest) = trimmed.strip_prefix('-') {
        let rest = rest.trim();
        if is_vault_scalar_tag(rest) {
            return Some(None);
        }
        // List item mapping form: `- secret: !vault |`
        if let Some((key, val)) = split_yaml_key_value(rest)
            && is_vault_scalar_tag(val)
        {
            return Some(Some(key));
        }
        return None;
    }

    let (key, val) = split_yaml_key_value(trimmed)?;
    if is_vault_scalar_tag(val) {
        Some(Some(key))
    } else {
        None
    }
}

fn is_vault_scalar_tag(val: &str) -> bool {
    let Some(after) = val.strip_prefix("!vault") else {
        return false;
    };
    let after = after.trim_start();
    // Strip optional trailing YAML comment
    let indicator = after.split('#').next().unwrap_or("").trim();
    indicator.starts_with('|') || indicator.starts_with('>')
}

fn parse_yaml_mapping_key(trimmed: &str) -> Option<String> {
    if trimmed.starts_with('-') {
        return None;
    }
    let (key, val) = split_yaml_key_value(trimmed)?;
    // Only push container keys (value empty or comment) onto indentation stack
    let val_no_comment = val.split('#').next().unwrap_or("").trim();
    if val_no_comment.is_empty() {
        Some(key)
    } else {
        None
    }
}

fn split_yaml_key_value(trimmed: &str) -> Option<(String, &str)> {
    let colon = trimmed.find(':')?;
    let raw_key = trimmed[..colon].trim();
    let after = &trimmed[colon + 1..];
    if !after.is_empty() && !after.starts_with(' ') && !after.starts_with('\t') {
        return None;
    }
    let key = raw_key
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    if key.is_empty() || key.len() > 256 || key.chars().any(char::is_control) {
        return None;
    }
    Some((key.to_owned(), after.trim()))
}
