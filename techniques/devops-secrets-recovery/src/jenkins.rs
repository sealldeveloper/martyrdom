//! Offline Jenkins `credentials.xml` parser and `master.key` / `hudson.util.Secret` decryptor.
//!
//! Supports:
//! - Strict `roxmltree` XML parsing with `allow_dtd: false` (XXE/DTD rejected).
//! - Credential types:
//!   - `UsernamePasswordCredentialsImpl`
//!   - `StringCredentialsImpl`
//!   - `BasicSSHUserPrivateKey`
//!   - `AWSCredentialsImpl`
//!   - `FileCredentialsImpl`
//! - Companion `secrets/master.key` + `secrets/hudson.util.Secret` decryption (AES-128-ECB with
//!   `::::MAGIC::::` trailer OR modern `0x01` AES-128-CBC framing).
//! - Secret `{...}` decryption for both modern Jenkins v1 (`0x01` AES-128-CBC + strict PKCS#7)
//!   and legacy Jenkins v0 (AES-128-ECB + `::::MAGIC::::` trailer).
//! - Locked inventory mode without leaking ciphertext, `master.key`, or `confidentiality_key`.

use crate::{
    CredentialClient, CredentialRecord, DecryptionStatus, InputMessage, MAX_SECRET_OUTPUT_BYTES,
    PluginError, check, companion_source_path, read_bounded, truncate_utf8_secret,
    validate_path_no_traversal,
};
use aes::{
    Aes128,
    cipher::{BlockDecrypt, BlockDecryptMut, KeyInit, KeyIvInit, block_padding::Pkcs7, generic_array::GenericArray},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use roxmltree::{Document, Node, ParsingOptions};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, sync::atomic::AtomicBool};
use zeroize::Zeroizing;

pub const JENKINS_MAGIC: &[u8] = b"::::MAGIC::::";
pub const MAX_JENKINS_KEY_BYTES: u64 = 1024 * 1024;
const MAX_XML_NODES: usize = 200_000;
const MAX_SECRET_CIPHERTEXT_BYTES: usize = 512 * 1024;

#[derive(Default)]
pub struct JenkinsParseResult {
    pub credentials: Vec<CredentialRecord>,
    pub warnings: u64,
}

/// Derive the 16-byte Jenkins AES-128 key from `master.key` bytes (`SHA256(master.key)[0..16]`).
pub fn derive_master_aes_key(master_key_bytes: &[u8]) -> Zeroizing<[u8; 16]> {
    let digest = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(master_key_bytes)));
    let mut key = Zeroizing::new([0u8; 16]);
    key.copy_from_slice(&digest[..16]);
    key
}

/// Decrypt `secrets/hudson.util.Secret` using `master.key` bytes and verify the Jenkins
/// `::::MAGIC::::` trailer to extract the 16-byte `confidentiality_key`.
pub fn decrypt_hudson_secret(
    master_key_bytes: &[u8],
    hudson_secret_bytes: &[u8],
) -> Result<Zeroizing<[u8; 16]>, PluginError> {
    if master_key_bytes.is_empty() || hudson_secret_bytes.is_empty() {
        return Err(PluginError::Malformed);
    }

    // Try exact raw bytes first, then ASCII-whitespace-trimmed master.key if it differs
    // (some fixtures/editors append a trailing newline to master.key).
    let primary_key = derive_master_aes_key(master_key_bytes);
    if let Ok(conf_key) = decrypt_hudson_secret_with_key(&primary_key, hudson_secret_bytes) {
        return Ok(conf_key);
    }

    let trimmed = trim_ascii_whitespace(master_key_bytes);
    if !trimmed.is_empty() && trimmed.len() != master_key_bytes.len() {
        let trimmed_key = derive_master_aes_key(trimmed);
        if let Ok(conf_key) = decrypt_hudson_secret_with_key(&trimmed_key, hudson_secret_bytes) {
            return Ok(conf_key);
        }
    }

    Err(PluginError::Malformed)
}

fn decrypt_hudson_secret_with_key(
    master_aes_key: &[u8; 16],
    hudson_secret_bytes: &[u8],
) -> Result<Zeroizing<[u8; 16]>, PluginError> {
    // 1. Modern Jenkins v1 framing (0x01 || BE32(iv_len=16) || BE32(data_len) || iv || ciphertext)
    if let Some(plain) = try_decrypt_v1_payload(master_aes_key, hudson_secret_bytes)
        && let Some(conf_key) = extract_confidentiality_key_from_magic(&plain)
    {
        return Ok(conf_key);
    }

    // 2. Classic/Standard Jenkins AES-128-ECB framing
    if hudson_secret_bytes.len() >= 16 && hudson_secret_bytes.len().is_multiple_of(16) {
        let decrypted = aes128_ecb_decrypt(master_aes_key, hudson_secret_bytes);
        // Check strict PKCS#7 unpadded form first, then raw-block MAGIC form.
        if let Some(unpadded) = strip_strict_pkcs7(&decrypted)
            && let Some(conf_key) = extract_confidentiality_key_from_magic(unpadded)
        {
            return Ok(conf_key);
        }
        if let Some(conf_key) = extract_confidentiality_key_from_magic(&decrypted) {
            return Ok(conf_key);
        }
    }

    Err(PluginError::Malformed)
}

fn extract_confidentiality_key_from_magic(decrypted: &[u8]) -> Option<Zeroizing<[u8; 16]>> {
    let pos = find_subslice(decrypted, JENKINS_MAGIC)?;
    if pos < 16 {
        return None;
    }
    let trailing = &decrypted[pos + JENKINS_MAGIC.len()..];
    if !valid_magic_trailer_padding(trailing) {
        return None;
    }
    let mut key = Zeroizing::new([0u8; 16]);
    key.copy_from_slice(&decrypted[..16]);
    Some(key)
}

fn valid_magic_trailer_padding(trailing: &[u8]) -> bool {
    if trailing.is_empty() {
        return true;
    }
    if trailing.len() > 16 {
        return false;
    }
    // Either all-zero padding or valid PKCS#7 pad byte repetition.
    let all_zero = trailing.iter().all(|&b| b == 0);
    let pkcs7_like = {
        let pad = *trailing.last().unwrap_or(&0);
        pad >= 1
            && usize::from(pad) <= 16
            && usize::from(pad) >= trailing.len()
            && trailing.iter().all(|&b| b == pad)
    };
    all_zero || pkcs7_like
}

/// Decrypt a single Jenkins secret string (typically `{<base64>}`) using the 16-byte
/// `confidentiality_key`. Supports both v1 (`0x01` AES-128-CBC + strict PKCS#7) and
/// legacy v0 (AES-128-ECB + `::::MAGIC::::` trailer).
pub fn decrypt_jenkins_secret(
    confidentiality_key: &[u8; 16],
    encoded: &str,
) -> Option<Zeroizing<Vec<u8>>> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SECRET_CIPHERTEXT_BYTES * 2 {
        return None;
    }

    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(trimmed);

    let cleaned = Zeroizing::new(
        inner
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    if cleaned.is_empty() {
        return None;
    }
    let payload = Zeroizing::new(BASE64.decode(cleaned.as_bytes()).ok()?);
    if payload.is_empty() || payload.len() > MAX_SECRET_CIPHERTEXT_BYTES {
        return None;
    }

    // Modern Jenkins v1: byte[0] == 0x01, iv_len = BE32(1..5) == 16, data_len = BE32(5..9)
    if payload[0] == 0x01 {
        if let Some(plain) = try_decrypt_v1_payload(confidentiality_key, &payload) {
            return Some(plain);
        }
        // Only fall through to v0 if the payload is not a valid v1 header AND is block-aligned.
        if !payload.len().is_multiple_of(16) {
            return None;
        }
    }

    // Legacy Jenkins v0: AES-128-ECB + "::::MAGIC::::" trailer
    if payload.len() >= 16 && payload.len().is_multiple_of(16) {
        let decrypted = aes128_ecb_decrypt(confidentiality_key, &payload);
        if let Some(unpadded) = strip_strict_pkcs7(&decrypted)
            && let Some(plain) = unpadded.strip_suffix(JENKINS_MAGIC)
        {
            return Some(Zeroizing::new(plain.to_vec()));
        }
        if let Some(pos) = find_subslice(&decrypted, JENKINS_MAGIC)
            && valid_magic_trailer_padding(&decrypted[pos + JENKINS_MAGIC.len()..])
        {
            return Some(Zeroizing::new(decrypted[..pos].to_vec()));
        }
    }

    None
}

fn try_decrypt_v1_payload(
    key: &[u8; 16],
    payload: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    if payload.len() < 9 || payload[0] != 0x01 {
        return None;
    }
    let iv_len = u32::from_be_bytes(payload[1..5].try_into().ok()?) as usize;
    let data_len = u32::from_be_bytes(payload[5..9].try_into().ok()?) as usize;
    if iv_len != 16 || data_len == 0 || !data_len.is_multiple_of(16) {
        return None;
    }
    let data_start = 9usize.checked_add(iv_len)?;
    let data_end = data_start.checked_add(data_len)?;
    // Allow exact framing or Jenkins outer block-aligned padding (< 16 bytes trailing).
    if data_end > payload.len() || payload.len() - data_end >= 16 {
        return None;
    }

    let iv = &payload[9..data_start];
    let ciphertext = &payload[data_start..data_end];
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let decryptor = cbc::Decryptor::<Aes128>::new_from_slices(key, iv).ok()?;
    let plain = decryptor.decrypt_padded_mut::<Pkcs7>(&mut buf).ok()?;
    Some(Zeroizing::new(plain.to_vec()))
}

fn aes128_ecb_decrypt(key: &[u8; 16], ciphertext: &[u8]) -> Zeroizing<Vec<u8>> {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut out = Zeroizing::new(ciphertext.to_vec());
    for chunk in out.chunks_exact_mut(16) {
        cipher.decrypt_block(GenericArray::from_mut_slice(chunk));
    }
    out
}

pub(crate) fn strip_strict_pkcs7(data: &[u8]) -> Option<&[u8]> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return None;
    }
    let pad = *data.last()?;
    let pad_len = usize::from(pad);
    if pad_len == 0 || pad_len > 16 || pad_len > data.len() {
        return None;
    }
    let split = data.len() - pad_len;
    if data[split..].iter().all(|&b| b == pad) {
        Some(&data[..split])
    } else {
        None
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map(|i| i + 1)
        .unwrap_or(start);
    &bytes[start..end]
}

struct JenkinsCompanions {
    master_key_path: Option<PathBuf>,
    hudson_secret_path: Option<PathBuf>,
    credentials_xml_path: Option<PathBuf>,
}

fn locate_jenkins_companions(input: &InputMessage) -> Result<JenkinsCompanions, PluginError> {
    let mut out = JenkinsCompanions {
        master_key_path: None,
        hudson_secret_path: None,
        credentials_xml_path: None,
    };

    let companion_sources = input.metadata.get("companion_source_paths");
    for (index, staged_path) in input.companions.iter().enumerate() {
        let comp_source_owned: String;
        let comp_source = if let Some(sources) = companion_sources {
            companion_source_path(sources, staged_path, index)?
        } else {
            comp_source_owned = staged_path.to_string_lossy().into_owned();
            comp_source_owned.as_str()
        };
        validate_path_no_traversal(comp_source)?;

        let basename = comp_source
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();

        if basename == "master.key" {
            if out.master_key_path.is_some() {
                return Err(PluginError::InvalidContext);
            }
            out.master_key_path = Some(staged_path.clone());
        } else if basename == "hudson.util.secret" {
            if out.hudson_secret_path.is_some() {
                return Err(PluginError::InvalidContext);
            }
            out.hudson_secret_path = Some(staged_path.clone());
        } else if basename == "credentials.xml" {
            if out.credentials_xml_path.is_some() {
                return Err(PluginError::InvalidContext);
            }
            out.credentials_xml_path = Some(staged_path.clone());
        }
    }

    Ok(out)
}

/// Resolve Jenkins `confidentiality_key` from companion `master.key` and `hudson.util.Secret`.
/// Returns `Ok(None)` when companions are absent (locked mode), `Err` on symlink/limit/malformed.
fn resolve_confidentiality_key(
    master_key_path: Option<&PathBuf>,
    hudson_secret_path: Option<&PathBuf>,
    hudson_secret_override: Option<&[u8]>,
    cancelled: &AtomicBool,
) -> Result<(Option<Zeroizing<[u8; 16]>>, u64), PluginError> {
    check(cancelled)?;
    let Some(mk_path) = master_key_path else {
        // Still validate hudson.util.Secret companion is not a symlink if provided.
        if let Some(hs_path) = hudson_secret_path {
            let _ = read_bounded(hs_path, MAX_JENKINS_KEY_BYTES)?;
        }
        return Ok((None, 0));
    };

    let mk_bytes = Zeroizing::new(read_bounded(mk_path, MAX_JENKINS_KEY_BYTES)?);
    check(cancelled)?;

    let hs_bytes_owned;
    let hs_bytes: &[u8] = if let Some(override_bytes) = hudson_secret_override {
        override_bytes
    } else if let Some(hs_path) = hudson_secret_path {
        hs_bytes_owned = Zeroizing::new(read_bounded(hs_path, MAX_JENKINS_KEY_BYTES)?);
        &hs_bytes_owned
    } else {
        return Ok((None, 0));
    };

    match decrypt_hudson_secret(&mk_bytes, hs_bytes) {
        Ok(conf_key) => Ok((Some(conf_key), 0)),
        Err(_) => Ok((None, 1)),
    }
}

/// Parse Jenkins `credentials.xml` bytes (with optional staged `master.key` + `hudson.util.Secret`
/// companions) and emit reveal-gated or locked `CredentialRecord` entries.
pub fn parse_jenkins_credentials_xml(
    xml_bytes: &[u8],
    input: &InputMessage,
    hudson_secret_override: Option<&[u8]>,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<JenkinsParseResult, PluginError> {
    check(cancelled)?;
    let text = std::str::from_utf8(xml_bytes).map_err(|_| PluginError::Malformed)?;

    // Always parse strictly with allow_dtd: false so XXE/DTD payloads are rejected immediately.
    let opts = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_XML_NODES as u32,
    };
    let doc = Document::parse_with_options(text, opts).map_err(|_| PluginError::Malformed)?;

    // Content check: verify this is actually a Jenkins CloudBees credentials store.
    if !is_jenkins_credentials_document(&doc, text) {
        return Ok(JenkinsParseResult::default());
    }

    let companions = locate_jenkins_companions(input)?;
    let (confidentiality_key, key_warnings) = resolve_confidentiality_key(
        companions.master_key_path.as_ref(),
        companions.hudson_secret_path.as_ref(),
        hudson_secret_override,
        cancelled,
    )?;

    let mut result = JenkinsParseResult {
        credentials: Vec::new(),
        warnings: key_warnings,
    };

    let has_key_companions = companions.master_key_path.is_some()
        && (companions.hudson_secret_path.is_some() || hudson_secret_override.is_some());

    for node in doc.descendants() {
        check(cancelled)?;
        if !node.is_element() {
            continue;
        }
        let tag = node.tag_name().name();
        if tag.ends_with("UsernamePasswordCredentialsImpl") {
            extract_username_password(
                node,
                confidentiality_key.as_deref(),
                has_key_companions,
                max_records,
                &mut result,
            )?;
        } else if tag.ends_with("StringCredentialsImpl") {
            extract_string_credential(
                node,
                confidentiality_key.as_deref(),
                has_key_companions,
                max_records,
                &mut result,
            )?;
        } else if tag.ends_with("BasicSSHUserPrivateKey") {
            extract_ssh_private_key(
                node,
                confidentiality_key.as_deref(),
                has_key_companions,
                max_records,
                &mut result,
            )?;
        } else if tag.ends_with("AWSCredentialsImpl") {
            extract_aws_credentials(
                node,
                confidentiality_key.as_deref(),
                has_key_companions,
                max_records,
                &mut result,
            )?;
        } else if tag.ends_with("FileCredentialsImpl") {
            extract_file_credentials(
                node,
                confidentiality_key.as_deref(),
                has_key_companions,
                max_records,
                &mut result,
            )?;
        }
    }

    Ok(result)
}

/// Handle a staged `secrets/hudson.util.Secret` primary input.
/// Never emits `master.key` or `confidentiality_key`; if a companion `credentials.xml` is staged,
/// decrypts and returns its credential records.
pub fn parse_jenkins_hudson_secret_input(
    hudson_secret_bytes: &[u8],
    input: &InputMessage,
    max_input_bytes: u64,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<JenkinsParseResult, PluginError> {
    check(cancelled)?;
    let companions = locate_jenkins_companions(input)?;
    if let Some(ref creds_path) = companions.credentials_xml_path {
        let xml_bytes = read_bounded(creds_path, max_input_bytes)?;
        return parse_jenkins_credentials_xml(
            &xml_bytes,
            input,
            Some(hudson_secret_bytes),
            max_records,
            cancelled,
        );
    }
    // Validate master.key companion isn't a symlink if provided, but never emit key material.
    if let Some(ref mk_path) = companions.master_key_path {
        let _ = read_bounded(mk_path, MAX_JENKINS_KEY_BYTES)?;
    }
    Ok(JenkinsParseResult::default())
}

fn is_jenkins_credentials_document(doc: &Document<'_>, raw_text: &str) -> bool {
    if raw_text.contains("<com.cloudbees.plugins.credentials") {
        return true;
    }
    let root_name = doc.root_element().tag_name().name();
    root_name.starts_with("com.cloudbees.plugins.credentials.")
}

fn child_text(node: Node<'_, '_>, tag: &str) -> Option<String> {
    node.children()
        .find(|c| c.is_element() && c.tag_name().name() == tag)
        .and_then(|c| c.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn child_secret_raw(node: Node<'_, '_>, tag: &str) -> Option<Zeroizing<String>> {
    node.children()
        .find(|c| c.is_element() && c.tag_name().name() == tag)
        .and_then(|c| c.text())
        .map(|s| Zeroizing::new(s.trim().to_owned()))
        .filter(|s| !s.is_empty())
}

fn push_jenkins_record(
    max_records: usize,
    result: &mut JenkinsParseResult,
    record: CredentialRecord,
) -> Result<(), PluginError> {
    if result.credentials.len() >= max_records {
        return Err(PluginError::RecordLimit(max_records));
    }
    result.credentials.push(record);
    Ok(())
}

fn resolve_secret_field(
    raw_encrypted: Option<Zeroizing<String>>,
    confidentiality_key: Option<&[u8; 16]>,
    has_key_companions: bool,
    allow_binary_b64_fallback: bool,
    warnings: &mut u64,
) -> (DecryptionStatus, Option<Zeroizing<String>>, Option<&'static str>, bool) {
    let Some(raw) = raw_encrypted else {
        return (DecryptionStatus::Locked, None, None, false);
    };

    let Some(conf_key) = confidentiality_key else {
        if has_key_companions {
            return (DecryptionStatus::DecryptionFailed, None, None, false);
        }
        return (DecryptionStatus::Locked, None, None, false);
    };

    let is_v1 = is_v1_encoded(raw.as_str());
    match decrypt_jenkins_secret(conf_key, raw.as_str()) {
        Some(plain_bytes) => {
            let method = if is_v1 {
                "jenkins_v1_aes128_cbc"
            } else {
                "jenkins_v0_aes128_ecb"
            };
            match std::str::from_utf8(&plain_bytes) {
                Ok(text) => {
                    let (bounded, truncated) =
                        truncate_utf8_secret(text, MAX_SECRET_OUTPUT_BYTES);
                    (
                        DecryptionStatus::Decrypted,
                        Some(bounded),
                        Some(method),
                        truncated,
                    )
                }
                Err(_) if allow_binary_b64_fallback => {
                    let b64 = Zeroizing::new(BASE64.encode(plain_bytes.as_slice()));
                    let (bounded, truncated) =
                        truncate_utf8_secret(b64.as_str(), MAX_SECRET_OUTPUT_BYTES);
                    (
                        DecryptionStatus::Decrypted,
                        Some(bounded),
                        Some(method),
                        truncated,
                    )
                }
                Err(_) => {
                    *warnings += 1;
                    (DecryptionStatus::DecryptionFailed, None, None, false)
                }
            }
        }
        None => {
            *warnings += 1;
            (DecryptionStatus::DecryptionFailed, None, None, false)
        }
    }
}

fn is_v1_encoded(encoded: &str) -> bool {
    let trimmed = encoded.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(trimmed);
    let cleaned: String = inner.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    BASE64
        .decode(cleaned.as_bytes())
        .ok()
        .is_some_and(|b| b.len() >= 9 && b[0] == 0x01)
}

fn extract_username_password(
    node: Node<'_, '_>,
    confidentiality_key: Option<&[u8; 16]>,
    has_key_companions: bool,
    max_records: usize,
    result: &mut JenkinsParseResult,
) -> Result<(), PluginError> {
    let credential_id = child_text(node, "id");
    let description = child_text(node, "description");
    let username = child_text(node, "username");
    let password_raw = child_secret_raw(node, "password");

    let (status, secret, method, truncated) = resolve_secret_field(
        password_raw,
        confidentiality_key,
        has_key_companions,
        false,
        &mut result.warnings,
    );

    push_jenkins_record(
        max_records,
        result,
        CredentialRecord {
            client: CredentialClient::Jenkins,
            decryption_status: status,
            credential_kind: "username_password",
            credential_id,
            description,
            username,
            key_name: Some("password".into()),
            secret,
            secret_truncated: truncated,
            vault_id: None,
            vault_version: None,
            resource_address: None,
            resource_type: None,
            resource_name: None,
            provider: None,
            attribute_path: None,
            terraform_version: None,
            state_serial: None,
            state_lineage: None,
            decryption_method: method,
        },
    )
}

fn extract_string_credential(
    node: Node<'_, '_>,
    confidentiality_key: Option<&[u8; 16]>,
    has_key_companions: bool,
    max_records: usize,
    result: &mut JenkinsParseResult,
) -> Result<(), PluginError> {
    let credential_id = child_text(node, "id");
    let description = child_text(node, "description");
    let secret_raw = child_secret_raw(node, "secret");

    let (status, secret, method, truncated) = resolve_secret_field(
        secret_raw,
        confidentiality_key,
        has_key_companions,
        false,
        &mut result.warnings,
    );

    push_jenkins_record(
        max_records,
        result,
        CredentialRecord {
            client: CredentialClient::Jenkins,
            decryption_status: status,
            credential_kind: "secret_text",
            credential_id,
            description,
            username: None,
            key_name: Some("secret".into()),
            secret,
            secret_truncated: truncated,
            vault_id: None,
            vault_version: None,
            resource_address: None,
            resource_type: None,
            resource_name: None,
            provider: None,
            attribute_path: None,
            terraform_version: None,
            state_serial: None,
            state_lineage: None,
            decryption_method: method,
        },
    )
}

fn extract_ssh_private_key(
    node: Node<'_, '_>,
    confidentiality_key: Option<&[u8; 16]>,
    has_key_companions: bool,
    max_records: usize,
    result: &mut JenkinsParseResult,
) -> Result<(), PluginError> {
    let credential_id = child_text(node, "id");
    let description = child_text(node, "description");
    let username = child_text(node, "username");
    let passphrase_raw = child_secret_raw(node, "passphrase");

    let private_key_raw = child_secret_raw(node, "privateKey").or_else(|| {
        node.children()
            .find(|c| c.is_element() && c.tag_name().name() == "privateKeySource")
            .and_then(|src| child_secret_raw(src, "privateKey"))
    });

    let (status, secret, method, truncated) = resolve_secret_field(
        private_key_raw,
        confidentiality_key,
        has_key_companions,
        false,
        &mut result.warnings,
    );

    push_jenkins_record(
        max_records,
        result,
        CredentialRecord {
            client: CredentialClient::Jenkins,
            decryption_status: status,
            credential_kind: "ssh_private_key",
            credential_id: credential_id.clone(),
            description: description.clone(),
            username: username.clone(),
            key_name: Some("privateKey".into()),
            secret,
            secret_truncated: truncated,
            vault_id: None,
            vault_version: None,
            resource_address: None,
            resource_type: None,
            resource_name: None,
            provider: None,
            attribute_path: None,
            terraform_version: None,
            state_serial: None,
            state_lineage: None,
            decryption_method: method,
        },
    )?;

    if passphrase_raw.is_some() {
        let (p_status, p_secret, p_method, p_truncated) = resolve_secret_field(
            passphrase_raw,
            confidentiality_key,
            has_key_companions,
            false,
            &mut result.warnings,
        );
        push_jenkins_record(
            max_records,
            result,
            CredentialRecord {
                client: CredentialClient::Jenkins,
                decryption_status: p_status,
                credential_kind: "ssh_private_key_passphrase",
                credential_id,
                description,
                username,
                key_name: Some("passphrase".into()),
                secret: p_secret,
                secret_truncated: p_truncated,
                vault_id: None,
                vault_version: None,
                resource_address: None,
                resource_type: None,
                resource_name: None,
                provider: None,
                attribute_path: None,
                terraform_version: None,
                state_serial: None,
                state_lineage: None,
                decryption_method: p_method,
            },
        )?;
    }

    Ok(())
}

fn extract_aws_credentials(
    node: Node<'_, '_>,
    confidentiality_key: Option<&[u8; 16]>,
    has_key_companions: bool,
    max_records: usize,
    result: &mut JenkinsParseResult,
) -> Result<(), PluginError> {
    let credential_id = child_text(node, "id");
    let description = child_text(node, "description");
    let access_key = child_text(node, "accessKey");
    let secret_key_raw = child_secret_raw(node, "secretKey");

    let (status, secret, method, truncated) = resolve_secret_field(
        secret_key_raw,
        confidentiality_key,
        has_key_companions,
        false,
        &mut result.warnings,
    );

    push_jenkins_record(
        max_records,
        result,
        CredentialRecord {
            client: CredentialClient::Jenkins,
            decryption_status: status,
            credential_kind: "aws_credentials",
            credential_id,
            description,
            username: access_key,
            key_name: Some("secretKey".into()),
            secret,
            secret_truncated: truncated,
            vault_id: None,
            vault_version: None,
            resource_address: None,
            resource_type: None,
            resource_name: None,
            provider: None,
            attribute_path: None,
            terraform_version: None,
            state_serial: None,
            state_lineage: None,
            decryption_method: method,
        },
    )
}

fn extract_file_credentials(
    node: Node<'_, '_>,
    confidentiality_key: Option<&[u8; 16]>,
    has_key_companions: bool,
    max_records: usize,
    result: &mut JenkinsParseResult,
) -> Result<(), PluginError> {
    let credential_id = child_text(node, "id");
    let description = child_text(node, "description");
    let file_name = child_text(node, "fileName");
    let secret_raw =
        child_secret_raw(node, "secretBytes").or_else(|| child_secret_raw(node, "secret"));

    let (status, secret, method, truncated) = resolve_secret_field(
        secret_raw,
        confidentiality_key,
        has_key_companions,
        true,
        &mut result.warnings,
    );

    push_jenkins_record(
        max_records,
        result,
        CredentialRecord {
            client: CredentialClient::Jenkins,
            decryption_status: status,
            credential_kind: "secret_file",
            credential_id,
            description,
            username: None,
            key_name: file_name.or_else(|| Some("secretBytes".into())),
            secret,
            secret_truncated: truncated,
            vault_id: None,
            vault_version: None,
            resource_address: None,
            resource_type: None,
            resource_name: None,
            provider: None,
            attribute_path: None,
            terraform_version: None,
            state_serial: None,
            state_lineage: None,
            decryption_method: method,
        },
    )
}
