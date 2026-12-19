//! Offline Royal TS (`.rtsx` / `.rtsz`) XML parsing and AES-256-CBC PBKDF2-HMAC-SHA1 decryption.

use aes::Aes256;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use roxmltree::{Document, Node, ParsingOptions};
use sha1::Sha1;
use sha2::Sha256;
use std::sync::atomic::{AtomicBool, Ordering};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAX_XML_NODES: u32 = 100_000;
const MAX_XML_DEPTH: usize = 64;
const MAX_PBKDF2_ITERATIONS: u32 = 1_000_000;
const DEFAULT_PBKDF2_ITERATIONS: u32 = 1_000;
const MAX_ENCRYPTED_B64_BYTES: usize = 16 * 1024 * 1024;
const MAX_SECRET_BYTES: usize = 4096;
const RTS1_MAGIC: &[u8; 4] = b"RTS1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoyalTsError {
    Malformed,
    KdfLimit,
    Cancelled,
}

#[derive(Debug, Clone)]
pub enum RoyalPasswordSpec {
    None,
    Plaintext(Zeroizing<String>),
    Encrypted {
        payload_b64: Zeroizing<String>,
        salt_b64: Option<String>,
        iv_b64: Option<String>,
        iterations: Option<u32>,
        hmac_b64: Option<String>,
    },
}

pub struct RoyalEntry {
    pub session_name: Option<String>,
    pub protocol: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub folder_path: Option<String>,
    pub password: RoyalPasswordSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoyalPasswordOutcome {
    NoPassword,
    Plaintext,
    Decrypted {
        method: &'static str,
        authenticated: bool,
    },
    Locked,
    Failed,
}

pub fn looks_like_royalts_xml(text: &str) -> bool {
    text.contains("<RoyalDocument")
        || text.contains("<RoyalEncryptedDocument")
        || text.contains("<RoyalSSHConnection")
        || text.contains("<RoyalRDPConnection")
        || text.contains("<RoyalCredential")
}

pub fn parse_royalts_xml(
    text: &str,
    royalts_password: Option<&str>,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<RoyalEntry>, RoyalTsError> {
    check_cancel(cancelled)?;
    let opts = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_XML_NODES,
    };
    let doc = Document::parse_with_options(text, opts).map_err(|_| RoyalTsError::Malformed)?;
    let root = doc.root_element();

    let doc_has_password = child_text_bool(root, "HasPassword")
        || child_text_bool(root, "IsEncrypted")
        || root
            .attribute("Encrypted")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    // Handle document-level encrypted wrapper (<RoyalEncryptedDocument> or <EncryptedData>).
    if root.tag_name().name() == "RoyalEncryptedDocument"
        || find_direct_child(root, "EncryptedData").is_some()
        || find_direct_child(root, "EncryptedContent").is_some()
    {
        return parse_encrypted_document(root, royalts_password, max_records, cancelled);
    }

    let mut entries = Vec::new();
    let mut folder_stack = Vec::new();
    collect_nodes(
        root,
        doc_has_password,
        0,
        &mut folder_stack,
        &mut entries,
        max_records,
        cancelled,
    )?;

    if entries.is_empty() && !looks_like_royalts_xml(text) {
        return Err(RoyalTsError::Malformed);
    }

    Ok(entries)
}

fn parse_encrypted_document(
    root: Node<'_, '_>,
    royalts_password: Option<&str>,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<RoyalEntry>, RoyalTsError> {
    check_cancel(cancelled)?;
    let doc_name = child_text(root, "Name").or_else(|| root.attribute("Name").map(str::to_owned));
    let enc_node = find_direct_child(root, "EncryptedData")
        .or_else(|| find_direct_child(root, "EncryptedContent"))
        .unwrap_or(root);
    let payload_b64 = child_text(enc_node, "Ciphertext")
        .or_else(|| enc_node.text().map(|s| s.trim().to_owned()))
        .filter(|s| !s.is_empty())
        .ok_or(RoyalTsError::Malformed)?;
    let salt_b64 = child_text(enc_node, "Salt")
        .or_else(|| enc_node.attribute("Salt").map(str::to_owned))
        .or_else(|| child_text(root, "Salt"));
    let iv_b64 = child_text(enc_node, "IV")
        .or_else(|| enc_node.attribute("IV").map(str::to_owned))
        .or_else(|| child_text(root, "IV"));
    let hmac_b64 = child_text(enc_node, "Hmac")
        .or_else(|| enc_node.attribute("Hmac").map(str::to_owned))
        .or_else(|| child_text(root, "Hmac"));
    let iterations = child_text(enc_node, "Iterations")
        .or_else(|| enc_node.attribute("Iterations").map(str::to_owned))
        .or_else(|| child_text(root, "Iterations"))
        .and_then(|s| s.parse::<u32>().ok());

    let Some(password) = royalts_password else {
        return Ok(vec![RoyalEntry {
            session_name: doc_name,
            protocol: Some("RoyalDocument".into()),
            host: None,
            port: None,
            username: None,
            folder_path: None,
            password: RoyalPasswordSpec::Encrypted {
                payload_b64: Zeroizing::new(payload_b64),
                salt_b64,
                iv_b64,
                iterations,
                hmac_b64,
            },
        }]);
    };

    let (decrypted_bytes, _authenticated) = match decrypt_royalts_bytes(
        &payload_b64,
        salt_b64.as_deref(),
        iv_b64.as_deref(),
        iterations,
        hmac_b64.as_deref(),
        password,
        cancelled,
    ) {
        Ok(ok) => ok,
        Err(RoyalTsError::Cancelled) => return Err(RoyalTsError::Cancelled),
        Err(RoyalTsError::KdfLimit) => return Err(RoyalTsError::KdfLimit),
        Err(RoyalTsError::Malformed) => {
            return Ok(vec![RoyalEntry {
                session_name: doc_name,
                protocol: Some("RoyalDocument".into()),
                host: None,
                port: None,
                username: None,
                folder_path: None,
                password: RoyalPasswordSpec::Encrypted {
                    payload_b64: Zeroizing::new(payload_b64),
                    salt_b64,
                    iv_b64,
                    iterations,
                    hmac_b64,
                },
            }]);
        }
    };

    let Ok(inner_xml) = String::from_utf8(decrypted_bytes.to_vec()).map(Zeroizing::new) else {
        return Ok(vec![RoyalEntry {
            session_name: doc_name,
            protocol: Some("RoyalDocument".into()),
            host: None,
            port: None,
            username: None,
            folder_path: None,
            password: RoyalPasswordSpec::Encrypted {
                payload_b64: Zeroizing::new(payload_b64),
                salt_b64,
                iv_b64,
                iterations,
                hmac_b64,
            },
        }]);
    };

    let opts = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_XML_NODES,
    };
    let inner_doc = match Document::parse_with_options(&inner_xml, opts) {
        Ok(d) => d,
        Err(_) => {
            return Ok(vec![RoyalEntry {
                session_name: doc_name,
                protocol: Some("RoyalDocument".into()),
                host: None,
                port: None,
                username: None,
                folder_path: None,
                password: RoyalPasswordSpec::Encrypted {
                    payload_b64: Zeroizing::new(payload_b64),
                    salt_b64,
                    iv_b64,
                    iterations,
                    hmac_b64,
                },
            }]);
        }
    };

    let mut entries = Vec::new();
    let mut folder_stack = Vec::new();
    collect_nodes(
        inner_doc.root_element(),
        false,
        0,
        &mut folder_stack,
        &mut entries,
        max_records,
        cancelled,
    )?;
    Ok(entries)
}

fn collect_nodes(
    node: Node<'_, '_>,
    doc_has_password: bool,
    depth: usize,
    folder_stack: &mut Vec<String>,
    entries: &mut Vec<RoyalEntry>,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<(), RoyalTsError> {
    check_cancel(cancelled)?;
    if depth > MAX_XML_DEPTH || entries.len() >= max_records {
        return Ok(());
    }

    let tag = node.tag_name().name();
    match tag {
        "RoyalSSHConnection"
        | "RoyalRDPConnection"
        | "RoyalCredential"
        | "RoyalFileTransferConnection"
        | "RoyalTerminalConnection" => {
            let folder_path = (!folder_stack.is_empty()).then(|| folder_stack.join("/"));
            entries.push(parse_connection_node(node, tag, doc_has_password, folder_path));
            return Ok(());
        }
        "RoyalFolder" => {
            let pushed = child_text(node, "Name");
            if let Some(name) = pushed.as_ref() {
                folder_stack.push(name.clone());
            }
            for child in node.children().filter(|c| c.is_element()) {
                collect_nodes(
                    child,
                    doc_has_password,
                    depth + 1,
                    folder_stack,
                    entries,
                    max_records,
                    cancelled,
                )?;
                if entries.len() >= max_records {
                    break;
                }
            }
            if pushed.is_some() {
                folder_stack.pop();
            }
            return Ok(());
        }
        _ => {}
    }

    for child in node.children().filter(|c| c.is_element()) {
        collect_nodes(
            child,
            doc_has_password,
            depth + 1,
            folder_stack,
            entries,
            max_records,
            cancelled,
        )?;
        if entries.len() >= max_records {
            break;
        }
    }

    Ok(())
}

fn parse_connection_node(
    node: Node<'_, '_>,
    tag: &str,
    doc_has_password: bool,
    folder_path: Option<String>,
) -> RoyalEntry {
    let session_name = child_text(node, "Name");
    let raw_uri = child_text(node, "URI");
    let explicit_port = child_text(node, "Port")
        .or_else(|| child_text(node, "SSHPort"))
        .or_else(|| child_text(node, "RDPPort"))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|p| *p > 0);
    let (host, uri_port) = split_uri_host_port(raw_uri.as_deref());
    let port = explicit_port.or(uri_port);

    let protocol = match tag {
        "RoyalSSHConnection" | "RoyalTerminalConnection" => {
            child_text(node, "Protocol").or_else(|| Some("SSH".into()))
        }
        "RoyalRDPConnection" => Some("RDP".into()),
        "RoyalFileTransferConnection" => {
            child_text(node, "Protocol").or_else(|| Some("SFTP".into()))
        }
        "RoyalCredential" => Some("Credential".into()),
        _ => None,
    };

    let username = child_text(node, "Username").or_else(|| child_text(node, "CredentialUsername"));

    let pw_node = find_direct_child(node, "Password")
        .or_else(|| find_direct_child(node, "CredentialPassword"));
    let password = match pw_node {
        None => RoyalPasswordSpec::None,
        Some(el) => parse_password_element(el, doc_has_password),
    };

    RoyalEntry {
        session_name,
        protocol,
        host,
        port,
        username,
        folder_path,
        password,
    }
}

fn parse_password_element(el: Node<'_, '_>, doc_has_password: bool) -> RoyalPasswordSpec {
    let raw = el
        .text()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_owned()));
    let Some(raw) = raw else {
        return RoyalPasswordSpec::None;
    };

    let attr_encrypted = el
        .attribute("Encrypted")
        .or_else(|| el.attribute("IsEncrypted"))
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let attr_plaintext = el
        .attribute("Encrypted")
        .or_else(|| el.attribute("IsEncrypted"))
        .is_some_and(|v| v.eq_ignore_ascii_case("false"));

    let salt_b64 = el.attribute("Salt").map(str::to_owned);
    let iv_b64 = el.attribute("IV").map(str::to_owned);
    let hmac_b64 = el.attribute("Hmac").map(str::to_owned);
    let iterations = el
        .attribute("Iterations")
        .and_then(|s| s.parse::<u32>().ok());
    let has_crypto_attrs = salt_b64.is_some()
        || iv_b64.is_some()
        || hmac_b64.is_some()
        || el.attribute("Encryption").is_some();

    let is_rts1 = BASE64
        .decode(raw.as_bytes())
        .ok()
        .is_some_and(|b| b.starts_with(RTS1_MAGIC));

    if !attr_plaintext && (attr_encrypted || has_crypto_attrs || doc_has_password || is_rts1) {
        RoyalPasswordSpec::Encrypted {
            payload_b64: raw,
            salt_b64,
            iv_b64,
            iterations,
            hmac_b64,
        }
    } else {
        RoyalPasswordSpec::Plaintext(raw)
    }
}

/// Recover the password for one parsed `RoyalEntry`.
pub fn recover_entry_password(
    entry: &RoyalEntry,
    royalts_password: Option<&str>,
    cancelled: &AtomicBool,
) -> Result<(Option<Zeroizing<String>>, RoyalPasswordOutcome), RoyalTsError> {
    match &entry.password {
        RoyalPasswordSpec::None => Ok((None, RoyalPasswordOutcome::NoPassword)),
        RoyalPasswordSpec::Plaintext(plain) => {
            if plain.len() > MAX_SECRET_BYTES || plain.chars().any(char::is_control) {
                Ok((None, RoyalPasswordOutcome::Failed))
            } else {
                Ok((Some(plain.clone()), RoyalPasswordOutcome::Plaintext))
            }
        }
        RoyalPasswordSpec::Encrypted {
            payload_b64,
            salt_b64,
            iv_b64,
            iterations,
            hmac_b64,
        } => {
            let Some(doc_pw) = royalts_password else {
                return Ok((None, RoyalPasswordOutcome::Locked));
            };
            match decrypt_royalts_bytes(
                payload_b64,
                salt_b64.as_deref(),
                iv_b64.as_deref(),
                *iterations,
                hmac_b64.as_deref(),
                doc_pw,
                cancelled,
            ) {
                Ok((raw_pt, authenticated)) => {
                    if raw_pt.len() > MAX_SECRET_BYTES {
                        return Ok((None, RoyalPasswordOutcome::Failed));
                    }
                    let Ok(text) = String::from_utf8(raw_pt.to_vec()).map(Zeroizing::new) else {
                        return Ok((None, RoyalPasswordOutcome::Failed));
                    };
                    if text.chars().any(char::is_control) {
                        return Ok((None, RoyalPasswordOutcome::Failed));
                    }
                    Ok((
                        Some(text),
                        RoyalPasswordOutcome::Decrypted {
                            method: "royalts_aes256_cbc_pbkdf2_sha1",
                            authenticated,
                        },
                    ))
                }
                Err(RoyalTsError::Cancelled) => Err(RoyalTsError::Cancelled),
                Err(RoyalTsError::KdfLimit) => Err(RoyalTsError::KdfLimit),
                Err(RoyalTsError::Malformed) => Ok((None, RoyalPasswordOutcome::Failed)),
            }
        }
    }
}

/// Decrypt a Royal TS AES-256-CBC + PBKDF2-HMAC-SHA1 payload.
///
/// Supports:
/// 1. Explicit `Salt` (+ optional `IV`, `Iterations`, `Hmac`) XML attributes/elements.
/// 2. Packed `RTS1` binary envelope (`"RTS1" || u32 BE iterations || 16B salt || 16B iv || 32B HMAC-SHA256 || ciphertext`).
/// 3. Packed `.NET Rfc2898DeriveBytes` envelope (`16B salt || 16B iv || ciphertext` with PBKDF2-HMAC-SHA1 key derivation).
pub fn decrypt_royalts_bytes(
    payload_b64: &str,
    salt_b64: Option<&str>,
    iv_b64: Option<&str>,
    iterations: Option<u32>,
    hmac_b64: Option<&str>,
    password: &str,
    cancelled: &AtomicBool,
) -> Result<(Zeroizing<Vec<u8>>, bool), RoyalTsError> {
    check_cancel(cancelled)?;
    if payload_b64.len() > MAX_ENCRYPTED_B64_BYTES {
        return Err(RoyalTsError::Malformed);
    }
    let cleaned: String = payload_b64
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let raw = Zeroizing::new(
        BASE64
            .decode(cleaned.as_bytes())
            .map_err(|_| RoyalTsError::Malformed)?,
    );

    // Format 1: Explicit Salt attribute/element.
    if let Some(s_b64) = salt_b64 {
        let salt = BASE64
            .decode(s_b64.trim().as_bytes())
            .map_err(|_| RoyalTsError::Malformed)?;
        if salt.is_empty() || salt.len() > 64 {
            return Err(RoyalTsError::Malformed);
        }
        let iters = iterations.unwrap_or(DEFAULT_PBKDF2_ITERATIONS);
        if iters == 0 || iters > MAX_PBKDF2_ITERATIONS {
            return Err(RoyalTsError::KdfLimit);
        }
        check_cancel(cancelled)?;
        let (key, iv) = if let Some(i_b64) = iv_b64 {
            let iv_bytes = BASE64
                .decode(i_b64.trim().as_bytes())
                .map_err(|_| RoyalTsError::Malformed)?;
            let iv: [u8; 16] = iv_bytes.try_into().map_err(|_| RoyalTsError::Malformed)?;
            let mut key = Zeroizing::new([0u8; 32]);
            pbkdf2_hmac::<Sha1>(password.as_bytes(), &salt, iters, &mut *key);
            (key, iv)
        } else {
            let mut derived = Zeroizing::new([0u8; 48]);
            pbkdf2_hmac::<Sha1>(password.as_bytes(), &salt, iters, &mut *derived);
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&derived[..32]);
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&derived[32..48]);
            (key, iv)
        };

        let authenticated = if let Some(h_b64) = hmac_b64 {
            let expected = BASE64
                .decode(h_b64.trim().as_bytes())
                .map_err(|_| RoyalTsError::Malformed)?;
            if expected.len() != 32 {
                return Err(RoyalTsError::Malformed);
            }
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&*key)
                .map_err(|_| RoyalTsError::Malformed)?;
            mac.update(&salt);
            mac.update(&iv);
            mac.update(&raw);
            let computed = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
            if !bool::from(computed.as_slice().ct_eq(&expected)) {
                return Err(RoyalTsError::Malformed);
            }
            true
        } else {
            false
        };

        let pt = aes256_cbc_decrypt(&key, &iv, &raw)?;
        return Ok((pt, authenticated));
    }

    // Format 2: Packed RTS1 authenticated envelope.
    // Layout: "RTS1" (4) || iterations u32 BE (4) || salt (16) || iv (16) || hmac-sha256 (32) || ct (>=16)
    if raw.starts_with(RTS1_MAGIC) {
        if raw.len() < 4 + 4 + 16 + 16 + 32 + 16 {
            return Err(RoyalTsError::Malformed);
        }
        let iters = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if iters == 0 || iters > MAX_PBKDF2_ITERATIONS {
            return Err(RoyalTsError::KdfLimit);
        }
        let salt = &raw[8..24];
        let iv: [u8; 16] = raw[24..40]
            .try_into()
            .map_err(|_| RoyalTsError::Malformed)?;
        let expected_mac = &raw[40..72];
        let ct = &raw[72..];

        check_cancel(cancelled)?;
        let mut key = Zeroizing::new([0u8; 32]);
        pbkdf2_hmac::<Sha1>(password.as_bytes(), salt, iters, &mut *key);

        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&*key).map_err(|_| RoyalTsError::Malformed)?;
        mac.update(&raw[..40]);
        mac.update(ct);
        let computed = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
        if !bool::from(computed.as_slice().ct_eq(expected_mac)) {
            return Err(RoyalTsError::Malformed);
        }

        let pt = aes256_cbc_decrypt(&key, &iv, ct)?;
        return Ok((pt, true));
    }

    // Format 3: Packed salt(16) || iv(16) || ct with PBKDF2-HMAC-SHA1.
    if raw.len() >= 48 && (raw.len() - 32).is_multiple_of(16) {
        let iters = iterations.unwrap_or(DEFAULT_PBKDF2_ITERATIONS);
        if iters == 0 || iters > MAX_PBKDF2_ITERATIONS {
            return Err(RoyalTsError::KdfLimit);
        }
        let salt = &raw[..16];
        let iv: [u8; 16] = raw[16..32]
            .try_into()
            .map_err(|_| RoyalTsError::Malformed)?;
        let ct = &raw[32..];
        check_cancel(cancelled)?;
        let mut key = Zeroizing::new([0u8; 32]);
        pbkdf2_hmac::<Sha1>(password.as_bytes(), salt, iters, &mut *key);
        let pt = aes256_cbc_decrypt(&key, &iv, ct)?;
        return Ok((pt, false));
    }

    Err(RoyalTsError::Malformed)
}

fn aes256_cbc_decrypt(
    key: &[u8; 32],
    iv: &[u8; 16],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RoyalTsError> {
    if ct.is_empty() || !ct.len().is_multiple_of(16) {
        return Err(RoyalTsError::Malformed);
    }
    let pt = cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
        .map_err(|_| RoyalTsError::Malformed)?
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|_| RoyalTsError::Malformed)?;
    Ok(Zeroizing::new(pt))
}

fn find_direct_child<'a, 'input>(
    node: Node<'a, 'input>,
    name: &str,
) -> Option<Node<'a, 'input>> {
    node.children()
        .find(|c| c.is_element() && c.tag_name().name() == name)
}

fn child_text(node: Node<'_, '_>, name: &str) -> Option<String> {
    find_direct_child(node, name)
        .and_then(|c| c.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn child_text_bool(node: Node<'_, '_>, name: &str) -> bool {
    child_text(node, name).is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

fn split_uri_host_port(uri: Option<&str>) -> (Option<String>, Option<u16>) {
    let Some(raw) = uri.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, None);
    };
    let without_scheme = raw
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(raw);
    let authority = without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme);
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if let Some((h, p)) = host_port.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
        && port > 0
    {
        return (Some(h.to_owned()), Some(port));
    }
    (Some(host_port.to_owned()), None)
}

fn check_cancel(cancelled: &AtomicBool) -> Result<(), RoyalTsError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(RoyalTsError::Cancelled)
    } else {
        Ok(())
    }
}
