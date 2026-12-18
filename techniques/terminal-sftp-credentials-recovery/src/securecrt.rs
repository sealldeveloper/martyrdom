//! Offline VanDyke SecureCRT session (`.ini`) parsing and credential decryption.

use aes::Aes256;
use blowfish::Blowfish;
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAX_CIPHERTEXT_BYTES: usize = 64 * 1024;
const MAX_SECRET_BYTES: usize = 4096;

/// Documented VanDyke SecureCRT legacy (`u<hex>`) Blowfish-CBC two-pass keys.
const LEGACY_BLOWFISH_KEY1: [u8; 16] = [
    0x24, 0xA6, 0x3D, 0xDE, 0x5B, 0xD3, 0xB3, 0x82, 0x9C, 0x7E, 0x06, 0xF4, 0x08, 0x16, 0xAA, 0x07,
];
const LEGACY_BLOWFISH_KEY2: [u8; 16] = [
    0x5F, 0xB0, 0x45, 0xA2, 0x94, 0x17, 0xD9, 0x16, 0xC6, 0xC6, 0xA2, 0xFF, 0x06, 0x41, 0x82, 0xB7,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureCrtError {
    Malformed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordOutcome {
    NoPassword,
    Decrypted {
        method: &'static str,
        authenticated: bool,
    },
    Locked {
        method: &'static str,
    },
    Failed {
        method: &'static str,
    },
}

pub struct SecureCrtSession {
    pub hostname: Option<String>,
    pub username: Option<String>,
    pub port: Option<u16>,
    pub protocol: Option<String>,
    pub identity_file: Option<String>,
    pub password_v2: Option<Zeroizing<String>>,
    pub password_legacy: Option<Zeroizing<String>>,
}

pub fn looks_like_securecrt_ini(text: &str) -> bool {
    text.lines().take(64).any(|line| {
        let trimmed = line.trim();
        (trimmed.starts_with("S:\"") || trimmed.starts_with("D:\"") || trimmed.starts_with("Z:\""))
            && trimmed.contains("\"=")
    })
}

pub fn parse_session_ini(text: &str) -> Result<SecureCrtSession, SecureCrtError> {
    let mut hostname = None;
    let mut username = None;
    let mut protocol = None;
    let mut identity_file = None;
    let mut password_v2 = None;
    let mut password_legacy = None;
    let mut ssh2_port = None;
    let mut ssh1_port = None;
    let mut telnet_port = None;
    let mut generic_port = None;
    let mut typed_entries = 0usize;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        let Some((prefix, rest)) = line.split_once(":\"") else {
            continue;
        };
        if prefix.len() != 1 || !matches!(prefix.as_bytes()[0], b'S' | b'D' | b'B' | b'Z') {
            continue;
        }
        let Some((key, val)) = rest.split_once("\"=") else {
            continue;
        };
        typed_entries += 1;

        match (prefix, key) {
            ("S", "Hostname") => {
                if !val.is_empty() {
                    hostname = Some(val.to_owned());
                }
            }
            ("S", "Username") => {
                if !val.is_empty() {
                    username = Some(val.to_owned());
                }
            }
            ("S", "Protocol Name") => {
                if !val.is_empty() {
                    protocol = Some(val.to_owned());
                }
            }
            ("S", "Identity Filename V2") | ("S", "Identity Filename") => {
                if !val.is_empty() && identity_file.is_none() {
                    identity_file = Some(val.to_owned());
                }
            }
            ("S", "Password V2") => {
                if !val.is_empty() {
                    password_v2 = Some(Zeroizing::new(val.to_owned()));
                }
            }
            ("S", "Password") => {
                if !val.is_empty() {
                    password_legacy = Some(Zeroizing::new(val.to_owned()));
                }
            }
            ("D", "[SSH2] Port") => ssh2_port = parse_hex_port(val),
            ("D", "[SSH1] Port") => ssh1_port = parse_hex_port(val),
            ("D", "[Telnet] Port") => telnet_port = parse_hex_port(val),
            ("D", "Port") | ("D", "[SFTP] Port") => generic_port = parse_hex_port(val),
            _ => {}
        }
    }

    if typed_entries == 0 {
        return Err(SecureCrtError::Malformed);
    }

    let port = match protocol.as_deref() {
        Some(p) if p.eq_ignore_ascii_case("SSH2") => ssh2_port.or(generic_port),
        Some(p) if p.eq_ignore_ascii_case("SSH1") => ssh1_port.or(generic_port),
        Some(p) if p.eq_ignore_ascii_case("Telnet") => telnet_port.or(generic_port),
        _ => ssh2_port.or(generic_port).or(ssh1_port).or(telnet_port),
    };

    Ok(SecureCrtSession {
        hostname,
        username,
        port,
        protocol,
        identity_file,
        password_v2,
        password_legacy,
    })
}

fn parse_hex_port(val: &str) -> Option<u16> {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() > 8 {
        return None;
    }
    let parsed = u32::from_str_radix(trimmed, 16).ok()?;
    u16::try_from(parsed).ok().filter(|p| *p > 0)
}

/// Decrypt a SecureCRT session's saved password (`Password V2` preferred over legacy `Password`).
pub fn recover_session_password(
    session: &SecureCrtSession,
    passphrase: Option<&str>,
) -> (Option<Zeroizing<String>>, PasswordOutcome) {
    if let Some(v2) = &session.password_v2 {
        let raw = v2.as_str().trim();
        if let Some(hex_ct) = raw.strip_prefix("02:") {
            // Always auto-try empty default passphrase first, then supplied passphrase (or vice versa).
            if let Ok(plain) = decrypt_v2_02(hex_ct, "") {
                return (
                    Some(plain),
                    PasswordOutcome::Decrypted {
                        method: "securecrt_v2_02_aes256_cbc",
                        authenticated: true,
                    },
                );
            }
            if let Some(custom) = passphrase {
                if let Ok(plain) = decrypt_v2_02(hex_ct, custom) {
                    return (
                        Some(plain),
                        PasswordOutcome::Decrypted {
                            method: "securecrt_v2_02_aes256_cbc",
                            authenticated: true,
                        },
                    );
                }
                return (
                    None,
                    PasswordOutcome::Failed {
                        method: "securecrt_v2_02_aes256_cbc",
                    },
                );
            }
            return (
                None,
                PasswordOutcome::Locked {
                    method: "securecrt_v2_02_aes256_cbc",
                },
            );
        }
        if raw.starts_with("03:") {
            return (
                None,
                PasswordOutcome::Locked {
                    method: "securecrt_v2_03_bcrypt_pbkdf",
                },
            );
        }
        return (
            None,
            PasswordOutcome::Failed {
                method: "securecrt_v2_unknown",
            },
        );
    }

    if let Some(legacy) = &session.password_legacy {
        let raw = legacy.as_str().trim();
        if let Ok(plain) = decrypt_legacy_u(raw) {
            return (
                Some(plain),
                PasswordOutcome::Decrypted {
                    method: "securecrt_legacy_blowfish_cbc",
                    authenticated: false,
                },
            );
        }
        return (
            None,
            PasswordOutcome::Failed {
                method: "securecrt_legacy_blowfish_cbc",
            },
        );
    }

    (None, PasswordOutcome::NoPassword)
}

/// Decrypt SecureCRT `Password V2` `02:<hex>` using AES-256-CBC (zero IV) and key = SHA256(passphrase).
/// Plaintext layout: `<4B LE len><UTF-8 password><32B SHA-256 digest of password><random padding>`.
pub fn decrypt_v2_02(hex_ct: &str, passphrase: &str) -> Result<Zeroizing<String>, ()> {
    if hex_ct.is_empty()
        || hex_ct.len() > MAX_CIPHERTEXT_BYTES * 2
        || !hex_ct.len().is_multiple_of(32)
    {
        return Err(());
    }
    let ciphertext = Zeroizing::new(hex::decode(hex_ct).map_err(|_| ())?);
    if ciphertext.len() < 48 || !ciphertext.len().is_multiple_of(16) {
        return Err(());
    }

    let key = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(passphrase.as_bytes())));
    let iv = [0u8; 16];
    let decrypted = Zeroizing::new(
        cbc::Decryptor::<Aes256>::new_from_slices(&*key, &iv)
            .map_err(|_| ())?
            .decrypt_padded_vec_mut::<NoPadding>(&ciphertext)
            .map_err(|_| ())?,
    );

    if decrypted.len() < 36 {
        return Err(());
    }
    let pw_len = u32::from_le_bytes([decrypted[0], decrypted[1], decrypted[2], decrypted[3]])
        as usize;
    if pw_len > MAX_SECRET_BYTES {
        return Err(());
    }
    let digest_start = 4usize.checked_add(pw_len).ok_or(())?;
    let digest_end = digest_start.checked_add(32).ok_or(())?;
    if digest_end > decrypted.len() {
        return Err(());
    }

    let pw_bytes = &decrypted[4..digest_start];
    let stored_digest = &decrypted[digest_start..digest_end];
    let computed_digest = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(pw_bytes)));
    if !bool::from(computed_digest.as_slice().ct_eq(stored_digest)) {
        return Err(());
    }

    let text = Zeroizing::new(String::from_utf8(pw_bytes.to_vec()).map_err(|_| ())?);
    if text.chars().any(char::is_control) {
        return Err(());
    }
    Ok(text)
}

/// Decrypt SecureCRT legacy `S:"Password"=u<hex>` using two-pass Blowfish-CBC with zero IV.
pub fn decrypt_legacy_u(raw: &str) -> Result<Zeroizing<String>, ()> {
    let hex_ct = raw
        .strip_prefix('u')
        .or_else(|| raw.strip_prefix('U'))
        .ok_or(())?;
    if hex_ct.len() < 32
        || hex_ct.len() > MAX_CIPHERTEXT_BYTES * 2
        || !hex_ct.len().is_multiple_of(16)
    {
        return Err(());
    }
    let ciphertext = Zeroizing::new(hex::decode(hex_ct).map_err(|_| ())?);
    if ciphertext.len() < 16 || !ciphertext.len().is_multiple_of(8) {
        return Err(());
    }

    let iv = [0u8; 8];
    let mid = Zeroizing::new(
        cbc::Decryptor::<Blowfish>::new_from_slices(&LEGACY_BLOWFISH_KEY1, &iv)
            .map_err(|_| ())?
            .decrypt_padded_vec_mut::<NoPadding>(&ciphertext)
            .map_err(|_| ())?,
    );
    if mid.len() < 16 {
        return Err(());
    }
    let inner = &mid[4..mid.len() - 4];
    if inner.is_empty() || !inner.len().is_multiple_of(8) {
        return Err(());
    }

    let pt = Zeroizing::new(
        cbc::Decryptor::<Blowfish>::new_from_slices(&LEGACY_BLOWFISH_KEY2, &iv)
            .map_err(|_| ())?
            .decrypt_padded_vec_mut::<NoPadding>(inner)
            .map_err(|_| ())?,
    );

    if !pt.len().is_multiple_of(2) {
        return Err(());
    }
    let mut units = Zeroizing::new(Vec::new());
    let mut found_nul = false;
    for chunk in pt.chunks_exact(2) {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            found_nul = true;
            break;
        }
        units.push(code);
        if units.len() > MAX_SECRET_BYTES {
            return Err(());
        }
    }
    if !found_nul {
        return Err(());
    }

    let text = Zeroizing::new(String::from_utf16(&units).map_err(|_| ())?);
    if text.chars().any(char::is_control) {
        return Err(());
    }
    Ok(text)
}
