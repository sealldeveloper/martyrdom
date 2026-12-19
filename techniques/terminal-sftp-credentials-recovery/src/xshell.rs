//! Offline NetSarang Xshell (`.xsh`) and Xftp (`.xfp`) session parsing and credential decryption.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use md5::{Digest as _, Md5};
use rc4::{Key, KeyInit, Rc4, StreamCipher, consts::U16, consts::U32};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAX_PASSWORD_B64_BYTES: usize = 64 * 1024;
const MAX_SECRET_BYTES: usize = 4096;
const XSHELL_V50_KEY_SEED: &[u8] = b"!X@s#h$e%l^l&";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XshellError {
    Malformed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XshellPasswordOutcome {
    NoPassword,
    Decrypted { method: &'static str },
    Locked,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedVersion {
    pub major: u32,
    pub minor: u32,
    pub build: Option<u32>,
}

pub struct XshellSession {
    pub version: Option<String>,
    pub protocol: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub user_key: Option<String>,
    pub password_b64: Option<Zeroizing<String>>,
}

pub fn looks_like_xshell_ini(text: &str) -> bool {
    let mut has_connection = false;
    let mut has_session_or_auth = false;
    for line in text.lines().take(128) {
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("[CONNECTION]") {
            has_connection = true;
        } else if trimmed.eq_ignore_ascii_case("[SessionInfo]")
            || trimmed.eq_ignore_ascii_case("[CONNECTION:AUTHENTICATION]")
        {
            has_session_or_auth = true;
        }
    }
    has_connection && has_session_or_auth
}

pub fn parse_xshell_ini(text: &str) -> Result<XshellSession, XshellError> {
    let mut section = String::new();
    let mut version = None;
    let mut protocol = None;
    let mut host = None;
    let mut port = None;
    let mut username = None;
    let mut user_key = None;
    let mut password_b64 = None;
    let mut recognized = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() >= 2 {
            section = line[1..line.len() - 1].trim().to_ascii_uppercase();
            if matches!(
                section.as_str(),
                "SESSIONINFO" | "CONNECTION" | "CONNECTION:AUTHENTICATION"
            ) {
                recognized = true;
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }

        match section.as_str() {
            "SESSIONINFO" => {
                if key.eq_ignore_ascii_case("Version") {
                    version = Some(val.to_owned());
                }
            }
            "CONNECTION" => {
                if key.eq_ignore_ascii_case("Host") {
                    host = Some(val.to_owned());
                } else if key.eq_ignore_ascii_case("Port") {
                    port = val.parse::<u16>().ok().filter(|p| *p > 0);
                } else if key.eq_ignore_ascii_case("Protocol") {
                    protocol = Some(val.to_owned());
                }
            }
            "CONNECTION:AUTHENTICATION" => {
                if key.eq_ignore_ascii_case("UserName") {
                    username = Some(val.to_owned());
                } else if key.eq_ignore_ascii_case("Password") {
                    password_b64 = Some(Zeroizing::new(val.to_owned()));
                } else if key.eq_ignore_ascii_case("UserKey") {
                    user_key = Some(val.to_owned());
                }
            }
            _ => {}
        }
    }

    if !recognized {
        return Err(XshellError::Malformed);
    }

    Ok(XshellSession {
        version,
        protocol,
        host,
        port,
        username,
        user_key,
        password_b64,
    })
}

pub fn parse_version(raw: &str) -> Option<ParsedVersion> {
    let mut parts = raw.trim().split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    let build = parts.next().and_then(|s| s.parse::<u32>().ok());
    Some(ParsedVersion {
        major,
        minor,
        build,
    })
}

/// Recover an Xshell/Xftp saved password using version-appropriate RC4 keys and constant-time SHA-256 verification.
pub fn recover_xshell_password(
    session: &XshellSession,
    windows_username: Option<&str>,
    windows_user_sid: Option<&str>,
) -> (Option<Zeroizing<String>>, XshellPasswordOutcome) {
    let Some(b64) = &session.password_b64 else {
        return (None, XshellPasswordOutcome::NoPassword);
    };
    if b64.len() > MAX_PASSWORD_B64_BYTES {
        return (None, XshellPasswordOutcome::Failed);
    }
    let Ok(raw) = BASE64.decode(b64.as_bytes()).map(Zeroizing::new) else {
        return (None, XshellPasswordOutcome::Failed);
    };
    if raw.len() < 32 {
        return (None, XshellPasswordOutcome::Failed);
    }
    let ct_len = raw.len() - 32;
    if ct_len > MAX_SECRET_BYTES {
        return (None, XshellPasswordOutcome::Failed);
    }
    let ct = &raw[..ct_len];
    let checksum = &raw[ct_len..];

    let parsed_ver = session.version.as_deref().and_then(parse_version);

    match parsed_ver {
        // v5.0 or earlier (< 5.1): static MD5("!X@s#h$e%l^l&")
        Some(v) if v.major < 5 || (v.major == 5 && v.minor == 0) => {
            if let Some(pw) = try_v50(ct, checksum) {
                return (
                    Some(pw),
                    XshellPasswordOutcome::Decrypted {
                        method: "xshell_v50_rc4_md5",
                    },
                );
            }
            (None, XshellPasswordOutcome::Failed)
        }
        // v5.1 / v5.2: RC4(SHA256(sid))
        Some(v) if v.major == 5 && (v.minor == 1 || v.minor == 2) => {
            let Some(sid) = windows_user_sid else {
                return (None, XshellPasswordOutcome::Locked);
            };
            if let Some(pw) = try_v51_sid(ct, checksum, sid) {
                return (
                    Some(pw),
                    XshellPasswordOutcome::Decrypted {
                        method: "xshell_v51_rc4_sha256_sid",
                    },
                );
            }
            (None, XshellPasswordOutcome::Failed)
        }
        // v6 / v7 (or >= 5.3): RC4(SHA256(username + sid)) or RC4(SHA256(rev(username) + sid)) for v7.0.0099+
        Some(v) => {
            let (Some(user), Some(sid)) = (windows_username, windows_user_sid) else {
                return (None, XshellPasswordOutcome::Locked);
            };
            let prefer_rev = v.major > 7
                || (v.major == 7 && v.minor > 0)
                || (v.major == 7 && v.minor == 0 && v.build.unwrap_or(0) >= 99);
            if prefer_rev {
                if let Some(pw) = try_v7_rev_user_sid(ct, checksum, user, sid) {
                    return (
                        Some(pw),
                        XshellPasswordOutcome::Decrypted {
                            method: "xshell_v7_rc4_sha256_rev_user_sid",
                        },
                    );
                }
                if let Some(pw) = try_v6_user_sid(ct, checksum, user, sid) {
                    return (
                        Some(pw),
                        XshellPasswordOutcome::Decrypted {
                            method: "xshell_v6_rc4_sha256_user_sid",
                        },
                    );
                }
            } else {
                if let Some(pw) = try_v6_user_sid(ct, checksum, user, sid) {
                    return (
                        Some(pw),
                        XshellPasswordOutcome::Decrypted {
                            method: "xshell_v6_rc4_sha256_user_sid",
                        },
                    );
                }
                if let Some(pw) = try_v7_rev_user_sid(ct, checksum, user, sid) {
                    return (
                        Some(pw),
                        XshellPasswordOutcome::Decrypted {
                            method: "xshell_v7_rc4_sha256_rev_user_sid",
                        },
                    );
                }
            }
            (None, XshellPasswordOutcome::Failed)
        }
        // Unknown version: attempt all available keys safely (each verified by constant-time SHA-256)
        None => {
            if let Some(pw) = try_v50(ct, checksum) {
                return (
                    Some(pw),
                    XshellPasswordOutcome::Decrypted {
                        method: "xshell_v50_rc4_md5",
                    },
                );
            }
            if let Some(sid) = windows_user_sid {
                if let Some(pw) = try_v51_sid(ct, checksum, sid) {
                    return (
                        Some(pw),
                        XshellPasswordOutcome::Decrypted {
                            method: "xshell_v51_rc4_sha256_sid",
                        },
                    );
                }
                if let Some(user) = windows_username {
                    if let Some(pw) = try_v6_user_sid(ct, checksum, user, sid) {
                        return (
                            Some(pw),
                            XshellPasswordOutcome::Decrypted {
                                method: "xshell_v6_rc4_sha256_user_sid",
                            },
                        );
                    }
                    if let Some(pw) = try_v7_rev_user_sid(ct, checksum, user, sid) {
                        return (
                            Some(pw),
                            XshellPasswordOutcome::Decrypted {
                                method: "xshell_v7_rc4_sha256_rev_user_sid",
                            },
                        );
                    }
                    return (None, XshellPasswordOutcome::Failed);
                }
            }
            (None, XshellPasswordOutcome::Locked)
        }
    }
}

fn try_v50(ct: &[u8], checksum: &[u8]) -> Option<Zeroizing<String>> {
    let key = Zeroizing::new(<[u8; 16]>::from(Md5::digest(XSHELL_V50_KEY_SEED)));
    let mut pt = Zeroizing::new(ct.to_vec());
    let mut cipher = Rc4::<U16>::new(Key::<U16>::from_slice(&*key));
    cipher.apply_keystream(&mut pt);
    verify_plaintext(pt, checksum)
}

fn try_v51_sid(ct: &[u8], checksum: &[u8], sid: &str) -> Option<Zeroizing<String>> {
    let key = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(sid.as_bytes())));
    try_rc4_32(ct, checksum, &key)
}

fn try_v6_user_sid(
    ct: &[u8],
    checksum: &[u8],
    username: &str,
    sid: &str,
) -> Option<Zeroizing<String>> {
    let mut material = Zeroizing::new(String::with_capacity(username.len() + sid.len()));
    material.push_str(username);
    material.push_str(sid);
    let key = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(material.as_bytes())));
    try_rc4_32(ct, checksum, &key)
}

fn try_v7_rev_user_sid(
    ct: &[u8],
    checksum: &[u8],
    username: &str,
    sid: &str,
) -> Option<Zeroizing<String>> {
    let mut material = Zeroizing::new(String::with_capacity(username.len() + sid.len()));
    material.extend(username.chars().rev());
    material.push_str(sid);
    let key = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(material.as_bytes())));
    try_rc4_32(ct, checksum, &key)
}

fn try_rc4_32(ct: &[u8], checksum: &[u8], key: &[u8; 32]) -> Option<Zeroizing<String>> {
    let mut pt = Zeroizing::new(ct.to_vec());
    let mut cipher = Rc4::<U32>::new(Key::<U32>::from_slice(key));
    cipher.apply_keystream(&mut pt);
    verify_plaintext(pt, checksum)
}

fn verify_plaintext(pt: Zeroizing<Vec<u8>>, checksum: &[u8]) -> Option<Zeroizing<String>> {
    let computed = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(pt.as_slice())));
    if !bool::from(computed.as_slice().ct_eq(checksum)) {
        return None;
    }
    let text = Zeroizing::new(String::from_utf8(pt.to_vec()).ok()?);
    if text.chars().any(char::is_control) {
        return None;
    }
    Some(text)
}
