//! Bounded parser for WinSCP INI configuration files (`WinSCP.ini`).

use crate::{ParsedWinscpStore, PluginError, RawSession, SecurityConfig, StorageFormat, check};
use std::{
    borrow::Cow,
    sync::atomic::AtomicBool,
};
use zeroize::Zeroizing;

const MAX_INI_LINE_BYTES: usize = 128 * 1024;
const MAX_FIELD_BYTES: usize = (isize::MAX - 1) as usize;

/// Decodes WinSCP INI percent-encoding (`%20`, `%2F`, `%3A`, UTF-8 `%XX` bytes).
pub fn percent_decode(input: &str) -> String {
    let bytes = percent_decode_bytes(input.as_bytes());
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    }
}

/// Decodes WinSCP INI percent-encoding into a zeroized string for secret fields.
pub fn percent_decode_secret(input: &str) -> Zeroizing<String> {
    let mut bytes = Zeroizing::new(percent_decode_bytes(input.as_bytes()));
    let s = match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(s) => s,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    };
    Zeroizing::new(s)
}

fn percent_decode_bytes(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < src.len() {
        if src[i] == b'%' && i + 2 < src.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(src[i + 1]), hex_nibble(src[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(src[i]);
        i += 1;
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes UTF-8 (optional BOM), UTF-16LE (BOM), or UTF-16BE (BOM) text.
pub fn decode_ini_text(bytes: &[u8]) -> Result<Cow<'_, str>, PluginError> {
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        if bytes.len() % 2 != 0 {
            return Err(PluginError::Malformed);
        }
        let le = bytes[0] == 0xFF;
        let payload = &bytes[2..];
        let mut out = String::with_capacity(payload.len() / 2);
        let iter = payload.chunks_exact(2).map(|pair| {
            if le {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            }
        });
        for decoded in char::decode_utf16(iter) {
            out.push(decoded.map_err(|_| PluginError::Malformed)?);
        }
        Ok(Cow::Owned(out))
    } else {
        let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        std::str::from_utf8(stripped)
            .map(Cow::Borrowed)
            .map_err(|_| PluginError::Malformed)
    }
}

enum ActiveSection {
    Other,
    Security,
    Session(usize),
}

pub fn parse_winscp_ini(
    bytes: &[u8],
    max_sessions: usize,
    cancelled: &AtomicBool,
) -> Result<ParsedWinscpStore, PluginError> {
    check(cancelled)?;
    let text = decode_ini_text(bytes)?;

    let mut security = SecurityConfig::default();
    let mut sessions: Vec<RawSession> = Vec::new();
    let mut active = ActiveSection::Other;

    for (line_idx, raw_line) in text.lines().enumerate() {
        if line_idx % 256 == 0 {
            check(cancelled)?;
        }
        if raw_line.len() > MAX_INI_LINE_BYTES {
            return Err(PluginError::Malformed);
        }
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() >= 2 {
            let header = line[1..line.len() - 1].trim();
            if header.eq_ignore_ascii_case(r"Configuration\Security") {
                active = ActiveSection::Security;
            } else if let Some(raw_session) = strip_prefix_ci(header, r"Sessions\") {
                if raw_session.is_empty() {
                    active = ActiveSection::Other;
                    continue;
                }
                if sessions.len() >= max_sessions {
                    return Err(PluginError::SessionLimit(max_sessions));
                }
                let session_name = percent_decode(raw_session);
                sessions.push(RawSession {
                    session_name,
                    ..Default::default()
                });
                active = ActiveSection::Session(sessions.len() - 1);
            } else {
                active = ActiveSection::Other;
            }
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();

        match active {
            ActiveSection::Other => {}
            ActiveSection::Security => {
                if key.eq_ignore_ascii_case("UseMasterPassword") {
                    security.use_master_password = val == "1" || val.eq_ignore_ascii_case("true");
                } else if key.eq_ignore_ascii_case("MasterPasswordVerifier") {
                    if !val.is_empty() && val.len() <= MAX_FIELD_BYTES {
                        security.master_password_verifier = Some(val.to_owned());
                    }
                }
            }
            ActiveSection::Session(idx) => {
                apply_ini_session_field(&mut sessions[idx], key, val);
            }
        }
    }

    sessions.retain(|s| !s.is_empty_default_settings());

    Ok(ParsedWinscpStore {
        storage_format: StorageFormat::WinscpIni,
        security,
        sessions,
    })
}

fn apply_ini_session_field(session: &mut RawSession, key: &str, val: &str) {
    if val.is_empty() {
        return;
    }
    if key.eq_ignore_ascii_case("HostName") {
        session.host_name = bounded_decoded(val);
    } else if key.eq_ignore_ascii_case("PortNumber") {
        session.port_number = val.parse::<u16>().ok();
    } else if key.eq_ignore_ascii_case("UserName") {
        session.user_name = bounded_decoded(val);
    } else if key.eq_ignore_ascii_case("FSProtocol") {
        session.fs_protocol_raw = bounded_decoded(val);
    } else if key.eq_ignore_ascii_case("PublicKeyFile") {
        session.public_key_file = bounded_decoded(val);
    } else if key.eq_ignore_ascii_case("ProxyHost") {
        session.proxy_host = bounded_decoded(val);
    } else if key.eq_ignore_ascii_case("ProxyPort") {
        session.proxy_port = val.parse::<u16>().ok();
    } else if key.eq_ignore_ascii_case("ProxyUsername") {
        session.proxy_username = bounded_decoded(val);
    } else if key.eq_ignore_ascii_case("ProxyPassword") {
        session.proxy_password = Some(Zeroizing::new(val.to_owned()));
    } else if key.eq_ignore_ascii_case("TunnelHostName") {
        session.tunnel_host_name = bounded_decoded(val);
    } else if key.eq_ignore_ascii_case("TunnelPortNumber") {
        session.tunnel_port_number = val.parse::<u16>().ok();
    } else if key.eq_ignore_ascii_case("TunnelUserName") {
        session.tunnel_user_name = bounded_decoded(val);
    } else if key.eq_ignore_ascii_case("TunnelPassword") {
        session.tunnel_password = Some(Zeroizing::new(val.to_owned()));
    } else if key.eq_ignore_ascii_case("LastUseTimestamp") || key.eq_ignore_ascii_case("LastUse") {
        session.last_use_timestamp = bounded_decoded(val);
    } else if key.eq_ignore_ascii_case("UpdateTimestamp") || key.eq_ignore_ascii_case("Updated") {
        session.update_timestamp = bounded_decoded(val);
    } else if key.eq_ignore_ascii_case("Password") {
        session.password_encrypted = Some(Zeroizing::new(val.to_owned()));
    } else if key.eq_ignore_ascii_case("PasswordSimple") {
        session.password_simple = Some(Zeroizing::new(val.to_owned()));
    } else if key.eq_ignore_ascii_case("PasswordPlain") {
        session.password_plain = Some(percent_decode_secret(val));
    }
}

fn bounded_decoded(val: &str) -> Option<String> {
    if val.len() > MAX_FIELD_BYTES {
        return None;
    }
    let decoded = percent_decode(val);
    if decoded.len() > MAX_FIELD_BYTES {
        None
    } else {
        Some(decoded)
    }
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if text.len() < prefix.len() || !text.is_char_boundary(prefix.len()) {
        return None;
    }
    if text[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&text[prefix.len()..])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding_handles_spaces_slashes_colons_and_utf8() {
        assert_eq!(
            percent_decode("Work%2FProd%20Server%3A22"),
            "Work/Prod Server:22"
        );
        assert_eq!(percent_decode("Caf%C3%A9%251"), "Café%1");
        assert_eq!(
            percent_decode("C:%5CUsers%5Calice%5Ckey.ppk"),
            r"C:\Users\alice\key.ppk"
        );
        // Incomplete or non-hex % sequences are preserved literally
        assert_eq!(percent_decode("100%done%2"), "100%done%2");
    }

    #[test]
    fn parses_utf16le_bom_ini_and_skips_empty_default_settings() {
        let ini_text = "[Configuration\\Security]\r\nUseMasterPassword=0\r\n\r\n[Sessions\\Default%20Settings]\r\nLocalDirectory=C:%5CTemp\r\n\r\n[Sessions\\Ops%2FWeb%2001]\r\nHostName=web01.example.test\r\nPortNumber=2222\r\nUserName=ops%40example.test\r\nFSProtocol=5\r\nPublicKeyFile=C:%5CUsers%5Cops%5Cid.ppk\r\nLastUseTimestamp=2026-01-10T12:00:00Z\r\n";
        let mut utf16 = vec![0xFFu8, 0xFEu8];
        for unit in ini_text.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        let parsed = parse_winscp_ini(&utf16, 100, &AtomicBool::new(false)).unwrap();
        assert!(!parsed.security.use_master_password);
        assert_eq!(parsed.sessions.len(), 1);
        let s = &parsed.sessions[0];
        assert_eq!(s.session_name, "Ops/Web 01");
        assert_eq!(s.host_name.as_deref(), Some("web01.example.test"));
        assert_eq!(s.port_number, Some(2222));
        assert_eq!(s.user_name.as_deref(), Some("ops@example.test"));
        assert_eq!(s.fs_protocol_raw.as_deref(), Some("5"));
        assert_eq!(s.public_key_file.as_deref(), Some(r"C:\Users\ops\id.ppk"));
        assert_eq!(
            s.last_use_timestamp.as_deref(),
            Some("2026-01-10T12:00:00Z")
        );
    }
}
