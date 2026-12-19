//! Offline CoreFTP (`sites.idx` / INI), FlashFXP (`Sites.dat`), and SmartFTP (`Favorites/*.xml`)
//! saved session and credential recovery.

use aes::Aes128;
use aes::cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};
use roxmltree::{Document, Node, ParsingOptions};
use zeroize::Zeroizing;

const MAX_CIPHERTEXT_BYTES: usize = 64 * 1024;
const MAX_SECRET_BYTES: usize = 4096;
const MAX_XML_NODES: u32 = 50_000;

/// Documented CoreFTP static AES-128-ECB key.
const COREFTP_AES128_KEY: [u8; 16] = *b"hdfzpysvpzimorhk";

/// Documented FlashFXP `Sites.dat` XOR-rolling static key.
const FLASHFXP_KEY: &[u8] = b"yA36zA48dEhfrvghGRg57h5UlDv3";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FtpParseError {
    Malformed,
}

#[derive(Debug, Clone)]
pub enum FtpPasswordField {
    None,
    CoreFtpHex(Zeroizing<String>),
    FlashFxpHex(Zeroizing<String>),
    SmartFtpDpapiHex(Zeroizing<String>),
    Plaintext(Zeroizing<String>),
}

pub struct FtpSiteEntry {
    pub client: &'static str,
    pub session_name: Option<String>,
    pub folder_path: Option<String>,
    pub protocol: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: FtpPasswordField,
}

pub fn looks_like_coreftp(text: &str) -> bool {
    let mut has_host = false;
    let mut has_pw = false;
    for line in text.lines().take(128) {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("Host") && !v.is_empty() {
                has_host = true;
            } else if k.eq_ignore_ascii_case("PW")
                && v.len() >= 32
                && v.len().is_multiple_of(32)
                && v.bytes().all(|b| b.is_ascii_hexdigit())
            {
                has_pw = true;
            }
        }
    }
    has_host && has_pw
}

pub fn looks_like_flashfxp(text: &str) -> bool {
    let mut has_section = false;
    let mut has_host = false;
    let mut has_pass = false;
    for line in text.lines().take(128) {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
            has_section = true;
        } else if let Some((k, v)) = trimmed.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            if (k.eq_ignore_ascii_case("IP") || k.eq_ignore_ascii_case("Host")) && !v.is_empty() {
                has_host = true;
            } else if k.eq_ignore_ascii_case("Pass")
                && v.len() >= 4
                && v.len().is_multiple_of(2)
                && v.bytes().all(|b| b.is_ascii_hexdigit())
            {
                has_pass = true;
            }
        }
    }
    has_section && has_host && has_pass
}

pub fn looks_like_smartftp_xml(text: &str) -> bool {
    text.contains("<FavoriteItem")
}

/// Decrypt a CoreFTP hex-encoded `PW` value with AES-128-ECB using static key `hdfzpysvpzimorhk`.
pub fn decrypt_coreftp_pw(hex_ct: &str) -> Result<Zeroizing<String>, ()> {
    let trimmed = hex_ct.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CIPHERTEXT_BYTES * 2
        || !trimmed.len().is_multiple_of(32)
    {
        return Err(());
    }
    let mut buf = Zeroizing::new(hex::decode(trimmed).map_err(|_| ())?);
    if buf.is_empty() || !buf.len().is_multiple_of(16) {
        return Err(());
    }

    let cipher = Aes128::new_from_slice(&COREFTP_AES128_KEY).map_err(|_| ())?;
    for block in buf.chunks_exact_mut(16) {
        cipher.decrypt_block(GenericArray::from_mut_slice(block));
    }

    // CoreFTP classically uses zero-padding (trailing NULs), and some exports use PKCS#7 padding.
    // Try PKCS#7 unpadding first when valid and clean UTF-8 without NULs; otherwise strip trailing NULs.
    let unpadded: &[u8] = if let Some(pkcs7_slice) = try_strip_pkcs7(&buf)
        && !pkcs7_slice.contains(&0)
        && std::str::from_utf8(pkcs7_slice).is_ok_and(|s| !s.chars().any(char::is_control))
    {
        pkcs7_slice
    } else {
        let end = buf
            .iter()
            .rposition(|&b| b != 0)
            .map(|i| i + 1)
            .unwrap_or(0);
        &buf[..end]
    };

    if unpadded.len() > MAX_SECRET_BYTES {
        return Err(());
    }
    let text = Zeroizing::new(String::from_utf8(unpadded.to_vec()).map_err(|_| ())?);
    if text.chars().any(char::is_control) {
        return Err(());
    }
    Ok(text)
}

fn try_strip_pkcs7(buf: &[u8]) -> Option<&[u8]> {
    let &pad = buf.last()?;
    let pad_len = pad as usize;
    if pad_len == 0 || pad_len > 16 || pad_len > buf.len() {
        return None;
    }
    if buf[buf.len() - pad_len..].iter().all(|&b| b == pad) {
        Some(&buf[..buf.len() - pad_len])
    } else {
        None
    }
}

/// Decrypt a FlashFXP `Sites.dat` hex-encoded `Pass` value with the documented XOR-rolling key.
pub fn decrypt_flashfxp_pass(hex_ct: &str) -> Result<Zeroizing<String>, ()> {
    let trimmed = hex_ct.trim();
    if trimmed.len() < 4
        || trimmed.len() > (MAX_SECRET_BYTES + 1) * 2
        || !trimmed.len().is_multiple_of(2)
    {
        return Err(());
    }
    let raw = Zeroizing::new(hex::decode(trimmed).map_err(|_| ())?);
    if raw.len() < 2 {
        return Err(());
    }

    let mut plain = Zeroizing::new(Vec::with_capacity(raw.len() - 1));
    for i in 0..(raw.len() - 1) {
        let key_byte = FLASHFXP_KEY[i % FLASHFXP_KEY.len()];
        let decoded = (raw[i + 1] ^ key_byte).wrapping_sub(raw[i]);
        plain.push(decoded);
    }

    let text = Zeroizing::new(String::from_utf8(plain.to_vec()).map_err(|_| ())?);
    if text.chars().any(char::is_control) {
        return Err(());
    }
    Ok(text)
}

/// Parse CoreFTP `sites.idx` or INI-exported site list.
pub fn parse_coreftp_sites(
    text: &str,
    max_records: usize,
) -> Result<Vec<FtpSiteEntry>, FtpParseError> {
    let mut entries = Vec::new();
    let mut current: Option<CoreFtpBuilder> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            if let Some(builder) = current.take()
                && let Some(entry) = builder.finish()
            {
                entries.push(entry);
                if entries.len() >= max_records {
                    return Ok(entries);
                }
            }
            continue;
        }
        if line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            if let Some(builder) = current.take()
                && let Some(entry) = builder.finish()
            {
                entries.push(entry);
                if entries.len() >= max_records {
                    return Ok(entries);
                }
            }
            let section_name = sanitize_name(&line[1..line.len() - 1]);
            current = Some(CoreFtpBuilder {
                session_name: section_name,
                ..Default::default()
            });
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();

        if key.eq_ignore_ascii_case("Name") && current.as_ref().is_some_and(|c| c.has_any_field()) {
            if let Some(builder) = current.take()
                && let Some(entry) = builder.finish()
            {
                entries.push(entry);
                if entries.len() >= max_records {
                    return Ok(entries);
                }
            }
        }

        let builder = current.get_or_insert_with(CoreFtpBuilder::default);
        if val.is_empty() {
            continue;
        }

        if key.eq_ignore_ascii_case("Name") {
            builder.session_name = sanitize_name(val);
        } else if key.eq_ignore_ascii_case("Host") || key.eq_ignore_ascii_case("IP") {
            builder.host = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("Port") {
            builder.port = val.parse::<u16>().ok().filter(|p| *p > 0);
        } else if key.eq_ignore_ascii_case("User") || key.eq_ignore_ascii_case("Username") {
            builder.username = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("PW") || key.eq_ignore_ascii_case("Password") {
            builder.pw_hex = Some(Zeroizing::new(val.to_owned()));
        } else if key.eq_ignore_ascii_case("Protocol") {
            builder.protocol = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("SSH") && val == "1" {
            builder.protocol = Some("SFTP".into());
        } else if (key.eq_ignore_ascii_case("TLS") || key.eq_ignore_ascii_case("SSL"))
            && val == "1"
            && builder.protocol.is_none()
        {
            builder.protocol = Some("FTPS".into());
        }
    }

    if let Some(builder) = current.take()
        && let Some(entry) = builder.finish()
        && entries.len() < max_records
    {
        entries.push(entry);
    }

    if entries.is_empty() {
        return Err(FtpParseError::Malformed);
    }
    Ok(entries)
}

#[derive(Default)]
struct CoreFtpBuilder {
    session_name: Option<String>,
    protocol: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    username: Option<String>,
    pw_hex: Option<Zeroizing<String>>,
}

impl CoreFtpBuilder {
    fn has_any_field(&self) -> bool {
        self.host.is_some() || self.username.is_some() || self.pw_hex.is_some()
    }

    fn finish(self) -> Option<FtpSiteEntry> {
        if !self.has_any_field() {
            return None;
        }
        let protocol = self.protocol.or_else(|| {
            if self.port == Some(22) {
                Some("SFTP".into())
            } else {
                Some("FTP".into())
            }
        });
        let password = match self.pw_hex {
            Some(pw) => FtpPasswordField::CoreFtpHex(pw),
            None => FtpPasswordField::None,
        };
        Some(FtpSiteEntry {
            client: "CoreFTP",
            session_name: self.session_name,
            folder_path: None,
            protocol,
            host: self.host,
            port: self.port,
            username: self.username,
            password,
        })
    }
}

/// Parse FlashFXP `Sites.dat` INI file.
pub fn parse_flashfxp_sites(
    text: &str,
    max_records: usize,
) -> Result<Vec<FtpSiteEntry>, FtpParseError> {
    let mut entries = Vec::new();
    let mut current: Option<FlashFxpBuilder> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            if let Some(builder) = current.take()
                && let Some(entry) = builder.finish()
            {
                entries.push(entry);
                if entries.len() >= max_records {
                    return Ok(entries);
                }
            }
            let raw_section = &line[1..line.len() - 1];
            let (folder_path, session_name) = split_flashfxp_section(raw_section);
            current = Some(FlashFxpBuilder {
                session_name,
                folder_path,
                ..Default::default()
            });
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
        let Some(builder) = current.as_mut() else {
            continue;
        };

        if key.eq_ignore_ascii_case("IP") || key.eq_ignore_ascii_case("Host") {
            builder.host = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("Port") {
            builder.port = val.parse::<u16>().ok().filter(|p| *p > 0);
        } else if key.eq_ignore_ascii_case("User") || key.eq_ignore_ascii_case("Username") {
            builder.username = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("Pass") || key.eq_ignore_ascii_case("Password") {
            builder.pass_hex = Some(Zeroizing::new(val.to_owned()));
        } else if key.eq_ignore_ascii_case("Protocol") {
            builder.protocol = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("SSL") && builder.protocol.is_none() {
            builder.protocol = match val {
                "0" => Some("FTP".into()),
                "1" | "2" | "3" => Some("FTPS".into()),
                "4" => Some("SFTP".into()),
                _ => Some("FTPS".into()),
            };
        }
    }

    if let Some(builder) = current.take()
        && let Some(entry) = builder.finish()
        && entries.len() < max_records
    {
        entries.push(entry);
    }

    if entries.is_empty() {
        return Err(FtpParseError::Malformed);
    }
    Ok(entries)
}

#[derive(Default)]
struct FlashFxpBuilder {
    session_name: Option<String>,
    folder_path: Option<String>,
    protocol: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    username: Option<String>,
    pass_hex: Option<Zeroizing<String>>,
}

impl FlashFxpBuilder {
    fn finish(self) -> Option<FtpSiteEntry> {
        if self.host.is_none() && self.username.is_none() && self.pass_hex.is_none() {
            return None;
        }
        let protocol = self.protocol.or_else(|| {
            if self.port == Some(22) {
                Some("SFTP".into())
            } else {
                Some("FTP".into())
            }
        });
        let password = match self.pass_hex {
            Some(pw) => FtpPasswordField::FlashFxpHex(pw),
            None => FtpPasswordField::None,
        };
        Some(FtpSiteEntry {
            client: "FlashFXP",
            session_name: self.session_name,
            folder_path: self.folder_path,
            protocol,
            host: self.host,
            port: self.port,
            username: self.username,
            password,
        })
    }
}

fn split_flashfxp_section(raw: &str) -> (Option<String>, Option<String>) {
    // FlashFXP separates folder levels with STX (0x02) or '/'.
    let parts: Vec<String> = raw
        .split(['\u{0002}', '/'])
        .filter_map(sanitize_name)
        .collect();
    match parts.len() {
        0 => (None, None),
        1 => (None, Some(parts[0].clone())),
        _ => {
            let session = parts.last().cloned();
            let folder = Some(parts[..parts.len() - 1].join("/"));
            (folder, session)
        }
    }
}

/// Parse SmartFTP `Favorites/**/*.xml` files with strict XML parsing (`allow_dtd: false`).
pub fn parse_smartftp_xml(
    text: &str,
    max_records: usize,
) -> Result<Vec<FtpSiteEntry>, FtpParseError> {
    let opts = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_XML_NODES,
    };
    let doc = Document::parse_with_options(text, opts).map_err(|_| FtpParseError::Malformed)?;
    let mut entries = Vec::new();
    for node in doc.descendants() {
        if entries.len() >= max_records {
            break;
        }
        if !node.is_element() || node.tag_name().name() != "FavoriteItem" {
            continue;
        }
        let session_name = xml_child_text(node, "Name");
        let host = xml_child_text(node, "Host");
        let port = xml_child_text(node, "Port")
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|p| *p > 0);
        let username = xml_child_text(node, "Username").or_else(|| xml_child_text(node, "User"));
        let protocol = xml_child_text(node, "Protocol").map(|p| match p.as_str() {
            "1" => "FTP".into(),
            "2" | "3" => "FTPS".into(),
            "4" => "SFTP".into(),
            _ => p,
        });
        let password = match xml_child_text(node, "Password") {
            None => FtpPasswordField::None,
            Some(pw) => {
                let lower = pw.to_ascii_lowercase();
                if lower.starts_with("01000000d08c9ddf")
                    && pw.len().is_multiple_of(2)
                    && pw.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    FtpPasswordField::SmartFtpDpapiHex(Zeroizing::new(pw))
                } else {
                    FtpPasswordField::Plaintext(Zeroizing::new(pw))
                }
            }
        };
        if host.is_some() || username.is_some() || !matches!(password, FtpPasswordField::None) {
            entries.push(FtpSiteEntry {
                client: "SmartFTP",
                session_name,
                folder_path: None,
                protocol: protocol.or_else(|| Some("FTP".into())),
                host,
                port,
                username,
                password,
            });
        }
    }

    if entries.is_empty() {
        return Err(FtpParseError::Malformed);
    }
    Ok(entries)
}

fn xml_child_text(node: Node<'_, '_>, name: &str) -> Option<String> {
    node.children()
        .find(|c| c.is_element() && c.tag_name().name() == name)
        .and_then(|c| c.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn sanitize_name(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_owned();
    (!cleaned.is_empty()).then_some(cleaned)
}
