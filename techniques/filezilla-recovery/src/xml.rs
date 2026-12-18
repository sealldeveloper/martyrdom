//! Hardened XML parser for FileZilla Client configuration files:
//! `sitemanager.xml`, `recentservers.xml`, and `filezilla.xml`.

use crate::crypto::{ParsedPublicKey, parse_pubkey};
use roxmltree::{Document, Node, ParsingOptions};
use std::borrow::Cow;
use zeroize::Zeroizing;

pub const MAX_XML_NODES: u32 = 50_000;
pub const MAX_XML_DEPTH: usize = 64;
pub const MAX_SERVERS: usize = 50_000;
const MAX_FIELD_LEN: usize = 1024;
const MAX_LONG_FIELD_LEN: usize = 4096;
const MAX_PUBKEY_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmlParseError {
    Malformed,
    LimitExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    SiteManager,
    RecentServer,
    LastServer,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SiteManager => "site_manager",
            Self::RecentServer => "recent_server",
            Self::LastServer => "last_server",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassEncoding {
    Plain,
    Base64,
    Crypt,
    Unknown(String),
}

impl PassEncoding {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Plain => "plain",
            Self::Base64 => "base64",
            Self::Crypt => "crypt",
            Self::Unknown(other) => other.as_str(),
        }
    }
}

pub struct PasswordEntry {
    pub encoding: PassEncoding,
    pub pubkey: Option<String>,
    pub value: Zeroizing<String>,
}

pub struct ServerEntry {
    pub source_kind: SourceKind,
    pub name: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub protocol: Option<String>,
    pub user: Option<String>,
    pub account: Option<String>,
    pub logon_type: Option<String>,
    pub keyfile: Option<String>,
    pub remote_dir: Option<String>,
    pub local_dir: Option<String>,
    pub comments: Option<String>,
    pub folder_path: Option<String>,
    pub password: Option<PasswordEntry>,
}

pub struct ParsedFileZillaXml {
    pub version: Option<String>,
    pub platform: Option<String>,
    pub master_password_encryptor_raw: Option<String>,
    pub master_password_encryptor: Option<ParsedPublicKey>,
    pub servers: Vec<ServerEntry>,
}

pub fn decode_text(bytes: &[u8]) -> Result<Cow<'_, str>, XmlParseError> {
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        if !bytes.len().is_multiple_of(2) {
            return Err(XmlParseError::Malformed);
        }
        let le = bytes[0] == 0xff;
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
            out.push(decoded.map_err(|_| XmlParseError::Malformed)?);
        }
        Ok(Cow::Owned(out))
    } else {
        std::str::from_utf8(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes))
            .map(Cow::Borrowed)
            .map_err(|_| XmlParseError::Malformed)
    }
}

pub fn parse_filezilla_xml(bytes: &[u8]) -> Result<ParsedFileZillaXml, XmlParseError> {
    let text = decode_text(bytes)?;
    let doc = Document::parse_with_options(
        &text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_XML_NODES,
        },
    )
    .map_err(|_| XmlParseError::Malformed)?;

    let root = doc.root_element();
    let root_tag = root.tag_name().name();
    if !root_tag.eq_ignore_ascii_case("FileZilla3") && !root_tag.eq_ignore_ascii_case("FileZilla") {
        return Err(XmlParseError::Malformed);
    }

    let version = clean_optional_attr(root, "version", 64);
    let platform = clean_optional_attr(root, "platform", 64);

    let mut master_password_encryptor_raw = None;
    let mut master_password_encryptor = None;
    let mut servers = Vec::new();
    let mut folders = Vec::new();

    for child in root.children().filter(|c| c.is_element()) {
        let name = child.tag_name().name();
        if name.eq_ignore_ascii_case("Servers") {
            walk_servers_container(
                child,
                SourceKind::SiteManager,
                &mut folders,
                &mut servers,
                1,
            )?;
        } else if name.eq_ignore_ascii_case("RecentServers") {
            walk_servers_container(
                child,
                SourceKind::RecentServer,
                &mut folders,
                &mut servers,
                1,
            )?;
        } else if name.eq_ignore_ascii_case("LastServer") {
            if let Some(entry) = parse_server_node(child, SourceKind::LastServer, None) {
                push_server(&mut servers, entry)?;
            }
        } else if name.eq_ignore_ascii_case("Settings") {
            for setting in child.children().filter(|c| c.is_element()) {
                let sname = setting.tag_name().name();
                if sname.eq_ignore_ascii_case("Setting") {
                    if let Some(key) = attr_ci(setting, "name")
                        && key.trim().eq_ignore_ascii_case("Master password encryptor")
                    {
                        let raw = collect_element_text(setting);
                        let trimmed = raw.trim();
                        if !trimmed.is_empty() {
                            master_password_encryptor_raw =
                                Some(sanitize_bounded(trimmed, MAX_PUBKEY_LEN));
                            master_password_encryptor = parse_pubkey(trimmed).ok();
                        }
                    }
                } else if sname.eq_ignore_ascii_case("LastServer")
                    && let Some(entry) = parse_server_node(setting, SourceKind::LastServer, None)
                {
                    push_server(&mut servers, entry)?;
                }
            }
        }
    }

    Ok(ParsedFileZillaXml {
        version,
        platform,
        master_password_encryptor_raw,
        master_password_encryptor,
        servers,
    })
}

fn walk_servers_container(
    parent: Node<'_, '_>,
    source_kind: SourceKind,
    folders: &mut Vec<String>,
    out: &mut Vec<ServerEntry>,
    depth: usize,
) -> Result<(), XmlParseError> {
    if depth > MAX_XML_DEPTH {
        return Err(XmlParseError::Malformed);
    }

    for child in parent.children().filter(|c| c.is_element()) {
        let tag = child.tag_name().name();
        if tag.eq_ignore_ascii_case("Folder") {
            let folder_name = extract_folder_name(child);
            let pushed = if let Some(name) = folder_name {
                folders.push(name);
                true
            } else {
                false
            };
            let result =
                walk_servers_container(child, source_kind, folders, out, depth + 1);
            if pushed {
                folders.pop();
            }
            result?;
        } else if tag.eq_ignore_ascii_case("Server") {
            let folder_path = if folders.is_empty() {
                None
            } else {
                Some(sanitize_bounded(&folders.join("/"), MAX_LONG_FIELD_LEN))
            };
            if let Some(entry) = parse_server_node(child, source_kind, folder_path) {
                push_server(out, entry)?;
            }
        }
    }
    Ok(())
}

fn push_server(out: &mut Vec<ServerEntry>, entry: ServerEntry) -> Result<(), XmlParseError> {
    if out.len() >= MAX_SERVERS {
        return Err(XmlParseError::LimitExceeded);
    }
    out.push(entry);
    Ok(())
}

fn extract_folder_name(folder: Node<'_, '_>) -> Option<String> {
    // In FileZilla sitemanager.xml, <Folder expanded="1">Folder Name\n  <Server>...
    // stores the folder label as direct text children preceding child elements.
    for child in folder.children() {
        if child.is_text()
            && let Some(text) = child.text()
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(sanitize_bounded(trimmed, MAX_FIELD_LEN));
            }
        }
    }
    clean_optional_attr(folder, "Name", MAX_FIELD_LEN)
}

fn parse_server_node(
    node: Node<'_, '_>,
    source_kind: SourceKind,
    folder_path: Option<String>,
) -> Option<ServerEntry> {
    let mut name: Option<String> = None;
    let mut host: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut protocol: Option<String> = None;
    let mut user: Option<String> = None;
    let mut account: Option<String> = None;
    let mut logon_type: Option<String> = None;
    let mut keyfile: Option<String> = None;
    let mut remote_dir: Option<String> = None;
    let mut local_dir: Option<String> = None;
    let mut comments: Option<String> = None;
    let mut password: Option<PasswordEntry> = None;

    for child in node.children().filter(|c| c.is_element()) {
        let tag = child.tag_name().name();
        if tag.eq_ignore_ascii_case("Name") {
            name = clean_element_text(child, MAX_FIELD_LEN);
        } else if tag.eq_ignore_ascii_case("Host") {
            host = clean_element_text(child, MAX_FIELD_LEN);
        } else if tag.eq_ignore_ascii_case("Port") {
            let text = collect_element_text(child);
            port = text.trim().parse::<u16>().ok();
        } else if tag.eq_ignore_ascii_case("Protocol") {
            let text = collect_element_text(child);
            protocol = map_protocol_str(text.trim());
        } else if tag.eq_ignore_ascii_case("User") {
            user = clean_element_text(child, MAX_FIELD_LEN);
        } else if tag.eq_ignore_ascii_case("Account") {
            account = clean_element_text(child, MAX_FIELD_LEN);
        } else if tag.eq_ignore_ascii_case("Logontype") {
            let text = collect_element_text(child);
            logon_type = map_logon_type_str(text.trim());
        } else if tag.eq_ignore_ascii_case("Keyfile") {
            keyfile = clean_element_text(child, MAX_LONG_FIELD_LEN);
        } else if tag.eq_ignore_ascii_case("RemoteDir") {
            remote_dir = clean_element_text(child, MAX_LONG_FIELD_LEN);
        } else if tag.eq_ignore_ascii_case("LocalDir") {
            local_dir = clean_element_text(child, MAX_LONG_FIELD_LEN);
        } else if tag.eq_ignore_ascii_case("Comments") {
            comments = clean_element_text(child, MAX_LONG_FIELD_LEN);
        } else if tag.eq_ignore_ascii_case("Pass") {
            password = parse_pass_node(child);
        }
    }

    if name.is_none() {
        for child in node.children() {
            if child.is_text()
                && let Some(text) = child.text()
            {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    name = Some(sanitize_bounded(trimmed, MAX_FIELD_LEN));
                    break;
                }
            }
        }
    }

    // Skip completely empty placeholder nodes (e.g. empty <LastServer />).
    if host.is_none() && user.is_none() && password.is_none() && name.is_none() {
        return None;
    }

    Some(ServerEntry {
        source_kind,
        name,
        host,
        port,
        protocol,
        user,
        account,
        logon_type,
        keyfile,
        remote_dir,
        local_dir,
        comments,
        folder_path,
        password,
    })
}

fn parse_pass_node(node: Node<'_, '_>) -> Option<PasswordEntry> {
    let raw_encoding = attr_ci(node, "encoding").map(str::trim).unwrap_or("");
    let encoding = if raw_encoding.is_empty() || raw_encoding.eq_ignore_ascii_case("plain") {
        PassEncoding::Plain
    } else if raw_encoding.eq_ignore_ascii_case("base64") {
        PassEncoding::Base64
    } else if raw_encoding.eq_ignore_ascii_case("crypt") {
        PassEncoding::Crypt
    } else {
        PassEncoding::Unknown(sanitize_bounded(raw_encoding, 64))
    };

    let pubkey = clean_optional_attr(node, "pubkey", MAX_PUBKEY_LEN);
    let raw_value = Zeroizing::new(collect_element_text(node));

    let is_empty = match encoding {
        PassEncoding::Plain => raw_value.is_empty(),
        _ => raw_value.trim().is_empty(),
    };
    if is_empty {
        return None;
    }

    Some(PasswordEntry {
        encoding,
        pubkey,
        value: raw_value,
    })
}

pub fn map_protocol_code(code: i64) -> String {
    match code {
        0 => "FTP".to_owned(),
        1 => "SFTP".to_owned(),
        2 => "HTTP".to_owned(),
        3 => "FTPS".to_owned(),
        4 => "FTPES".to_owned(),
        5 => "HTTPS".to_owned(),
        6 => "S3".to_owned(),
        7 => "WebDAV".to_owned(),
        other => format!("protocol_{other}"),
    }
}

pub fn map_protocol_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(code) = trimmed.parse::<i64>() {
        Some(map_protocol_code(code))
    } else {
        Some(sanitize_bounded(trimmed, 128))
    }
}

pub fn map_logon_type_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed {
        "0" => Some("anonymous".to_owned()),
        "1" => Some("normal".to_owned()),
        "2" => Some("ask".to_owned()),
        "3" => Some("interactive".to_owned()),
        "4" => Some("account".to_owned()),
        "5" => Some("key_file".to_owned()),
        other => Some(sanitize_bounded(other, 64)),
    }
}

fn attr_ci<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    if let Some(exact) = node.attribute(name) {
        return Some(exact);
    }
    node.attributes()
        .find(|attr| attr.name().eq_ignore_ascii_case(name))
        .map(|attr| attr.value())
}

fn clean_optional_attr(node: Node<'_, '_>, name: &str, max_len: usize) -> Option<String> {
    let raw = attr_ci(node, name)?.trim();
    if raw.is_empty() {
        return None;
    }
    Some(sanitize_bounded(raw, max_len))
}

fn collect_element_text(node: Node<'_, '_>) -> String {
    let mut out = String::new();
    for child in node.children() {
        if child.is_text()
            && let Some(t) = child.text()
        {
            out.push_str(t);
        }
    }
    out
}

fn clean_element_text(node: Node<'_, '_>, max_len: usize) -> Option<String> {
    let raw = collect_element_text(node);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(sanitize_bounded(trimmed, max_len))
}

pub fn sanitize_bounded(input: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_len));
    for ch in input.chars() {
        let mapped = if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
            ' '
        } else {
            ch
        };
        if out.len() + mapped.len_utf8() > max_len {
            break;
        }
        out.push(mapped);
    }
    out
}
