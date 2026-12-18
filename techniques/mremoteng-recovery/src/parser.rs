//! Hardened XML parser for mRemoteNG `confCons.xml` connection trees.

use crate::crypto::{
    CipherSuite, DEFAULT_KDF_ITERATIONS, MAX_KDF_ITERATIONS, MIN_KDF_ITERATIONS,
};
use roxmltree::{Document, Node, ParsingOptions};
use std::borrow::Cow;

pub const MAX_XML_NODES: u32 = 20_000;
pub const MAX_XML_DEPTH: usize = 64;
const MAX_FIELD_LEN: usize = 1024;
const MAX_DESCRIPTION_LEN: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Malformed,
    KdfLimit,
}

#[derive(Debug, Clone)]
pub struct ConnectionsHeader {
    pub root_name: Option<String>,
    pub conf_version: Option<String>,
    pub encryption_engine: String,
    pub block_cipher_mode: String,
    pub kdf_iterations: Option<u32>,
    pub full_file_encryption: bool,
    pub protected_canary: Option<String>,
    pub cipher_suite: CipherSuite,
}

#[derive(Debug, Clone)]
pub struct ConnectionNode {
    pub name: Option<String>,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub protocol: Option<String>,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub description: Option<String>,
    pub putty_session: Option<String>,
    pub rd_gateway_hostname: Option<String>,
    pub folder_path: Option<String>,
    pub encrypted_password: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ParsedBody {
    Nodes(Vec<ConnectionNode>),
    EncryptedFullFile(String),
}

#[derive(Debug, Clone)]
pub struct ParsedConnections {
    pub header: ConnectionsHeader,
    pub body: ParsedBody,
}

pub fn decode_text(bytes: &[u8]) -> Result<Cow<'_, str>, ParseError> {
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        if !bytes.len().is_multiple_of(2) {
            return Err(ParseError::Malformed);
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
            out.push(decoded.map_err(|_| ParseError::Malformed)?);
        }
        Ok(Cow::Owned(out))
    } else {
        std::str::from_utf8(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes))
            .map(Cow::Borrowed)
            .map_err(|_| ParseError::Malformed)
    }
}

pub fn parse_conf_cons(bytes: &[u8]) -> Result<ParsedConnections, ParseError> {
    let text = decode_text(bytes)?;
    let doc = Document::parse_with_options(
        &text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_XML_NODES,
        },
    )
    .map_err(|_| ParseError::Malformed)?;

    let root = doc.root_element();
    if root.tag_name().name() != "Connections" {
        return Err(ParseError::Malformed);
    }

    let root_name = clean_optional_attr(root, "Name", MAX_FIELD_LEN);
    let conf_version = clean_optional_attr(root, "ConfVersion", 64);

    let full_file_encryption = match attr_ci(root, "FullFileEncryption").map(str::trim) {
        None | Some("") => false,
        Some(v) if v.eq_ignore_ascii_case("true") => true,
        Some(v) if v.eq_ignore_ascii_case("false") => false,
        Some(_) => return Err(ParseError::Malformed),
    };

    let encryption_engine = attr_ci(root, "EncryptionEngine")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_bounded(s, 64))
        .unwrap_or_else(|| "AES".to_owned());

    let explicit_mode = attr_ci(root, "BlockCipherMode")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_bounded(s, 64));

    let inferred_modern = is_modern_conf_version(conf_version.as_deref());
    let block_cipher_mode = explicit_mode.unwrap_or_else(|| {
        if inferred_modern {
            "GCM".to_owned()
        } else {
            "CBC".to_owned()
        }
    });

    let kdf_raw = attr_ci(root, "KdfIterations")
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let parsed_kdf = match kdf_raw {
        Some(raw) => {
            if !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseError::Malformed);
            }
            let value = raw.parse::<u64>().map_err(|_| ParseError::KdfLimit)?;
            if value < u64::from(MIN_KDF_ITERATIONS) || value > u64::from(MAX_KDF_ITERATIONS) {
                return Err(ParseError::KdfLimit);
            }
            Some(value as u32)
        }
        None => None,
    };

    let cipher_suite = if encryption_engine.eq_ignore_ascii_case("AES") {
        if block_cipher_mode.eq_ignore_ascii_case("GCM") {
            CipherSuite::Aes256Gcm {
                kdf_iterations: parsed_kdf.unwrap_or(DEFAULT_KDF_ITERATIONS),
            }
        } else if block_cipher_mode.eq_ignore_ascii_case("CBC") {
            CipherSuite::LegacyAes128Cbc
        } else {
            CipherSuite::Unsupported
        }
    } else {
        CipherSuite::Unsupported
    };

    let kdf_iterations = match cipher_suite {
        CipherSuite::Aes256Gcm { kdf_iterations } => Some(kdf_iterations),
        CipherSuite::LegacyAes128Cbc | CipherSuite::Unsupported => parsed_kdf,
    };

    let protected_canary = attr_ci(root, "Protected")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let header = ConnectionsHeader {
        root_name,
        conf_version,
        encryption_engine,
        block_cipher_mode,
        kdf_iterations,
        full_file_encryption,
        protected_canary,
        cipher_suite,
    };

    let body = if full_file_encryption {
        if root.children().any(|c| c.is_element()) {
            return Err(ParseError::Malformed);
        }
        let encoded: String = root
            .children()
            .filter_map(|c| c.text().filter(|_| c.is_text()))
            .collect();
        let trimmed = encoded.trim();
        if trimmed.is_empty() {
            return Err(ParseError::Malformed);
        }
        ParsedBody::EncryptedFullFile(trimmed.to_owned())
    } else {
        let mut nodes = Vec::new();
        let mut folders = Vec::new();
        collect_nodes(root, &mut folders, &mut nodes, 0)?;
        ParsedBody::Nodes(nodes)
    };

    Ok(ParsedConnections { header, body })
}

pub fn parse_decrypted_inner_nodes(bytes: &[u8]) -> Result<Vec<ConnectionNode>, ParseError> {
    let text = decode_text(bytes)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    // Reject DTD / entity declarations even before any fragment wrapping.
    if contains_ascii_ci(trimmed, "<!doctype") || contains_ascii_ci(trimmed, "<!entity") {
        return Err(ParseError::Malformed);
    }

    if let Ok(doc) = Document::parse_with_options(
        trimmed,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_XML_NODES,
        },
    ) {
        let root = doc.root_element();
        let mut nodes = Vec::new();
        let mut folders = Vec::new();
        match root.tag_name().name() {
            "Connections" | "Nodes" => {
                collect_nodes(root, &mut folders, &mut nodes, 0)?;
                return Ok(nodes);
            }
            "Node" => {
                visit_node(root, &mut folders, &mut nodes, 0)?;
                return Ok(nodes);
            }
            _ => return Err(ParseError::Malformed),
        }
    }

    // mRemoteNG FullFileEncryption often serializes sibling <Node .../> elements
    // without a single enclosing wrapper tag. Strip an optional XML declaration and
    // parse inside a synthetic wrapper with DTDs disabled and bounded node count.
    let body = strip_xml_declaration(trimmed);
    let wrapped = format!("<_mrng_fragment xmlns:mrng=\"http://mremoteng.org\">{body}</_mrng_fragment>");
    let doc = Document::parse_with_options(
        &wrapped,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_XML_NODES,
        },
    )
    .map_err(|_| ParseError::Malformed)?;

    let mut nodes = Vec::new();
    let mut folders = Vec::new();
    collect_nodes(doc.root_element(), &mut folders, &mut nodes, 0)?;
    Ok(nodes)
}

fn collect_nodes(
    parent: Node<'_, '_>,
    folders: &mut Vec<String>,
    out: &mut Vec<ConnectionNode>,
    depth: usize,
) -> Result<(), ParseError> {
    if depth > MAX_XML_DEPTH {
        return Err(ParseError::Malformed);
    }
    for child in parent.children().filter(|c| c.is_element()) {
        if child.tag_name().name() == "Node" {
            visit_node(child, folders, out, depth + 1)?;
        }
    }
    Ok(())
}

fn visit_node(
    node: Node<'_, '_>,
    folders: &mut Vec<String>,
    out: &mut Vec<ConnectionNode>,
    depth: usize,
) -> Result<(), ParseError> {
    if depth > MAX_XML_DEPTH {
        return Err(ParseError::Malformed);
    }
    let node_type = attr_ci(node, "Type").map(str::trim).unwrap_or("");
    if node_type.eq_ignore_ascii_case("Container") {
        let folder_name = clean_optional_attr(node, "Name", MAX_FIELD_LEN);
        let pushed = if let Some(name) = folder_name {
            folders.push(name);
            true
        } else {
            false
        };
        let result = collect_nodes(node, folders, out, depth);
        if pushed {
            folders.pop();
        }
        return result;
    }

    if node_type.eq_ignore_ascii_case("Connection") {
        let port = attr_ci(node, "Port")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| s.parse::<u16>().ok());

        let description = clean_optional_attr(node, "Descr", MAX_DESCRIPTION_LEN)
            .or_else(|| clean_optional_attr(node, "Description", MAX_DESCRIPTION_LEN));

        let folder_path = if folders.is_empty() {
            None
        } else {
            let joined = folders.join("/");
            Some(sanitize_bounded(&joined, MAX_DESCRIPTION_LEN))
        };

        let encrypted_password = attr_ci(node, "Password")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        out.push(ConnectionNode {
            name: clean_optional_attr(node, "Name", MAX_FIELD_LEN),
            hostname: clean_optional_attr(node, "Hostname", MAX_FIELD_LEN),
            port,
            protocol: clean_optional_attr(node, "Protocol", 128),
            username: clean_optional_attr(node, "Username", MAX_FIELD_LEN),
            domain: clean_optional_attr(node, "Domain", MAX_FIELD_LEN),
            description,
            putty_session: clean_optional_attr(node, "PuttySession", MAX_FIELD_LEN),
            rd_gateway_hostname: clean_optional_attr(node, "RDGatewayHostname", MAX_FIELD_LEN),
            folder_path,
            encrypted_password,
        });
    }

    collect_nodes(node, folders, out, depth)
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

fn sanitize_bounded(input: &str, max_len: usize) -> String {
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

fn is_modern_conf_version(version: Option<&str>) -> bool {
    let Some(version) = version else {
        return false;
    };
    let mut parts = version.trim().split(['.', ',']);
    let Some(major) = parts.next().and_then(|p| p.parse::<u32>().ok()) else {
        return false;
    };
    let minor = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    (major, minor) >= (2, 6)
}

fn strip_xml_declaration(input: &str) -> &str {
    let trimmed = input.trim_start();
    if let Some(rest) = trimmed.strip_prefix("<?xml")
        && let Some(end) = rest.find("?>")
    {
        return rest[end + 2..].trim_start();
    }
    trimmed
}

fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let hay = haystack.as_bytes();
    let needle = needle_lower.as_bytes();
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    hay.windows(needle.len()).any(|window| {
        window
            .iter()
            .zip(needle.iter())
            .all(|(&h, &n)| h.to_ascii_lowercase() == n)
    })
}
