//! Hardened XML parser for Microsoft Remote Desktop Connection Manager (`.rdg`) trees.

use roxmltree::{Document, Node, ParsingOptions};
use std::{borrow::Cow, collections::HashMap};
use zeroize::Zeroizing;

pub const MAX_XML_NODES: u32 = 20_000;
pub const MAX_XML_DEPTH: usize = 64;
const MAX_FIELD_LEN: usize = 1024;
const MAX_COMMENT_LEN: usize = 4096;
const MAX_VERSION_LEN: usize = 64;
const MAX_PASSWORD_RAW_LEN: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdgHeader {
    pub program_version: Option<String>,
    pub schema_version: Option<String>,
}

#[derive(Clone, Default)]
pub enum PasswordValue {
    #[default]
    None,
    ClearText(Zeroizing<String>),
    Encrypted(Zeroizing<String>),
}

impl PasswordValue {
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Server,
    CredentialProfile,
}

impl EntryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::CredentialProfile => "credential_profile",
        }
    }
}

#[derive(Clone)]
pub struct RdgEntry {
    pub entry_kind: EntryKind,
    pub name: Option<String>,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub comment: Option<String>,
    pub folder_path: Option<String>,
    pub credential_profile: Option<String>,
    pub password: PasswordValue,
}

pub struct ParsedRdg {
    pub header: RdgHeader,
    pub entries: Vec<RdgEntry>,
}

struct CredentialProfileRecord {
    name: String,
    username: Option<String>,
    domain: Option<String>,
    password: PasswordValue,
    folder_path: Option<String>,
}

#[derive(Clone, Default)]
struct EffectiveCredentials {
    username: Option<String>,
    domain: Option<String>,
    password: PasswordValue,
    credential_profile: Option<String>,
    profile_id: Option<usize>,
}

struct WalkContext {
    profiles: Vec<CredentialProfileRecord>,
    referenced: Vec<bool>,
    entries: Vec<RdgEntry>,
    groups: Vec<String>,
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

pub fn parse_rdg(bytes: &[u8]) -> Result<ParsedRdg, ParseError> {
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
    if root.tag_name().name() != "RDCMan" {
        return Err(ParseError::Malformed);
    }

    let program_version = parse_version_attr(root, "programVersion", false)?;
    let schema_version = parse_version_attr(root, "schemaVersion", true)?;
    if program_version.is_none() && schema_version.is_none() {
        return Err(ParseError::Malformed);
    }

    let mut file_nodes = root
        .children()
        .filter(|c| c.is_element() && c.tag_name().name() == "file");
    let file_node = file_nodes.next().ok_or(ParseError::Malformed)?;
    if file_nodes.next().is_some() {
        return Err(ParseError::Malformed);
    }

    let mut ctx = WalkContext {
        profiles: Vec::new(),
        referenced: Vec::new(),
        entries: Vec::new(),
        groups: Vec::new(),
    };

    let scope = HashMap::new();
    let parent_creds = EffectiveCredentials::default();
    walk_container(file_node, &scope, &parent_creds, None, &mut ctx, 0)?;

    for (id, profile) in ctx.profiles.into_iter().enumerate() {
        if !ctx.referenced[id] {
            ctx.entries.push(RdgEntry {
                entry_kind: EntryKind::CredentialProfile,
                name: Some(profile.name.clone()),
                hostname: None,
                port: None,
                username: profile.username,
                domain: profile.domain,
                comment: None,
                folder_path: profile.folder_path,
                credential_profile: Some(profile.name),
                password: profile.password,
            });
        }
    }

    Ok(ParsedRdg {
        header: RdgHeader {
            program_version,
            schema_version,
        },
        entries: ctx.entries,
    })
}

fn walk_container(
    container: Node<'_, '_>,
    parent_scope: &HashMap<String, usize>,
    parent_creds: &EffectiveCredentials,
    parent_port: Option<u16>,
    ctx: &mut WalkContext,
    depth: usize,
) -> Result<(), ParseError> {
    if depth > MAX_XML_DEPTH {
        return Err(ParseError::Malformed);
    }

    let mut scope = parent_scope.clone();
    let current_folder = current_folder_path(&ctx.groups);
    for child in container
        .children()
        .filter(|c| c.is_element() && c.tag_name().name() == "credentialsProfiles")
    {
        collect_credentials_profiles(child, &current_folder, &mut scope, ctx)?;
    }

    let effective_creds = resolve_logon_credentials(container, &scope, parent_creds, &ctx.profiles)?;
    let effective_port = resolve_connection_port(container, parent_port)?;

    for child in container.children().filter(|c| c.is_element()) {
        match child.tag_name().name() {
            "group" => {
                let group_name = extract_group_name(child)?;
                let pushed = if let Some(name) = group_name {
                    ctx.groups.push(name);
                    true
                } else {
                    false
                };
                let result = walk_container(
                    child,
                    &scope,
                    &effective_creds,
                    effective_port,
                    ctx,
                    depth + 1,
                );
                if pushed {
                    ctx.groups.pop();
                }
                result?;
            }
            "server" => {
                visit_server(child, &scope, &effective_creds, effective_port, ctx, depth + 1)?;
            }
            _ => {}
        }
    }

    Ok(())
}

fn collect_credentials_profiles(
    profiles_node: Node<'_, '_>,
    folder_path: &Option<String>,
    scope: &mut HashMap<String, usize>,
    ctx: &mut WalkContext,
) -> Result<(), ParseError> {
    for profile_node in profiles_node
        .children()
        .filter(|c| c.is_element() && c.tag_name().name() == "credentialsProfile")
    {
        let Some(name) = text_child_trimmed(profile_node, "profileName", MAX_FIELD_LEN)? else {
            continue;
        };
        let username = text_child_trimmed(profile_node, "userName", MAX_FIELD_LEN)?;
        let domain = text_child_trimmed(profile_node, "domain", MAX_FIELD_LEN)?;
        let password = parse_password_child(profile_node)?;

        let id = ctx.profiles.len();
        scope.insert(name.to_ascii_lowercase(), id);
        ctx.profiles.push(CredentialProfileRecord {
            name,
            username,
            domain,
            password,
            folder_path: folder_path.clone(),
        });
        ctx.referenced.push(false);
    }
    Ok(())
}

fn visit_server(
    server_node: Node<'_, '_>,
    scope: &HashMap<String, usize>,
    parent_creds: &EffectiveCredentials,
    parent_port: Option<u16>,
    ctx: &mut WalkContext,
    depth: usize,
) -> Result<(), ParseError> {
    if depth > MAX_XML_DEPTH {
        return Err(ParseError::Malformed);
    }

    let props = single_child(server_node, "properties")?;
    let hostname = match props {
        Some(p) => text_child_trimmed(p, "name", MAX_FIELD_LEN)?,
        None => None,
    }
    .or(text_child_trimmed(server_node, "name", MAX_FIELD_LEN)?);

    let display_name = match props {
        Some(p) => text_child_trimmed(p, "displayName", MAX_FIELD_LEN)?,
        None => None,
    }
    .or(text_child_trimmed(
        server_node,
        "displayName",
        MAX_FIELD_LEN,
    )?);

    let comment = match props {
        Some(p) => text_child_trimmed(p, "comment", MAX_COMMENT_LEN)?,
        None => None,
    }
    .or(text_child_trimmed(
        server_node,
        "comment",
        MAX_COMMENT_LEN,
    )?);

    let creds = resolve_logon_credentials(server_node, scope, parent_creds, &ctx.profiles)?;
    let port = resolve_connection_port(server_node, parent_port)?;

    if let Some(pid) = creds.profile_id {
        ctx.referenced[pid] = true;
    }

    ctx.entries.push(RdgEntry {
        entry_kind: EntryKind::Server,
        name: display_name.or_else(|| hostname.clone()),
        hostname,
        port,
        username: creds.username,
        domain: creds.domain,
        comment,
        folder_path: current_folder_path(&ctx.groups),
        credential_profile: creds.credential_profile,
        password: creds.password,
    });

    Ok(())
}

fn resolve_logon_credentials(
    node: Node<'_, '_>,
    scope: &HashMap<String, usize>,
    parent: &EffectiveCredentials,
    profiles: &[CredentialProfileRecord],
) -> Result<EffectiveCredentials, ParseError> {
    let Some(creds_node) = single_child(node, "logonCredentials")? else {
        return Ok(parent.clone());
    };

    if is_inherit_from_parent(creds_node)? {
        return Ok(parent.clone());
    }

    let profile_name = text_child_trimmed(creds_node, "profileName", MAX_FIELD_LEN)?;
    let inline_username = text_child_trimmed(creds_node, "userName", MAX_FIELD_LEN)?;
    let inline_domain = text_child_trimmed(creds_node, "domain", MAX_FIELD_LEN)?;
    let inline_password = parse_password_child(creds_node)?;

    let has_inline =
        inline_username.is_some() || inline_domain.is_some() || !inline_password.is_none();

    if let Some(ref pname) = profile_name {
        let is_custom = pname.eq_ignore_ascii_case("Custom");
        if !(is_custom && has_inline)
            && let Some(&pid) = scope.get(&pname.to_ascii_lowercase())
        {
            let profile = &profiles[pid];
            return Ok(EffectiveCredentials {
                username: inline_username.or_else(|| profile.username.clone()),
                domain: inline_domain.or_else(|| profile.domain.clone()),
                password: if inline_password.is_none() {
                    profile.password.clone()
                } else {
                    inline_password
                },
                credential_profile: Some(profile.name.clone()),
                profile_id: Some(pid),
            });
        }

        return Ok(EffectiveCredentials {
            username: inline_username,
            domain: inline_domain,
            password: inline_password,
            credential_profile: if is_custom { None } else { Some(pname.clone()) },
            profile_id: None,
        });
    }

    Ok(EffectiveCredentials {
        username: inline_username,
        domain: inline_domain,
        password: inline_password,
        credential_profile: None,
        profile_id: None,
    })
}

fn resolve_connection_port(
    node: Node<'_, '_>,
    parent_port: Option<u16>,
) -> Result<Option<u16>, ParseError> {
    let Some(conn_node) = single_child(node, "connectionSettings")? else {
        return Ok(parent_port);
    };

    if is_inherit_from_parent(conn_node)? {
        return Ok(parent_port);
    }

    let port_str = text_child_trimmed(conn_node, "port", 16)?;
    match port_str {
        Some(raw) => match raw.parse::<u16>() {
            Ok(port) => Ok(Some(port)),
            Err(_) => Err(ParseError::Malformed),
        },
        None => {
            if attr_ci(conn_node, "inherit").is_none() {
                Ok(parent_port)
            } else {
                Ok(None)
            }
        }
    }
}

fn is_inherit_from_parent(node: Node<'_, '_>) -> Result<bool, ParseError> {
    match attr_ci(node, "inherit").map(str::trim) {
        None | Some("") => Ok(false),
        Some(v) if v.eq_ignore_ascii_case("FromParent") => Ok(true),
        Some(v)
            if v.eq_ignore_ascii_case("None") || v.eq_ignore_ascii_case("DoNotInherit") =>
        {
            Ok(false)
        }
        Some(_) => Err(ParseError::Malformed),
    }
}

fn extract_group_name(group_node: Node<'_, '_>) -> Result<Option<String>, ParseError> {
    let props = single_child(group_node, "properties")?;
    let from_props = match props {
        Some(p) => text_child_trimmed(p, "name", MAX_FIELD_LEN)?
            .or(text_child_trimmed(p, "displayName", MAX_FIELD_LEN)?),
        None => None,
    };
    if from_props.is_some() {
        return Ok(from_props);
    }
    Ok(text_child_trimmed(group_node, "name", MAX_FIELD_LEN)?
        .or(text_child_trimmed(group_node, "displayName", MAX_FIELD_LEN)?))
}

fn parse_password_child(parent: Node<'_, '_>) -> Result<PasswordValue, ParseError> {
    let Some(pw_node) = single_child(parent, "password")? else {
        return Ok(PasswordValue::None);
    };
    if pw_node.children().any(|c| c.is_element()) {
        return Err(ParseError::Malformed);
    }

    let clear_text = match attr_ci(pw_node, "storeAsClearText").map(str::trim) {
        None | Some("") => false,
        Some(v) if v.eq_ignore_ascii_case("true") => true,
        Some(v) if v.eq_ignore_ascii_case("false") => false,
        Some(_) => return Err(ParseError::Malformed),
    };

    let raw = Zeroizing::new(
        pw_node
            .children()
            .filter_map(|c| c.text().filter(|_| c.is_text()))
            .collect::<String>(),
    );

    if clear_text {
        if raw.is_empty() {
            Ok(PasswordValue::None)
        } else if raw.len() > MAX_PASSWORD_RAW_LEN {
            Err(ParseError::Malformed)
        } else {
            Ok(PasswordValue::ClearText(raw))
        }
    } else {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            Ok(PasswordValue::None)
        } else if trimmed.len() > MAX_PASSWORD_RAW_LEN {
            Err(ParseError::Malformed)
        } else {
            Ok(PasswordValue::Encrypted(Zeroizing::new(trimmed.to_owned())))
        }
    }
}

fn single_child<'a, 'i>(
    node: Node<'a, 'i>,
    name: &str,
) -> Result<Option<Node<'a, 'i>>, ParseError> {
    let mut matches = node
        .children()
        .filter(|c| c.is_element() && c.tag_name().name() == name);
    let first = matches.next();
    if matches.next().is_some() {
        Err(ParseError::Malformed)
    } else {
        Ok(first)
    }
}

fn text_child_trimmed(
    parent: Node<'_, '_>,
    name: &str,
    max_len: usize,
) -> Result<Option<String>, ParseError> {
    let Some(child) = single_child(parent, name)? else {
        return Ok(None);
    };
    if child.children().any(|c| c.is_element()) {
        return Err(ParseError::Malformed);
    }
    let text: String = child
        .children()
        .filter_map(|c| c.text().filter(|_| c.is_text()))
        .collect();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(sanitize_bounded(trimmed, max_len)))
}

fn parse_version_attr(
    node: Node<'_, '_>,
    name: &str,
    digits_only: bool,
) -> Result<Option<String>, ParseError> {
    let Some(raw) = attr_ci(node, name) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_VERSION_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(ParseError::Malformed);
    }
    if digits_only && !trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(ParseError::Malformed);
    }
    Ok(Some(trimmed.to_owned()))
}

fn attr_ci<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    if let Some(exact) = node.attribute(name) {
        return Some(exact);
    }
    node.attributes()
        .find(|attr| attr.name().eq_ignore_ascii_case(name))
        .map(|attr| attr.value())
}

fn current_folder_path(groups: &[String]) -> Option<String> {
    if groups.is_empty() {
        None
    } else {
        Some(sanitize_bounded(&groups.join("/"), MAX_COMMENT_LEN))
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_dtd_and_wrong_root() {
        let dtd = br#"<?xml version="1.0"?>
<!DOCTYPE RDCMan [<!ENTITY x "secret">]>
<RDCMan programVersion="2.93" schemaVersion="3"><file /></RDCMan>"#;
        assert_eq!(parse_rdg(dtd).err(), Some(ParseError::Malformed));

        let wrong_root = br#"<Connections Name="x" />"#;
        assert_eq!(parse_rdg(wrong_root).err(), Some(ParseError::Malformed));

        let missing_versions = br#"<RDCMan><file /></RDCMan>"#;
        assert_eq!(
            parse_rdg(missing_versions).err(),
            Some(ParseError::Malformed)
        );
    }

    #[test]
    fn parses_utf16le_and_nested_inheritance() {
        let xml = r#"<?xml version="1.0" encoding="utf-16"?>
<RDCMan programVersion="2.93" schemaVersion="3">
  <file>
    <credentialsProfiles>
      <credentialsProfile inherit="None">
        <profileName scope="Local">OpsAdmin</profileName>
        <userName>ops</userName>
        <password storeAsClearText="True">ClearOps!</password>
        <domain>CORP</domain>
      </credentialsProfile>
      <credentialsProfile inherit="None">
        <profileName scope="Local">UnusedBackup</profileName>
        <userName>backup</userName>
        <password storeAsClearText="True">BackupPass!</password>
        <domain>CORP</domain>
      </credentialsProfile>
    </credentialsProfiles>
    <connectionSettings inherit="None">
      <port>3389</port>
    </connectionSettings>
    <group>
      <properties><name>Prod</name></properties>
      <logonCredentials inherit="None">
        <profileName scope="Local">OpsAdmin</profileName>
      </logonCredentials>
      <group>
        <properties><name>EU</name></properties>
        <logonCredentials inherit="FromParent" />
        <server>
          <properties>
            <displayName>App01</displayName>
            <name>app01.corp.local</name>
            <comment>Primary app</comment>
          </properties>
          <logonCredentials inherit="FromParent" />
        </server>
      </group>
    </group>
  </file>
</RDCMan>"#;
        let mut utf16 = vec![0xff, 0xfe];
        for unit in xml.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        let parsed = parse_rdg(&utf16).unwrap();
        assert_eq!(parsed.header.program_version.as_deref(), Some("2.93"));
        assert_eq!(parsed.header.schema_version.as_deref(), Some("3"));
        assert_eq!(parsed.entries.len(), 2);

        let srv = &parsed.entries[0];
        assert_eq!(srv.entry_kind, EntryKind::Server);
        assert_eq!(srv.name.as_deref(), Some("App01"));
        assert_eq!(srv.hostname.as_deref(), Some("app01.corp.local"));
        assert_eq!(srv.port, Some(3389));
        assert_eq!(srv.folder_path.as_deref(), Some("Prod/EU"));
        assert_eq!(srv.username.as_deref(), Some("ops"));
        assert_eq!(srv.domain.as_deref(), Some("CORP"));
        assert_eq!(srv.credential_profile.as_deref(), Some("OpsAdmin"));
        assert!(matches!(&srv.password, PasswordValue::ClearText(p) if p.as_str() == "ClearOps!"));

        let unused = &parsed.entries[1];
        assert_eq!(unused.entry_kind, EntryKind::CredentialProfile);
        assert_eq!(unused.name.as_deref(), Some("UnusedBackup"));
        assert_eq!(unused.hostname, None);
        assert_eq!(unused.credential_profile.as_deref(), Some("UnusedBackup"));
        assert_eq!(unused.username.as_deref(), Some("backup"));
    }
}
