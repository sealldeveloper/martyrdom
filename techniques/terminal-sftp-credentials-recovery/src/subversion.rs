//! Offline Subversion / TortoiseSVN `auth/svn.simple/*` hash file parser.

use std::collections::HashMap;
use zeroize::Zeroizing;

const MAX_SVN_ENTRIES: usize = 256;
const MAX_SVN_FIELD_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SvnParseError {
    Malformed,
}

pub struct SvnSimpleAuth {
    pub realmstring: Option<String>,
    pub username: Option<String>,
    pub passtype: Option<String>,
    pub password: Option<Zeroizing<String>>,
}

pub fn looks_like_svn_simple(bytes: &[u8]) -> bool {
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    trimmed.starts_with(b"K ") && (trimmed.ends_with(b"END\n") || trimmed.ends_with(b"END\r\n") || trimmed.ends_with(b"END"))
}

/// Parse a Subversion `svn.simple` serialized hash (`K <len>\n<key>\nV <len>\n<val>\n...END`).
pub fn parse_svn_simple(bytes: &[u8]) -> Result<SvnSimpleAuth, SvnParseError> {
    let mut cursor = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let mut entries: HashMap<String, Zeroizing<String>> = HashMap::new();
    let mut saw_end = false;

    while !cursor.is_empty() {
        let (line, rest) = read_line(cursor)?;
        cursor = rest;

        if line == b"END" {
            // Allow only trailing whitespace/newlines after END.
            if cursor.iter().all(|b| b.is_ascii_whitespace()) {
                saw_end = true;
                break;
            }
            return Err(SvnParseError::Malformed);
        }

        if entries.len() >= MAX_SVN_ENTRIES {
            return Err(SvnParseError::Malformed);
        }

        let key_len = parse_tagged_len(line, b"K ")?;
        let (key_bytes, rest) = read_exact_field(cursor, key_len)?;
        cursor = rest;
        let key = std::str::from_utf8(key_bytes)
            .map_err(|_| SvnParseError::Malformed)?
            .to_owned();

        let (v_line, rest) = read_line(cursor)?;
        cursor = rest;
        let val_len = parse_tagged_len(v_line, b"V ")?;
        let (val_bytes, rest) = read_exact_field(cursor, val_len)?;
        cursor = rest;
        let val = Zeroizing::new(
            std::str::from_utf8(val_bytes)
                .map_err(|_| SvnParseError::Malformed)?
                .to_owned(),
        );

        entries.insert(key, val);
    }

    if !saw_end || entries.is_empty() {
        return Err(SvnParseError::Malformed);
    }

    let realmstring = entries
        .remove("svn:realmstring")
        .map(|v| v.as_str().to_owned())
        .filter(|s| !s.is_empty());
    let username = entries
        .remove("username")
        .map(|v| v.as_str().to_owned())
        .filter(|s| !s.is_empty());
    let passtype = entries
        .remove("passtype")
        .map(|v| v.as_str().to_owned())
        .filter(|s| !s.is_empty());
    let password = entries.remove("password").filter(|s| !s.is_empty());

    if realmstring.is_none() && username.is_none() && passtype.is_none() && password.is_none() {
        return Err(SvnParseError::Malformed);
    }

    Ok(SvnSimpleAuth {
        realmstring,
        username,
        passtype,
        password,
    })
}

fn read_line(input: &[u8]) -> Result<(&[u8], &[u8]), SvnParseError> {
    if let Some(pos) = input.iter().position(|&b| b == b'\n') {
        let mut line = &input[..pos];
        if let Some(stripped) = line.strip_suffix(b"\r") {
            line = stripped;
        }
        Ok((line, &input[pos + 1..]))
    } else {
        let line = input.strip_suffix(b"\r").unwrap_or(input);
        Ok((line, &[]))
    }
}

fn parse_tagged_len(line: &[u8], prefix: &[u8]) -> Result<usize, SvnParseError> {
    let digits = line.strip_prefix(prefix).ok_or(SvnParseError::Malformed)?;
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return Err(SvnParseError::Malformed);
    }
    let s = std::str::from_utf8(digits).map_err(|_| SvnParseError::Malformed)?;
    let len = s.parse::<usize>().map_err(|_| SvnParseError::Malformed)?;
    if len > MAX_SVN_FIELD_BYTES {
        return Err(SvnParseError::Malformed);
    }
    Ok(len)
}

fn read_exact_field(input: &[u8], len: usize) -> Result<(&[u8], &[u8]), SvnParseError> {
    if input.len() < len {
        return Err(SvnParseError::Malformed);
    }
    let field = &input[..len];
    let rest = &input[len..];
    let rest = if let Some(r) = rest.strip_prefix(b"\r\n") {
        r
    } else if let Some(r) = rest.strip_prefix(b"\n") {
        r
    } else {
        return Err(SvnParseError::Malformed);
    };
    Ok((field, rest))
}
