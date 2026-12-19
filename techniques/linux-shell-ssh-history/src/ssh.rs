//! Parsers for SSH trust and configuration files (`linux.ssh_trust`):
//! - `known_hosts`
//! - `authorized_keys` / `authorized_keys2`
//! - `.ssh/config`

use std::sync::atomic::{AtomicBool, Ordering};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{PluginError, util::split_bounded_lines};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshFileKind {
    KnownHosts,
    AuthorizedKeys,
    Config,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PortForward {
    pub direction: &'static str,
    pub spec: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTrustRecord {
    pub record_kind: &'static str,
    pub host_patterns: Vec<String>,
    pub is_hashed_host: Option<bool>,
    pub marker: Option<String>,
    pub key_type: Option<String>,
    pub key_fingerprint_sha256: Option<String>,
    pub comment: Option<String>,
    pub key_options: Vec<String>,
    pub forced_command: Option<String>,
    pub from_restriction: Option<String>,
    pub hostname: Option<String>,
    pub ssh_user: Option<String>,
    pub port: Option<u16>,
    pub identity_files: Vec<String>,
    pub proxy_jump: Option<String>,
    pub proxy_command: Option<String>,
    pub local_forwards: Vec<String>,
    pub remote_forwards: Vec<String>,
    pub dynamic_forwards: Vec<String>,
    pub forward_agent: Option<bool>,
    pub port_forwards: Vec<PortForward>,
    pub line_number: u64,
    pub line_start: u64,
    pub line_end: u64,
}

impl SshTrustRecord {
    fn new(record_kind: &'static str, line_number: u64, line_start: u64, line_end: u64) -> Self {
        Self {
            record_kind,
            host_patterns: Vec::new(),
            is_hashed_host: None,
            marker: None,
            key_type: None,
            key_fingerprint_sha256: None,
            comment: None,
            key_options: Vec::new(),
            forced_command: None,
            from_restriction: None,
            hostname: None,
            ssh_user: None,
            port: None,
            identity_files: Vec::new(),
            proxy_jump: None,
            proxy_command: None,
            local_forwards: Vec::new(),
            remote_forwards: Vec::new(),
            dynamic_forwards: Vec::new(),
            forward_agent: None,
            port_forwards: Vec::new(),
            line_number,
            line_start,
            line_end,
        }
    }
}

#[derive(Debug, Default)]
pub struct SshParseOutput {
    pub records: Vec<SshTrustRecord>,
    pub warnings: u64,
    pub truncated: bool,
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

/// Dispatch to the appropriate SSH trust/config parser.
pub fn parse_ssh(
    kind: SshFileKind,
    bytes: &[u8],
    max_records: usize,
    max_line_bytes: usize,
    cancelled: &AtomicBool,
) -> Result<SshParseOutput, PluginError> {
    check_cancelled(cancelled)?;
    match kind {
        SshFileKind::KnownHosts => parse_known_hosts(bytes, max_records, max_line_bytes, cancelled),
        SshFileKind::AuthorizedKeys => {
            parse_authorized_keys(bytes, max_records, max_line_bytes, cancelled)
        }
        SshFileKind::Config => parse_ssh_config(bytes, max_records, max_line_bytes, cancelled),
    }
}

/// Compute OpenSSH-standard `SHA256:<base64_no_pad>` key fingerprint from the base64 key blob.
pub fn compute_openssh_sha256_fingerprint(key_blob_b64: &str) -> Option<String> {
    let trimmed = key_blob_b64.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .ok()?;
    if decoded.is_empty() {
        return None;
    }
    let digest = Sha256::digest(&decoded);
    let encoded = STANDARD_NO_PAD.encode(digest);
    Some(format!("SHA256:{encoded}"))
}

/// Detect OpenSSH hashed host pattern: `|1|<b64_salt>|<b64_hmac>`.
pub fn is_openssh_hashed_host(pattern: &str) -> bool {
    let Some(rest) = pattern.strip_prefix("|1|") else {
        return false;
    };
    let mut parts = rest.split('|');
    let Some(salt) = parts.next() else {
        return false;
    };
    let Some(hmac) = parts.next() else {
        return false;
    };
    if parts.next().is_some() || salt.is_empty() || hmac.is_empty() {
        return false;
    }
    is_base64_chars(salt) && is_base64_chars(hmac)
}

fn is_base64_chars(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

/// Identify whether a token looks like an SSH public key algorithm identifier.
pub fn is_ssh_key_type(token: &str) -> bool {
    if token.is_empty()
        || token.contains(['=', ',', '"', '\''])
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'@' | b'.' | b'_'))
    {
        return false;
    }
    token.starts_with("ssh-")
        || token.starts_with("ecdsa-sha2-")
        || token.starts_with("sk-ssh-")
        || token.starts_with("sk-ecdsa-")
        || token.starts_with("rsa-sha2-")
}

/// Split off the next ASCII whitespace-delimited token and return `(token, remainder_trimmed_start)`.
fn split_next_token(input: &str) -> Option<(&str, &str)> {
    let trimmed = input.trim_start_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find([' ', '\t']) {
        Some(pos) => {
            let token = &trimmed[..pos];
            let rest = trimmed[pos..].trim_start_matches([' ', '\t']);
            Some((token, rest))
        }
        None => Some((trimmed, "")),
    }
}

/// Parse OpenSSH `known_hosts`.
fn parse_known_hosts(
    bytes: &[u8],
    max_records: usize,
    max_line_bytes: usize,
    cancelled: &AtomicBool,
) -> Result<SshParseOutput, PluginError> {
    let (lines, any_line_trunc) = split_bounded_lines(bytes, max_line_bytes);
    let mut out = SshParseOutput::default();
    if any_line_trunc {
        out.warnings += 1;
        out.truncated = true;
    }

    for (line_no, raw_line) in lines {
        check_cancelled(cancelled)?;
        let line_cow = String::from_utf8_lossy(raw_line);
        let trimmed = line_cow.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let Some((first, after_first)) = split_next_token(trimmed) else {
            continue;
        };

        let (marker, hosts_and_rest) = if first == "@cert-authority" || first == "@revoked" {
            (Some(first.to_owned()), after_first)
        } else {
            (None, trimmed)
        };

        let Some((hosts_field, after_hosts)) = split_next_token(hosts_and_rest) else {
            out.warnings += 1;
            continue;
        };
        let Some((key_type, after_key_type)) = split_next_token(after_hosts) else {
            out.warnings += 1;
            continue;
        };
        let Some((key_blob, after_blob)) = split_next_token(after_key_type) else {
            out.warnings += 1;
            continue;
        };

        if !is_ssh_key_type(key_type) {
            out.warnings += 1;
            continue;
        }

        let fingerprint = compute_openssh_sha256_fingerprint(key_blob);
        if fingerprint.is_none() {
            out.warnings += 1;
        }

        if out.records.len() >= max_records {
            out.truncated = true;
            out.warnings += 1;
            break;
        }

        let is_hashed = is_openssh_hashed_host(hosts_field);
        let host_patterns = if is_hashed {
            vec![hosts_field.to_owned()]
        } else {
            hosts_field
                .split(',')
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .collect()
        };

        let comment = {
            let c = after_blob.trim();
            if c.is_empty() {
                None
            } else {
                Some(c.to_owned())
            }
        };

        let mut rec = SshTrustRecord::new("known_host", line_no, line_no, line_no);
        rec.host_patterns = host_patterns;
        rec.is_hashed_host = Some(is_hashed);
        rec.marker = marker;
        rec.key_type = Some(key_type.to_owned());
        rec.key_fingerprint_sha256 = fingerprint;
        rec.comment = comment;
        out.records.push(rec);
    }

    Ok(out)
}

/// Split leading `authorized_keys` options field (handling quoted strings with spaces,
/// commas, and `\"`/`\\` escapes) from the remaining `<key_type> <base64_key> [comment]`.
fn split_authorized_keys_options(line: &str) -> Option<(&str, &str)> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ' ' || ch == '\t' {
            let opts = &line[..idx];
            let rest = line[idx..].trim_start_matches([' ', '\t']);
            return Some((opts, rest));
        }
    }
    None
}

/// Split comma-separated `authorized_keys` options while respecting double quotes and escapes.
fn parse_key_options_list(options_field: &str) -> (Vec<String>, Option<String>, Option<String>) {
    let mut options = Vec::new();
    let mut forced_command = None;
    let mut from_restriction = None;

    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    let flush = |opt_raw: &str,
                 options: &mut Vec<String>,
                 forced_command: &mut Option<String>,
                 from_restriction: &mut Option<String>| {
        let opt = opt_raw.trim();
        if opt.is_empty() {
            return;
        }
        options.push(opt.to_owned());
        if let Some((key, val_raw)) = opt.split_once('=') {
            let key_lower = key.trim().to_ascii_lowercase();
            let val = unquote_openssh_option_value(val_raw.trim());
            match key_lower.as_str() {
                "command" => {
                    if forced_command.is_none() {
                        *forced_command = Some(val);
                    }
                }
                "from" => {
                    if from_restriction.is_none() {
                        *from_restriction = Some(val);
                    }
                }
                _ => {}
            }
        }
    };

    for ch in options_field.chars() {
        if in_quotes {
            current.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
            current.push(ch);
        } else if ch == ',' {
            flush(&current, &mut options, &mut forced_command, &mut from_restriction);
            current.clear();
        } else {
            current.push(ch);
        }
    }
    flush(&current, &mut options, &mut forced_command, &mut from_restriction);

    (options, forced_command, from_restriction)
}

fn unquote_openssh_option_value(raw: &str) -> String {
    let inner = if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        &raw[1..raw.len() - 1]
    } else {
        raw
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse OpenSSH `authorized_keys` / `authorized_keys2`.
fn parse_authorized_keys(
    bytes: &[u8],
    max_records: usize,
    max_line_bytes: usize,
    cancelled: &AtomicBool,
) -> Result<SshParseOutput, PluginError> {
    let (lines, any_line_trunc) = split_bounded_lines(bytes, max_line_bytes);
    let mut out = SshParseOutput::default();
    if any_line_trunc {
        out.warnings += 1;
        out.truncated = true;
    }

    for (line_no, raw_line) in lines {
        check_cancelled(cancelled)?;
        let line_cow = String::from_utf8_lossy(raw_line);
        let trimmed = line_cow.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let Some((first_tok, _)) = split_next_token(trimmed) else {
            continue;
        };

        let (key_options, forced_command, from_restriction, key_part) =
            if is_ssh_key_type(first_tok) {
                (Vec::new(), None, None, trimmed)
            } else {
                let Some((opts_field, rest)) = split_authorized_keys_options(trimmed) else {
                    out.warnings += 1;
                    continue;
                };
                let (opts, cmd, from) = parse_key_options_list(opts_field);
                (opts, cmd, from, rest)
            };

        let Some((key_type, after_key_type)) = split_next_token(key_part) else {
            out.warnings += 1;
            continue;
        };
        if !is_ssh_key_type(key_type) {
            out.warnings += 1;
            continue;
        }
        let Some((key_blob, after_blob)) = split_next_token(after_key_type) else {
            out.warnings += 1;
            continue;
        };

        let fingerprint = compute_openssh_sha256_fingerprint(key_blob);
        if fingerprint.is_none() {
            out.warnings += 1;
        }

        if out.records.len() >= max_records {
            out.truncated = true;
            out.warnings += 1;
            break;
        }

        let comment = {
            let c = after_blob.trim();
            if c.is_empty() {
                None
            } else {
                Some(c.to_owned())
            }
        };

        let mut rec = SshTrustRecord::new("authorized_key", line_no, line_no, line_no);
        rec.key_type = Some(key_type.to_owned());
        rec.key_fingerprint_sha256 = fingerprint;
        rec.comment = comment;
        rec.key_options = key_options;
        rec.forced_command = forced_command;
        rec.from_restriction = from_restriction;
        out.records.push(rec);
    }

    Ok(out)
}

/// Split an `ssh_config` directive line into `(keyword, value)`.
/// Supports `Keyword Value`, `Keyword=Value`, and `Keyword = Value`.
fn split_ssh_config_directive(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let delim = trimmed.find([' ', '\t', '='])?;
    let keyword = &trimmed[..delim];
    let mut rest = trimmed[delim..].trim_start_matches([' ', '\t']);
    if let Some(after_eq) = rest.strip_prefix('=') {
        rest = after_eq.trim_start_matches([' ', '\t']);
    }
    if keyword.is_empty() || rest.is_empty() {
        return None;
    }
    Some((keyword, rest))
}

fn strip_outer_quotes(val: &str) -> String {
    let trimmed = val.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Split whitespace-separated arguments honoring double quotes (e.g. `Host "prod box" web-*`).
fn split_quoted_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in input.chars() {
        if in_quotes {
            if ch == '"' {
                in_quotes = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ' ' || ch == '\t' {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// Parse OpenSSH `.ssh/config` `Host` / `Match` blocks.
fn parse_ssh_config(
    bytes: &[u8],
    max_records: usize,
    max_line_bytes: usize,
    cancelled: &AtomicBool,
) -> Result<SshParseOutput, PluginError> {
    let (lines, any_line_trunc) = split_bounded_lines(bytes, max_line_bytes);
    let mut out = SshParseOutput::default();
    if any_line_trunc {
        out.warnings += 1;
        out.truncated = true;
    }

    let mut current: Option<SshTrustRecord> = None;

    let flush_block = |block: Option<SshTrustRecord>, out: &mut SshParseOutput| -> bool {
        let Some(rec) = block else {
            return true;
        };
        if out.records.len() >= max_records {
            out.truncated = true;
            out.warnings += 1;
            return false;
        }
        out.records.push(rec);
        true
    };

    for (line_no, raw_line) in lines {
        check_cancelled(cancelled)?;
        let line_cow = String::from_utf8_lossy(raw_line);
        let Some((keyword, raw_value)) = split_ssh_config_directive(&line_cow) else {
            continue;
        };
        let kw_lower = keyword.to_ascii_lowercase();

        if kw_lower == "host" || kw_lower == "match" {
            if !flush_block(current.take(), &mut out) {
                return Ok(out);
            }
            let mut block = SshTrustRecord::new("ssh_config", line_no, line_no, line_no);
            if kw_lower == "host" {
                block.host_patterns = split_quoted_words(raw_value);
            } else {
                block.marker = Some("Match".to_owned());
                block.host_patterns = vec![raw_value.trim().to_owned()];
            }
            current = Some(block);
            continue;
        }

        // Directives appearing before any Host/Match block belong to an implicit global block.
        let block = current.get_or_insert_with(|| {
            let mut global = SshTrustRecord::new("ssh_config", line_no, line_no, line_no);
            global.host_patterns = vec!["*".to_owned()];
            global
        });
        block.line_end = line_no;

        match kw_lower.as_str() {
            "hostname" => {
                if block.hostname.is_none() {
                    block.hostname = Some(strip_outer_quotes(raw_value));
                }
            }
            "user" => {
                if block.ssh_user.is_none() {
                    block.ssh_user = Some(strip_outer_quotes(raw_value));
                }
            }
            "port" => {
                if block.port.is_none() {
                    match strip_outer_quotes(raw_value).parse::<u16>() {
                        Ok(port) => block.port = Some(port),
                        Err(_) => out.warnings += 1,
                    }
                }
            }
            "identityfile" => {
                if block.identity_files.len() < 128 {
                    block.identity_files.push(strip_outer_quotes(raw_value));
                }
            }
            "proxyjump" => {
                if block.proxy_jump.is_none() {
                    block.proxy_jump = Some(strip_outer_quotes(raw_value));
                }
            }
            "proxycommand" => {
                if block.proxy_command.is_none() {
                    block.proxy_command = Some(raw_value.trim().to_owned());
                }
            }
            "localforward" => {
                if block.local_forwards.len() < 128 {
                    let spec = raw_value.trim().to_owned();
                    block.local_forwards.push(spec.clone());
                    block.port_forwards.push(PortForward {
                        direction: "local",
                        spec,
                    });
                }
            }
            "remoteforward" => {
                if block.remote_forwards.len() < 128 {
                    let spec = raw_value.trim().to_owned();
                    block.remote_forwards.push(spec.clone());
                    block.port_forwards.push(PortForward {
                        direction: "remote",
                        spec,
                    });
                }
            }
            "dynamicforward" => {
                if block.dynamic_forwards.len() < 128 {
                    let spec = raw_value.trim().to_owned();
                    block.dynamic_forwards.push(spec.clone());
                    block.port_forwards.push(PortForward {
                        direction: "dynamic",
                        spec,
                    });
                }
            }
            "forwardagent" => {
                if block.forward_agent.is_none() {
                    match strip_outer_quotes(raw_value)
                        .to_ascii_lowercase()
                        .as_str()
                    {
                        "yes" | "true" => block.forward_agent = Some(true),
                        "no" | "false" => block.forward_agent = Some(false),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    flush_block(current.take(), &mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_standard_openssh_sha256_fingerprint() {
        // Synthetic OpenSSH ed25519 public key wire blob:
        // 4-byte length (11) + "ssh-ed25519" + 4-byte length (32) + 32 bytes of 0x42
        let mut blob = Vec::new();
        blob.extend_from_slice(&11u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend_from_slice(&[0x42u8; 32]);
        let b64 = STANDARD.encode(&blob);
        let expected_digest = Sha256::digest(&blob);
        let expected = format!("SHA256:{}", STANDARD_NO_PAD.encode(expected_digest));

        assert_eq!(compute_openssh_sha256_fingerprint(&b64), Some(expected));
    }

    #[test]
    fn detects_hashed_known_hosts_entry() {
        assert!(is_openssh_hashed_host(
            "|1|F1E1KeoE/eEWhi10WpGv4OdiO6Y=|3988620917238491234567890AB="
        ));
        assert!(!is_openssh_hashed_host("github.com,140.82.121.4"));
        assert!(!is_openssh_hashed_host("|2|abc|def"));
    }

    #[test]
    fn splits_authorized_keys_quoted_options_with_commas_and_escapes() {
        let opts = r#"command="/usr/bin/rrsync -ro \"/srv/a, b\"",from="10.0.0.0/8,192.168.1.5",no-pty,restrict"#;
        let (list, cmd, from) = parse_key_options_list(opts);
        assert_eq!(list.len(), 4);
        assert_eq!(cmd.as_deref(), Some(r#"/usr/bin/rrsync -ro "/srv/a, b""#));
        assert_eq!(from.as_deref(), Some("10.0.0.0/8,192.168.1.5"));
    }
}
