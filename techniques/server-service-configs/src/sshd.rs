//! Parser for OpenSSH `sshd_config` and `sshd_config.d/*.conf`.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::PluginError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshdDirectiveRecord {
    pub directive: String,
    pub value: String,
    pub match_context: Option<String>,
    pub security_flags: Vec<String>,
    pub line_number: u64,
}

#[derive(Debug, Default)]
pub struct SshdParseResult {
    pub records: Vec<SshdDirectiveRecord>,
    pub warnings: u64,
    pub truncated: bool,
}

const TRACKED_DIRECTIVES: &[&str] = &[
    "port",
    "listenaddress",
    "permitrootlogin",
    "passwordauthentication",
    "pubkeyauthentication",
    "permitemptypasswords",
    "authorizedkeysfile",
    "authorizedkeyscommand",
    "authorizedkeyscommanduser",
    "allowusers",
    "allowgroups",
    "denyusers",
    "denygroups",
    "subsystem",
    "forcecommand",
    "allowtcpforwarding",
    "gatewayports",
    "permittunnel",
    "x11forwarding",
    "usepam",
    "include",
    "match",
];

fn split_directive(line: &str) -> Option<(&str, &str)> {
    // OpenSSH accepts whitespace or `=` between keyword and argument(s).
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let sep_idx = trimmed.find(|c: char| c.is_ascii_whitespace() || c == '=')?;
    let key = trimmed[..sep_idx].trim();
    let mut rest = trimmed[sep_idx..].trim_start();
    if let Some(after_eq) = rest.strip_prefix('=') {
        rest = after_eq.trim_start();
    }
    if key.is_empty() || rest.is_empty() {
        return None;
    }
    Some((key, rest.trim()))
}

fn evaluate_security_flags(directive_lower: &str, value: &str) -> Vec<String> {
    let mut flags = Vec::new();
    let val_lower = value.to_ascii_lowercase();
    let first_tok = val_lower.split_whitespace().next().unwrap_or("");

    match directive_lower {
        "permitrootlogin" => {
            if first_tok == "yes" {
                flags.push("permit_root_login_yes".into());
            } else if matches!(first_tok, "without-password" | "prohibit-password") {
                flags.push("permit_root_login_key_only".into());
            }
        }
        "permitemptypasswords" => {
            if first_tok == "yes" {
                flags.push("permit_empty_passwords_yes".into());
            }
        }
        "passwordauthentication" => {
            if first_tok == "yes" {
                flags.push("password_authentication_enabled".into());
            }
        }
        "authorizedkeysfile" => {
            let defaults = [
                ".ssh/authorized_keys",
                ".ssh/authorized_keys2",
                "none",
            ];
            let has_custom = value.split_whitespace().any(|tok| {
                let clean = tok.trim_matches('"');
                !defaults.iter().any(|d| clean.eq_ignore_ascii_case(d))
            });
            if has_custom {
                flags.push("custom_authorized_keys_file".into());
            }
        }
        "authorizedkeyscommand" => {
            if first_tok != "none" {
                flags.push("authorized_keys_command_configured".into());
            }
        }
        "forcecommand" => {
            if first_tok != "none" {
                flags.push("force_command_configured".into());
            }
        }
        "gatewayports" => {
            if matches!(first_tok, "yes" | "clientspecified") {
                flags.push("gateway_ports_enabled".into());
            }
        }
        "permittunnel" => {
            if first_tok != "no" {
                flags.push("permit_tunnel_enabled".into());
            }
        }
        _ => {}
    }

    flags
}

/// Parse an OpenSSH `sshd_config` or `sshd_config.d/*.conf` file.
pub fn parse_sshd_config(
    text: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<SshdParseResult, PluginError> {
    let mut result = SshdParseResult::default();
    let mut active_match: Option<String> = None;

    for (idx, raw_line) in text.split('\n').enumerate() {
        if idx % 1024 == 0 && cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let line_number = (idx as u64) + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, val)) = split_directive(line) else {
            continue;
        };
        let key_lower = key.to_ascii_lowercase();
        if !TRACKED_DIRECTIVES.contains(&key_lower.as_str()) {
            continue;
        }

        if key_lower == "match" {
            active_match = if val.eq_ignore_ascii_case("all") {
                None
            } else {
                Some(val.to_owned())
            };
        }

        if result.records.len() >= max_records {
            result.truncated = true;
            break;
        }

        let security_flags = evaluate_security_flags(&key_lower, val);
        result.records.push(SshdDirectiveRecord {
            directive: key.to_owned(),
            value: val.to_owned(),
            match_context: if key_lower == "match" {
                None
            } else {
                active_match.clone()
            },
            security_flags,
            line_number,
        });
    }

    Ok(result)
}
