//! Parsers for `/etc/sudoers`, `/etc/sudoers.d/*`, `/etc/hosts.allow`, and `/etc/hosts.deny`.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::PluginError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegePolicyRecord {
    pub policy_source: &'static str,
    pub rule_kind: String,
    pub subject: Option<String>,
    pub raw_rule: String,
    pub flags: Vec<String>,
    pub line_start: u64,
    pub line_end: u64,
}

#[derive(Debug, Default)]
pub struct PrivilegeParseResult {
    pub records: Vec<PrivilegePolicyRecord>,
    pub warnings: u64,
    pub truncated: bool,
}

/// Join backslash-continued logical lines while preserving 1-based `(line_start, line_end)`.
fn logical_lines(text: &str) -> Vec<(u64, u64, String)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut start_line: u64 = 0;
    let mut end_line: u64 = 0;

    for (idx, raw) in text.split('\n').enumerate() {
        let ln = (idx as u64) + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if start_line == 0 {
            start_line = ln;
        }
        end_line = ln;

        if let Some(continued) = line.strip_suffix('\\') {
            current.push_str(continued);
        } else {
            current.push_str(line);
            out.push((start_line, end_line, std::mem::take(&mut current)));
            start_line = 0;
        }
    }
    if !current.is_empty() && start_line != 0 {
        out.push((start_line, end_line, current));
    }
    out
}

/// Parse `/etc/sudoers` or `/etc/sudoers.d/*` policy rules.
pub fn parse_sudoers(
    text: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<PrivilegeParseResult, PluginError> {
    let mut result = PrivilegeParseResult::default();

    for (idx, (line_start, line_end, raw)) in logical_lines(text).into_iter().enumerate() {
        if idx % 1024 == 0 && cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Handle `#include` / `#includedir` / `@include` / `@includedir` directives.
        if trimmed.starts_with("#includedir ")
            || trimmed.starts_with("#include ")
            || trimmed.starts_with("@includedir ")
            || trimmed.starts_with("@include ")
        {
            if result.records.len() >= max_records {
                result.truncated = true;
                break;
            }
            let target = trimmed
                .split_once(char::is_whitespace)
                .map(|(_, r)| r.trim().to_owned());
            result.records.push(PrivilegePolicyRecord {
                policy_source: "sudoers",
                rule_kind: "include".into(),
                subject: target,
                raw_rule: trimmed.to_owned(),
                flags: Vec::new(),
                line_start,
                line_end,
            });
            continue;
        }

        if trimmed.starts_with('#') {
            continue;
        }

        // Strip trailing inline comments outside quotes.
        let clean = strip_sudoers_comment(trimmed).trim();
        if clean.is_empty() {
            continue;
        }

        if result.records.len() >= max_records {
            result.truncated = true;
            break;
        }

        let mut flags = Vec::new();
        let upper = clean.to_ascii_uppercase();

        if clean.starts_with("Defaults")
            && clean
                .as_bytes()
                .get(8)
                .is_none_or(|b| b.is_ascii_whitespace() || matches!(*b, b':' | b'@' | b'>' | b'!'))
        {
            flags.push("defaults_override".into());
            if upper.contains("!AUTHENTICATE") {
                flags.push("no_authenticate".into());
            }
            if upper.contains("!REQUIRETTY") {
                flags.push("no_requiretty".into());
            }
            if upper.contains("ENV_KEEP") || upper.contains("!ENV_RESET") {
                flags.push("env_preservation".into());
            }
            let subject = clean.split_whitespace().next().map(str::to_owned);
            result.records.push(PrivilegePolicyRecord {
                policy_source: "sudoers",
                rule_kind: "defaults".into(),
                subject,
                raw_rule: clean.to_owned(),
                flags,
                line_start,
                line_end,
            });
            continue;
        }

        if clean.starts_with("User_Alias ")
            || clean.starts_with("Runas_Alias ")
            || clean.starts_with("Host_Alias ")
            || clean.starts_with("Cmnd_Alias ")
        {
            let mut parts = clean.split_whitespace();
            let alias_kind = parts.next().unwrap_or("alias").to_ascii_lowercase();
            let alias_name = parts
                .next()
                .map(|s| s.trim_end_matches('=').to_owned());
            result.records.push(PrivilegePolicyRecord {
                policy_source: "sudoers",
                rule_kind: alias_kind,
                subject: alias_name,
                raw_rule: clean.to_owned(),
                flags,
                line_start,
                line_end,
            });
            continue;
        }

        // Standard user/group privilege rule: `principal host=(runas) [tags] commands`
        let subject = clean.split_whitespace().next().map(str::to_owned);
        if upper.contains("NOPASSWD:") {
            flags.push("nopasswd".into());
        }
        if upper.contains("SETENV:") {
            flags.push("setenv".into());
        }
        // Detect wildcard full root privileges such as `ALL=(ALL) ALL`, `ALL=(ALL:ALL) ALL`, `ALL=(ALL) NOPASSWD: ALL`.
        if is_all_privilege_rule(&upper) {
            flags.push("unrestricted_all".into());
        }

        result.records.push(PrivilegePolicyRecord {
            policy_source: "sudoers",
            rule_kind: "privilege_spec".into(),
            subject,
            raw_rule: clean.to_owned(),
            flags,
            line_start,
            line_end,
        });
    }

    Ok(result)
}

fn is_all_privilege_rule(upper: &str) -> bool {
    let compact: String = upper.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.contains("ALL=(ALL)ALL")
        || compact.contains("ALL=(ALL:ALL)ALL")
        || compact.contains("ALL=(ALL)NOPASSWD:ALL")
        || compact.contains("ALL=(ALL:ALL)NOPASSWD:ALL")
        || compact.contains("ALL=(ALL)SETENV:ALL")
        || compact.contains("ALL=(ALL:ALL)SETENV:ALL")
        || compact.contains("ALL=(ROOT)ALL")
        || compact.contains("ALL=(ROOT)NOPASSWD:ALL")
    {
        return true;
    }
    // Also handle multi-tag variants like `ALL=(ALL) NOPASSWD: SETENV: ALL`
    if (compact.contains("ALL=(ALL)") || compact.contains("ALL=(ALL:ALL)"))
        && upper
            .split_whitespace()
            .last()
            .is_some_and(|tok| tok == "ALL")
    {
        return true;
    }
    false
}

fn strip_sudoers_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

/// Parse `/etc/hosts.allow` or `/etc/hosts.deny` TCP wrapper rules.
pub fn parse_tcp_wrappers(
    text: &str,
    is_allow: bool,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<PrivilegeParseResult, PluginError> {
    let policy_source = if is_allow { "hosts.allow" } else { "hosts.deny" };
    let rule_kind = if is_allow {
        "tcp_wrapper_allow"
    } else {
        "tcp_wrapper_deny"
    };
    let mut result = PrivilegeParseResult::default();

    for (idx, (line_start, line_end, raw)) in logical_lines(text).into_iter().enumerate() {
        if idx % 1024 == 0 && cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((daemons, rest)) = trimmed.split_once(':') else {
            result.warnings += 1;
            continue;
        };
        let daemons = daemons.trim();
        let rest = rest.trim();
        if daemons.is_empty() || rest.is_empty() {
            result.warnings += 1;
            continue;
        }

        if result.records.len() >= max_records {
            result.truncated = true;
            break;
        }

        let mut flags = Vec::new();
        let lower = rest.to_ascii_lowercase();
        let clients_only = rest.split(':').next().unwrap_or("").trim();
        if daemons.eq_ignore_ascii_case("ALL") && clients_only.eq_ignore_ascii_case("ALL") {
            flags.push(if is_allow {
                "wildcard_allow_all".into()
            } else {
                "wildcard_deny_all".into()
            });
        }
        if lower.contains("spawn") || lower.contains("twist") || rest.contains(':') {
            // A third colon-delimited field in hosts.allow/hosts.deny can execute arbitrary shell commands.
            if rest.contains(':') {
                flags.push("tcp_wrapper_command_or_option".into());
            }
        }

        result.records.push(PrivilegePolicyRecord {
            policy_source,
            rule_kind: rule_kind.into(),
            subject: Some(daemons.to_owned()),
            raw_rule: trimmed.to_owned(),
            flags,
            line_start,
            line_end,
        });
    }

    Ok(result)
}
