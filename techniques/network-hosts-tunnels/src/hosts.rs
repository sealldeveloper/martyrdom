//! Parsers for `hosts`, `lmhosts`, and `resolv.conf`.

use std::sync::atomic::AtomicBool;

use crate::{PluginError, check_cancelled};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsMapping {
    pub source_format: &'static str,
    pub ip: String,
    pub hostnames: Vec<String>,
    pub is_loopback_sinkhole: bool,
    pub lmhosts_tags: Vec<String>,
    pub line_number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvDirective {
    pub directive: String,
    pub values: Vec<String>,
    pub line_number: u64,
}

#[derive(Debug, Default)]
pub struct HostsParseResult {
    pub mappings: Vec<HostsMapping>,
    pub warnings: u64,
    pub truncated: bool,
}

#[derive(Debug, Default)]
pub struct ResolvParseResult {
    pub directives: Vec<ResolvDirective>,
    pub warnings: u64,
    pub truncated: bool,
}

fn is_loopback_or_unspecified_ip(ip: &str) -> bool {
    let lower = ip.to_ascii_lowercase();
    lower == "127.0.0.1"
        || lower == "0.0.0.0"
        || lower == "::1"
        || lower == "::"
        || lower == "0:0:0:0:0:0:0:1"
        || lower == "0:0:0:0:0:0:0:0"
        || lower.starts_with("127.")
}

fn is_standard_localhost_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "localhost"
            | "localhost.localdomain"
            | "localhost4"
            | "localhost4.localdomain4"
            | "localhost6"
            | "localhost6.localdomain6"
            | "ip6-localhost"
            | "ip6-loopback"
            | "broadcasthost"
            | "loopback"
    )
}

/// Parse `/etc/hosts`, `drivers/etc/hosts`, or `drivers/etc/lmhosts`.
pub fn parse_hosts_file(
    text: &str,
    is_lmhosts: bool,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<HostsParseResult, PluginError> {
    let mut result = HostsParseResult::default();
    let source_format = if is_lmhosts { "lmhosts" } else { "hosts" };

    for (idx, raw_line) in text.lines().enumerate() {
        check_cancelled(cancelled)?;
        let line_number = (idx as u64) + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let mut lmhosts_tags = Vec::new();
        let active_part = if is_lmhosts {
            // Preserve LMHOSTS special tags (#PRE, #DOM:..., #NOFNR, #MH) while stripping comments.
            if let Some(hash_idx) = trimmed.find('#') {
                let comment = &trimmed[hash_idx..];
                for tok in comment.split_whitespace() {
                    let upper = tok.to_ascii_uppercase();
                    if upper == "#PRE"
                        || upper == "#NOFNR"
                        || upper == "#MH"
                        || upper.starts_with("#DOM:")
                        || upper.starts_with("#SG:")
                    {
                        lmhosts_tags.push(tok.to_owned());
                    }
                }
                trimmed[..hash_idx].trim()
            } else {
                trimmed
            }
        } else {
            trimmed.split('#').next().unwrap_or("").trim()
        };

        if active_part.is_empty() {
            continue;
        }

        let mut parts = active_part.split_whitespace();
        let Some(ip) = parts.next() else {
            continue;
        };
        let hostnames: Vec<String> = parts
            .map(|h| h.trim_matches('"').to_owned())
            .filter(|h| !h.is_empty())
            .collect();
        if hostnames.is_empty() {
            result.warnings += 1;
            continue;
        }

        if result.mappings.len() >= max_records {
            result.truncated = true;
            break;
        }

        let is_loopback_sinkhole = is_loopback_or_unspecified_ip(ip)
            && hostnames.iter().any(|h| !is_standard_localhost_name(h));

        result.mappings.push(HostsMapping {
            source_format,
            ip: ip.to_owned(),
            hostnames,
            is_loopback_sinkhole,
            lmhosts_tags,
            line_number,
        });
    }

    Ok(result)
}

/// Parse `/etc/resolv.conf` (`nameserver`, `search`, `domain`, `options`).
pub fn parse_resolv_conf(
    text: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<ResolvParseResult, PluginError> {
    let mut result = ResolvParseResult::default();

    for (idx, raw_line) in text.lines().enumerate() {
        check_cancelled(cancelled)?;
        let line_number = (idx as u64) + 1;
        let active = raw_line
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .trim();
        if active.is_empty() {
            continue;
        }

        let mut parts = active.split_whitespace();
        let Some(dir) = parts.next() else {
            continue;
        };
        let directive = dir.to_ascii_lowercase();
        if !matches!(
            directive.as_str(),
            "nameserver" | "search" | "domain" | "options" | "sortlist"
        ) {
            result.warnings += 1;
            continue;
        }
        let values: Vec<String> = parts.map(str::to_owned).collect();
        if values.is_empty() {
            result.warnings += 1;
            continue;
        }
        if result.directives.len() >= max_records {
            result.truncated = true;
            break;
        }
        result.directives.push(ResolvDirective {
            directive,
            values,
            line_number,
        });
    }

    Ok(result)
}
