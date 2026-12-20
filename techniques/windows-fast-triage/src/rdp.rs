//! Windows `.rdp` Remote Desktop Connection profile parser.

use std::collections::BTreeMap;

use crate::{PluginError, text::iter_lines_numbered};

const MAX_RDP_SETTINGS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdpProfile {
    pub full_address: Option<String>,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub gateway_hostname: Option<String>,
    pub drive_store_redirect: Option<String>,
    pub redirect_clipboard: Option<bool>,
    pub redirect_smartcards: Option<bool>,
    pub alternate_shell: Option<String>,
    pub authentication_level: Option<i64>,
    pub screen_mode_id: Option<i64>,
    pub has_signature: bool,
    pub settings: BTreeMap<String, String>,
    pub settings_count: usize,
    pub settings_truncated: bool,
    pub total_lines: u64,
    pub warnings: u64,
}

fn split_host_port(full_address: &str) -> (Option<String>, Option<u16>) {
    let trimmed = full_address.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    // IPv6 bracketed form: [2001:db8::1]:3390
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok());
            return (Some(host.to_owned()), port);
        }
        return (Some(trimmed.to_owned()), None);
    }
    // Only split host:port if there is a single colon (so unbracketed IPv6 stays intact).
    if trimmed.matches(':').count() == 1
        && let Some((host, port_str)) = trimmed.split_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (Some(host.to_owned()), Some(port));
    }
    (Some(trimmed.to_owned()), None)
}

fn parse_bool_int(val: &str) -> Option<bool> {
    match val.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// Parse decoded `.rdp` text (`key:type:value` lines).
pub fn parse_rdp_profile(text: &str) -> Result<RdpProfile, PluginError> {
    let mut full_address = None;
    let mut username = None;
    let mut domain = None;
    let mut gateway_hostname = None;
    let mut drive_store_redirect = None;
    let mut redirect_clipboard = None;
    let mut redirect_smartcards = None;
    let mut alternate_shell = None;
    let mut authentication_level = None;
    let mut screen_mode_id = None;
    let mut has_signature = false;
    let mut settings = BTreeMap::new();
    let mut settings_count = 0usize;
    let mut settings_truncated = false;
    let mut total_lines = 0u64;
    let mut warnings = 0u64;

    for (line_no, raw_line) in iter_lines_numbered(text) {
        total_lines = line_no;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key_raw, rest)) = line.split_once(':') else {
            warnings += 1;
            continue;
        };
        let Some((type_raw, value_raw)) = rest.split_once(':') else {
            warnings += 1;
            continue;
        };

        let key = key_raw.trim();
        let value_type = type_raw.trim();
        if key.is_empty() || value_type.len() != 1 || !value_type.bytes().all(|b| b.is_ascii_alphabetic()) {
            warnings += 1;
            continue;
        }

        let key_lower = key.to_ascii_lowercase();
        let value = value_raw.to_owned();
        settings_count += 1;

        match key_lower.as_str() {
            "full address" => full_address = Some(value.clone()),
            "username" => username = Some(value.clone()),
            "domain" => domain = Some(value.clone()),
            "gatewayhostname" => gateway_hostname = Some(value.clone()),
            "drivestoredirect" => drive_store_redirect = Some(value.clone()),
            "redirectclipboard" => redirect_clipboard = parse_bool_int(&value),
            "redirectsmartcards" => redirect_smartcards = parse_bool_int(&value),
            "alternate shell" => alternate_shell = Some(value.clone()),
            "authentication level" => authentication_level = value.trim().parse::<i64>().ok(),
            "screen mode id" => screen_mode_id = value.trim().parse::<i64>().ok(),
            "signature" => {
                has_signature = true;
                continue;
            }
            _ => {}
        }

        if settings.len() < MAX_RDP_SETTINGS {
            settings.insert(key_lower, value);
        } else {
            settings_truncated = true;
        }
    }

    if settings_count == 0 {
        return Err(PluginError::Malformed(
            "RDP file contains no valid key:type:value settings",
        ));
    }

    let (target_host, target_port) = full_address
        .as_deref()
        .map(split_host_port)
        .unwrap_or((None, None));

    Ok(RdpProfile {
        full_address,
        target_host,
        target_port,
        username,
        domain,
        gateway_hostname,
        drive_store_redirect,
        redirect_clipboard,
        redirect_smartcards,
        alternate_shell,
        authentication_level,
        screen_mode_id,
        has_signature,
        settings,
        settings_count,
        settings_truncated,
        total_lines,
        warnings,
    })
}
