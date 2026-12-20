//! Windows `.url` Internet Shortcut parser with NTLM/SMB/WebDAV trap detection.

use crate::{PluginError, text::iter_lines_numbered};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternetShortcut {
    pub url: Option<String>,
    pub icon_file: Option<String>,
    pub icon_index: Option<i64>,
    pub working_directory: Option<String>,
    pub hot_key: Option<String>,
    pub modified: Option<String>,
    pub base_url: Option<String>,
    pub suspicious_ntlm_trap: bool,
    pub ntlm_trap_reasons: Vec<String>,
    pub total_lines: u64,
}

fn check_ntlm_trap_target(field_name: &str, value: &str, reasons: &mut Vec<String>) {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return;
    }
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        if lower.contains("@ssl") || lower.contains("davwwwroot") || lower.contains("@80") || lower.contains("@443") {
            reasons.push(format!("{field_name} points to WebDAV UNC path"));
        } else {
            reasons.push(format!("{field_name} points to SMB UNC path"));
        }
        return;
    }
    if lower.starts_with("file://") {
        reasons.push(format!("{field_name} uses file:// URI scheme"));
        return;
    }
    if lower.starts_with("smb://") || lower.starts_with("webdav://") || lower.starts_with("dav://") {
        reasons.push(format!("{field_name} uses SMB/WebDAV URI scheme"));
    }
}

/// Parse a Windows `.url` `[InternetShortcut]` file.
pub fn parse_internet_shortcut(text: &str) -> Result<InternetShortcut, PluginError> {
    let mut current_section = String::new();
    let mut saw_internet_shortcut = false;
    let mut url = None;
    let mut icon_file = None;
    let mut icon_index = None;
    let mut working_directory = None;
    let mut hot_key = None;
    let mut modified = None;
    let mut base_url = None;
    let mut total_lines = 0u64;

    for (line_no, raw_line) in iter_lines_numbered(text) {
        total_lines = line_no;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            current_section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            if current_section == "internetshortcut" {
                saw_internet_shortcut = true;
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();

        if current_section == "default" && key == "baseurl" {
            if !val.is_empty() {
                base_url = Some(val.to_owned());
            }
            continue;
        }

        if current_section.is_empty() || current_section == "internetshortcut" {
            match key.as_str() {
                "url" if !val.is_empty() => url = Some(val.to_owned()),
                "iconfile" if !val.is_empty() => icon_file = Some(val.to_owned()),
                "iconindex" => icon_index = val.parse::<i64>().ok(),
                "workingdirectory" if !val.is_empty() => working_directory = Some(val.to_owned()),
                "hotkey" if !val.is_empty() => hot_key = Some(val.to_owned()),
                "modified" if !val.is_empty() => modified = Some(val.to_owned()),
                _ => {}
            }
        }
    }

    if !saw_internet_shortcut && url.is_none() {
        return Err(PluginError::Malformed(
            "file is not a valid Windows Internet Shortcut (.url)",
        ));
    }

    let mut ntlm_trap_reasons = Vec::new();
    if let Some(ref u) = url {
        check_ntlm_trap_target("URL", u, &mut ntlm_trap_reasons);
    }
    if let Some(ref icon) = icon_file {
        check_ntlm_trap_target("IconFile", icon, &mut ntlm_trap_reasons);
    }
    if let Some(ref wd) = working_directory {
        check_ntlm_trap_target("WorkingDirectory", wd, &mut ntlm_trap_reasons);
    }

    let suspicious_ntlm_trap = !ntlm_trap_reasons.is_empty();

    Ok(InternetShortcut {
        url,
        icon_file,
        icon_index,
        working_directory,
        hot_key,
        modified,
        base_url,
        suspicious_ntlm_trap,
        ntlm_trap_reasons,
        total_lines,
    })
}
