//! Windows Startup folder persistence script analyzer.

use crate::text::{iter_lines_numbered, truncate_utf8};

pub const MAX_PREVIEW_BYTES: usize = 8 * 1024;
const MAX_COMMANDS: usize = 128;
const MAX_COMMAND_LINE_BYTES: usize = 512;
const MAX_EXTRACTED_ITEMS: usize = 128;

pub const STARTUP_EXTENSIONS: &[&str] = &["bat", "cmd", "vbs", "ps1", "hta", "js", "jse", "wsf"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupScriptAnalysis {
    pub script_type: String,
    pub startup_scope: &'static str,
    pub line_count: u64,
    pub preview: String,
    pub preview_truncated: bool,
    pub commands: Vec<String>,
    pub commands_truncated: bool,
    pub urls: Vec<String>,
    pub unc_paths: Vec<String>,
    pub suspicious_indicators: Vec<&'static str>,
}

pub fn classify_startup_scope(source_path: &str) -> &'static str {
    let lower = source_path.replace('\\', "/").to_ascii_lowercase();
    if lower.contains("/programdata/") || lower.contains("/all users/") {
        "all_users"
    } else if lower.contains("/users/") {
        "user"
    } else {
        "unknown"
    }
}

fn is_comment_line(script_type: &str, trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    match script_type {
        "bat" | "cmd" => {
            lower.starts_with("rem ") || lower == "rem" || trimmed.starts_with("::")
        }
        "vbs" => trimmed.starts_with('\'') || lower.starts_with("rem "),
        "ps1" => trimmed.starts_with('#'),
        "js" | "jse" => trimmed.starts_with("//"),
        "hta" | "wsf" => trimmed.starts_with("<!--"),
        _ => false,
    }
}

fn push_unique_bounded(vec: &mut Vec<String>, item: String) {
    if !item.is_empty() && vec.len() < MAX_EXTRACTED_ITEMS && !vec.contains(&item) {
        vec.push(item);
    }
}

fn extract_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let lower = text.to_ascii_lowercase();
    let schemes = ["https://", "http://", "ftp://", "file://", "smb://"];

    let mut pos = 0usize;
    while pos < lower.len() {
        let mut next_hit: Option<usize> = None;
        for scheme in schemes {
            if let Some(rel) = lower[pos..].find(scheme) {
                let abs = pos + rel;
                next_hit = Some(next_hit.map_or(abs, |cur| cur.min(abs)));
            }
        }
        let Some(start) = next_hit else {
            break;
        };
        let rest = &text[start..];
        let end_rel = rest
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}' | ';' | '`')
            })
            .unwrap_or(rest.len());
        let candidate = rest[..end_rel].trim_end_matches([',', '.']);
        if candidate.len() > 8 {
            push_unique_bounded(&mut urls, candidate.to_owned());
        }
        pos = start + end_rel.max(1);
    }
    urls
}

fn extract_unc_paths(text: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'\\' && bytes[i + 1] == b'\\' {
            let preceded_by_backslash = i > 0 && bytes[i - 1] == b'\\';
            let next_ok = bytes[i + 2].is_ascii_alphanumeric() || bytes[i + 2] == b'[';
            if !preceded_by_backslash && next_ok {
                let rest = &text[i..];
                let end_rel = rest
                    .find(|c: char| {
                        c.is_whitespace()
                            || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}' | ';' | '|' | '&')
                    })
                    .unwrap_or(rest.len());
                let candidate = rest[..end_rel].trim_end_matches([',', '.']);
                // Must have \\host\share structure
                if let Some(after_prefix) = candidate.strip_prefix(r"\\")
                    && let Some((host, share)) = after_prefix.split_once('\\')
                    && !host.is_empty()
                    && !share.is_empty()
                {
                    push_unique_bounded(&mut paths, candidate.to_owned());
                }
                i += end_rel.max(2);
                continue;
            }
        }
        i += 1;
    }
    paths
}

fn detect_suspicious_indicators(text: &str) -> Vec<&'static str> {
    let lower = text.to_ascii_lowercase();
    let mut indicators = Vec::new();

    let has_token = |needle: &str| lower.contains(needle);
    let has_flag = |flag: &str| {
        for (idx, _) in lower.match_indices(flag) {
            let before_ok = idx == 0
                || lower.as_bytes()[idx - 1].is_ascii_whitespace()
                || matches!(lower.as_bytes()[idx - 1], b'"' | b'\'' | b'(' | b'/');
            let after_idx = idx + flag.len();
            let after_ok = after_idx == lower.len()
                || lower.as_bytes()[after_idx].is_ascii_whitespace()
                || matches!(lower.as_bytes()[after_idx], b'"' | b'\'' | b':' | b'=');
            if before_ok && after_ok {
                return true;
            }
        }
        false
    };

    if has_flag("-enc") || has_flag("-encodedcommand") || has_flag("-ec") {
        indicators.push("encoded_command");
    }
    if has_token("powershell") || has_token("pwsh") {
        indicators.push("powershell");
    }
    if has_token("cmd.exe") || has_token("cmd /c") || has_token("cmd /k") {
        indicators.push("cmd_exe");
    }
    if has_token("mshta") {
        indicators.push("mshta");
    }
    if has_token("wscript") || has_token("cscript") {
        indicators.push("wscript");
    }
    if has_token("regsvr32") {
        indicators.push("regsvr32");
    }
    if has_token("certutil") {
        indicators.push("certutil");
    }
    if has_token("bitsadmin") {
        indicators.push("bitsadmin");
    }
    if has_token("invoke-webrequest")
        || has_flag("iwr")
        || has_flag("curl")
        || has_flag("wget")
        || has_token("downloadstring")
        || has_token("downloadfile")
        || has_token("xmlhttp")
        || has_token("winhttprequest")
    {
        indicators.push("web_download");
    }
    if has_token("-windowstyle hidden")
        || has_token("-w hidden")
        || has_token("vbhide")
    {
        indicators.push("hidden_window");
    }
    if has_token("-executionpolicy bypass") || has_token("-ep bypass") {
        indicators.push("execution_policy_bypass");
    }

    indicators
}

/// Analyze a Startup folder script (`bat`, `cmd`, `vbs`, `ps1`, `hta`, `js`, `jse`, `wsf`).
pub fn analyze_startup_script(
    source_path: &str,
    script_type: &str,
    text: &str,
) -> StartupScriptAnalysis {
    let mut line_count = 0u64;
    let mut commands = Vec::new();
    let mut commands_truncated = false;

    for (line_no, raw_line) in iter_lines_numbered(text) {
        line_count = line_no;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || is_comment_line(script_type, trimmed) {
            continue;
        }
        if commands.len() < MAX_COMMANDS {
            let (bounded, _) = truncate_utf8(trimmed, MAX_COMMAND_LINE_BYTES);
            commands.push(bounded);
        } else {
            commands_truncated = true;
        }
    }

    let (preview, preview_truncated) = truncate_utf8(text, MAX_PREVIEW_BYTES);
    let urls = extract_urls(text);
    let unc_paths = extract_unc_paths(text);
    let suspicious_indicators = detect_suspicious_indicators(text);

    StartupScriptAnalysis {
        script_type: script_type.to_owned(),
        startup_scope: classify_startup_scope(source_path),
        line_count,
        preview,
        preview_truncated,
        commands,
        commands_truncated,
        urls,
        unc_paths,
        suspicious_indicators,
    }
}
