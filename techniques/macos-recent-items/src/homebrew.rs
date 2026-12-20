//! Parser for macOS Homebrew build and install logs under `Library/Logs/Homebrew/`.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::{PluginError, path_basename, time::parse_text_timestamp};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomebrewEventRecord {
    pub formula: String,
    pub log_stage: String,
    pub timestamp: Option<String>,
    pub raw_timestamp: Option<String>,
    pub command_line: Option<String>,
    pub result: String,
    pub result_detail: Option<String>,
    pub homebrew_version: Option<String>,
    pub line_count: u64,
}

/// Extract the Homebrew formula/package name from `/Library/Logs/Homebrew/<formula>/<log>`.
pub fn extract_homebrew_formula(source_path: &str) -> String {
    let normalized = source_path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    for (idx, part) in parts.iter().enumerate() {
        if part.eq_ignore_ascii_case("Homebrew") {
            if let Some(next) = parts.get(idx + 1) {
                // If there is a subsequent filename segment, `next` is the formula directory.
                if parts.get(idx + 2).is_some() {
                    return (*next).to_owned();
                }
                // Otherwise strip common extension from the file itself.
                let stem = next.split('.').next().unwrap_or(next);
                if !stem.is_empty() {
                    return stem.to_owned();
                }
            }
        }
    }
    let base = path_basename(source_path);
    base.split('.').next().unwrap_or("unknown").to_owned()
}

/// Parse a Homebrew log file into a structured `HomebrewEventRecord`.
pub fn parse_homebrew_log(
    text: &str,
    source_path: &str,
    cancelled: &AtomicBool,
) -> Result<HomebrewEventRecord, PluginError> {
    let formula = extract_homebrew_formula(source_path);
    let log_stage = path_basename(source_path).to_owned();

    let mut timestamp: Option<String> = None;
    let mut raw_timestamp: Option<String> = None;
    let mut command_line: Option<String> = None;
    let mut homebrew_version: Option<String> = None;
    let mut error_line: Option<String> = None;
    let mut last_non_empty: Option<String> = None;
    let mut line_count: u64 = 0;

    // Homebrew logs typically start with:
    // Line 1: `2024-05-12 14:23:05 +0000`
    // Line 2: (blank)
    // Line 3: `./configure --prefix=/opt/homebrew/Cellar/wget/1.24.5`
    // Followed by stdout/stderr and optionally trailing `HOMEBREW_VERSION: ...` or errors.
    let mut saw_timestamp_line = false;

    for (idx, raw_line) in text.split('\n').enumerate() {
        if idx % 1024 == 0 && cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        line_count += 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if timestamp.is_none() && line_count <= 10 {
            if let Some(ts) = parse_text_timestamp(line) {
                timestamp = Some(ts);
                raw_timestamp = Some(line.to_owned());
                saw_timestamp_line = true;
                continue;
            }
        }

        if command_line.is_none() && (saw_timestamp_line || line_count <= 5) {
            // Skip metadata headers like `HOMEBREW_VERSION:` before picking command line.
            if !line.starts_with("HOMEBREW_") && !line.starts_with("ORIGIN:") {
                command_line = Some(truncate_str(line, 1024));
            }
        }

        if let Some(ver) = line.strip_prefix("HOMEBREW_VERSION:") {
            let v = ver.trim();
            if !v.is_empty() {
                homebrew_version = Some(v.to_owned());
            }
        }

        let lower = line.to_ascii_lowercase();
        if error_line.is_none()
            && (lower.starts_with("error:")
                || lower.contains("fatal error:")
                || lower.contains("command failed")
                || lower.contains("exited with")
                || lower.contains("make: ***"))
        {
            error_line = Some(truncate_str(line, 512));
        }

        last_non_empty = Some(truncate_str(line, 512));
    }

    if line_count == 0 || (timestamp.is_none() && command_line.is_none() && last_non_empty.is_none())
    {
        return Err(PluginError::Malformed("empty Homebrew log file"));
    }

    let (result, result_detail) = if let Some(err) = error_line {
        ("error".to_owned(), Some(err))
    } else {
        ("completed".to_owned(), last_non_empty)
    };

    Ok(HomebrewEventRecord {
        formula,
        log_stage,
        timestamp,
        raw_timestamp,
        command_line,
        result,
        result_detail,
        homebrew_version,
        line_count,
    })
}

fn truncate_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}
