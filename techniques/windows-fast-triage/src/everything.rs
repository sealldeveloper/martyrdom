//! Voidtools Everything `Search History.csv`, `Run History.csv`, and `Everything.ini` parsers.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::{PluginError, text::iter_lines_numbered, time::parse_filetime_decimal};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EverythingHistoryRecord {
    pub query_or_filename: String,
    pub count: u64,
    pub raw_filetime: String,
    pub timestamp: Option<String>,
    pub line_number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EverythingHistoryParse {
    pub records: Vec<EverythingHistoryRecord>,
    pub warnings: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EverythingConfig {
    pub exclude_folders: Option<String>,
    pub exclude_files: Option<String>,
    pub exclude_hidden_files_and_folders: Option<bool>,
    pub exclude_system_files_and_folders: Option<bool>,
    pub exclude_list_enabled: Option<bool>,
    pub etp_server_enabled: bool,
    pub etp_server_port: Option<u16>,
    pub etp_server_username: Option<String>,
    pub etp_server_bindings: Option<String>,
    pub etp_server_allow_file_download: Option<bool>,
    pub http_server_enabled: bool,
    pub http_server_port: Option<u16>,
    pub http_server_username: Option<String>,
    pub http_server_bindings: Option<String>,
    pub http_server_allow_file_download: Option<bool>,
    pub search_history_enabled: Option<bool>,
    pub run_history_enabled: Option<bool>,
    pub db_location: Option<String>,
    pub total_keys: usize,
    pub total_lines: u64,
}

/// Parse a single RFC 4180 CSV line into fields (supports double-quoted fields and `""` escapes).
pub fn parse_csv_line(line: &str) -> Result<Vec<String>, PluginError> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    let mut field_started = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(ch);
            }
        } else {
            match ch {
                ',' => {
                    fields.push(std::mem::take(&mut cur));
                    field_started = false;
                }
                '"' if !field_started => {
                    in_quotes = true;
                    field_started = true;
                }
                _ => {
                    cur.push(ch);
                    field_started = true;
                }
            }
        }
    }

    if in_quotes {
        return Err(PluginError::Malformed("unterminated quoted CSV field"));
    }
    fields.push(cur);
    Ok(fields)
}

/// Parse Voidtools Everything `Search History.csv` or `Run History.csv`.
pub fn parse_everything_history_csv(
    text: &str,
    expected_is_run_history: bool,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<EverythingHistoryParse, PluginError> {
    let mut records = Vec::new();
    let mut warnings = 0u64;
    let mut truncated = false;
    let mut saw_header = false;

    for (line_no, raw_line) in iter_lines_numbered(text) {
        if line_no % 512 == 0 && cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        if raw_line.trim().is_empty() {
            continue;
        }
        let Ok(fields) = parse_csv_line(raw_line) else {
            warnings += 1;
            continue;
        };

        if !saw_header {
            saw_header = true;
            if fields.len() >= 3 {
                let h0 = fields[0].trim().to_ascii_lowercase();
                let h1 = fields[1].trim().to_ascii_lowercase();
                let h2 = fields[2].trim().to_ascii_lowercase();
                let matches_search =
                    h0 == "search" && h1.contains("count") && h2.contains("date");
                let matches_run =
                    h0 == "filename" && h1.contains("count") && h2.contains("date");
                if matches_search || matches_run {
                    let _ = expected_is_run_history;
                    continue;
                }
            }
            // If first row isn't a recognized header, reject unless it has 3 valid fields with numeric count+filetime.
            if fields.len() < 3 || fields[1].trim().parse::<u64>().is_err() {
                return Err(PluginError::Malformed(
                    "invalid Everything history CSV header",
                ));
            }
        }

        if fields.len() < 3 {
            warnings += 1;
            continue;
        }

        let query_or_filename = fields[0].clone();
        let Ok(count) = fields[1].trim().parse::<u64>() else {
            warnings += 1;
            continue;
        };
        let raw_filetime = fields[2].trim().to_owned();
        let timestamp = parse_filetime_decimal(&raw_filetime);

        if records.len() >= max_records {
            truncated = true;
            break;
        }

        records.push(EverythingHistoryRecord {
            query_or_filename,
            count,
            raw_filetime,
            timestamp,
            line_number: line_no,
        });
    }

    if !saw_header {
        return Err(PluginError::Malformed("empty Everything history CSV"));
    }

    Ok(EverythingHistoryParse {
        records,
        warnings,
        truncated,
    })
}

fn parse_ini_bool(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

fn opt_nonempty(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Parse Voidtools `Everything.ini`.
pub fn parse_everything_ini(text: &str) -> Result<EverythingConfig, PluginError> {
    let mut in_everything_section = false;
    let mut saw_any_section = false;
    let mut total_keys = 0usize;
    let mut total_lines = 0u64;

    let mut cfg = EverythingConfig {
        exclude_folders: None,
        exclude_files: None,
        exclude_hidden_files_and_folders: None,
        exclude_system_files_and_folders: None,
        exclude_list_enabled: None,
        etp_server_enabled: false,
        etp_server_port: None,
        etp_server_username: None,
        etp_server_bindings: None,
        etp_server_allow_file_download: None,
        http_server_enabled: false,
        http_server_port: None,
        http_server_username: None,
        http_server_bindings: None,
        http_server_allow_file_download: None,
        search_history_enabled: None,
        run_history_enabled: None,
        db_location: None,
        total_keys: 0,
        total_lines: 0,
    };

    for (line_no, raw_line) in iter_lines_numbered(text) {
        total_lines = line_no;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            saw_any_section = true;
            let section = line[1..line.len() - 1].trim();
            in_everything_section = section.eq_ignore_ascii_case("Everything");
            continue;
        }
        if saw_any_section && !in_everything_section {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if key.is_empty() {
            continue;
        }
        total_keys += 1;

        match key.as_str() {
            "exclude_folders" => cfg.exclude_folders = opt_nonempty(val),
            "exclude_files" => cfg.exclude_files = opt_nonempty(val),
            "exclude_hidden_files_and_folders" => {
                cfg.exclude_hidden_files_and_folders = parse_ini_bool(val)
            }
            "exclude_system_files_and_folders" => {
                cfg.exclude_system_files_and_folders = parse_ini_bool(val)
            }
            "exclude_list_enabled" => cfg.exclude_list_enabled = parse_ini_bool(val),
            "etp_server_enabled" => {
                cfg.etp_server_enabled = parse_ini_bool(val).unwrap_or(false)
            }
            "etp_server_port" => cfg.etp_server_port = val.parse::<u16>().ok(),
            "etp_server_username" => cfg.etp_server_username = opt_nonempty(val),
            "etp_server_bindings" => cfg.etp_server_bindings = opt_nonempty(val),
            "etp_server_allow_file_download" => {
                cfg.etp_server_allow_file_download = parse_ini_bool(val)
            }
            "http_server_enabled" => {
                cfg.http_server_enabled = parse_ini_bool(val).unwrap_or(false)
            }
            "http_server_port" => cfg.http_server_port = val.parse::<u16>().ok(),
            "http_server_username" => cfg.http_server_username = opt_nonempty(val),
            "http_server_bindings" => cfg.http_server_bindings = opt_nonempty(val),
            "http_server_allow_file_download" => {
                cfg.http_server_allow_file_download = parse_ini_bool(val)
            }
            "search_history_enabled" => cfg.search_history_enabled = parse_ini_bool(val),
            "run_history_enabled" => cfg.run_history_enabled = parse_ini_bool(val),
            "db_location" => cfg.db_location = opt_nonempty(val),
            _ => {}
        }
    }

    if total_keys == 0 {
        return Err(PluginError::Malformed(
            "Everything.ini contains no valid configuration keys",
        ));
    }

    cfg.total_keys = total_keys;
    cfg.total_lines = total_lines;
    Ok(cfg)
}
