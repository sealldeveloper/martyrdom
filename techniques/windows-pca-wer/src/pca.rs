//! Parsers for Windows 11 Program Compatibility Assistant (PCA) text logs:
//! - `PcaAppLaunchDic.txt` (`<executable_path>|<YYYY-MM-DD HH:MM:SS.fff>`)
//! - `PcaGeneralDb0.txt` / `PcaGeneralDb1.txt` (8 pipe-delimited fields)

use std::sync::atomic::{AtomicBool, Ordering};

use crate::{
    PluginError,
    text::{iter_lines_numbered, path_basename},
    time::parse_pca_timestamp,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppLaunchRecord {
    pub executable_path: String,
    pub executable_name: String,
    pub timestamp: String,
    pub raw_timestamp: String,
    pub line_number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppLaunchParseResult {
    pub records: Vec<AppLaunchRecord>,
    pub warnings: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneralDbRecord {
    pub timestamp: String,
    pub raw_timestamp: String,
    pub record_type: String,
    pub executable_path: String,
    pub executable_name: String,
    pub product_name: Option<String>,
    pub vendor: Option<String>,
    pub file_version: Option<String>,
    pub program_id: Option<String>,
    pub exit_message: Option<String>,
    pub line_number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneralDbParseResult {
    pub records: Vec<GeneralDbRecord>,
    pub warnings: u64,
    pub truncated: bool,
}

fn opt_trimmed(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Parse `PcaAppLaunchDic.txt` lines of the form `<full_executable_path>|<YYYY-MM-DD HH:MM:SS.fff>`.
pub fn parse_app_launch_dic(
    text: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<AppLaunchParseResult, PluginError> {
    let mut records = Vec::new();
    let mut warnings = 0u64;
    let mut truncated = false;

    for (line_number, line) in iter_lines_numbered(text) {
        if cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_path, raw_ts)) = trimmed.split_once('|') else {
            warnings += 1;
            continue;
        };
        // Reject lines with extra pipes (e.g., mismatched format) or missing fields.
        if raw_ts.contains('|') {
            warnings += 1;
            continue;
        }
        let executable_path = raw_path.trim();
        let raw_timestamp = raw_ts.trim();
        if executable_path.is_empty() {
            warnings += 1;
            continue;
        }
        let Some(timestamp) = parse_pca_timestamp(raw_timestamp) else {
            warnings += 1;
            continue;
        };

        if records.len() >= max_records {
            truncated = true;
            break;
        }

        let basename = path_basename(executable_path);
        let executable_name = if basename.is_empty() {
            executable_path.to_owned()
        } else {
            basename.to_owned()
        };

        records.push(AppLaunchRecord {
            executable_path: executable_path.to_owned(),
            executable_name,
            timestamp,
            raw_timestamp: raw_timestamp.to_owned(),
            line_number,
        });
    }

    if records.is_empty() && warnings > 0 {
        return Err(PluginError::Malformed(
            "no valid PcaAppLaunchDic records found",
        ));
    }

    Ok(AppLaunchParseResult {
        records,
        warnings,
        truncated,
    })
}

/// Parse `PcaGeneralDb0.txt` / `PcaGeneralDb1.txt` 8-field pipe-delimited records:
/// `run_time|record_type|executable_path|product_name|vendor|file_version|program_id|exit_message`.
pub fn parse_general_db(
    text: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<GeneralDbParseResult, PluginError> {
    let mut records = Vec::new();
    let mut warnings = 0u64;
    let mut truncated = false;

    for (line_number, line) in iter_lines_numbered(text) {
        if cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.splitn(8, '|').collect();
        if parts.len() != 8 {
            warnings += 1;
            continue;
        }

        let raw_timestamp = parts[0].trim();
        let record_type = parts[1].trim();
        let executable_path = parts[2].trim();

        let Some(timestamp) = parse_pca_timestamp(raw_timestamp) else {
            warnings += 1;
            continue;
        };
        if executable_path.is_empty() {
            warnings += 1;
            continue;
        }

        if records.len() >= max_records {
            truncated = true;
            break;
        }

        let basename = path_basename(executable_path);
        let executable_name = if basename.is_empty() {
            executable_path.to_owned()
        } else {
            basename.to_owned()
        };

        records.push(GeneralDbRecord {
            timestamp,
            raw_timestamp: raw_timestamp.to_owned(),
            record_type: record_type.to_owned(),
            executable_path: executable_path.to_owned(),
            executable_name,
            product_name: opt_trimmed(parts[3]),
            vendor: opt_trimmed(parts[4]),
            file_version: opt_trimmed(parts[5]),
            program_id: opt_trimmed(parts[6]),
            exit_message: opt_trimmed(parts[7]),
            line_number,
        });
    }

    if records.is_empty() && warnings > 0 {
        return Err(PluginError::Malformed(
            "no valid PcaGeneralDb records found",
        ));
    }

    Ok(GeneralDbParseResult {
        records,
        warnings,
        truncated,
    })
}

/// Content heuristic for detecting `PcaGeneralDb` lines when filename is unavailable.
pub fn looks_like_general_db(text: &str) -> bool {
    for (_, line) in iter_lines_numbered(text).take(16) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.splitn(8, '|').collect();
        if parts.len() == 8
            && parse_pca_timestamp(parts[0]).is_some()
            && !parts[2].trim().is_empty()
        {
            return true;
        }
        return false;
    }
    false
}

/// Content heuristic for detecting `PcaAppLaunchDic` lines when filename is unavailable.
pub fn looks_like_app_launch_dic(text: &str) -> bool {
    for (_, line) in iter_lines_numbered(text).take(16) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((path, ts)) = trimmed.split_once('|') {
            return !ts.contains('|')
                && !path.trim().is_empty()
                && parse_pca_timestamp(ts).is_some();
        }
        return false;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_app_launch_dic_and_counts_malformed_lines() {
        let sample = concat!(
            "C:\\Windows\\System32\\cmd.exe|2024-05-12 14:23:05.123\r\n",
            "\r\n",
            "bad line without delimiter\r\n",
            "C:\\Users\\Alice\\Downloads\\tool.exe|2024-05-12 15:00:00.000\r\n"
        );
        let cancelled = AtomicBool::new(false);
        let res = parse_app_launch_dic(sample, 100, &cancelled).unwrap();
        assert_eq!(res.records.len(), 2);
        assert_eq!(res.warnings, 1);
        assert!(!res.truncated);
        assert_eq!(res.records[0].executable_name, "cmd.exe");
        assert_eq!(res.records[0].timestamp, "2024-05-12T14:23:05.123Z");
        assert_eq!(res.records[0].line_number, 1);
        assert_eq!(res.records[1].line_number, 4);
    }

    #[test]
    fn parses_general_db_records_with_optional_fields() {
        let sample = concat!(
            "2024-05-12 14:23:05.123|2|C:\\Temp\\setup.exe|Acme Installer|Acme Corp|1.2.3.4|0000da39a3ee|Installer failed\r\n",
            "2024-05-12 14:25:00.500|2|C:\\Temp\\crash.exe|||||Abnormal process exit\r\n"
        );
        let cancelled = AtomicBool::new(false);
        let res = parse_general_db(sample, 100, &cancelled).unwrap();
        assert_eq!(res.records.len(), 2);
        assert_eq!(res.warnings, 0);
        assert_eq!(res.records[0].product_name.as_deref(), Some("Acme Installer"));
        assert_eq!(res.records[0].vendor.as_deref(), Some("Acme Corp"));
        assert_eq!(res.records[0].file_version.as_deref(), Some("1.2.3.4"));
        assert_eq!(res.records[0].program_id.as_deref(), Some("0000da39a3ee"));
        assert_eq!(
            res.records[0].exit_message.as_deref(),
            Some("Installer failed")
        );
        assert_eq!(res.records[1].product_name, None);
        assert_eq!(
            res.records[1].exit_message.as_deref(),
            Some("Abnormal process exit")
        );
    }
}
