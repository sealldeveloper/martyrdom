//! Parser for Windows Error Reporting (`Report.wer` / `*.wer`) INI-style crash reports.

use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
};

use serde::Serialize;

use crate::{
    PluginError,
    text::{iter_lines_numbered, path_basename},
    time::parse_filetime_decimal,
};

/// Maximum number of `LoadedModule[N]` entries retained in emitted artifacts.
pub const MAX_LOADED_MODULES: usize = 256;
/// Maximum number of `Sig[N]` entries retained in emitted artifacts.
pub const MAX_SIGNATURES: usize = 256;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct WerSignature {
    pub index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WerReport {
    pub version: Option<String>,
    pub event_type: Option<String>,
    pub event_time_raw: Option<String>,
    pub timestamp: Option<String>,
    pub report_id: Option<String>,
    pub app_name: Option<String>,
    pub ns_app_name: Option<String>,
    pub app_path: Option<String>,
    pub original_filename: Option<String>,
    pub target_app_id: Option<String>,
    pub target_app_ver: Option<String>,
    pub friendly_event_name: Option<String>,
    pub fault_module: Option<String>,
    pub exception_code: Option<String>,
    pub exception_offset: Option<String>,
    pub signatures: Vec<WerSignature>,
    pub loaded_modules: Vec<String>,
    pub loaded_module_count: u64,
    pub loaded_modules_truncated: bool,
    pub total_lines: u64,
    pub warnings: u64,
}

#[derive(Default)]
struct SigSlot {
    name: Option<String>,
    value: Option<String>,
}

enum SigField {
    Name,
    Value,
}

fn parse_sig_key(key: &str) -> Option<(usize, SigField)> {
    let rest = if key.len() >= 4 && key[..4].eq_ignore_ascii_case("Sig[") {
        &key[4..]
    } else {
        return None;
    };
    let (idx_str, suffix) = rest.split_once("].")?;
    let idx: usize = idx_str.parse().ok()?;
    if suffix.eq_ignore_ascii_case("Name") {
        Some((idx, SigField::Name))
    } else if suffix.eq_ignore_ascii_case("Value") {
        Some((idx, SigField::Value))
    } else {
        None
    }
}

fn parse_loaded_module_key(key: &str) -> Option<usize> {
    let prefix = "LoadedModule[";
    if key.len() <= prefix.len() || !key[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return None;
    }
    let rest = &key[prefix.len()..];
    let idx_str = rest.strip_suffix(']')?;
    idx_str.parse().ok()
}

fn is_secondary_wer_key(key: &str) -> bool {
    let prefixes = [
        "DynamicSig[",
        "Response.",
        "UI[",
        "Sec[",
        "State[",
        "Consent",
        "ReportType",
        "UploadTime",
        "ReportStatus",
        "IntegratorReportIdentifier",
        "OsInfo[",
        "File[",
        "MetadataHash",
        "Wow64Host",
        "Wow64Guest",
    ];
    prefixes
        .iter()
        .any(|p| key.len() >= p.len() && key[..p.len()].eq_ignore_ascii_case(p))
}

fn non_empty(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn insert_bounded_module(map: &mut BTreeMap<usize, String>, idx: usize, value: String) {
    if map.contains_key(&idx) {
        map.insert(idx, value);
        return;
    }
    if map.len() < MAX_LOADED_MODULES {
        map.insert(idx, value);
        return;
    }
    if let Some((&last_idx, _)) = map.last_key_value()
        && idx < last_idx
    {
        map.pop_last();
        map.insert(idx, value);
    }
}

/// Content heuristic for detecting WER files when filename metadata is unavailable.
pub fn looks_like_wer_report(text: &str) -> bool {
    let mut hits = 0usize;
    for (_, line) in iter_lines_numbered(text).take(40) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((key, _)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.eq_ignore_ascii_case("EventType")
            || key.eq_ignore_ascii_case("EventTime")
            || key.eq_ignore_ascii_case("ReportIdentifier")
            || key.eq_ignore_ascii_case("FriendlyEventName")
            || parse_sig_key(key).is_some()
            || parse_loaded_module_key(key).is_some()
        {
            hits += 1;
            if hits >= 2 {
                return true;
            }
        }
    }
    false
}

/// Parse a Windows Error Reporting (`Report.wer` / `*.wer`) file.
pub fn parse_wer_report(text: &str, cancelled: &AtomicBool) -> Result<WerReport, PluginError> {
    let mut version = None;
    let mut event_type = None;
    let mut event_time_raw = None;
    let mut timestamp = None;
    let mut report_id = None;
    let mut app_name = None;
    let mut ns_app_name = None;
    let mut app_path = None;
    let mut original_filename = None;
    let mut target_app_id = None;
    let mut target_app_ver = None;
    let mut friendly_event_name = None;

    let mut sig_map: BTreeMap<usize, SigSlot> = BTreeMap::new();
    let mut loaded_map: BTreeMap<usize, String> = BTreeMap::new();
    let mut loaded_module_count = 0u64;
    let mut recognized_keys = 0u64;
    let mut warnings = 0u64;
    let mut total_lines = 0u64;

    for (line_number, line) in iter_lines_numbered(text) {
        if cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        total_lines = line_number;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Tolerate INI section headers such as `[General]`.
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            continue;
        }
        let Some((raw_key, raw_value)) = trimmed.split_once('=') else {
            warnings += 1;
            continue;
        };
        let key = raw_key.trim();
        let value = raw_value.trim();
        if key.is_empty() {
            warnings += 1;
            continue;
        }

        if key.eq_ignore_ascii_case("Version") {
            recognized_keys += 1;
            version = non_empty(value);
        } else if key.eq_ignore_ascii_case("EventType") {
            recognized_keys += 1;
            event_type = non_empty(value);
        } else if key.eq_ignore_ascii_case("EventTime") {
            recognized_keys += 1;
            if let Some(raw_ft) = non_empty(value) {
                match parse_filetime_decimal(&raw_ft) {
                    Some(ts) => timestamp = Some(ts),
                    None => warnings += 1,
                }
                event_time_raw = Some(raw_ft);
            }
        } else if key.eq_ignore_ascii_case("ReportIdentifier") {
            recognized_keys += 1;
            report_id = non_empty(value);
        } else if key.eq_ignore_ascii_case("AppName") {
            recognized_keys += 1;
            app_name = non_empty(value);
        } else if key.eq_ignore_ascii_case("NsAppName") {
            recognized_keys += 1;
            ns_app_name = non_empty(value);
        } else if key.eq_ignore_ascii_case("AppPath") {
            recognized_keys += 1;
            app_path = non_empty(value);
        } else if key.eq_ignore_ascii_case("OriginalFilename") {
            recognized_keys += 1;
            original_filename = non_empty(value);
        } else if key.eq_ignore_ascii_case("TargetAppId") {
            recognized_keys += 1;
            target_app_id = non_empty(value);
        } else if key.eq_ignore_ascii_case("TargetAppVer") {
            recognized_keys += 1;
            target_app_ver = non_empty(value);
        } else if key.eq_ignore_ascii_case("FriendlyEventName") {
            recognized_keys += 1;
            friendly_event_name = non_empty(value);
        } else if let Some((idx, field)) = parse_sig_key(key) {
            recognized_keys += 1;
            let can_store = sig_map.contains_key(&idx) || sig_map.len() < MAX_SIGNATURES;
            if can_store {
                let slot = sig_map.entry(idx).or_default();
                match field {
                    SigField::Name => slot.name = non_empty(value),
                    SigField::Value => slot.value = non_empty(value),
                }
            }
        } else if let Some(idx) = parse_loaded_module_key(key) {
            recognized_keys += 1;
            if let Some(module_path) = non_empty(value) {
                loaded_module_count += 1;
                insert_bounded_module(&mut loaded_map, idx, module_path);
            }
        } else if is_secondary_wer_key(key) {
            recognized_keys += 1;
        }
    }

    if recognized_keys == 0 {
        return Err(PluginError::Malformed(
            "no recognized Windows Error Reporting fields found",
        ));
    }

    let mut signatures = Vec::with_capacity(sig_map.len());
    let mut fault_module = None;
    let mut exception_code = None;
    let mut exception_offset = None;
    let mut sig_app_name = None;

    for (index, slot) in sig_map {
        if let (Some(name), Some(val)) = (slot.name.as_deref(), slot.value.as_deref()) {
            if fault_module.is_none() && name.eq_ignore_ascii_case("Fault Module Name") {
                fault_module = Some(val.to_owned());
            } else if exception_code.is_none() && name.eq_ignore_ascii_case("Exception Code") {
                exception_code = Some(val.to_owned());
            } else if exception_offset.is_none() && name.eq_ignore_ascii_case("Exception Offset") {
                exception_offset = Some(val.to_owned());
            } else if sig_app_name.is_none() && name.eq_ignore_ascii_case("Application Name") {
                sig_app_name = Some(val.to_owned());
            }
        }
        signatures.push(WerSignature {
            index,
            name: slot.name,
            value: slot.value,
        });
    }

    if app_name.is_none() {
        app_name = ns_app_name.clone().or(sig_app_name).or_else(|| {
            app_path.as_deref().and_then(|p| {
                let base = path_basename(p);
                if base.is_empty() {
                    None
                } else {
                    Some(base.to_owned())
                }
            })
        });
    }

    let loaded_modules: Vec<String> = loaded_map.into_values().collect();
    let loaded_modules_truncated = loaded_module_count > loaded_modules.len() as u64;

    Ok(WerReport {
        version,
        event_type,
        event_time_raw,
        timestamp,
        report_id,
        app_name,
        ns_app_name,
        app_path,
        original_filename,
        target_app_id,
        target_app_ver,
        friendly_event_name,
        fault_module,
        exception_code,
        exception_offset,
        signatures,
        loaded_modules,
        loaded_module_count,
        loaded_modules_truncated,
        total_lines,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_appcrash_report_and_extracts_signatures() {
        let wer = concat!(
            "Version=1\r\n",
            "EventType=APPCRASH\r\n",
            "EventTime=133599109851234567\r\n",
            "ReportIdentifier=12345678-1234-1234-1234-1234567890ab\r\n",
            "AppName=notepad.exe\r\n",
            "AppPath=C:\\Windows\\System32\\notepad.exe\r\n",
            "OriginalFilename=NOTEPAD.EXE\r\n",
            "FriendlyEventName=Stopped working\r\n",
            "Sig[0].Name=Application Name\r\n",
            "Sig[0].Value=notepad.exe\r\n",
            "Sig[3].Name=Fault Module Name\r\n",
            "Sig[3].Value=ntdll.dll\r\n",
            "Sig[6].Name=Exception Code\r\n",
            "Sig[6].Value=c0000005\r\n",
            "Sig[7].Name=Exception Offset\r\n",
            "Sig[7].Value=000000000004a120\r\n",
            "LoadedModule[0]=C:\\Windows\\System32\\notepad.exe\r\n",
            "LoadedModule[1]=C:\\Windows\\SYSTEM32\\ntdll.dll\r\n"
        );
        let cancelled = AtomicBool::new(false);
        let parsed = parse_wer_report(wer, &cancelled).unwrap();
        assert_eq!(parsed.event_type.as_deref(), Some("APPCRASH"));
        assert!(parsed.timestamp.is_some());
        assert_eq!(parsed.fault_module.as_deref(), Some("ntdll.dll"));
        assert_eq!(parsed.exception_code.as_deref(), Some("c0000005"));
        assert_eq!(parsed.exception_offset.as_deref(), Some("000000000004a120"));
        assert_eq!(parsed.signatures.len(), 4);
        assert_eq!(parsed.loaded_module_count, 2);
        assert_eq!(parsed.loaded_modules.len(), 2);
        assert!(!parsed.loaded_modules_truncated);
    }
}
