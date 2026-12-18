//! OneDrive SyncDiagnostics.log *status snapshot*, not a per-file activity log.
//! Observed field names/layout in Microsoft Q&A published reports for Windows clients
//! 24.101.0519.0010 and 24.216.1027.0003:
//! https://learn.microsoft.com/en-us/answers/questions/5332375/onedrive-continually-uploading-issue
//! https://learn.microsoft.com/en-gb/answers/questions/2122560/onedrive-loads-cpu-to-30-by-writing-logs-into-a-fo
//! Personal/BusinessN log folder locations are corroborated by:
//! https://learn.microsoft.com/en-us/answers/questions/5809385/sync-spse-documentlibraries-with-onedrive-problem
//! Deliberately no ODL or sync-db parsing.
use std::{fs, sync::atomic::{AtomicBool, Ordering}};
use serde_json::{Map, Value};
use crate::{model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Provenance, PLUGIN_ID, PLUGIN_VERSION}, parser::ArtifactSink};

const FORMAT: &str = "onedrive-sync-diagnostics-snapshot";
const MAX_DIAGNOSTICS_BYTES: u64 = (i64::MAX - 1) as u64;
const COUNTERS: [&str; 8] = [
    "BytesDownloaded", "BytesToDownload", "BytesToUpload", "BytesUploaded",
    "ChangesToProcess", "ChangesToSend", "FilesToDownload", "FilesToUpload",
];

fn check_cancel(flag: &AtomicBool) -> Result<(), PluginError> {
    if flag.load(Ordering::Relaxed) { Err(PluginError::Cancelled) } else { Ok(()) }
}

/// Require the documented Windows user-profile logs location, not an arbitrary
/// copied file whose name happens to be SyncDiagnostics.log.
fn account_path(input: &InputMessage) -> Result<(String, String), PluginError> {
    let raw = input.metadata.get("source_path").or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str).ok_or_else(|| PluginError::UnsupportedInput("source path required".into()))?;
    if raw.len() > 4096 || raw.chars().any(char::is_control) {
        return Err(PluginError::UnsupportedInput("invalid source path".into()));
    }
    let path = raw.replace('\\', "/");
    let parts: Vec<_> = path.split('/').collect();
    // C:/Users/<user>/AppData/Local/Microsoft/OneDrive/logs/<account>/SyncDiagnostics.log
    let valid = parts.len() == 10 && parts[0].len() == 2
        && parts[0].as_bytes()[0].is_ascii_alphabetic() && parts[0].as_bytes()[1] == b':'
        && parts[1].eq_ignore_ascii_case("Users")
        && !parts[2].is_empty() && parts[2] != "." && parts[2] != ".." && !parts[2].contains(':')
        && parts[3].eq_ignore_ascii_case("AppData") && parts[4].eq_ignore_ascii_case("Local")
        && parts[5].eq_ignore_ascii_case("Microsoft") && parts[6].eq_ignore_ascii_case("OneDrive")
        && parts[7].eq_ignore_ascii_case("logs")
        && parts[9].eq_ignore_ascii_case("SyncDiagnostics.log")
        && (parts[8].eq_ignore_ascii_case("Personal") || {
            let business = parts[8].get(..8).is_some_and(|p| p.eq_ignore_ascii_case("Business"));
            business && parts[8].get(8..).is_some_and(|n| !n.is_empty()
                && n.as_bytes()[0] != b'0' && n.bytes().all(|c| c.is_ascii_digit()))
        });
    if !valid { return Err(PluginError::UnsupportedInput("not a supported Windows OneDrive SyncDiagnostics.log path".into())); }
    let account = if parts[8].eq_ignore_ascii_case("Personal") { "Personal".to_owned() }
        else { format!("Business{}", &parts[8][8..]) };
    Ok((path, account))
}

/// Strictly retain only the Windows client's published UTC report form, without
/// treating its report time as a timestamp of any individual file operation.
fn reported_utc(value: &str) -> bool {
    let bytes = value.as_bytes();
    (bytes.len() == 20 || (22..=35).contains(&bytes.len()))
        && bytes.get(4) == Some(&b'-') && bytes.get(7) == Some(&b'-')
        && bytes.get(10) == Some(&b'T') && bytes.get(13) == Some(&b':')
        && bytes.get(16) == Some(&b':') && bytes.last() == Some(&b'Z')
        && bytes.iter().enumerate().all(|(i, b)| {
            matches!(i, 4 | 7 | 10 | 13 | 16) || i == bytes.len()-1
                || (i == 19 && bytes.len() > 20 && *b == b'.') || (i != 19 || bytes.len() == 20) && b.is_ascii_digit()
        }) && value.get(0..4).is_some_and(|s| s.parse::<u16>().is_ok_and(|n| n >= 2000))
        && value.get(5..7).is_some_and(|s| s.parse::<u8>().is_ok_and(|n| (1..=12).contains(&n)))
        && value.get(8..10).is_some_and(|s| s.parse::<u8>().is_ok_and(|n| (1..=31).contains(&n)))
        && value.get(11..13).is_some_and(|s| s.parse::<u8>().is_ok_and(|n| n <= 23))
        && value.get(14..16).is_some_and(|s| s.parse::<u8>().is_ok_and(|n| n <= 59))
        && value.get(17..19).is_some_and(|s| s.parse::<u8>().is_ok_and(|n| n <= 59))
}

pub(crate) fn parse(input: &InputMessage, config: ParseConfig, flag: &AtomicBool, sink: &mut dyn ArtifactSink) -> Result<ParseStats, PluginError> {
    check_cancel(flag)?;
    let (source, account) = account_path(input)?;
    if !input.companions.is_empty() {
        return Err(PluginError::UnsupportedInput("OneDrive diagnostics snapshot does not use companions".into()));
    }
    if config.max_artifacts == 0 { return Err(PluginError::ArtifactLimit(0)); }
    let limit = config.max_input_bytes.min(MAX_DIAGNOSTICS_BYTES);
    let meta = fs::symlink_metadata(&input.staged_path)?;
    if !meta.file_type().is_file() { return Err(PluginError::UnsupportedInput("staged input must be a regular file".into())); }
    if meta.len() > limit { return Err(PluginError::InputTooLarge { actual: meta.len(), limit }); }
    sink.progress(0, Some(1), "Reading OneDrive diagnostics status snapshot")?;
    let bytes = fs::read(&input.staged_path)?;
    if bytes.len() as u64 > limit { return Err(PluginError::InputTooLarge { actual: bytes.len() as u64, limit }); }
    check_cancel(flag)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| PluginError::MalformedInput("OneDrive diagnostics must be UTF-8".into()))?
        .trim_start_matches('\u{feff}');
    let mut saw_progress_marker = false;
    let mut report_markers = 0usize;
    let mut utc = None;
    let mut metrics = Map::new();
    let mut in_report = false;
    for line in text.lines() {
        check_cancel(flag)?;
        let line = line.trim();
        if line == "Sync Diagnostics - Sync Progress" {
            saw_progress_marker = true;
            continue;
        }
        if line == "Diagnostic Report" {
            report_markers += 1;
            if report_markers > 1 {
                return Err(PluginError::MalformedInput("OneDrive diagnostics report markers missing or repeated".into()));
            }
            in_report = true;
            continue;
        }
        if !in_report { continue; }
        if let Some(value) = line.strip_prefix("UtcNow:") {
            let value = value.trim();
            if utc.is_some() || !reported_utc(value) {
                return Err(PluginError::MalformedInput("OneDrive diagnostics has invalid or repeated UtcNow".into()));
            }
            utc = Some(value.to_owned());
        } else if let Some((field, value)) = line.split_once('=') {
            let field = field.trim();
            if !COUNTERS.contains(&field) { continue; }
            let value = value.trim();
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) || metrics.contains_key(field) {
                return Err(PluginError::MalformedInput("OneDrive diagnostics has invalid or repeated count".into()));
            }
            let number: u64 = value.parse().map_err(|_| PluginError::MalformedInput("OneDrive diagnostics counter overflows".into()))?;
            metrics.insert(field.into(), Value::from(number));
        }
    }
    if !saw_progress_marker || report_markers != 1 {
        return Err(PluginError::MalformedInput("OneDrive diagnostics report markers missing or repeated".into()));
    }
    let utc = utc.ok_or_else(|| PluginError::MalformedInput("OneDrive diagnostics missing UtcNow".into()))?;
    if metrics.is_empty() { return Err(PluginError::MalformedInput("OneDrive diagnostics missing recognized status counters".into())); }
    let mut attributes = Map::new();
    attributes.insert("client".into(), Value::String("OneDrive".into()));
    attributes.insert("account_slot".into(), Value::String(account));
    attributes.insert("reported_utc".into(), Value::String(utc));
    attributes.insert("status_counters".into(), Value::Object(metrics));
    attributes.insert("evidence_scope".into(), Value::String("sync_status_snapshot_only".into()));
    attributes.insert("sync_activity_claim".into(), Value::Bool(false));
    sink.artifact(Artifact { artifact_type: "cloud.sync_status".into(), category: "configuration".into(),
        timestamp: None, attributes, sensitivity: "private".into(),
        provenance: Provenance { source, format: FORMAT.into(), json_pointer: "".into(),
            parser: PLUGIN_ID.into(), parser_version: PLUGIN_VERSION.into() },
    })?;
    let mut stats = ParseStats { artifacts: 1, ..ParseStats::default() };
    stats.formats.insert(FORMAT.into(), 1);
    sink.progress(1, Some(1), "Parsed OneDrive diagnostics status snapshot")?;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::CollectingSink;
    use std::sync::atomic::AtomicBool;
    fn sample(path: &str, text: &str) -> (tempfile::TempDir, InputMessage) {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("data");
        fs::write(&staged, text).unwrap();
        let mut metadata = Map::new();
        metadata.insert("source_path".into(), Value::String(path.into()));
        (dir, InputMessage { input_id: "od1".into(), object_id: None,
            staged_path: staged, companions: Vec::new(), metadata })
    }
    const LOG: &str = "Sync Diagnostics - Sync Progress\nSyncProgressState: 264\n===\nDiagnostic Report\nUtcNow: 2024-06-18T05:55:27.0000000Z\nBytesToUpload = 162660\nBytesUploaded = 136804\nFilesToUpload = 1\ncid = private-should-not-leak\nusername = someone@example.test\n";
    const PATH: &str = r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\logs\Business1\SyncDiagnostics.log";
    #[test]
    fn status_snapshot_does_not_claim_file_operation_or_leak_identifiers() {
        let (_dir, input) = sample(PATH, LOG);
        let mut sink = CollectingSink::default();
        let stats = parse(&input, ParseConfig::default(), &AtomicBool::new(false), &mut sink).unwrap();
        assert_eq!(stats.artifacts, 1);
        let artifact = &sink.artifacts[0];
        assert_eq!(artifact.artifact_type, "cloud.sync_status");
        assert_eq!(artifact.attributes["account_slot"], "Business1");
        assert_eq!(artifact.attributes["status_counters"]["FilesToUpload"], 1);
        assert_eq!(artifact.attributes["reported_utc"], "2024-06-18T05:55:27.0000000Z");
        assert_eq!(artifact.attributes["sync_activity_claim"], false);
        assert_eq!(artifact.timestamp, None);
        let output = serde_json::to_string(artifact).unwrap();
        assert!(!output.contains("someone@example.test"));
        assert!(!output.contains("private-should-not-leak"));
    }
    #[test]
    fn reject_unrelated_or_ambiguous_paths() {
        for path in [
            r"C:\Users\alice\Downloads\SyncDiagnostics.log",
            r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\logs\Business1\child\SyncDiagnostics.log",
            r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\logs\Business0\SyncDiagnostics.log",
            r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\settings\Personal\SyncDiagnostics.log",
            r"C:\Users\..\AppData\Local\Microsoft\OneDrive\logs\Personal\SyncDiagnostics.log",
            r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\logs\Business1\..\SyncDiagnostics.log",
            r"/home/alice/OneDrive/logs/Personal/SyncDiagnostics.log",
        ] {
            let (_dir, input) = sample(path, LOG);
            assert!(matches!(parse(&input, ParseConfig::default(), &AtomicBool::new(false), &mut CollectingSink::default()), Err(PluginError::UnsupportedInput(_))), "{path}");
        }
    }
    #[test]
    fn limits_cancel_invalid_text_and_duplicate_fields() {
        let (_dir, input) = sample(PATH, LOG);
        let mut sink = CollectingSink::default();
        assert!(matches!(parse(&input, ParseConfig { max_input_bytes: 5, ..ParseConfig::default() }, &AtomicBool::new(false), &mut sink), Err(PluginError::InputTooLarge { .. })));
        assert!(matches!(parse(&input, ParseConfig { max_artifacts: 0, ..ParseConfig::default() }, &AtomicBool::new(false), &mut sink), Err(PluginError::ArtifactLimit(0))));
        assert!(matches!(parse(&input, ParseConfig::default(), &AtomicBool::new(true), &mut sink), Err(PluginError::Cancelled)));
        for bad in ["FilesToUpload = -1", "FilesToUpload = secret", "FilesToUpload = 18446744073709551616", "FilesToUpload = 1\nFilesToUpload = 2"] {
            let replacement = LOG.replace("FilesToUpload = 1", bad);
            let (_dir, input) = sample(PATH, &replacement);
            assert!(matches!(parse(&input, ParseConfig::default(), &AtomicBool::new(false), &mut CollectingSink::default()), Err(PluginError::MalformedInput(_))), "{bad}");
        }
    }
}
