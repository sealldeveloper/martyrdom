//! Read-only, source-scoped time clusters. No attribution to a user or process.

use crate::error::WorkbenchError;
use martyrdom_api::{NativeCore, models::ArtifactQuery};
use serde::Serialize;

pub const DEFAULT_GAP_MINUTES: i64 = 30;
const MAX_SCAN_PAGES: usize = 40;
const PAGE_LIMIT: u64 = 250;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionEvent {
    pub source: String,
    pub when_ms: i64,
    pub timestamp: String,
    pub artifact_id: String,
    pub artifact_type: String,
    pub label: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivitySession {
    pub source: String,
    pub start_ms: i64,
    pub end_ms: i64,
    pub start_utc: String,
    pub end_utc: String,
    pub event_count: usize,
    pub start_index: usize,
    pub end_index: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionsReport {
    pub rows: Vec<SessionEvent>,
    pub sessions: Vec<ActivitySession>,
    pub gap_minutes: i64,
    pub skipped: usize,
    pub partial: bool,
}

impl SessionsReport {
    pub fn cluster(&self, gap_minutes: i64) -> Vec<ActivitySession> {
        group_sessions(&self.rows, gap_minutes)
    }
}

/// Partition sorted source-scoped events into contiguous `[start, end)` index
/// ranges split whenever the source changes or the gap exceeds `gap_minutes`.
pub fn grouped_ranges(rows: &[SessionEvent], gap_minutes: i64) -> Vec<(usize, usize)> {
    let gap_ms = gap_minutes.max(1).saturating_mul(60_000);
    let mut ranges = Vec::new();
    let mut start = 0;
    for chunk in rows.chunk_by(|a, b| a.source == b.source && b.when_ms - a.when_ms <= gap_ms) {
        let end = start + chunk.len();
        ranges.push((start, end));
        start = end;
    }
    ranges.sort_by_key(|&(s, _)| rows[s].when_ms);
    ranges
}

pub fn group_sessions(rows: &[SessionEvent], gap_minutes: i64) -> Vec<ActivitySession> {
    grouped_ranges(rows, gap_minutes)
        .into_iter()
        .map(|(start, end)| {
            let first = &rows[start];
            let last = &rows[end - 1];
            let format_utc = |ms: i64| {
                chrono::DateTime::from_timestamp_millis(ms)
                    .map(|dt| dt.format("%F %R").to_string())
                    .unwrap_or_default()
            };
            ActivitySession {
                source: first.source.clone(),
                start_ms: first.when_ms,
                end_ms: last.when_ms,
                start_utc: format_utc(first.when_ms),
                end_utc: format_utc(last.when_ms),
                event_count: end - start,
                start_index: start,
                end_index: end,
            }
        })
        .collect()
}

pub fn run(
    core: &NativeCore,
    case_id: &str,
    source_id: Option<&str>,
) -> Result<SessionsReport, String> {
    run_with_gap(core, case_id, source_id, DEFAULT_GAP_MINUTES)
}

pub fn run_with_gap(
    core: &NativeCore,
    case_id: &str,
    source_id: Option<&str>,
    gap_minutes: i64,
) -> Result<SessionsReport, String> {
    run_with_gap_cancellable(core, case_id, source_id, gap_minutes, None).map_err(|e| e.to_string())
}

pub fn run_with_gap_cancellable(
    core: &NativeCore,
    case_id: &str,
    source_id: Option<&str>,
    gap_minutes: i64,
    canceled: Option<&dyn Fn() -> bool>,
) -> Result<SessionsReport, WorkbenchError> {
    if canceled.is_some_and(|check| check()) {
        return Err(WorkbenchError::canceled());
    }
    if case_id.is_empty() {
        return Err(WorkbenchError::invalid_arg("Case ID is required"));
    }
    let gap_minutes = gap_minutes.clamp(1, 1440);
    let mut report = SessionsReport {
        gap_minutes,
        ..Default::default()
    };
    let mut cursor = None;
    for page_num in 1..=(MAX_SCAN_PAGES as u64) {
        if canceled.is_some_and(|check| check()) {
            return Err(WorkbenchError::canceled());
        }
        let page = core.list_artifacts(
            case_id,
            ArtifactQuery {
                data_source_id: source_id.map(str::to_owned),
                page: Some(page_num),
                cursor: cursor.take(),
                limit: Some(PAGE_LIMIT),
                ..Default::default()
            },
        )?;
        for a in page.items {
            let Some(t) = a
                .timestamp
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            else {
                report.skipped += 1;
                continue;
            };
            let title = a.title.chars().take(120).collect::<String>();
            let label = format!(
                "{} · {} · {}",
                t.to_utc().format("%H:%M:%S"),
                a.artifact_type,
                title
            );
            let evidence = format!(
                "Artifact: {}\nFile: {}\nParser: {}\nOriginal time: {}\nSource: {}",
                a.id,
                a.file_id.as_deref().unwrap_or("Not linked"),
                a.parser_id,
                t,
                a.source.chars().take(512).collect::<String>()
            );
            report.rows.push(SessionEvent {
                source: a.data_source_id,
                when_ms: t.timestamp_millis(),
                timestamp: t.to_rfc3339(),
                artifact_id: a.id,
                artifact_type: a.artifact_type,
                label,
                evidence,
            });
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    report.partial = cursor.is_some();
    report
        .rows
        .sort_by(|a, b| (&a.source, a.when_ms).cmp(&(&b.source, b.when_ms)));
    report.sessions = group_sessions(&report.rows, gap_minutes);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gaps_and_sources() {
        let row = |s: &str, when_ms| SessionEvent {
            source: s.into(),
            when_ms,
            timestamp: String::new(),
            artifact_id: String::new(),
            artifact_type: String::new(),
            label: String::new(),
            evidence: String::new(),
        };
        let rows = [row("a", 0), row("a", 60_000), row("a", 120_001), row("b", 0)];
        assert_eq!(grouped_ranges(&rows, 1).len(), 3);
        assert_eq!(grouped_ranges(&rows, 2).len(), 2);
        assert_eq!(group_sessions(&rows, 1).len(), 3);
    }
}
