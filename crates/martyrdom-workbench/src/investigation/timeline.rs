//! UTC timeline bucketing and event ordering over an immutable investigation snapshot.

use super::InvestigationSnapshot;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::ops::Range;

pub type Event = (DateTime<Utc>, usize);

pub fn parse_event(time: &str, index: usize) -> Option<Event> {
    let t = DateTime::parse_from_rfc3339(time).ok()?;
    Some((t.with_timezone(&Utc), index))
}

/// Half-open buckets including both endpoints of the observed interval.
///
/// Partitions a sorted slice of UTC events into at most `n.clamp(1, 64)` buckets.
pub fn compute_buckets(events: &[Event], n: usize) -> Vec<Range<usize>> {
    if events.is_empty() {
        return vec![];
    }
    let start = events[0].0.timestamp_millis() as i128;
    let end = events.last().unwrap().0.timestamp_millis() as i128;
    let span = end - start + 1;
    let count = n.clamp(1, 64).min(span.try_into().unwrap_or(64));
    let mut left = 0;
    (1..=count)
        .map(|i| {
            let boundary = start + span * i as i128 / count as i128;
            let right = events.partition_point(|e| (e.0.timestamp_millis() as i128) < boundary);
            let bucket = left..right;
            left = right;
            bucket
        })
        .collect()
}

pub fn format_utc_stamp(time: DateTime<Utc>) -> String {
    time.format("%Y-%m-%d %H:%M:%S%.f").to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineBucket {
    pub index: usize,
    pub start_index: usize,
    pub end_index: usize,
    pub count: usize,
    pub first_utc: Option<String>,
    pub last_utc: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineEvent {
    pub index: usize,
    pub utc: String,
    pub original_time: String,
    pub id: String,
    pub source: String,
    pub kind: String,
    pub title: String,
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineReport {
    pub total_events: usize,
    pub missing_timestamps: usize,
    pub first_utc: Option<String>,
    pub last_utc: Option<String>,
    pub offset: usize,
    pub limit: usize,
    pub partial_snapshot: bool,
    pub buckets: Vec<TimelineBucket>,
    pub events: Vec<TimelineEvent>,
}

pub fn build(
    snapshot: &InvestigationSnapshot,
    bucket_count: usize,
    filter: Option<&str>,
    limit: usize,
    offset: usize,
) -> TimelineReport {
    build_with_order(snapshot, bucket_count, filter, false, limit, offset)
}

pub fn build_with_order(
    snapshot: &InvestigationSnapshot,
    bucket_count: usize,
    filter: Option<&str>,
    newest_first: bool,
    limit: usize,
    offset: usize,
) -> TimelineReport {
    let needle = filter.unwrap_or_default().trim().to_lowercase();
    let mut events = Vec::new();
    let mut missing_timestamps = 0usize;

    for (index, r) in snapshot.rows.iter().enumerate() {
        if !needle.is_empty()
            && !r.source.to_lowercase().contains(&needle)
            && !r.kind.to_lowercase().contains(&needle)
        {
            continue;
        }
        if let Some(entry) = parse_event(&r.time, index) {
            events.push(entry);
        } else {
            missing_timestamps += 1;
        }
    }
    events.sort_unstable();

    let buckets = compute_buckets(&events, bucket_count)
        .into_iter()
        .enumerate()
        .map(|(index, range)| {
            let first_utc = (!range.is_empty()).then(|| format_utc_stamp(events[range.start].0));
            let last_utc = (!range.is_empty()).then(|| format_utc_stamp(events[range.end - 1].0));
            TimelineBucket {
                index,
                start_index: range.start,
                end_index: range.end,
                count: range.len(),
                first_utc,
                last_utc,
            }
        })
        .collect();

    let first_utc = events.first().map(|e| format_utc_stamp(e.0));
    let last_utc = events.last().map(|e| format_utc_stamp(e.0));
    let total_events = events.len();

    let mut page_events = Vec::new();
    let end = offset.saturating_add(limit).min(total_events);
    for pos in offset.min(total_events)..end {
        let e = if newest_first {
            events[total_events - 1 - pos]
        } else {
            events[pos]
        };
        let r = &snapshot.rows[e.1];
        page_events.push(TimelineEvent {
            index: e.1,
            utc: format_utc_stamp(e.0),
            original_time: r.time.clone(),
            id: r.id.clone(),
            source: r.source.clone(),
            kind: r.kind.clone(),
            title: r.title.clone(),
            path: r.path.clone(),
        });
    }

    TimelineReport {
        total_events,
        missing_timestamps,
        first_utc,
        last_utc,
        offset,
        limit,
        partial_snapshot: snapshot.partial,
        buckets,
        events: page_events,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigation::InvestigationItem;

    #[test]
    fn orders_instants_and_keeps_indices() {
        let mut events = [
            parse_event("2026-01-01T00:00:00Z", 0).unwrap(),
            parse_event("2026-01-01T00:15:00+01:00", 1).unwrap(),
        ];
        events.sort_unstable();
        assert_eq!(events[0].1, 1);
        assert!(parse_event("missing", 2).is_none());
    }

    #[test]
    fn includes_last_instant_and_ties() {
        let a = parse_event("1969-12-31T23:59:59Z", 1).unwrap();
        let b = parse_event("1970-01-01T00:00:00Z", 3).unwrap();
        assert_eq!(compute_buckets(&[a, a, b], 3), vec![0..2, 2..2, 2..3]);
        assert_eq!(compute_buckets(&[b, b], 3), vec![0..2]);
        assert!(compute_buckets(&[], 1).is_empty());
    }

    #[test]
    fn build_filters_buckets_and_paginates() {
        let snap = InvestigationSnapshot {
            case_id: "c1".into(),
            rows: vec![
                InvestigationItem {
                    id: "1".into(),
                    source: "src-a".into(),
                    kind: "file".into(),
                    time: "2026-01-01T00:00:00Z".into(),
                    ..Default::default()
                },
                InvestigationItem {
                    id: "2".into(),
                    source: "src-a".into(),
                    kind: "file".into(),
                    time: "2026-01-01T00:15:00+01:00".into(),
                    ..Default::default()
                },
                InvestigationItem {
                    id: "3".into(),
                    source: "src-a".into(),
                    kind: "file".into(),
                    time: "not-a-date".into(),
                    ..Default::default()
                },
            ],
            partial: false,
        };
        let report = build(&snap, 4, Some("src-a"), 1, 0);
        assert_eq!(report.total_events, 2);
        assert_eq!(report.missing_timestamps, 1);
        assert_eq!(report.events.len(), 1);
        assert_eq!(report.events[0].id, "2");
        assert_eq!(report.events[0].index, 1);
        assert!(!report.buckets.is_empty());
    }
}
