//! Browse indexed historical evidence, not a synthetic reconstruction of a mounted volume.

use super::{InvestigationItem, InvestigationSnapshot};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Reverse;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HistoryCategory {
    Version,
    Deleted,
    Metadata,
    File,
}

pub fn classify(kind: &str, deleted: bool, attrs: &Value) -> Option<HistoryCategory> {
    use HistoryCategory::*;
    Some(match kind {
        "file" if deleted => Deleted,
        "file" => File,
        "os.deleted_item" | "file.deleted_recovery" => Deleted,
        "fs.usn_record" if attrs["lifecycle"]["fileDeleteReasonPresent"] == true => Deleted,
        "editor.version"
        | "editor.snapshot"
        | "editor.backup"
        | "office.recovery"
        | "pdf.revision"
        | "file.resident_recovery" => Version,
        "fs.mft_record"
        | "fs.log_transaction"
        | "fs.usn_record"
        | "vss.snapshot"
        | "vss.preserved_block" => Metadata,
        _ => return None,
    })
}

/// Never use a USN journal's own path as the path of a deleted object.
pub fn subject<'a>(kind: &str, path: &'a str, attrs: &'a Value) -> Option<&'a str> {
    let field = |key: &str| attrs.get(key)?.as_str().filter(|s| !s.is_empty());
    match kind {
        "file" | "pdf.revision" => (!path.is_empty()).then_some(path),
        "editor.version" | "editor.snapshot" | "editor.backup" => {
            field("resource").or_else(|| field("version_path"))
        }
        "os.deleted_item" | "file.deleted_recovery" | "file.resident_recovery" => {
            field("original_path").or_else(|| field("originalPath"))
        }
        _ => None,
    }
}

pub fn hint(r: &InvestigationItem) -> Option<&str> {
    match r.kind.as_str() {
        "fs.usn_record" => r.attrs["filename"].as_str(),
        "fs.mft_record" => r.attrs["fileNames"][0]["filename"].as_str(),
        "office.recovery" => r.attrs["filename_hint"].as_str(),
        "vss.snapshot" | "vss.preserved_block" => r.attrs["store_id_le"].as_str(),
        _ => None,
    }
}

pub fn detail(r: &InvestigationItem) -> String {
    match r.kind.as_str() {
        "pdf.revision" => format!("revision {}", r.attrs["revision"]),
        "file" if r.deleted => "deleted file".into(),
        "file" => r
            .size
            .map_or_else(|| "file".into(), |size| format!("{size} B")),
        "fs.mft_record" if r.attrs["inUse"] == false => "unused MFT entry".into(),
        "fs.usn_record" if r.attrs["lifecycle"]["fileDeleteReasonPresent"] == true => {
            "USN delete flag".into()
        }
        _ => r.kind.clone(),
    }
}

pub fn parse_timestamp(time: &str) -> Option<chrono::DateTime<chrono::FixedOffset>> {
    chrono::DateTime::parse_from_rfc3339(time).ok()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryCounts {
    pub version: usize,
    pub deleted: usize,
    pub metadata: usize,
    pub file: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub index: usize,
    pub category: HistoryCategory,
    pub id: String,
    pub source: String,
    pub kind: String,
    pub title: String,
    pub path: String,
    pub subject_path: Option<String>,
    pub hint: Option<String>,
    pub version_path: Option<String>,
    pub revision: Option<u64>,
    pub time: String,
    pub detail: String,
    pub deleted: bool,
    pub size: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryReport {
    pub total_matches: usize,
    pub truncated: bool,
    pub partial_snapshot: bool,
    pub counts: HistoryCounts,
    pub entries: Vec<HistoryEntry>,
}

pub fn build(
    snapshot: &InvestigationSnapshot,
    filter: Option<&str>,
    limit: usize,
) -> HistoryReport {
    build_filtered(snapshot, filter, None, None, false, limit)
}

pub fn build_filtered(
    snapshot: &InvestigationSnapshot,
    filter: Option<&str>,
    category_filter: Option<HistoryCategory>,
    focus: Option<(&str, &str)>,
    newest_first: bool,
    limit: usize,
) -> HistoryReport {
    let needle = filter.unwrap_or_default().trim().to_lowercase();
    let mut hits: Vec<(usize, HistoryCategory)> = Vec::new();
    let mut counts = HistoryCounts::default();

    for (i, r) in snapshot.rows.iter().enumerate() {
        let Some(category) = classify(&r.kind, r.deleted, &r.attrs) else {
            continue;
        };
        if category_filter.is_some_and(|c| c != category) {
            continue;
        }
        let path = subject(&r.kind, &r.path, &r.attrs);
        if let Some((src, p)) = focus
            && (r.source != src || path != Some(p))
        {
            continue;
        }
        if !needle.is_empty()
            && ![
                path.unwrap_or_default(),
                hint(r).unwrap_or_default(),
                &r.title,
                &r.path,
                &r.source,
                &r.kind,
                r.attrs["version_path"].as_str().unwrap_or_default(),
            ]
            .iter()
            .any(|s| s.to_lowercase().contains(&needle))
        {
            continue;
        }
        match category {
            HistoryCategory::Version => counts.version += 1,
            HistoryCategory::Deleted => counts.deleted += 1,
            HistoryCategory::Metadata => counts.metadata += 1,
            HistoryCategory::File => counts.file += 1,
        }
        hits.push((i, category));
    }

    if newest_first {
        hits.sort_by_cached_key(|&(i, _)| Reverse(parse_timestamp(&snapshot.rows[i].time)));
    } else {
        hits.sort_unstable_by_key(|&(i, _)| {
            let r = &snapshot.rows[i];
            (
                &r.source,
                subject(&r.kind, &r.path, &r.attrs)
                    .or_else(|| hint(r))
                    .unwrap_or(&r.title),
                r.attrs["revision"].as_u64(),
                i,
            )
        });
    }

    let total_matches = hits.len();
    let entries: Vec<HistoryEntry> = hits
        .into_iter()
        .take(limit)
        .map(|(index, category)| {
            let r = &snapshot.rows[index];
            HistoryEntry {
                index,
                category,
                id: r.id.clone(),
                source: r.source.clone(),
                kind: r.kind.clone(),
                title: r.title.clone(),
                path: r.path.clone(),
                subject_path: subject(&r.kind, &r.path, &r.attrs).map(str::to_owned),
                hint: hint(r).map(str::to_owned),
                version_path: r.attrs["version_path"].as_str().map(str::to_owned),
                revision: r.attrs["revision"].as_u64(),
                time: r.time.clone(),
                detail: detail(r),
                deleted: r.deleted,
                size: r.size,
            }
        })
        .collect();

    HistoryReport {
        total_matches,
        truncated: total_matches > entries.len(),
        partial_snapshot: snapshot.partial,
        counts,
        entries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn distinguishes_deletion_from_unused_metadata() {
        assert_eq!(
            classify("file", true, &Value::Null),
            Some(HistoryCategory::Deleted)
        );
        assert_eq!(
            classify(
                "fs.usn_record",
                false,
                &json!({"lifecycle": {"fileDeleteReasonPresent": true}})
            ),
            Some(HistoryCategory::Deleted)
        );
        assert_eq!(
            classify("fs.mft_record", false, &json!({"inUse": false})),
            Some(HistoryCategory::Metadata)
        );
        assert_eq!(classify("web.history", true, &Value::Null), None);
    }

    #[test]
    fn subject_is_not_container_or_name_hint() {
        assert_eq!(
            subject("fs.usn_record", "$J", &json!({"filename": "a"})),
            None
        );
        assert_eq!(
            subject(
                "editor.version",
                "entries.json",
                &json!({"resource": "file:///a", "version_path": "copy"})
            ),
            Some("file:///a")
        );
        assert_eq!(
            subject("os.deleted_item", "$I", &json!({"original_path": "D:/a"})),
            Some("D:/a")
        );
    }

    #[test]
    fn newest_sort_respects_offsets_and_missing_dates() {
        assert!(
            parse_timestamp("2025-01-01T10:00:00+04:00")
                < parse_timestamp("2025-01-01T08:00:00Z")
        );
        assert!(parse_timestamp("").is_none());
    }
}
