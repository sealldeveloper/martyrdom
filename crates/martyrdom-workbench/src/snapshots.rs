//! Headless two-source snapshot comparison engine.
//! Compares two indexed data sources, never live files on the investigator's host.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::WorkbenchError;
use martyrdom_api::{NativeCore, models::FileQuery};
use serde::Serialize;

pub const MAX_FILES_PER_SOURCE: usize = 100_000;
const CATALOG_MEMORY_BUDGET: usize = 64 << 20;

#[derive(Debug, Default)]
struct Entry {
    id: String,
    size: Option<u64>,
    modified: Option<String>,
    hash: Option<String>,
    allocation: String,
}

type Index = BTreeMap<String, Vec<Entry>>;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotDifference {
    pub path: String,
    pub change: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotComparison {
    pub case_id: String,
    pub source_a: String,
    pub source_b: String,
    pub differences: Vec<SnapshotDifference>,
    pub total_paths: usize,
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
    pub matching: usize,
    pub unverified: usize,
    pub ambiguous: usize,
}

fn change(a: &[Entry], b: &[Entry]) -> String {
    let (x, y) = match (a, b) {
        ([], [_]) => return "Added".into(),
        ([_], []) => return "Removed".into(),
        ([x], [y]) => (x, y),
        _ => return "Ambiguous path".into(),
    };
    // Keep every changed field searchable, even when size and digest both differ.
    let mut changes = Vec::with_capacity(4);
    if x.allocation != y.allocation {
        changes.push("Allocation changed");
    }
    if x.size != y.size {
        changes.push(if x.size.is_some() && y.size.is_some() {
            "Size changed"
        } else {
            "Size availability changed"
        });
    }
    let hashes = x
        .hash
        .as_deref()
        .zip(y.hash.as_deref())
        .filter(|(l, r)| !l.is_empty() && !r.is_empty());
    if let Some((l, r)) = hashes
        && !l.eq_ignore_ascii_case(r)
    {
        changes.push("Digest changed");
    }
    if x.modified != y.modified {
        if let (Some(left), Some(right)) = (&x.modified, &y.modified) {
            match (
                chrono::DateTime::parse_from_rfc3339(left),
                chrono::DateTime::parse_from_rfc3339(right),
            ) {
                (Ok(a), Ok(b)) if a == b => (),
                (Ok(_), Ok(_)) => changes.push("Timestamp changed"),
                _ => changes.push("Timestamp text differs · instant unverified"),
            }
        } else {
            changes.push("Timestamp availability changed");
        }
    }
    if changes.is_empty() {
        return if hashes.is_some() {
            "Matching digest"
        } else {
            "Content unverified"
        }
        .into();
    }
    changes.join(" · ")
}

fn index(
    core: &NativeCore,
    case: &str,
    source: &str,
    canceled: Option<&dyn Fn() -> bool>,
) -> Result<Index, WorkbenchError> {
    let mut rows = Index::new();
    let mut cursor = None;
    let mut page_num = 1u64;
    let mut seen = BTreeSet::new();
    let mut expected = None;
    let mut budget = CATALOG_MEMORY_BUDGET;
    loop {
        if canceled.is_some_and(|check| check()) {
            return Err(WorkbenchError::canceled());
        }
        let page = core.list_files(
            case,
            FileQuery {
                data_source_id: Some(source.into()),
                kind: Some("file".into()),
                page: Some(page_num),
                limit: Some(500),
                cursor,
                ..Default::default()
            },
        )?;
        if page.total > MAX_FILES_PER_SOURCE as u64 {
            return Err(WorkbenchError::payload_too_large(
                "Comparison supports up to 100,000 files per source",
            ));
        }
        if *expected.get_or_insert((page.total, page.as_of_watermark))
            != (page.total, page.as_of_watermark)
        {
            return Err(WorkbenchError::conflict(
                "Catalog changed during comparison; refresh and retry",
            ));
        }
        if page.items.is_empty() && page.next_cursor.is_some() {
            return Err(WorkbenchError::conflict("Incomplete file page"));
        }
        for f in page.items {
            if f.case_id != case
                || f.data_source_id != source
                || !seen.insert(f.id.clone())
                || seen.len() > MAX_FILES_PER_SOURCE
            {
                return Err(WorkbenchError::conflict(
                    "Unexpected scope or duplicate file ID",
                ));
            }
            budget = budget
                .checked_sub(
                    f.path.len()
                        + f.id.len()
                        + f.hash.as_ref().map_or(0, String::len)
                        + f.modified_at.as_ref().map_or(0, String::len),
                )
                .ok_or_else(|| WorkbenchError::payload_too_large("Catalog memory limit"))?;
            rows.entry(f.path).or_default().push(Entry {
                id: f.id,
                size: f.size,
                modified: f.modified_at,
                hash: f.hash,
                allocation: f.allocation,
            });
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            if seen.len() as u64 != page.total {
                return Err(WorkbenchError::conflict(
                    "Incomplete file listing; comparison withheld",
                ));
            }
            return Ok(rows);
        }
        page_num = page_num
            .checked_add(1)
            .ok_or_else(|| WorkbenchError::internal("Catalog pagination overflow"))?;
    }
}

fn describe(entries: &[Entry]) -> String {
    match entries {
        [] => "absent".into(),
        [e] => format!(
            "{} · {} · {} bytes · {} · {}",
            e.id,
            e.allocation,
            e.size.map_or_else(|| "?".into(), |s| s.to_string()),
            e.modified.as_deref().unwrap_or("no modified time"),
            e.hash.as_deref().unwrap_or("no digest")
        ),
        _ => format!("{} entries at this path", entries.len()),
    }
}

pub fn run(
    core: &NativeCore,
    case_id: &str,
    source_a: &str,
    source_b: &str,
) -> Result<SnapshotComparison, String> {
    run_cancellable(core, case_id, source_a, source_b, None).map_err(|e| e.to_string())
}

pub fn run_cancellable(
    core: &NativeCore,
    case_id: &str,
    source_a: &str,
    source_b: &str,
    canceled: Option<&dyn Fn() -> bool>,
) -> Result<SnapshotComparison, WorkbenchError> {
    if canceled.is_some_and(|check| check()) {
        return Err(WorkbenchError::canceled());
    }
    if case_id.is_empty() || source_a.is_empty() || source_b.is_empty() {
        return Err(WorkbenchError::invalid_arg(
            "Select a case and two data sources",
        ));
    }
    if source_a == source_b {
        return Err(WorkbenchError::invalid_arg("Select two different sources"));
    }
    let a = index(core, case_id, source_a, canceled)?;
    let b = index(core, case_id, source_b, canceled)?;
    if canceled.is_some_and(|check| check()) {
        return Err(WorkbenchError::canceled());
    }
    let paths: BTreeSet<_> = a.keys().chain(b.keys()).collect();
    let mut differences = Vec::with_capacity(paths.len());
    let mut added = 0usize;
    let mut removed = 0usize;
    let mut changed = 0usize;
    let mut matching = 0usize;
    let mut unverified = 0usize;
    let mut ambiguous = 0usize;
    for path in paths {
        let left = a.get(path).map_or(&[][..], Vec::as_slice);
        let right = b.get(path).map_or(&[][..], Vec::as_slice);
        let status = change(left, right);
        match status.as_str() {
            "Added" => added += 1,
            "Removed" => removed += 1,
            "Matching digest" => matching += 1,
            "Content unverified" => unverified += 1,
            "Ambiguous path" => ambiguous += 1,
            _ => changed += 1,
        }
        differences.push(SnapshotDifference {
            path: path.clone(),
            change: status,
            detail: format!("Before: {}\nAfter: {}", describe(left), describe(right)),
        });
    }
    let total_paths = differences.len();
    Ok(SnapshotComparison {
        case_id: case_id.to_owned(),
        source_a: source_a.to_owned(),
        source_b: source_b.to_owned(),
        differences,
        total_paths,
        added,
        removed,
        changed,
        matching,
        unverified,
        ambiguous,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_timestamp_instants_without_assuming_a_zone() {
        let entry = |time: &str| Entry {
            modified: Some(time.into()),
            hash: Some("abcd".into()),
            ..Default::default()
        };
        let before = [entry("2026-02-01T23:30:00.100Z")];
        let equivalent = [entry("2026-02-02T00:30:00.1+01:00")];
        assert_eq!(change(&before, &equivalent), "Matching digest");
        assert!(describe(&equivalent).contains("00:30:00.1+01:00"));
        assert_eq!(
            change(&before, &[entry("2026-02-01T23:30:00.101Z")]),
            "Timestamp changed"
        );
        assert_eq!(
            change(&before, &[entry("2026-02-01T23:30:00.100")]),
            "Timestamp text differs · instant unverified"
        );
        assert_eq!(
            change(&before, &[Entry::default()]),
            "Timestamp availability changed"
        );
        let mut no_hash = equivalent;
        no_hash[0].hash = None;
        assert_eq!(change(&before, &no_hash), "Content unverified");
    }

    #[test]
    fn simultaneous_changes_are_searchable() {
        let entry = |size, hash: &str, allocation: &str, time: &str| Entry {
            size,
            hash: Some(hash.into()),
            allocation: allocation.into(),
            modified: Some(time.into()),
            ..Default::default()
        };
        let before = [entry(Some(5), "aaaa", "allocated", "2026-01-01T00:00:00Z")];
        let after = [entry(Some(8), "bbbb", "deleted", "2026-01-02T00:00:00Z")];
        assert_eq!(
            change(&before, &after),
            "Allocation changed · Size changed · Digest changed · Timestamp changed"
        );
        let unknown = [entry(None, "aaaa", "allocated", "2026-01-01T00:00:00Z")];
        assert_eq!(change(&before, &unknown), "Size availability changed");
    }

    #[test]
    fn distinguishes_absence_from_unknown_content() {
        let file = |s: &str| Entry {
            hash: Some(s.into()),
            ..Default::default()
        };
        assert_eq!(change(&[], &[file("x")]), "Added");
        assert_eq!(change(&[file("x")], &[]), "Removed");
        assert_eq!(change(&[file("")], &[file("")]), "Content unverified");
        assert_eq!(change(&[file("a")], &[file("b")]), "Digest changed");
        assert_eq!(change(&[file("a")], &[file("A")]), "Matching digest");
        assert_eq!(change(&[file("a"), file("b")], &[]), "Ambiguous path");
    }
}
