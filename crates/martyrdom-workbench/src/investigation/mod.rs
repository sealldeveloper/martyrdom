//! Headless investigation techniques over an immutable case index snapshot.
//!
//! Deliberately free of any GUI or HTTP dependencies; shared by Martyrdom Desktop
//! and the `libmartyrdom` C ABI.

use crate::error::WorkbenchError;
use martyrdom_api::{
    NativeCore,
    models::{ArtifactQuery, FileQuery},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub mod conversations;
pub mod graph;
pub mod history;
pub mod notebook;
pub mod query;
pub mod report;
pub mod similarity;
pub mod timeline;

/// Maximum pages scanned per kind (files and artifacts).
pub const SNAPSHOT_MAX_PAGES: usize = 80;
/// Page size requested per page during snapshot loading.
pub const SNAPSHOT_PAGE_SIZE: u64 = 250;
/// Maximum serialized byte size of a single artifact's `attrs` blob.
pub const SNAPSHOT_MAX_ITEM_ATTR_BYTES: usize = 65_536;
/// Maximum aggregate serialized byte budget for artifact `attrs` across the snapshot.
pub const SNAPSHOT_ATTR_BUDGET_BYTES: usize = 48usize << 20;

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvestigationItem {
    pub id: String,
    pub source: String,
    pub kind: String,
    pub title: String,
    pub path: String,
    pub time: String,
    pub text: String,
    pub hash: String,
    pub parser: String,
    pub file_id: String,
    pub size: Option<u64>,
    pub deleted: bool,
    pub attrs: Value,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvestigationSnapshot {
    pub case_id: String,
    pub rows: Vec<InvestigationItem>,
    pub partial: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvestigationItemPage {
    pub items: Vec<InvestigationItem>,
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
    pub partial: bool,
}

impl InvestigationSnapshot {
    pub fn get_item(&self, source: &str, id: &str) -> Option<&InvestigationItem> {
        self.rows
            .iter()
            .find(|item| item.source == source && item.id == id)
    }

    pub fn page_items(&self, offset: usize, limit: usize) -> InvestigationItemPage {
        let total = self.rows.len();
        let start = offset.min(total);
        let end = start.saturating_add(limit).min(total);
        InvestigationItemPage {
            items: self.rows[start..end].to_vec(),
            total,
            offset,
            limit,
            partial: self.partial,
        }
    }
}

/// Truncates `s` to at most `n` UTF-8 bytes at a valid character boundary.
pub fn limited(s: &str, n: usize) -> String {
    s[..s.floor_char_boundary(n)].to_string()
}

/// Loads a bounded, immutable investigation snapshot from `core` for `case_id`.
///
/// Scans up to 80 pages (250 items/page) of files and up to 80 pages (250 items/page)
/// of artifacts, enforcing a 64 KiB per-item and 48 MiB aggregate attribute budget.
pub fn load_snapshot(core: &NativeCore, case_id: &str) -> Result<InvestigationSnapshot, String> {
    load_snapshot_cancellable(core, case_id, None).map_err(|e| e.to_string())
}

/// Cancellable variant of [`load_snapshot`] returning typed [`WorkbenchError`]s.
///
/// Checks `canceled` before each page of files and artifacts and returns
/// [`crate::WorkbenchErrorKind::Canceled`] immediately when triggered.
pub fn load_snapshot_cancellable(
    core: &NativeCore,
    case_id: &str,
    canceled: Option<&dyn Fn() -> bool>,
) -> Result<InvestigationSnapshot, WorkbenchError> {
    if canceled.is_some_and(|check| check()) {
        return Err(WorkbenchError::canceled());
    }
    let mut snap = InvestigationSnapshot {
        case_id: case_id.to_owned(),
        rows: Vec::new(),
        partial: false,
    };

    let mut cursor = None;
    for _ in 0..SNAPSHOT_MAX_PAGES {
        if canceled.is_some_and(|check| check()) {
            return Err(WorkbenchError::canceled());
        }
        let page = core.list_files(
            case_id,
            FileQuery {
                cursor: cursor.take(),
                limit: Some(SNAPSHOT_PAGE_SIZE),
                ..Default::default()
            },
        )?;
        for f in page.items {
            if f.case_id != case_id {
                return Err(WorkbenchError::conflict("Case changed during file scan"));
            }
            snap.rows.push(InvestigationItem {
                id: f.id.clone(),
                source: f.data_source_id,
                kind: "file".into(),
                title: f.name,
                path: f.path,
                time: f.modified_at.unwrap_or_default(),
                hash: f.hash.unwrap_or_default(),
                size: f.size,
                file_id: f.id,
                deleted: matches!(f.allocation.as_str(), "deleted" | "unallocated"),
                ..Default::default()
            });
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    snap.partial = cursor.is_some();

    cursor = None;
    let mut budget = SNAPSHOT_ATTR_BUDGET_BYTES;
    for _ in 0..SNAPSHOT_MAX_PAGES {
        if canceled.is_some_and(|check| check()) {
            return Err(WorkbenchError::canceled());
        }
        let page = core.list_artifacts(
            case_id,
            ArtifactQuery {
                cursor: cursor.take(),
                limit: Some(SNAPSHOT_PAGE_SIZE),
                ..Default::default()
            },
        )?;
        for mut a in page.items {
            if a.case_id != case_id {
                return Err(WorkbenchError::conflict(
                    "Case changed during artifact scan",
                ));
            }
            let mut attrs = a
                .details
                .get_mut("attributes")
                .map(Value::take)
                .unwrap_or(a.details);
            let bytes = serde_json::to_vec(&attrs)
                .map_err(|e| WorkbenchError::internal(e.to_string()))?
                .len();
            if bytes > SNAPSHOT_MAX_ITEM_ATTR_BYTES || budget < bytes {
                attrs = Value::Null;
                snap.partial = true;
            } else {
                budget -= bytes;
            }
            let text = limited(
                attrs["text"]
                    .as_str()
                    .or(attrs["body"].as_str())
                    .unwrap_or(&a.value),
                4096,
            );
            snap.rows.push(InvestigationItem {
                id: a.id,
                source: a.data_source_id,
                kind: a.artifact_type,
                title: limited(&a.title, 512),
                path: limited(attrs["source_path"].as_str().unwrap_or(&a.source), 2048),
                time: a.timestamp.unwrap_or_default(),
                text,
                hash: attrs["sha256"].as_str().unwrap_or_default().into(),
                parser: a.parser_id,
                file_id: a.file_id.unwrap_or_default(),
                size: attrs["size"].as_u64(),
                deleted: attrs["deleted"].as_bool().unwrap_or(false),
                attrs,
            });
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    snap.partial |= cursor.is_some();
    Ok(snap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_item_and_page_items() {
        let snap = InvestigationSnapshot {
            case_id: "case-1".into(),
            rows: vec![
                InvestigationItem {
                    id: "item-1".into(),
                    source: "src-a".into(),
                    title: "First".into(),
                    ..Default::default()
                },
                InvestigationItem {
                    id: "item-2".into(),
                    source: "src-a".into(),
                    title: "Second".into(),
                    ..Default::default()
                },
                InvestigationItem {
                    id: "item-1".into(),
                    source: "src-b".into(),
                    title: "Third".into(),
                    ..Default::default()
                },
            ],
            partial: true,
        };

        assert_eq!(snap.get_item("src-b", "item-1").unwrap().title, "Third");
        assert!(snap.get_item("src-b", "item-2").is_none());

        let page = snap.page_items(1, 2);
        assert_eq!(page.total, 3);
        assert_eq!(page.offset, 1);
        assert_eq!(page.limit, 2);
        assert!(page.partial);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].title, "Second");
        assert_eq!(page.items[1].title, "Third");

        let past_end = snap.page_items(10, 5);
        assert_eq!(past_end.total, 3);
        assert_eq!(past_end.offset, 10);
        assert_eq!(past_end.limit, 5);
        assert!(past_end.items.is_empty());
    }
}
