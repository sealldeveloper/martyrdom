//! Headless investigation techniques over an immutable case index snapshot.
//!
//! Deliberately free of any GUI or HTTP dependencies; shared by Martyrdom Desktop
//! and the `libmartyrdom` C ABI.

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

/// Truncates `s` to at most `n` UTF-8 bytes at a valid character boundary.
pub fn limited(s: &str, n: usize) -> String {
    s[..s.floor_char_boundary(n)].to_string()
}

/// Loads a bounded, immutable investigation snapshot from `core` for `case_id`.
///
/// Scans up to 80 pages (250 items/page) of files and up to 80 pages (250 items/page)
/// of artifacts, enforcing a 64 KiB per-item and 48 MiB aggregate attribute budget.
pub fn load_snapshot(core: &NativeCore, case_id: &str) -> Result<InvestigationSnapshot, String> {
    let mut snap = InvestigationSnapshot {
        case_id: case_id.to_owned(),
        rows: Vec::new(),
        partial: false,
    };

    let mut cursor = None;
    for _ in 0..SNAPSHOT_MAX_PAGES {
        let page = core
            .list_files(
                case_id,
                FileQuery {
                    cursor: cursor.take(),
                    limit: Some(SNAPSHOT_PAGE_SIZE),
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
        for f in page.items {
            if f.case_id != case_id {
                return Err("Case changed during file scan".into());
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
        let page = core
            .list_artifacts(
                case_id,
                ArtifactQuery {
                    cursor: cursor.take(),
                    limit: Some(SNAPSHOT_PAGE_SIZE),
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
        for mut a in page.items {
            if a.case_id != case_id {
                return Err("Case changed during artifact scan".into());
            }
            let mut attrs = a
                .details
                .get_mut("attributes")
                .map(Value::take)
                .unwrap_or(a.details);
            let bytes = serde_json::to_vec(&attrs).map_err(|e| e.to_string())?.len();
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
