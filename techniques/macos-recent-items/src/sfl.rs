//! Parser for macOS Shared File List (`*.sfl2` / `*.sfl3`) NSKeyedArchiver plists.

use std::sync::atomic::{AtomicBool, Ordering};

use plist::{Dictionary, Value};

use crate::{
    PluginError,
    bookmark::{extract_bookmark_info, file_url_to_path},
    path_basename,
    time::parse_plist_timestamp,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SflRecord {
    pub list_category: String,
    pub item_name: Option<String>,
    pub uuid: Option<String>,
    pub url: Option<String>,
    pub path: Option<String>,
    pub volume_name: Option<String>,
    pub visibility: Option<i64>,
    pub timestamp: Option<String>,
    pub extracted_urls: Vec<String>,
}

#[derive(Debug, Default)]
pub struct SflParseResult {
    pub records: Vec<SflRecord>,
    pub warnings: u64,
    pub truncated: bool,
}

/// Derive a human-readable Shared File List category from the filename/path.
/// Examples:
/// - `com.apple.LSSharedFileList.FavoriteServers.sfl2` -> `FavoriteServers`
/// - `com.apple.LSSharedFileList.RecentDocuments.sfl3` -> `RecentDocuments`
/// - `com.apple.LSSharedFileList.ApplicationRecentDocuments/com.apple.textedit.sfl2` -> `ApplicationRecentDocuments`
pub fn infer_sfl_category(source_path: &str) -> String {
    let normalized = source_path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    if lower.contains("applicationrecentdocuments/") {
        return "ApplicationRecentDocuments".to_owned();
    }

    let base = path_basename(source_path);
    let stem = base
        .strip_suffix(".sfl3")
        .or_else(|| base.strip_suffix(".sfl2"))
        .or_else(|| base.strip_suffix(".SFL3"))
        .or_else(|| base.strip_suffix(".SFL2"))
        .unwrap_or(base);

    if let Some(after) = stem.strip_prefix("com.apple.LSSharedFileList.") {
        if !after.is_empty() {
            return after.to_owned();
        }
    }
    if let Some(last_dot) = stem.rsplit('.').next() {
        if !last_dot.is_empty() {
            return last_dot.to_owned();
        }
    }
    "SharedFileList".to_owned()
}

fn resolve_uid<'a>(objects: &'a [Value], val: &'a Value) -> Option<&'a Value> {
    match val {
        Value::Uid(uid) => objects.get(uid.get() as usize),
        other => Some(other),
    }
}

fn resolve_string(objects: &[Value], val: &Value) -> Option<String> {
    resolve_string_bounded(objects, val, 0)
}

fn resolve_string_bounded(objects: &[Value], val: &Value, depth: u8) -> Option<String> {
    if depth > 8 {
        return None;
    }
    let target = resolve_uid(objects, val)?;
    match target {
        Value::String(s) if s != "$null" && !s.is_empty() => Some(s.clone()),
        Value::Dictionary(d) => {
            if let Some(ns) = d
                .get("NS.string")
                .and_then(|v| resolve_string_bounded(objects, v, depth + 1))
            {
                return Some(ns);
            }
            None
        }
        _ => None,
    }
}

fn resolve_data<'a>(objects: &'a [Value], val: &'a Value) -> Option<&'a [u8]> {
    resolve_data_bounded(objects, val, 0)
}

fn resolve_data_bounded<'a>(objects: &'a [Value], val: &'a Value, depth: u8) -> Option<&'a [u8]> {
    if depth > 8 {
        return None;
    }
    let target = resolve_uid(objects, val)?;
    match target {
        Value::Data(bytes) => Some(bytes.as_slice()),
        Value::Dictionary(d) => {
            if let Some(inner) = d.get("NS.data") {
                return resolve_data_bounded(objects, inner, depth + 1);
            }
            None
        }
        _ => None,
    }
}

fn resolve_nsurl(objects: &[Value], val: &Value, depth: u8) -> Option<String> {
    if depth > 6 {
        return None;
    }
    let target = resolve_uid(objects, val)?;
    match target {
        Value::String(s) if s != "$null" && !s.is_empty() => Some(s.clone()),
        Value::Dictionary(d) => {
            let rel = d
                .get("NS.relative")
                .and_then(|v| resolve_string(objects, v));
            let base = d
                .get("NS.base")
                .and_then(|v| resolve_nsurl(objects, v, depth + 1));
            match (base, rel) {
                (Some(b), Some(r)) => {
                    if r.contains("://") {
                        Some(r)
                    } else {
                        Some(format!("{}/{}", b.trim_end_matches('/'), r.trim_start_matches('/')))
                    }
                }
                (None, Some(r)) => Some(r),
                (Some(b), None) => Some(b),
                (None, None) => None,
            }
        }
        _ => None,
    }
}

/// Extract a key-value map from an NSKeyedArchiver NSDictionary (`NS.keys` + `NS.objects`) or plain dict.
fn decode_archived_dict<'a>(
    objects: &'a [Value],
    val: &'a Value,
) -> Vec<(String, &'a Value)> {
    let Some(Value::Dictionary(dict)) = resolve_uid(objects, val) else {
        return Vec::new();
    };
    if let (Some(Value::Array(keys)), Some(Value::Array(vals))) =
        (dict.get("NS.keys"), dict.get("NS.objects"))
    {
        let mut out = Vec::with_capacity(keys.len().min(vals.len()));
        for (k, v) in keys.iter().zip(vals.iter()) {
            if let Some(key_str) = resolve_string(objects, k) {
                out.push((key_str, v));
            }
        }
        out
    } else {
        dict.iter().map(|(k, v)| (k.clone(), v)).collect()
    }
}

fn decode_archived_array<'a>(objects: &'a [Value], val: &'a Value) -> Vec<&'a Value> {
    let Some(target) = resolve_uid(objects, val) else {
        return Vec::new();
    };
    match target {
        Value::Array(arr) => arr.iter().collect(),
        Value::Dictionary(dict) => {
            if let Some(Value::Array(arr)) = dict.get("NS.objects") {
                arr.iter().collect()
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

fn extract_item_from_entries(
    objects: &[Value],
    entries: &[(String, &Value)],
    list_category: &str,
) -> Option<SflRecord> {
    let mut item_name: Option<String> = None;
    let mut uuid: Option<String> = None;
    let mut url: Option<String> = None;
    let mut path: Option<String> = None;
    let mut volume_name: Option<String> = None;
    let mut visibility: Option<i64> = None;
    let mut timestamp: Option<String> = None;
    let mut extracted_urls: Vec<String> = Vec::new();

    for (key, val) in entries {
        match key.as_str() {
            "Name" | "name" => {
                if item_name.is_none() {
                    item_name = resolve_string(objects, val);
                }
            }
            "uuid" | "UUID" => {
                if uuid.is_none() {
                    uuid = resolve_string(objects, val);
                }
            }
            "visibility" | "Visibility" => {
                if let Some(Value::Integer(i)) = resolve_uid(objects, val) {
                    visibility = i.as_signed();
                }
            }
            "URL" | "url" => {
                if let Some(u) = resolve_nsurl(objects, val, 0) {
                    if !extracted_urls.contains(&u) {
                        extracted_urls.push(u.clone());
                    }
                    if path.is_none() && u.starts_with("file://") {
                        path = file_url_to_path(&u);
                    }
                    if url.is_none() {
                        url = Some(u);
                    }
                }
            }
            "Bookmark" | "bookmark" => {
                // Bookmark can be Data directly, or an NSArray of Data blobs, or a Dict with NS.data.
                if let Some(bytes) = resolve_data(objects, val) {
                    merge_bookmark(
                        bytes,
                        &mut url,
                        &mut path,
                        &mut volume_name,
                        &mut timestamp,
                        &mut extracted_urls,
                    );
                } else {
                    for elem in decode_archived_array(objects, val) {
                        if let Some(bytes) = resolve_data(objects, elem) {
                            merge_bookmark(
                                bytes,
                                &mut url,
                                &mut path,
                                &mut volume_name,
                                &mut timestamp,
                                &mut extracted_urls,
                            );
                        }
                    }
                }
            }
            "CustomItemProperties" => {
                // Sometimes holds timestamps or extra metadata in nested dicts.
                for (ck, cv) in decode_archived_dict(objects, val) {
                    if timestamp.is_none()
                        && (ck.contains("Date") || ck.contains("Time") || ck.contains("date"))
                    {
                        if let Some(resolved) = resolve_uid(objects, cv) {
                            timestamp = parse_plist_timestamp(resolved);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if item_name.is_none() && url.is_none() && path.is_none() && uuid.is_none() {
        return None;
    }

    Some(SflRecord {
        list_category: list_category.to_owned(),
        item_name,
        uuid,
        url,
        path,
        volume_name,
        visibility,
        timestamp,
        extracted_urls,
    })
}

fn merge_bookmark(
    bytes: &[u8],
    url: &mut Option<String>,
    path: &mut Option<String>,
    volume_name: &mut Option<String>,
    timestamp: &mut Option<String>,
    extracted_urls: &mut Vec<String>,
) {
    let bm = extract_bookmark_info(bytes);
    if url.is_none() {
        *url = bm.url;
    }
    if path.is_none() {
        *path = bm.path;
    }
    if volume_name.is_none() {
        *volume_name = bm.volume_name;
    }
    if timestamp.is_none() {
        *timestamp = bm.creation_timestamp;
    }
    for u in bm.extracted_urls {
        if !extracted_urls.contains(&u) {
            extracted_urls.push(u);
        }
    }
}

fn extract_root_items<'a>(objects: &'a [Value], top: &'a Dictionary) -> Vec<&'a Value> {
    let Some(root_val) = top.get("root") else {
        return Vec::new();
    };
    let root_entries = decode_archived_dict(objects, root_val);
    for (k, v) in root_entries {
        if k == "items" {
            return decode_archived_array(objects, v);
        }
    }
    Vec::new()
}

/// Parse an NSKeyedArchiver `.sfl2` or `.sfl3` plist.
pub fn parse_sfl(
    root: &Value,
    source_path: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<SflParseResult, PluginError> {
    let dict = root.as_dictionary().ok_or(PluginError::Malformed(
        "Shared File List root is not a dictionary",
    ))?;

    let objects = dict
        .get("$objects")
        .and_then(Value::as_array)
        .ok_or(PluginError::Malformed(
            "Shared File List missing NSKeyedArchiver $objects table",
        ))?;

    let list_category = infer_sfl_category(source_path);
    let mut result = SflParseResult::default();

    // Primary path: walk $top.root -> items array.
    let mut items = Vec::new();
    if let Some(top) = dict.get("$top").and_then(Value::as_dictionary) {
        items = extract_root_items(objects, top);
    }

    if !items.is_empty() {
        for item_ref in items {
            if cancelled.load(Ordering::Relaxed) {
                return Err(PluginError::Cancelled);
            }
            let entries = decode_archived_dict(objects, item_ref);
            if let Some(rec) = extract_item_from_entries(objects, &entries, &list_category) {
                if result.records.len() >= max_records {
                    result.truncated = true;
                    break;
                }
                result.records.push(rec);
            } else {
                result.warnings += 1;
            }
        }
        return Ok(result);
    }

    // Fallback path: scan $objects directly for item-like dictionaries containing Name/Bookmark/URL.
    for obj in objects {
        if cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let entries = decode_archived_dict(objects, obj);
        let has_item_key = entries
            .iter()
            .any(|(k, _)| matches!(k.as_str(), "Bookmark" | "bookmark" | "URL" | "url"));
        if !has_item_key {
            continue;
        }
        if let Some(rec) = extract_item_from_entries(objects, &entries, &list_category) {
            if result.records.len() >= max_records {
                result.truncated = true;
                break;
            }
            result.records.push(rec);
        }
    }

    Ok(result)
}
