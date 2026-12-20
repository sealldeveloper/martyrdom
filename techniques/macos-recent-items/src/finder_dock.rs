//! Parsers for macOS `com.apple.finder.plist` and `com.apple.dock.plist`.

use std::sync::atomic::{AtomicBool, Ordering};

use plist::Value;

use crate::{
    PluginError,
    bookmark::{extract_bookmark_info, file_url_to_path},
    time::{format_hfs_timestamp, parse_plist_timestamp},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinderRecentRecord {
    pub source_list: String,
    pub item_name: Option<String>,
    pub path: Option<String>,
    pub url: Option<String>,
    pub volume_name: Option<String>,
    pub timestamp: Option<String>,
    pub position_x: Option<String>,
    pub position_y: Option<String>,
}

#[derive(Debug, Default)]
pub struct FinderParseResult {
    pub records: Vec<FinderRecentRecord>,
    pub warnings: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockItemRecord {
    pub section: String,
    pub index: usize,
    pub file_label: Option<String>,
    pub bundle_identifier: Option<String>,
    pub url: Option<String>,
    pub path: Option<String>,
    pub tile_type: Option<String>,
    pub file_type: Option<i64>,
    pub guid: Option<i64>,
    pub timestamp: Option<String>,
}

#[derive(Debug, Default)]
pub struct DockParseResult {
    pub records: Vec<DockItemRecord>,
    pub warnings: u64,
    pub truncated: bool,
}

/// Parse `com.apple.finder.plist` recent folders, move/copy destinations, Go-To history,
/// and desktop volume positions.
pub fn parse_finder_plist(
    root: &Value,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<FinderParseResult, PluginError> {
    let dict = root.as_dictionary().ok_or(PluginError::Malformed(
        "Finder plist root is not a dictionary",
    ))?;

    let mut result = FinderParseResult::default();

    // 1. FXRecentFolders
    if let Some(folders) = dict.get("FXRecentFolders").and_then(Value::as_array) {
        for item in folders {
            if cancelled.load(Ordering::Relaxed) {
                return Err(PluginError::Cancelled);
            }
            let Some(entry) = item.as_dictionary() else {
                result.warnings += 1;
                continue;
            };
            let item_name = entry
                .get("name")
                .and_then(Value::as_string)
                .map(str::to_owned);
            let mut url = entry
                .get("file-data")
                .and_then(Value::as_dictionary)
                .and_then(|d| d.get("_CFURLString"))
                .and_then(Value::as_string)
                .map(str::to_owned);
            let mut path = url.as_deref().and_then(file_url_to_path);
            let mut volume_name = None;
            let mut timestamp = None;

            if let Some(bm_bytes) = entry
                .get("file-bookmark")
                .and_then(Value::as_data)
                .or_else(|| entry.get("file-data").and_then(Value::as_data))
            {
                let bm = extract_bookmark_info(bm_bytes);
                if url.is_none() {
                    url = bm.url;
                }
                if path.is_none() {
                    path = bm.path;
                }
                volume_name = bm.volume_name;
                timestamp = bm.creation_timestamp;
            }

            if item_name.is_none() && path.is_none() && url.is_none() {
                result.warnings += 1;
                continue;
            }
            if result.records.len() >= max_records {
                result.truncated = true;
                return Ok(result);
            }
            result.records.push(FinderRecentRecord {
                source_list: "FXRecentFolders".into(),
                item_name,
                path,
                url,
                volume_name,
                timestamp,
                position_x: None,
                position_y: None,
            });
        }
    }

    // 2. RecentMoveAndCopyDestinations
    if let Some(dests) = dict
        .get("RecentMoveAndCopyDestinations")
        .and_then(Value::as_array)
    {
        for item in dests {
            if cancelled.load(Ordering::Relaxed) {
                return Err(PluginError::Cancelled);
            }
            if let Some(raw) = item.as_string() {
                if raw.is_empty() {
                    continue;
                }
                if result.records.len() >= max_records {
                    result.truncated = true;
                    return Ok(result);
                }
                let (url, path) = if raw.contains("://") {
                    (Some(raw.to_owned()), file_url_to_path(raw))
                } else {
                    (None, Some(raw.to_owned()))
                };
                result.records.push(FinderRecentRecord {
                    source_list: "RecentMoveAndCopyDestinations".into(),
                    item_name: None,
                    path,
                    url,
                    volume_name: None,
                    timestamp: None,
                    position_x: None,
                    position_y: None,
                });
            }
        }
    }

    // 3. GoToField (last typed path in Finder Go To Folder)
    if let Some(go_to) = dict.get("GoToField").and_then(Value::as_string) {
        if !go_to.is_empty() {
            if result.records.len() >= max_records {
                result.truncated = true;
                return Ok(result);
            }
            result.records.push(FinderRecentRecord {
                source_list: "GoToField".into(),
                item_name: None,
                path: Some(go_to.to_owned()),
                url: None,
                volume_name: None,
                timestamp: None,
                position_x: None,
                position_y: None,
            });
        }
    }

    // 4. GoToFieldHistory
    if let Some(history) = dict.get("GoToFieldHistory").and_then(Value::as_array) {
        for item in history {
            if cancelled.load(Ordering::Relaxed) {
                return Err(PluginError::Cancelled);
            }
            if let Some(raw) = item.as_string() {
                if raw.is_empty() {
                    continue;
                }
                if result.records.len() >= max_records {
                    result.truncated = true;
                    return Ok(result);
                }
                result.records.push(FinderRecentRecord {
                    source_list: "GoToFieldHistory".into(),
                    item_name: None,
                    path: Some(raw.to_owned()),
                    url: None,
                    volume_name: None,
                    timestamp: None,
                    position_x: None,
                    position_y: None,
                });
            }
        }
    }

    // 5. FXDesktopVolumePositions
    if let Some(vols) = dict
        .get("FXDesktopVolumePositions")
        .and_then(Value::as_dictionary)
    {
        let mut keys: Vec<&String> = vols.keys().collect();
        keys.sort();
        for vol_key in keys {
            if cancelled.load(Ordering::Relaxed) {
                return Err(PluginError::Cancelled);
            }
            if result.records.len() >= max_records {
                result.truncated = true;
                return Ok(result);
            }
            let pos = vols.get(vol_key).and_then(Value::as_dictionary);
            let position_x = pos.and_then(|p| p.get("x")).and_then(value_to_num_str);
            let position_y = pos.and_then(|p| p.get("y")).and_then(value_to_num_str);

            // FXDesktopVolumePositions keys often look like "VolumeName_0x1.2345p+29" or "Macintosh HD".
            let clean_vol = vol_key
                .split_once("_0x")
                .map(|(name, _)| name.to_owned())
                .unwrap_or_else(|| vol_key.clone());

            result.records.push(FinderRecentRecord {
                source_list: "FXDesktopVolumePositions".into(),
                item_name: Some(vol_key.clone()),
                path: Some(format!("/Volumes/{clean_vol}")),
                url: None,
                volume_name: Some(clean_vol),
                timestamp: None,
                position_x,
                position_y,
            });
        }
    }

    Ok(result)
}

fn value_to_num_str(val: &Value) -> Option<String> {
    match val {
        Value::Real(f) => Some(format!("{f}")),
        Value::Integer(i) => i
            .as_signed()
            .map(|n| n.to_string())
            .or_else(|| i.as_unsigned().map(|n| n.to_string())),
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

/// Parse `com.apple.dock.plist` (`persistent-apps`, `persistent-others`, `recent-apps`).
pub fn parse_dock_plist(
    root: &Value,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<DockParseResult, PluginError> {
    let dict = root.as_dictionary().ok_or(PluginError::Malformed(
        "Dock plist root is not a dictionary",
    ))?;

    let mut result = DockParseResult::default();
    const SECTIONS: &[&str] = &["persistent-apps", "persistent-others", "recent-apps"];

    for section in SECTIONS {
        let Some(entries) = dict.get(*section).and_then(Value::as_array) else {
            continue;
        };
        for (idx, item) in entries.iter().enumerate() {
            if cancelled.load(Ordering::Relaxed) {
                return Err(PluginError::Cancelled);
            }
            let Some(entry) = item.as_dictionary() else {
                result.warnings += 1;
                continue;
            };
            let tile_type = entry
                .get("tile-type")
                .and_then(Value::as_string)
                .map(str::to_owned);
            let guid = entry
                .get("GUID")
                .and_then(Value::as_signed_integer);

            let tile_data = entry
                .get("tile-data")
                .and_then(Value::as_dictionary)
                .unwrap_or(entry);

            let file_label = tile_data
                .get("file-label")
                .and_then(Value::as_string)
                .map(str::to_owned);
            let bundle_identifier = tile_data
                .get("bundle-identifier")
                .and_then(Value::as_string)
                .map(str::to_owned);
            let file_type = tile_data
                .get("file-type")
                .and_then(Value::as_signed_integer);

            let mut url = tile_data
                .get("file-data")
                .and_then(Value::as_dictionary)
                .and_then(|d| d.get("_CFURLString"))
                .and_then(Value::as_string)
                .map(str::to_owned);
            let mut path = url.as_deref().and_then(file_url_to_path);

            let mut timestamp = tile_data
                .get("file-mod-date")
                .and_then(|v| {
                    v.as_signed_integer()
                        .and_then(format_hfs_timestamp)
                        .or_else(|| parse_plist_timestamp(v))
                })
                .or_else(|| {
                    tile_data.get("parent-mod-date").and_then(|v| {
                        v.as_signed_integer()
                            .and_then(format_hfs_timestamp)
                            .or_else(|| parse_plist_timestamp(v))
                    })
                });

            if let Some(book_bytes) = tile_data.get("book").and_then(Value::as_data) {
                let bm = extract_bookmark_info(book_bytes);
                if url.is_none() {
                    url = bm.url;
                }
                if path.is_none() {
                    path = bm.path;
                }
                if timestamp.is_none() {
                    timestamp = bm.creation_timestamp;
                }
            }

            if file_label.is_none()
                && bundle_identifier.is_none()
                && url.is_none()
                && path.is_none()
            {
                result.warnings += 1;
                continue;
            }

            if result.records.len() >= max_records {
                result.truncated = true;
                return Ok(result);
            }

            result.records.push(DockItemRecord {
                section: (*section).to_owned(),
                index: idx,
                file_label,
                bundle_identifier,
                url,
                path,
                tile_type,
                file_type,
                guid,
                timestamp,
            });
        }
    }

    Ok(result)
}
