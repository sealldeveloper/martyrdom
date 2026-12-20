//! Sublime Text `Session.sublime_session` and `Auto Save Session.sublime_session` parser.

use std::sync::atomic::AtomicBool;

use serde_json::Value;

use crate::{
    PluginError, check_cancelled,
    text::{MAX_SCRATCH_CONTENT_BYTES, truncate_utf8_bytes},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SublimeBufferTab {
    pub window_index: usize,
    pub buffer_index: usize,
    pub file_path: Option<String>,
    pub syntax: Option<String>,
    pub tab_name: Option<String>,
    pub contents: Option<String>,
    pub content_bytes: Option<usize>,
    pub total_content_bytes: Option<usize>,
    pub content_truncated: bool,
    pub is_unsaved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SublimeHistoryTab {
    pub window_index: Option<usize>,
    pub entry_kind: &'static str,
    pub path: String,
    pub index: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SublimeSearchEntry {
    pub window_index: Option<usize>,
    pub entry_type: &'static str,
    pub query: String,
    pub index: usize,
}

#[derive(Debug, Default)]
pub struct SublimeSessionResult {
    pub buffers: Vec<SublimeBufferTab>,
    pub history_tabs: Vec<SublimeHistoryTab>,
    pub searches: Vec<SublimeSearchEntry>,
    pub warnings: u64,
    pub truncated: bool,
}

pub fn parse_sublime_session(
    text: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<SublimeSessionResult, PluginError> {
    check_cancelled(cancelled)?;
    let root: Value = serde_json::from_str(text)
        .map_err(|_| PluginError::Malformed("invalid Sublime Text session JSON"))?;
    let Some(obj) = root.as_object() else {
        return Err(PluginError::Malformed(
            "Sublime Text session root must be a JSON object",
        ));
    };

    let mut result = SublimeSessionResult::default();
    let mut emitted = 0usize;

    // Top-level histories (present in some Sublime Text builds).
    extract_string_history(
        obj.get("folder_history"),
        None,
        "folder_history",
        max_records,
        &mut emitted,
        &mut result,
    );
    extract_string_history(
        obj.get("file_history"),
        None,
        "file_history",
        max_records,
        &mut emitted,
        &mut result,
    );
    if let Some(find_state) = obj.get("find_state") {
        extract_find_state(find_state, None, max_records, &mut emitted, &mut result);
    }

    if let Some(windows) = obj.get("windows").and_then(Value::as_array) {
        for (win_idx, win) in windows.iter().enumerate() {
            check_cancelled(cancelled)?;
            if result.truncated {
                break;
            }
            let Some(win_obj) = win.as_object() else {
                result.warnings += 1;
                continue;
            };

            if let Some(buffers) = win_obj.get("buffers").and_then(Value::as_array) {
                for (buf_idx, buf) in buffers.iter().enumerate() {
                    check_cancelled(cancelled)?;
                    if emitted >= max_records {
                        result.truncated = true;
                        break;
                    }
                    let Some(buf_obj) = buf.as_object() else {
                        result.warnings += 1;
                        continue;
                    };

                    let file_path = buf_obj
                        .get("file")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);

                    let settings = buf_obj.get("settings").and_then(Value::as_object);
                    let syntax = settings
                        .and_then(|s| s.get("syntax"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let tab_name = settings
                        .and_then(|s| s.get("name"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);

                    let raw_contents = buf_obj.get("contents").and_then(Value::as_str);
                    if file_path.is_none() && raw_contents.is_none() && tab_name.is_none() {
                        continue;
                    }

                    let (contents, content_bytes, total_content_bytes, content_truncated) =
                        match raw_contents {
                            Some(raw) => {
                                let (bounded, trunc) =
                                    truncate_utf8_bytes(raw, MAX_SCRATCH_CONTENT_BYTES);
                                let len = bounded.len();
                                (Some(bounded), Some(len), Some(raw.len()), trunc)
                            }
                            None => (None, None, None, false),
                        };

                    let is_unsaved = contents.is_some();
                    result.buffers.push(SublimeBufferTab {
                        window_index: win_idx,
                        buffer_index: buf_idx,
                        file_path,
                        syntax,
                        tab_name,
                        contents,
                        content_bytes,
                        total_content_bytes,
                        content_truncated,
                        is_unsaved,
                    });
                    emitted += 1;
                }
            }

            if result.truncated {
                break;
            }

            extract_string_history(
                win_obj.get("folder_history"),
                Some(win_idx),
                "folder_history",
                max_records,
                &mut emitted,
                &mut result,
            );
            extract_string_history(
                win_obj.get("file_history"),
                Some(win_idx),
                "file_history",
                max_records,
                &mut emitted,
                &mut result,
            );
            if let Some(find_state) = win_obj.get("find_state") {
                extract_find_state(
                    find_state,
                    Some(win_idx),
                    max_records,
                    &mut emitted,
                    &mut result,
                );
            }
        }
    }

    Ok(result)
}

fn extract_string_history(
    value: Option<&Value>,
    window_index: Option<usize>,
    entry_kind: &'static str,
    max_records: usize,
    emitted: &mut usize,
    result: &mut SublimeSessionResult,
) {
    let Some(arr) = value.and_then(Value::as_array) else {
        return;
    };
    for (idx, item) in arr.iter().enumerate() {
        if *emitted >= max_records {
            result.truncated = true;
            return;
        }
        if let Some(path) = item.as_str().filter(|s| !s.is_empty()) {
            result.history_tabs.push(SublimeHistoryTab {
                window_index,
                entry_kind,
                path: path.to_owned(),
                index: idx,
            });
            *emitted += 1;
        }
    }
}

fn extract_find_state(
    find_state: &Value,
    window_index: Option<usize>,
    max_records: usize,
    emitted: &mut usize,
    result: &mut SublimeSessionResult,
) {
    let Some(obj) = find_state.as_object() else {
        return;
    };
    for (field, entry_type) in [
        ("find_history", "find"),
        ("replace_history", "replace"),
    ] {
        let Some(arr) = obj.get(field).and_then(Value::as_array) else {
            continue;
        };
        for (idx, item) in arr.iter().enumerate() {
            if *emitted >= max_records {
                result.truncated = true;
                return;
            }
            if let Some(query) = item.as_str().filter(|s| !s.is_empty()) {
                result.searches.push(SublimeSearchEntry {
                    window_index,
                    entry_type,
                    query: query.to_owned(),
                    index: idx,
                });
                *emitted += 1;
            }
        }
    }
}
