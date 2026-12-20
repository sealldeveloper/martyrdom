//! Notepad++ forensic parsers for `session.xml`, `config.xml`, and `backup/*`.

use std::sync::atomic::AtomicBool;

use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};

use crate::{
    PluginError, check_cancelled,
    text::{
        MAX_SCRATCH_CONTENT_BYTES, decode_scratch_buffer, parse_backup_filename_timestamp,
        parse_notepadpp_modif_timestamp, path_basename,
    },
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotepadSessionTab {
    pub filename: String,
    pub backup_file_path: Option<String>,
    pub timestamp: Option<String>,
    pub raw_timestamp: Option<String>,
    pub raw_timestamp_high: Option<String>,
    pub lang: Option<String>,
    pub first_visible_line: Option<i64>,
    pub start_func: Option<String>,
    pub encoding: Option<String>,
    pub view: String,
    pub is_unsaved_backup: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotepadSearchEntry {
    pub entry_type: &'static str,
    pub query: String,
    pub index: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotepadRecentFile {
    pub filename: String,
    pub index: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotepadBackupBuffer {
    pub backup_filename: String,
    pub original_name: Option<String>,
    pub timestamp: Option<String>,
    pub content: String,
    pub content_bytes: usize,
    pub total_bytes: usize,
    pub content_truncated: bool,
    pub encoding: &'static str,
}

#[derive(Debug, Default)]
pub struct NotepadSessionResult {
    pub tabs: Vec<NotepadSessionTab>,
    pub warnings: u64,
    pub truncated: bool,
}

#[derive(Debug, Default)]
pub struct NotepadConfigResult {
    pub searches: Vec<NotepadSearchEntry>,
    pub recent_files: Vec<NotepadRecentFile>,
    pub warnings: u64,
    pub truncated: bool,
}

fn attr_value(elem: &BytesStart<'_>, name: &str) -> Option<String> {
    for attr in elem.attributes().flatten() {
        let key: &str = attr.key.as_ref();
        if key.eq_ignore_ascii_case(name) {
            if let Ok(decoded) = attr.normalized_value(Default::default()) {
                return Some(decoded.into_owned());
            }
            return Some(attr.value.into_owned());
        }
    }
    None
}

fn non_empty(opt: Option<String>) -> Option<String> {
    opt.filter(|s| !s.is_empty())
}

pub fn looks_like_notepadpp_session_xml(text: &str) -> bool {
    text.contains("<NotepadPlus") && text.contains("<Session")
}

pub fn looks_like_notepadpp_config_xml(text: &str) -> bool {
    text.contains("<NotepadPlus")
        && (text.contains("<FindHistory")
            || text.contains("<History")
            || text.contains("<GUIConfigs"))
}

/// Parse Notepad++ `session.xml` extracting all `<File>` entries from `<mainView>` and `<subView>`.
pub fn parse_session_xml(
    xml: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<NotepadSessionResult, PluginError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = false;

    let mut result = NotepadSessionResult::default();
    let mut in_session = false;
    let mut current_view = "mainView".to_owned();
    let mut saw_notepad_root = false;

    loop {
        check_cancelled(cancelled)?;
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let name = e.name();
                let tag: &str = name.as_ref();
                if tag.eq_ignore_ascii_case("NotepadPlus") {
                    saw_notepad_root = true;
                } else if tag.eq_ignore_ascii_case("Session") {
                    in_session = true;
                } else if tag.eq_ignore_ascii_case("mainView") {
                    current_view = "mainView".to_owned();
                } else if tag.eq_ignore_ascii_case("subView") {
                    current_view = "subView".to_owned();
                } else if in_session && tag.eq_ignore_ascii_case("File") {
                    if result.tabs.len() >= max_records {
                        result.truncated = true;
                        break;
                    }
                    if let Some(tab) = parse_session_file_element(e, &current_view) {
                        result.tabs.push(tab);
                    } else {
                        result.warnings += 1;
                    }
                }
            }
            Ok(Event::Empty(ref e)) => {
                let name = e.name();
                let tag: &str = name.as_ref();
                if in_session && tag.eq_ignore_ascii_case("File") {
                    if result.tabs.len() >= max_records {
                        result.truncated = true;
                        break;
                    }
                    if let Some(tab) = parse_session_file_element(e, &current_view) {
                        result.tabs.push(tab);
                    } else {
                        result.warnings += 1;
                    }
                }
            }
            Ok(Event::End(ref e)) => {
                let name = e.name();
                let tag: &str = name.as_ref();
                if tag.eq_ignore_ascii_case("Session") {
                    in_session = false;
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => {
                result.warnings += 1;
                break;
            }
            _ => {}
        }
    }

    if !saw_notepad_root && result.tabs.is_empty() {
        return Err(PluginError::Malformed(
            "XML is not a Notepad++ session.xml document",
        ));
    }

    Ok(result)
}

fn parse_session_file_element(e: &BytesStart<'_>, view: &str) -> Option<NotepadSessionTab> {
    let filename = non_empty(attr_value(e, "filename"))?;
    let backup_file_path = non_empty(attr_value(e, "backupFilePath"));
    let raw_timestamp = non_empty(attr_value(e, "originalFileLastModifTimestamp"));
    let raw_timestamp_high = non_empty(attr_value(e, "originalFileLastModifTimestampHigh"));
    let timestamp = raw_timestamp
        .as_deref()
        .and_then(|low| parse_notepadpp_modif_timestamp(low, raw_timestamp_high.as_deref()))
        .or_else(|| {
            backup_file_path
                .as_deref()
                .and_then(|bp| parse_backup_filename_timestamp(path_basename(bp)).1)
        });
    let lang = non_empty(attr_value(e, "lang"));
    let first_visible_line = attr_value(e, "firstVisibleLine")
        .and_then(|v| v.trim().parse::<i64>().ok());
    let start_func = non_empty(attr_value(e, "startFunc"));
    let encoding = non_empty(attr_value(e, "encoding"));
    let is_unsaved_backup = backup_file_path.is_some();

    Some(NotepadSessionTab {
        filename,
        backup_file_path,
        timestamp,
        raw_timestamp,
        raw_timestamp_high,
        lang,
        first_visible_line,
        start_func,
        encoding,
        view: view.to_owned(),
        is_unsaved_backup,
    })
}

/// Parse Notepad++ `config.xml` extracting `<FindHistory>` find/replace queries and `<History>` recent files.
pub fn parse_config_xml(
    xml: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<NotepadConfigResult, PluginError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = false;

    let mut result = NotepadConfigResult::default();
    let mut in_find_history = false;
    let mut in_file_history = false;
    let mut saw_notepad_root = false;
    let mut emitted_count = 0usize;

    loop {
        check_cancelled(cancelled)?;
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let name = e.name();
                let tag: &str = name.as_ref();
                if tag.eq_ignore_ascii_case("NotepadPlus") {
                    saw_notepad_root = true;
                } else if tag.eq_ignore_ascii_case("FindHistory") {
                    in_find_history = true;
                } else if tag.eq_ignore_ascii_case("History") {
                    in_file_history = true;
                } else {
                    handle_config_leaf(
                        &tag,
                        e,
                        in_find_history,
                        in_file_history,
                        max_records,
                        &mut emitted_count,
                        &mut result,
                    );
                    if result.truncated {
                        break;
                    }
                }
            }
            Ok(Event::Empty(ref e)) => {
                let name = e.name();
                let tag: &str = name.as_ref();
                handle_config_leaf(
                    &tag,
                    e,
                    in_find_history,
                    in_file_history,
                    max_records,
                    &mut emitted_count,
                    &mut result,
                );
                if result.truncated {
                    break;
                }
            }
            Ok(Event::End(ref e)) => {
                let name = e.name();
                let tag: &str = name.as_ref();
                if tag.eq_ignore_ascii_case("FindHistory") {
                    in_find_history = false;
                } else if tag.eq_ignore_ascii_case("History") {
                    in_file_history = false;
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => {
                result.warnings += 1;
                break;
            }
            _ => {}
        }
    }

    if !saw_notepad_root && result.searches.is_empty() && result.recent_files.is_empty() {
        return Err(PluginError::Malformed(
            "XML is not a Notepad++ config.xml document",
        ));
    }

    Ok(result)
}

fn handle_config_leaf(
    tag: &str,
    e: &BytesStart<'_>,
    in_find_history: bool,
    in_file_history: bool,
    max_records: usize,
    emitted_count: &mut usize,
    result: &mut NotepadConfigResult,
) {
    if in_find_history && (tag.eq_ignore_ascii_case("Find") || tag.eq_ignore_ascii_case("Replace")) {
        if *emitted_count >= max_records {
            result.truncated = true;
            return;
        }
        if let Some(query) = non_empty(attr_value(e, "name")) {
            let entry_type = if tag.eq_ignore_ascii_case("Find") {
                "find"
            } else {
                "replace"
            };
            let index = result.searches.len();
            result.searches.push(NotepadSearchEntry {
                entry_type,
                query,
                index,
            });
            *emitted_count += 1;
        }
    } else if in_file_history && tag.eq_ignore_ascii_case("File") {
        if *emitted_count >= max_records {
            result.truncated = true;
            return;
        }
        if let Some(filename) = non_empty(attr_value(e, "filename")) {
            let index = result.recent_files.len();
            result.recent_files.push(NotepadRecentFile { filename, index });
            *emitted_count += 1;
        }
    }
}

/// Recover a Notepad++ unsaved scratch buffer from `Notepad++/backup/*`.
pub fn parse_backup_buffer(source_path: &str, bytes: &[u8]) -> NotepadBackupBuffer {
    let backup_filename = path_basename(source_path).to_owned();
    let (original_name, timestamp) = parse_backup_filename_timestamp(&backup_filename);
    let (content, encoding, content_truncated) =
        decode_scratch_buffer(bytes, MAX_SCRATCH_CONTENT_BYTES);
    let content_bytes = content.len();
    NotepadBackupBuffer {
        backup_filename,
        original_name,
        timestamp,
        content,
        content_bytes,
        total_bytes: bytes.len(),
        content_truncated,
        encoding: encoding.as_str(),
    }
}
