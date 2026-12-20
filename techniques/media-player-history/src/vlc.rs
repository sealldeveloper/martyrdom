//! VLC `vlc-qt-interface.ini` (`[RecentsMRL]`) and `ml.xspf` playlist parsers.

use std::sync::atomic::AtomicBool;

use quick_xml::{Reader, events::Event};

use crate::{
    PluginError, check_cancelled,
    util::{MediaSourceClassification, classify_media_location},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlcRecentEntry {
    pub index: usize,
    pub mrl: String,
    pub playback_position_ms: Option<i64>,
    pub classification: MediaSourceClassification,
}

#[derive(Debug, Default)]
pub struct VlcIniResult {
    pub entries: Vec<VlcRecentEntry>,
    pub warnings: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlcLibraryTrack {
    pub index: usize,
    pub location: String,
    pub title: Option<String>,
    pub duration_ms: Option<u64>,
    pub creator: Option<String>,
    pub album: Option<String>,
    pub classification: MediaSourceClassification,
}

#[derive(Debug, Default)]
pub struct VlcXspfResult {
    pub tracks: Vec<VlcLibraryTrack>,
    pub warnings: u64,
    pub truncated: bool,
}

/// Split a Qt QSettings INI string list (`list=...`) honoring quoted values and escapes.
pub fn parse_qt_ini_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("@Invalid()") {
        return Vec::new();
    }

    let mut items = Vec::new();
    let mut current = String::new();
    let mut chars = trimmed.chars().peekable();
    let mut in_quotes = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            match ch {
                '\\' => {
                    if let Some(next) = chars.next() {
                        match next {
                            '\\' => current.push('\\'),
                            '"' => current.push('"'),
                            'n' => current.push('\n'),
                            'r' => current.push('\r'),
                            't' => current.push('\t'),
                            other => {
                                current.push('\\');
                                current.push(other);
                            }
                        }
                    } else {
                        current.push('\\');
                    }
                }
                '"' => {
                    in_quotes = false;
                }
                other => current.push(other),
            }
        } else {
            match ch {
                '"' => {
                    in_quotes = true;
                }
                ',' => {
                    let item = current.trim().to_owned();
                    if !item.is_empty() {
                        items.push(item);
                    }
                    current.clear();
                }
                other => current.push(other),
            }
        }
    }

    let tail = current.trim().to_owned();
    if !tail.is_empty() {
        items.push(tail);
    }
    items
}

/// Parse VLC `vlc-qt-interface.ini` extracting `[RecentsMRL]` `list=` and `times=`.
pub fn parse_vlc_qt_interface_ini(
    text: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<VlcIniResult, PluginError> {
    let mut in_recents = false;
    let mut raw_list: Option<String> = None;
    let mut raw_times: Option<String> = None;
    let mut saw_any_section = false;

    for line in text.lines() {
        check_cancelled(cancelled)?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            saw_any_section = true;
            let section = &trimmed[1..trimmed.len() - 1];
            in_recents = section.eq_ignore_ascii_case("RecentsMRL");
            continue;
        }
        if in_recents {
            if let Some((key, val)) = trimmed.split_once('=') {
                let key_trim = key.trim();
                if key_trim.eq_ignore_ascii_case("list") {
                    raw_list = Some(val.trim().to_owned());
                } else if key_trim.eq_ignore_ascii_case("times") {
                    raw_times = Some(val.trim().to_owned());
                }
            }
        }
    }

    if !saw_any_section && raw_list.is_none() {
        return Err(PluginError::Malformed(
            "file does not look like a VLC vlc-qt-interface.ini configuration",
        ));
    }

    let mut result = VlcIniResult::default();
    let mrls = raw_list
        .as_deref()
        .map(parse_qt_ini_list)
        .unwrap_or_default();
    let times: Vec<Option<i64>> = raw_times
        .as_deref()
        .map(|s| {
            parse_qt_ini_list(s)
                .into_iter()
                .map(|t| t.parse::<i64>().ok().filter(|v| *v >= 0))
                .collect()
        })
        .unwrap_or_default();

    for (idx, mrl) in mrls.into_iter().enumerate() {
        check_cancelled(cancelled)?;
        if result.entries.len() >= max_records {
            result.truncated = true;
            break;
        }
        let playback_position_ms = times.get(idx).copied().flatten();
        let classification = classify_media_location(&mrl);
        result.entries.push(VlcRecentEntry {
            index: idx,
            mrl,
            playback_position_ms,
            classification,
        });
    }

    Ok(result)
}

/// Parse VLC media library `ml.xspf` extracting `<track>` entries.
pub fn parse_vlc_xspf(
    xml: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<VlcXspfResult, PluginError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = false;

    let mut result = VlcXspfResult::default();
    let mut saw_playlist = false;
    let mut in_track = false;
    let mut active_field: Option<String> = None;
    let mut text_buf = String::new();

    let mut cur_location: Option<String> = None;
    let mut cur_title: Option<String> = None;
    let mut cur_duration: Option<u64> = None;
    let mut cur_creator: Option<String> = None;
    let mut cur_album: Option<String> = None;

    loop {
        check_cancelled(cancelled)?;
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let name = e.name();
                let tag: &str = name.as_ref();
                let local = tag.rsplit(':').next().unwrap_or(tag);
                if local.eq_ignore_ascii_case("playlist") {
                    saw_playlist = true;
                } else if local.eq_ignore_ascii_case("track") {
                    in_track = true;
                    cur_location = None;
                    cur_title = None;
                    cur_duration = None;
                    cur_creator = None;
                    cur_album = None;
                } else if in_track
                    && matches!(
                        local.to_ascii_lowercase().as_str(),
                        "location" | "title" | "duration" | "creator" | "album"
                    )
                {
                    active_field = Some(local.to_ascii_lowercase());
                    text_buf.clear();
                }
            }
            Ok(Event::Text(ref e)) => {
                if active_field.is_some() {
                    text_buf.push_str(&e.xml10_content());
                }
            }
            Ok(Event::CData(ref e)) => {
                if active_field.is_some() {
                    text_buf.push_str(&e.xml10_content());
                }
            }
            Ok(Event::GeneralRef(ref e)) => {
                if active_field.is_some() {
                    if let Ok(Some(ch)) = e.resolve_char_ref() {
                        text_buf.push(ch);
                    } else {
                        match e.xml10_content().as_ref() {
                            "amp" => text_buf.push('&'),
                            "lt" => text_buf.push('<'),
                            "gt" => text_buf.push('>'),
                            "quot" => text_buf.push('"'),
                            "apos" => text_buf.push('\''),
                            other => {
                                text_buf.push('&');
                                text_buf.push_str(other);
                                text_buf.push(';');
                            }
                        }
                    }
                }
            }
            Ok(Event::End(ref e)) => {
                let name = e.name();
                let tag: &str = name.as_ref();
                let local = tag.rsplit(':').next().unwrap_or(tag);
                if let Some(ref field) = active_field {
                    if local.eq_ignore_ascii_case(field) {
                        let value = text_buf.trim().to_owned();
                        if !value.is_empty() {
                            match field.as_str() {
                                "location" => cur_location = Some(value),
                                "title" => cur_title = Some(value),
                                "duration" => cur_duration = value.parse::<u64>().ok(),
                                "creator" => cur_creator = Some(value),
                                "album" => cur_album = Some(value),
                                _ => {}
                            }
                        }
                        active_field = None;
                        text_buf.clear();
                    }
                }
                if local.eq_ignore_ascii_case("track") && in_track {
                    in_track = false;
                    if let Some(location) = cur_location.take() {
                        if result.tracks.len() >= max_records {
                            result.truncated = true;
                            break;
                        }
                        let classification = classify_media_location(&location);
                        let idx = result.tracks.len();
                        result.tracks.push(VlcLibraryTrack {
                            index: idx,
                            location,
                            title: cur_title.take(),
                            duration_ms: cur_duration.take(),
                            creator: cur_creator.take(),
                            album: cur_album.take(),
                            classification,
                        });
                    } else {
                        result.warnings += 1;
                    }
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

    if !saw_playlist && result.tracks.is_empty() {
        return Err(PluginError::Malformed(
            "XML is not a valid VLC ml.xspf playlist",
        ));
    }

    Ok(result)
}
