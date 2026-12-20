//! mpv `watch_later/*` resume state parser.

use std::collections::BTreeMap;

use crate::{
    PluginError,
    util::{MediaSourceClassification, classify_media_location, path_basename},
};

#[derive(Debug, Clone, PartialEq)]
pub struct MpvWatchLaterEntry {
    pub filename_hash: String,
    pub is_redirect_entry: bool,
    pub media_path: Option<String>,
    pub classification: Option<MediaSourceClassification>,
    pub start_seconds: Option<f64>,
    pub volume: Option<f64>,
    pub options: BTreeMap<String, String>,
    pub warnings: u64,
}

/// Parse an mpv `watch_later/<md5>` file.
pub fn parse_mpv_watch_later(
    source_path: &str,
    text: &str,
) -> Result<MpvWatchLaterEntry, PluginError> {
    let filename_hash = path_basename(source_path).to_owned();
    let mut is_redirect_entry = false;
    let mut media_path: Option<String> = None;
    let mut start_seconds: Option<f64> = None;
    let mut volume: Option<f64> = None;
    let mut options = BTreeMap::new();
    let mut warnings = 0u64;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            let trimmed_comment = comment.trim();
            if trimmed_comment.eq_ignore_ascii_case("redirect entry") {
                is_redirect_entry = true;
            } else if !trimmed_comment.is_empty() && media_path.is_none() {
                media_path = Some(trimmed_comment.to_owned());
            }
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            let k = key.trim();
            let v = val.trim();
            if k.is_empty() {
                warnings += 1;
                continue;
            }
            if k.eq_ignore_ascii_case("start") {
                start_seconds = v.parse::<f64>().ok();
            } else if k.eq_ignore_ascii_case("volume") {
                volume = v.parse::<f64>().ok();
            }
            if options.len() < 128 {
                options.insert(k.to_owned(), v.to_owned());
            }
        } else {
            warnings += 1;
        }
    }

    if !is_redirect_entry && media_path.is_none() && options.is_empty() {
        return Err(PluginError::Malformed(
            "mpv watch_later file contains no recognized comments or key=value entries",
        ));
    }

    let classification = media_path.as_deref().map(classify_media_location);

    Ok(MpvWatchLaterEntry {
        filename_hash,
        is_redirect_entry,
        media_path,
        classification,
        start_seconds,
        volume,
        options,
        warnings,
    })
}
