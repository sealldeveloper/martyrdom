//! Parser for macOS `com.apple.spotlight.Shortcuts` (XML or binary plist).

use std::sync::atomic::{AtomicBool, Ordering};

use plist::Value;

use crate::{PluginError, time::parse_plist_timestamp};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpotlightShortcutRecord {
    pub query: String,
    pub display_name: Option<String>,
    pub url: Option<String>,
    pub last_used: Option<String>,
    pub user_query: Option<String>,
}

#[derive(Debug, Default)]
pub struct SpotlightParseResult {
    pub records: Vec<SpotlightShortcutRecord>,
    pub warnings: u64,
    pub truncated: bool,
}

/// Parse `com.apple.spotlight.Shortcuts` plist root value.
pub fn parse_spotlight_shortcuts(
    root: &Value,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<SpotlightParseResult, PluginError> {
    let dict = root.as_dictionary().ok_or(PluginError::Malformed(
        "Spotlight Shortcuts root is not a dictionary",
    ))?;

    let mut result = SpotlightParseResult::default();
    let mut keys: Vec<&String> = dict.keys().collect();
    keys.sort();

    for query in keys {
        if cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let Some(entry_val) = dict.get(query) else {
            continue;
        };
        let Some(entry) = entry_val.as_dictionary() else {
            result.warnings += 1;
            continue;
        };

        let display_name = entry
            .get("DISPLAY_NAME")
            .and_then(Value::as_string)
            .map(str::to_owned);
        let url = entry
            .get("URL")
            .and_then(Value::as_string)
            .map(str::to_owned);
        let last_used = entry.get("LAST_USED").and_then(parse_plist_timestamp);
        let user_query = entry
            .get("USER_QUERY")
            .and_then(Value::as_string)
            .map(str::to_owned);

        if display_name.is_none() && url.is_none() && last_used.is_none() {
            result.warnings += 1;
            continue;
        }

        if result.records.len() >= max_records {
            result.truncated = true;
            break;
        }

        result.records.push(SpotlightShortcutRecord {
            query: query.clone(),
            display_name,
            url,
            last_used,
            user_query,
        });
    }

    Ok(result)
}
