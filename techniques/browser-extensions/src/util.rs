use std::{
    fs::{self, File},
    io::{BufReader, Read},
    sync::atomic::{AtomicBool, Ordering},
};

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value};
use url::Url;

use crate::model::{InputMessage, ParseConfig, PluginError, Warning};

pub(crate) const MAX_ATTRIBUTE_CHARS: usize = 16_384;
pub(crate) const MAX_ARRAY_ITEMS: usize = 512;
pub(crate) const MAX_ARRAY_ITEM_CHARS: usize = 2_048;

pub(crate) fn check_cancel(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) fn open_bounded_reader(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<BufReader<std::io::Take<File>>, PluginError> {
    check_cancel(cancelled)?;
    let metadata = fs::metadata(&input.staged_path)?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular staged file",
            input.staged_path.display()
        )));
    }
    let actual = metadata.len();
    if actual > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual,
            limit: config.max_input_bytes,
        });
    }
    let file = File::open(&input.staged_path)?;
    Ok(BufReader::with_capacity(64 * 1024, file.take(actual)))
}

pub(crate) fn metadata_string(input: &InputMessage, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| input.metadata.get(*key).and_then(Value::as_str))
        .map(ToOwned::to_owned)
}

pub(crate) fn source_name(input: &InputMessage) -> String {
    truncate(
        &metadata_string(input, &["source_path", "sourcePath"])
            .unwrap_or_else(|| format!("input:{}", input.input_id)),
        MAX_ATTRIBUTE_CHARS,
    )
}

pub(crate) fn normalized_source_path(input: &InputMessage) -> String {
    source_name(input).replace('\\', "/")
}

pub(crate) fn truncate(value: &str, maximum: usize) -> String {
    if value.len() <= maximum || value.chars().count() <= maximum {
        return value.to_owned();
    }
    value.chars().take(maximum).collect()
}

pub(crate) fn bounded_strings(
    value: Option<&Value>,
    field: &str,
    warnings: &mut Vec<Warning>,
) -> Vec<Value> {
    let Some(values) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut output = Vec::new();
    for item in values {
        let Some(item) = item.as_str() else {
            warnings.push(Warning {
                code: "NON_STRING_ARRAY_VALUE".into(),
                message: format!("{field} contained a non-string value that was ignored"),
            });
            continue;
        };
        if output.len() == MAX_ARRAY_ITEMS {
            warnings.push(Warning {
                code: "ARRAY_TRUNCATED".into(),
                message: format!("{field} exceeded the {MAX_ARRAY_ITEMS}-item output limit"),
            });
            break;
        }
        output.push(Value::String(truncate(item, MAX_ARRAY_ITEM_CHARS)));
    }
    output
}

pub(crate) fn insert_strings(attributes: &mut Map<String, Value>, key: &str, values: Vec<Value>) {
    if !values.is_empty() {
        attributes.insert(key.into(), Value::Array(values));
    }
}

pub(crate) fn sanitize_url(value: &str) -> Option<(String, bool)> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let url = Url::parse(value).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    Some((truncate(value, MAX_ATTRIBUTE_CHARS), false))
}

pub(crate) fn insert_sanitized_url(
    attributes: &mut Map<String, Value>,
    key: &str,
    value: Option<&str>,
) {
    let Some((safe, redacted)) = value.and_then(sanitize_url) else {
        return;
    };
    attributes.insert(key.into(), Value::String(safe));
    if redacted {
        attributes.insert(
            format!("{key}_credentials_or_query_redacted"),
            Value::Bool(true),
        );
    }
}

pub(crate) fn enabled_context(input: &InputMessage, attributes: &mut Map<String, Value>) {
    let enabled = ["enabled", "active", "is_enabled", "isEnabled"]
        .iter()
        .find_map(|key| input.metadata.get(*key).and_then(Value::as_bool));
    match enabled {
        Some(value) => {
            attributes.insert("enabled".into(), Value::Bool(value));
            attributes.insert(
                "enabled_state_source".into(),
                Value::String("coordinator_metadata".into()),
            );
        }
        None => {
            attributes.insert("enabled".into(), Value::Null);
            attributes.insert(
                "enabled_state_source".into(),
                Value::String("not_available_from_selected_metadata_file".into()),
            );
        }
    }
}

pub(crate) fn source_timestamp(
    input: &InputMessage,
    attributes: &mut Map<String, Value>,
) -> Option<String> {
    let raw = [
        "modified_at",
        "modifiedAt",
        "source_modified_at",
        "sourceModifiedAt",
        "mtime",
    ]
    .iter()
    .find_map(|key| input.metadata.get(*key));
    let Some(raw) = raw else {
        return None;
    };
    let safe_raw = match raw {
        Value::String(value) => Value::String(truncate(value, 256)),
        Value::Number(_) => raw.clone(),
        _ => return None,
    };
    attributes.insert("source_modified_raw".into(), safe_raw);
    let text = raw.as_str()?;
    let parsed = DateTime::parse_from_rfc3339(text).ok()?;
    Some(
        parsed
            .with_timezone(&Utc)
            .to_rfc3339_opts(SecondsFormat::Millis, true),
    )
}

pub(crate) fn context_object_id(input: &InputMessage, attributes: &mut Map<String, Value>) {
    if let Some(object_id) = &input.object_id {
        attributes.insert("source_object_id".into(), object_id.clone());
    }
}

pub(crate) fn path_components(path: &str) -> Vec<&str> {
    path.split('/')
        .filter(|component| !component.is_empty())
        .collect()
}

pub(crate) fn eq_ignore_ascii(value: &str, expected: &str) -> bool {
    value.eq_ignore_ascii_case(expected)
}

#[cfg(test)]
mod tests {
    use super::{MAX_ATTRIBUTE_CHARS, sanitize_url};

    #[test]
    fn preserves_full_http_urls_verbatim_and_bounded() {
        let full = "https://user:password@example.test/product?session=abc#section";
        assert_eq!(sanitize_url(full), Some((full.to_owned(), false)));
        let oversized = format!("https://example.test/{}", "a".repeat(MAX_ATTRIBUTE_CHARS + 50));
        let (bounded, redacted) = sanitize_url(&oversized).unwrap();
        assert_eq!(bounded.chars().count(), MAX_ATTRIBUTE_CHARS);
        assert!(!redacted);
        assert_eq!(sanitize_url("javascript:alert(1)"), None);
        assert_eq!(sanitize_url("   "), None);
    }
}
