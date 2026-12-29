use std::path::Path;

use serde_json::{Map, Value};

use crate::model::ParseConfig;

#[derive(Debug, Clone)]
pub(crate) struct DecodedText {
    pub text: String,
    pub encoding: &'static str,
}

pub(crate) fn decode_web_string(bytes: &[u8]) -> Option<DecodedText> {
    if bytes.is_empty() {
        return Some(DecodedText {
            text: String::new(),
            encoding: "empty",
        });
    }
    match bytes[0] {
        0 if (bytes.len() - 1).is_multiple_of(2) => {
            decode_utf16_le(&bytes[1..]).map(|text| DecodedText {
                text,
                encoding: "blink-utf16le",
            })
        }
        1 => Some(DecodedText {
            text: bytes[1..].iter().map(|byte| char::from(*byte)).collect(),
            encoding: "blink-latin1",
        }),
        _ => std::str::from_utf8(bytes)
            .ok()
            .map(|text| DecodedText {
                text: text.to_owned(),
                encoding: "utf-8",
            })
            .or_else(|| {
                if bytes.len().is_multiple_of(2) {
                    decode_utf16_le(bytes).map(|text| DecodedText {
                        text,
                        encoding: "utf-16le",
                    })
                } else {
                    None
                }
            }),
    }
}

pub(crate) fn decode_sql_text(bytes: &[u8]) -> Option<DecodedText> {
    std::str::from_utf8(bytes)
        .ok()
        .map(|text| DecodedText {
            text: text.to_owned(),
            encoding: "utf-8",
        })
        .or_else(|| {
            if bytes.len().is_multiple_of(2) {
                decode_utf16_le(bytes).map(|text| DecodedText {
                    text,
                    encoding: "utf-16le",
                })
            } else {
                None
            }
        })
}

pub(crate) fn decode_firefox_lsng_text(bytes: &[u8], conversion_type: Option<i64>) -> Option<DecodedText> {
    if conversion_type == Some(0)
        && bytes.len() >= 2
        && bytes.len().is_multiple_of(2)
        && bytes.contains(&0)
        && let Some(text) = decode_utf16_le(bytes)
    {
        return Some(DecodedText {
            text,
            encoding: "utf-16le",
        });
    }
    decode_sql_text(bytes)
}

pub(crate) fn insert_firefox_lsng_value(
    attributes: &mut Map<String, Value>,
    key: &str,
    bytes: &[u8],
    total_bytes: usize,
    source_truncated: bool,
    conversion_type: Option<i64>,
    config: ParseConfig,
) {
    attributes.insert("value_bytes".into(), Value::from(total_bytes as u64));
    if sensitive_key(key) {
        attributes.insert("value_redacted".into(), Value::Bool(true));
        attributes.insert("value_present".into(), Value::Bool(total_bytes > 0));
        return;
    }

    let Some(decoded) = decode_firefox_lsng_text(bytes, conversion_type) else {
        attributes.insert("value_opaque".into(), Value::Bool(true));
        attributes.insert("value_present".into(), Value::Bool(total_bytes > 0));
        return;
    };
    attributes.insert(
        "value_encoding".into(),
        Value::String(decoded.encoding.to_owned()),
    );
    attributes.insert(
        "value_chars".into(),
        Value::from(decoded.text.chars().count() as u64),
    );
    let byte_limited = bytes.len() >= config.max_value_bytes && total_bytes > bytes.len();
    let max_chars = config.max_value_bytes;
    let truncated_by_chars = decoded.text.chars().count() > max_chars;
    let value = decoded.text.chars().take(max_chars).collect::<String>();
    attributes.insert("value".into(), Value::String(value));
    if source_truncated || byte_limited || truncated_by_chars {
        attributes.insert("value_truncated".into(), Value::Bool(true));
    }
}

fn decode_utf16_le(bytes: &[u8]) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .ok()
}

pub(crate) fn insert_value(
    attributes: &mut Map<String, Value>,
    key: &str,
    bytes: &[u8],
    total_bytes: usize,
    source_truncated: bool,
    config: ParseConfig,
    prefer_blink: bool,
) {
    attributes.insert("value_bytes".into(), Value::from(total_bytes as u64));
    if sensitive_key(key) {
        attributes.insert("value_redacted".into(), Value::Bool(true));
        attributes.insert("value_present".into(), Value::Bool(total_bytes > 0));
        return;
    }

    let decoded = if prefer_blink {
        decode_web_string(bytes)
    } else {
        decode_sql_text(bytes)
    };
    let Some(decoded) = decoded else {
        attributes.insert("value_opaque".into(), Value::Bool(true));
        attributes.insert("value_present".into(), Value::Bool(total_bytes > 0));
        return;
    };
    attributes.insert(
        "value_encoding".into(),
        Value::String(decoded.encoding.to_owned()),
    );
    attributes.insert(
        "value_chars".into(),
        Value::from(decoded.text.chars().count() as u64),
    );
    let byte_limited = bytes.len() >= config.max_value_bytes && total_bytes > bytes.len();
    let max_chars = config.max_value_bytes;
    let truncated_by_chars = decoded.text.chars().count() > max_chars;
    let value = decoded.text.chars().take(max_chars).collect::<String>();
    attributes.insert("value".into(), Value::String(value));
    if source_truncated || byte_limited || truncated_by_chars {
        attributes.insert("value_truncated".into(), Value::Bool(true));
    }
}

pub(crate) fn bounded_string(value: &str, max_chars: usize) -> (String, bool) {
    let truncated = value.chars().count() > max_chars;
    (value.chars().take(max_chars).collect(), truncated)
}

pub(crate) fn sensitive_key(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "token",
        "credential",
        "authorization",
        "privatekey",
        "private_key",
        "apikey",
        "api_key",
        "bearer",
        "jwt",
        "sessionid",
        "session_id",
        "creditcard",
        "credit_card",
    ]
    .iter()
    .any(|needle| normalized.contains(needle))
}

pub(crate) fn hex(bytes: &[u8], maximum: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let take = bytes.len().min(maximum);
    let mut output = String::with_capacity(take * 2);
    for byte in &bytes[..take] {
        output.push(char::from(HEX[(byte >> 4) as usize]));
        output.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    output
}

pub(crate) fn origin_host(origin: &str) -> Option<String> {
    let after_scheme = origin
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(origin);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if authority.starts_with('[') {
        return authority.find(']').map(|end| authority[..=end].to_owned());
    }
    let host = authority.split(':').next().unwrap_or_default();
    (!host.is_empty()).then(|| host.to_owned())
}

pub(crate) fn infer_file_origin(path: &str) -> Option<String> {
    let file_name = Path::new(path).file_name()?.to_str()?;
    let stem = file_name
        .strip_suffix(".localstorage")
        .or_else(|| file_name.strip_suffix(".sqlite3"))?;
    for scheme in ["https", "http", "file"] {
        let prefix = format!("{scheme}_");
        if let Some(rest) = stem.strip_prefix(&prefix) {
            let (host, port) = rest.rsplit_once('_').unwrap_or((rest, "0"));
            let host = host.replace('_', ".");
            if host.is_empty() {
                return None;
            }
            return Some(if port == "0" || port.is_empty() {
                format!("{scheme}://{host}")
            } else {
                format!("{scheme}://{host}:{port}")
            });
        }
    }
    None
}

pub(crate) fn firefox_scope_host(scope: &str) -> String {
    let reversed = scope.split(':').next().unwrap_or(scope);
    let host = reversed.chars().rev().collect::<String>();
    host.strip_prefix('.').unwrap_or(&host).to_owned()
}
