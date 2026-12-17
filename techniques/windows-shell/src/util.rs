use serde_json::{Map, Value};

use crate::model::InputMessage;

pub fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(offset..offset + 2)?.try_into().ok()?,
    ))
}
pub fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset + 4)?.try_into().ok()?,
    ))
}
pub fn read_i32(data: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_le_bytes(
        data.get(offset..offset + 4)?.try_into().ok()?,
    ))
}
pub fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

pub fn c_string(data: &[u8], offset: usize, maximum: usize) -> Option<String> {
    let tail = data.get(offset..)?;
    let length = tail
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(tail.len())
        .min(maximum);
    let value = String::from_utf8_lossy(&tail[..length]).trim().to_owned();
    (!value.is_empty()).then_some(value)
}

pub fn utf16_nul(data: &[u8], offset: usize, maximum_bytes: usize) -> Option<String> {
    let tail = data.get(offset..)?;
    let bounded = &tail[..tail.len().min(maximum_bytes)];
    let mut raw = String::new();
    let iter = bounded
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|word| *word != 0);
    for ch in char::decode_utf16(iter) {
        raw.push(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    let value = raw.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

pub fn counted_string(
    data: &[u8],
    offset: usize,
    unicode: bool,
    maximum_bytes: usize,
) -> Option<(String, usize)> {
    let count = usize::from(read_u16(data, offset)?);
    let bytes = if unicode {
        count.checked_mul(2)?
    } else {
        count
    };
    if bytes > maximum_bytes {
        return None;
    }
    let start = offset.checked_add(2)?;
    let end = start.checked_add(bytes)?;
    let raw = data.get(start..end)?;
    let mut value = if unicode {
        let mut out = String::with_capacity(count);
        let iter = raw
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        for ch in char::decode_utf16(iter) {
            out.push(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
        }
        out
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    while value.ends_with('\0') {
        value.pop();
    }
    Some((value, end))
}

pub fn guid(data: &[u8], offset: usize) -> Option<String> {
    let bytes = data.get(offset..offset + 16)?;
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes(bytes[0..4].try_into().ok()?),
        u16::from_le_bytes(bytes[4..6].try_into().ok()?),
        u16::from_le_bytes(bytes[6..8].try_into().ok()?),
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    ))
}

pub fn join_windows_path(base: Option<&str>, suffix: Option<&str>) -> Option<String> {
    match (
        base.filter(|v| !v.is_empty()),
        suffix.filter(|v| !v.is_empty()),
    ) {
        (Some(base), Some(suffix)) => {
            if base.ends_with('\\') || suffix.starts_with('\\') {
                Some(format!("{base}{suffix}"))
            } else {
                Some(format!("{base}\\{suffix}"))
            }
        }
        (Some(base), None) => Some(base.to_owned()),
        (None, Some(suffix)) => Some(suffix.to_owned()),
        (None, None) => None,
    }
}

pub fn profile_context(input: &InputMessage) -> Map<String, Value> {
    let source = crate::model::source_name(input).replace('\\', "/");
    let mut attributes = Map::new();
    let components = source
        .split('/')
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    let user_index = components.iter().position(|component| {
        component.eq_ignore_ascii_case("Users")
            || component.eq_ignore_ascii_case("Documents and Settings")
    });
    if let Some(index) = user_index.filter(|index| index + 1 < components.len()) {
        let profile_name = components[index + 1];
        attributes.insert("profile_name".into(), Value::String(profile_name.into()));
        let prefix = if source.starts_with('/') { "/" } else { "" };
        attributes.insert(
            "profile_path".into(),
            Value::String(format!("{}{}", prefix, components[..=index + 1].join("/"))),
        );
    }
    for (source_key, target) in [
        ("profile_sid", "profile_sid"),
        ("profileSid", "profile_sid"),
        ("user_sid", "profile_sid"),
        ("userSid", "profile_sid"),
    ] {
        if let Some(value) = input.metadata.get(source_key).and_then(Value::as_str) {
            attributes.insert(target.into(), Value::String(value.into()));
            break;
        }
    }
    attributes
}

pub fn insert_offset(
    field_provenance: &mut Map<String, Value>,
    field: &str,
    offset: usize,
    length: usize,
) {
    field_provenance.insert(
        field.into(),
        serde_json::json!({"byte_offset": offset, "byte_length": length}),
    );
}
