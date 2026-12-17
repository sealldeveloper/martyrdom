use std::{
    collections::HashMap,
    io::{Cursor, Read},
};

use serde_json::{Map, Value, json};

use crate::{
    lnk::{ParsedLnk, is_lnk, parse_lnk},
    model::PluginError,
    time::filetime_to_rfc3339,
    util::{read_i32, read_u16, read_u32, read_u64, utf16_nul},
};

#[derive(Debug)]
pub struct JumpListRecord {
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub locator: String,
    pub byte_offset: Option<u64>,
    pub byte_length: u64,
    pub schema: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct DestEntry {
    entry_id: u64,
    hostname: Option<String>,
    last_modified_raw: u64,
    pin_status: i32,
    access_count: u32,
    path: Option<String>,
    offset: usize,
    length: usize,
    rank: usize,
}

pub fn parse_automatic(
    data: Vec<u8>,
    app_id: &str,
    max_streams: u64,
    max_string_bytes: usize,
) -> Result<(Vec<JumpListRecord>, Vec<String>), PluginError> {
    let mut compound = cfb::CompoundFile::open(Cursor::new(data))
        .map_err(|error| PluginError::Compound(error.to_string()))?;
    let stream_paths = compound
        .walk()
        .filter(|entry| entry.is_stream())
        .map(|entry| entry.path().to_path_buf())
        .collect::<Vec<_>>();
    if stream_paths.len() as u64 > max_streams {
        return Err(PluginError::StreamLimit(max_streams));
    }

    let mut dest_data = None;
    let mut link_streams = Vec::new();
    for path in stream_paths {
        let name = path
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or_default()
            .to_owned();
        let mut stream = compound
            .open_stream(&path)
            .map_err(|error| PluginError::Compound(error.to_string()))?;
        let stream_len = stream.len();
        if stream_len > u64::from(u32::MAX) {
            return Err(PluginError::Malformed(format!(
                "compound stream {name:?} is too large"
            )));
        }
        let mut bytes = Vec::with_capacity(stream_len as usize);
        stream.read_to_end(&mut bytes)?;
        if name.eq_ignore_ascii_case("DestList") {
            dest_data = Some(bytes);
        } else if is_lnk(&bytes, 0) {
            link_streams.push((name, bytes));
        }
    }

    let (version, entries, mut warnings) = match dest_data.as_deref() {
        Some(bytes) => parse_dest_list(bytes, max_string_bytes),
        None => (
            0,
            Vec::new(),
            vec!["AutomaticDestinations compound file has no DestList stream".into()],
        ),
    };
    let by_id: HashMap<u64, &DestEntry> = entries
        .iter()
        .map(|entry| (entry.entry_id, entry))
        .collect();
    let mut records = Vec::new();
    for (stream_name, bytes) in link_streams {
        let mut parsed = match parse_lnk(&bytes, 0, max_string_bytes) {
            Ok(parsed) => parsed,
            Err(error) => {
                warnings.push(format!("stream {stream_name}: {error}"));
                continue;
            }
        };
        let entry = parse_hex_stream_id(&stream_name).and_then(|id| by_id.get(&id).copied());
        enrich_jump_attributes(
            &mut parsed,
            app_id,
            "automatic",
            &stream_name,
            version,
            entry,
        );
        let timestamp = entry
            .and_then(|value| filetime_to_rfc3339(value.last_modified_raw))
            .or(parsed.timestamp);
        let mut record_warnings = parsed.warnings;
        if entry.is_none() {
            record_warnings.push(format!(
                "stream {stream_name} has no matching DestList entry"
            ));
        }
        records.push(JumpListRecord {
            timestamp,
            attributes: parsed.attributes,
            locator: format!("cfb:/{stream_name}"),
            byte_offset: None,
            byte_length: bytes.len() as u64,
            schema: format!("AutomaticDestinations/DestList-v{version}"),
            warnings: record_warnings,
        });
    }
    let emitted_ids = records
        .iter()
        .filter_map(|record| {
            record
                .attributes
                .get("destination_entry_id")
                .and_then(Value::as_u64)
        })
        .collect::<std::collections::HashSet<_>>();
    for entry in entries {
        if emitted_ids.contains(&entry.entry_id) {
            continue;
        }
        let mut attributes = Map::new();
        attributes.insert("platform".into(), Value::String("windows".into()));
        attributes.insert("evidence_kind".into(), Value::String("jump_list".into()));
        attributes.insert("jump_list_kind".into(), Value::String("automatic".into()));
        attributes.insert("app_id".into(), Value::String(app_id.into()));
        insert_dest_entry(&mut attributes, &entry);
        records.push(JumpListRecord {
            timestamp: filetime_to_rfc3339(entry.last_modified_raw),
            attributes,
            locator: "cfb:/DestList".into(),
            byte_offset: Some(entry.offset as u64),
            byte_length: entry.length as u64,
            schema: format!("AutomaticDestinations/DestList-v{version}"),
            warnings: vec![format!(
                "DestList entry {:x} has no matching LNK stream",
                entry.entry_id
            )],
        });
    }
    Ok((records, warnings))
}

pub fn parse_custom(
    data: &[u8],
    app_id: &str,
    max_streams: u64,
    max_string_bytes: usize,
) -> Result<(Vec<JumpListRecord>, Vec<String>), PluginError> {
    let mut records = Vec::new();
    let mut warnings = Vec::new();
    let mut cursor = 0usize;
    let mut ordinal = 0u64;
    while cursor + 20 <= data.len() {
        if ordinal >= max_streams {
            return Err(PluginError::StreamLimit(max_streams));
        }
        let Some(relative) = find_next_lnk(&data[cursor..]) else {
            break;
        };
        cursor += relative;
        let parsed = match parse_lnk(data, cursor, max_string_bytes) {
            Ok(parsed) => parsed,
            Err(error) => {
                warnings.push(format!("LNK candidate at byte {cursor}: {error}"));
                cursor += 4;
                continue;
            }
        };
        let consumed = parsed.consumed;
        if consumed == 0 {
            return Err(PluginError::Malformed(
                "custom Jump List parser made no progress".into(),
            ));
        }
        let mut parsed = parsed;
        parsed
            .attributes
            .insert("platform".into(), Value::String("windows".into()));
        parsed
            .attributes
            .insert("evidence_kind".into(), Value::String("jump_list".into()));
        parsed
            .attributes
            .insert("jump_list_kind".into(), Value::String("custom".into()));
        parsed
            .attributes
            .insert("app_id".into(), Value::String(app_id.into()));
        parsed
            .attributes
            .insert("destination_rank".into(), json!(ordinal));
        records.push(JumpListRecord {
            timestamp: parsed.timestamp,
            attributes: parsed.attributes,
            locator: format!("custom-destinations:LNK[{ordinal}]"),
            byte_offset: Some(cursor as u64),
            byte_length: consumed as u64,
            schema: "CustomDestinations/concatenated-shell-link".into(),
            warnings: parsed.warnings,
        });
        cursor += consumed;
        ordinal += 1;
    }
    if records.is_empty() {
        warnings.push("CustomDestinations file contained no valid Shell Link records".into());
    }
    Ok((records, warnings))
}

fn find_next_lnk(data: &[u8]) -> Option<usize> {
    let limit = data.len().saturating_sub(20);
    let mut offset = 0;
    while offset < limit {
        if data[offset] == 0x4c && is_lnk(data, offset) {
            return Some(offset);
        }
        offset += 1;
    }
    None
}

fn enrich_jump_attributes(
    parsed: &mut ParsedLnk,
    app_id: &str,
    kind: &str,
    stream_name: &str,
    version: u32,
    entry: Option<&DestEntry>,
) {
    parsed
        .attributes
        .insert("platform".into(), Value::String("windows".into()));
    parsed
        .attributes
        .insert("evidence_kind".into(), Value::String("jump_list".into()));
    parsed
        .attributes
        .insert("jump_list_kind".into(), Value::String(kind.into()));
    parsed
        .attributes
        .insert("app_id".into(), Value::String(app_id.into()));
    parsed
        .attributes
        .insert("compound_stream".into(), Value::String(stream_name.into()));
    parsed
        .attributes
        .insert("dest_list_version".into(), json!(version));
    if let Some(entry) = entry {
        insert_dest_entry(&mut parsed.attributes, entry);
    }
}

fn insert_dest_entry(attributes: &mut Map<String, Value>, entry: &DestEntry) {
    attributes.insert("destination_entry_id".into(), json!(entry.entry_id));
    attributes.insert(
        "destination_entry_id_hex".into(),
        Value::String(format!("{:x}", entry.entry_id)),
    );
    attributes.insert("destination_rank".into(), json!(entry.rank));
    attributes.insert("pin_status_raw".into(), json!(entry.pin_status));
    attributes.insert("access_count".into(), json!(entry.access_count));
    attributes.insert(
        "last_modified_raw_filetime".into(),
        json!(entry.last_modified_raw),
    );
    if let Some(value) = filetime_to_rfc3339(entry.last_modified_raw) {
        attributes.insert("last_modified_time".into(), Value::String(value));
    }
    if let Some(hostname) = &entry.hostname {
        attributes.insert("hostname".into(), Value::String(hostname.clone()));
    }
    if let Some(path) = &entry.path {
        attributes.insert("dest_list_path".into(), Value::String(path.clone()));
        attributes
            .entry("target_path")
            .or_insert_with(|| Value::String(path.clone()));
    }
    attributes.insert(
        "dest_list_field_provenance".into(),
        json!({"stream":"DestList","byte_offset":entry.offset,"byte_length":entry.length}),
    );
}

fn parse_dest_list(data: &[u8], max_string_bytes: usize) -> (u32, Vec<DestEntry>, Vec<String>) {
    let version = read_u32(data, 0).unwrap_or_default();
    let declared = read_u32(data, 4).unwrap_or_default() as usize;
    let (header_size, fixed_size) = match version {
        1 => (32usize, 114usize),
        3 | 4 => (32usize, 130usize),
        other => {
            return (
                other,
                Vec::new(),
                vec![format!("unsupported DestList version {other}")],
            );
        }
    };
    let mut cursor = header_size;
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    while cursor + fixed_size <= data.len() && entries.len() < declared.max(1).min(100_000) {
        let path_length_offset = if version == 1 {
            cursor + 112
        } else {
            cursor + 128
        };
        let Some(path_chars) = read_u16(data, path_length_offset).map(usize::from) else {
            break;
        };
        let path_bytes = match path_chars.checked_mul(2) {
            Some(value) if value <= max_string_bytes => value,
            _ => {
                warnings.push(format!(
                    "DestList path length is excessive at byte {cursor}"
                ));
                break;
            }
        };
        let end = match cursor
            .checked_add(fixed_size)
            .and_then(|value| value.checked_add(path_bytes))
        {
            Some(end) if end <= data.len() => end,
            _ => {
                warnings.push(format!("truncated DestList entry at byte {cursor}"));
                break;
            }
        };
        let hostname = crate::util::c_string(data, cursor + 72, 16);
        let entry_id = read_u64(data, cursor + 88).unwrap_or_default();
        let last_modified_raw = read_u64(data, cursor + 96).unwrap_or_default();
        let pin_status = read_i32(data, cursor + 104).unwrap_or_default();
        let access_count = read_u32(data, cursor + 108).unwrap_or_default();
        let path = utf16_nul(data, cursor + fixed_size, path_bytes);
        entries.push(DestEntry {
            entry_id,
            hostname,
            last_modified_raw,
            pin_status,
            access_count,
            path,
            offset: cursor,
            length: end - cursor,
            rank: entries.len(),
        });
        cursor = end;
    }
    if entries.len() != declared {
        warnings.push(format!(
            "DestList declared {declared} entries but {} structurally valid entries were parsed",
            entries.len()
        ));
    }
    (version, entries, warnings)
}

fn parse_hex_stream_id(name: &str) -> Option<u64> {
    u64::from_str_radix(name.trim_start_matches('0'), 16)
        .ok()
        .or_else(|| (name.bytes().all(|byte| byte == b'0')).then_some(0))
}

#[cfg(test)]
mod tests {
    use super::{parse_custom, parse_dest_list};

    #[test]
    fn parses_v1_dest_list_metadata() {
        let mut data = vec![0u8; 32 + 114 + 8];
        data[0..4].copy_from_slice(&1u32.to_le_bytes());
        data[4..8].copy_from_slice(&1u32.to_le_bytes());
        data[32 + 88..32 + 96].copy_from_slice(&7u64.to_le_bytes());
        data[32 + 108..32 + 112].copy_from_slice(&3u32.to_le_bytes());
        data[32 + 112..32 + 114].copy_from_slice(&4u16.to_le_bytes());
        for (index, word) in "test".encode_utf16().enumerate() {
            let offset = 32 + 114 + index * 2;
            data[offset..offset + 2].copy_from_slice(&word.to_le_bytes());
        }
        let (version, entries, warnings) = parse_dest_list(&data, 1024);
        assert_eq!(version, 1);
        assert_eq!(entries.len(), 1);
        assert!(warnings.is_empty());
        assert_eq!(entries[0].entry_id, 7);
        assert_eq!(entries[0].access_count, 3);
        assert_eq!(entries[0].path.as_deref(), Some("test"));
    }

    #[test]
    fn custom_parser_finds_embedded_links() {
        let mut lnk = vec![0u8; 0x4c];
        lnk[0..4].copy_from_slice(&0x4cu32.to_le_bytes());
        lnk[4..20].copy_from_slice(&[1, 20, 2, 0, 0, 0, 0, 0, 192, 0, 0, 0, 0, 0, 0, 70]);
        lnk.extend(0u32.to_le_bytes());
        let mut fixture = vec![0xaa; 12];
        fixture.extend(&lnk);
        let (records, _) = parse_custom(&fixture, "app", 10, 1024).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].byte_offset, Some(12));
    }
}
