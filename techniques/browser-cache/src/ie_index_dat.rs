use std::{
    collections::HashSet,
    fs,
    sync::atomic::AtomicBool,
};

use serde_json::{Map, Value, json};

use crate::{
    ArtifactSink,
    model::{InputMessage, ParseConfig, ParseStats, PluginError},
    util::{
        add_safe_key_attributes, add_timestamp, cache_artifact, check_cancelled, filetime_to_utc,
        parse_http_metadata, provenance, source_basename, source_name, warning,
    },
};

const BLOCK_SIZE: usize = 128;
const MAX_URL_BYTES: usize = 16 * 1024;
const MAX_FILENAME_BYTES: usize = 1024;

pub fn looks_like_ie_index_dat(input: &InputMessage) -> bool {
    let base = source_basename(input);
    if base.eq_ignore_ascii_case("index.dat") {
        return true;
    }
    let source = source_name(input).replace('\\', "/").to_ascii_lowercase();
    source.ends_with("/index.dat")
}

pub fn parse_ie_index_dat(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let size = input.staged_path.metadata()?.len();
    if size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: config.max_input_bytes,
        });
    }
    if size < 0x50 {
        return Err(PluginError::CorruptInput(
            "index.dat is smaller than the IE URLCache MMF header".into(),
        ));
    }

    let bytes = fs::read(&input.staged_path)?;
    if !bytes.starts_with(b"Client UrlCache MMF Ver ") {
        return Err(PluginError::CorruptInput(
            "index.dat lacked the 'Client UrlCache MMF Ver ' signature".into(),
        ));
    }
    let header_sig = read_c_string(&bytes, 0, 32).unwrap_or_default();
    let mut stats = ParseStats::default();
    let mut seen_offsets = HashSet::new();

    // Walk 128-byte aligned blocks starting after the 0x50-byte file header.
    // This recovers both hash-table-linked records and unlinked/historical blocks
    // without risking infinite loops on malformed hash chains.
    let mut offset = BLOCK_SIZE;
    while offset + BLOCK_SIZE <= bytes.len() {
        check_cancelled(cancelled)?;
        let sig = &bytes[offset..offset + 4];
        match sig {
            b"URL " | b"LEAK" | b"REDR" => {
                let blocks = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap())
                    as usize;
                let rec_len = blocks.saturating_mul(BLOCK_SIZE);
                if blocks == 0 || rec_len > 64 * 1024 * 1024 || offset + rec_len > bytes.len() {
                    offset += BLOCK_SIZE;
                    continue;
                }
                if !seen_offsets.insert(offset) {
                    offset += rec_len;
                    continue;
                }
                if stats.artifacts >= config.max_artifacts {
                    return Err(PluginError::ArtifactLimit(config.max_artifacts));
                }
                let rec = &bytes[offset..offset + rec_len];
                let emitted = if sig == b"REDR" {
                    parse_redr_record(input, &header_sig, offset, rec, sink)?
                } else {
                    parse_url_record(input, &header_sig, sig, offset, rec, sink)?
                };
                if emitted {
                    stats.record("ie_index_dat");
                    if stats.artifacts.is_multiple_of(config.progress_interval) {
                        sink.progress(stats.artifacts, None, "Parsing IE index.dat cache records")?;
                    }
                }
                offset += rec_len;
            }
            _ => {
                offset += BLOCK_SIZE;
            }
        }
    }

    if stats.artifacts == 0 {
        sink.warning(warning(
            "NO_CACHE_ENTRIES",
            "index.dat had a valid IE URLCache header but contained no parseable URL/REDR/LEAK records",
        ))?;
        stats.warnings += 1;
    }

    Ok(stats)
}

fn parse_url_record(
    input: &InputMessage,
    header_sig: &str,
    sig: &[u8],
    offset: usize,
    rec: &[u8],
    sink: &mut dyn ArtifactSink,
) -> Result<bool, PluginError> {
    if rec.len() < 0x68 {
        return Ok(false);
    }
    let last_modified_ft = u64::from_le_bytes(rec[0x08..0x10].try_into().unwrap());
    let last_accessed_ft = u64::from_le_bytes(rec[0x10..0x18].try_into().unwrap());
    let file_size = u32::from_le_bytes(rec[0x20..0x24].try_into().unwrap());
    let url_offset = u32::from_le_bytes(rec[0x34..0x38].try_into().unwrap()) as usize;
    let dir_index = rec[0x38];
    let filename_offset = u32::from_le_bytes(rec[0x3C..0x40].try_into().unwrap()) as usize;
    let cache_flags = u32::from_le_bytes(rec[0x40..0x44].try_into().unwrap());
    let headers_offset = u32::from_le_bytes(rec[0x44..0x48].try_into().unwrap()) as usize;
    let headers_size = u32::from_le_bytes(rec[0x48..0x4C].try_into().unwrap()) as usize;
    let hit_count = u32::from_le_bytes(rec[0x54..0x58].try_into().unwrap());

    if url_offset < 0x58 || url_offset >= rec.len() {
        return Ok(false);
    }
    let Some(raw_url) = read_c_string(rec, url_offset, MAX_URL_BYTES) else {
        return Ok(false);
    };
    if raw_url.is_empty() {
        return Ok(false);
    }

    let mut attributes = Map::new();
    let record_kind = if sig == b"LEAK" { "LEAK" } else { "URL" };
    attributes.insert("cache_format".into(), Value::String("ie_index_dat".into()));
    attributes.insert("index_dat_version".into(), Value::String(header_sig.to_owned()));
    attributes.insert("record_signature".into(), Value::String(record_kind.into()));
    attributes.insert("raw_url".into(), Value::String(raw_url.clone()));

    let (prefix, clean_url) = split_ie_url_prefix(&raw_url);
    if let Some(prefix) = prefix {
        attributes.insert("entry_prefix".into(), Value::String(prefix));
    }
    if add_safe_key_attributes(&mut attributes, clean_url.as_bytes()).is_none() {
        attributes.insert("url".into(), Value::String(clean_url.to_owned()));
    }

    if filename_offset >= 0x58
        && filename_offset < rec.len()
        && let Some(filename) = read_c_string(rec, filename_offset, MAX_FILENAME_BYTES)
        && !filename.is_empty()
    {
        attributes.insert("cached_filename".into(), Value::String(filename));
    }
    attributes.insert("directory_index".into(), json!(dir_index));
    attributes.insert("cache_entry_flags".into(), json!(cache_flags));
    attributes.insert("hit_count".into(), json!(hit_count));
    if file_size > 0 {
        attributes.insert("content_length".into(), json!(file_size));
    }

    let modified_utc = add_filetime(
        &mut attributes,
        "last_modified",
        last_modified_ft,
        "index_dat.URL.last_modified_time",
    );
    let accessed_utc = add_filetime(
        &mut attributes,
        "last_accessed",
        last_accessed_ft,
        "index_dat.URL.last_accessed_time",
    );
    if let Some(value) = &accessed_utc {
        attributes.insert("last_accessed".into(), Value::String(value.clone()));
    }
    if let Some(value) = &modified_utc {
        attributes.insert("last_modified".into(), Value::String(value.clone()));
    }

    let mut http_ts = None;
    if headers_offset >= 0x58
        && headers_size > 0
        && headers_offset < rec.len()
    {
        let end = headers_offset.saturating_add(headers_size).min(rec.len());
        let header_slice = &rec[headers_offset..end];
        attributes.insert("raw_headers_bytes".into(), json!(header_slice.len()));
        http_ts = parse_http_metadata(header_slice, &mut attributes);
    }

    let timestamp = accessed_utc.or(modified_utc).or(http_ts);
    let prov = provenance(
        input,
        "ie_index_dat",
        Some(offset as u64),
        Some(rec.len() as u64),
        None,
        None,
        None,
        vec![
            "signature".into(),
            "last_modified_time".into(),
            "last_accessed_time".into(),
            "url".into(),
            "hit_count".into(),
            "headers".into(),
        ],
    );
    sink.artifact(cache_artifact(
        input,
        "ie",
        "Internet Explorer",
        timestamp,
        attributes,
        prov,
    ))?;
    Ok(true)
}

fn parse_redr_record(
    input: &InputMessage,
    header_sig: &str,
    offset: usize,
    rec: &[u8],
    sink: &mut dyn ArtifactSink,
) -> Result<bool, PluginError> {
    if rec.len() < 0x14 {
        return Ok(false);
    }
    let Some(raw_url) = read_c_string(rec, 0x10, MAX_URL_BYTES) else {
        return Ok(false);
    };
    if raw_url.is_empty() {
        return Ok(false);
    }
    let mut attributes = Map::new();
    attributes.insert("cache_format".into(), Value::String("ie_index_dat".into()));
    attributes.insert("index_dat_version".into(), Value::String(header_sig.to_owned()));
    attributes.insert("record_signature".into(), Value::String("REDR".into()));
    attributes.insert("raw_url".into(), Value::String(raw_url.clone()));
    if add_safe_key_attributes(&mut attributes, raw_url.as_bytes()).is_none() {
        attributes.insert("url".into(), Value::String(raw_url));
    }
    let prov = provenance(
        input,
        "ie_index_dat",
        Some(offset as u64),
        Some(rec.len() as u64),
        None,
        None,
        None,
        vec!["signature".into(), "redirect_url".into()],
    );
    sink.artifact(cache_artifact(
        input,
        "ie",
        "Internet Explorer",
        None,
        attributes,
        prov,
    ))?;
    Ok(true)
}

pub(crate) fn split_ie_url_prefix(raw: &str) -> (Option<String>, &str) {
    // IE URLCache / WebCache entries frequently prefix URLs with forms like:
    //   "Visited: user@http://example.com/"
    //   ":2014051220140513: user@http://example.com/"
    //   "Cookie:user@example.com/"
    if let Some(idx) = raw
        .find("http://")
        .or_else(|| raw.find("https://"))
        .or_else(|| raw.find("ftp://"))
        .or_else(|| raw.find("file://"))
        && idx > 0
    {
        let prefix = raw[..idx].trim().trim_end_matches('@').trim();
        let prefix = (!prefix.is_empty()).then(|| prefix.to_owned());
        return (prefix, &raw[idx..]);
    }
    (None, raw)
}

fn add_filetime(
    attributes: &mut Map<String, Value>,
    semantic: &str,
    raw: u64,
    source_field: &str,
) -> Option<String> {
    let normalized = filetime_to_utc(raw)?;
    add_timestamp(
        attributes,
        semantic,
        raw.to_string(),
        source_field,
        "windows-filetime-1601",
        "100ns",
        "microsecond",
        "UTC",
        Some(normalized.clone()),
        None,
    );
    Some(normalized)
}

fn read_c_string(bytes: &[u8], start: usize, max_len: usize) -> Option<String> {
    if start >= bytes.len() {
        return None;
    }
    let slice = &bytes[start..bytes.len().min(start.saturating_add(max_len))];
    let end = slice.iter().position(|byte| *byte == 0).unwrap_or(slice.len());
    let text = String::from_utf8_lossy(&slice[..end]).trim().to_owned();
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CollectingSink;
    use tempfile::tempdir;

    #[test]
    fn parses_synthetic_ie_index_dat_url_and_redr_records() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("index.dat");
        let mut buf = vec![0_u8; 0x600];
        buf[0..28].copy_from_slice(b"Client UrlCache MMF Ver 5.2\0");
        let total_len = buf.len() as u32;
        buf[0x1C..0x20].copy_from_slice(&total_len.to_le_bytes());

        // URL record at 0x200 (2 blocks = 256 bytes)
        let u = 0x200;
        buf[u..u + 4].copy_from_slice(b"URL ");
        buf[u + 4..u + 8].copy_from_slice(&2_u32.to_le_bytes());
        // 2015-08-25T11:05:18Z in FILETIME = 130849743180000000
        let ft: u64 = 130_849_743_180_000_000;
        buf[u + 0x08..u + 0x10].copy_from_slice(&ft.to_le_bytes());
        buf[u + 0x10..u + 0x18].copy_from_slice(&ft.to_le_bytes());
        buf[u + 0x20..u + 0x24].copy_from_slice(&4096_u32.to_le_bytes());
        buf[u + 0x34..u + 0x38].copy_from_slice(&0x68_u32.to_le_bytes());
        buf[u + 0x44..u + 0x48].copy_from_slice(&0xB0_u32.to_le_bytes());
        let hdr = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: SECRET_COOKIE=1\r\n\r\n";
        buf[u + 0x48..u + 0x4C].copy_from_slice(&(hdr.len() as u32).to_le_bytes());
        buf[u + 0x54..u + 0x58].copy_from_slice(&5_u32.to_le_bytes());
        let url = b"Visited: alice@http://example.test/page\0";
        buf[u + 0x68..u + 0x68 + url.len()].copy_from_slice(url);
        buf[u + 0xB0..u + 0xB0 + hdr.len()].copy_from_slice(hdr);

        // REDR record at 0x300 (1 block = 128 bytes)
        let r = 0x300;
        buf[r..r + 4].copy_from_slice(b"REDR");
        buf[r + 4..r + 8].copy_from_slice(&1_u32.to_le_bytes());
        let redr_url = b"https://redirect.example.test/target\0";
        buf[r + 0x10..r + 0x10 + redr_url.len()].copy_from_slice(redr_url);

        fs::write(&path, &buf).unwrap();

        let mut metadata = Map::new();
        metadata.insert(
            "source_path".into(),
            Value::String("/Users/Alice/AppData/Local/Microsoft/Windows/History/History.IE5/index.dat".into()),
        );
        let input = InputMessage {
            input_id: "ie-1".into(),
            object_id: None,
            staged_path: path,
            companions: Vec::new(),
            metadata,
        };
        let mut sink = CollectingSink::default();
        let stats = parse_ie_index_dat(
            &input,
            ParseConfig::default(),
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 2);
        assert_eq!(sink.artifacts[0].attributes["url"], "http://example.test/page");
        assert_eq!(sink.artifacts[0].attributes["entry_prefix"], "Visited: alice");
        assert_eq!(sink.artifacts[0].attributes["status_code"], 200);
        assert_eq!(sink.artifacts[0].attributes["hit_count"], 5);
        assert_eq!(sink.artifacts[0].attributes["browser"], "Internet Explorer");
        assert!(sink.artifacts[0].timestamp.is_some());
        assert_eq!(
            sink.artifacts[1].attributes["url"],
            "https://redirect.example.test/target"
        );
        assert_eq!(sink.artifacts[1].attributes["record_signature"], "REDR");
        let serialized = serde_json::to_string(&sink.artifacts).unwrap();
        assert!(!serialized.contains("SECRET_COOKIE"));
    }
}
