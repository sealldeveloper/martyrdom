use crate::{
    model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, provenance},
    parser::{ArtifactSink, check_cancelled, emit_artifact, emit_warning},
    registry::base_attributes,
};
use serde_json::json;
use std::{
    fs::File,
    io::{BufReader, Read},
    sync::atomic::AtomicBool,
};

pub(crate) fn parse(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let file = File::open(&input.staged_path)?;
    let size = file.metadata()?.len();
    if size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: config.max_input_bytes,
        });
    }
    let mut reader = BufReader::new(file.take(size));
    let mut header = [0; 20];
    if size < 20 {
        return Err(PluginError::Malformed(
            "Short RecentFileCache header".into(),
        ));
    }
    reader.read_exact(&mut header)?;
    if header[..4] != [0xfe, 0xff, 0xee, 0xff] {
        return Err(PluginError::Malformed(
            "Invalid RecentFileCache signature".into(),
        ));
    }
    let mut stats = ParseStats {
        bytes_read: 20,
        ..Default::default()
    };
    while stats.bytes_read < size {
        check_cancelled(cancelled)?;
        let offset = stats.bytes_read;
        let index = stats.records_seen;
        if index >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        stats.records_seen += 1;
        let Some((path, len)) = read_path(&mut reader, size - offset, config.max_text_bytes)?
        else {
            emit_warning(
                "INVALID_RECENT_FILE_CACHE_RECORD",
                format!("Invalid, truncated or oversized record at byte {offset}; stopped parsing"),
                &mut stats,
                sink,
            )?;
            break;
        };
        stats.bytes_read += len + 6;
        let mut prov = provenance(
            input,
            "windows-recentfilecache",
            format!("RecentFileCache.bcf:record[{index}]@{offset}"),
            Some("recentfilecache/v1"),
        );
        prov.byte_offset = Some(offset);
        prov.byte_length = Some(len + 6);
        let mut attributes = base_attributes(
            "os.program_presence",
            "recent_file_cache",
            "context_only",
            false,
        );
        attributes.insert(
            "interpretation".into(),
            json!("Cached path only; not proof of execution or current file presence"),
        );
        attributes.insert("record_index".into(), json!(index));
        attributes.insert("path".into(), path.into());
        attributes.insert(
            "field_provenance".into(),
            json!({
                "path": {"byte_offset":offset+4, "byte_length":len, "encoding":"UTF-16LE"}
            }),
        );
        emit_artifact(
            Artifact {
                artifact_type: "os.program_presence".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: prov,
                sensitivity: "private".into(),
            },
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

// DWORD counts UTF-16 code units, excluding the required trailing NUL.
fn read_path(
    reader: &mut impl Read,
    remaining: u64,
    max: usize,
) -> std::io::Result<Option<(String, u64)>> {
    if remaining < 6 {
        return Ok(None);
    }
    let mut count = [0; 4];
    reader.read_exact(&mut count)?;
    let len = u64::from(u32::from_le_bytes(count)) * 2;
    if len == 0 || len > remaining - 6 || len > max as u64 {
        return Ok(None);
    }
    let mut bytes = vec![0; len as usize];
    reader.read_exact(&mut bytes)?;
    let mut end = [0; 2];
    reader.read_exact(&mut end)?;
    if end != [0, 0] {
        return Ok(None);
    }
    let units = bytes
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]));
    let mut path = String::new();
    for ch in char::decode_utf16(units) {
        let Ok(ch) = ch else { return Ok(None) };
        if ch.is_control() || path.len() + ch.len_utf8() > max {
            return Ok(None);
        }
        path.push(ch);
    }
    Ok((!path.trim().is_empty()).then_some((path, len)))
}
