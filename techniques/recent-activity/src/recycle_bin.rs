use std::{fs::File, io::Read, sync::atomic::AtomicBool};

use serde_json::{Map, Value, json};

use crate::{
    model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, provenance},
    parser::{ArtifactSink, check_cancelled, emit_artifact},
    time::filetime_to_rfc3339,
};

pub fn parse_recycle_index(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let mut data = Vec::new();
    File::open(&input.staged_path)?
        .take(config.max_input_bytes + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: data.len() as u64,
            limit: config.max_input_bytes,
        });
    }
    if data.len() < 24 {
        return Err(PluginError::Malformed(
            "Recycle Bin $I record is shorter than 24 bytes".into(),
        ));
    }
    let version = le_u64(&data, 0)?;
    let original_size = le_u64(&data, 8)?;
    let deleted_raw = le_u64(&data, 16)?;
    let (path_offset, units, schema) = match version {
        1 => (
            24usize,
            ((data.len() - 24) / 2).min(260),
            "windows-recycle-v1",
        ),
        2 => {
            if data.len() < 28 {
                return Err(PluginError::Malformed(
                    "Recycle Bin v2 record is shorter than 28 bytes".into(),
                ));
            }
            let declared = le_u32(&data, 24)? as usize;
            let available = (data.len() - 28) / 2;
            if declared == 0 || declared > available || declared > 32_768 {
                return Err(PluginError::Malformed(format!(
                    "invalid Recycle Bin v2 path length {declared}"
                )));
            }
            (28usize, declared, "windows-recycle-v2")
        }
        other => {
            return Err(PluginError::Malformed(format!(
                "unsupported Recycle Bin $I version {other}"
            )));
        }
    };
    let original_path = decode_utf16_nul(&data[path_offset..path_offset + units * 2]);
    if original_path.is_empty() {
        return Err(PluginError::Malformed(
            "Recycle Bin record has an empty original path".into(),
        ));
    }
    let timestamp = filetime_to_rfc3339(deleted_raw);
    let basename = input
        .staged_path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("$I");
    let payload_name = basename
        .strip_prefix("$I")
        .map(|suffix| format!("$R{suffix}"));
    let mut attributes = Map::new();
    attributes.insert("original_path".into(), Value::String(original_path));
    attributes.insert("original_size".into(), json!(original_size));
    attributes.insert("deletion_time_raw_filetime".into(), json!(deleted_raw));
    attributes.insert("recycle_record_version".into(), json!(version));
    if let Some(payload_name) = payload_name {
        attributes.insert("paired_payload_name".into(), Value::String(payload_name));
    }
    attributes.insert(
        "relationship".into(),
        Value::String("recycle_metadata_for_payload".into()),
    );
    let mut provenance = provenance(
        input,
        "windows-recycle-bin-index",
        "$I header and UTF-16 path",
        Some(schema),
    );
    provenance.byte_offset = Some(0);
    provenance.byte_length = Some(data.len() as u64);
    let artifact = Artifact {
        artifact_type: "os.deleted_item".into(),
        category: "data".into(),
        timestamp,
        attributes,
        provenance,
        sensitivity: "private".into(),
    };
    let mut stats = ParseStats::default();
    stats.records_seen = 1;
    emit_artifact(artifact, config, &mut stats, sink)?;
    Ok(stats)
}

fn le_u64(data: &[u8], offset: usize) -> Result<u64, PluginError> {
    let bytes: [u8; 8] = data
        .get(offset..offset + 8)
        .ok_or_else(|| PluginError::Malformed("truncated little-endian u64".into()))?
        .try_into()
        .unwrap();
    Ok(u64::from_le_bytes(bytes))
}
fn le_u32(data: &[u8], offset: usize) -> Result<u32, PluginError> {
    let bytes: [u8; 4] = data
        .get(offset..offset + 4)
        .ok_or_else(|| PluginError::Malformed("truncated little-endian u32".into()))?
        .try_into()
        .unwrap();
    Ok(u32::from_le_bytes(bytes))
}
pub(crate) fn decode_utf16_nul(data: &[u8]) -> String {
    let units = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|value| *value != 0)
        .collect::<Vec<_>>();
    String::from_utf16_lossy(&units).trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::decode_utf16_nul;
    #[test]
    fn decodes_bounded_utf16_path() {
        let bytes = [b'C', 0, b':', 0, b'\\', 0, b'x', 0, 0, 0, b'z', 0];
        assert_eq!(decode_utf16_nul(&bytes), r"C:\x");
    }
}
