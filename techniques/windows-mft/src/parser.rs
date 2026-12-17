use crate::{time::filetime_to_rfc3339, *};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{BufReader, Read},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const KIND: &str = "fs.mft_record";

// Callers check the enclosing fixed-size structure before accessing fields.
fn word(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
fn dword(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn quad(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

pub fn parse_input(
    input: &InputMessage,
    c: ParseConfig,
    cancel: Arc<AtomicBool>,
    sink: &mut impl ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let meta = fs::symlink_metadata(&input.staged_path)?;
    if !meta.is_file() {
        return Err(PluginError::UnsupportedInput(
            "expected a staged regular file".into(),
        ));
    }
    let total = meta.len();
    let limit = c.max_input_bytes.min(HARD_MAX_INPUT_BYTES);
    if total > limit {
        return Err(PluginError::InputTooLarge {
            actual: total,
            limit,
        });
    }
    if total < 48 {
        return Err(PluginError::Malformed("short FILE header".into()));
    }
    let mut reader = BufReader::with_capacity(256 * 1024, File::open(&input.staged_path)?);
    let mut buf = vec![0; 48];
    reader.read_exact(&mut buf)?;
    let size = dword(&buf, 28) as u64;
    if &buf[..4] != b"FILE"
        || !size.is_power_of_two()
        || !(512..=c.max_record_bytes.min(HARD_MAX_RECORD_BYTES)).contains(&size)
    {
        return Err(PluginError::Malformed(
            "cannot establish FILE record stride".into(),
        ));
    }
    buf.resize(size as usize, 0);
    let mut stats = ParseStats::default();
    while stats.bytes_scanned < total {
        if cancel.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let offset = stats.bytes_scanned;
        if stats.records_seen >= c.max_records.min(HARD_MAX_RECORDS) {
            stats.partial = true;
            stats.partial_reason = Some("record_limit".into());
            stats.warnings += 1;
            sink.warning(Warning {
                code: "PARTIAL_RECORD_LIMIT".into(),
                message: format!("record limit reached at byte {offset}"),
            })?;
            break;
        }
        if total - offset < size {
            stats.partial = true;
            stats.partial_reason = Some("truncated_record".into());
            stats.warnings += 1;
            stats.malformed_records += 1;
            sink.warning(Warning {
                code: "TRUNCATED_RECORD".into(),
                message: format!("incomplete FILE slot at byte {offset}"),
            })?;
            break;
        }
        let start = if offset == 0 { 48 } else { 0 };
        reader.read_exact(&mut buf[start..])?;
        stats.records_seen += 1;
        stats.bytes_scanned += size;
        if stats.records_seen % 4096 == 0 {
            sink.progress(stats.bytes_scanned, Some(total), "Scanning MFT slots")?;
        }
        if buf.iter().all(|&x| x == 0) {
            stats.zero_padding_bytes += size;
            continue;
        }
        match decode(&mut buf, offset, input, c) {
            Ok(a) => {
                sink.artifact(a)?;
                stats.record(KIND);
            }
            Err(reason) => {
                stats.malformed_records += 1;
                stats.partial = true;
                stats
                    .partial_reason
                    .get_or_insert_with(|| "malformed_records".into());
                if stats.warnings < 32 {
                    stats.warnings += 1;
                    sink.warning(Warning {
                        code: "MALFORMED_FILE_RECORD".into(),
                        message: format!("byte {offset}: {reason}"),
                    })?;
                }
            }
        }
    }
    Ok(stats)
}

fn reference(raw: u64) -> Value {
    json!({"raw":raw.to_string(),"recordNumber":raw&0xffff_ffff_ffff,"sequenceNumber":raw>>48})
}
fn times(b: &[u8]) -> Value {
    let mut t = json!({});
    for (i, name) in ["created", "modified", "mftChanged", "accessed"]
        .iter()
        .enumerate()
    {
        let raw = quad(b, i * 8);
        t[*name] = json!({"filetime":raw.to_string(),"utc":filetime_to_rfc3339(raw)});
    }
    t
}

fn decode(
    b: &mut [u8],
    offset: u64,
    input: &InputMessage,
    c: ParseConfig,
) -> Result<Artifact, &'static str> {
    let size = b.len();
    if &b[..4] != b"FILE" || dword(b, 28) as usize != size {
        return Err("invalid FILE signature or allocated size");
    }
    let usa = word(b, 4) as usize;
    let count = word(b, 6) as usize;
    let first = word(b, 20) as usize;
    let used = dword(b, 24) as usize;
    if first % 8 != 0 || first + 4 > used || used > size {
        return Err("invalid used size or attribute offset");
    }
    if usa < 42 || usa % 2 != 0 || count < 2 || size % (count - 1) != 0 {
        return Err("invalid USA header");
    }
    let sector = size / (count - 1);
    if !matches!(sector, 512 | 1024 | 2048 | 4096) || usa + count * 2 > first.min(sector - 2) {
        return Err("invalid USA geometry");
    }
    // Restore protected words only in this disposable slot, never in evidence.
    for n in 1..count {
        let end = n * sector;
        if b[end - 2..end] != b[usa..usa + 2] {
            return Err("USA trailer mismatch");
        }
        b.copy_within(usa + 2 * n..usa + 2 * n + 2, end - 2);
    }
    let mut pos = first;
    let mut si = Value::Null;
    let mut names = Vec::new();
    loop {
        let a = &b[pos..used];
        if a.len() < 4 {
            return Err("missing attribute terminator");
        }
        let kind = dword(a, 0);
        if kind == u32::MAX {
            break;
        }
        if a.len() < 16 {
            return Err("short attribute header");
        }
        let len = dword(a, 4) as usize;
        if a[8] > 1 || len < if a[8] == 0 { 24 } else { 64 } || len % 8 != 0 || len > a.len() {
            return Err("invalid attribute extent");
        }
        if matches!(kind, 0x10 | 0x30) {
            if a[8] != 0 || a[9] != 0 {
                return Err("expected unnamed resident metadata");
            }
            let start = word(a, 20) as usize;
            let length = dword(a, 16) as usize;
            if start < 24 || start > len || length > len - start {
                return Err("invalid resident extent");
            }
            let v = &a[start..start + length];
            let attr_offset = offset + pos as u64;
            if kind == 0x10 {
                if v.len() < 36 || !si.is_null() {
                    return Err("short or duplicate STANDARD_INFORMATION");
                }
                si = json!({"attributeOffset":attr_offset,"timestamps":times(v),"flags":dword(v,32)});
            } else {
                if v.len() < 66 {
                    return Err("short FILE_NAME");
                }
                let bytes = v[64] as usize * 2;
                if bytes == 0
                    || bytes as u64 > c.max_filename_bytes
                    || 66 + bytes != v.len()
                    || v[65] > 3
                {
                    return Err("invalid FILE_NAME size or namespace");
                }
                let filename: String =
                    char::decode_utf16(v[66..].chunks_exact(2).map(|p| word(p, 0)))
                        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
                        .collect();
                names.push(json!({"attributeOffset":attr_offset,"filename":filename,"namespace":v[65],"parentFileReference":reference(quad(v,0)),"timestamps":times(&v[8..]),"flags":dword(v,56)}));
            }
        }
        pos += len;
    }
    let index = offset / size as u64;
    let number = if usa >= 48 {
        dword(b, 44) as u64
    } else {
        index
    };
    let flags = word(b, 22);
    let timestamp = si["timestamps"]["modified"]["utc"]
        .as_str()
        .map(str::to_owned);
    let Value::Object(attributes) = json!({"semantic_type":KIND,"platform":"windows","evidenceKind":"ntfs_mft","recordIndex":index,"recordOffset":offset,"recordLength":size,"usedBytes":used,"firstAttributeOffset":first,"fileReference":reference(number|(u64::from(word(b,16))<<48)),"baseFileReference":reference(quad(b,32)),"linkCount":word(b,18),"flags":flags,"inUse":flags&1!=0,"isDirectory":flags&2!=0,"usaOffset":usa,"usaCount":count,"sectorBytes":sector,"usaVerified":true,"standardInformation":si,"fileNames":names})
    else {
        unreachable!()
    };
    Ok(Artifact {
        artifact_type: KIND.into(),
        category: "file-system".into(),
        timestamp,
        attributes,
        sensitivity: "internal".into(),
        provenance: Provenance {
            source: source_name(input),
            source_object_id: input.object_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: "NTFS MFT".into(),
            locator: format!("$MFT:FILE[{index}]@{offset}"),
            schema_version: "1".into(),
            byte_offset: offset,
            byte_length: size as u64,
        },
    })
}
