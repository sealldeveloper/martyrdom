use crate::{time::filetime_to_rfc3339, *};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{BufReader, Read, Seek, SeekFrom},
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
    // Quick directory-parent index pass so every emitted record carries a
    // reconstructed full path (e.g. "/Users/Alice/flag.zip") instead of bare filename.
    let dir_parents = build_dir_parent_map(&input.staged_path, total, size as usize, c, &cancel);
    reader.seek(SeekFrom::Start(0))?;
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
        reader.read_exact(&mut buf)?;
        stats.records_seen += 1;
        stats.bytes_scanned += size;
        if stats.records_seen % 4096 == 0 {
            sink.progress(stats.bytes_scanned, Some(total), "Scanning MFT slots")?;
        }
        if buf.iter().all(|&x| x == 0) {
            stats.zero_padding_bytes += size;
            continue;
        }
        match decode(&mut buf, offset, input, c, &dir_parents) {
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
    dir_parents: &HashMap<u64, (u64, String)>,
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
    let mut full_path: Option<String> = None;
    let best_name = names
        .iter()
        .find(|n| n["namespace"].as_u64() != Some(2))
        .or_else(|| names.first());
    if let Some(best) = best_name
        && let Some(leaf) = best["filename"].as_str()
        && !leaf.is_empty()
    {
        let parent_ref = best["parentFileReference"]["recordNumber"]
            .as_u64()
            .unwrap_or(5);
        full_path = Some(reconstruct_full_path(leaf, parent_ref, number, dir_parents));
    }
    let Value::Object(mut attributes) = json!({"semantic_type":KIND,"platform":"windows","evidenceKind":"ntfs_mft","recordIndex":index,"recordOffset":offset,"recordLength":size,"usedBytes":used,"firstAttributeOffset":first,"fileReference":reference(number|(u64::from(word(b,16))<<48)),"baseFileReference":reference(quad(b,32)),"linkCount":word(b,18),"flags":flags,"inUse":flags&1!=0,"isDirectory":flags&2!=0,"usaOffset":usa,"usaCount":count,"sectorBytes":sector,"usaVerified":true,"standardInformation":si,"fileNames":names})
    else {
        unreachable!()
    };
    if let Some(fp) = full_path {
        attributes.insert("fullPath".into(), Value::String(fp));
    }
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

fn build_dir_parent_map(
    path: &std::path::Path,
    total: u64,
    size: usize,
    c: ParseConfig,
    cancel: &Arc<AtomicBool>,
) -> HashMap<u64, (u64, String)> {
    let mut map = HashMap::new();
    let Ok(file) = File::open(path) else {
        return map;
    };
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut buf = vec![0u8; size];
    let max_slots = (total / size as u64).min(c.max_records.min(HARD_MAX_RECORDS));
    for slot in 0..max_slots {
        if slot % 8192 == 0 && cancel.load(Ordering::Relaxed) {
            break;
        }
        if reader.read_exact(&mut buf).is_err() {
            break;
        }
        if &buf[..4] != b"FILE" || dword(&buf, 28) as usize != size {
            continue;
        }
        let flags = word(&buf, 22);
        // Only directory entries can be parents in a path chain.
        if flags & 2 == 0 {
            continue;
        }
        let usa = word(&buf, 4) as usize;
        let count = word(&buf, 6) as usize;
        let first = word(&buf, 20) as usize;
        let used = dword(&buf, 24) as usize;
        if first % 8 != 0 || first + 4 > used || used > size || usa < 42 || usa % 2 != 0 || count < 2 || size % (count - 1) != 0 {
            continue;
        }
        let sector = size / (count - 1);
        if !matches!(sector, 512 | 1024 | 2048 | 4096) || usa + count * 2 > first.min(sector - 2) {
            continue;
        }
        let mut usa_ok = true;
        for n in 1..count {
            let end = n * sector;
            if buf[end - 2..end] != buf[usa..usa + 2] {
                usa_ok = false;
                break;
            }
            buf.copy_within(usa + 2 * n..usa + 2 * n + 2, end - 2);
        }
        if !usa_ok {
            continue;
        }
        let number = if usa >= 48 { dword(&buf, 44) as u64 } else { slot };
        let mut pos = first;
        let mut best: Option<(u8, u64, String)> = None;
        while pos + 16 <= used {
            let a = &buf[pos..used];
            let kind = dword(a, 0);
            if kind == u32::MAX {
                break;
            }
            let len = dword(a, 4) as usize;
            if len < 16 || len % 8 != 0 || len > a.len() {
                break;
            }
            if kind == 0x30 && a[8] == 0 && a[9] == 0 {
                let start = word(a, 20) as usize;
                let length = dword(a, 16) as usize;
                if start >= 24 && start <= len && length <= len - start && length >= 66 {
                    let v = &a[start..start + length];
                    let nbytes = v[64] as usize * 2;
                    let ns = v[65];
                    if nbytes > 0 && nbytes as u64 <= c.max_filename_bytes && 66 + nbytes == v.len() && ns <= 3 {
                        let filename: String =
                            char::decode_utf16(v[66..].chunks_exact(2).map(|p| word(p, 0)))
                                .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
                                .collect();
                        let parent = quad(v, 0) & 0xffff_ffff_ffff;
                        // Prefer Win32/Win32+DOS/POSIX (ns != 2) over DOS 8.3 (ns == 2).
                        let replace = match &best {
                            None => true,
                            Some((prev_ns, _, _)) => *prev_ns == 2 && ns != 2,
                        };
                        if replace {
                            best = Some((ns, parent, filename));
                        }
                    }
                }
            }
            pos += len;
        }
        if let Some((_, parent, name)) = best {
            map.insert(number, (parent, name));
        }
    }
    map
}

fn reconstruct_full_path(
    leaf: &str,
    mut parent: u64,
    self_num: u64,
    dir_parents: &HashMap<u64, (u64, String)>,
) -> String {
    if self_num == 5 || leaf == "." {
        return "/".into();
    }
    let mut parts = vec![leaf];
    let mut visited = HashSet::new();
    visited.insert(self_num);
    for _ in 0..64 {
        if parent == 5 || !visited.insert(parent) {
            break;
        }
        let Some((next_parent, name)) = dir_parents.get(&parent) else {
            break;
        };
        if !name.is_empty() && name != "." {
            parts.push(name.as_str());
        }
        parent = *next_parent;
    }
    parts.reverse();
    format!("/{}", parts.join("/"))
}
