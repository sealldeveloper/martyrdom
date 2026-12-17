//! Read-only preview of NTFS directory index attribute values. Offsets are
//! relative to the supplied bytes, not volume addresses or MFT offsets.
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

const MAX_INPUT: usize = 16 * 1024 * 1024;
const MAX_NODE: usize = 64 * 1024;
const MAX_NODES: usize = 2048;
const MAX_ENTRIES: usize = 4096;

// Callers first bound the entire containing fixed-size structure.
fn word(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes([b[p], b[p + 1]])
}

fn dword(b: &[u8], p: usize) -> u32 {
    u32::from(word(b, p)) | (u32::from(word(b, p + 2)) << 16)
}

fn quad(b: &[u8], p: usize) -> u64 {
    u64::from(dword(b, p)) | (u64::from(dword(b, p + 4)) << 32)
}

fn reference(raw: u64) -> Value {
    json!({"raw": raw, "mft_record": raw & 0xffff_ffff_ffff, "sequence": raw >> 48})
}

fn filetime(raw: u64) -> Value {
    let seconds = (raw / 10_000_000) as i64 - 11_644_473_600;
    let fraction = raw % 10_000_000;
    let utc = if raw == 0 || raw > i64::MAX as u64 {
        None
    } else {
        DateTime::<Utc>::from_timestamp(seconds, 0)
            .map(|dt| format!("{}.{fraction:07}Z", dt.format("%Y-%m-%dT%H:%M:%S")))
    };
    json!({"filetime": raw, "utc": utc})
}

fn attributes(bits: u32) -> Vec<&'static str> {
    [
        (1, "read_only"),
        (2, "hidden"),
        (4, "system"),
        (0x10, "directory"),
        (0x20, "archive"),
        (0x40, "device"),
        (0x80, "normal"),
        (0x100, "temporary"),
        (0x200, "sparse"),
        (0x400, "reparse_point"),
        (0x800, "compressed"),
        (0x1000, "offline"),
        (0x2000, "not_content_indexed"),
        (0x4000, "encrypted"),
        (0x8000, "integrity_stream"),
        (0x20000, "no_scrub_data"),
        (0x1000_0000, "directory_index"),
        (0x2000_0000, "view_index"),
    ]
    .into_iter()
    .filter_map(|(mask, name)| (bits & mask != 0).then_some(name))
    .collect()
}

// Accept only a consistent whole-record state. A mixture of protected and
// restored tails may be a torn write, not an export with fixups applied.
fn fixup_or_borrow(
    raw: &[u8],
    scratch: &mut Vec<u8>,
    first: usize,
) -> Result<(Value, bool), &'static str> {
    let usa = word(raw, 4) as usize;
    let count = word(raw, 6) as usize;
    if usa == 0 && count == 0 {
        return Ok((json!({"status": "USA absent; integrity unverified"}), false));
    }
    if count < 2 || usa < 40 || usa % 2 != 0 || usa + count * 2 > first {
        return Err("invalid update sequence array");
    }
    let sectors = count - 1;
    let stride = raw.len() / sectors;
    if stride * sectors != raw.len()
        || !matches!(stride, 512 | 1024 | 2048 | 4096)
        || usa + count * 2 > stride - 2
    {
        return Err("invalid USA sector geometry");
    }
    let marker = word(raw, usa);
    let mut protected = true;
    let mut restored = true;
    for i in 1..=sectors {
        let tail = word(raw, stride * i - 2);
        protected &= tail == marker;
        restored &= tail == word(raw, usa + 2 * i);
    }
    let (status, mutated) = if restored {
        ("already fixed or identical", false)
    } else if protected {
        scratch.clear();
        scratch.extend_from_slice(raw);
        for i in 1..=sectors {
            scratch.copy_within(usa + i * 2..usa + i * 2 + 2, stride * i - 2);
        }
        ("fixups applied", true)
    } else {
        return Err("USA mismatch; possible torn INDX buffer");
    };
    Ok((
        json!({"status": status, "relative_offset": usa, "count": count,
              "sequence": marker, "stride_bytes": stride}),
        mutated,
    ))
}

struct Entry<'a> {
    bytes: &'a [u8],
    key: &'a [u8],
    flags: u16,
    child: Option<u64>,
}

impl<'a> Entry<'a> {
    fn read(b: &'a [u8]) -> Option<Self> {
        b.get(..16)?;
        let len = word(b, 8) as usize;
        let key_len = word(b, 10) as usize;
        let flags = word(b, 12);
        let subtree = flags & 1 != 0;
        let expected = (16 + key_len).next_multiple_of(8) + if subtree { 8 } else { 0 };
        if flags > 3 || len != expected || (flags & 2 != 0) != (key_len == 0) {
            return None;
        }
        let bytes = b.get(..len)?;
        Some(Self {
            bytes,
            key: &bytes[16..16 + key_len],
            flags,
            child: subtree.then(|| quad(bytes, len - 8)),
        })
    }

    fn filename(
        &self,
        base: usize,
        pos: usize,
        slack: bool,
        units: &mut Vec<u16>,
    ) -> Option<Value> {
        let k = self.key;
        k.get(..66)?;
        if k[64] == 0 || k.len() != 66 + 2 * k[64] as usize {
            return None;
        }
        let namespace = ["POSIX", "Win32", "DOS", "Win32 and DOS"][..]
            .get(k[65] as usize)
            .copied()?;
        units.clear();
        units.extend(k[66..].chunks_exact(2).map(|v| word(v, 0)));
        let name = String::from_utf16(units);
        let file = quad(self.bytes, 0);
        let parent = quad(k, 0);
        if slack
            && (file == 0
                || parent == 0
                || name.is_err()
                || units.iter().any(|&c| matches!(c, 0 | 47 | 92)))
        {
            return None;
        }
        let invalid = name.is_err();
        let filename = name.unwrap_or_else(|_| String::from_utf16_lossy(units));
        let bits = dword(k, 56);
        Some(json!({
            "source": if slack { "slack_candidate" } else { "index_entry" },
            "node_offset": base, "entry_offset": base + pos, "key_offset": base + pos + 16,
            "filename_offset": base + pos + 82, "entry_bytes": self.bytes.len(),
            "key_bytes": k.len(), "entry_flags": self.flags, "child_vcn": self.child,
            "filename": filename, "lossy_utf16": invalid, "namespace": namespace,
            "file_reference": reference(file), "parent_reference": reference(parent),
            "allocated_size": quad(k, 40), "real_size": quad(k, 48),
            "attribute_flags": bits, "attributes": attributes(bits),
            "ea_or_reparse_value": dword(k, 60),
            "created": filetime(quad(k, 8)), "modified": filetime(quad(k, 16)),
            "mft_changed": filetime(quad(k, 24)), "accessed": filetime(quad(k, 32)),
        }))
    }
}

#[derive(Default)]
struct Preview {
    nodes: Vec<Value>,
    entries: Vec<Value>,
    slack: usize,
    limited: bool,
    node_scratch: Vec<u8>,
    utf16_scratch: Vec<u16>,
}

impl Preview {
    fn node(&mut self, input: &[u8], base: usize, root: bool) -> Result<usize, &'static str> {
        let h = if root { 16 } else { 24 };
        let header = input.get(h..h + 16).ok_or("short index header")?;
        let first = dword(header, 0) as usize;
        let used = dword(header, 4) as usize;
        let allocated = dword(header, 8) as usize;
        if allocated > MAX_NODE - h
            || first < 16
            || first > used
            || used > allocated
            || used - first < 16
            || first % 8 != 0
            || used % 8 != 0
        {
            return Err("invalid index header bounds");
        }
        let (first, used, end) = (h + first, h + used, h + allocated);
        let raw = input.get(..end).ok_or("truncated index node")?;
        let (mut info, use_scratch) = if root {
            (
                json!({"type": "INDEX_ROOT", "collation": dword(raw, 4),
                       "index_buffer_bytes": dword(raw, 8), "clusters_per_buffer": raw[12] as i8}),
                false,
            )
        } else {
            if !end.is_power_of_two() || end < 512 {
                return Err("invalid INDX buffer size");
            }
            let (usa, mutated) = fixup_or_borrow(raw, &mut self.node_scratch, first)?;
            (
                json!({"type": "INDX", "vcn": quad(raw, 16), "lsn": quad(raw, 8), "usa": usa}),
                mutated,
            )
        };
        let b: &[u8] = if use_scratch {
            &self.node_scratch
        } else {
            raw
        };
        info["offset"] = json!(base);
        info["flags"] = json!(header[12]);
        info["first_entry_offset"] = json!(base + first);
        info["slack_offset"] = json!(base + used);
        info["end_offset_exclusive"] = json!(base + end);

        let start = self.entries.len();
        let mut pos = first;
        while pos < used && self.entries.len() < MAX_ENTRIES {
            let Some(entry) = Entry::read(&b[pos..used]) else {
                break;
            };
            if entry.key.is_empty() {
                info["end_entry_offset"] = json!(base + pos);
                info["rightmost_child_vcn"] = json!(entry.child);
                pos += entry.bytes.len();
                break;
            }
            let Some(row) = entry.filename(base, pos, false, &mut self.utf16_scratch) else {
                break;
            };
            self.entries.push(row);
            pos += entry.bytes.len();
        }
        if self.entries.len() == MAX_ENTRIES {
            self.limited = true;
        } else if pos != used || info["end_entry_offset"].is_null() {
            if start == self.entries.len() && info["end_entry_offset"].is_null() {
                return Err("invalid $FILE_NAME entry or non-directory index");
            }
            info["warning"] = json!(format!(
                "Invalid entry chain or missing terminator at {}",
                base + pos
            ));
        }
        info["index_entries"] = json!(self.entries.len() - start);

        // Only aligned, complete entries wholly beyond the declared used area.
        let before = self.slack;
        pos = used;
        while pos + 88 <= end {
            if self.entries.len() == MAX_ENTRIES {
                self.limited = true;
                break;
            }
            if let Some(entry) = Entry::read(&b[pos..])
                && let Some(row) = entry.filename(base, pos, true, &mut self.utf16_scratch)
            {
                self.entries.push(row);
                self.slack += 1;
                pos += entry.bytes.len();
            } else {
                pos += 8;
            }
        }
        info["slack_candidates"] = json!(self.slack - before);
        self.nodes.push(info);
        Ok(end)
    }
}

pub fn parse(bytes: &[u8]) -> Result<Value, String> {
    let input = &bytes[..bytes.len().min(MAX_INPUT)];
    let mut preview = Preview::default();
    let mut rejected = Vec::new();
    let mut pos = 0;
    // A resident INDEX_ROOT value starts with the indexed attribute type.
    if input.starts_with(&0x30u32.to_le_bytes()) {
        pos = preview
            .node(input, 0, true)
            .map_err(|e| format!("INDEX_ROOT: {e}"))?;
    }
    while pos < input.len() {
        if preview.nodes.len() + rejected.len() >= MAX_NODES || preview.entries.len() >= MAX_ENTRIES
        {
            preview.limited = true;
            break;
        }
        if input[pos..].starts_with(b"INDX") {
            match preview.node(&input[pos..], pos, false) {
                Ok(len) => {
                    pos += len;
                    continue;
                }
                Err(reason) => rejected.push(json!({"offset": pos, "reason": reason})),
            }
        }
        pos = (pos + 1).next_multiple_of(512);
    }
    if preview.nodes.is_empty() {
        let reason = rejected
            .first()
            .and_then(|v| v["reason"].as_str())
            .unwrap_or("no INDEX_ROOT or sector-aligned INDX buffers");
        return Err(format!("Cannot parse NTFS $I30: {reason}"));
    }
    Ok(json!({
        "format": "NTFS $I30", "input_bytes": bytes.len(),
        "scan_end_exclusive": pos.min(input.len()),
        "limited": preview.limited || input.len() < bytes.len(),
        "index_entry_count": preview.entries.len() - preview.slack,
        "slack_candidate_count": preview.slack,
        "interpretation": "Offsets are input-relative bytes. Index entries do not establish current allocation. Slack candidates are possible remnants, not proof of deletion. Times and sizes are from $FILE_NAME, not $STANDARD_INFORMATION.",
        "nodes": preview.nodes, "rejected_buffers": rejected, "entries": preview.entries,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(root: bool) -> Vec<u8> {
        let mut b = vec![0u8; 1024];
        let (h, p) = if root {
            b[0] = 0x30;
            b[4] = 1;
            b[9] = 4;
            (16usize, 32usize)
        } else {
            b[..4].copy_from_slice(b"INDX");
            b[4] = 40;
            b[6] = 3;
            b[40..44].copy_from_slice(&[0xaa, 0xbb, b'c', 0]);
            (24usize, 424usize) // last character spans the first sector trailer
        };
        for (offset, value) in [(h, p - h), (h + 4, p + 104 - h), (h + 8, 1024 - h)] {
            b[offset..offset + 4].copy_from_slice(&(value as u32).to_le_bytes());
        }
        b[p] = 42;
        b[p + 6] = 7;
        b[p + 8] = 88;
        b[p + 10] = 72;
        b[p + 16] = 5;
        b[p + 24..p + 32].copy_from_slice(&116_444_736_000_000_001u64.to_le_bytes());
        b[p + 64] = 123;
        b[p + 72] = 32;
        b[p + 80..p + 88].copy_from_slice(&[3, 1, b'a', 0, b'b', 0, b'c', 0]);
        b[p + 96] = 16;
        b[p + 100] = 2;
        b
    }

    #[test]
    fn resident_and_slack_are_distinct() {
        let mut b = fixture(true);
        b.copy_within(32..120, 152);
        let v = parse(&b).unwrap();
        let row = &v["entries"][0];
        assert_eq!(row["file_reference"]["sequence"], 7);
        assert_eq!(row["file_reference"]["mft_record"], 42);
        assert_eq!(row["parent_reference"]["mft_record"], 5);
        assert_eq!(row["real_size"], 123);
        assert_eq!(row["attributes"][0], "archive");
        assert_eq!(row["created"]["utc"], "1970-01-01T00:00:00.0000001Z");
        assert_eq!(v["index_entry_count"], 1);
        assert_eq!(v["slack_candidate_count"], 1);
        assert_eq!(v["entries"][1]["source"], "slack_candidate");
        assert_eq!(v["entries"][1]["entry_offset"], 152);
    }

    #[test]
    fn protected_and_restored_buffers() {
        let mut b = fixture(false);
        b[510..512].copy_from_slice(&[0xaa, 0xbb]);
        b[1022..].copy_from_slice(&[0xaa, 0xbb]);
        b.extend(fixture(false));
        let v = parse(&b).unwrap();
        assert_eq!(v["entries"][0]["filename"], "abc");
        assert_eq!(v["entries"][1]["filename"], "abc");
        assert_eq!(v["entries"][1]["filename_offset"], 1530);
        assert_eq!(b[510], 0xaa);
    }

    #[test]
    fn reject_torn_truncated_and_invalid_lengths() {
        let mut b = fixture(false);
        b[510] = 0;
        assert!(parse(&b).unwrap_err().contains("USA mismatch"));
        let mut root = fixture(true);
        for n in 0..root.len() {
            assert!(parse(&root[..n]).is_err());
        }
        root[40] = 0;
        assert!(parse(&root).is_err());
        root[20..24].fill(0xff);
        assert!(parse(&root).is_err());
    }
}
