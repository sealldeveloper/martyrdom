use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufReader, Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

pub const ID: &str = "org.martyrdom.ntfs.resident-recovery";
pub const MAX_INPUT: u64 = 4 * 1024 * 1024 * 1024;
const MAX_RECORDS: u64 = 2_000_000;
const MAX_FILES: usize = 256;
const MAX_RECOVERED_BYTES: usize = 16 * 1024 * 1024;
pub type Result<T> = std::result::Result<T, &'static str>;

fn u16le(b: &[u8], o: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        b.get(o..o + 2)
            .ok_or("short field")?
            .try_into()
            .map_err(|_| "short field")?,
    ))
}
fn u32le(b: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        b.get(o..o + 4)
            .ok_or("short field")?
            .try_into()
            .map_err(|_| "short field")?,
    ))
}
fn u64le(b: &[u8], o: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        b.get(o..o + 8)
            .ok_or("short field")?
            .try_into()
            .map_err(|_| "short field")?,
    ))
}
fn check(cancelled: &AtomicBool) -> Result<()> {
    if cancelled.load(Ordering::Relaxed) {
        Err("cancelled")
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct FileName {
    pub name: String,
    pub parent: u64,
    pub parent_sequence: u16,
    pub namespace: u8,
}
#[derive(Debug, Clone)]
pub struct Resident {
    pub bytes: Vec<u8>,
    pub attribute_id: u16,
    pub attribute_offset: usize,
    pub value_offset: usize,
    pub flags: u16,
}
#[derive(Debug)]
pub struct Record {
    pub sequence: u16,
    pub flags: u16,
    pub base: u64,
    pub names: Vec<FileName>,
    pub data: Vec<Resident>,
    pub unnamed_data_attributes: usize,
    pub fixups: Vec<usize>,
}

/// Parse exactly one FILE record, restoring its update-sequence words first.
/// Never interpret a raw slice crossing an NTFS sector trailer as file content.
pub fn parse_record(raw: &[u8]) -> Result<Record> {
    let length = raw.len();
    if !(1024..=65536).contains(&length)
        || !length.is_power_of_two()
        || raw.get(..4) != Some(b"FILE")
    {
        return Err("invalid FILE record");
    }
    let mut b = raw.to_vec();
    let usa = u16le(&b, 4)? as usize;
    let count = u16le(&b, 6)? as usize;
    let first = u16le(&b, 20)? as usize;
    if count < 2
        || usa < 48
        || first > length
        || usa.checked_add(count * 2).ok_or("USA overflow")? > first
        || length % (count - 1) != 0
    {
        return Err("invalid USA bounds");
    }
    let sector = length / (count - 1);
    if ![512, 4096].contains(&sector) {
        return Err("unsupported sector geometry");
    }
    let marker = b.get(usa..usa + 2).ok_or("invalid USA marker")?.to_vec();
    let mut fixups = Vec::new();
    for index in 1..count {
        let trailer = index * sector - 2;
        if b.get(trailer..trailer + 2) != Some(marker.as_slice()) {
            return Err("torn FILE record");
        }
        let word = [b[usa + index * 2], b[usa + index * 2 + 1]];
        b[trailer..trailer + 2].copy_from_slice(&word);
        fixups.push(trailer);
    }
    let used = u32le(&b, 24)? as usize;
    if u32le(&b, 28)? as usize != length || first < 48 || first >= used || used > length {
        return Err("invalid FILE bounds");
    }
    let mut record = Record {
        sequence: u16le(&b, 16)?,
        flags: u16le(&b, 22)?,
        base: u64le(&b, 32)?,
        names: Vec::new(),
        data: Vec::new(),
        unnamed_data_attributes: 0,
        fixups,
    };
    let mut cursor = first;
    let mut ended = false;
    for _ in 0..1024 {
        let kind = u32le(&b[..used], cursor)?;
        if kind == 0xffffffff {
            ended = true;
            break;
        }
        let size = u32le(&b[..used], cursor + 4)? as usize;
        if size < 24
            || size % 8 != 0
            || cursor.checked_add(size).ok_or("attribute overflow")? > used
        {
            return Err("invalid attribute bounds");
        }
        let attr = &b[cursor..cursor + size];
        if kind == 0x80 && attr[9] == 0 {
            record.unnamed_data_attributes += 1;
        }
        match attr[8] {
            0 => {
                let value_size = u32le(attr, 16)? as usize;
                let offset = u16le(attr, 20)? as usize;
                if offset < 24 || offset.checked_add(value_size).ok_or("resident overflow")? > size
                {
                    return Err("invalid resident bounds");
                }
                let value = &attr[offset..offset + value_size];
                if kind == 0x30 {
                    if value.len() < 66 || 66 + value[64] as usize * 2 > value.len() {
                        return Err("invalid filename bounds");
                    }
                    let units: Vec<u16> = value[66..66 + value[64] as usize * 2]
                        .chunks_exact(2)
                        .map(|p| u16::from_le_bytes([p[0], p[1]]))
                        .collect();
                    let name = String::from_utf16(&units).map_err(|_| "invalid filename UTF-16")?;
                    if name.len() > 1024
                        || name.is_empty()
                        || name.contains(['/', '\\'])
                        || name.chars().any(char::is_control)
                        || name == ".."
                    {
                        return Err("unsafe filename");
                    }
                    let parent = u64le(value, 0)?;
                    record.names.push(FileName {
                        name,
                        parent: parent & 0xffffffffffff,
                        parent_sequence: (parent >> 48) as u16,
                        namespace: value[65],
                    });
                }
                if kind == 0x80 && attr[9] == 0 {
                    record.data.push(Resident {
                        bytes: value.to_vec(),
                        attribute_id: u16le(attr, 14)?,
                        attribute_offset: cursor,
                        value_offset: cursor + offset,
                        flags: u16le(attr, 12)?,
                    });
                }
            }
            1 => {
                if size < 64 {
                    return Err("short nonresident header");
                }
            }
            _ => return Err("invalid resident discriminator"),
        }
        cursor += size;
    }
    if !ended {
        return Err("missing attribute terminator");
    }
    Ok(record)
}

fn selected_name(record: &Record) -> Result<&FileName> {
    let long: Vec<_> = record
        .names
        .iter()
        .filter(|n| matches!(n.namespace, 1 | 3))
        .collect();
    if long.is_empty() {
        if record.names.len() == 1 && record.names[0].namespace == 0 {
            return Ok(&record.names[0]);
        }
        return Err("missing unambiguous filename");
    }
    let first = long[0];
    if long.iter().any(|n| {
        n.name != first.name
            || n.parent != first.parent
            || n.parent_sequence != first.parent_sequence
    }) {
        return Err("ambiguous hardlink parent");
    }
    Ok(first)
}

fn guid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn masterkey_header(bytes: &[u8], name: &str) -> bool {
    if bytes.len() < 124 || !guid(name) || !matches!(u32le(bytes, 0), Ok(1 | 2)) {
        return false;
    }
    let units: Vec<u16> = bytes[12..84]
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    String::from_utf16(&units).is_ok_and(|header| header.eq_ignore_ascii_case(name))
}
fn protect_path(path: &str) -> bool {
    let parts: Vec<_> = path.split('/').collect();
    let lower: Vec<_> = parts.iter().map(|p| p.to_ascii_lowercase()).collect();
    if parts.len() < 4 {
        return false;
    }
    // No host identity, password, or scope inference from a GUID alone.
    lower.windows(2).any(|w| w == ["microsoft", "protect"])
        && parts[..parts.len() - 1].iter().any(|p| {
            p.starts_with("S-1-5-")
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
        })
}

#[derive(Debug)]
pub struct Recovered {
    pub record_number: u64,
    pub sequence: u16,
    pub record_size: usize,
    pub original_path: String,
    pub resident: Resident,
    pub fixups: Vec<usize>,
    pub parent_chain: Vec<Value>,
}
impl Recovered {
    pub fn sha256(&self) -> String {
        format!("{:x}", Sha256::digest(&self.resident.bytes))
    }
    pub fn metadata(&self) -> Value {
        json!({"recordNumber":self.record_number,"recordSequence":self.sequence,"recordSize":self.record_size,
            "recordByteOffset":self.record_number*self.record_size as u64,"originalPath":self.original_path,
            "attributeId":self.resident.attribute_id,"attributeOffsetInRecord":self.resident.attribute_offset,
            "residentValueOffsetInRecord":self.resident.value_offset,"residentBytes":self.resident.bytes.len(),
            "updateSequenceFixupOffsets":self.fixups,"parentChain":self.parent_chain,
            "sha256":self.sha256(),"encryptedMasterKeyFile":true,"decrypted":false,"credentialPlaintextEmitted":false})
    }
}
#[derive(Debug, Default)]
pub struct ScanResult {
    pub files: Vec<Recovered>,
    pub records_scanned: u64,
    pub invalid_file_records: u64,
    pub rejected_paths: u64,
    pub source_sha256: String,
}

fn parent_path(
    file: &mut File,
    index: u64,
    record_size: usize,
    total: u64,
    cancelled: &AtomicBool,
) -> Result<(String, Vec<Value>)> {
    let mut current = index;
    let mut expected = None;
    let mut seen = std::collections::BTreeSet::new();
    let mut names = Vec::new();
    let mut chain = Vec::new();
    let mut raw = vec![0; record_size];
    for _ in 0..64 {
        check(cancelled)?;
        if current >= total || !seen.insert(current) {
            return Err("invalid parent chain");
        }
        file.seek(SeekFrom::Start(current * record_size as u64))
            .map_err(|_| "parent seek failed")?;
        file.read_exact(&mut raw)
            .map_err(|_| "parent read failed")?;
        let record = parse_record(&raw)?;
        if expected.is_some_and(|seq| seq != record.sequence)
            || record.base != 0
            || record.flags & 1 == 0
        {
            return Err("stale parent sequence or inactive record");
        }
        if current != index && record.flags & 2 == 0 {
            return Err("parent is not directory");
        }
        let name = selected_name(&record)?;
        chain.push(json!({"record":current,"sequence":record.sequence,"flags":record.flags,"name":name.name}));
        if name.name != "." {
            names.push(name.name.clone());
        }
        if name.parent == current {
            if current != 5 || name.name != "." || name.parent_sequence != record.sequence {
                return Err("invalid root reference");
            }
            names.reverse();
            let path = names.join("/");
            if path.len() > 4096 {
                return Err("path exceeds bound");
            }
            return Ok((path, chain));
        }
        if name.name == "." {
            return Err("unexpected dot filename");
        }
        current = name.parent;
        expected = Some(name.parent_sequence);
    }
    Err("parent chain exceeds bound")
}

pub fn recover_path(path: &Path, limit: u64, cancelled: &AtomicBool) -> Result<ScanResult> {
    check(cancelled)?;
    if limit == 0 || limit > MAX_INPUT {
        return Err("invalid input limit");
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| "cannot stat MFT")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > limit {
        return Err("MFT is not a bounded regular file");
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
        // O_NOATIME is Linux-specific; other Unix hosts must use a read-only
        // or no-atime evidence mount when access-time preservation is required.
        #[cfg(target_os = "linux")]
        let flags = flags | libc::O_NOATIME;
        options.custom_flags(flags);
    }
    let mut file = options
        .open(path)
        .map_err(|_| "cannot open MFT read-only")?;
    let before = file.metadata().map_err(|_| "cannot stat opened MFT")?;
    if !before.is_file() || before.len() != metadata.len() {
        return Err("MFT changed during open");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.dev() != before.dev() || metadata.ino() != before.ino() {
            return Err("MFT identity changed");
        }
    }
    let mut header = [0; 48];
    file.read_exact(&mut header).map_err(|_| "short MFT")?;
    let record_size = u32le(&header, 28)? as usize;
    if header[..4] != *b"FILE"
        || !(1024..=65536).contains(&record_size)
        || !record_size.is_power_of_two()
        || before.len() % record_size as u64 != 0
    {
        return Err("unsupported MFT geometry");
    }
    let total = before.len() / record_size as u64;
    if total > MAX_RECORDS {
        return Err("MFT record count exceeds bound");
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| "MFT seek failed")?;
    let mut result = ScanResult::default();
    let mut candidates = Vec::new();
    let mut recovered_bytes = 0usize;
    let mut source_hash = Sha256::new();
    {
        let mut reader = BufReader::with_capacity(1024 * 1024, &mut file);
        let mut raw = vec![0; record_size];
        for index in 0..total {
            check(cancelled)?;
            reader.read_exact(&mut raw).map_err(|_| "MFT read failed")?;
            source_hash.update(&raw);
            result.records_scanned += 1;
            if raw[..4] != *b"FILE" {
                continue;
            }
            let record = match parse_record(&raw) {
                Ok(r) => r,
                Err(_) => {
                    result.invalid_file_records += 1;
                    continue;
                }
            };
            if record.flags != 1
                || record.base != 0
                || record.data.len() != 1
                || record.unnamed_data_attributes != 1
            {
                continue;
            }
            let name = match selected_name(&record) {
                Ok(n) => n,
                Err(_) => continue,
            };
            let resident = &record.data[0];
            if resident.flags != 0 || !masterkey_header(&resident.bytes, &name.name) {
                continue;
            }
            if candidates.len() >= MAX_FILES
                || recovered_bytes.saturating_add(resident.bytes.len()) > MAX_RECOVERED_BYTES
            {
                return Err("candidate recovery quota exceeded");
            }
            recovered_bytes += resident.bytes.len();
            candidates.push((index, record));
        }
    }
    result.source_sha256 = format!("{:x}", source_hash.finalize());
    for (index, mut record) in candidates {
        let (path, chain) = match parent_path(&mut file, index, record_size, total, cancelled) {
            Ok(v) => v,
            Err(_) => {
                result.rejected_paths += 1;
                continue;
            }
        };
        if !protect_path(&path) {
            result.rejected_paths += 1;
            continue;
        }
        result.files.push(Recovered {
            record_number: index,
            sequence: record.sequence,
            record_size,
            original_path: path,
            resident: record.data.remove(0),
            fixups: record.fixups,
            parent_chain: chain,
        });
    }
    let after = file.metadata().map_err(|_| "cannot restat MFT")?;
    if before.len() != after.len() || before.modified().ok() != after.modified().ok() {
        return Err("MFT changed during recovery");
    }
    check(cancelled)?;
    Ok(result)
}
