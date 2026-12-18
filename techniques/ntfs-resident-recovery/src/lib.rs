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
const MAX_RECORDS: u64 = (i64::MAX - 1) as u64;
const MAX_FILES: usize = 256;
const MAX_RECOVERED_BYTES: usize = (isize::MAX - 1) as usize;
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
    let mut b = raw.to_vec();
    parse_record_in_place(&mut b, false)?.ok_or("invalid FILE record")
}

fn decode_and_validate_utf16_name(bytes: &[u8], out: Option<&mut String>) -> Result<()> {
    if bytes.is_empty() {
        return Err("unsafe filename");
    }
    let mut utf8_len = 0usize;
    let mut dot_count = 0usize;
    let mut char_count = 0usize;
    let mut out = out;
    if let Some(target) = out.as_deref_mut() {
        target.reserve(bytes.len() / 2);
    }
    for decoded in char::decode_utf16(
        bytes
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]])),
    ) {
        let ch = decoded.map_err(|_| "invalid filename UTF-16")?;
        utf8_len += ch.len_utf8();
        if utf8_len > 1024 || ch == '/' || ch == '\\' || ch.is_control() {
            return Err("unsafe filename");
        }
        char_count += 1;
        if ch == '.' {
            dot_count += 1;
        }
        if let Some(target) = out.as_deref_mut() {
            target.push(ch);
        }
    }
    if char_count == 0 || (char_count == 2 && dot_count == 2) {
        return Err("unsafe filename");
    }
    Ok(())
}

fn parse_record_in_place(b: &mut [u8], candidate_only: bool) -> Result<Option<Record>> {
    let length = b.len();
    if !(1024..=65536).contains(&length)
        || !length.is_power_of_two()
        || b.get(..4) != Some(b"FILE")
    {
        return Err("invalid FILE record");
    }
    let usa = u16le(b, 4)? as usize;
    let count = u16le(b, 6)? as usize;
    let first = u16le(b, 20)? as usize;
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
    let marker = [
        *b.get(usa).ok_or("invalid USA marker")?,
        *b.get(usa + 1).ok_or("invalid USA marker")?,
    ];
    let used = u32le(b, 24)? as usize;
    let flags = u16le(b, 22)?;
    let base = u64le(b, 32)?;
    let keep = !candidate_only || (flags == 1 && base == 0);
    let mut fixups = if keep {
        Vec::with_capacity(count - 1)
    } else {
        Vec::new()
    };
    for index in 1..count {
        let trailer = index * sector - 2;
        if b.get(trailer..trailer + 2) != Some(&marker[..]) {
            return Err("torn FILE record");
        }
        let word = [b[usa + index * 2], b[usa + index * 2 + 1]];
        b[trailer..trailer + 2].copy_from_slice(&word);
        if keep {
            fixups.push(trailer);
        }
    }
    if u32le(b, 28)? as usize != length || first < 48 || first >= used || used > length {
        return Err("invalid FILE bounds");
    }
    let sequence = u16le(b, 16)?;
    let mut names = Vec::new();
    let mut data = Vec::new();
    let mut unnamed_data_attributes = 0usize;
    let mut candidate_viable = keep;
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
            unnamed_data_attributes += 1;
            if candidate_only && unnamed_data_attributes > 1 {
                candidate_viable = false;
            }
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
                    let name_bytes = &value[66..66 + value[64] as usize * 2];
                    if candidate_viable {
                        let mut name = String::new();
                        decode_and_validate_utf16_name(name_bytes, Some(&mut name))?;
                        let parent = u64le(value, 0)?;
                        names.push(FileName {
                            name,
                            parent: parent & 0xffffffffffff,
                            parent_sequence: (parent >> 48) as u16,
                            namespace: value[65],
                        });
                    } else {
                        decode_and_validate_utf16_name(name_bytes, None)?;
                    }
                }
                if kind == 0x80 && attr[9] == 0 && candidate_viable {
                    let attr_flags = u16le(attr, 12)?;
                    if !candidate_only
                        || (attr_flags == 0
                            && value.len() >= 124
                            && matches!(u32le(value, 0), Ok(1 | 2)))
                    {
                        data.push(Resident {
                            bytes: value.to_vec(),
                            attribute_id: u16le(attr, 14)?,
                            attribute_offset: cursor,
                            value_offset: cursor + offset,
                            flags: attr_flags,
                        });
                    } else {
                        candidate_viable = false;
                    }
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
    if candidate_only && (!candidate_viable || data.len() != 1 || unnamed_data_attributes != 1) {
        return Ok(None);
    }
    Ok(Some(Record {
        sequence,
        flags,
        base,
        names,
        data,
        unnamed_data_attributes,
        fixups,
    }))
}

fn selected_name(record: &Record) -> Result<&FileName> {
    let mut first: Option<&FileName> = None;
    for n in record.names.iter().filter(|n| matches!(n.namespace, 1 | 3)) {
        match first {
            None => first = Some(n),
            Some(f) => {
                if n.name != f.name
                    || n.parent != f.parent
                    || n.parent_sequence != f.parent_sequence
                {
                    return Err("ambiguous hardlink parent");
                }
            }
        }
    }
    if let Some(f) = first {
        return Ok(f);
    }
    if record.names.len() == 1 && record.names[0].namespace == 0 {
        return Ok(&record.names[0]);
    }
    Err("missing unambiguous filename")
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
    bytes[12..84]
        .chunks_exact(2)
        .zip(name.bytes())
        .all(|(p, expected)| p[1] == 0 && p[0].eq_ignore_ascii_case(&expected))
}
fn protect_path(path: &str) -> bool {
    let mut part_count = 0usize;
    let mut prev_microsoft = false;
    let mut has_microsoft_protect = false;
    let mut has_sid_before_last = false;
    let mut prev_was_sid = false;
    for part in path.split('/') {
        part_count += 1;
        if prev_was_sid {
            has_sid_before_last = true;
        }
        if prev_microsoft && part.eq_ignore_ascii_case("protect") {
            has_microsoft_protect = true;
        }
        prev_microsoft = part.eq_ignore_ascii_case("microsoft");
        prev_was_sid = part.starts_with("S-1-5-")
            && part
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S');
    }
    part_count >= 4 && has_microsoft_protect && has_sid_before_last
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
        let record = parse_record_in_place(&mut raw, false)?.ok_or("invalid FILE record")?;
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
            let record = match parse_record_in_place(&mut raw, true) {
                Ok(Some(r)) => r,
                Ok(None) => continue,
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
