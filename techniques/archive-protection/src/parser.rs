use std::{
    fs::File,
    io::{Seek, SeekFrom},
    sync::atomic::{AtomicBool, Ordering},
};
#[cfg(not(unix))]
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::FileExt;

use crate::model::{Analysis, ParseConfig, PluginError, ProtectionStatus};

const ZIP_LOCAL: u32 = 0x0403_4b50;
const ZIP_CENTRAL: u32 = 0x0201_4b50;
const ZIP_EOCD: u32 = 0x0605_4b50;
const ZIP64_EOCD: u32 = 0x0606_4b50;
const ZIP64_LOCATOR: u32 = 0x0706_4b50;
const RAR4_MAGIC: &[u8] = b"Rar!\x1a\x07\x00";
const RAR5_MAGIC: &[u8] = b"Rar!\x1a\x07\x01\x00";
const SEVEN_Z_MAGIC: &[u8] = b"7z\xbc\xaf\x27\x1c";
const SEVEN_Z_AES: &[u8] = &[0x06, 0xf1, 0x07, 0x01];

pub fn parse_archive(
    file: &mut File,
    size: u64,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<Analysis, PluginError> {
    check_cancel(cancelled)?;
    let mut magic = [0u8; 8];
    let take = size.min(8) as usize;
    read_exact_at(file, 0, &mut magic[..take])?;
    let signature = le_u32(&magic, 0);
    if take >= 4
        && matches!(
            signature,
            Some(ZIP_LOCAL) | Some(ZIP_EOCD) | Some(0x0807_4b50)
        )
    {
        parse_zip(file, size, config, cancelled)
    } else if magic[..take].starts_with(RAR5_MAGIC) {
        parse_rar5(file, size, config, cancelled)
    } else if magic[..take].starts_with(RAR4_MAGIC) {
        parse_rar4(file, size, config, cancelled)
    } else if magic[..take].starts_with(SEVEN_Z_MAGIC) {
        parse_7z(file, size, config, cancelled)
    } else {
        Err(PluginError::UnsupportedInput(
            "input is not a ZIP, RAR4, RAR5, or 7-Zip archive".into(),
        ))
    }
}

fn parse_zip(
    file: &mut File,
    size: u64,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<Analysis, PluginError> {
    if size < 22 {
        return Err(malformed("truncated ZIP end record"));
    }
    let tail_len = size.min(65_557) as usize;
    let tail_offset = size - tail_len as u64;
    let mut tail = vec![0; tail_len];
    read_exact_at(file, tail_offset, &mut tail)?;
    let mut eocd_at = None;
    for i in (0..=tail_len - 22).rev() {
        if le_u32(&tail, i) == Some(ZIP_EOCD) {
            let comment = u16_at(&tail, i + 20)? as usize;
            if i + 22 + comment == tail.len() {
                eocd_at = Some(i);
                break;
            }
        }
    }
    let eocd_i = eocd_at.ok_or_else(|| {
        malformed("ZIP EOCD is absent, truncated, or has inconsistent comment length")
    })?;
    let eocd_abs = tail_offset + eocd_i as u64;
    let disk = u16_at(&tail, eocd_i + 4)?;
    let cd_disk = u16_at(&tail, eocd_i + 6)?;
    let entries_disk = u16_at(&tail, eocd_i + 8)? as u64;
    let entries16 = u16_at(&tail, eocd_i + 10)? as u64;
    let cd_size32 = u32_at(&tail, eocd_i + 12)? as u64;
    let cd_offset32 = u32_at(&tail, eocd_i + 16)? as u64;
    if disk != 0 || cd_disk != 0 || entries_disk != entries16 {
        return Err(malformed(
            "multi-disk or split ZIP archives are not supported",
        ));
    }

    let needs64 = entries16 == 0xffff || cd_size32 == 0xffff_ffff || cd_offset32 == 0xffff_ffff;
    let (entries, cd_size, cd_offset, version) = if needs64 {
        if eocd_abs < 20 {
            return Err(malformed("ZIP64 locator is missing"));
        }
        let mut locator = [0u8; 20];
        read_exact_at(file, eocd_abs - 20, &mut locator)?;
        if le_u32(&locator, 0) != Some(ZIP64_LOCATOR) {
            return Err(malformed("ZIP64 locator signature is missing"));
        }
        if u32_at(&locator, 4)? != 0 || u32_at(&locator, 16)? != 1 {
            return Err(malformed("multi-disk ZIP64 archives are not supported"));
        }
        let z64off = u64_at(&locator, 8)?;
        let mut fixed = [0u8; 56];
        read_exact_at(file, z64off, &mut fixed)?;
        if le_u32(&fixed, 0) != Some(ZIP64_EOCD) {
            return Err(malformed("ZIP64 EOCD signature is missing"));
        }
        let record_size = u64_at(&fixed, 4)?;
        if record_size < 44
            || z64off
                .checked_add(12)
                .and_then(|v| v.checked_add(record_size))
                .filter(|v| *v <= eocd_abs - 20)
                .is_none()
        {
            return Err(malformed("invalid ZIP64 EOCD size"));
        }
        if u32_at(&fixed, 16)? != 0 || u32_at(&fixed, 20)? != 0 {
            return Err(malformed("multi-disk ZIP64 archives are not supported"));
        }
        let disk_entries = u64_at(&fixed, 24)?;
        let total = u64_at(&fixed, 32)?;
        if disk_entries != total {
            return Err(malformed("ZIP64 entry counts disagree"));
        }
        (total, u64_at(&fixed, 40)?, u64_at(&fixed, 48)?, "zip64")
    } else {
        (entries16, cd_size32, cd_offset32, "zip")
    };
    if entries > config.max_entries {
        return Err(PluginError::Limit(format!(
            "ZIP entry count {entries} exceeds {}",
            config.max_entries
        )));
    }
    if cd_size > config.max_header_bytes {
        return Err(PluginError::Limit(format!(
            "ZIP central directory {cd_size} bytes exceeds {}",
            config.max_header_bytes
        )));
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| malformed("ZIP central directory offset overflow"))?;
    if cd_end > eocd_abs {
        return Err(malformed("ZIP central directory lies outside the archive"));
    }

    let mut cd = vec![0u8; cd_size as usize];
    read_exact_at(file, cd_offset, &mut cd)?;

    let mut analysis = Analysis::new("zip", version);
    analysis.evidence(eocd_abs, 22, config);
    let mut rel = 0usize;
    let mut encrypted = 0u64;
    let mut clear = 0u64;
    for _ in 0..entries {
        check_cancel(cancelled)?;
        let pos = cd_offset + rel as u64;
        let fixed = cd
            .get(rel..rel + 46)
            .ok_or_else(|| malformed(format!("unexpected end of archive at offset {pos}")))?;
        if le_u32(fixed, 0) != Some(ZIP_CENTRAL) {
            return Err(malformed(format!(
                "central directory entry signature missing at offset {pos}"
            )));
        }
        let flags = u16_at(fixed, 8)?;
        let method = u16_at(fixed, 10)?;
        let compressed32 = u32_at(fixed, 20)?;
        let uncompressed32 = u32_at(fixed, 24)?;
        let name_len = u16_at(fixed, 28)? as u64;
        let extra_len = u16_at(fixed, 30)? as u64;
        let comment_len = u16_at(fixed, 32)? as u64;
        let disk_start = u16_at(fixed, 34)?;
        let local32 = u32_at(fixed, 42)? as u64;
        let entry_end = pos
            .checked_add(46)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| malformed("ZIP entry size overflow"))?;
        if entry_end > cd_end {
            return Err(malformed(
                "ZIP central directory entry exceeds declared directory",
            ));
        }
        if extra_len > config.max_header_bytes {
            return Err(PluginError::Limit(
                "ZIP extra field exceeds header limit".into(),
            ));
        }
        let extra_start = rel + 46 + name_len as usize;
        let extra = &cd[extra_start..extra_start + extra_len as usize];
        let parsed_extra = parse_zip_extra(
            extra,
            pos + 46 + name_len,
            uncompressed32 == 0xffff_ffff,
            compressed32 == 0xffff_ffff,
            local32 == 0xffff_ffff,
            disk_start == 0xffff,
            config,
            &mut analysis,
        )?;
        let local = parsed_extra.local_offset.unwrap_or(local32);
        let mut local_fixed = [0u8; 30];
        read_exact_at(file, local, &mut local_fixed)?;
        if le_u32(&local_fixed, 0) != Some(ZIP_LOCAL) {
            return Err(malformed(format!(
                "local ZIP header missing at offset {local}"
            )));
        }
        let local_flags = u16_at(&local_fixed, 6)?;
        if (local_flags & 0x0041) != (flags & 0x0041) {
            return Err(malformed("local and central ZIP encryption flags disagree"));
        }
        let is_encrypted = flags & 1 != 0 || flags & 0x40 != 0 || parsed_extra.aes.is_some();
        if is_encrypted {
            encrypted += 1;
            analysis.evidence(pos + 8, 2, config);
            if let Some((strength, evidence_offset)) = parsed_extra.aes {
                analysis
                    .encryption_methods
                    .insert(format!("winzip-aes-{strength}"));
                analysis.evidence(evidence_offset, 7, config);
            } else if flags & 0x40 != 0 {
                analysis
                    .encryption_methods
                    .insert("zip-strong-encryption".into());
            } else {
                analysis.encryption_methods.insert("zipcrypto".into());
            }
            if method == 99 && parsed_extra.aes.is_none() {
                return Err(malformed("ZIP AES method 99 lacks a valid AES extra field"));
            }
        } else {
            clear += 1;
        }
        rel = (entry_end - cd_offset) as usize;
    }
    if cd_offset + rel as u64 != cd_end {
        return Err(malformed(
            "ZIP central directory size does not match parsed entries",
        ));
    }
    analysis.entry_count = Some(entries);
    analysis.encrypted_entry_count = Some(encrypted);
    analysis.clear_entry_count = Some(clear);
    analysis.status = if encrypted > 0 {
        ProtectionStatus::Encrypted
    } else {
        ProtectionStatus::NotEncrypted
    };
    analysis.bytes_examined = (tail_len as u64 + cd_size + entries.saturating_mul(30)).min(size);
    Ok(analysis)
}

struct ZipExtra {
    aes: Option<(u16, u64)>,
    local_offset: Option<u64>,
}
fn parse_zip_extra(
    extra: &[u8],
    absolute: u64,
    need_uncompressed: bool,
    need_compressed: bool,
    need_local: bool,
    need_disk: bool,
    config: &ParseConfig,
    analysis: &mut Analysis,
) -> Result<ZipExtra, PluginError> {
    let mut p = 0usize;
    let mut aes = None;
    let mut local = None;
    while p < extra.len() {
        if p + 4 > extra.len() {
            return Err(malformed("truncated ZIP extra field header"));
        }
        let id = u16_at(extra, p)?;
        let len = u16_at(extra, p + 2)? as usize;
        if p + 4 + len > extra.len() {
            return Err(malformed("truncated ZIP extra field value"));
        }
        let value = &extra[p + 4..p + 4 + len];
        if id == 0x9901 {
            if len < 7 || &value[2..4] != b"AE" || !(1..=3).contains(&value[4]) {
                return Err(malformed("invalid WinZip AES extra field"));
            }
            let bits = match value[4] {
                1 => 128,
                2 => 192,
                3 => 256,
                _ => unreachable!(),
            };
            aes = Some((bits, absolute + p as u64));
        } else if id == 0x0001 && (need_uncompressed || need_compressed || need_local || need_disk)
        {
            let mut z = 0usize;
            if need_uncompressed {
                u64_at(value, z)?;
                z += 8;
            }
            if need_compressed {
                u64_at(value, z)?;
                z += 8;
            }
            if need_local {
                local = Some(u64_at(value, z)?);
                z += 8;
            }
            if need_disk {
                u32_at(value, z)?;
                z += 4;
            }
            if z > len {
                return Err(malformed(
                    "ZIP64 extra field omits required sentinel values",
                ));
            }
            analysis.evidence(absolute + p as u64, (4 + len) as u64, config);
        }
        p += 4 + len;
    }
    Ok(ZipExtra {
        aes,
        local_offset: local,
    })
}

fn parse_rar4(
    file: &mut File,
    size: u64,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<Analysis, PluginError> {
    let mut analysis = Analysis::new("rar", "4");
    analysis.evidence(0, 7, config);
    let mut pos = 7u64;
    let mut entries = 0u64;
    let mut encrypted = 0u64;
    let mut ended = false;
    let mut examined = 7u64;
    while pos < size {
        check_cancel(cancelled)?;
        let mut base = [0u8; 7];
        read_exact_at(file, pos, &mut base)?;
        let expected_crc = u16_at(&base, 0)?;
        let kind = base[2];
        let flags = u16_at(&base, 3)?;
        let header_size = u16_at(&base, 5)? as u64;
        if header_size < 7 || header_size > config.max_header_bytes || pos + header_size > size {
            return Err(malformed(format!(
                "invalid RAR4 header size at offset {pos}"
            )));
        }
        let mut header = vec![0u8; header_size as usize];
        read_exact_at(file, pos, &mut header)?;
        examined = examined.saturating_add(header_size);
        if (crc32(&header[2..]) & 0xffff) as u16 != expected_crc {
            return Err(malformed(format!(
                "RAR4 header CRC mismatch at offset {pos}"
            )));
        }
        let mut data_size = if flags & 0x8000 != 0 {
            if header_size < 11 {
                return Err(malformed("RAR4 long block lacks ADD_SIZE"));
            }
            u32_at(&header, 7)? as u64
        } else {
            0
        };
        if kind == 0x74 && flags & 0x0100 != 0 {
            if header_size < 40 {
                return Err(malformed("RAR4 large-file header is truncated"));
            }
            data_size |= (u32_at(&header, 32)? as u64) << 32;
        }
        match kind {
            0x73 => {
                if flags & 0x0080 != 0 {
                    analysis.status = ProtectionStatus::Encrypted;
                    analysis.header_encrypted = Some(true);
                    analysis
                        .encryption_methods
                        .insert("rar4-header-encryption".into());
                    analysis.complete = false;
                    analysis
                        .partial_reasons
                        .push("encrypted_headers_prevent_entry_enumeration".into());
                    analysis.evidence(pos + 3, 2, config);
                    analysis.entry_count = None;
                    analysis.encrypted_entry_count = None;
                    analysis.clear_entry_count = None;
                    analysis.bytes_examined = examined.min(size);
                    return Ok(analysis);
                }
            }
            0x74 => {
                entries += 1;
                if entries > config.max_entries {
                    return Err(PluginError::Limit(format!(
                        "RAR4 entry count exceeds {}",
                        config.max_entries
                    )));
                }
                if header_size < 32 {
                    return Err(malformed("RAR4 file header is truncated"));
                }
                if flags & 0x0004 != 0 {
                    encrypted += 1;
                    analysis
                        .encryption_methods
                        .insert("rar4-file-encryption".into());
                    analysis.evidence(pos + 3, 2, config);
                }
            }
            0x7b => {
                ended = true;
                break;
            }
            _ => {}
        }
        let next = pos
            .checked_add(header_size)
            .and_then(|v| v.checked_add(data_size))
            .ok_or_else(|| malformed("RAR4 block offset overflow"))?;
        if next > size {
            return Err(malformed("RAR4 block data extends beyond the archive"));
        }
        pos = next;
    }
    if !ended {
        return Err(malformed("RAR4 end-of-archive block is missing"));
    }
    analysis.entry_count = Some(entries);
    analysis.encrypted_entry_count = Some(encrypted);
    analysis.clear_entry_count = Some(entries - encrypted);
    analysis.status = if encrypted > 0 {
        ProtectionStatus::Encrypted
    } else {
        ProtectionStatus::NotEncrypted
    };
    analysis.bytes_examined = examined.min(size);
    Ok(analysis)
}

fn parse_rar5(
    file: &mut File,
    size: u64,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<Analysis, PluginError> {
    let mut analysis = Analysis::new("rar", "5");
    analysis.evidence(0, 8, config);
    let mut pos = 8u64;
    let mut entries = 0u64;
    let mut encrypted = 0u64;
    let mut ended = false;
    let mut examined = 8u64;
    while pos < size {
        check_cancel(cancelled)?;
        let mut prefix = [0u8; 16];
        let available = (size - pos).min(prefix.len() as u64) as usize;
        read_exact_at(file, pos, &mut prefix[..available])?;
        if available < 6 {
            return Err(malformed("truncated RAR5 block header"));
        }
        let expected_crc = u32_at(&prefix, 0)?;
        let (header_size, size_len) = vint(&prefix[4..available])?;
        if header_size == 0 || header_size > config.max_header_bytes {
            return Err(PluginError::Limit(format!(
                "invalid or excessive RAR5 header size {header_size}"
            )));
        }
        let total_header = 4u64
            .checked_add(size_len as u64)
            .and_then(|v| v.checked_add(header_size))
            .ok_or_else(|| malformed("RAR5 header size overflow"))?;
        if pos + total_header > size {
            return Err(malformed("RAR5 header extends beyond the archive"));
        }
        let mut raw = vec![0u8; (size_len as u64 + header_size) as usize];
        read_exact_at(file, pos + 4, &mut raw)?;
        examined = examined.saturating_add(4 + raw.len() as u64);
        if crc32(&raw) != expected_crc {
            return Err(malformed(format!(
                "RAR5 header CRC mismatch at offset {pos}"
            )));
        }
        let body = &raw[size_len..];
        let mut r = SliceReader::new(body, pos + 4 + size_len as u64);
        let kind = r.vint()?;
        let flags = r.vint()?;
        let extra_size = if flags & 1 != 0 { r.vint()? } else { 0 };
        let data_size = if flags & 2 != 0 { r.vint()? } else { 0 };
        if extra_size > r.remaining() as u64 {
            return Err(malformed("RAR5 extra area exceeds header"));
        }
        match kind {
            2 => {
                entries += 1;
                if entries > config.max_entries {
                    return Err(PluginError::Limit(format!(
                        "RAR5 entry count exceeds {}",
                        config.max_entries
                    )));
                }
                parse_rar5_file_header(&mut r, extra_size, &mut analysis, &mut encrypted, config)?;
            }
            4 => {
                validate_rar5_encryption_header(&mut r)?;
                analysis.status = ProtectionStatus::Encrypted;
                analysis.header_encrypted = Some(true);
                analysis
                    .encryption_methods
                    .insert("rar5-header-encryption".into());
                analysis.complete = false;
                analysis
                    .partial_reasons
                    .push("encrypted_headers_prevent_entry_enumeration".into());
                analysis.evidence(pos + 4 + size_len as u64, header_size, config);
                analysis.entry_count = None;
                analysis.encrypted_entry_count = None;
                analysis.clear_entry_count = None;
                analysis.bytes_examined = examined.min(size);
                return Ok(analysis);
            }
            5 => {
                ended = true;
                break;
            }
            _ => {}
        }
        let next = pos
            .checked_add(total_header)
            .and_then(|v| v.checked_add(data_size))
            .ok_or_else(|| malformed("RAR5 block offset overflow"))?;
        if next > size {
            return Err(malformed("RAR5 block data extends beyond the archive"));
        }
        pos = next;
    }
    if !ended {
        return Err(malformed("RAR5 end-of-archive block is missing"));
    }
    analysis.entry_count = Some(entries);
    analysis.encrypted_entry_count = Some(encrypted);
    analysis.clear_entry_count = Some(entries - encrypted);
    analysis.status = if encrypted > 0 {
        ProtectionStatus::Encrypted
    } else {
        ProtectionStatus::NotEncrypted
    };
    analysis.bytes_examined = examined.min(size);
    Ok(analysis)
}

fn validate_rar5_encryption_header(r: &mut SliceReader<'_>) -> Result<(), PluginError> {
    let version = r.vint()?;
    let flags = r.vint()?;
    if version != 0 || flags & !3 != 0 {
        return Err(malformed("unsupported RAR5 header-encryption parameters"));
    }
    let kdf = *r.take(1)?.first().unwrap();
    if kdf > 24 {
        return Err(malformed("RAR5 header-encryption KDF count is excessive"));
    }
    r.take(16)?; // salt
    if flags & 1 != 0 {
        r.take(12)?;
    } // password check plus checksum
    Ok(())
}

fn validate_rar5_file_encryption(payload: &[u8], absolute: u64) -> Result<(), PluginError> {
    let mut r = SliceReader::new(payload, absolute);
    let version = r.vint()?;
    let flags = r.vint()?;
    if version != 0 || flags & !3 != 0 {
        return Err(malformed("unsupported RAR5 file-encryption parameters"));
    }
    let kdf = *r.take(1)?.first().unwrap();
    if kdf > 24 {
        return Err(malformed("RAR5 file-encryption KDF count is excessive"));
    }
    r.take(16)?; // salt
    r.take(16)?; // initialization vector
    if flags & 1 != 0 {
        r.take(12)?;
    } // password check plus checksum
    if r.remaining() != 0 {
        return Err(malformed("RAR5 file-encryption record has trailing bytes"));
    }
    Ok(())
}

fn parse_rar5_file_header(
    r: &mut SliceReader<'_>,
    extra_size: u64,
    analysis: &mut Analysis,
    encrypted: &mut u64,
    config: &ParseConfig,
) -> Result<(), PluginError> {
    let file_flags = r.vint()?;
    let _unpacked = r.vint()?;
    let _attrs = r.vint()?;
    if file_flags & 0x2 != 0 {
        r.take(4)?;
    }
    if file_flags & 0x4 != 0 {
        r.take(4)?;
    }
    let _compression = r.vint()?;
    let _host = r.vint()?;
    let name_size = r.vint()?;
    if name_size > r.remaining() as u64 || name_size > 1024 * 1024 {
        return Err(malformed("RAR5 file name is truncated or excessive"));
    }
    r.take(name_size as usize)?;
    if extra_size > r.remaining() as u64 {
        return Err(malformed("RAR5 file extra area is truncated"));
    }
    let extra_start_remaining = r.remaining();
    let extra_start_absolute = r.absolute();
    let mut used = 0u64;
    let mut found = false;
    while used < extra_size {
        let before = r.remaining();
        let record_size = r.vint()?;
        let size_field = (before - r.remaining()) as u64;
        if record_size == 0 || size_field + record_size > extra_size - used {
            return Err(malformed("invalid RAR5 extra record size"));
        }
        let record_start = r.absolute();
        let record_type = r.vint()?;
        let type_bytes = r.absolute() - record_start;
        if record_size < type_bytes {
            return Err(malformed("RAR5 extra record is shorter than its type"));
        }
        let payload_len = (record_size - type_bytes) as usize;
        if record_type == 1 {
            let payload_at = r.absolute();
            let payload = r.take(payload_len)?;
            validate_rar5_file_encryption(payload, payload_at)?;
            found = true;
            analysis
                .encryption_methods
                .insert("rar5-file-encryption".into());
            analysis.evidence(record_start, record_size, config);
        } else {
            r.take(payload_len)?;
        }
        used += size_field + record_size;
    }
    if used != extra_size || extra_start_remaining - r.remaining() != extra_size as usize {
        return Err(malformed("RAR5 extra area length mismatch"));
    }
    if found {
        *encrypted += 1;
    }
    let _ = extra_start_absolute;
    Ok(())
}

fn parse_7z(
    file: &mut File,
    size: u64,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<Analysis, PluginError> {
    if size < 32 {
        return Err(malformed("truncated 7-Zip signature header"));
    }
    let mut sig = [0u8; 32];
    read_exact_at(file, 0, &mut sig)?;
    if crc32(&sig[12..32]) != u32_at(&sig, 8)? {
        return Err(malformed("7-Zip start-header CRC mismatch"));
    }
    let major = sig[6];
    let minor = sig[7];
    if major != 0 {
        return Err(PluginError::UnsupportedInput(format!(
            "unsupported 7-Zip major version {major}"
        )));
    }
    let next_offset = u64_at(&sig, 12)?;
    let next_size = u64_at(&sig, 20)?;
    let next_crc = u32_at(&sig, 28)?;
    if next_size == 0 {
        return Err(malformed("7-Zip next header is empty"));
    }
    if next_size > config.max_header_bytes {
        return Err(PluginError::Limit(format!(
            "7-Zip next header {next_size} bytes exceeds {}",
            config.max_header_bytes
        )));
    }
    let next_at = 32u64
        .checked_add(next_offset)
        .ok_or_else(|| malformed("7-Zip next-header offset overflow"))?;
    let next_end = next_at
        .checked_add(next_size)
        .ok_or_else(|| malformed("7-Zip next-header size overflow"))?;
    if next_end > size {
        return Err(malformed("7-Zip next header extends beyond the archive"));
    }
    let mut next = vec![0u8; next_size as usize];
    read_exact_at(file, next_at, &mut next)?;
    if crc32(&next) != next_crc {
        return Err(malformed("7-Zip next-header CRC mismatch"));
    }
    check_cancel(cancelled)?;
    let mut analysis = Analysis::new("7z", format!("{major}.{minor}"));
    analysis.evidence(0, 32, config);
    analysis.evidence(next_at, next_size, config);
    let (first, encrypted_streams, file_count, decoded_header_bytes) = {
        let mut r = SevenReader::new(&next, next_at, config, &mut analysis);
        let first = r.byte()?;
        match first {
            0x01 => parse_7z_header(&mut r)?,
            0x17 => {
                r.encoded_context = true;
                parse_7z_streams(&mut r)?;
            }
            other => {
                return Err(malformed(format!(
                    "unexpected 7-Zip next-header NID 0x{other:02x}"
                )));
            }
        }
        if !r.is_end() {
            return Err(malformed("trailing bytes after 7-Zip next header"));
        }
        (
            first,
            r.encrypted_streams,
            r.file_count,
            r.decoded_header_bytes,
        )
    };
    match first {
        0x01 => {
            analysis.encrypted_stream_count = Some(encrypted_streams);
            analysis.status = if encrypted_streams > 0 {
                ProtectionStatus::Encrypted
            } else {
                ProtectionStatus::NotEncrypted
            };
            if encrypted_streams > 0 {
                analysis
                    .encryption_methods
                    .insert("7z-aes256-sha256".into());
            }
            analysis.entry_count = file_count;
            if encrypted_streams > 0 {
                analysis.encrypted_entry_count = None;
                analysis.clear_entry_count = None;
                analysis.complete = false;
                analysis.partial_reasons.push(
                    "solid_or_stream_mapping_prevents_defensible_per_entry_encryption_counts"
                        .into(),
                );
            } else {
                analysis.encrypted_entry_count = Some(0);
                analysis.clear_entry_count = file_count;
            }
        }
        0x17 if encrypted_streams > 0 => {
            analysis.status = ProtectionStatus::Encrypted;
            analysis.header_encrypted = Some(true);
            analysis
                .encryption_methods
                .insert("7z-aes256-sha256".into());
            analysis.encrypted_stream_count = Some(encrypted_streams);
            analysis
                .partial_reasons
                .push("encrypted_header_prevents_entry_enumeration".into());
            analysis.complete = false;
        }
        0x17 => {
            classify_decoded_7z_header(file, size, decoded_header_bytes, config, &mut analysis)?;
        }
        _ => unreachable!(),
    }
    analysis.bytes_examined = 32 + next_size;
    Ok(analysis)
}

fn classify_decoded_7z_header(
    file: &mut File,
    size: u64,
    decoded_header_bytes: u64,
    config: &ParseConfig,
    analysis: &mut Analysis,
) -> Result<(), PluginError> {
    if decoded_header_bytes == 0 || decoded_header_bytes > config.max_header_bytes {
        return Err(PluginError::Limit(
            "7-Zip decoded header size is absent or excessive".into(),
        ));
    }
    file.seek(SeekFrom::Start(0))?;
    match sevenz_rust::Archive::read(file, size, &[]) {
        Ok(archive) => {
            let entries = archive.files.len() as u64;
            if entries > config.max_entries {
                return Err(PluginError::Limit(format!(
                    "7-Zip file count {entries} exceeds {}",
                    config.max_entries
                )));
            }
            if archive.folders.len() as u64 > config.max_entries {
                return Err(PluginError::Limit(
                    "7-Zip folder count exceeds maxEntries".into(),
                ));
            }
            let encrypted_streams = archive
                .folders
                .iter()
                .flat_map(|folder| folder.coders.iter())
                .filter(|coder| {
                    coder.decompression_method_id() == sevenz_rust::SevenZMethod::ID_AES256SHA256
                })
                .count() as u64;
            analysis.header_encrypted = Some(false);
            analysis.entry_count = Some(entries);
            analysis.encrypted_stream_count = Some(encrypted_streams);
            if encrypted_streams > 0 {
                analysis.status = ProtectionStatus::Encrypted;
                analysis
                    .encryption_methods
                    .insert("7z-aes256-sha256".into());
                analysis.encrypted_entry_count = None;
                analysis.clear_entry_count = None;
                analysis.complete = false;
                analysis.partial_reasons.push(
                    "solid_or_stream_mapping_prevents_defensible_per_entry_encryption_counts"
                        .into(),
                );
            } else {
                analysis.status = ProtectionStatus::NotEncrypted;
                analysis.encrypted_entry_count = Some(0);
                analysis.clear_entry_count = Some(entries);
                analysis.complete = true;
            }
            Ok(())
        }
        Err(sevenz_rust::Error::PasswordRequired) => {
            analysis.status = ProtectionStatus::Encrypted;
            analysis.header_encrypted = Some(true);
            analysis.encrypted_stream_count = None;
            analysis
                .encryption_methods
                .insert("7z-aes256-sha256".into());
            analysis.complete = false;
            analysis
                .partial_reasons
                .push("encrypted_header_prevents_entry_enumeration".into());
            Ok(())
        }
        Err(sevenz_rust::Error::UnsupportedCompressionMethod(_))
        | Err(sevenz_rust::Error::Unsupported(_))
        | Err(sevenz_rust::Error::ExternalUnsupported) => {
            analysis.status = ProtectionStatus::Indeterminate;
            analysis.header_encrypted = None;
            analysis.encrypted_stream_count = Some(0);
            analysis.complete = false;
            analysis
                .partial_reasons
                .push("encoded_header_uses_unsupported_non_encryption_codec".into());
            Ok(())
        }
        Err(error) => Err(malformed(format!(
            "7-Zip decoded header validation failed: {error}"
        ))),
    }
}

struct SevenReader<'a, 'b> {
    data: &'a [u8],
    pos: usize,
    absolute: u64,
    config: &'b ParseConfig,
    analysis: &'b mut Analysis,
    encrypted_streams: u64,
    file_count: Option<u64>,
    folders: Vec<u64>,
    decoded_header_bytes: u64,
    encoded_context: bool,
}
impl<'a, 'b> SevenReader<'a, 'b> {
    fn new(
        data: &'a [u8],
        absolute: u64,
        config: &'b ParseConfig,
        analysis: &'b mut Analysis,
    ) -> Self {
        Self {
            data,
            pos: 0,
            absolute,
            config,
            analysis,
            encrypted_streams: 0,
            file_count: None,
            folders: Vec::new(),
            decoded_header_bytes: 0,
            encoded_context: false,
        }
    }
    fn is_end(&self) -> bool {
        self.pos == self.data.len()
    }
    fn byte(&mut self) -> Result<u8, PluginError> {
        if self.pos >= self.data.len() {
            return Err(malformed("truncated 7-Zip header"));
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }
    fn uint(&mut self) -> Result<u64, PluginError> {
        let first = self.byte()?;
        let mut mask = 0x80u8;
        let mut value = 0u64;
        for i in 0..8 {
            if first & mask == 0 {
                value |= ((first & (mask - 1)) as u64) << (8 * i);
                return Ok(value);
            }
            value |= (self.byte()? as u64) << (8 * i);
            mask >>= 1;
        }
        Ok(value)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], PluginError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| malformed("7-Zip header offset overflow"))?;
        if end > self.data.len() {
            return Err(malformed("truncated 7-Zip property"));
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
    fn abs(&self) -> u64 {
        self.absolute + self.pos as u64
    }
}

fn parse_7z_header(r: &mut SevenReader<'_, '_>) -> Result<(), PluginError> {
    loop {
        match r.byte()? {
            0x00 => return Ok(()),
            0x02 => parse_7z_archive_properties(r)?,
            0x03 => parse_7z_streams(r)?,
            0x04 => parse_7z_streams(r)?,
            0x05 => parse_7z_files(r)?,
            id => {
                return Err(malformed(format!(
                    "unsupported 7-Zip Header property NID 0x{id:02x}"
                )));
            }
        }
    }
}
fn parse_7z_archive_properties(r: &mut SevenReader<'_, '_>) -> Result<(), PluginError> {
    loop {
        let id = r.byte()?;
        if id == 0 {
            return Ok(());
        }
        let size = r.uint()?;
        if size > r.remaining() as u64 {
            return Err(malformed("truncated 7-Zip archive property"));
        }
        r.take(size as usize)?;
    }
}
fn parse_7z_streams(r: &mut SevenReader<'_, '_>) -> Result<(), PluginError> {
    loop {
        match r.byte()? {
            0x00 => return Ok(()),
            0x06 => parse_7z_pack_info(r)?,
            0x07 => parse_7z_unpack_info(r)?,
            0x08 => parse_7z_substreams(r)?,
            id => {
                return Err(malformed(format!(
                    "unsupported 7-Zip StreamsInfo NID 0x{id:02x}"
                )));
            }
        }
    }
}
fn parse_7z_pack_info(r: &mut SevenReader<'_, '_>) -> Result<(), PluginError> {
    let _pack_pos = r.uint()?;
    let streams = r.uint()?;
    if streams > r.config.max_entries {
        return Err(PluginError::Limit(
            "7-Zip packed-stream count exceeds maxEntries".into(),
        ));
    }
    loop {
        match r.byte()? {
            0x00 => return Ok(()),
            0x09 => {
                for _ in 0..streams {
                    r.uint()?;
                }
            }
            0x0a => parse_7z_digests(r, streams)?,
            id => {
                return Err(malformed(format!(
                    "unsupported 7-Zip PackInfo NID 0x{id:02x}"
                )));
            }
        }
    }
}
fn parse_7z_unpack_info(r: &mut SevenReader<'_, '_>) -> Result<(), PluginError> {
    if r.byte()? != 0x0b {
        return Err(malformed("7-Zip UnpackInfo lacks Folder property"));
    }
    let folders = r.uint()?;
    if folders > r.config.max_entries {
        return Err(PluginError::Limit(
            "7-Zip folder count exceeds maxEntries".into(),
        ));
    }
    if r.byte()? != 0 {
        return Err(malformed("external 7-Zip folder data is unsupported"));
    }
    r.folders.clear();
    for _ in 0..folders {
        let outputs = parse_7z_folder(r)?;
        r.folders.push(outputs);
    }
    if r.byte()? != 0x0c {
        return Err(malformed("7-Zip UnpackInfo lacks CodersUnpackSize"));
    }
    for outputs in r.folders.clone() {
        for _ in 0..outputs {
            let unpacked = r.uint()?;
            if r.encoded_context {
                if unpacked > r.config.max_header_bytes {
                    return Err(PluginError::Limit(
                        "7-Zip decoded header stream exceeds maxHeaderBytes".into(),
                    ));
                }
                r.decoded_header_bytes = r
                    .decoded_header_bytes
                    .checked_add(unpacked)
                    .ok_or_else(|| malformed("7-Zip decoded header size overflow"))?;
                if r.decoded_header_bytes > r.config.max_header_bytes {
                    return Err(PluginError::Limit(
                        "7-Zip decoded header total exceeds maxHeaderBytes".into(),
                    ));
                }
            }
        }
    }
    let id = r.byte()?;
    if id == 0x0a {
        parse_7z_digests(r, folders)?;
        if r.byte()? != 0 {
            return Err(malformed("7-Zip UnpackInfo lacks end marker"));
        }
    } else if id != 0 {
        return Err(malformed("unexpected 7-Zip UnpackInfo property"));
    }
    Ok(())
}
fn parse_7z_folder(r: &mut SevenReader<'_, '_>) -> Result<u64, PluginError> {
    let coders = r.uint()?;
    if coders == 0 || coders > 64 {
        return Err(malformed("invalid 7-Zip coder count"));
    }
    let mut total_in = 0u64;
    let mut total_out = 0u64;
    for _ in 0..coders {
        let flags = r.byte()?;
        let method_len = (flags & 0x0f) as usize;
        if method_len == 0 || method_len > 15 || flags & 0x80 != 0 {
            return Err(malformed("unsupported 7-Zip coder descriptor"));
        }
        let method_at = r.abs();
        let method = r.take(method_len)?;
        let (ins, outs) = if flags & 0x10 != 0 {
            (r.uint()?, r.uint()?)
        } else {
            (1, 1)
        };
        if ins == 0 || outs == 0 || ins > 64 || outs > 64 {
            return Err(malformed("invalid 7-Zip coder stream count"));
        }
        total_in = total_in
            .checked_add(ins)
            .ok_or_else(|| malformed("7-Zip coder input overflow"))?;
        total_out = total_out
            .checked_add(outs)
            .ok_or_else(|| malformed("7-Zip coder output overflow"))?;
        if method == SEVEN_Z_AES {
            r.encrypted_streams += 1;
            r.analysis.evidence(method_at, method_len as u64, r.config);
        }
        if flags & 0x20 != 0 {
            let props = r.uint()?;
            if props > r.remaining() as u64 {
                return Err(malformed("truncated 7-Zip coder properties"));
            }
            r.take(props as usize)?;
        }
    }
    if total_out == 0 || total_in < total_out {
        return Err(malformed("invalid 7-Zip folder stream topology"));
    }
    for _ in 0..total_out - 1 {
        let input = r.uint()?;
        let output = r.uint()?;
        if input >= total_in || output >= total_out {
            return Err(malformed("7-Zip bind pair index is out of range"));
        }
    }
    let packed = total_in - total_out + 1;
    if packed > 1 {
        for _ in 0..packed {
            if r.uint()? >= total_in {
                return Err(malformed("7-Zip packed stream index is out of range"));
            }
        }
    }
    Ok(total_out)
}
fn parse_7z_substreams(r: &mut SevenReader<'_, '_>) -> Result<(), PluginError> {
    let folders = r.folders.len() as u64;
    let mut counts = vec![1u64; folders as usize];
    loop {
        match r.byte()? {
            0x00 => return Ok(()),
            0x0d => {
                for count in &mut counts {
                    *count = r.uint()?;
                    if *count > r.config.max_entries {
                        return Err(PluginError::Limit(
                            "7-Zip substream count exceeds maxEntries".into(),
                        ));
                    }
                }
            }
            0x09 => {
                let total: u64 = counts.iter().sum();
                let omitted = counts.iter().filter(|v| **v > 0).count() as u64;
                for _ in 0..total.saturating_sub(omitted) {
                    r.uint()?;
                }
            }
            0x0a => {
                let total: u64 = counts.iter().sum();
                parse_7z_digests(r, total)?;
            }
            id => {
                return Err(malformed(format!(
                    "unsupported 7-Zip SubStreamsInfo NID 0x{id:02x}"
                )));
            }
        }
    }
}
fn parse_7z_digests(r: &mut SevenReader<'_, '_>, count: u64) -> Result<(), PluginError> {
    let all = r.byte()?;
    let mut defined = 0u64;
    if all != 0 {
        defined = count;
    } else {
        let bytes = count.div_ceil(8);
        let bits = r.take(bytes as usize)?;
        for i in 0..count {
            if bits[(i / 8) as usize] & (0x80 >> (i % 8)) != 0 {
                defined += 1;
            }
        }
    }
    r.take(
        (defined
            .checked_mul(4)
            .ok_or_else(|| malformed("7-Zip digest count overflow"))?) as usize,
    )?;
    Ok(())
}
fn parse_7z_files(r: &mut SevenReader<'_, '_>) -> Result<(), PluginError> {
    let files = r.uint()?;
    if files > r.config.max_entries {
        return Err(PluginError::Limit(format!(
            "7-Zip file count {files} exceeds {}",
            r.config.max_entries
        )));
    }
    r.file_count = Some(files);
    loop {
        let id = r.byte()?;
        if id == 0 {
            return Ok(());
        }
        let size = r.uint()?;
        if size > r.remaining() as u64 {
            return Err(malformed("truncated 7-Zip FilesInfo property"));
        }
        r.take(size as usize)?;
    }
}

struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
    absolute: u64,
}
impl<'a> SliceReader<'a> {
    fn new(data: &'a [u8], absolute: u64) -> Self {
        Self {
            data,
            pos: 0,
            absolute,
        }
    }
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
    fn absolute(&self) -> u64 {
        self.absolute + self.pos as u64
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], PluginError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| malformed("header offset overflow"))?;
        if end > self.data.len() {
            return Err(malformed("truncated header field"));
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn vint(&mut self) -> Result<u64, PluginError> {
        let (v, n) = vint(&self.data[self.pos..])?;
        self.pos += n;
        Ok(v)
    }
}

fn vint(bytes: &[u8]) -> Result<(u64, usize), PluginError> {
    let mut value = 0u64;
    let mut shift = 0;
    for (i, b) in bytes.iter().take(10).enumerate() {
        value |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok((value, i + 1));
        }
        shift += 7;
    }
    Err(malformed("invalid variable-length integer"))
}
fn check_cancel(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
#[cfg(unix)]
fn read_exact_at(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<(), PluginError> {
    FileExt::read_exact_at(file, buf, offset).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            malformed(format!("unexpected end of archive at offset {offset}"))
        } else {
            PluginError::Io(e)
        }
    })
}

#[cfg(not(unix))]
fn read_exact_at(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<(), PluginError> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            malformed(format!("unexpected end of archive at offset {offset}"))
        } else {
            PluginError::Io(e)
        }
    })
}
fn malformed(message: impl Into<String>) -> PluginError {
    PluginError::Malformed(message.into())
}
fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at + 4)
        .map(|v| u32::from_le_bytes(v.try_into().unwrap()))
}
fn u16_at(bytes: &[u8], at: usize) -> Result<u16, PluginError> {
    bytes
        .get(at..at + 2)
        .map(|v| u16::from_le_bytes(v.try_into().unwrap()))
        .ok_or_else(|| malformed("truncated 16-bit field"))
}
fn u32_at(bytes: &[u8], at: usize) -> Result<u32, PluginError> {
    le_u32(bytes, at).ok_or_else(|| malformed("truncated 32-bit field"))
}
fn u64_at(bytes: &[u8], at: usize) -> Result<u64, PluginError> {
    bytes
        .get(at..at + 8)
        .map(|v| u64::from_le_bytes(v.try_into().unwrap()))
        .ok_or_else(|| malformed("truncated 64-bit field"))
}

pub(crate) fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0xedb8_8320 } else { 0 };
        }
    }
    !crc
}
