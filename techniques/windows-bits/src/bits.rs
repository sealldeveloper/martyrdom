use crate::time::{is_plausible_bits_filetime, plausible_bits_filetime_to_rfc3339};

/// Maximum number of embedded files decoded from a single `Files.Blob` or legacy job record.
pub const MAX_FILES_PER_JOB: usize = 4_096;

/// Decoded BITS transfer job metadata from either `qmgr.db` (`Jobs.Blob`) or legacy `qmgr*.dat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedJob {
    pub job_id: [u8; 16],
    pub job_type: u32,
    pub priority: u32,
    pub job_state: u32,
    pub display_name: String,
    pub description: Option<String>,
    pub notify_command: Option<String>,
    pub notify_args: Option<String>,
    pub owner_sid: Option<String>,
    pub notify_flags: Option<u32>,
    pub created_at: Option<String>,
    pub modified_at: Option<String>,
    pub completed_at: Option<String>,
    pub tail_offset: usize,
}

/// Decoded BITS file transfer entry from either `qmgr.db` (`Files.Blob`) or legacy `qmgr*.dat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFile {
    pub remote_url: Option<String>,
    pub local_path: Option<String>,
    pub tmp_path: Option<String>,
    pub volume_guid: Option<String>,
    pub bytes_total: Option<u64>,
    pub bytes_transferred: u64,
}

/// Formats a 16-byte Microsoft mixed-endian GUID into canonical lowercase hyphenated form.
pub fn format_guid(bytes: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

pub fn job_type_name(value: u32) -> String {
    match value {
        0 => "Download".into(),
        1 => "Upload".into(),
        2 => "UploadReply".into(),
        other => format!("Unknown({other})"),
    }
}

pub fn job_priority_name(value: u32) -> String {
    match value {
        0 => "Foreground".into(),
        1 => "High".into(),
        2 => "Normal".into(),
        3 => "Low".into(),
        other => format!("Unknown({other})"),
    }
}

pub fn job_state_name(value: u32) -> String {
    match value {
        0 => "Queued".into(),
        1 => "Connecting".into(),
        2 => "Transferring".into(),
        3 => "Suspended".into(),
        4 => "Error".into(),
        5 => "TransientError".into(),
        6 => "Transferred".into(),
        7 => "Acknowledged".into(),
        8 => "Cancelled".into(),
        other => format!("Unknown({other})"),
    }
}

/// Decodes a binary Windows SID (`0x01, sub_auth_count, 6-byte BE authority, N * u32 LE`).
pub fn decode_binary_sid(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let revision = bytes[0];
    let sub_count = bytes[1] as usize;
    if revision != 1 || sub_count == 0 || sub_count > 15 {
        return None;
    }
    let needed = 8 + sub_count * 4;
    if bytes.len() < needed {
        return None;
    }
    let mut authority: u64 = 0;
    for &b in &bytes[2..8] {
        authority = (authority << 8) | u64::from(b);
    }
    let mut sid = format!("S-{revision}-{authority}");
    for i in 0..sub_count {
        let base = 8 + i * 4;
        let sub = u32::from_le_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
        ]);
        sid.push('-');
        sid.push_str(&sub.to_string());
    }
    Some(sid)
}

/// Reads a `u32` LE character-count-prefixed UTF-16LE string from `data` starting at `*offset`.
///
/// Advances `*offset` on success. Rejects counts that exceed `max_text_bytes` or buffer bounds,
/// and validates that non-empty strings do not contain embedded NUL characters before trailing NULs.
pub fn read_counted_utf16le(
    data: &[u8],
    offset: &mut usize,
    max_text_bytes: usize,
) -> Option<String> {
    let start = *offset;
    let count_slice = data.get(start..start + 4)?;
    let char_count = u32::from_le_bytes([
        count_slice[0],
        count_slice[1],
        count_slice[2],
        count_slice[3],
    ]) as usize;
    let byte_len = char_count.checked_mul(2)?;
    if byte_len > max_text_bytes {
        return None;
    }
    let str_start = start + 4;
    let str_end = str_start.checked_add(byte_len)?;
    let raw = data.get(str_start..str_end)?;

    let mut units = Vec::with_capacity(char_count);
    for chunk in raw.chunks_exact(2) {
        units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    while units.last() == Some(&0) {
        units.pop();
    }
    // Reject obvious binary misalignments containing interior NUL code units.
    if units.contains(&0) {
        return None;
    }
    let decoded = String::from_utf16(&units).ok()?;
    *offset = str_end;
    Some(decoded)
}

fn non_empty_trimmed(value: String) -> Option<String> {
    let trimmed = value.trim_matches('\0').trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn looks_like_sid(value: &str) -> bool {
    if !value.starts_with("S-1-") {
        return false;
    }
    let parts: Vec<&str> = value.split('-').collect();
    parts.len() >= 4
        && parts[0] == "S"
        && parts[1] == "1"
        && parts[2..]
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn looks_like_url(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with("ftps://")
        || lower.starts_with("file://")
        || lower.starts_with("smb://")
}

fn looks_like_local_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    (bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/'))
        || value.starts_with("\\\\?\\")
        || value.starts_with("\\\\")
}

fn valid_job_header(job_type: u32, priority: u32, job_state: u32) -> bool {
    job_type <= 2 && priority <= 3 && job_state <= 8
}

/// Decodes a BITS `Jobs.Blob` (from `qmgr.db`) or a legacy `qmgr*.dat` job body starting right
/// after a job delimiter.
pub fn parse_job_blob(
    blob: &[u8],
    expected_job_id: Option<[u8; 16]>,
    max_text_bytes: usize,
) -> Option<ParsedJob> {
    if blob.len() < 48 {
        return None;
    }

    // Build candidate (header_offset, job_id_offset) pairs in priority order.
    let mut candidates: Vec<(usize, usize)> = Vec::new();

    if let Some(id) = expected_job_id {
        let search_end = blob.len().min(96);
        for pos in 0..=search_end.saturating_sub(16) {
            if blob[pos..pos + 16] == id {
                if pos >= 16 {
                    candidates.push((pos - 16, pos));
                }
                if pos >= 12 {
                    candidates.push((pos - 12, pos));
                }
            }
        }
    }

    // Canonical CJob layouts:
    // - 16-byte header (type, priority, state, unknown/index) + 16-byte GUID at offset 16
    // - 12-byte header (type, priority, state) + 16-byte GUID at offset 12
    // - 20-byte header (version, type, priority, state, index) + 16-byte GUID at offset 20
    for pair in [(0usize, 16usize), (0usize, 12usize), (4usize, 20usize)] {
        if !candidates.contains(&pair) {
            candidates.push(pair);
        }
    }

    for (hdr_off, id_off) in candidates {
        if let Some(parsed) = try_parse_job_at(blob, hdr_off, id_off, max_text_bytes) {
            return Some(parsed);
        }
    }

    None
}

fn try_parse_job_at(
    blob: &[u8],
    hdr_off: usize,
    id_off: usize,
    max_text_bytes: usize,
) -> Option<ParsedJob> {
    if hdr_off + 12 > id_off || id_off + 16 > blob.len() {
        return None;
    }
    let job_type = u32::from_le_bytes(blob[hdr_off..hdr_off + 4].try_into().ok()?);
    let priority = u32::from_le_bytes(blob[hdr_off + 4..hdr_off + 8].try_into().ok()?);
    let job_state = u32::from_le_bytes(blob[hdr_off + 8..hdr_off + 12].try_into().ok()?);
    if !valid_job_header(job_type, priority, job_state) {
        return None;
    }

    let mut job_id = [0u8; 16];
    job_id.copy_from_slice(&blob[id_off..id_off + 16]);
    if job_id == [0u8; 16] {
        return None;
    }

    let mut cursor = id_off + 16;
    let display_name = read_counted_utf16le(blob, &mut cursor, max_text_bytes)?;
    let description = non_empty_trimmed(read_counted_utf16le(blob, &mut cursor, max_text_bytes)?);
    let notify_command =
        non_empty_trimmed(read_counted_utf16le(blob, &mut cursor, max_text_bytes)?);
    let notify_args = non_empty_trimmed(read_counted_utf16le(blob, &mut cursor, max_text_bytes)?);
    let owner_sid_raw = read_counted_utf16le(blob, &mut cursor, max_text_bytes)?;
    let mut owner_sid = non_empty_trimmed(owner_sid_raw);

    // Validate owner SID if present; reject misaligned parses where garbage was decoded.
    if let Some(ref sid) = owner_sid
        && !looks_like_sid(sid)
    {
        return None;
    }

    // If string SID was empty, check if an immediate binary SID follows.
    if owner_sid.is_none() && cursor + 12 <= blob.len() && blob[cursor] == 0x01 {
        let sub_count = blob[cursor + 1] as usize;
        if (1..=15).contains(&sub_count)
            && cursor + 8 + sub_count * 4 <= blob.len()
            && let Some(decoded) = decode_binary_sid(&blob[cursor..cursor + 8 + sub_count * 4])
        {
            owner_sid = Some(decoded);
            cursor += 8 + sub_count * 4;
        }
    }

    // Locate the 3 FILETIME fields (created_at, modified_at, completed_at) following
    // notify_flags and optional retry/timeout control dwords.
    let (notify_flags, created_at, modified_at, completed_at, tail_offset) =
        locate_job_timestamps(blob, cursor);

    // Require at least one semantic anchor (display_name, owner_sid, notify_command, or timestamp)
    // so arbitrary zero-padded bytes cannot falsely parse as a job.
    if display_name.is_empty()
        && owner_sid.is_none()
        && notify_command.is_none()
        && created_at.is_none()
    {
        return None;
    }

    Some(ParsedJob {
        job_id,
        job_type,
        priority,
        job_state,
        display_name,
        description,
        notify_command,
        notify_args,
        owner_sid,
        notify_flags,
        created_at,
        modified_at,
        completed_at,
        tail_offset,
    })
}

fn locate_job_timestamps(
    blob: &[u8],
    after_sid: usize,
) -> (
    Option<u32>,
    Option<String>,
    Option<String>,
    Option<String>,
    usize,
) {
    let notify_flags = blob
        .get(after_sid..after_sid + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes);

    // Prefer offsets >= +4 (after notify_flags), scanning up to +64 bytes on 4-byte boundaries,
    // and fall back to +0 if no control dwords precede the FILETIMEs.
    let mut deltas: Vec<usize> = (4..=64).step_by(4).collect();
    deltas.push(0);

    for delta in deltas {
        let ts_off = after_sid + delta;
        if ts_off + 24 > blob.len() {
            continue;
        }
        let c_raw = u64::from_le_bytes(blob[ts_off..ts_off + 8].try_into().unwrap());
        let m_raw = u64::from_le_bytes(blob[ts_off + 8..ts_off + 16].try_into().unwrap());
        let d_raw = u64::from_le_bytes(blob[ts_off + 16..ts_off + 24].try_into().unwrap());

        let c_ok = is_plausible_bits_filetime(c_raw);
        let m_ok = m_raw == 0 || is_plausible_bits_filetime(m_raw);
        let d_ok = d_raw == 0 || d_raw == u64::MAX || is_plausible_bits_filetime(d_raw);
        if c_ok && m_ok && d_ok {
            let flags = if delta >= 4 { notify_flags } else { None };
            return (
                flags,
                plausible_bits_filetime_to_rfc3339(c_raw),
                plausible_bits_filetime_to_rfc3339(m_raw),
                plausible_bits_filetime_to_rfc3339(d_raw),
                ts_off + 24,
            );
        }
    }

    (
        notify_flags,
        None,
        None,
        None,
        (after_sid + 4).min(blob.len()),
    )
}

/// Decodes one or more `CFile` entries from a `Files.Blob` or legacy job file section.
pub fn parse_files_blob(blob: &[u8], max_text_bytes: usize) -> Vec<ParsedFile> {
    if blob.len() < 12 {
        return Vec::new();
    }

    // Strategy 1: leading u32 LE `file_count` followed by `file_count` CFile entries.
    if let Ok(count_bytes) = blob[0..4].try_into() {
        let count = u32::from_le_bytes(count_bytes) as usize;
        if (1..=MAX_FILES_PER_JOB).contains(&count) {
            let mut cursor = 4usize;
            let mut parsed = Vec::new();
            for idx in 0..count {
                let entry = if idx == 0 {
                    read_single_file(blob, &mut cursor, max_text_bytes)
                } else {
                    read_next_file_with_trailer_skip(blob, &mut cursor, max_text_bytes)
                };
                if let Some(entry) = entry {
                    parsed.push(entry);
                } else {
                    break;
                }
            }
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }

    // Strategy 2: direct CFile without a leading file_count prefix.
    let mut cursor = 0usize;
    let mut parsed = Vec::new();
    while parsed.len() < MAX_FILES_PER_JOB && cursor + 12 <= blob.len() {
        let entry = if parsed.is_empty() {
            read_single_file(blob, &mut cursor, max_text_bytes)
        } else {
            read_next_file_with_trailer_skip(blob, &mut cursor, max_text_bytes)
        };
        if let Some(entry) = entry {
            parsed.push(entry);
        } else {
            break;
        }
    }
    parsed
}

fn read_next_file_with_trailer_skip(
    blob: &[u8],
    cursor: &mut usize,
    max_text_bytes: usize,
) -> Option<ParsedFile> {
    // Inter-file trailer in CFile::Serialize can include a 1-byte `completed` bool,
    // optional FILETIME / range count / flags before the next CFile's counted UTF-16LE string.
    for skip in [0usize, 1, 2, 4, 8, 9, 12, 13, 16, 17, 20, 24, 28, 32] {
        let mut probe = cursor.saturating_add(skip);
        if probe + 12 > blob.len() {
            break;
        }
        if let Some(entry) = read_single_file(blob, &mut probe, max_text_bytes) {
            *cursor = probe;
            return Some(entry);
        }
    }
    None
}

/// Reads a single `CFile` record at `*offset` and advances `*offset`.
pub fn read_single_file(
    blob: &[u8],
    offset: &mut usize,
    max_text_bytes: usize,
) -> Option<ParsedFile> {
    let mut cursor = *offset;
    let s0 = read_counted_utf16le(blob, &mut cursor, max_text_bytes)?;
    let s1 = read_counted_utf16le(blob, &mut cursor, max_text_bytes)?;
    let s2 = read_counted_utf16le(blob, &mut cursor, max_text_bytes)?;

    // Reject records where all 3 path/URL strings are empty.
    if s0.is_empty() && s1.is_empty() && s2.is_empty() {
        return None;
    }

    // Microsoft CFile::Serialize order is (dest_fn/local_path, src_fn/remote_url, tmp_fn/tmp_path).
    // If s0 is clearly a URL and s1 is clearly a local path, normalize cleanly.
    let (local_path, remote_url) = if looks_like_url(&s0) && !looks_like_url(&s1) {
        (non_empty_trimmed(s1), non_empty_trimmed(s0))
    } else if looks_like_local_path(&s0) || looks_like_url(&s1) {
        (non_empty_trimmed(s0), non_empty_trimmed(s1))
    } else {
        (non_empty_trimmed(s0), non_empty_trimmed(s1))
    };
    let tmp_path = non_empty_trimmed(s2);

    // Bytes total and bytes transferred (each u64 LE).
    let (bytes_total, bytes_transferred) = if cursor + 16 <= blob.len() {
        let total_raw = u64::from_le_bytes(blob[cursor..cursor + 8].try_into().ok()?);
        let xfer_raw = u64::from_le_bytes(blob[cursor + 8..cursor + 16].try_into().ok()?);
        cursor += 16;
        let total = if total_raw == u64::MAX {
            None
        } else {
            Some(total_raw)
        };
        (total, xfer_raw)
    } else {
        (None, 0)
    };

    // Optional `completed` flag (u8 or u32) and optional `volume_guid` UTF-16LE string.
    let mut volume_guid = None;
    for skip in [0usize, 1, 4, 8, 12] {
        let mut probe = cursor.saturating_add(skip);
        if probe + 4 <= blob.len()
            && let Some(candidate) = read_counted_utf16le(blob, &mut probe, max_text_bytes)
            && (candidate.contains("Volume{") || candidate.starts_with("\\\\?\\"))
        {
            volume_guid = non_empty_trimmed(candidate);
            cursor = probe;
            break;
        }
    }

    *offset = cursor;
    Some(ParsedFile {
        remote_url,
        local_path,
        tmp_path,
        volume_guid,
        bytes_total,
        bytes_transferred,
    })
}

/// Scans `tail` bytes of a `Jobs.Blob` for any 16-byte GUID matching a known key in `known_ids`.
pub fn find_referenced_guid<'a, I>(tail: &[u8], known_ids: I) -> Option<[u8; 16]>
where
    I: IntoIterator<Item = &'a [u8; 16]>,
{
    if tail.len() < 16 {
        return None;
    }
    for candidate in known_ids {
        if tail.windows(16).any(|window| window == candidate.as_slice()) {
            return Some(*candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_mixed_endian_guid() {
        let bytes: [u8; 16] = [
            0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0x78, 0x56, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34,
            0x56, 0x78,
        ];
        assert_eq!(format_guid(&bytes), "12345678-1234-5678-9abc-def012345678");
    }

    #[test]
    fn decodes_binary_sid() {
        // S-1-5-21-3623811015-3361044348-30300820-1013
        let mut sid = vec![0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05];
        for sub in [21u32, 3623811015, 3361044348, 30300820, 1013] {
            sid.extend_from_slice(&sub.to_le_bytes());
        }
        assert_eq!(
            decode_binary_sid(&sid).as_deref(),
            Some("S-1-5-21-3623811015-3361044348-30300820-1013")
        );
    }
}
