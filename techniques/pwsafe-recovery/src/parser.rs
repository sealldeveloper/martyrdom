//! Authenticated Password Safe V3 TLV header and entry parser.
//!
//! Computes `HMAC-SHA256(L, all_field_values_concatenated)` across every
//! header and record field value and verifies the 32-byte trailer in constant
//! time BEFORE returning any parsed vault entries.

use crate::crypto::DecryptedBody;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::sync::atomic::{AtomicBool, Ordering};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Maximum number of vault entries permitted in a single file.
pub const MAX_ENTRIES: usize = (isize::MAX - 1) as usize;
/// Maximum byte length of a single decoded field value.
pub const MAX_FIELD_BYTES: usize = (isize::MAX - 1) as usize;
/// Maximum cumulative byte length of extracted string fields across all entries.
pub const MAX_TOTAL_FIELD_BYTES: u64 = (i64::MAX - 1) as u64;
/// Maximum fields permitted inside the header or a single record.
const MAX_FIELDS_PER_RECORD: usize = 256;
/// Maximum metadata string length for header fields.
const MAX_HEADER_TEXT_BYTES: usize = 4096;

// Header field types (Password Safe V3 formatV3.txt Section 3.1).
const HDR_VERSION: u8 = 0x00;
const HDR_UUID: u8 = 0x01;
const HDR_LAST_SAVE_TIME: u8 = 0x04;
const HDR_LAST_SAVE_APP: u8 = 0x06;
const HDR_DB_NAME: u8 = 0x09;
const FIELD_END: u8 = 0xFF;

// Record field types (Password Safe V3 formatV3.txt Section 3.2).
const REC_UUID: u8 = 0x01;
const REC_GROUP: u8 = 0x02;
const REC_TITLE: u8 = 0x03;
const REC_USERNAME: u8 = 0x04;
const REC_NOTES: u8 = 0x05;
const REC_PASSWORD: u8 = 0x06;
const REC_CTIME: u8 = 0x07;
const REC_PMTIME: u8 = 0x08;
const REC_ATIME: u8 = 0x09;
const REC_XTIME: u8 = 0x0A;
const REC_RMTIME: u8 = 0x0C;
const REC_URL: u8 = 0x0D;
const REC_EMAIL: u8 = 0x14;
const REC_PROTECTED: u8 = 0x15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    AuthenticationFailed,
    OutputLimit,
    Cancelled,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VaultHeader {
    pub database_version: Option<String>,
    pub database_uuid: Option<String>,
    pub database_name: Option<String>,
    pub last_saved_at: Option<String>,
    pub last_saved_by_app: Option<String>,
}

#[derive(Default)]
pub struct VaultEntry {
    pub uuid: Option<String>,
    pub group: Option<String>,
    pub title: Option<String>,
    pub username: Option<String>,
    pub url: Option<String>,
    pub email: Option<String>,
    pub notes: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
    pub ctime: Option<String>,
    pub pmtime: Option<String>,
    pub atime: Option<String>,
    pub xtime: Option<String>,
    pub rmtime: Option<String>,
    pub protected_entry: Option<bool>,
}

pub struct ParsedVault {
    pub header: VaultHeader,
    pub entries: Vec<VaultEntry>,
}

/// Parse the decrypted V3 TLV stream and verify HMAC-SHA256 in constant time
/// before returning any parsed entries.
pub fn parse_and_authenticate(
    body: &DecryptedBody,
    cancelled: Option<&AtomicBool>,
) -> Result<ParsedVault, ParseError> {
    let mut mac =
        HmacSha256::new_from_slice(&*body.hmac_key).map_err(|_| ParseError::AuthenticationFailed)?;
    let data = body.plaintext.as_slice();
    let mut offset = 0usize;
    let mut total_field_bytes = 0u64;
    let mut limit_exceeded = false;

    // 1. Parse V3 header TLV fields terminated by 0xFF.
    let mut header = VaultHeader::default();
    let mut header_ended = false;
    let mut header_fields = 0usize;
    while offset < data.len() {
        check_cancelled(cancelled)?;
        let (field_type, value) = read_tlv_field(data, &mut offset, &mut mac)?;
        if field_type == FIELD_END {
            header_ended = true;
            break;
        }
        header_fields += 1;
        if header_fields > MAX_FIELDS_PER_RECORD {
            limit_exceeded = true;
            continue;
        }
        if value.len() > MAX_FIELD_BYTES {
            limit_exceeded = true;
            continue;
        }
        match field_type {
            HDR_VERSION if value.len() == 2 => {
                let raw = u16::from_le_bytes([value[0], value[1]]);
                let major = raw >> 8;
                let minor = raw & 0xFF;
                header.database_version = Some(format!("{major}.{minor}"));
            }
            HDR_UUID if value.len() == 16 => {
                header.database_uuid = Some(format_uuid(value));
            }
            HDR_LAST_SAVE_TIME => {
                header.last_saved_at = parse_pws3_timestamp(value);
            }
            HDR_LAST_SAVE_APP => {
                if let Some(s) = decode_header_text(value) {
                    header.last_saved_by_app = Some(s);
                }
            }
            HDR_DB_NAME => {
                if let Some(s) = decode_header_text(value) {
                    header.database_name = Some(s);
                }
            }
            _ => {}
        }
    }

    if !header_ended {
        return Err(ParseError::AuthenticationFailed);
    }

    // 2. Parse V3 record TLV fields, each record terminated by 0xFF.
    let mut entries = Vec::new();
    while offset < data.len() {
        check_cancelled(cancelled)?;
        let mut entry = VaultEntry::default();
        let mut record_ended = false;
        let mut field_count = 0usize;

        while offset < data.len() {
            let (field_type, value) = read_tlv_field(data, &mut offset, &mut mac)?;
            if field_type == FIELD_END {
                record_ended = true;
                break;
            }
            field_count += 1;
            if field_count > MAX_FIELDS_PER_RECORD || value.len() > MAX_FIELD_BYTES {
                limit_exceeded = true;
                continue;
            }
            if limit_exceeded {
                continue;
            }
            match field_type {
                REC_UUID if value.len() == 16 => {
                    entry.uuid = Some(format_uuid(value));
                }
                REC_GROUP => {
                    if let Some(s) =
                        decode_bounded_utf8(value, &mut total_field_bytes, &mut limit_exceeded)
                    {
                        entry.group = Some(s);
                    }
                }
                REC_TITLE => {
                    if let Some(s) =
                        decode_bounded_utf8(value, &mut total_field_bytes, &mut limit_exceeded)
                    {
                        entry.title = Some(s);
                    }
                }
                REC_USERNAME => {
                    if let Some(s) =
                        decode_bounded_utf8(value, &mut total_field_bytes, &mut limit_exceeded)
                    {
                        entry.username = Some(s);
                    }
                }
                REC_NOTES => {
                    if let Some(s) =
                        decode_bounded_utf8(value, &mut total_field_bytes, &mut limit_exceeded)
                    {
                        entry.notes = Some(Zeroizing::new(s));
                    }
                }
                REC_PASSWORD => {
                    if let Some(s) =
                        decode_bounded_utf8(value, &mut total_field_bytes, &mut limit_exceeded)
                    {
                        entry.password = Some(Zeroizing::new(s));
                    }
                }
                REC_CTIME => {
                    entry.ctime = parse_pws3_timestamp(value);
                }
                REC_PMTIME => {
                    entry.pmtime = parse_pws3_timestamp(value);
                }
                REC_ATIME => {
                    entry.atime = parse_pws3_timestamp(value);
                }
                REC_XTIME => {
                    entry.xtime = parse_pws3_timestamp(value);
                }
                REC_RMTIME => {
                    entry.rmtime = parse_pws3_timestamp(value);
                }
                REC_URL => {
                    if let Some(s) =
                        decode_bounded_utf8(value, &mut total_field_bytes, &mut limit_exceeded)
                    {
                        entry.url = Some(s);
                    }
                }
                REC_EMAIL => {
                    if let Some(s) =
                        decode_bounded_utf8(value, &mut total_field_bytes, &mut limit_exceeded)
                    {
                        entry.email = Some(s);
                    }
                }
                REC_PROTECTED if !value.is_empty() => {
                    entry.protected_entry = Some(value[0] != 0);
                }
                _ => {}
            }
        }

        if !record_ended {
            return Err(ParseError::AuthenticationFailed);
        }

        if entries.len() >= MAX_ENTRIES {
            limit_exceeded = true;
        } else if !limit_exceeded {
            entries.push(entry);
        }
    }

    // 3. Constant-time HMAC-SHA256 verification BEFORE returning any entries.
    let mut computed_bytes = mac.finalize().into_bytes();
    let authenticated = bool::from(computed_bytes.as_slice().ct_eq(&body.expected_hmac));
    computed_bytes.as_mut_slice().zeroize();

    if !authenticated {
        drop(entries);
        return Err(ParseError::AuthenticationFailed);
    }

    if limit_exceeded {
        drop(entries);
        return Err(ParseError::OutputLimit);
    }

    Ok(ParsedVault { header, entries })
}

fn read_tlv_field<'a>(
    data: &'a [u8],
    offset: &mut usize,
    mac: &mut HmacSha256,
) -> Result<(u8, &'a [u8]), ParseError> {
    let header_end = offset
        .checked_add(16)
        .ok_or(ParseError::AuthenticationFailed)?;
    if header_end > data.len() {
        return Err(ParseError::AuthenticationFailed);
    }

    let len = u32::from_le_bytes(
        data[*offset..*offset + 4]
            .try_into()
            .map_err(|_| ParseError::AuthenticationFailed)?,
    ) as usize;
    let field_type = data[*offset + 4];

    let raw_total = 5usize
        .checked_add(len)
        .ok_or(ParseError::AuthenticationFailed)?;
    let padded_len = raw_total
        .checked_next_multiple_of(16)
        .ok_or(ParseError::AuthenticationFailed)?;
    let next_offset = offset
        .checked_add(padded_len)
        .ok_or(ParseError::AuthenticationFailed)?;
    if next_offset > data.len() {
        return Err(ParseError::AuthenticationFailed);
    }

    let value_start = *offset + 5;
    let value_end = value_start + len;
    let value = &data[value_start..value_end];

    if field_type != FIELD_END {
        mac.update(value);
    }

    *offset = next_offset;
    Ok((field_type, value))
}

fn decode_bounded_utf8(
    value: &[u8],
    total_field_bytes: &mut u64,
    limit_exceeded: &mut bool,
) -> Option<String> {
    let next_total = total_field_bytes.checked_add(value.len() as u64);
    match next_total {
        Some(n) if n <= MAX_TOTAL_FIELD_BYTES => *total_field_bytes = n,
        _ => {
            *limit_exceeded = true;
            return None;
        }
    }
    let decoded = String::from_utf8_lossy(value).into_owned();
    if decoded.is_empty() {
        None
    } else {
        Some(decoded)
    }
}

fn decode_header_text(value: &[u8]) -> Option<String> {
    if value.is_empty() || value.len() > MAX_HEADER_TEXT_BYTES {
        return None;
    }
    let text = String::from_utf8_lossy(value).into_owned();
    if text.is_empty() || text.chars().any(char::is_control) {
        None
    } else {
        Some(text)
    }
}

fn format_uuid(bytes: &[u8]) -> String {
    let encoded = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &encoded[0..8],
        &encoded[8..12],
        &encoded[12..16],
        &encoded[16..20],
        &encoded[20..32]
    )
}

/// Parse a Password Safe V3 timestamp field (4-byte LE `time_t`, 8-byte LE `u64`,
/// or legacy 8-byte ASCII hex `time_t`) into an RFC 3339 UTC string.
pub fn parse_pws3_timestamp(bytes: &[u8]) -> Option<String> {
    let secs: u64 = match bytes.len() {
        4 => u32::from_le_bytes(bytes.try_into().ok()?) as u64,
        8 => {
            if bytes.iter().all(u8::is_ascii_hexdigit) {
                let text = std::str::from_utf8(bytes).ok()?;
                u64::from_str_radix(text, 16).ok()?
            } else {
                u64::from_le_bytes(bytes.try_into().ok()?)
            }
        }
        _ => return None,
    };
    format_unix_timestamp_utc(secs)
}

/// Format a non-zero Unix epoch timestamp (seconds) as RFC 3339 UTC
/// (`YYYY-MM-DDTHH:MM:SSZ`) using Howard Hinnant's civil-from-days algorithm.
pub fn format_unix_timestamp_utc(secs: u64) -> Option<String> {
    // 0 indicates an unset timestamp in Password Safe V3; cap at 9999-12-31T23:59:59Z.
    if secs == 0 || secs > 253_402_300_799 {
        return None;
    }
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn check_cancelled(cancelled: Option<&AtomicBool>) -> Result<(), ParseError> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        Err(ParseError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_unix_timestamps_rfc3339_utc() {
        assert_eq!(format_unix_timestamp_utc(0), None);
        assert_eq!(
            format_unix_timestamp_utc(1).as_deref(),
            Some("1970-01-01T00:00:01Z")
        );
        assert_eq!(
            format_unix_timestamp_utc(951_782_400).as_deref(),
            Some("2000-02-29T00:00:00Z")
        );
        assert_eq!(
            format_unix_timestamp_utc(1_709_210_096).as_deref(),
            Some("2024-02-29T12:34:56Z")
        );
        assert_eq!(
            format_unix_timestamp_utc(1_767_225_599).as_deref(),
            Some("2025-12-31T23:59:59Z")
        );
        assert_eq!(
            format_unix_timestamp_utc(2_147_483_647).as_deref(),
            Some("2038-01-19T03:14:07Z")
        );
    }

    #[test]
    fn parses_legacy_hex_and_binary_timestamps() {
        let ts: u32 = 1_709_210_096;
        assert_eq!(
            parse_pws3_timestamp(&ts.to_le_bytes()).as_deref(),
            Some("2024-02-29T12:34:56Z")
        );
        assert_eq!(
            parse_pws3_timestamp(&(ts as u64).to_le_bytes()).as_deref(),
            Some("2024-02-29T12:34:56Z")
        );
        assert_eq!(
            parse_pws3_timestamp(b"65e079f0").as_deref(),
            Some("2024-02-29T12:34:56Z")
        );
        assert_eq!(parse_pws3_timestamp(&0u32.to_le_bytes()), None);
    }
}
