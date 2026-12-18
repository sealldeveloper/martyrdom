//! Windows binary Security Identifier (SID) decoding and carving helpers
//! following MS-DTYP 2.4.2 (`SID`).

/// Maximum number of sub-authorities permitted in a Windows SID.
pub const MAX_SUB_AUTHORITIES: usize = 15;

/// Decode an exact Windows binary SID buffer into its canonical `S-1-...` form.
pub fn decode_sid(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let revision = bytes[0];
    if revision != 1 {
        return None;
    }
    let sub_count = bytes[1] as usize;
    if sub_count > MAX_SUB_AUTHORITIES {
        return None;
    }
    let expected_len = 8 + sub_count * 4;
    if bytes.len() != expected_len {
        return None;
    }
    let authority = ((bytes[2] as u64) << 40)
        | ((bytes[3] as u64) << 32)
        | ((bytes[4] as u64) << 24)
        | ((bytes[5] as u64) << 16)
        | ((bytes[6] as u64) << 8)
        | (bytes[7] as u64);

    let mut out = format!("S-{revision}-{authority}");
    for i in 0..sub_count {
        let off = 8 + i * 4;
        let sub = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        out.push('-');
        out.push_str(&sub.to_string());
    }
    Some(out)
}

/// Encode a canonical `S-1-...` SID string into its binary Windows SID representation.
/// Useful for synthetic fixtures and roundtrip testing.
pub fn encode_sid(sid: &str) -> Option<Vec<u8>> {
    let rest = sid.strip_prefix("S-")?;
    let mut parts = rest.split('-');
    let revision: u8 = parts.next()?.parse().ok()?;
    if revision != 1 {
        return None;
    }
    let authority: u64 = parts.next()?.parse().ok()?;
    if authority > 0x0000_FFFF_FFFF_FFFF {
        return None;
    }
    let mut subs = Vec::new();
    for part in parts {
        let sub: u32 = part.parse().ok()?;
        subs.push(sub);
    }
    if subs.len() > MAX_SUB_AUTHORITIES {
        return None;
    }
    let mut out = Vec::with_capacity(8 + subs.len() * 4);
    out.push(revision);
    out.push(subs.len() as u8);
    out.push(((authority >> 40) & 0xFF) as u8);
    out.push(((authority >> 32) & 0xFF) as u8);
    out.push(((authority >> 24) & 0xFF) as u8);
    out.push(((authority >> 16) & 0xFF) as u8);
    out.push(((authority >> 8) & 0xFF) as u8);
    out.push((authority & 0xFF) as u8);
    for sub in subs {
        out.extend_from_slice(&sub.to_le_bytes());
    }
    Some(out)
}

/// Carve a plausible Windows `CreatorSID` from a WMI CIM record or heap slice.
///
/// Prefers length-prefixed CIM `uint8[]` arrays (`[len: u32 LE][sid bytes]`),
/// then falls back to scanning for strict NT Authority (`S-1-5-...`) binary SIDs.
pub fn carve_sid_from_bytes(data: &[u8]) -> Option<String> {
    // Pass 1: CIM uint8[] length-prefixed binary SID on the heap.
    if data.len() >= 16 {
        for i in 0..=data.len() - 16 {
            let len = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
            if !(12..=68).contains(&len) || !(len - 8).is_multiple_of(4) {
                continue;
            }
            let Some(end) = i.checked_add(4 + len) else {
                continue;
            };
            if end > data.len() {
                continue;
            }
            let cand = &data[i + 4..end];
            if is_plausible_creator_sid(cand) {
                return decode_sid(cand);
            }
        }
    }

    // Pass 2: Raw NT Authority (`S-1-5-...`) binary SID without length prefix.
    if data.len() >= 12 {
        for i in 0..=data.len() - 12 {
            if data[i] != 1 {
                continue;
            }
            let sub_count = data[i + 1] as usize;
            if !(1..=MAX_SUB_AUTHORITIES).contains(&sub_count) {
                continue;
            }
            let len = 8 + sub_count * 4;
            let Some(end) = i.checked_add(len) else {
                continue;
            };
            if end > data.len() {
                continue;
            }
            let cand = &data[i..end];
            if is_strict_nt_authority_sid(cand) {
                return decode_sid(cand);
            }
        }
    }

    None
}

fn is_plausible_creator_sid(bytes: &[u8]) -> bool {
    if bytes.len() < 12 || bytes[0] != 1 {
        return false;
    }
    let sub_count = bytes[1] as usize;
    if !(1..=MAX_SUB_AUTHORITIES).contains(&sub_count) || bytes.len() != 8 + sub_count * 4 {
        return false;
    }
    // High 5 bytes of 48-bit identifier authority must be 0 for standard authorities.
    if bytes[2..7] != [0, 0, 0, 0, 0] {
        return false;
    }
    let authority = bytes[7];
    if !matches!(authority, 0 | 1 | 2 | 3 | 5 | 16) {
        return false;
    }
    if authority == 5 {
        return is_strict_nt_authority_sid(bytes);
    }
    sub_count == 1
}

fn is_strict_nt_authority_sid(bytes: &[u8]) -> bool {
    if bytes.len() < 12 || bytes[0] != 1 {
        return false;
    }
    let sub_count = bytes[1] as usize;
    if !(1..=MAX_SUB_AUTHORITIES).contains(&sub_count) || bytes.len() != 8 + sub_count * 4 {
        return false;
    }
    if bytes[2..8] != [0, 0, 0, 0, 0, 5] {
        return false;
    }
    let first_sub = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    match sub_count {
        // S-1-5-18 (SYSTEM), S-1-5-19 (LocalService), S-1-5-20 (NetworkService), etc.
        1 => (1..=32).contains(&first_sub),
        // S-1-5-32-544 (BUILTIN\Administrators), S-1-5-80-... (NT SERVICE), S-1-5-21-... (Domain)
        2 => matches!(first_sub, 32 | 80 | 82 | 83 | 90),
        // Domain / machine account SIDs: S-1-5-21-<d1>-<d2>-<d3>-<rid> (5 sub-authorities)
        // or NT SERVICE SIDs: S-1-5-80-<5 hashes> (6 sub-authorities)
        _ => matches!(first_sub, 21 | 80 | 82 | 83 | 90),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_system_and_domain_sids() {
        let system = encode_sid("S-1-5-18").unwrap();
        assert_eq!(
            system,
            vec![0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00]
        );
        assert_eq!(decode_sid(&system).as_deref(), Some("S-1-5-18"));

        let admin_str = "S-1-5-21-3623811015-3361044348-30300820-500";
        let admin = encode_sid(admin_str).unwrap();
        assert_eq!(admin.len(), 28);
        assert_eq!(decode_sid(&admin).as_deref(), Some(admin_str));
    }

    #[test]
    fn carves_length_prefixed_and_raw_sids() {
        let sid = encode_sid("S-1-5-21-1000-2000-3000-500").unwrap();
        let mut buf = vec![0xAA, 0xBB];
        buf.extend_from_slice(&(sid.len() as u32).to_le_bytes());
        buf.extend_from_slice(&sid);
        buf.extend_from_slice(&[0xCC, 0xDD]);
        assert_eq!(
            carve_sid_from_bytes(&buf).as_deref(),
            Some("S-1-5-21-1000-2000-3000-500")
        );

        let mut raw = vec![0x00; 10];
        raw.extend_from_slice(&encode_sid("S-1-5-18").unwrap());
        raw.extend_from_slice(&[0x00; 6]);
        assert_eq!(carve_sid_from_bytes(&raw).as_deref(), Some("S-1-5-18"));
    }

    #[test]
    fn rejects_invalid_sids() {
        assert_eq!(decode_sid(&[0x02, 0x01, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]), None);
        assert_eq!(decode_sid(&[0x01, 0x10, 0, 0, 0, 0, 0, 5]), None);
        assert_eq!(carve_sid_from_bytes(&[0u8; 64]), None);
    }
}
