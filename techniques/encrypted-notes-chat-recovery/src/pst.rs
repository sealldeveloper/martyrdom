//! Outlook `.pst` / `.ost` (`!BDN`) offline forensic parser with exact MS-PST
//! Permutable (`0x01`) and Cyclic (`0x02`) de-obfuscation, bounded BBT/NBT walking,
//! and LTP Property Context (PC) / Table Context (TC) MAPI email extraction.

use crate::{PluginError, check_cancelled, filetime_to_rfc3339};
use std::{
    collections::{HashMap, HashSet},
    sync::atomic::AtomicBool,
};

pub const PST_MAGIC: &[u8; 4] = b"!BDN";
pub const MAX_BODY_PREVIEW_BYTES: usize = 16 * 1024;
const MAX_BTREE_DEPTH: usize = 16;
const MAX_BTREE_PAGES: usize = 16_384;
const MAX_BTREE_ENTRIES: usize = 200_000;
const MAX_NODE_STREAM_BYTES: usize = 4 * 1024 * 1024;
const MAX_BTH_DEPTH: usize = 8;

/// `[MS-PST]` Section 5.1 `mpbbR` (`mpbbCrypt[0..256]`): Permutable forward/encode table.
pub const MPBB_R: [u8; 256] = [
    0x41, 0x36, 0x13, 0x62, 0xa8, 0x21, 0x6e, 0xbb, 0xf4, 0x16, 0xcc, 0x04, 0x7f, 0x64, 0xe8, 0x5d,
    0x1e, 0xf2, 0xcb, 0x2a, 0x74, 0xc5, 0x5e, 0x35, 0xd2, 0x95, 0x47, 0x9e, 0x96, 0x2d, 0x9a, 0x88,
    0x4c, 0x7d, 0x84, 0x3f, 0xdb, 0xac, 0x31, 0xb6, 0x48, 0x5f, 0xf6, 0xc4, 0xd8, 0x39, 0x8b, 0xe7,
    0x23, 0x3b, 0x38, 0x8e, 0xc8, 0xc1, 0xdf, 0x25, 0xb1, 0x20, 0xa5, 0x46, 0x60, 0x4e, 0x9c, 0xfb,
    0xaa, 0xd3, 0x56, 0x51, 0x45, 0x7c, 0x55, 0x00, 0x07, 0xc9, 0x2b, 0x9d, 0x85, 0x9b, 0x09, 0xa0,
    0x8f, 0xad, 0xb3, 0x0f, 0x63, 0xab, 0x89, 0x4b, 0xd7, 0xa7, 0x15, 0x5a, 0x71, 0x66, 0x42, 0xbf,
    0x26, 0x4a, 0x6b, 0x98, 0xfa, 0xea, 0x77, 0x53, 0xb2, 0x70, 0x05, 0x2c, 0xfd, 0x59, 0x3a, 0x86,
    0x7e, 0xce, 0x06, 0xeb, 0x82, 0x78, 0x57, 0xc7, 0x8d, 0x43, 0xaf, 0xb4, 0x1c, 0xd4, 0x5b, 0xcd,
    0xe2, 0xe9, 0x27, 0x4f, 0xc3, 0x08, 0x72, 0x80, 0xcf, 0xb0, 0xef, 0xf5, 0x28, 0x6d, 0xbe, 0x30,
    0x4d, 0x34, 0x92, 0xd5, 0x0e, 0x3c, 0x22, 0x32, 0xe5, 0xe4, 0xf9, 0x9f, 0xc2, 0xd1, 0x0a, 0x81,
    0x12, 0xe1, 0xee, 0x91, 0x83, 0x76, 0xe3, 0x97, 0xe6, 0x61, 0x8a, 0x17, 0x79, 0xa4, 0xb7, 0xdc,
    0x90, 0x7a, 0x5c, 0x8c, 0x02, 0xa6, 0xca, 0x69, 0xde, 0x50, 0x1a, 0x11, 0x93, 0xb9, 0x52, 0x87,
    0x58, 0xfc, 0xed, 0x1d, 0x37, 0x49, 0x1b, 0x6a, 0xe0, 0x29, 0x33, 0x99, 0xbd, 0x6c, 0xd9, 0x94,
    0xf3, 0x40, 0x54, 0x6f, 0xf0, 0xc6, 0x73, 0xb8, 0xd6, 0x3e, 0x65, 0x18, 0x44, 0x1f, 0xdd, 0x67,
    0x10, 0xf1, 0x0c, 0x19, 0xec, 0xae, 0x03, 0xa1, 0x14, 0x7b, 0xa9, 0x0b, 0xff, 0xf8, 0xa3, 0xc0,
    0xa2, 0x01, 0xf7, 0x2e, 0xbc, 0x24, 0x68, 0x75, 0x0d, 0xfe, 0xba, 0x2f, 0xb5, 0xd0, 0xda, 0x3d,
];

/// `[MS-PST]` Section 5.1 `mpbbS` (`mpbbCrypt[256..512]`): self-inverse involution used in Cyclic encoding.
pub const MPBB_S: [u8; 256] = [
    0x14, 0x53, 0x0f, 0x56, 0xb3, 0xc8, 0x7a, 0x9c, 0xeb, 0x65, 0x48, 0x17, 0x16, 0x15, 0x9f, 0x02,
    0xcc, 0x54, 0x7c, 0x83, 0x00, 0x0d, 0x0c, 0x0b, 0xa2, 0x62, 0xa8, 0x76, 0xdb, 0xd9, 0xed, 0xc7,
    0xc5, 0xa4, 0xdc, 0xac, 0x85, 0x74, 0xd6, 0xd0, 0xa7, 0x9b, 0xae, 0x9a, 0x96, 0x71, 0x66, 0xc3,
    0x63, 0x99, 0xb8, 0xdd, 0x73, 0x92, 0x8e, 0x84, 0x7d, 0xa5, 0x5e, 0xd1, 0x5d, 0x93, 0xb1, 0x57,
    0x51, 0x50, 0x80, 0x89, 0x52, 0x94, 0x4f, 0x4e, 0x0a, 0x6b, 0xbc, 0x8d, 0x7f, 0x6e, 0x47, 0x46,
    0x41, 0x40, 0x44, 0x01, 0x11, 0xcb, 0x03, 0x3f, 0xf7, 0xf4, 0xe1, 0xa9, 0x8f, 0x3c, 0x3a, 0xf9,
    0xfb, 0xf0, 0x19, 0x30, 0x82, 0x09, 0x2e, 0xc9, 0x9d, 0xa0, 0x86, 0x49, 0xee, 0x6f, 0x4d, 0x6d,
    0xc4, 0x2d, 0x81, 0x34, 0x25, 0x87, 0x1b, 0x88, 0xaa, 0xfc, 0x06, 0xa1, 0x12, 0x38, 0xfd, 0x4c,
    0x42, 0x72, 0x64, 0x13, 0x37, 0x24, 0x6a, 0x75, 0x77, 0x43, 0xff, 0xe6, 0xb4, 0x4b, 0x36, 0x5c,
    0xe4, 0xd8, 0x35, 0x3d, 0x45, 0xb9, 0x2c, 0xec, 0xb7, 0x31, 0x2b, 0x29, 0x07, 0x68, 0xa3, 0x0e,
    0x69, 0x7b, 0x18, 0x9e, 0x21, 0x39, 0xbe, 0x28, 0x1a, 0x5b, 0x78, 0xf5, 0x23, 0xca, 0x2a, 0xb0,
    0xaf, 0x3e, 0xfe, 0x04, 0x8c, 0xe7, 0xe5, 0x98, 0x32, 0x95, 0xd3, 0xf6, 0x4a, 0xe8, 0xa6, 0xea,
    0xe9, 0xf3, 0xd5, 0x2f, 0x70, 0x20, 0xf2, 0x1f, 0x05, 0x67, 0xad, 0x55, 0x10, 0xce, 0xcd, 0xe3,
    0x27, 0x3b, 0xda, 0xba, 0xd7, 0xc2, 0x26, 0xd4, 0x91, 0x1d, 0xd2, 0x1c, 0x22, 0x33, 0xf8, 0xfa,
    0xf1, 0x5a, 0xef, 0xcf, 0x90, 0xb6, 0x8b, 0xb5, 0xbd, 0xc0, 0xbf, 0x08, 0x97, 0x1e, 0x6c, 0xe2,
    0x61, 0xe0, 0xc6, 0xc1, 0x59, 0xab, 0xbb, 0x58, 0xde, 0x5f, 0xdf, 0x60, 0x79, 0x7e, 0xb2, 0x8a,
];

/// `[MS-PST]` Section 5.1 `mpbbI` (`mpbbCrypt[512..768]`): Permutable inverse/decode table.
pub const MPBB_I: [u8; 256] = [
    0x47, 0xf1, 0xb4, 0xe6, 0x0b, 0x6a, 0x72, 0x48, 0x85, 0x4e, 0x9e, 0xeb, 0xe2, 0xf8, 0x94, 0x53,
    0xe0, 0xbb, 0xa0, 0x02, 0xe8, 0x5a, 0x09, 0xab, 0xdb, 0xe3, 0xba, 0xc6, 0x7c, 0xc3, 0x10, 0xdd,
    0x39, 0x05, 0x96, 0x30, 0xf5, 0x37, 0x60, 0x82, 0x8c, 0xc9, 0x13, 0x4a, 0x6b, 0x1d, 0xf3, 0xfb,
    0x8f, 0x26, 0x97, 0xca, 0x91, 0x17, 0x01, 0xc4, 0x32, 0x2d, 0x6e, 0x31, 0x95, 0xff, 0xd9, 0x23,
    0xd1, 0x00, 0x5e, 0x79, 0xdc, 0x44, 0x3b, 0x1a, 0x28, 0xc5, 0x61, 0x57, 0x20, 0x90, 0x3d, 0x83,
    0xb9, 0x43, 0xbe, 0x67, 0xd2, 0x46, 0x42, 0x76, 0xc0, 0x6d, 0x5b, 0x7e, 0xb2, 0x0f, 0x16, 0x29,
    0x3c, 0xa9, 0x03, 0x54, 0x0d, 0xda, 0x5d, 0xdf, 0xf6, 0xb7, 0xc7, 0x62, 0xcd, 0x8d, 0x06, 0xd3,
    0x69, 0x5c, 0x86, 0xd6, 0x14, 0xf7, 0xa5, 0x66, 0x75, 0xac, 0xb1, 0xe9, 0x45, 0x21, 0x70, 0x0c,
    0x87, 0x9f, 0x74, 0xa4, 0x22, 0x4c, 0x6f, 0xbf, 0x1f, 0x56, 0xaa, 0x2e, 0xb3, 0x78, 0x33, 0x50,
    0xb0, 0xa3, 0x92, 0xbc, 0xcf, 0x19, 0x1c, 0xa7, 0x63, 0xcb, 0x1e, 0x4d, 0x3e, 0x4b, 0x1b, 0x9b,
    0x4f, 0xe7, 0xf0, 0xee, 0xad, 0x3a, 0xb5, 0x59, 0x04, 0xea, 0x40, 0x55, 0x25, 0x51, 0xe5, 0x7a,
    0x89, 0x38, 0x68, 0x52, 0x7b, 0xfc, 0x27, 0xae, 0xd7, 0xbd, 0xfa, 0x07, 0xf4, 0xcc, 0x8e, 0x5f,
    0xef, 0x35, 0x9c, 0x84, 0x2b, 0x15, 0xd5, 0x77, 0x34, 0x49, 0xb6, 0x12, 0x0a, 0x7f, 0x71, 0x88,
    0xfd, 0x9d, 0x18, 0x41, 0x7d, 0x93, 0xd8, 0x58, 0x2c, 0xce, 0xfe, 0x24, 0xaf, 0xde, 0xb8, 0x36,
    0xc8, 0xa1, 0x80, 0xa6, 0x99, 0x98, 0xa8, 0x2f, 0x0e, 0x81, 0x65, 0x73, 0xe4, 0xc2, 0xa2, 0x8a,
    0xd4, 0xe1, 0x11, 0xd0, 0x08, 0x8b, 0x2a, 0xf2, 0xed, 0x9a, 0x64, 0x3f, 0xc1, 0x6c, 0xf9, 0xec,
];

/// Apply `[MS-PST]` Permutable (`0x01`) encoding (`fEncrypt = true`).
pub fn crypt_permute_encode(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = MPBB_R[*b as usize];
    }
}

/// Apply `[MS-PST]` Permutable (`0x01`) decoding (`fEncrypt = false`).
pub fn crypt_permute_decode(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = MPBB_I[*b as usize];
    }
}

/// Apply `[MS-PST]` Cyclic (`0x02`) encoding/decoding (self-inverse involution).
pub fn crypt_cyclic(buf: &mut [u8], dw_key: u32) {
    let mut w = (dw_key ^ (dw_key >> 16)) as u16;
    for byte in buf.iter_mut() {
        let mut b = *byte;
        b = b.wrapping_add(w as u8);
        b = MPBB_R[b as usize];
        b = b.wrapping_add((w >> 8) as u8);
        b = MPBB_S[b as usize];
        b = b.wrapping_sub((w >> 8) as u8);
        b = MPBB_I[b as usize];
        b = b.wrapping_sub(w as u8);
        *byte = b;
        w = w.wrapping_add(1);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptMethod {
    None,
    Permutable,
    Cyclic,
}

impl CryptMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Permutable => "permutable",
            Self::Cyclic => "cyclic",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PstMailMessage {
    pub store_format: &'static str,
    pub crypt_method: CryptMethod,
    pub nid: u32,
    pub subject: Option<String>,
    pub sender_name: Option<String>,
    pub sender_email: Option<String>,
    pub recipients: Option<String>,
    pub body_preview: Option<String>,
    pub timestamp: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct PstHeader {
    w_ver: u16,
    is_unicode: bool,
    page_size: usize,
    crypt_method: CryptMethod,
    ib_file_eof: u64,
    nbt_root_ib: u64,
    bbt_root_ib: u64,
}

#[derive(Debug, Clone, Copy)]
struct BbtEntry {
    bid: u64,
    ib: u64,
    cb: u16,
}

#[derive(Debug, Clone, Copy)]
struct NbtEntry {
    nid: u32,
    bid_data: u64,
    bid_sub: u64,
}

/// Detect whether raw bytes start with the MS-PST `!BDN` header magic.
pub fn looks_like_pst(bytes: &[u8]) -> bool {
    bytes.len() >= 514 && &bytes[..4] == PST_MAGIC
}

/// Parse an Outlook `.pst` or `.ost` store from bytes and extract mail messages.
pub fn parse_pst_messages(
    bytes: &[u8],
    source_path: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<(Vec<PstMailMessage>, &'static str, CryptMethod), PluginError> {
    check_cancelled(cancelled)?;
    let hdr = parse_header(bytes)?;

    let store_format = if source_path.to_ascii_lowercase().ends_with(".ost") {
        "ost"
    } else if hdr.is_unicode {
        "pst_unicode"
    } else {
        "pst_ansi"
    };

    let bbt = walk_bbt(bytes, &hdr, cancelled)?;
    let nbt = walk_nbt(bytes, &hdr, cancelled)?;

    let mut messages = Vec::new();
    let mut emitted_nids = HashSet::new();

    // Pass 1: Property Contexts (PC) on message nodes (and any PC containing mail properties).
    for node in &nbt {
        check_cancelled(cancelled)?;
        if messages.len() >= max_records {
            break;
        }
        if node.bid_data == 0 {
            continue;
        }
        let nid_type = node.nid & 0x1F;
        // Normal message (0x04), Associated message (0x08), or any PC node with mail properties.
        if !matches!(nid_type, 0x04 | 0x08) {
            continue;
        }
        if let Some(msg) = extract_message_from_pc(
            bytes,
            &hdr,
            &bbt,
            node,
            store_format,
            cancelled,
        )? {
            emitted_nids.insert(node.nid);
            messages.push(msg);
        }
    }

    // Pass 2: Table Contexts (TC) (e.g., folder contents tables 0x0E / 0x0F) for any messages not
    // already emitted from their individual PC nodes.
    for node in &nbt {
        check_cancelled(cancelled)?;
        if messages.len() >= max_records {
            break;
        }
        if node.bid_data == 0 {
            continue;
        }
        let nid_type = node.nid & 0x1F;
        if !matches!(nid_type, 0x0E | 0x0F) {
            continue;
        }
        let tc_msgs = extract_messages_from_tc(
            bytes,
            &hdr,
            &bbt,
            node,
            store_format,
            max_records.saturating_sub(messages.len()),
            cancelled,
        )?;
        for msg in tc_msgs {
            if emitted_nids.insert(msg.nid) {
                messages.push(msg);
                if messages.len() >= max_records {
                    break;
                }
            }
        }
    }

    Ok((messages, store_format, hdr.crypt_method))
}

fn parse_header(bytes: &[u8]) -> Result<PstHeader, PluginError> {
    if bytes.len() < 514 || &bytes[..4] != PST_MAGIC {
        return Err(PluginError::Malformed);
    }
    let w_ver = read_u16_le(bytes, 10)?;
    let is_unicode = if w_ver >= 23 {
        true
    } else if w_ver == 14 || w_ver == 15 {
        false
    } else {
        return Err(PluginError::Malformed);
    };

    let (ib_file_eof, nbt_root_ib, bbt_root_ib, crypt_byte) = if is_unicode {
        if bytes.len() < 520 {
            return Err(PluginError::Malformed);
        }
        (
            read_u64_le(bytes, 184)?,
            read_u64_le(bytes, 224)?,
            read_u64_le(bytes, 240)?,
            bytes[513],
        )
    } else {
        (
            u64::from(read_u32_le(bytes, 168)?),
            u64::from(read_u32_le(bytes, 188)?),
            u64::from(read_u32_le(bytes, 196)?),
            bytes[461],
        )
    };

    let crypt_method = match crypt_byte {
        0x00 => CryptMethod::None,
        0x01 => CryptMethod::Permutable,
        0x02 => CryptMethod::Cyclic,
        _ => return Err(PluginError::Malformed),
    };

    let page_size = if w_ver >= 36 { 4096 } else { 512 };

    Ok(PstHeader {
        w_ver,
        is_unicode,
        page_size,
        crypt_method,
        ib_file_eof,
        nbt_root_ib,
        bbt_root_ib,
    })
}

struct BtPageMeta {
    c_ent: usize,
    cb_ent: usize,
    c_level: u8,
    ptype: u8,
    entries_limit: usize,
}

fn parse_bt_page_meta(page: &[u8], hdr: &PstHeader) -> Result<BtPageMeta, PluginError> {
    if page.len() < hdr.page_size {
        return Err(PluginError::Malformed);
    }
    if hdr.w_ver >= 36 {
        // OST 2013+ 4096-byte page layout.
        let c_ent = read_u16_le(page, 4056)? as usize;
        let cb_ent = page[4060] as usize;
        let c_level = page[4061];
        let ptype = page[4080];
        Ok(BtPageMeta {
            c_ent,
            cb_ent,
            c_level,
            ptype,
            entries_limit: 4056,
        })
    } else if hdr.is_unicode {
        let c_ent = page[488] as usize;
        let cb_ent = page[490] as usize;
        let c_level = page[491];
        let ptype = page[496];
        Ok(BtPageMeta {
            c_ent,
            cb_ent,
            c_level,
            ptype,
            entries_limit: 488,
        })
    } else {
        let c_ent = page[496] as usize;
        let cb_ent = page[498] as usize;
        let c_level = page[499];
        let ptype = page[500];
        Ok(BtPageMeta {
            c_ent,
            cb_ent,
            c_level,
            ptype,
            entries_limit: 496,
        })
    }
}

fn walk_bbt(
    bytes: &[u8],
    hdr: &PstHeader,
    cancelled: &AtomicBool,
) -> Result<HashMap<u64, BbtEntry>, PluginError> {
    let mut map = HashMap::new();
    let mut visited = HashSet::new();
    let mut stack = vec![(hdr.bbt_root_ib, 0usize)];
    let effective_len = (bytes.len() as u64).min(hdr.ib_file_eof.max(bytes.len() as u64));

    while let Some((ib, depth)) = stack.pop() {
        check_cancelled(cancelled)?;
        if ib == 0 || depth > MAX_BTREE_DEPTH || visited.len() >= MAX_BTREE_PAGES {
            continue;
        }
        if !visited.insert(ib) {
            continue;
        }
        let Ok(start) = usize::try_from(ib) else {
            continue;
        };
        let Some(end) = start.checked_add(hdr.page_size) else {
            continue;
        };
        if end > bytes.len() || (end as u64) > effective_len {
            continue;
        }
        let page = &bytes[start..end];
        let meta = parse_bt_page_meta(page, hdr)?;
        if meta.ptype != 0x80 || meta.cb_ent == 0 {
            continue;
        }
        let total_entry_bytes = meta.c_ent.saturating_mul(meta.cb_ent);
        if total_entry_bytes > meta.entries_limit {
            continue;
        }

        if meta.c_level == 0 {
            let min_ent = if hdr.is_unicode { 20 } else { 12 };
            if meta.cb_ent < min_ent {
                continue;
            }
            for i in 0..meta.c_ent {
                if map.len() >= MAX_BTREE_ENTRIES {
                    break;
                }
                let off = i * meta.cb_ent;
                let (bid, block_ib, cb) = if hdr.is_unicode {
                    (
                        read_u64_le(page, off)?,
                        read_u64_le(page, off + 8)?,
                        read_u16_le(page, off + 16)?,
                    )
                } else {
                    (
                        u64::from(read_u32_le(page, off)?),
                        u64::from(read_u32_le(page, off + 4)?),
                        read_u16_le(page, off + 8)?,
                    )
                };
                let norm_bid = bid & !1u64;
                map.insert(
                    norm_bid,
                    BbtEntry {
                        bid: norm_bid,
                        ib: block_ib,
                        cb,
                    },
                );
            }
        } else {
            let min_ent = if hdr.is_unicode { 24 } else { 12 };
            if meta.cb_ent < min_ent {
                continue;
            }
            for i in (0..meta.c_ent).rev() {
                let off = i * meta.cb_ent;
                let child_ib = if hdr.is_unicode {
                    read_u64_le(page, off + 16)?
                } else {
                    u64::from(read_u32_le(page, off + 8)?)
                };
                stack.push((child_ib, depth + 1));
            }
        }
    }

    Ok(map)
}

fn walk_nbt(
    bytes: &[u8],
    hdr: &PstHeader,
    cancelled: &AtomicBool,
) -> Result<Vec<NbtEntry>, PluginError> {
    let mut entries = Vec::new();
    let mut visited = HashSet::new();
    let mut stack = vec![(hdr.nbt_root_ib, 0usize)];

    while let Some((ib, depth)) = stack.pop() {
        check_cancelled(cancelled)?;
        if ib == 0 || depth > MAX_BTREE_DEPTH || visited.len() >= MAX_BTREE_PAGES {
            continue;
        }
        if !visited.insert(ib) {
            continue;
        }
        let Ok(start) = usize::try_from(ib) else {
            continue;
        };
        let Some(end) = start.checked_add(hdr.page_size) else {
            continue;
        };
        if end > bytes.len() {
            continue;
        }
        let page = &bytes[start..end];
        let meta = parse_bt_page_meta(page, hdr)?;
        if meta.ptype != 0x81 || meta.cb_ent == 0 {
            continue;
        }
        let total_entry_bytes = meta.c_ent.saturating_mul(meta.cb_ent);
        if total_entry_bytes > meta.entries_limit {
            continue;
        }

        if meta.c_level == 0 {
            let min_ent = if hdr.is_unicode { 28 } else { 16 };
            if meta.cb_ent < min_ent {
                continue;
            }
            for i in 0..meta.c_ent {
                if entries.len() >= MAX_BTREE_ENTRIES {
                    break;
                }
                let off = i * meta.cb_ent;
                let (nid, bid_data, bid_sub) = if hdr.is_unicode {
                    (
                        read_u64_le(page, off)? as u32,
                        read_u64_le(page, off + 8)?,
                        read_u64_le(page, off + 16)?,
                    )
                } else {
                    (
                        read_u32_le(page, off)?,
                        u64::from(read_u32_le(page, off + 4)?),
                        u64::from(read_u32_le(page, off + 8)?),
                    )
                };
                entries.push(NbtEntry {
                    nid,
                    bid_data,
                    bid_sub,
                });
            }
        } else {
            let min_ent = if hdr.is_unicode { 24 } else { 12 };
            if meta.cb_ent < min_ent {
                continue;
            }
            for i in (0..meta.c_ent).rev() {
                let off = i * meta.cb_ent;
                let child_ib = if hdr.is_unicode {
                    read_u64_le(page, off + 16)?
                } else {
                    u64::from(read_u32_le(page, off + 8)?)
                };
                stack.push((child_ib, depth + 1));
            }
        }
    }

    Ok(entries)
}

fn read_raw_block(bytes: &[u8], entry: &BbtEntry, crypt: CryptMethod) -> Option<Vec<u8>> {
    let start = usize::try_from(entry.ib).ok()?;
    let len = usize::from(entry.cb);
    let end = start.checked_add(len)?;
    if end > bytes.len() {
        return None;
    }
    let mut data = bytes[start..end].to_vec();
    // Only external data blocks (`bid & 0x02 == 0`) are obfuscated.
    if (entry.bid & 0x02) == 0 {
        match crypt {
            CryptMethod::None => {}
            CryptMethod::Permutable => crypt_permute_decode(&mut data),
            CryptMethod::Cyclic => crypt_cyclic(&mut data, (entry.bid & !1u64) as u32),
        }
    }
    Some(data)
}

/// Read a node's data block stream as separate blocks (preserving HN multi-block indices).
fn read_data_blocks(
    bytes: &[u8],
    hdr: &PstHeader,
    bbt: &HashMap<u64, BbtEntry>,
    bid: u64,
    depth: usize,
    total_bytes: &mut usize,
) -> Option<Vec<Vec<u8>>> {
    if bid == 0 || depth > 4 {
        return None;
    }
    let norm_bid = bid & !1u64;
    let entry = bbt.get(&norm_bid)?;
    let raw = read_raw_block(bytes, entry, hdr.crypt_method)?;

    if (norm_bid & 0x02) == 0 {
        *total_bytes = total_bytes.checked_add(raw.len())?;
        if *total_bytes > MAX_NODE_STREAM_BYTES {
            return None;
        }
        return Some(vec![raw]);
    }

    // Internal XBLOCK (`cLevel == 1`) or XXBLOCK (`cLevel == 2`).
    if raw.len() < 8 || raw[0] != 0x01 {
        return None;
    }
    let c_level = raw[1];
    let c_ent = u16::from_le_bytes([raw[2], raw[3]]) as usize;
    let bid_size = if hdr.is_unicode { 8 } else { 4 };
    if 8 + c_ent.saturating_mul(bid_size) > raw.len() {
        return None;
    }

    let mut out = Vec::new();
    for i in 0..c_ent {
        let off = 8 + i * bid_size;
        let child_bid = if hdr.is_unicode {
            u64::from_le_bytes(raw[off..off + 8].try_into().ok()?)
        } else {
            u64::from(u32::from_le_bytes(raw[off..off + 4].try_into().ok()?))
        };
        if c_level == 1 {
            let child_entry = bbt.get(&(child_bid & !1u64))?;
            let child_data = read_raw_block(bytes, child_entry, hdr.crypt_method)?;
            *total_bytes = total_bytes.checked_add(child_data.len())?;
            if *total_bytes > MAX_NODE_STREAM_BYTES {
                return None;
            }
            out.push(child_data);
        } else if c_level == 2 {
            let nested = read_data_blocks(bytes, hdr, bbt, child_bid, depth + 1, total_bytes)?;
            out.extend(nested);
        } else {
            return None;
        }
    }
    Some(out)
}

fn read_data_flat(
    bytes: &[u8],
    hdr: &PstHeader,
    bbt: &HashMap<u64, BbtEntry>,
    bid: u64,
) -> Option<Vec<u8>> {
    let mut total = 0usize;
    let blocks = read_data_blocks(bytes, hdr, bbt, bid, 0, &mut total)?;
    let mut flat = Vec::with_capacity(total);
    for b in blocks {
        flat.extend_from_slice(&b);
    }
    Some(flat)
}

fn load_subnodes(
    bytes: &[u8],
    hdr: &PstHeader,
    bbt: &HashMap<u64, BbtEntry>,
    bid_sub: u64,
    depth: usize,
    out: &mut HashMap<u32, (u64, u64)>,
) {
    if bid_sub == 0 || depth > 4 || out.len() >= 4096 {
        return;
    }
    let Some(entry) = bbt.get(&(bid_sub & !1u64)) else {
        return;
    };
    let Some(raw) = read_raw_block(bytes, entry, hdr.crypt_method) else {
        return;
    };
    if raw.len() < 8 || raw[0] != 0x02 {
        return;
    }
    let c_level = raw[1];
    let c_ent = u16::from_le_bytes([raw[2], raw[3]]) as usize;
    let header_len = if hdr.is_unicode { 8 } else { 4 };

    if c_level == 0 {
        let ent_size = if hdr.is_unicode { 24 } else { 12 };
        if header_len + c_ent.saturating_mul(ent_size) > raw.len() {
            return;
        }
        for i in 0..c_ent {
            if out.len() >= 4096 {
                break;
            }
            let off = header_len + i * ent_size;
            let (nid, bdata, bsub) = if hdr.is_unicode {
                let Ok(nid) = read_u64_le(&raw, off) else {
                    continue;
                };
                let Ok(bd) = read_u64_le(&raw, off + 8) else {
                    continue;
                };
                let Ok(bs) = read_u64_le(&raw, off + 16) else {
                    continue;
                };
                (nid as u32, bd, bs)
            } else {
                let Ok(nid) = read_u32_le(&raw, off) else {
                    continue;
                };
                let Ok(bd) = read_u32_le(&raw, off + 4) else {
                    continue;
                };
                let Ok(bs) = read_u32_le(&raw, off + 8) else {
                    continue;
                };
                (nid, u64::from(bd), u64::from(bs))
            };
            out.insert(nid, (bdata, bsub));
        }
    } else if c_level == 1 {
        let ent_size = if hdr.is_unicode { 16 } else { 8 };
        if header_len + c_ent.saturating_mul(ent_size) > raw.len() {
            return;
        }
        for i in 0..c_ent {
            let off = header_len + i * ent_size;
            let child_bid = if hdr.is_unicode {
                let Ok(b) = read_u64_le(&raw, off + 8) else {
                    continue;
                };
                b
            } else {
                let Ok(b) = read_u32_le(&raw, off + 4) else {
                    continue;
                };
                u64::from(b)
            };
            load_subnodes(bytes, hdr, bbt, child_bid, depth + 1, out);
        }
    }
}

fn resolve_hid<'a>(blocks: &'a [Vec<u8>], hid: u32) -> Option<&'a [u8]> {
    if hid == 0 || (hid & 0x1F) != 0 {
        return None;
    }
    let block_idx = (hid >> 16) as usize;
    let hid_idx = ((hid >> 5) & 0x07FF) as usize;
    if hid_idx == 0 || block_idx >= blocks.len() {
        return None;
    }
    let block = &blocks[block_idx];
    if block.len() < 4 {
        return None;
    }
    let ib_hnpm = u16::from_le_bytes([block[0], block[1]]) as usize;
    if ib_hnpm.checked_add(4)? > block.len() {
        return None;
    }
    let c_alloc = u16::from_le_bytes([block[ib_hnpm], block[ib_hnpm + 1]]) as usize;
    if hid_idx > c_alloc {
        return None;
    }
    let table_start = ib_hnpm + 4;
    let off0_pos = table_start.checked_add((hid_idx - 1) * 2)?;
    let off1_pos = off0_pos.checked_add(2)?;
    if off1_pos.checked_add(2)? > block.len() {
        return None;
    }
    let start = u16::from_le_bytes([block[off0_pos], block[off0_pos + 1]]) as usize;
    let end = u16::from_le_bytes([block[off1_pos], block[off1_pos + 1]]) as usize;
    if start > end || end > block.len() {
        return None;
    }
    Some(&block[start..end])
}

fn resolve_hnid(
    bytes: &[u8],
    hdr: &PstHeader,
    bbt: &HashMap<u64, BbtEntry>,
    blocks: &[Vec<u8>],
    subnodes: &HashMap<u32, (u64, u64)>,
    hnid: u32,
) -> Option<Vec<u8>> {
    if hnid == 0 {
        return None;
    }
    if (hnid & 0x1F) == 0 {
        resolve_hid(blocks, hnid).map(|s| s.to_vec())
    } else {
        let &(bid_data, _) = subnodes.get(&hnid)?;
        read_data_flat(bytes, hdr, bbt, bid_data)
    }
}

fn collect_bth_entries<'a>(
    blocks: &'a [Vec<u8>],
    hid: u32,
    cb_key: usize,
    cb_ent: usize,
    level: u8,
    depth: usize,
    visited: &mut HashSet<u32>,
    out: &mut Vec<&'a [u8]>,
) {
    if hid == 0 || depth > MAX_BTH_DEPTH || out.len() >= 4096 || !visited.insert(hid) {
        return;
    }
    let Some(data) = resolve_hid(blocks, hid) else {
        return;
    };
    if level == 0 {
        let rec_len = cb_key + cb_ent;
        if rec_len == 0 {
            return;
        }
        for rec in data.chunks_exact(rec_len) {
            if out.len() >= 4096 {
                break;
            }
            out.push(rec);
        }
    } else {
        let rec_len = cb_key + 4;
        if rec_len == 0 {
            return;
        }
        for rec in data.chunks_exact(rec_len) {
            let child_hid = u32::from_le_bytes([
                rec[cb_key],
                rec[cb_key + 1],
                rec[cb_key + 2],
                rec[cb_key + 3],
            ]);
            collect_bth_entries(
                blocks,
                child_hid,
                cb_key,
                cb_ent,
                level - 1,
                depth + 1,
                visited,
                out,
            );
        }
    }
}

fn extract_message_from_pc(
    bytes: &[u8],
    hdr: &PstHeader,
    bbt: &HashMap<u64, BbtEntry>,
    node: &NbtEntry,
    store_format: &'static str,
    cancelled: &AtomicBool,
) -> Result<Option<PstMailMessage>, PluginError> {
    check_cancelled(cancelled)?;
    let mut total = 0usize;
    let Some(blocks) = read_data_blocks(bytes, hdr, bbt, node.bid_data, 0, &mut total) else {
        return Ok(None);
    };
    let Some(blk0) = blocks.first() else {
        return Ok(None);
    };
    if blk0.len() < 12 || blk0[2] != 0xEC || blk0[3] != 0xBC {
        return Ok(None);
    }
    let hid_user_root = u32::from_le_bytes([blk0[4], blk0[5], blk0[6], blk0[7]]);
    let Some(bth_hdr) = resolve_hid(&blocks, hid_user_root) else {
        return Ok(None);
    };
    if bth_hdr.len() < 8 || bth_hdr[0] != 0xB5 {
        return Ok(None);
    }
    let cb_key = bth_hdr[1] as usize;
    let cb_ent = bth_hdr[2] as usize;
    let b_idx_levels = bth_hdr[3];
    let hid_root = u32::from_le_bytes([bth_hdr[4], bth_hdr[5], bth_hdr[6], bth_hdr[7]]);
    if cb_key != 2 || cb_ent != 6 {
        return Ok(None);
    }

    let mut subnodes = HashMap::new();
    if node.bid_sub != 0 {
        load_subnodes(bytes, hdr, bbt, node.bid_sub, 0, &mut subnodes);
    }

    let mut visited = HashSet::new();
    let mut records = Vec::new();
    collect_bth_entries(
        &blocks,
        hid_root,
        cb_key,
        cb_ent,
        b_idx_levels,
        0,
        &mut visited,
        &mut records,
    );

    let mut builder = MailBuilder::new(store_format, hdr.crypt_method, node.nid);
    for rec in records {
        let prop_id = u16::from_le_bytes([rec[0], rec[1]]);
        let prop_type = u16::from_le_bytes([rec[2], rec[3]]);
        let value_hnid = u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
        if !is_tracked_mail_prop(prop_id) {
            continue;
        }
        if let Some(val_bytes) = resolve_hnid(bytes, hdr, bbt, &blocks, &subnodes, value_hnid) {
            builder.apply_property(prop_id, prop_type, &val_bytes);
        }
    }

    Ok(builder.finish())
}

fn extract_messages_from_tc(
    bytes: &[u8],
    hdr: &PstHeader,
    bbt: &HashMap<u64, BbtEntry>,
    node: &NbtEntry,
    store_format: &'static str,
    remaining_limit: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<PstMailMessage>, PluginError> {
    check_cancelled(cancelled)?;
    if remaining_limit == 0 {
        return Ok(Vec::new());
    }
    let mut total = 0usize;
    let Some(blocks) = read_data_blocks(bytes, hdr, bbt, node.bid_data, 0, &mut total) else {
        return Ok(Vec::new());
    };
    let Some(blk0) = blocks.first() else {
        return Ok(Vec::new());
    };
    if blk0.len() < 12 || blk0[2] != 0xEC || blk0[3] != 0x7C {
        return Ok(Vec::new());
    }
    let hid_user_root = u32::from_le_bytes([blk0[4], blk0[5], blk0[6], blk0[7]]);
    let Some(tc_info) = resolve_hid(&blocks, hid_user_root) else {
        return Ok(Vec::new());
    };
    if tc_info.len() < 22 || tc_info[0] != 0x7C {
        return Ok(Vec::new());
    }
    let c_cols = tc_info[1] as usize;
    let ceb_off = u16::from_le_bytes([tc_info[6], tc_info[7]]) as usize;
    let cb_row = u16::from_le_bytes([tc_info[8], tc_info[9]]) as usize;
    let hnid_rows = u32::from_le_bytes([tc_info[14], tc_info[15], tc_info[16], tc_info[17]]);
    if cb_row == 0 || 22 + c_cols * 8 > tc_info.len() {
        return Ok(Vec::new());
    }

    struct ColDesc {
        prop_id: u16,
        prop_type: u16,
        ib_data: usize,
        cb_data: usize,
        i_bit: usize,
    }

    let mut cols = Vec::with_capacity(c_cols);
    for i in 0..c_cols {
        let off = 22 + i * 8;
        let tag = u32::from_le_bytes([
            tc_info[off],
            tc_info[off + 1],
            tc_info[off + 2],
            tc_info[off + 3],
        ]);
        let prop_type = (tag & 0xFFFF) as u16;
        let prop_id = ((tag >> 16) & 0xFFFF) as u16;
        let ib_data = u16::from_le_bytes([tc_info[off + 4], tc_info[off + 5]]) as usize;
        let cb_data = tc_info[off + 6] as usize;
        let i_bit = tc_info[off + 7] as usize;
        cols.push(ColDesc {
            prop_id,
            prop_type,
            ib_data,
            cb_data,
            i_bit,
        });
    }

    let mut subnodes = HashMap::new();
    if node.bid_sub != 0 {
        load_subnodes(bytes, hdr, bbt, node.bid_sub, 0, &mut subnodes);
    }

    let Some(row_matrix) = resolve_hnid(bytes, hdr, bbt, &blocks, &subnodes, hnid_rows) else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for (row_idx, row) in row_matrix.chunks_exact(cb_row).enumerate() {
        check_cancelled(cancelled)?;
        if out.len() >= remaining_limit {
            break;
        }
        let row_nid = if row.len() >= 4 {
            u32::from_le_bytes([row[0], row[1], row[2], row[3]])
        } else {
            node.nid.wrapping_add(row_idx as u32)
        };
        let mut builder = MailBuilder::new(store_format, hdr.crypt_method, row_nid);
        for col in &cols {
            if !is_tracked_mail_prop(col.prop_id) {
                continue;
            }
            if ceb_off < cb_row {
                let byte_idx = ceb_off + (col.i_bit / 8);
                let bit_mask = 1u8 << (7 - (col.i_bit % 8));
                if byte_idx < row.len() && (row[byte_idx] & bit_mask) == 0 {
                    continue;
                }
            }
            if col.ib_data + col.cb_data > row.len() {
                continue;
            }
            let cell = &row[col.ib_data..col.ib_data + col.cb_data];
            match col.prop_type {
                0x001E | 0x001F if col.cb_data == 4 => {
                    let hnid = u32::from_le_bytes([cell[0], cell[1], cell[2], cell[3]]);
                    if let Some(val) = resolve_hnid(bytes, hdr, bbt, &blocks, &subnodes, hnid) {
                        builder.apply_property(col.prop_id, col.prop_type, &val);
                    }
                }
                0x0040 if col.cb_data == 8 => {
                    builder.apply_property(col.prop_id, col.prop_type, cell);
                }
                _ => {}
            }
        }
        if let Some(msg) = builder.finish() {
            out.push(msg);
        }
    }

    Ok(out)
}

fn is_tracked_mail_prop(prop_id: u16) -> bool {
    matches!(
        prop_id,
        0x0037 | 0x0039 | 0x0042 | 0x0065 | 0x0C1A | 0x0C1F | 0x0E04 | 0x0E06 | 0x1000
    )
}

struct MailBuilder {
    store_format: &'static str,
    crypt_method: CryptMethod,
    nid: u32,
    subject: Option<String>,
    sender_name: Option<String>,
    sender_email: Option<String>,
    recipients: Option<String>,
    body_preview: Option<String>,
    delivery_time: Option<String>,
    submit_time: Option<String>,
}

impl MailBuilder {
    fn new(store_format: &'static str, crypt_method: CryptMethod, nid: u32) -> Self {
        Self {
            store_format,
            crypt_method,
            nid,
            subject: None,
            sender_name: None,
            sender_email: None,
            recipients: None,
            body_preview: None,
            delivery_time: None,
            submit_time: None,
        }
    }

    fn apply_property(&mut self, prop_id: u16, prop_type: u16, data: &[u8]) {
        match prop_id {
            0x0037 => {
                if let Some(s) = decode_mapi_string(prop_type, data, 4096) {
                    self.subject = Some(s);
                }
            }
            0x0C1A => {
                if let Some(s) = decode_mapi_string(prop_type, data, 1024) {
                    self.sender_name = Some(s);
                }
            }
            0x0042 => {
                if self.sender_name.is_none()
                    && let Some(s) = decode_mapi_string(prop_type, data, 1024)
                {
                    self.sender_name = Some(s);
                }
            }
            0x0C1F => {
                if let Some(s) = decode_mapi_string(prop_type, data, 1024) {
                    self.sender_email = Some(s);
                }
            }
            0x0065 => {
                if self.sender_email.is_none()
                    && let Some(s) = decode_mapi_string(prop_type, data, 1024)
                {
                    self.sender_email = Some(s);
                }
            }
            0x0E04 => {
                if let Some(s) = decode_mapi_string(prop_type, data, 4096) {
                    self.recipients = Some(s);
                }
            }
            0x0E06 => {
                if prop_type == 0x0040 && data.len() >= 8 {
                    let ft = u64::from_le_bytes(data[..8].try_into().unwrap());
                    self.delivery_time = filetime_to_rfc3339(ft);
                }
            }
            0x0039 => {
                if prop_type == 0x0040 && data.len() >= 8 {
                    let ft = u64::from_le_bytes(data[..8].try_into().unwrap());
                    self.submit_time = filetime_to_rfc3339(ft);
                }
            }
            0x1000 => {
                if let Some(s) = decode_mapi_string(prop_type, data, MAX_BODY_PREVIEW_BYTES) {
                    self.body_preview = Some(s);
                }
            }
            _ => {}
        }
    }

    fn finish(self) -> Option<PstMailMessage> {
        let has_content = self.subject.is_some()
            || self.sender_name.is_some()
            || self.sender_email.is_some()
            || self.recipients.is_some()
            || self.body_preview.is_some();
        if !has_content {
            return None;
        }
        Some(PstMailMessage {
            store_format: self.store_format,
            crypt_method: self.crypt_method,
            nid: self.nid,
            subject: self.subject,
            sender_name: self.sender_name,
            sender_email: self.sender_email,
            recipients: self.recipients,
            body_preview: self.body_preview,
            timestamp: self.delivery_time.or(self.submit_time),
        })
    }
}

fn decode_mapi_string(prop_type: u16, data: &[u8], max_utf8_bytes: usize) -> Option<String> {
    let raw = match prop_type {
        0x001F => {
            // PtypString (UTF-16LE)
            let code_units: Vec<u16> = data
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let trimmed = match code_units.iter().position(|&u| u == 0) {
                Some(pos) => &code_units[..pos],
                None => &code_units[..],
            };
            String::from_utf16_lossy(trimmed)
        }
        0x001E => {
            // PtypString8 (ANSI / UTF-8)
            let trimmed = match data.iter().position(|&b| b == 0) {
                Some(pos) => &data[..pos],
                None => data,
            };
            String::from_utf8_lossy(trimmed).into_owned()
        }
        _ => return None,
    };
    let bounded = truncate_utf8_bytes(&raw, max_utf8_bytes);
    if bounded.is_empty() {
        None
    } else {
        Some(bounded)
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, PluginError> {
    let slice = buf
        .get(offset..offset + 2)
        .ok_or(PluginError::Malformed)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, PluginError> {
    let slice = buf
        .get(offset..offset + 4)
        .ok_or(PluginError::Malformed)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, PluginError> {
    let slice = buf
        .get(offset..offset + 8)
        .ok_or(PluginError::Malformed)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ms_pst_tables_bijection_inverse_and_involution() {
        for i in 0..256usize {
            let r = MPBB_R[i] as usize;
            assert_eq!(MPBB_I[r] as usize, i, "MPBB_I must invert MPBB_R at {i}");
            let s = MPBB_S[i] as usize;
            assert_eq!(MPBB_S[s] as usize, i, "MPBB_S must be an involution at {i}");
        }
    }

    #[test]
    fn permutable_and_cyclic_roundtrip() {
        let original = b"Confidential Outlook MAPI message body 0123456789!";
        let mut perm = original.to_vec();
        crypt_permute_encode(&mut perm);
        assert_ne!(perm.as_slice(), original);
        crypt_permute_decode(&mut perm);
        assert_eq!(perm.as_slice(), original);

        let mut cyc = original.to_vec();
        let bid = 0x0004_1234u32;
        crypt_cyclic(&mut cyc, bid);
        assert_ne!(cyc.as_slice(), original);
        crypt_cyclic(&mut cyc, bid);
        assert_eq!(cyc.as_slice(), original);
    }
}
