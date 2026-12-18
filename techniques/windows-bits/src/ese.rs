//! Pure-Rust bounded Extensible Storage Engine (ESE / JET Blue) reader for Windows 10/11
//! `qmgr.db` databases.
//!
//! Validates the ESE file signature (`0x89ABCDEF` at offset 4), reads `MSysObjects` (FDP 2) to
//! discover the `Jobs` and `Files` tables and their Long Value trees, reassembles separated
//! LongBinary columns, and yields raw `(Id, Blob)` rows for BITS decoding.

use std::{
    collections::{BTreeMap, HashMap},
    sync::atomic::{AtomicBool, Ordering},
};

use crate::model::{ParseConfig, PluginError};

pub const ESE_SIGNATURE: u32 = 0x89AB_CDEF;
const MSYSOBJECTS_FDP_ID: u32 = 2;

const PAGE_FLAG_LEAF: u32 = 0x0002;
const PAGE_FLAG_EMPTY: u32 = 0x0008;
const PAGE_FLAG_SPACE_TREE: u32 = 0x0020;
const PAGE_FLAG_INDEX: u32 = 0x0040;
const PAGE_FLAG_LONG_VALUE: u32 = 0x0080;
const PAGE_FLAG_NEW_RECORD_FORMAT: u32 = 0x2000;
const PAGE_FLAG_SCRUBBED: u32 = 0x4000;

const TAG_FLAG_DELETED: u8 = 0x02;
const TAG_FLAG_COMMON_KEY: u8 = 0x04;

const TAGGED_FLAG_SEPARATED: u8 = 0x04;
const TAGGED_FLAG_NULL: u8 = 0x20;

const CATALOG_TYPE_TABLE: u16 = 1;
const CATALOG_TYPE_COLUMN: u16 = 2;
const CATALOG_TYPE_LONG_VALUE: u16 = 4;

/// Maximum aggregate bytes cached for reassembling separated Long Values from a single file.
const MAX_TOTAL_LV_BYTES: usize = (isize::MAX - 1) as usize;
/// Maximum number of chunks allowed per separated Long Value ID.
const MAX_CHUNKS_PER_LV: usize = 4_096;

#[derive(Debug, Clone)]
pub struct EseHeader {
    pub format_version: u32,
    pub format_revision: u32,
    pub page_size: usize,
    pub db_state: u32,
    pub data_page_count: usize,
}

#[derive(Debug, Clone)]
pub struct EseBitsRow {
    pub id: Option<[u8; 16]>,
    pub blob: Vec<u8>,
    pub page_number: u32,
    pub byte_offset: u64,
    pub byte_length: u64,
}

#[derive(Debug, Clone)]
pub struct EseBitsTables {
    pub header: EseHeader,
    pub jobs: Vec<EseBitsRow>,
    pub files: Vec<EseBitsRow>,
    pub warnings: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
struct ColumnDef {
    id: u32,
    col_type: u32,
    space_usage: u32,
    record_offset: u16,
    name: String,
}

#[derive(Debug, Default)]
struct Catalog {
    tables: HashMap<String, u32>,
    columns: HashMap<u32, Vec<ColumnDef>>,
    long_value_trees: HashMap<u32, u32>,
}

/// Returns true if `bytes` begins with a valid ESE database signature (`0x89ABCDEF` at offset 4).
pub fn is_ese_database(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) == ESE_SIGNATURE
}

/// Parses an ESE `qmgr.db` byte slice and extracts `Jobs` and `Files` rows.
pub fn parse_qmgr_ese(
    bytes: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<EseBitsTables, PluginError> {
    let header = parse_ese_header(bytes)?;
    let catalog = parse_catalog(bytes, &header, cancelled)?;

    let mut warnings = Vec::new();
    let jobs_table_id = catalog.tables.get("jobs").copied();
    let files_table_id = catalog.tables.get("files").copied();

    if jobs_table_id.is_none() && files_table_id.is_none() {
        return Err(PluginError::Malformed(
            "ESE database does not contain BITS Jobs or Files tables".into(),
        ));
    }

    let jobs = if let Some(table_id) = jobs_table_id {
        let cols = catalog.columns.get(&table_id).cloned().unwrap_or_default();
        let lv_tree = catalog.long_value_trees.get(&table_id).copied();
        let lv_map = match lv_tree {
            Some(lv_id) => collect_long_values(bytes, &header, lv_id, config, cancelled)?,
            None => HashMap::new(),
        };
        extract_table_rows(
            bytes,
            &header,
            table_id,
            &cols,
            &lv_map,
            config,
            cancelled,
            &mut warnings,
        )?
    } else {
        Vec::new()
    };

    let files = if let Some(table_id) = files_table_id {
        let cols = catalog.columns.get(&table_id).cloned().unwrap_or_default();
        let lv_tree = catalog.long_value_trees.get(&table_id).copied();
        let lv_map = match lv_tree {
            Some(lv_id) => collect_long_values(bytes, &header, lv_id, config, cancelled)?,
            None => HashMap::new(),
        };
        extract_table_rows(
            bytes,
            &header,
            table_id,
            &cols,
            &lv_map,
            config,
            cancelled,
            &mut warnings,
        )?
    } else {
        Vec::new()
    };

    Ok(EseBitsTables {
        header,
        jobs,
        files,
        warnings,
    })
}

fn parse_ese_header(bytes: &[u8]) -> Result<EseHeader, PluginError> {
    if bytes.len() < 512 {
        return Err(PluginError::Malformed(
            "ESE file is truncated before database header".into(),
        ));
    }
    let signature = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if signature != ESE_SIGNATURE {
        return Err(PluginError::Malformed(format!(
            "invalid ESE signature 0x{signature:08X} (expected 0x{ESE_SIGNATURE:08X})"
        )));
    }
    let format_version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let file_type = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    if file_type != 0 {
        return Err(PluginError::Malformed(format!(
            "unsupported ESE file type {file_type} (expected database type 0)"
        )));
    }
    let db_state = u32::from_le_bytes([bytes[0x34], bytes[0x35], bytes[0x36], bytes[0x37]]);
    let format_revision = u32::from_le_bytes([bytes[0xE8], bytes[0xE9], bytes[0xEA], bytes[0xEB]]);
    let raw_page_size = u32::from_le_bytes([bytes[0xEC], bytes[0xED], bytes[0xEE], bytes[0xEF]]);
    let page_size = match raw_page_size {
        0 if format_version < 0x620 => 4096usize,
        2048 | 4096 | 8192 | 16384 | 32768 => raw_page_size as usize,
        other => {
            return Err(PluginError::Malformed(format!(
                "unsupported ESE page size {other}"
            )));
        }
    };
    if bytes.len() < page_size * 2 {
        return Err(PluginError::Malformed(format!(
            "ESE file ({} bytes) is smaller than two {page_size}-byte header pages",
            bytes.len()
        )));
    }
    let data_page_count = (bytes.len() / page_size).saturating_sub(2);
    Ok(EseHeader {
        format_version,
        format_revision,
        page_size,
        db_state,
        data_page_count,
    })
}

struct PageMeta {
    fdp_obj_id: u32,
    available_page_tag: usize,
    page_flags: u32,
    header_size: usize,
}

fn read_page_meta(page: &[u8], page_size: usize) -> Option<PageMeta> {
    let header_size = if page_size > 8192 { 80 } else { 40 };
    if page.len() < header_size {
        return None;
    }
    let fdp_obj_id = u32::from_le_bytes([page[0x18], page[0x19], page[0x1A], page[0x1B]]);
    let available_page_tag = u16::from_le_bytes([page[0x22], page[0x23]]) as usize;
    let page_flags = u32::from_le_bytes([page[0x24], page[0x25], page[0x26], page[0x27]]);
    if header_size.checked_add(available_page_tag.checked_mul(4)?)? > page_size {
        return None;
    }
    Some(PageMeta {
        fdp_obj_id,
        available_page_tag,
        page_flags,
        header_size,
    })
}

fn read_tag<'a>(
    page: &'a [u8],
    meta: &PageMeta,
    page_size: usize,
    tag_index: usize,
) -> Option<(&'a [u8], u8, usize)> {
    if tag_index >= meta.available_page_tag {
        return None;
    }
    let tag_offset = page_size.checked_sub((tag_index + 1).checked_mul(4)?)?;
    let size_raw = u16::from_le_bytes([page[tag_offset], page[tag_offset + 1]]);
    let off_raw = u16::from_le_bytes([page[tag_offset + 2], page[tag_offset + 3]]);

    let (size, offset, flags) = if page_size <= 8192 {
        let size = (size_raw & 0x1FFF) as usize;
        let offset = (off_raw & 0x1FFF) as usize;
        let flags = (((off_raw >> 13) | (size_raw >> 13)) & 0x07) as u8;
        (size, offset, flags)
    } else {
        let size = (size_raw & 0x7FFF) as usize;
        let offset = (off_raw & 0x7FFF) as usize;
        (size, offset, 0u8)
    };

    let data_end_limit = page_size - meta.available_page_tag * 4;
    let start = meta.header_size.checked_add(offset)?;
    let end = start.checked_add(size)?;
    if end > data_end_limit {
        return None;
    }
    Some((&page[start..end], flags, start))
}

struct LeafNode<'a> {
    full_key: Vec<u8>,
    value: &'a [u8],
    page_local_offset: usize,
}

fn iter_leaf_nodes<'a>(page: &'a [u8], meta: &PageMeta, page_size: usize) -> Vec<LeafNode<'a>> {
    if meta.available_page_tag <= 1 {
        return Vec::new();
    }
    let common_prefix: &[u8] = read_tag(page, meta, page_size, 0)
        .map(|(slice, _, _)| slice)
        .unwrap_or(&[]);

    let mut nodes = Vec::new();
    for tag_idx in 1..meta.available_page_tag {
        let Some((raw, tag_flags, local_off)) = read_tag(page, meta, page_size, tag_idx) else {
            continue;
        };
        if raw.len() < 2 {
            continue;
        }
        let first_word = u16::from_le_bytes([raw[0], raw[1]]);
        let (flags, first_len) = if page_size > 8192 {
            (((first_word >> 13) & 0x07) as u8, (first_word & 0x1FFF) as usize)
        } else {
            (tag_flags, first_word as usize)
        };
        if (flags & TAG_FLAG_DELETED) != 0 {
            continue;
        }
        if (flags & TAG_FLAG_COMMON_KEY) != 0 {
            if raw.len() < 4 {
                continue;
            }
            let common_len = first_len;
            let local_len = u16::from_le_bytes([raw[2], raw[3]]) as usize;
            let val_start = match 4usize.checked_add(local_len) {
                Some(v) if v <= raw.len() => v,
                _ => continue,
            };
            if common_len > common_prefix.len() {
                continue;
            }
            let mut full_key = Vec::with_capacity(common_len + local_len);
            full_key.extend_from_slice(&common_prefix[..common_len]);
            full_key.extend_from_slice(&raw[4..val_start]);
            nodes.push(LeafNode {
                full_key,
                value: &raw[val_start..],
                page_local_offset: local_off + val_start,
            });
        } else {
            let local_len = first_len;
            let val_start = match 2usize.checked_add(local_len) {
                Some(v) if v <= raw.len() => v,
                _ => continue,
            };
            nodes.push(LeafNode {
                full_key: raw[2..val_start].to_vec(),
                value: &raw[val_start..],
                page_local_offset: local_off + val_start,
            });
        }
    }
    nodes
}

fn page_slice<'a>(bytes: &'a [u8], page_size: usize, page_number: usize) -> Option<(&'a [u8], u64)> {
    // Page 0 = primary header, page 1 = shadow header, data page N (1-based) is at (N + 1) * page_size.
    let file_offset = page_number.checked_add(1)?.checked_mul(page_size)?;
    let end = file_offset.checked_add(page_size)?;
    let slice = bytes.get(file_offset..end)?;
    Some((slice, file_offset as u64))
}

fn is_usable_table_leaf(meta: &PageMeta) -> bool {
    (meta.page_flags & PAGE_FLAG_LEAF) != 0
        && (meta.page_flags
            & (PAGE_FLAG_EMPTY
                | PAGE_FLAG_SPACE_TREE
                | PAGE_FLAG_INDEX
                | PAGE_FLAG_LONG_VALUE
                | PAGE_FLAG_SCRUBBED))
            == 0
}

fn is_usable_lv_leaf(meta: &PageMeta) -> bool {
    (meta.page_flags & PAGE_FLAG_LEAF) != 0
        && (meta.page_flags & PAGE_FLAG_LONG_VALUE) != 0
        && (meta.page_flags
            & (PAGE_FLAG_EMPTY | PAGE_FLAG_SPACE_TREE | PAGE_FLAG_INDEX | PAGE_FLAG_SCRUBBED))
            == 0
}

fn parse_catalog(
    bytes: &[u8],
    header: &EseHeader,
    cancelled: &AtomicBool,
) -> Result<Catalog, PluginError> {
    let mut catalog = Catalog::default();
    for page_num in 1..=header.data_page_count {
        if page_num % 256 == 0 && cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let Some((page, _)) = page_slice(bytes, header.page_size, page_num) else {
            continue;
        };
        let Some(meta) = read_page_meta(page, header.page_size) else {
            continue;
        };
        if meta.fdp_obj_id != MSYSOBJECTS_FDP_ID || !is_usable_table_leaf(&meta) {
            continue;
        }
        for node in iter_leaf_nodes(page, &meta, header.page_size) {
            if let Some(entry) = parse_msysobjects_record(node.value) {
                match entry.obj_type {
                    CATALOG_TYPE_TABLE => {
                        catalog
                            .tables
                            .insert(entry.name.to_ascii_lowercase(), entry.objid_table);
                    }
                    CATALOG_TYPE_COLUMN => {
                        catalog
                            .columns
                            .entry(entry.objid_table)
                            .or_default()
                            .push(ColumnDef {
                                id: entry.id,
                                col_type: entry.coltyp_or_pgno,
                                space_usage: entry.space_usage,
                                record_offset: entry.record_offset,
                                name: entry.name,
                            });
                    }
                    CATALOG_TYPE_LONG_VALUE => {
                        catalog
                            .long_value_trees
                            .insert(entry.objid_table, entry.id);
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(catalog)
}

struct CatalogEntry {
    objid_table: u32,
    obj_type: u16,
    id: u32,
    coltyp_or_pgno: u32,
    space_usage: u32,
    record_offset: u16,
    name: String,
}

fn parse_msysobjects_record(record: &[u8]) -> Option<CatalogEntry> {
    if record.len() < 22 {
        return None;
    }
    let last_fixed = record[0];
    let last_var = record[1];
    let var_offset = u16::from_le_bytes([record[2], record[3]]) as usize;
    if last_fixed < 5 || var_offset > record.len() || var_offset < 22 {
        return None;
    }
    // Standard MSysObjects fixed layout:
    // Col 1 (ObjidTable, 4B) @ 4..8
    // Col 2 (Type, 2B)       @ 8..10
    // Col 3 (Id, 4B)         @ 10..14
    // Col 4 (ColtypOrPgnoFDP, 4B) @ 14..18
    // Col 5 (SpaceUsage, 4B) @ 18..22
    // Col 9 (RecordOffset, 2B) @ 31..33 (when last_fixed >= 9)
    let objid_table = u32::from_le_bytes(record[4..8].try_into().ok()?);
    let obj_type = u16::from_le_bytes(record[8..10].try_into().ok()?);
    let id = u32::from_le_bytes(record[10..14].try_into().ok()?);
    let coltyp_or_pgno = u32::from_le_bytes(record[14..18].try_into().ok()?);
    let space_usage = u32::from_le_bytes(record[18..22].try_into().ok()?);
    let record_offset = if last_fixed >= 9 && var_offset >= 33 {
        u16::from_le_bytes(record[31..33].try_into().ok()?)
    } else {
        0
    };

    // Col 128 (`Name`) is variable column index 0.
    let name_bytes = extract_variable_column(record, last_var, var_offset, 128)?;
    let name = String::from_utf8_lossy(name_bytes)
        .trim_end_matches('\0')
        .to_owned();
    if name.is_empty() {
        return None;
    }

    Some(CatalogEntry {
        objid_table,
        obj_type,
        id,
        coltyp_or_pgno,
        space_usage,
        record_offset,
        name,
    })
}

fn collect_long_values(
    bytes: &[u8],
    header: &EseHeader,
    lv_fdp_id: u32,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<HashMap<u64, Vec<u8>>, PluginError> {
    let mut chunks_by_lid: HashMap<u64, BTreeMap<u32, Vec<u8>>> = HashMap::new();
    let mut declared_sizes: HashMap<u64, usize> = HashMap::new();
    let mut total_bytes = 0usize;

    for page_num in 1..=header.data_page_count {
        if page_num % 256 == 0 && cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let Some((page, _)) = page_slice(bytes, header.page_size, page_num) else {
            continue;
        };
        let Some(meta) = read_page_meta(page, header.page_size) else {
            continue;
        };
        if meta.fdp_obj_id != lv_fdp_id || !is_usable_lv_leaf(&meta) {
            continue;
        }
        for node in iter_leaf_nodes(page, &meta, header.page_size) {
            match node.full_key.len() {
                4 => {
                    // 32-bit LID header: value = (ref_count: u32 LE, total_size: u32 LE)
                    let lid = u64::from(u32::from_be_bytes(
                        node.full_key[0..4].try_into().unwrap(),
                    ));
                    if node.value.len() >= 8 {
                        let size =
                            u32::from_le_bytes(node.value[4..8].try_into().unwrap()) as usize;
                        declared_sizes.insert(lid, size.min(config.max_blob_bytes));
                    }
                }
                8 => {
                    // Either 32-bit LID chunk (4B lid BE + 4B offset BE) OR 64-bit LID header.
                    // In ESE 32-bit LIDs are standard for qmgr.db (and 64-bit LV headers have
                    // 8-byte value while chunks carry payload). Treat as 32-bit LID chunk when
                    // chunk_offset looks bounded (< max_blob_bytes).
                    let lid32 = u64::from(u32::from_be_bytes(
                        node.full_key[0..4].try_into().unwrap(),
                    ));
                    let offset32 = u32::from_be_bytes(node.full_key[4..8].try_into().unwrap());
                    if (offset32 as usize) <= config.max_blob_bytes {
                        let next_total = total_bytes.saturating_add(node.value.len());
                        if next_total > MAX_TOTAL_LV_BYTES {
                            continue;
                        }
                        let map = chunks_by_lid.entry(lid32).or_default();
                        if map.len() < MAX_CHUNKS_PER_LV {
                            total_bytes = next_total;
                            map.insert(offset32, node.value.to_vec());
                        }
                    } else if node.value.len() >= 8 {
                        let lid64 = u64::from_be_bytes(node.full_key[0..8].try_into().unwrap());
                        let size =
                            u32::from_le_bytes(node.value[4..8].try_into().unwrap()) as usize;
                        declared_sizes.insert(lid64, size.min(config.max_blob_bytes));
                    }
                }
                12 => {
                    // 64-bit LID chunk (8B lid BE + 4B offset BE)
                    let lid64 = u64::from_be_bytes(node.full_key[0..8].try_into().unwrap());
                    let offset = u32::from_be_bytes(node.full_key[8..12].try_into().unwrap());
                    if (offset as usize) <= config.max_blob_bytes {
                        let next_total = total_bytes.saturating_add(node.value.len());
                        if next_total > MAX_TOTAL_LV_BYTES {
                            continue;
                        }
                        let map = chunks_by_lid.entry(lid64).or_default();
                        if map.len() < MAX_CHUNKS_PER_LV {
                            total_bytes = next_total;
                            map.insert(offset, node.value.to_vec());
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let mut reassembled = HashMap::with_capacity(chunks_by_lid.len());
    for (lid, chunks) in chunks_by_lid {
        let mut combined = Vec::new();
        for (_offset, chunk) in chunks {
            let remaining = config.max_blob_bytes.saturating_sub(combined.len());
            if remaining == 0 {
                break;
            }
            let take = chunk.len().min(remaining);
            combined.extend_from_slice(&chunk[..take]);
        }
        if let Some(&declared) = declared_sizes.get(&lid)
            && declared < combined.len()
        {
            combined.truncate(declared);
        }
        reassembled.insert(lid, combined);
    }
    Ok(reassembled)
}

#[allow(clippy::too_many_arguments)]
fn extract_table_rows(
    bytes: &[u8],
    header: &EseHeader,
    table_id: u32,
    columns: &[ColumnDef],
    long_values: &HashMap<u64, Vec<u8>>,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    warnings: &mut Vec<(String, String)>,
) -> Result<Vec<EseBitsRow>, PluginError> {
    let id_col = columns.iter().find(|c| c.name.eq_ignore_ascii_case("id"));
    let blob_col = columns.iter().find(|c| c.name.eq_ignore_ascii_case("blob"));
    if blob_col.is_none() {
        warnings.push((
            "BITS_MISSING_BLOB_COLUMN".into(),
            format!("ESE table {table_id} has no Blob column"),
        ));
        return Ok(Vec::new());
    }
    let blob_col = blob_col.unwrap();

    // Precompute fixed column offsets in order of column ID (using RecordOffset if provided).
    let mut fixed_cols: Vec<&ColumnDef> = columns.iter().filter(|c| c.id <= 127).collect();
    fixed_cols.sort_by_key(|c| c.id);
    let mut fixed_offsets: HashMap<u32, (usize, usize)> = HashMap::new();
    let mut running_offset = 4usize;
    for col in fixed_cols {
        let size = fixed_column_size(col);
        let offset = if col.record_offset >= 4 {
            col.record_offset as usize
        } else {
            running_offset
        };
        fixed_offsets.insert(col.id, (offset, size));
        running_offset = offset.saturating_add(size);
    }

    let mut rows = Vec::new();
    for page_num in 1..=header.data_page_count {
        if page_num % 128 == 0 && cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let Some((page, page_file_offset)) = page_slice(bytes, header.page_size, page_num) else {
            continue;
        };
        let Some(meta) = read_page_meta(page, header.page_size) else {
            continue;
        };
        if meta.fdp_obj_id != table_id || !is_usable_table_leaf(&meta) {
            continue;
        }
        let new_record_format = (meta.page_flags & PAGE_FLAG_NEW_RECORD_FORMAT) != 0;
        for node in iter_leaf_nodes(page, &meta, header.page_size) {
            if rows.len() as u64 >= config.max_records {
                return Err(PluginError::RecordLimit(config.max_records));
            }
            let id = id_col.and_then(|col| {
                let raw = extract_column_bytes(
                    node.value,
                    col,
                    &fixed_offsets,
                    long_values,
                    new_record_format,
                    config.max_blob_bytes,
                )?;
                <[u8; 16]>::try_from(raw.as_slice()).ok()
            });
            let Some(blob) = extract_column_bytes(
                node.value,
                blob_col,
                &fixed_offsets,
                long_values,
                new_record_format,
                config.max_blob_bytes,
            ) else {
                continue;
            };
            if blob.is_empty() {
                continue;
            }
            rows.push(EseBitsRow {
                id,
                blob,
                page_number: page_num as u32,
                byte_offset: page_file_offset + node.page_local_offset as u64,
                byte_length: node.value.len() as u64,
            });
        }
    }
    Ok(rows)
}

fn fixed_column_size(col: &ColumnDef) -> usize {
    if col.space_usage > 0 && col.space_usage <= 255 {
        return col.space_usage as usize;
    }
    match col.col_type {
        1 | 2 => 1,
        3 | 17 => 2,
        4 | 6 | 14 => 4,
        5 | 7 | 8 | 15 => 8,
        16 => 16,
        _ => col.space_usage as usize,
    }
}

fn extract_column_bytes(
    record: &[u8],
    col: &ColumnDef,
    fixed_offsets: &HashMap<u32, (usize, usize)>,
    long_values: &HashMap<u64, Vec<u8>>,
    new_record_format: bool,
    max_blob_bytes: usize,
) -> Option<Vec<u8>> {
    if record.len() < 4 {
        return None;
    }
    let last_fixed = record[0];
    let last_var = record[1];
    let var_offset = u16::from_le_bytes([record[2], record[3]]) as usize;
    if var_offset > record.len() {
        return None;
    }

    if col.id <= 127 {
        if col.id > u32::from(last_fixed) {
            return None;
        }
        let &(offset, size) = fixed_offsets.get(&col.id)?;
        let bitmap_bytes = usize::from(last_fixed).div_ceil(8);
        let bitmap_start = var_offset.checked_sub(bitmap_bytes)?;
        if offset.checked_add(size)? > bitmap_start {
            return None;
        }
        let bit_idx = (col.id - 1) as usize;
        let null_byte = record[bitmap_start + (bit_idx / 8)];
        if (null_byte & (1u8 << (bit_idx % 8))) != 0 {
            return None;
        }
        return Some(record[offset..offset + size].to_vec());
    }

    if col.id <= 255 {
        let slice = extract_variable_column(record, last_var, var_offset, col.id)?;
        return Some(slice[..slice.len().min(max_blob_bytes)].to_vec());
    }

    let tagged_start = tagged_section_start(record, last_var, var_offset)?;
    if tagged_start >= record.len() {
        return None;
    }
    let tagged_slice = &record[tagged_start..];
    extract_tagged_column(
        tagged_slice,
        col.id as u16,
        new_record_format,
        long_values,
        max_blob_bytes,
    )
}

fn extract_variable_column(
    record: &[u8],
    last_var: u8,
    var_offset: usize,
    col_id: u32,
) -> Option<&[u8]> {
    if last_var < 128 || col_id < 128 || col_id > u32::from(last_var) {
        return None;
    }
    let num_var = usize::from(last_var - 127);
    let idx = (col_id - 128) as usize;
    let table_bytes = num_var.checked_mul(2)?;
    let data_start = var_offset.checked_add(table_bytes)?;
    if data_start > record.len() {
        return None;
    }

    let mut prev_end = 0usize;
    for i in 0..=idx {
        let pos = var_offset + i * 2;
        let entry = u16::from_le_bytes([record[pos], record[pos + 1]]);
        let is_null = (entry & 0x8000) != 0;
        let end = (entry & 0x7FFF) as usize;
        if i == idx {
            if is_null || end < prev_end {
                return None;
            }
            let s = data_start.checked_add(prev_end)?;
            let e = data_start.checked_add(end)?;
            return record.get(s..e);
        }
        if !is_null && end >= prev_end {
            prev_end = end;
        }
    }
    None
}

fn tagged_section_start(record: &[u8], last_var: u8, var_offset: usize) -> Option<usize> {
    if last_var < 128 {
        return Some(var_offset);
    }
    let num_var = usize::from(last_var - 127);
    let table_bytes = num_var.checked_mul(2)?;
    let data_start = var_offset.checked_add(table_bytes)?;
    if data_start > record.len() {
        return None;
    }
    let mut max_end = 0usize;
    for i in 0..num_var {
        let pos = var_offset + i * 2;
        let entry = u16::from_le_bytes([record[pos], record[pos + 1]]);
        let is_null = (entry & 0x8000) != 0;
        let end = (entry & 0x7FFF) as usize;
        if !is_null && end > max_end {
            max_end = end;
        }
    }
    let start = data_start.checked_add(max_end)?;
    (start <= record.len()).then_some(start)
}

fn extract_tagged_column(
    tagged: &[u8],
    target_col_id: u16,
    new_record_format: bool,
    long_values: &HashMap<u64, Vec<u8>>,
    max_blob_bytes: usize,
) -> Option<Vec<u8>> {
    if new_record_format {
        if tagged.len() < 4 {
            return None;
        }
        let first_off_flags = u16::from_le_bytes([tagged[2], tagged[3]]);
        let header_bytes = (first_off_flags & 0x3FFF) as usize;
        if header_bytes < 4 || !header_bytes.is_multiple_of(4) || header_bytes > tagged.len() {
            return None;
        }
        let count = header_bytes / 4;
        for i in 0..count {
            let pos = i * 4;
            let col_id = u16::from_le_bytes([tagged[pos], tagged[pos + 1]]);
            let off_flags = u16::from_le_bytes([tagged[pos + 2], tagged[pos + 3]]);
            let data_start = (off_flags & 0x3FFF) as usize;
            let has_ext_flags = (off_flags & 0x4000) != 0;
            let data_end = if i + 1 < count {
                let next_off = u16::from_le_bytes([tagged[pos + 6], tagged[pos + 7]]);
                (next_off & 0x3FFF) as usize
            } else {
                tagged.len()
            };
            if col_id != target_col_id {
                continue;
            }
            if data_start > data_end || data_end > tagged.len() {
                return None;
            }
            let raw = &tagged[data_start..data_end];
            if has_ext_flags {
                let (&flags, payload) = raw.split_first()?;
                if (flags & TAGGED_FLAG_NULL) != 0 {
                    return None;
                }
                if (flags & TAGGED_FLAG_SEPARATED) != 0 {
                    return resolve_separated_lv(payload, long_values, max_blob_bytes);
                }
                return Some(payload[..payload.len().min(max_blob_bytes)].to_vec());
            }
            return Some(raw[..raw.len().min(max_blob_bytes)].to_vec());
        }
        None
    } else {
        // Legacy tagged format: sequential (col_id: u16, length: u16, flags: u8, payload).
        let mut pos = 0usize;
        while pos + 5 <= tagged.len() {
            let col_id = u16::from_le_bytes([tagged[pos], tagged[pos + 1]]);
            let length = u16::from_le_bytes([tagged[pos + 2], tagged[pos + 3]]) as usize;
            let flags = tagged[pos + 4];
            if length == 0 || pos + 4 + length > tagged.len() {
                break;
            }
            let payload = &tagged[pos + 5..pos + 4 + length];
            if col_id == target_col_id {
                if (flags & TAGGED_FLAG_NULL) != 0 {
                    return None;
                }
                if (flags & TAGGED_FLAG_SEPARATED) != 0 {
                    return resolve_separated_lv(payload, long_values, max_blob_bytes);
                }
                return Some(payload[..payload.len().min(max_blob_bytes)].to_vec());
            }
            pos += 4 + length;
        }
        None
    }
}

fn resolve_separated_lv(
    payload: &[u8],
    long_values: &HashMap<u64, Vec<u8>>,
    max_blob_bytes: usize,
) -> Option<Vec<u8>> {
    let lid = match payload.len() {
        4 => u64::from(u32::from_le_bytes(payload.try_into().ok()?)),
        8 => u64::from_le_bytes(payload.try_into().ok()?),
        _ => return None,
    };
    let data = long_values.get(&lid)?;
    Some(data[..data.len().min(max_blob_bytes)].to_vec())
}
