use std::{
    collections::{BTreeMap, HashMap},
    fs::File,
    io::{Read, Seek, SeekFrom},
    sync::atomic::AtomicBool,
};

use serde_json::{Map, Value, json};

use crate::{
    ArtifactSink,
    ie_index_dat::split_ie_url_prefix,
    model::{InputMessage, ParseConfig, ParseStats, PluginError},
    util::{
        add_safe_key_attributes, add_timestamp, cache_artifact, check_cancelled, filetime_to_utc,
        parse_http_metadata, provenance, source_basename, source_name, warning,
    },
};

const ESE_MAGIC: u32 = 0x89ab_cdef;
const PAGE_FLAG_LEAF: u32 = 0x0002;
const PAGE_FLAG_EMPTY: u32 = 0x0008;
const PAGE_FLAG_SPACE_TREE: u32 = 0x0020;
const PAGE_FLAG_INDEX: u32 = 0x0040;
const PAGE_FLAG_LONG_VALUE: u32 = 0x0080;
const PAGE_FLAG_NEW_RECORD_FORMAT: u32 = 0x2000;
const MAX_ESE_PAGES: u64 = 1_048_576;
const MAX_LONG_VALUE_BYTES: usize = 256 * 1024;

pub fn looks_like_ese_webcache(input: &InputMessage) -> bool {
    let base = source_basename(input);
    if base.eq_ignore_ascii_case("WebCacheV01.dat")
        || base.eq_ignore_ascii_case("WebCacheV24.dat")
    {
        return true;
    }
    let source = source_name(input).replace('\\', "/").to_ascii_lowercase();
    source.ends_with("/webcachev01.dat") || source.ends_with("/webcachev24.dat")
}

#[derive(Debug, Clone)]
struct ColumnDef {
    id: u32,
    name: String,
    size: usize,
}

#[derive(Debug, Clone)]
struct ContainerMeta {
    name: String,
    directory: String,
}

#[derive(Debug, Clone)]
struct TableLayout {
    fixed_offsets: HashMap<String, (usize, usize)>,
    var_ids: HashMap<String, u32>,
    tagged_ids: HashMap<String, u32>,
}

impl TableLayout {
    fn from_columns(columns: &[ColumnDef]) -> Self {
        let mut sorted = columns.to_vec();
        sorted.sort_by_key(|col| col.id);
        let mut fixed_offsets = HashMap::new();
        let mut var_ids = HashMap::new();
        let mut tagged_ids = HashMap::new();
        let mut offset = 0_usize;
        for col in sorted {
            let key = col.name.to_ascii_lowercase();
            if col.id <= 127 {
                fixed_offsets.insert(key, (offset, col.size));
                offset = offset.saturating_add(col.size);
            } else if col.id <= 255 {
                var_ids.insert(key, col.id);
            } else {
                tagged_ids.insert(key, col.id);
            }
        }
        Self {
            fixed_offsets,
            var_ids,
            tagged_ids,
        }
    }

    fn fixed_u64(&self, fixed: &[u8], name: &str) -> Option<u64> {
        let &(off, size) = self.fixed_offsets.get(name)?;
        if off.checked_add(size)? > fixed.len() {
            return None;
        }
        match size {
            8 => Some(u64::from_le_bytes(fixed[off..off + 8].try_into().ok()?)),
            4 => Some(u64::from(u32::from_le_bytes(
                fixed[off..off + 4].try_into().ok()?,
            ))),
            2 => Some(u64::from(u16::from_le_bytes(
                fixed[off..off + 2].try_into().ok()?,
            ))),
            1 => Some(u64::from(fixed[off])),
            _ => None,
        }
    }
}

pub fn parse_ese_webcache(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let file_len = input.staged_path.metadata()?.len();
    if file_len > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: file_len,
            limit: config.max_input_bytes,
        });
    }
    if file_len < 4096 {
        return Err(PluginError::CorruptInput(
            "WebCacheV01.dat is smaller than an ESE database header".into(),
        ));
    }

    let mut file = File::open(&input.staged_path)?;
    let mut header = [0_u8; 512];
    file.read_exact(&mut header)?;
    let magic = u32::from_le_bytes(header[4..8].try_into().unwrap());
    if magic != ESE_MAGIC {
        return Err(PluginError::CorruptInput(format!(
            "WebCacheV01.dat lacked JET Blue ESE magic 0x89abcdef (got {magic:#010x})"
        )));
    }
    let raw_page_size = u32::from_le_bytes(header[236..240].try_into().unwrap());
    let page_size = if raw_page_size == 0 {
        4096_usize
    } else {
        raw_page_size as usize
    };
    if !(2048..=32768).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(PluginError::CorruptInput(format!(
            "WebCacheV01.dat declared unsupported ESE page size {page_size}"
        )));
    }
    let total_pages = (file_len / page_size as u64).saturating_sub(2);
    if total_pages == 0 {
        return Err(PluginError::CorruptInput(
            "WebCacheV01.dat contains no ESE data pages".into(),
        ));
    }
    let bounded_pages = total_pages.min(MAX_ESE_PAGES);
    let is_large = page_size > 8192;
    let hdr_size = if is_large { 80_usize } else { 40_usize };

    let mut page_buf = vec![0_u8; page_size];
    let mut tables: HashMap<u32, String> = HashMap::new();
    let mut cols_by_table: HashMap<u32, Vec<ColumnDef>> = HashMap::new();
    let mut lv_objid_by_table: HashMap<u32, u32> = HashMap::new();

    // Pass 1: Read MSysObjects (objid == 2) leaf data pages and collect page index by objid.
    let mut data_pages_by_objid: HashMap<u32, Vec<u64>> = HashMap::new();
    let mut lv_pages_by_objid: HashMap<u32, Vec<u64>> = HashMap::new();

    for pgno in 1..=bounded_pages {
        check_cancelled(cancelled)?;
        let file_off = (pgno + 1).saturating_mul(page_size as u64);
        if file_off.saturating_add(page_size as u64) > file_len {
            break;
        }
        file.seek(SeekFrom::Start(file_off))?;
        file.read_exact(&mut page_buf)?;
        let objid = u32::from_le_bytes(page_buf[24..28].try_into().unwrap());
        let flags = u32::from_le_bytes(page_buf[36..40].try_into().unwrap());
        if (flags & PAGE_FLAG_LEAF) == 0 || (flags & (PAGE_FLAG_EMPTY | PAGE_FLAG_SPACE_TREE | PAGE_FLAG_INDEX)) != 0 {
            continue;
        }
        if (flags & PAGE_FLAG_LONG_VALUE) != 0 {
            lv_pages_by_objid.entry(objid).or_default().push(pgno);
            continue;
        }
        if objid == 2 {
            parse_msysobjects_page(
                &page_buf,
                page_size,
                hdr_size,
                is_large,
                flags,
                &mut tables,
                &mut cols_by_table,
                &mut lv_objid_by_table,
            );
        } else if objid > 2 {
            data_pages_by_objid.entry(objid).or_default().push(pgno);
        }
    }

    let mut stats = ParseStats::default();
    if tables.is_empty() {
        sink.warning(warning(
            "EMPTY_ESE_CATALOG",
            "WebCacheV01.dat had a valid ESE header but MSysObjects yielded no table catalog entries",
        ))?;
        stats.warnings += 1;
        return Ok(stats);
    }

    // Pass 2: Parse Containers metadata table (ContainerId -> Name, Directory).
    let mut containers: HashMap<u64, ContainerMeta> = HashMap::new();
    if let Some((&containers_objid, _)) = tables
        .iter()
        .find(|(_, name)| name.eq_ignore_ascii_case("Containers"))
        && let Some(cols) = cols_by_table.get(&containers_objid)
        && let Some(pages) = data_pages_by_objid.get(&containers_objid)
    {
        let layout = TableLayout::from_columns(cols);
        for &pgno in pages {
            check_cancelled(cancelled)?;
            read_page(&mut file, pgno, page_size, &mut page_buf)?;
            let flags = u32::from_le_bytes(page_buf[36..40].try_into().unwrap());
            let new_fmt = (flags & PAGE_FLAG_NEW_RECORD_FORMAT) != 0;
            for rec in iter_leaf_records(&page_buf, page_size, hdr_size, is_large) {
                let Some(parsed) = parse_record(rec, new_fmt) else {
                    continue;
                };
                let Some(cid) = layout.fixed_u64(parsed.fixed, "containerid") else {
                    continue;
                };
                let name = extract_column_text(&layout, &parsed, "name", None).unwrap_or_default();
                let directory =
                    extract_column_text(&layout, &parsed, "directory", None).unwrap_or_default();
                containers.insert(cid, ContainerMeta { name, directory });
            }
        }
    }

    // Pass 3: Parse every Container_<N> table in deterministic order.
    let mut container_tables: Vec<(u32, String)> = tables
        .iter()
        .filter(|(_, name)| name.starts_with("Container_"))
        .map(|(&id, name)| (id, name.clone()))
        .collect();
    container_tables.sort_by(|a, b| a.1.cmp(&b.1));

    for (table_objid, table_name) in container_tables {
        check_cancelled(cancelled)?;
        let Some(cols) = cols_by_table.get(&table_objid) else {
            continue;
        };
        let Some(pages) = data_pages_by_objid.get(&table_objid) else {
            continue;
        };
        let layout = TableLayout::from_columns(cols);
        let lv_map = lv_objid_by_table
            .get(&table_objid)
            .and_then(|lv_id| lv_pages_by_objid.get(lv_id))
            .map(|lv_pages| {
                load_long_values(&mut file, lv_pages, page_size, hdr_size, is_large, cancelled)
            })
            .transpose()?
            .unwrap_or_default();

        let table_container_id = table_name
            .strip_prefix("Container_")
            .and_then(|s| s.parse::<u64>().ok());

        for &pgno in pages {
            check_cancelled(cancelled)?;
            let page_offset = (pgno + 1).saturating_mul(page_size as u64);
            read_page(&mut file, pgno, page_size, &mut page_buf)?;
            let flags = u32::from_le_bytes(page_buf[36..40].try_into().unwrap());
            let new_fmt = (flags & PAGE_FLAG_NEW_RECORD_FORMAT) != 0;

            for rec in iter_leaf_records(&page_buf, page_size, hdr_size, is_large) {
                check_cancelled(cancelled)?;
                if stats.artifacts >= config.max_artifacts {
                    return Err(PluginError::ArtifactLimit(config.max_artifacts));
                }
                let Some(parsed) = parse_record(rec, new_fmt) else {
                    continue;
                };
                let Some(raw_url) = extract_column_text(&layout, &parsed, "url", Some(&lv_map))
                else {
                    continue;
                };
                let raw_url = raw_url.trim().to_owned();
                if raw_url.is_empty() {
                    continue;
                }

                let entry_id = layout.fixed_u64(parsed.fixed, "entryid");
                let container_id = layout
                    .fixed_u64(parsed.fixed, "containerid")
                    .or(table_container_id);
                let file_size = layout.fixed_u64(parsed.fixed, "filesize");
                let access_count = layout.fixed_u64(parsed.fixed, "accesscount");
                let sync_count = layout.fixed_u64(parsed.fixed, "synccount");
                let entry_type = layout.fixed_u64(parsed.fixed, "type");
                let entry_flags = layout.fixed_u64(parsed.fixed, "flags");

                let mut attributes = Map::new();
                attributes.insert("cache_format".into(), Value::String("ese_webcache".into()));
                attributes.insert("table_name".into(), Value::String(table_name.clone()));
                if let Some(cid) = container_id {
                    attributes.insert("container_id".into(), json!(cid));
                    if let Some(meta) = containers.get(&cid) {
                        if !meta.name.is_empty() {
                            attributes
                                .insert("container_name".into(), Value::String(meta.name.clone()));
                        }
                        if !meta.directory.is_empty() {
                            attributes.insert(
                                "container_directory".into(),
                                Value::String(meta.directory.clone()),
                            );
                        }
                    }
                }
                if let Some(entry_id) = entry_id {
                    attributes.insert("entry_id".into(), json!(entry_id));
                }
                attributes.insert("raw_url".into(), Value::String(raw_url.clone()));
                let (prefix, clean_url) = split_ie_url_prefix(&raw_url);
                if let Some(prefix) = prefix {
                    attributes.insert("entry_prefix".into(), Value::String(prefix));
                }
                if add_safe_key_attributes(&mut attributes, clean_url.as_bytes()).is_none() {
                    attributes.insert("url".into(), Value::String(clean_url.to_owned()));
                }

                if let Some(filename) =
                    extract_column_text(&layout, &parsed, "filename", Some(&lv_map))
                    && !filename.is_empty()
                {
                    attributes.insert("cached_filename".into(), Value::String(filename));
                }
                if let Some(ext) =
                    extract_column_text(&layout, &parsed, "fileextension", Some(&lv_map))
                    && !ext.is_empty()
                {
                    attributes.insert("file_extension".into(), Value::String(ext));
                }
                if let Some(redirect) =
                    extract_column_text(&layout, &parsed, "redirecturl", Some(&lv_map))
                    && !redirect.is_empty()
                {
                    attributes.insert("redirect_url".into(), Value::String(redirect));
                }
                if let Some(size) = file_size
                    && size > 0
                {
                    attributes.insert("content_length".into(), json!(size));
                }
                if let Some(count) = access_count {
                    attributes.insert("access_count".into(), json!(count));
                }
                if let Some(count) = sync_count
                    && count > 0
                {
                    attributes.insert("sync_count".into(), json!(count));
                }
                if let Some(t) = entry_type {
                    attributes.insert("entry_type".into(), json!(t));
                }
                if let Some(f) = entry_flags {
                    attributes.insert("entry_flags".into(), json!(f));
                }

                let accessed = add_ese_filetime(
                    &mut attributes,
                    "accessed_time",
                    layout.fixed_u64(parsed.fixed, "accessedtime"),
                    &format!("{table_name}.AccessedTime"),
                );
                let modified = add_ese_filetime(
                    &mut attributes,
                    "modified_time",
                    layout.fixed_u64(parsed.fixed, "modifiedtime"),
                    &format!("{table_name}.ModifiedTime"),
                );
                let created = add_ese_filetime(
                    &mut attributes,
                    "creation_time",
                    layout.fixed_u64(parsed.fixed, "creationtime"),
                    &format!("{table_name}.CreationTime"),
                );
                let _expiry = add_ese_filetime(
                    &mut attributes,
                    "expiry_time",
                    layout.fixed_u64(parsed.fixed, "expirytime"),
                    &format!("{table_name}.ExpiryTime"),
                );
                let _sync = add_ese_filetime(
                    &mut attributes,
                    "sync_time",
                    layout.fixed_u64(parsed.fixed, "synctime"),
                    &format!("{table_name}.SyncTime"),
                );
                if let Some(v) = &accessed {
                    attributes.insert("last_accessed".into(), Value::String(v.clone()));
                }
                if let Some(v) = &modified {
                    attributes.insert("last_modified".into(), Value::String(v.clone()));
                }

                let mut http_ts = None;
                if let Some(headers) =
                    extract_column_bytes(&layout, &parsed, "responseheaders", Some(&lv_map))
                    && !headers.is_empty()
                {
                    attributes.insert("raw_headers_bytes".into(), json!(headers.len()));
                    http_ts = parse_http_metadata(&headers, &mut attributes);
                }

                let timestamp = accessed.or(modified).or(created).or(http_ts);
                let prov = provenance(
                    input,
                    "ese_webcache",
                    Some(page_offset),
                    Some(rec.len() as u64),
                    Some(&table_name),
                    entry_id.map(|id| json!(id)),
                    None,
                    vec![
                        "EntryId".into(),
                        "ContainerId".into(),
                        "Url".into(),
                        "AccessedTime".into(),
                        "ModifiedTime".into(),
                        "CreationTime".into(),
                    ],
                );
                sink.artifact(cache_artifact(
                    input,
                    "ie",
                    "Internet Explorer",
                    timestamp,
                    attributes,
                    prov,
                ))?;
                stats.record("ese_webcache");
                if stats.artifacts.is_multiple_of(config.progress_interval) {
                    sink.progress(stats.artifacts, None, "Parsing ESE WebCache entries")?;
                }
            }
        }
    }

    if stats.artifacts == 0 {
        sink.warning(warning(
            "NO_CACHE_ENTRIES",
            "WebCacheV01.dat contained no Container_* URL entries",
        ))?;
        stats.warnings += 1;
    }

    Ok(stats)
}

fn read_page(
    file: &mut File,
    pgno: u64,
    page_size: usize,
    buf: &mut [u8],
) -> Result<(), PluginError> {
    let off = (pgno + 1).saturating_mul(page_size as u64);
    file.seek(SeekFrom::Start(off))?;
    file.read_exact(buf)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_msysobjects_page(
    page: &[u8],
    page_size: usize,
    hdr_size: usize,
    is_large: bool,
    flags: u32,
    tables: &mut HashMap<u32, String>,
    cols_by_table: &mut HashMap<u32, Vec<ColumnDef>>,
    lv_objid_by_table: &mut HashMap<u32, u32>,
) {
    let new_fmt = (flags & PAGE_FLAG_NEW_RECORD_FORMAT) != 0;
    for rec in iter_leaf_records(page, page_size, hdr_size, is_large) {
        let Some(parsed) = parse_record(rec, new_fmt) else {
            continue;
        };
        if parsed.fixed.len() < 14 {
            continue;
        }
        let objid_table = u32::from_le_bytes(parsed.fixed[0..4].try_into().unwrap());
        let rec_type = u16::from_le_bytes(parsed.fixed[4..6].try_into().unwrap());
        let rec_id = u32::from_le_bytes(parsed.fixed[6..10].try_into().unwrap());
        let col_or_fdp = u32::from_le_bytes(parsed.fixed[10..14].try_into().unwrap());
        let space_usage = if parsed.fixed.len() >= 18 {
            u32::from_le_bytes(parsed.fixed[14..18].try_into().unwrap()) as usize
        } else {
            0
        };
        let name = parsed
            .var_cols
            .get(&128)
            .map(|raw| String::from_utf8_lossy(raw).trim_end_matches('\0').to_owned())
            .unwrap_or_default();

        match rec_type {
            1 => {
                if !name.is_empty() {
                    tables.insert(objid_table, name);
                }
            }
            2 => {
                if !name.is_empty() {
                    cols_by_table.entry(objid_table).or_default().push(ColumnDef {
                        id: rec_id,
                        name,
                        size: space_usage,
                    });
                }
            }
            4 => {
                // LongValue table entry: rec_id is the LV objid for objid_table.
                let _ = col_or_fdp;
                lv_objid_by_table.insert(objid_table, rec_id);
            }
            _ => {}
        }
    }
}

fn load_long_values(
    file: &mut File,
    lv_pages: &[u64],
    page_size: usize,
    hdr_size: usize,
    is_large: bool,
    cancelled: &AtomicBool,
) -> Result<HashMap<u32, Vec<u8>>, PluginError> {
    let mut chunks: HashMap<u32, BTreeMap<u32, Vec<u8>>> = HashMap::new();
    let mut page_buf = vec![0_u8; page_size];
    for &pgno in lv_pages {
        check_cancelled(cancelled)?;
        read_page(file, pgno, page_size, &mut page_buf)?;
        let prefix = extract_tag_slice(&page_buf, page_size, hdr_size, is_large, 0).unwrap_or(&[]);
        let itag_mic = u16::from_le_bytes(page_buf[34..36].try_into().unwrap()) as usize;
        for idx in 1..itag_mic {
            let Some((key, data)) =
                extract_leaf_key_and_data(&page_buf, page_size, hdr_size, is_large, idx, prefix)
            else {
                continue;
            };
            // Long value chunk keys are 8 bytes: 4-byte LID + 4-byte BE offset.
            // (4-byte keys are LV headers containing refcount+total size.)
            if key.len() == 8 {
                // In ESE JET Blue, LID in LV tree key is stored in little-endian or big-endian
                // depending on revision; store under both interpretations when they differ.
                let lid_le = u32::from_le_bytes(key[0..4].try_into().unwrap());
                let lid_be = u32::from_be_bytes(key[0..4].try_into().unwrap());
                let chunk_off = u32::from_be_bytes(key[4..8].try_into().unwrap());
                if data.len() <= MAX_LONG_VALUE_BYTES {
                    chunks
                        .entry(lid_le)
                        .or_default()
                        .entry(chunk_off)
                        .or_insert_with(|| data.to_vec());
                    if lid_be != lid_le {
                        chunks
                            .entry(lid_be)
                            .or_default()
                            .entry(chunk_off)
                            .or_insert_with(|| data.to_vec());
                    }
                }
            }
        }
    }
    let mut assembled = HashMap::new();
    for (lid, map) in chunks {
        let mut combined = Vec::new();
        for (_, chunk) in map {
            if combined.len().saturating_add(chunk.len()) > MAX_LONG_VALUE_BYTES {
                break;
            }
            combined.extend_from_slice(&chunk);
        }
        if !combined.is_empty() {
            assembled.insert(lid, combined);
        }
    }
    Ok(assembled)
}

fn iter_leaf_records<'a>(
    page: &'a [u8],
    page_size: usize,
    hdr_size: usize,
    is_large: bool,
) -> Vec<&'a [u8]> {
    let itag_mic = u16::from_le_bytes(page[34..36].try_into().unwrap()) as usize;
    let mut records = Vec::new();
    for idx in 1..itag_mic {
        if let Some(rec) = extract_leaf_record(page, page_size, hdr_size, is_large, idx) {
            records.push(rec);
        }
    }
    records
}

fn extract_tag_slice<'a>(
    page: &'a [u8],
    page_size: usize,
    hdr_size: usize,
    is_large: bool,
    idx: usize,
) -> Option<&'a [u8]> {
    let tag_off = page_size.checked_sub((idx + 1).checked_mul(4)?)?;
    if tag_off < hdr_size || tag_off + 4 > page.len() {
        return None;
    }
    let w0 = u16::from_le_bytes(page[tag_off..tag_off + 2].try_into().ok()?);
    let w1 = u16::from_le_bytes(page[tag_off + 2..tag_off + 4].try_into().ok()?);
    let (cb, ib) = if is_large {
        ((w0 & 0x7fff) as usize, (w1 & 0x7fff) as usize)
    } else {
        ((w0 & 0x1fff) as usize, (w1 & 0x1fff) as usize)
    };
    let start = hdr_size.checked_add(ib)?;
    let end = start.checked_add(cb)?;
    if end > tag_off {
        return None;
    }
    Some(&page[start..end])
}

fn extract_leaf_record<'a>(
    page: &'a [u8],
    page_size: usize,
    hdr_size: usize,
    is_large: bool,
    idx: usize,
) -> Option<&'a [u8]> {
    let tag_off = page_size.checked_sub((idx + 1).checked_mul(4)?)?;
    if tag_off < hdr_size || tag_off + 4 > page.len() {
        return None;
    }
    let w0 = u16::from_le_bytes(page[tag_off..tag_off + 2].try_into().ok()?);
    let w1 = u16::from_le_bytes(page[tag_off + 2..tag_off + 4].try_into().ok()?);
    let (cb, ib, small_flags) = if is_large {
        ((w0 & 0x7fff) as usize, (w1 & 0x7fff) as usize, 0_u16)
    } else {
        (
            (w0 & 0x1fff) as usize,
            (w1 & 0x1fff) as usize,
            (w1 >> 13) & 0x7,
        )
    };
    let start = hdr_size.checked_add(ib)?;
    let end = start.checked_add(cb)?;
    if end > tag_off {
        return None;
    }
    let raw = &page[start..end];
    if raw.len() < 2 {
        return None;
    }
    let data_off = if is_large {
        let header_word = u16::from_le_bytes(raw[0..2].try_into().ok()?);
        if (header_word & 0x4000) != 0 {
            // Deleted node
            return None;
        }
        if (header_word & 0x8000) != 0 {
            if raw.len() < 4 {
                return None;
            }
            let cb_suffix = (u16::from_le_bytes(raw[2..4].try_into().ok()?) & 0x1fff) as usize;
            4usize.checked_add(cb_suffix)?
        } else {
            let cb_key = (header_word & 0x1fff) as usize;
            2usize.checked_add(cb_key)?
        }
    } else {
        if (small_flags & 0x2) != 0 {
            return None;
        }
        if (small_flags & 0x4) != 0 {
            if raw.len() < 4 {
                return None;
            }
            let cb_suffix = (u16::from_le_bytes(raw[2..4].try_into().ok()?) & 0x1fff) as usize;
            4usize.checked_add(cb_suffix)?
        } else {
            let cb_key = (u16::from_le_bytes(raw[0..2].try_into().ok()?) & 0x1fff) as usize;
            2usize.checked_add(cb_key)?
        }
    };
    if data_off >= raw.len() {
        return None;
    }
    Some(&raw[data_off..])
}

fn extract_leaf_key_and_data<'a>(
    page: &'a [u8],
    page_size: usize,
    hdr_size: usize,
    is_large: bool,
    idx: usize,
    page_prefix: &[u8],
) -> Option<(Vec<u8>, &'a [u8])> {
    let tag_off = page_size.checked_sub((idx + 1).checked_mul(4)?)?;
    if tag_off < hdr_size || tag_off + 4 > page.len() {
        return None;
    }
    let w0 = u16::from_le_bytes(page[tag_off..tag_off + 2].try_into().ok()?);
    let w1 = u16::from_le_bytes(page[tag_off + 2..tag_off + 4].try_into().ok()?);
    let (cb, ib, small_flags) = if is_large {
        ((w0 & 0x7fff) as usize, (w1 & 0x7fff) as usize, 0_u16)
    } else {
        (
            (w0 & 0x1fff) as usize,
            (w1 & 0x1fff) as usize,
            (w1 >> 13) & 0x7,
        )
    };
    let start = hdr_size.checked_add(ib)?;
    let end = start.checked_add(cb)?;
    if end > tag_off {
        return None;
    }
    let raw = &page[start..end];
    if raw.len() < 2 {
        return None;
    }
    let (compressed, deleted, first_len) = if is_large {
        let header_word = u16::from_le_bytes(raw[0..2].try_into().ok()?);
        (
            (header_word & 0x8000) != 0,
            (header_word & 0x4000) != 0,
            (header_word & 0x1fff) as usize,
        )
    } else {
        let first_len = (u16::from_le_bytes(raw[0..2].try_into().ok()?) & 0x1fff) as usize;
        ((small_flags & 0x4) != 0, (small_flags & 0x2) != 0, first_len)
    };
    if deleted {
        return None;
    }
    if compressed {
        if raw.len() < 4 {
            return None;
        }
        let cb_suffix = (u16::from_le_bytes(raw[2..4].try_into().ok()?) & 0x1fff) as usize;
        let data_off = 4usize.checked_add(cb_suffix)?;
        if data_off > raw.len() || first_len > page_prefix.len() {
            return None;
        }
        let mut key = Vec::with_capacity(first_len + cb_suffix);
        key.extend_from_slice(&page_prefix[..first_len]);
        key.extend_from_slice(&raw[4..data_off]);
        Some((key, &raw[data_off..]))
    } else {
        let data_off = 2usize.checked_add(first_len)?;
        if data_off > raw.len() {
            return None;
        }
        Some((raw[2..data_off].to_vec(), &raw[data_off..]))
    }
}

struct ParsedRecord<'a> {
    fixed: &'a [u8],
    var_cols: HashMap<u32, &'a [u8]>,
    tagged_cols: HashMap<u32, (u8, &'a [u8])>,
}

fn parse_record<'a>(data: &'a [u8], new_record_format: bool) -> Option<ParsedRecord<'a>> {
    if data.len() < 4 {
        return None;
    }
    let last_var = data[1];
    let var_off = u16::from_le_bytes(data[2..4].try_into().ok()?) as usize;
    if var_off < 4 || var_off > data.len() {
        return None;
    }
    let fixed = &data[4..var_off];
    let num_var = if last_var >= 128 {
        usize::from(last_var - 127)
    } else {
        0
    };
    let var_hdr_end = var_off.checked_add(num_var.checked_mul(2)?)?;
    if var_hdr_end > data.len() {
        return None;
    }
    let mut var_cols = HashMap::new();
    let mut prev_end = 0_usize;
    for i in 0..num_var {
        let entry = u16::from_le_bytes(data[var_off + i * 2..var_off + i * 2 + 2].try_into().ok()?);
        let is_null = (entry & 0x8000) != 0;
        let end = (entry & 0x7fff) as usize;
        if !is_null
            && end >= prev_end
            && var_hdr_end.checked_add(end).is_some_and(|e| e <= data.len())
        {
            var_cols.insert(128 + i as u32, &data[var_hdr_end + prev_end..var_hdr_end + end]);
        }
        if end >= prev_end {
            prev_end = end;
        }
    }
    let tagged_off = var_hdr_end.checked_add(prev_end)?;
    let tagged_cols = if tagged_off < data.len() {
        parse_tagged(&data[tagged_off..], new_record_format)
    } else {
        HashMap::new()
    };
    Some(ParsedRecord {
        fixed,
        var_cols,
        tagged_cols,
    })
}

fn parse_tagged<'a>(buf: &'a [u8], new_record_format: bool) -> HashMap<u32, (u8, &'a [u8])> {
    let mut map = HashMap::new();
    if buf.len() < 4 {
        return map;
    }
    let first_off = (u16::from_le_bytes(buf[2..4].try_into().unwrap()) & 0x3fff) as usize;
    if first_off < 4 || first_off > buf.len() || !first_off.is_multiple_of(4) {
        return map;
    }
    let count = first_off / 4;
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let cid = u16::from_le_bytes(buf[i * 4..i * 4 + 2].try_into().unwrap());
        let off = (u16::from_le_bytes(buf[i * 4 + 2..i * 4 + 4].try_into().unwrap()) & 0x3fff)
            as usize;
        entries.push((u32::from(cid), off));
    }
    for i in 0..count {
        let (cid, off) = entries[i];
        let end = if i + 1 < count {
            entries[i + 1].1
        } else {
            buf.len()
        };
        if off > end || end > buf.len() {
            continue;
        }
        let slice = &buf[off..end];
        if new_record_format && !slice.is_empty() {
            map.insert(cid, (slice[0], &slice[1..]));
        } else {
            map.insert(cid, (0, slice));
        }
    }
    map
}

fn extract_column_bytes(
    layout: &TableLayout,
    parsed: &ParsedRecord<'_>,
    name: &str,
    long_values: Option<&HashMap<u32, Vec<u8>>>,
) -> Option<Vec<u8>> {
    if let Some(&vid) = layout.var_ids.get(name)
        && let Some(&raw) = parsed.var_cols.get(&vid)
    {
        return Some(raw.to_vec());
    }
    let &tid = layout.tagged_ids.get(name)?;
    let &(tflag, raw) = parsed.tagged_cols.get(&tid)?;
    if (tflag & 0x04) != 0 {
        // Separated Long Value: raw holds 4-byte LID.
        if raw.len() == 4
            && let Some(lv_map) = long_values
        {
            let lid = u32::from_le_bytes(raw.try_into().ok()?);
            return lv_map.get(&lid).cloned();
        }
        return None;
    }
    if (tflag & 0x02) != 0 {
        return decode_ese_compressed(raw);
    }
    Some(raw.to_vec())
}

fn extract_column_text(
    layout: &TableLayout,
    parsed: &ParsedRecord<'_>,
    name: &str,
    long_values: Option<&HashMap<u32, Vec<u8>>>,
) -> Option<String> {
    let raw = extract_column_bytes(layout, parsed, name, long_values)?;
    if raw.is_empty() {
        return None;
    }
    Some(decode_utf16_or_utf8(&raw))
}

fn decode_ese_compressed(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 2 {
        return None;
    }
    // 7-bit ASCII compression (type 1 in lower 3 bits of byte 0).
    if (raw[0] & 0x07) == 1 {
        let mut out = Vec::with_capacity(raw.len() * 8 / 7 + 1);
        let mut bits: u32 = 0;
        let mut nbits: u32 = 0;
        for &byte in &raw[1..] {
            bits |= u32::from(byte) << nbits;
            nbits += 8;
            while nbits >= 7 {
                out.push((bits & 0x7f) as u8);
                bits >>= 7;
                nbits -= 7;
            }
        }
        return Some(out);
    }
    None
}

fn decode_utf16_or_utf8(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw.len().is_multiple_of(2) && raw[1] == 0 {
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let trimmed = units
            .iter()
            .position(|&u| u == 0)
            .map(|end| &units[..end])
            .unwrap_or(&units);
        return String::from_utf16_lossy(trimmed);
    }
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

fn add_ese_filetime(
    attributes: &mut Map<String, Value>,
    semantic: &str,
    raw: Option<u64>,
    source_field: &str,
) -> Option<String> {
    let raw = raw?;
    let normalized = filetime_to_utc(raw)?;
    add_timestamp(
        attributes,
        semantic,
        raw.to_string(),
        source_field,
        "windows-filetime-1601",
        "100ns",
        "microsecond",
        "UTC",
        Some(normalized.clone()),
        None,
    );
    Some(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_7bit_compressed_ese_strings() {
        // Pack "http" (0x68, 0x74, 0x74, 0x70) into 7-bit stream with header 0x09 (type=1).
        let text = b"http";
        let mut packed = vec![0x09_u8];
        let mut bits: u32 = 0;
        let mut nbits: u32 = 0;
        for &b in text {
            bits |= u32::from(b & 0x7f) << nbits;
            nbits += 7;
            while nbits >= 8 {
                packed.push((bits & 0xff) as u8);
                bits >>= 8;
                nbits -= 8;
            }
        }
        if nbits > 0 {
            packed.push((bits & 0xff) as u8);
        }
        let decoded = decode_ese_compressed(&packed).unwrap();
        assert_eq!(decode_utf16_or_utf8(&decoded), "http");
    }

    #[test]
    fn rejects_non_ese_header_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("WebCacheV01.dat");
        std::fs::write(&path, vec![0_u8; 8192]).unwrap();
        let input = InputMessage {
            input_id: "bad-ese".into(),
            object_id: None,
            staged_path: path,
            companions: Vec::new(),
            metadata: Map::new(),
        };
        let mut sink = crate::CollectingSink::default();
        let err = parse_ese_webcache(
            &input,
            ParseConfig::default(),
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(err, PluginError::CorruptInput(_)));
    }
}
