//! High-speed pure-Rust single-pass streaming NTFS `$MFT` cataloger.
//!
//! Reads the entire `$MFT` sequentially in 4 MiB chunks via `DirectNtfsVolume`'s
//! parsed cluster runs, validates USA fixups, parses `$STANDARD_INFORMATION`,
//! `$FILE_NAME` (preferring Win32/POSIX over DOS 8.3 and retaining hardlinks),
//! `$ATTRIBUTE_LIST` extension records, default + named `$DATA` ADS streams
//! (including `$Extend/$UsnJrnl:$J` and `Zone.Identifier`), and `$EFS`
//! (`$LOGGED_UTILITY_STREAM`, `0x100`), plus `$Bitmap` unallocated cluster runs.

use std::collections::HashMap;

use crate::direct_image::{DirectNtfsVolume, DiskImageBackend, apply_usa_fixup_pub};

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, CatalogLayoutRow, DIR_TYPE_DIR, DIR_TYPE_REG,
    FILE_DB_TYPE_FS, FILE_DB_TYPE_UNALLOC_BLOCKS, FILE_DB_TYPE_VIRTUAL_DIR, FLAG_ALLOC,
    FLAG_UNALLOC, FS_TYPE_NTFS, META_TYPE_DIR, META_TYPE_REG, META_TYPE_VIRT,
    NativeCatalogBuilder, extract_extension,
};

const NTFS_ATTR_STANDARD_INFO: u32 = 0x10;
const NTFS_ATTR_FILE_NAME: u32 = 0x30;
const NTFS_ATTR_VOLUME_NAME: u32 = 0x60;
const NTFS_ATTR_DATA: u32 = 0x80;
const NTFS_ATTR_LOGGED_UTILITY_STREAM: u32 = 0x100;
const NTFS_ATTR_END: u32 = 0xFFFF_FFFF;

const NTFS_ROOT_MFT_RECORD: u64 = 5;
const NTFS_BITMAP_MFT_RECORD: u64 = 6;
const NTFS_VOLUME_MFT_RECORD: u64 = 3;

const NTFS_EPOCH_DIFF_SECS: i64 = 11_644_473_600;
const MAX_MFT_RECORDS: u64 = 4_000_000;
const MAX_UNALLOC_RANGES: usize = 65_536;

#[derive(Debug, Clone)]
struct NtfsNameEntry {
    parent_ref: u64,
    namespace: u8,
    name: String,
}

#[derive(Debug, Clone)]
struct NtfsStreamEntry {
    attr_type: u32,
    attr_id: u16,
    name: String, // "" for default unnamed $DATA
    size: u64,
}

#[derive(Debug, Clone)]
struct MftRecordSummary {
    record_num: u64,
    seq_num: u16,
    allocated: bool,
    is_dir: bool,
    crtime: Option<i64>,
    mtime: Option<i64>,
    atime: Option<i64>,
    ctime: Option<i64>,
    names: Vec<NtfsNameEntry>,
    streams: Vec<NtfsStreamEntry>,
}

/// Catalogs an NTFS volume into `builder` in a single sequential `$MFT` pass.
/// Returns the number of cataloged file/directory rows added.
pub(crate) fn catalog_ntfs_volume(
    image: &DiskImageBackend,
    ntfs: &DirectNtfsVolume,
    parent_obj_id: i64,
    builder: &mut NativeCatalogBuilder,
    mut on_progress: impl FnMut(u64),
) -> usize {
    let mft_rec_size = ntfs.mft_record_size();
    let bytes_per_sector = ntfs.bytes_per_sector();
    let cluster_size = ntfs.cluster_size();
    let mft_total_bytes = ntfs.mft_total_bytes();
    let total_records = (mft_total_bytes / mft_rec_size as u64).min(MAX_MFT_RECORDS);
    if total_records == 0 {
        return 0;
    }

    let mut base_records: HashMap<u64, MftRecordSummary> =
        HashMap::with_capacity((total_records as usize).min(262_144));
    let mut extension_streams: HashMap<u64, Vec<NtfsStreamEntry>> = HashMap::new();
    let mut extension_names: HashMap<u64, Vec<NtfsNameEntry>> = HashMap::new();
    let mut volume_label = String::new();

    // Sequential 4 MiB streaming read across $MFT cluster runs.
    let chunk_records = ((4 * 1024 * 1024) / mft_rec_size).max(1) as u64;
    let mut chunk_buf = vec![0u8; chunk_records as usize * mft_rec_size];
    let mut rec_num = 0u64;

    while rec_num < total_records {
        let count = (total_records - rec_num).min(chunk_records);
        let byte_off = rec_num * mft_rec_size as u64;
        let byte_len = count as usize * mft_rec_size;
        if ntfs
            .read_mft_bytes(image, byte_off, &mut chunk_buf[..byte_len])
            .is_none()
        {
            break;
        }
        for i in 0..count as usize {
            let cur_id = rec_num + i as u64;
            let rec = &mut chunk_buf[i * mft_rec_size..(i + 1) * mft_rec_size];
            if &rec[0..4] != b"FILE" {
                continue;
            }
            if apply_usa_fixup_pub(rec, bytes_per_sector).is_none() {
                continue;
            }
            if rec.len() < 48 {
                continue;
            }
            let seq_num = u16::from_le_bytes([rec[16], rec[17]]);
            let first_attr_off = u16::from_le_bytes([rec[20], rec[21]]) as usize;
            let flags = u16::from_le_bytes([rec[22], rec[23]]);
            let used_size = u32::from_le_bytes([rec[24], rec[25], rec[26], rec[27]]) as usize;
            let base_ref_raw = u64::from_le_bytes(rec[32..40].try_into().unwrap());
            let base_ref = base_ref_raw & 0x0000_FFFF_FFFF_FFFF;
            let allocated = (flags & 0x0001) != 0;
            let is_dir = (flags & 0x0002) != 0;

            if first_attr_off < 42 || first_attr_off >= rec.len() {
                continue;
            }
            let attr_end = used_size.min(rec.len());

            let mut crtime = None;
            let mut mtime = None;
            let mut atime = None;
            let mut ctime = None;
            let mut names: Vec<NtfsNameEntry> = Vec::new();
            let mut streams: Vec<NtfsStreamEntry> = Vec::new();

            let mut pos = first_attr_off;
            while pos + 8 <= attr_end {
                let attr_type = u32::from_le_bytes(rec[pos..pos + 4].try_into().unwrap());
                if attr_type == NTFS_ATTR_END || attr_type == 0 {
                    break;
                }
                let attr_len = u32::from_le_bytes(rec[pos + 4..pos + 8].try_into().unwrap()) as usize;
                if attr_len < 16 || pos + attr_len > attr_end {
                    break;
                }
                let attr = &rec[pos..pos + attr_len];
                let non_resident = attr[8] != 0;
                let name_len = attr[9] as usize;
                let name_off = u16::from_le_bytes([attr[10], attr[11]]) as usize;
                let attr_id = u16::from_le_bytes([attr[14], attr[15]]);

                match attr_type {
                    NTFS_ATTR_STANDARD_INFO if !non_resident => {
                        if let Some(val) = resident_attr_value(attr)
                            && val.len() >= 32
                        {
                            crtime = filetime_to_unix(u64::from_le_bytes(val[0..8].try_into().unwrap()));
                            mtime = filetime_to_unix(u64::from_le_bytes(val[8..16].try_into().unwrap()));
                            ctime = filetime_to_unix(u64::from_le_bytes(val[16..24].try_into().unwrap()));
                            atime = filetime_to_unix(u64::from_le_bytes(val[24..32].try_into().unwrap()));
                        }
                    }
                    NTFS_ATTR_VOLUME_NAME if cur_id == NTFS_VOLUME_MFT_RECORD && !non_resident => {
                        if let Some(val) = resident_attr_value(attr) {
                            volume_label = decode_utf16le(val);
                        }
                    }
                    NTFS_ATTR_FILE_NAME if !non_resident => {
                        if let Some(val) = resident_attr_value(attr)
                            && val.len() >= 66
                        {
                            let p_ref = u64::from_le_bytes(val[0..8].try_into().unwrap())
                                & 0x0000_FFFF_FFFF_FFFF;
                            let fn_len = val[64] as usize;
                            let ns = val[65];
                            if 66 + fn_len * 2 <= val.len() {
                                let name = decode_utf16le(&val[66..66 + fn_len * 2]);
                                if !name.is_empty() {
                                    // Fallback timestamps if $STANDARD_INFORMATION was missing
                                    if crtime.is_none() {
                                        crtime = filetime_to_unix(u64::from_le_bytes(val[8..16].try_into().unwrap()));
                                    }
                                    if mtime.is_none() {
                                        mtime = filetime_to_unix(u64::from_le_bytes(val[16..24].try_into().unwrap()));
                                    }
                                    if ctime.is_none() {
                                        ctime = filetime_to_unix(u64::from_le_bytes(val[24..32].try_into().unwrap()));
                                    }
                                    if atime.is_none() {
                                        atime = filetime_to_unix(u64::from_le_bytes(val[32..40].try_into().unwrap()));
                                    }
                                    names.push(NtfsNameEntry {
                                        parent_ref: p_ref,
                                        namespace: ns,
                                        name,
                                    });
                                }
                            }
                        }
                    }
                    NTFS_ATTR_DATA | NTFS_ATTR_LOGGED_UTILITY_STREAM => {
                        let stream_name = if name_len > 0 && name_off + name_len * 2 <= attr.len() {
                            decode_utf16le(&attr[name_off..name_off + name_len * 2])
                        } else {
                            String::new()
                        };
                        // For $LOGGED_UTILITY_STREAM, only catalog $EFS streams (matching TSK EFS behavior).
                        if attr_type == NTFS_ATTR_LOGGED_UTILITY_STREAM && stream_name != "$EFS" {
                            pos += attr_len;
                            continue;
                        }
                        // Non-resident continuation extents (lowest_vcn > 0) belong to the
                        // first extent's stream rather than creating a duplicate stream entry.
                        let is_continuation = non_resident
                            && attr.len() >= 24
                            && u64::from_le_bytes(attr[16..24].try_into().unwrap()) > 0;
                        if !is_continuation {
                            let size = if non_resident {
                                if attr.len() >= 56 {
                                    u64::from_le_bytes(attr[48..56].try_into().unwrap())
                                } else {
                                    0
                                }
                            } else if attr.len() >= 20 {
                                u32::from_le_bytes(attr[16..20].try_into().unwrap()) as u64
                            } else {
                                0
                            };
                            streams.push(NtfsStreamEntry {
                                attr_type,
                                attr_id,
                                name: stream_name,
                                size,
                            });
                        }
                    }
                    _ => {}
                }
                pos += attr_len;
            }

            if base_ref != 0 {
                // Extension MFT record: merge streams/names into base record after scan.
                if !streams.is_empty() {
                    extension_streams.entry(base_ref).or_default().extend(streams);
                }
                if !names.is_empty() {
                    extension_names.entry(base_ref).or_default().extend(names);
                }
            } else {
                // Skip completely empty/uninitialized unused MFT slots.
                if !allocated && names.is_empty() && streams.is_empty() {
                    continue;
                }
                base_records.insert(
                    cur_id,
                    MftRecordSummary {
                        record_num: cur_id,
                        seq_num,
                        allocated,
                        is_dir,
                        crtime,
                        mtime,
                        atime,
                        ctime,
                        names,
                        streams,
                    },
                );
            }
        }
        rec_num += count;
        on_progress(rec_num);
    }

    // Merge extension records ($ATTRIBUTE_LIST targets) into their base records.
    for (base_id, ext_streams) in extension_streams {
        if let Some(rec) = base_records.get_mut(&base_id) {
            for s in ext_streams {
                if !rec
                    .streams
                    .iter()
                    .any(|e| e.attr_type == s.attr_type && e.name == s.name)
                {
                    rec.streams.push(s);
                }
            }
        }
    }
    for (base_id, ext_names) in extension_names {
        if let Some(rec) = base_records.get_mut(&base_id) {
            rec.names.extend(ext_names);
        }
    }

    let fs_obj_id = builder.alloc_obj_id();
    let total_clusters = ntfs.total_clusters();
    builder.filesystems.push(CatalogFsInfo {
        obj_id: fs_obj_id,
        parent_obj_id,
        img_offset: ntfs.fs_offset(),
        fs_type: FS_TYPE_NTFS,
        block_size: cluster_size,
        block_count: total_clusters,
        root_inum: NTFS_ROOT_MFT_RECORD as i64,
        first_inum: 0,
        last_inum: total_records as i64,
        label: if volume_label.is_empty() {
            "NTFS".into()
        } else {
            volume_label
        },
    });

    // Deduplicate DOS 8.3 vs Win32 names per (record, parent_ref) and build
    // directory parent lookup map for O(depth) path reconstruction.
    let mut dir_info: HashMap<u64, (u64, String, bool)> = HashMap::new();
    for rec in base_records.values() {
        if rec.is_dir && rec.record_num != NTFS_ROOT_MFT_RECORD {
            if let Some(best) = best_primary_name(&rec.names) {
                dir_info.insert(
                    rec.record_num,
                    (best.parent_ref, best.name.clone(), rec.allocated),
                );
            }
        }
    }

    // Assign stable catalog obj_ids to every directory so children link to exact parent_obj_id.
    let mut dir_obj_ids: HashMap<u64, i64> = HashMap::with_capacity(dir_info.len() + 2);
    dir_obj_ids.insert(NTFS_ROOT_MFT_RECORD, fs_obj_id);
    let mut sorted_ids: Vec<u64> = base_records.keys().copied().collect();
    sorted_ids.sort_unstable();

    for &mft_id in &sorted_ids {
        if mft_id == NTFS_ROOT_MFT_RECORD {
            continue;
        }
        if let Some(rec) = base_records.get(&mft_id)
            && rec.is_dir
        {
            dir_obj_ids.insert(mft_id, builder.alloc_obj_id());
        }
    }

    // Memoized directory path builder.
    let mut dir_path_cache: HashMap<u64, Option<String>> = HashMap::with_capacity(dir_info.len() + 2);
    dir_path_cache.insert(NTFS_ROOT_MFT_RECORD, Some("/".into()));

    let mut resolve_dir_path = |dir_id: u64| -> Option<String> {
        if let Some(cached) = dir_path_cache.get(&dir_id) {
            return cached.clone();
        }
        let mut chain: Vec<&str> = Vec::new();
        let mut cur = dir_id;
        let mut seen = Vec::new();
        let resolved = loop {
            if let Some(cached) = dir_path_cache.get(&cur) {
                if let Some(base) = cached {
                    let mut p = base.clone();
                    for seg in chain.iter().rev() {
                        p.push_str(seg);
                        p.push('/');
                    }
                    break Some(p);
                } else {
                    break None;
                }
            }
            if seen.contains(&cur) || seen.len() > 128 {
                break None;
            }
            seen.push(cur);
            if let Some((parent, name, _)) = dir_info.get(&cur) {
                chain.push(name.as_str());
                cur = *parent;
            } else {
                break None;
            }
        };
        dir_path_cache.insert(dir_id, resolved.clone());
        resolved
    };

    let start_count = builder.files.len();
    let mut orphan_dir_obj_id: Option<i64> = None;

    for mft_id in sorted_ids {
        if mft_id == NTFS_ROOT_MFT_RECORD {
            continue;
        }
        let Some(rec) = base_records.get(&mft_id) else {
            continue;
        };
        let selected_names = select_non_dos_names(&rec.names);
        if selected_names.is_empty() && !rec.allocated {
            continue;
        }
        let entries_to_emit: Vec<(u64, String)> = if selected_names.is_empty() {
            vec![(NTFS_ROOT_MFT_RECORD, format!("$MFT_{mft_id}"))]
        } else {
            selected_names
                .into_iter()
                .map(|n| (n.parent_ref, n.name))
                .collect()
        };

        let flags = if rec.allocated {
            FLAG_ALLOC
        } else {
            FLAG_UNALLOC
        };

        for (idx_name, (parent_mft, display_name)) in entries_to_emit.into_iter().enumerate() {
            if display_name == "." || display_name == ".." {
                continue;
            }
            let (parent_obj_id_row, parent_path) = match resolve_dir_path(parent_mft) {
                Some(p) => (
                    dir_obj_ids.get(&parent_mft).copied().unwrap_or(fs_obj_id),
                    p,
                ),
                None => {
                    let orph_id = *orphan_dir_obj_id.get_or_insert_with(|| {
                        let id = builder.alloc_obj_id();
                        builder.files.push(CatalogFileRow {
                            obj_id: id,
                            parent_obj_id: fs_obj_id,
                            fs_obj_id,
                            data_source_obj_id: builder.image_obj_id,
                            db_type: FILE_DB_TYPE_VIRTUAL_DIR,
                            attr_type: None,
                            attr_id: None,
                            name: b"$OrphanFiles".to_vec(),
                            meta_addr: 0,
                            meta_seq: 0,
                            dir_type: DIR_TYPE_DIR,
                            meta_type: META_TYPE_VIRT,
                            dir_flags: FLAG_ALLOC,
                            meta_flags: FLAG_ALLOC,
                            size: 0,
                            ctime: None,
                            crtime: None,
                            atime: None,
                            mtime: None,
                            mode: 0,
                            uid: None,
                            gid: None,
                            parent_path: b"/".to_vec(),
                            extension: String::new(),
                            has_layout: false,
                        });
                        id
                    });
                    (orph_id, "/$OrphanFiles/".into())
                }
            };

            if rec.is_dir {
                let obj_id = if idx_name == 0 {
                    dir_obj_ids
                        .get(&mft_id)
                        .copied()
                        .unwrap_or_else(|| builder.alloc_obj_id())
                } else {
                    builder.alloc_obj_id()
                };
                builder.files.push(CatalogFileRow {
                    obj_id,
                    parent_obj_id: parent_obj_id_row,
                    fs_obj_id,
                    data_source_obj_id: builder.image_obj_id,
                    db_type: FILE_DB_TYPE_FS,
                    attr_type: None,
                    attr_id: None,
                    name: display_name.as_bytes().to_vec(),
                    meta_addr: mft_id as i64,
                    meta_seq: rec.seq_num as i64,
                    dir_type: DIR_TYPE_DIR,
                    meta_type: META_TYPE_DIR,
                    dir_flags: flags,
                    meta_flags: flags,
                    size: 0,
                    ctime: rec.ctime,
                    crtime: rec.crtime,
                    atime: rec.atime,
                    mtime: rec.mtime,
                    mode: 0,
                    uid: None,
                    gid: None,
                    parent_path: parent_path.as_bytes().to_vec(),
                    extension: String::new(),
                    has_layout: false,
                });
                // Also emit any named ADS streams attached to directories (rare, e.g., $Extend)
                for s in &rec.streams {
                    if s.name.is_empty() {
                        continue;
                    }
                    let ads_name = format!("{display_name}:{}", s.name);
                    let ads_id = builder.alloc_obj_id();
                    builder.files.push(CatalogFileRow {
                        obj_id: ads_id,
                        parent_obj_id: parent_obj_id_row,
                        fs_obj_id,
                        data_source_obj_id: builder.image_obj_id,
                        db_type: FILE_DB_TYPE_FS,
                        attr_type: Some(s.attr_type as i64),
                        attr_id: Some(s.attr_id as i64),
                        name: ads_name.as_bytes().to_vec(),
                        meta_addr: mft_id as i64,
                        meta_seq: rec.seq_num as i64,
                        dir_type: DIR_TYPE_REG,
                        meta_type: META_TYPE_REG,
                        dir_flags: flags,
                        meta_flags: flags,
                        size: s.size as i64,
                        ctime: rec.ctime,
                        crtime: rec.crtime,
                        atime: rec.atime,
                        mtime: rec.mtime,
                        mode: 0,
                        uid: None,
                        gid: None,
                        parent_path: parent_path.as_bytes().to_vec(),
                        extension: extract_extension(display_name.as_bytes()),
                        has_layout: false,
                    });
                }
                continue;
            }

            // Regular file: emit default stream (or zero-size row if no $DATA) plus every named ADS / $EFS.
            if rec.streams.is_empty() {
                let obj_id = builder.alloc_obj_id();
                builder.files.push(CatalogFileRow {
                    obj_id,
                    parent_obj_id: parent_obj_id_row,
                    fs_obj_id,
                    data_source_obj_id: builder.image_obj_id,
                    db_type: FILE_DB_TYPE_FS,
                    attr_type: Some(NTFS_ATTR_DATA as i64),
                    attr_id: None,
                    name: display_name.as_bytes().to_vec(),
                    meta_addr: mft_id as i64,
                    meta_seq: rec.seq_num as i64,
                    dir_type: DIR_TYPE_REG,
                    meta_type: META_TYPE_REG,
                    dir_flags: flags,
                    meta_flags: flags,
                    size: 0,
                    ctime: rec.ctime,
                    crtime: rec.crtime,
                    atime: rec.atime,
                    mtime: rec.mtime,
                    mode: 0,
                    uid: None,
                    gid: None,
                    parent_path: parent_path.as_bytes().to_vec(),
                    extension: extract_extension(display_name.as_bytes()),
                    has_layout: false,
                });
            } else {
                for s in &rec.streams {
                    let row_name = if s.name.is_empty() {
                        display_name.clone()
                    } else {
                        format!("{display_name}:{}", s.name)
                    };
                    let obj_id = builder.alloc_obj_id();
                    builder.files.push(CatalogFileRow {
                        obj_id,
                        parent_obj_id: parent_obj_id_row,
                        fs_obj_id,
                        data_source_obj_id: builder.image_obj_id,
                        db_type: FILE_DB_TYPE_FS,
                        attr_type: Some(s.attr_type as i64),
                        attr_id: Some(s.attr_id as i64),
                        name: row_name.as_bytes().to_vec(),
                        meta_addr: mft_id as i64,
                        meta_seq: rec.seq_num as i64,
                        dir_type: DIR_TYPE_REG,
                        meta_type: META_TYPE_REG,
                        dir_flags: flags,
                        meta_flags: flags,
                        size: s.size as i64,
                        ctime: rec.ctime,
                        crtime: rec.crtime,
                        atime: rec.atime,
                        mtime: rec.mtime,
                        mode: 0,
                        uid: None,
                        gid: None,
                        parent_path: parent_path.as_bytes().to_vec(),
                        extension: extract_extension(row_name.as_bytes()),
                        has_layout: false,
                    });
                }
            }
        }
    }

    // Emit contiguous unallocated space runs from NTFS $Bitmap (MFT record #6)
    // into `tsk_files` (`type = 3`, `has_layout = 1`) + `tsk_file_layout` so
    // unallocated carving works natively without TSK.
    catalog_ntfs_unallocated_bitmap(image, ntfs, fs_obj_id, builder);

    builder.files.len() - start_count
}

fn catalog_ntfs_unallocated_bitmap(
    image: &DiskImageBackend,
    ntfs: &DirectNtfsVolume,
    fs_obj_id: i64,
    builder: &mut NativeCatalogBuilder,
) {
    let total_clusters = ntfs.total_clusters();
    let cluster_size = ntfs.cluster_size();
    let bitmap_bytes_needed = total_clusters.div_ceil(8);
    // Cap $Bitmap read at 64 MiB (covers volumes up to 2 TiB at 4 KiB clusters).
    if bitmap_bytes_needed == 0 || bitmap_bytes_needed > 64 * 1024 * 1024 {
        return;
    }
    let mut bitmap = Vec::with_capacity(bitmap_bytes_needed as usize);
    let ok = ntfs
        .stream_file_slice_raw(
            image,
            NTFS_BITMAP_MFT_RECORD,
            NTFS_ATTR_DATA,
            None,
            Some(""),
            0,
            bitmap_bytes_needed,
            &mut bitmap,
        )
        .unwrap_or(false);
    if !ok || bitmap.is_empty() {
        return;
    }

    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut cur_start: Option<u64> = None;
    let mut cluster = 0u64;

    for &byte in &bitmap {
        if cluster >= total_clusters || runs.len() >= MAX_UNALLOC_RANGES {
            break;
        }
        if byte == 0xFF {
            if let Some(start) = cur_start.take() {
                runs.push((start, cluster - start));
            }
            cluster += 8;
            continue;
        }
        if byte == 0x00 && cluster + 8 <= total_clusters {
            if cur_start.is_none() {
                cur_start = Some(cluster);
            }
            cluster += 8;
            continue;
        }
        for bit in 0..8u64 {
            if cluster >= total_clusters {
                break;
            }
            let allocated = (byte & (1 << bit)) != 0;
            if !allocated {
                if cur_start.is_none() {
                    cur_start = Some(cluster);
                }
            } else if let Some(start) = cur_start.take() {
                runs.push((start, cluster - start));
                if runs.len() >= MAX_UNALLOC_RANGES {
                    break;
                }
            }
            cluster += 1;
        }
    }
    if let Some(start) = cur_start.take()
        && cluster > start
        && runs.len() < MAX_UNALLOC_RANGES
    {
        runs.push((start, cluster.min(total_clusters) - start));
    }

    if runs.is_empty() {
        return;
    }

    let unalloc_dir_id = builder.alloc_obj_id();
    builder.files.push(CatalogFileRow {
        obj_id: unalloc_dir_id,
        parent_obj_id: fs_obj_id,
        fs_obj_id,
        data_source_obj_id: builder.image_obj_id,
        db_type: FILE_DB_TYPE_VIRTUAL_DIR,
        attr_type: None,
        attr_id: None,
        name: b"$Unalloc".to_vec(),
        meta_addr: 0,
        meta_seq: 0,
        dir_type: DIR_TYPE_DIR,
        meta_type: META_TYPE_VIRT,
        dir_flags: FLAG_ALLOC,
        meta_flags: FLAG_ALLOC,
        size: 0,
        ctime: None,
        crtime: None,
        atime: None,
        mtime: None,
        mode: 0,
        uid: None,
        gid: None,
        parent_path: b"/".to_vec(),
        extension: String::new(),
        has_layout: false,
    });

    let fs_offset = ntfs.fs_offset();
    let max_fs_end = fs_offset
        .saturating_add(total_clusters.saturating_mul(cluster_size))
        .min(builder.image_size);
    for (idx, (start_cluster, len_clusters)) in runs.into_iter().enumerate() {
        let Some(rel_start) = start_cluster.checked_mul(cluster_size) else {
            continue;
        };
        let Some(byte_len) = len_clusters.checked_mul(cluster_size) else {
            continue;
        };
        let Some(byte_start) = fs_offset.checked_add(rel_start) else {
            continue;
        };
        let Some(byte_end) = byte_start.checked_add(byte_len) else {
            continue;
        };
        if byte_end > max_fs_end {
            continue;
        }
        let obj_id = builder.alloc_obj_id();
        let name = format!("Unalloc_{fs_obj_id}_{rel_start}_{}", rel_start + byte_len);
        builder.files.push(CatalogFileRow {
            obj_id,
            parent_obj_id: unalloc_dir_id,
            fs_obj_id,
            data_source_obj_id: builder.image_obj_id,
            db_type: FILE_DB_TYPE_UNALLOC_BLOCKS,
            attr_type: None,
            attr_id: None,
            name: name.into_bytes(),
            meta_addr: 0,
            meta_seq: 0,
            dir_type: DIR_TYPE_REG,
            meta_type: META_TYPE_REG,
            dir_flags: FLAG_UNALLOC,
            meta_flags: FLAG_UNALLOC,
            size: byte_len as i64,
            ctime: None,
            crtime: None,
            atime: None,
            mtime: None,
            mode: 0,
            uid: None,
            gid: None,
            parent_path: b"/$Unalloc/".to_vec(),
            extension: String::new(),
            has_layout: true,
        });
        builder.layouts.push(CatalogLayoutRow {
            obj_id,
            byte_start: byte_start as i64,
            byte_len: byte_len as i64,
            sequence: idx as i64,
        });
    }
}

fn resident_attr_value(attr: &[u8]) -> Option<&[u8]> {
    if attr.len() < 24 {
        return None;
    }
    let val_len = u32::from_le_bytes(attr[16..20].try_into().ok()?) as usize;
    let val_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
    attr.get(val_off..val_off.checked_add(val_len)?)
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for ch in bytes.chunks_exact(2) {
        u16s.push(u16::from_le_bytes([ch[0], ch[1]]));
    }
    String::from_utf16_lossy(&u16s)
}

fn filetime_to_unix(ft: u64) -> Option<i64> {
    if ft == 0 {
        return None;
    }
    let secs = (ft / 10_000_000) as i64 - NTFS_EPOCH_DIFF_SECS;
    // Sanity-bound between 1970 and year 2500
    (0..=16_725_225_600).contains(&secs).then_some(secs)
}

fn best_primary_name(names: &[NtfsNameEntry]) -> Option<&NtfsNameEntry> {
    // Namespace priority: Win32 (1) > Win32+DOS (3) > POSIX (0) > DOS (2)
    names.iter().max_by_key(|n| match n.namespace {
        1 => 4u8,
        3 => 3,
        0 => 2,
        _ => 1,
    })
}

fn select_non_dos_names(names: &[NtfsNameEntry]) -> Vec<NtfsNameEntry> {
    if names.is_empty() {
        return Vec::new();
    }
    // Group by parent_ref; within each parent, drop DOS-only (namespace 2) if a Win32/POSIX name exists.
    let mut by_parent: HashMap<u64, Vec<&NtfsNameEntry>> = HashMap::new();
    for n in names {
        by_parent.entry(n.parent_ref).or_default().push(n);
    }
    let mut out = Vec::new();
    for (_parent, group) in by_parent {
        let has_non_dos = group.iter().any(|n| n.namespace != 2);
        for n in group {
            if has_non_dos && n.namespace == 2 {
                continue;
            }
            if !out
                .iter()
                .any(|e: &NtfsNameEntry| e.parent_ref == n.parent_ref && e.name == n.name)
            {
                out.push(n.clone());
            }
        }
    }
    out
}
