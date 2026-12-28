//! Pure-Rust read-only UDF (ECMA-167 / ISO 13346 v1.02–2.60) cataloger and
//! direct in-process random-access reader (`DirectUdfVolume`).
//!
//! Supports both standard Type 1 Physical Partitions (UDF 1.02–2.01) and
//! Type 2 `*UDF Metadata Partition` layouts (UDF 2.50–2.60 DVD/Blu-ray `.iso`),
//! File Entry (tag 261) & Extended File Entry (tag 266), Short/Long Allocation
//! Descriptors, and Inline embedded file data.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_LNK, DIR_TYPE_REG, FILE_DB_TYPE_FS,
    FLAG_ALLOC, FLAG_UNALLOC, FS_TYPE_UDF, META_TYPE_DIR, META_TYPE_LNK, META_TYPE_REG,
    NativeCatalogBuilder, extract_extension,
};

const MAX_DIR_DEPTH: usize = 64;
const MAX_CATALOG_ENTRIES: usize = 2_000_000;
const MAX_DIR_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
enum UdfPartitionMap {
    /// Type 1 physical partition: `start_block` is in physical volume blocks.
    Physical { start_block: u64, len_blocks: u64 },
    /// Type 2 `*UDF Metadata Partition`: mapped through contiguous physical extents.
    Metadata { extents: Vec<(u64, u64)> }, // (phys_start_block, block_count)
}

#[derive(Debug, Clone)]
pub(crate) struct DirectUdfVolume {
    fs_offset: u64,
    block_size: u64,
    volume_blocks: u64,
    partitions: Vec<UdfPartitionMap>,
    root_part: u16,
    root_loc: u32,
    label: String,
}

#[derive(Debug, Clone)]
enum UdfDataLayout {
    Inline(Vec<u8>),
    /// `(part_idx, block_loc, byte_len, is_zero)`
    Extents(Vec<(u16, u32, u64, bool)>),
}

#[derive(Debug, Clone)]
struct UdfFileEntry {
    file_type: u8,
    size: u64,
    layout: UdfDataLayout,
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn decode_osta_cs0(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    match raw[0] {
        8 => raw[1..]
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| b as char)
            .collect(),
        16 => {
            let units: Vec<u16> = raw[1..]
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(raw)
            .trim_matches('\0')
            .to_owned(),
    }
}

fn decode_dstring(field: &[u8]) -> String {
    if field.is_empty() {
        return String::new();
    }
    let len = (field[field.len() - 1] as usize).min(field.len() - 1);
    decode_osta_cs0(&field[..len]).trim().to_owned()
}

fn encode_icb(part: u16, loc: u32) -> i64 {
    (((part as u64) << 40) | (loc as u64)) as i64
}

fn decode_icb(meta_addr: u64) -> (u16, u32) {
    (((meta_addr >> 40) & 0xffff) as u16, (meta_addr & 0xffff_ffff) as u32)
}

impl DirectUdfVolume {
    pub(crate) fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let block_size = 2048u64;
        let avail_bytes = image.len().checked_sub(fs_offset)?;
        let total_sectors = avail_bytes / block_size;
        if total_sectors < 260 {
            return None;
        }

        // Locate Anchor Volume Descriptor Pointer (tag 2) at sector 256,
        // falling back to last sector or last - 256 per ECMA-167.
        let mut avdp = [0u8; 512];
        let mut mvds: Option<(u32, u32)> = None;
        for sec in [
            256u64,
            total_sectors.saturating_sub(1),
            total_sectors.saturating_sub(257),
        ] {
            let off = fs_offset.checked_add(sec.checked_mul(block_size)?)?;
            if image.read_exact(off, &mut avdp).is_ok() && le16(&avdp, 0) == 2 {
                let len = le32(&avdp, 16);
                let loc = le32(&avdp, 20);
                if len >= 2048 && len <= 1024 * 1024 && (loc as u64) < total_sectors {
                    mvds = Some((len, loc));
                    break;
                }
            }
        }
        let (mvds_len, mvds_loc) = mvds?;

        let mut phys_parts: HashMap<u16, (u64, u64)> = HashMap::new();
        let mut lvd_buf: Option<Vec<u8>> = None;
        let vds_sectors = (mvds_len as u64 / block_size).min(256);
        let mut sec = vec![0u8; block_size as usize];
        for i in 0..vds_sectors {
            let off = fs_offset.checked_add((mvds_loc as u64 + i).checked_mul(block_size)?)?;
            if image.read_exact(off, &mut sec).is_err() {
                break;
            }
            let tid = le16(&sec, 0);
            if tid == 8 {
                break;
            }
            if tid == 5 {
                let pnum = le16(&sec, 22);
                let pstart = le32(&sec, 188) as u64;
                let plen = le32(&sec, 192) as u64;
                if plen > 0 {
                    phys_parts.insert(pnum, (pstart, plen));
                }
            } else if tid == 6 && lvd_buf.is_none() {
                lvd_buf = Some(sec.clone());
            }
        }

        let lvd = lvd_buf?;
        let lvd_bsize = le32(&lvd, 212) as u64;
        let bsize = if lvd_bsize.is_power_of_two() && (512..=4096).contains(&lvd_bsize) {
            lvd_bsize
        } else {
            2048
        };
        let label = decode_dstring(&lvd[84..212]);
        let fsd_loc = le32(&lvd, 252);
        let fsd_part = le16(&lvd, 256);
        let num_pmaps = (le32(&lvd, 268) as usize).min(16);

        let mut partitions = Vec::new();
        let mut off = 440usize;
        for _ in 0..num_pmaps {
            if off + 2 > lvd.len() {
                break;
            }
            let mtype = lvd[off];
            let mlen = lvd[off + 1] as usize;
            if mlen < 6 || off + mlen > lvd.len() {
                break;
            }
            if mtype == 1 {
                let pnum = le16(&lvd, off + 4);
                let (start_block, len_blocks) = phys_parts.get(&pnum).copied().unwrap_or((0, 0));
                partitions.push(UdfPartitionMap::Physical {
                    start_block,
                    len_blocks,
                });
            } else if mtype == 2 && mlen >= 64 && &lvd[off + 5..off + 28] == b"*UDF Metadata Partition" {
                let pnum = le16(&lvd, off + 38);
                let meta_file_loc = le32(&lvd, off + 40);
                let meta_mirror_loc = le32(&lvd, off + 44);
                let (pstart, plen) = phys_parts.get(&pnum).copied().unwrap_or((0, 0));
                let mut extents = Vec::new();
                for cand_loc in [meta_file_loc, meta_mirror_loc] {
                    if cand_loc == u32::MAX || plen == 0 {
                        continue;
                    }
                    let fe_off = match fs_offset
                        .checked_add((pstart + cand_loc as u64).checked_mul(bsize).unwrap_or(u64::MAX))
                    {
                        Some(v) => v,
                        None => continue,
                    };
                    let mut mfe = vec![0u8; bsize as usize];
                    if image.read_exact(fe_off, &mut mfe).is_err() {
                        continue;
                    }
                    if let Some(fe) = parse_file_entry(&mfe, 0) {
                        if let UdfDataLayout::Extents(raw_exts) = fe.layout {
                            for (_, loc, byte_len, is_zero) in raw_exts {
                                if !is_zero && byte_len > 0 {
                                    let blocks = byte_len.div_ceil(bsize);
                                    extents.push((pstart + loc as u64, blocks));
                                }
                            }
                        }
                        if !extents.is_empty() {
                            break;
                        }
                    }
                }
                partitions.push(UdfPartitionMap::Metadata { extents });
            } else {
                partitions.push(UdfPartitionMap::Physical {
                    start_block: 0,
                    len_blocks: 0,
                });
            }
            off += mlen;
        }
        if partitions.is_empty() {
            return None;
        }

        let probe = Self {
            fs_offset,
            block_size: bsize,
            volume_blocks: avail_bytes / bsize,
            partitions,
            root_part: 0,
            root_loc: 0,
            label,
        };
        let fsd_off = probe.resolve_block_offset(fsd_part, fsd_loc)?;
        let mut fsd = vec![0u8; bsize as usize];
        image.read_exact(fsd_off, &mut fsd).ok()?;
        if le16(&fsd, 0) != 256 {
            return None;
        }
        let root_loc = le32(&fsd, 404);
        let root_part = le16(&fsd, 408);
        // Confirm root FE is readable
        let root_fe_off = probe.resolve_block_offset(root_part, root_loc)?;
        let mut rfe = vec![0u8; bsize as usize];
        image.read_exact(root_fe_off, &mut rfe).ok()?;
        if !matches!(le16(&rfe, 0), 261 | 266) {
            return None;
        }

        Some(Self {
            root_part,
            root_loc,
            ..probe
        })
    }

    fn resolve_block_offset(&self, part_idx: u16, logical_block: u32) -> Option<u64> {
        let pmap = self.partitions.get(part_idx as usize)?;
        let phys_block = match pmap {
            UdfPartitionMap::Physical {
                start_block,
                len_blocks,
            } => {
                if *len_blocks == 0 || (logical_block as u64) >= *len_blocks {
                    return None;
                }
                start_block.checked_add(logical_block as u64)?
            }
            UdfPartitionMap::Metadata { extents } => {
                let mut rem = logical_block as u64;
                let mut found = None;
                for &(ext_phys, ext_blocks) in extents {
                    if rem < ext_blocks {
                        found = Some(ext_phys + rem);
                        break;
                    }
                    rem -= ext_blocks;
                }
                found?
            }
        };
        self.fs_offset
            .checked_add(phys_block.checked_mul(self.block_size)?)
    }

    fn read_file_entry(
        &self,
        image: &DiskImageBackend,
        part_idx: u16,
        loc: u32,
    ) -> Option<UdfFileEntry> {
        let off = self.resolve_block_offset(part_idx, loc)?;
        let mut buf = vec![0u8; self.block_size as usize];
        image.read_exact(off, &mut buf).ok()?;
        parse_file_entry(&buf, part_idx)
    }

    fn read_entry_bytes(
        &self,
        image: &DiskImageBackend,
        fe: &UdfFileEntry,
        cap: usize,
    ) -> Vec<u8> {
        let target = (fe.size as usize).min(cap);
        match &fe.layout {
            UdfDataLayout::Inline(data) => data[..data.len().min(target)].to_vec(),
            UdfDataLayout::Extents(exts) => {
                let mut out = Vec::with_capacity(target);
                for &(part, loc, len, is_zero) in exts {
                    if out.len() >= target {
                        break;
                    }
                    let take = (len as usize).min(target - out.len());
                    if is_zero {
                        out.resize(out.len() + take, 0);
                        continue;
                    }
                    let mut rem = take;
                    let mut cur_blk = loc;
                    while rem > 0 {
                        let step = rem.min(self.block_size as usize);
                        let Some(off) = self.resolve_block_offset(part, cur_blk) else {
                            out.resize(out.len() + step, 0);
                            rem -= step;
                            cur_blk = cur_blk.saturating_add(1);
                            continue;
                        };
                        let start = out.len();
                        out.resize(start + step, 0);
                        if image.read_exact(off, &mut out[start..start + step]).is_err() {
                            out[start..start + step].fill(0);
                        }
                        rem -= step;
                        cur_blk = cur_blk.saturating_add(1);
                    }
                }
                out
            }
        }
    }

    pub(crate) fn stream_file_slice<W: Write>(
        &self,
        image: &DiskImageBackend,
        meta_addr: u64,
        expected_size: u64,
        offset: u64,
        mut remaining: u64,
        writer: &mut W,
    ) -> io::Result<bool> {
        if remaining == 0 {
            return Ok(true);
        }
        if offset.saturating_add(remaining) > expected_size {
            return Ok(false);
        }
        let (part, loc) = decode_icb(meta_addr);
        let Some(fe) = self.read_file_entry(image, part, loc) else {
            return Ok(false);
        };
        match fe.layout {
            UdfDataLayout::Inline(data) => {
                let end = (offset + remaining) as usize;
                if end > data.len() {
                    return Ok(false);
                }
                writer.write_all(&data[offset as usize..end])?;
                Ok(true)
            }
            UdfDataLayout::Extents(exts) => {
                let mut pos = 0u64;
                let mut buf = vec![0u8; self.block_size.min(65536) as usize];
                for (epart, eloc, elen, is_zero) in exts {
                    if remaining == 0 {
                        break;
                    }
                    let ext_end = pos.saturating_add(elen);
                    if offset >= ext_end {
                        pos = ext_end;
                        continue;
                    }
                    let skip = offset.saturating_sub(pos);
                    let mut take = (elen - skip).min(remaining);
                    if is_zero {
                        let zeros = [0u8; 4096];
                        while take > 0 {
                            let step = (take as usize).min(zeros.len());
                            writer.write_all(&zeros[..step])?;
                            take -= step as u64;
                            remaining -= step as u64;
                        }
                    } else {
                        let mut cur_in_ext = skip;
                        while take > 0 {
                            let blk = eloc.saturating_add((cur_in_ext / self.block_size) as u32);
                            let in_blk = cur_in_ext % self.block_size;
                            let step = take
                                .min(self.block_size - in_blk)
                                .min(buf.len() as u64) as usize;
                            let Some(disk_off) = self
                                .resolve_block_offset(epart, blk)
                                .and_then(|b| b.checked_add(in_blk))
                            else {
                                return Ok(false);
                            };
                            image.read_exact(disk_off, &mut buf[..step])?;
                            writer.write_all(&buf[..step])?;
                            cur_in_ext += step as u64;
                            take -= step as u64;
                            remaining -= step as u64;
                        }
                    }
                    pos = ext_end;
                }
                Ok(remaining == 0)
            }
        }
    }

    pub(crate) fn catalog_into(
        &self,
        image: &DiskImageBackend,
        parent_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) -> usize {
        let fs_obj_id = builder.alloc_obj_id();
        builder.filesystems.push(CatalogFsInfo {
            obj_id: fs_obj_id,
            parent_obj_id,
            img_offset: self.fs_offset,
            fs_type: FS_TYPE_UDF,
            block_size: self.block_size,
            block_count: self.volume_blocks,
            root_inum: encode_icb(self.root_part, self.root_loc),
            first_inum: 0,
            last_inum: self.volume_blocks as i64,
            label: if self.label.is_empty() {
                "UDF".into()
            } else {
                self.label.clone()
            },
        });

        let start_count = builder.files.len();
        let mut visited: HashSet<(u16, u32)> = HashSet::new();
        self.walk_dir(
            image,
            fs_obj_id,
            fs_obj_id,
            "/",
            self.root_part,
            self.root_loc,
            0,
            &mut visited,
            builder,
        );
        builder.files.len() - start_count
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_dir(
        &self,
        image: &DiskImageBackend,
        fs_obj_id: i64,
        parent_obj_id: i64,
        parent_path: &str,
        part: u16,
        loc: u32,
        depth: usize,
        visited: &mut HashSet<(u16, u32)>,
        builder: &mut NativeCatalogBuilder,
    ) {
        if depth >= MAX_DIR_DEPTH
            || builder.files.len() >= MAX_CATALOG_ENTRIES
            || !visited.insert((part, loc))
        {
            return;
        }
        let Some(fe) = self.read_file_entry(image, part, loc) else {
            return;
        };
        let dir_data = self.read_entry_bytes(image, &fe, MAX_DIR_BYTES);
        let mut pos = 0usize;
        while pos + 38 <= dir_data.len() && builder.files.len() < MAX_CATALOG_ENTRIES {
            if le16(&dir_data, pos) != 257 {
                break;
            }
            let fchar = dir_data[pos + 18];
            let l_fi = dir_data[pos + 19] as usize;
            let icb_loc = le32(&dir_data, pos + 24);
            let icb_part = le16(&dir_data, pos + 28);
            let l_iu = le16(&dir_data, pos + 36) as usize;
            let rec_len = (38 + l_iu + l_fi + 3) & !3;
            if rec_len == 0 || pos + 38 + l_iu + l_fi > dir_data.len() {
                break;
            }
            let name = decode_osta_cs0(&dir_data[pos + 38 + l_iu..pos + 38 + l_iu + l_fi]);
            pos += rec_len;

            if (fchar & 0x08) != 0 || name.is_empty() || name == "." || name == ".." {
                continue;
            }
            let is_deleted = (fchar & 0x04) != 0;
            let is_dir_flag = (fchar & 0x02) != 0;
            let child_fe = self.read_file_entry(image, icb_part, icb_loc);
            let (is_dir, is_link, size) = match &child_fe {
                Some(c) => (c.file_type == 4 || is_dir_flag, c.file_type == 12, c.size),
                None => (is_dir_flag, false, 0),
            };
            let flags = if is_deleted { FLAG_UNALLOC } else { FLAG_ALLOC };
            let (dir_type, meta_type) = if is_dir {
                (DIR_TYPE_DIR, META_TYPE_DIR)
            } else if is_link {
                (DIR_TYPE_LNK, META_TYPE_LNK)
            } else {
                (DIR_TYPE_REG, META_TYPE_REG)
            };
            let obj_id = builder.alloc_obj_id();
            let ext = if is_dir {
                String::new()
            } else {
                extract_extension(name.as_bytes())
            };
            builder.files.push(CatalogFileRow {
                obj_id,
                parent_obj_id,
                fs_obj_id,
                data_source_obj_id: builder.image_obj_id,
                db_type: FILE_DB_TYPE_FS,
                attr_type: Some(1),
                attr_id: Some(0),
                name: name.as_bytes().to_vec(),
                meta_addr: encode_icb(icb_part, icb_loc),
                meta_seq: 0,
                dir_type,
                meta_type,
                dir_flags: flags,
                meta_flags: flags,
                size: size as i64,
                ctime: None,
                crtime: None,
                atime: None,
                mtime: None,
                mode: if is_dir { 0o40555 } else { 0o100444 },
                uid: Some(0),
                gid: Some(0),
                parent_path: parent_path.as_bytes().to_vec(),
                extension: ext,
                has_layout: false,
            });
            if is_dir && !is_deleted {
                let child_parent = if parent_path == "/" {
                    format!("/{name}/")
                } else {
                    format!("{parent_path}{name}/")
                };
                self.walk_dir(
                    image,
                    fs_obj_id,
                    obj_id,
                    &child_parent,
                    icb_part,
                    icb_loc,
                    depth + 1,
                    visited,
                    builder,
                );
            }
        }
    }
}

fn parse_file_entry(buf: &[u8], default_part: u16) -> Option<UdfFileEntry> {
    if buf.len() < 224 {
        return None;
    }
    let tid = le16(buf, 0);
    let (ea_off, ad_off, base_off) = match tid {
        261 => (168usize, 172usize, 176usize),
        266 => (208usize, 212usize, 216usize),
        _ => return None,
    };
    let file_type = buf[27]; // icb_tag.file_type at 16 + 11
    let icb_flags = le16(buf, 34); // icb_tag.flags at 16 + 18
    let ad_type = icb_flags & 7;
    let size = le64(buf, 56);
    let l_ea = le32(buf, ea_off) as usize;
    let l_ad = le32(buf, ad_off) as usize;
    let ad_start = base_off.checked_add(l_ea)?;
    let ad_end = ad_start.checked_add(l_ad)?;
    if ad_end > buf.len() {
        return None;
    }
    let ad_slice = &buf[ad_start..ad_end];
    let layout = match ad_type {
        3 => UdfDataLayout::Inline(ad_slice.to_vec()),
        0 => {
            // Short Allocation Descriptors (8 bytes each: len u32, pos u32)
            let mut exts = Vec::new();
            for chunk in ad_slice.chunks_exact(8) {
                let raw_len = le32(chunk, 0);
                let pos = le32(chunk, 4);
                let kind = raw_len >> 30;
                let len = (raw_len & 0x3fff_ffff) as u64;
                if len == 0 || kind == 3 {
                    continue;
                }
                exts.push((default_part, pos, len, kind != 0));
            }
            UdfDataLayout::Extents(exts)
        }
        1 => {
            // Long Allocation Descriptors (16 bytes each: len u32, loc u32, part u16)
            let mut exts = Vec::new();
            for chunk in ad_slice.chunks_exact(16) {
                let raw_len = le32(chunk, 0);
                let loc = le32(chunk, 4);
                let part = le16(chunk, 8);
                let kind = raw_len >> 30;
                let len = (raw_len & 0x3fff_ffff) as u64;
                if len == 0 || kind == 3 {
                    continue;
                }
                exts.push((part, loc, len, kind != 0));
            }
            UdfDataLayout::Extents(exts)
        }
        _ => return None,
    };
    Some(UdfFileEntry {
        file_type,
        size,
        layout,
    })
}
