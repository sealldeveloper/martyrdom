//! Pure-Rust read-only ext2 / ext3 / ext4 cataloger and direct in-process
//! random-access reader (`DirectExtVolume`).
//!
//! Eliminates per-file `icat` subprocesses and `tsk_loaddb` on Linux/Android
//! ext2/3/4 disk images. Supports:
//! - 1K / 2K / 4K / 8K / 16K / 64K block sizes
//! - 32-bit and 64-bit block group descriptors (`INCOMPAT_64BIT`, `desc_size`)
//! - ext4 extent trees (`0xF30A`, depth 0..5, including unwritten/sparse extents)
//! - ext2/3 direct + single / double / triple indirect block pointers
//! - fast inline symlinks (`i_blocks == 0 && size <= 60`)
//! - linear & HTree directories, deleted directory-entry slack carving, and
//!   deleted/orphan inode enumeration

use std::collections::HashSet;
use std::io::{self, Write};

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, CatalogLayoutRow, DIR_TYPE_DIR, DIR_TYPE_LNK, DIR_TYPE_REG,
    FILE_DB_TYPE_FS, FILE_DB_TYPE_UNALLOC_BLOCKS, FILE_DB_TYPE_VIRTUAL_DIR, FLAG_ALLOC,
    FLAG_UNALLOC, FS_TYPE_EXT2, FS_TYPE_EXT3, FS_TYPE_EXT4, META_TYPE_DIR, META_TYPE_LNK,
    META_TYPE_REG, META_TYPE_VIRT, NativeCatalogBuilder, extract_extension,
};

const EXT_SUPERBLOCK_OFFSET: u64 = 1024;
const EXT_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;

const EXT4_FEATURE_COMPAT_HAS_JOURNAL: u32 = 0x0004;
const EXT4_FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;
const EXT4_FEATURE_INCOMPAT_FLEX_BG: u32 = 0x0200;

const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;
const EXT4_XATTR_MAGIC: u32 = 0xEA02_0000;
const EXT4_XATTR_INDEX_SYSTEM: u8 = 7;

const S_IFMT: u16 = 0xF000;
const S_IFDIR: u16 = 0x4000;
const S_IFREG: u16 = 0x8000;
const S_IFLNK: u16 = 0xA000;

const EXT_ROOT_INO: u32 = 2;
const MAX_DIR_DEPTH: usize = 128;
const MAX_EXTENT_DEPTH: u16 = 6;
const MAX_CATALOG_ENTRIES: usize = 3_000_000;
const MAX_ORPHAN_INODE_SCAN: u32 = 2_000_000;

#[derive(Debug, Clone)]
struct GroupDesc {
    block_bitmap: u64,
    inode_table: u64,
    #[allow(dead_code)]
    inode_bitmap: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct DirectExtVolume {
    fs_offset: u64,
    fs_type: i64,
    block_size: u64,
    blocks_count: u64,
    blocks_per_group: u32,
    first_data_block: u32,
    inodes_count: u32,
    inodes_per_group: u32,
    inode_size: usize,
    #[allow(dead_code)]
    feature_incompat: u32,
    groups: Vec<GroupDesc>,
    volume_label: String,
}

#[derive(Debug, Clone)]
struct ParsedInode {
    #[allow(dead_code)]
    ino: u32,
    mode: u16,
    uid: u32,
    gid: u32,
    size: u64,
    atime: i64,
    ctime: i64,
    mtime: i64,
    dtime: u32,
    crtime: Option<i64>,
    links_count: u16,
    blocks_512: u64,
    flags: u32,
    i_block: [u8; 60],
    file_acl: u64,
    inline_xattr_tail: Vec<u8>,
}

impl ParsedInode {
    fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    #[allow(dead_code)]
    fn is_reg(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }

    fn is_lnk(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }

    fn is_deleted(&self) -> bool {
        self.dtime != 0 || self.links_count == 0
    }

    fn uses_extents(&self) -> bool {
        (self.flags & EXT4_EXTENTS_FL) != 0
    }

    fn uses_inline_data(&self) -> bool {
        (self.flags & EXT4_INLINE_DATA_FL) != 0
    }
}

#[derive(Debug, Clone, Copy)]
struct BlockRun {
    logical_block: u64,
    physical_block: Option<u64>, // None = sparse / unwritten zeros
    len_blocks: u64,
}

impl DirectExtVolume {
    pub(crate) fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        // Probe primary superblock at +1024 first, then standard backup superblock
        // offsets (block group 1 at 1K/2K/4K block sizes) to recover corrupted headers.
        for sb_off in [
            EXT_SUPERBLOCK_OFFSET,
            8193 * 1024,
            16384 * 2048,
            32768 * 4096,
        ] {
            let mut sb = [0u8; 1024];
            let Some(abs) = fs_offset.checked_add(sb_off) else {
                continue;
            };
            if image.read_exact(abs, &mut sb).is_err() {
                continue;
            }
            if u16::from_le_bytes([sb[0x38], sb[0x39]]) == EXT_SUPER_MAGIC
                && let Some(vol) = Self::open_from_superblock(image, fs_offset, &sb)
            {
                return Some(vol);
            }
        }
        None
    }

    fn open_from_superblock(
        image: &DiskImageBackend,
        fs_offset: u64,
        sb: &[u8; 1024],
    ) -> Option<Self> {
        let inodes_count = u32::from_le_bytes(sb[0x00..0x04].try_into().ok()?);
        let blocks_lo = u32::from_le_bytes(sb[0x04..0x08].try_into().ok()?) as u64;
        let first_data_block = u32::from_le_bytes(sb[0x14..0x18].try_into().ok()?);
        let log_block_size = u32::from_le_bytes(sb[0x18..0x1C].try_into().ok()?);
        if log_block_size > 6 {
            return None;
        }
        let block_size = 1024_u64.checked_shl(log_block_size)?;
        let blocks_per_group = u32::from_le_bytes(sb[0x20..0x24].try_into().ok()?);
        let inodes_per_group = u32::from_le_bytes(sb[0x28..0x2C].try_into().ok()?);
        if inodes_count == 0 || blocks_per_group == 0 || inodes_per_group == 0 {
            return None;
        }
        let rev_level = u32::from_le_bytes(sb[0x4C..0x50].try_into().ok()?);
        let inode_size = if rev_level >= 1 {
            u16::from_le_bytes([sb[0x58], sb[0x59]]) as usize
        } else {
            128
        };
        if !(128..=4096).contains(&inode_size) || !inode_size.is_power_of_two() {
            return None;
        }
        let feature_compat = u32::from_le_bytes(sb[0x5C..0x60].try_into().ok()?);
        let feature_incompat = u32::from_le_bytes(sb[0x60..0x64].try_into().ok()?);
        let is_64bit = (feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0;
        let desc_size = if is_64bit {
            (u16::from_le_bytes([sb[0xFE], sb[0xFF]]) as usize).max(64)
        } else {
            32
        };
        if desc_size < 32 || desc_size > 1024 {
            return None;
        }
        let blocks_hi = if is_64bit {
            u32::from_le_bytes(sb[0x150..0x154].try_into().ok()?) as u64
        } else {
            0
        };
        let blocks_count = blocks_lo | (blocks_hi << 32);
        if blocks_count == 0 {
            return None;
        }

        let num_groups =
            blocks_count.div_ceil(u64::from(blocks_per_group)) as usize;
        let num_inode_groups =
            (u64::from(inodes_count)).div_ceil(u64::from(inodes_per_group)) as usize;
        let group_count = num_groups.max(num_inode_groups);
        if group_count == 0 || group_count > 1_000_000 {
            return None;
        }

        // GDT begins at the block immediately following the superblock:
        // block 2 when block_size == 1024, block 1 otherwise.
        let gdt_block = if block_size == 1024 { 2u64 } else { 1u64 };
        let gdt_offset = fs_offset.checked_add(gdt_block.checked_mul(block_size)?)?;
        let gdt_bytes = group_count.checked_mul(desc_size)?;
        if gdt_bytes > 64 * 1024 * 1024 {
            return None;
        }
        let mut gdt_buf = vec![0u8; gdt_bytes];
        image.read_exact(gdt_offset, &mut gdt_buf).ok()?;

        let mut groups = Vec::with_capacity(group_count);
        for g in 0..group_count {
            let off = g * desc_size;
            let d = &gdt_buf[off..off + desc_size];
            let bbmp_lo = u32::from_le_bytes(d[0..4].try_into().ok()?) as u64;
            let ibmp_lo = u32::from_le_bytes(d[4..8].try_into().ok()?) as u64;
            let itbl_lo = u32::from_le_bytes(d[8..12].try_into().ok()?) as u64;
            let (bbmp_hi, ibmp_hi, itbl_hi) = if is_64bit && desc_size >= 64 {
                (
                    u32::from_le_bytes(d[32..36].try_into().ok()?) as u64,
                    u32::from_le_bytes(d[36..40].try_into().ok()?) as u64,
                    u32::from_le_bytes(d[40..44].try_into().ok()?) as u64,
                )
            } else {
                (0, 0, 0)
            };
            groups.push(GroupDesc {
                block_bitmap: bbmp_lo | (bbmp_hi << 32),
                inode_bitmap: ibmp_lo | (ibmp_hi << 32),
                inode_table: itbl_lo | (itbl_hi << 32),
            });
        }

        let fs_type = if (feature_incompat
            & (EXT4_FEATURE_INCOMPAT_EXTENTS
                | EXT4_FEATURE_INCOMPAT_64BIT
                | EXT4_FEATURE_INCOMPAT_FLEX_BG))
            != 0
        {
            FS_TYPE_EXT4
        } else if (feature_compat & EXT4_FEATURE_COMPAT_HAS_JOURNAL) != 0 {
            FS_TYPE_EXT3
        } else {
            FS_TYPE_EXT2
        };

        let volume_label = String::from_utf8_lossy(
            sb[0x78..0x88].split(|&b| b == 0).next().unwrap_or(&[]),
        )
        .trim()
        .to_owned();

        Some(Self {
            fs_offset,
            fs_type,
            block_size,
            blocks_count,
            blocks_per_group,
            first_data_block,
            inodes_count,
            inodes_per_group,
            inode_size,
            feature_incompat,
            groups,
            volume_label,
        })
    }

    fn read_inode(&self, image: &DiskImageBackend, ino: u32) -> Option<ParsedInode> {
        if ino == 0 || ino > self.inodes_count {
            return None;
        }
        let idx0 = ino - 1;
        let group_idx = (idx0 / self.inodes_per_group) as usize;
        let in_group = (idx0 % self.inodes_per_group) as u64;
        let group = self.groups.get(group_idx)?;
        if group.inode_table == 0 {
            return None;
        }
        let disk_off = self
            .fs_offset
            .checked_add(group.inode_table.checked_mul(self.block_size)?)?
            .checked_add(in_group.checked_mul(self.inode_size as u64)?)?;
        let mut raw = vec![0u8; self.inode_size];
        image.read_exact(disk_off, &mut raw).ok()?;

        let mode = u16::from_le_bytes([raw[0x00], raw[0x01]]);
        let uid_lo = u16::from_le_bytes([raw[0x02], raw[0x03]]) as u32;
        let size_lo = u32::from_le_bytes(raw[0x04..0x08].try_into().ok()?) as u64;
        let atime = u32::from_le_bytes(raw[0x08..0x0C].try_into().ok()?) as i32 as i64;
        let ctime = u32::from_le_bytes(raw[0x0C..0x10].try_into().ok()?) as i32 as i64;
        let mtime = u32::from_le_bytes(raw[0x10..0x14].try_into().ok()?) as i32 as i64;
        let dtime = u32::from_le_bytes(raw[0x14..0x18].try_into().ok()?);
        let gid_lo = u16::from_le_bytes([raw[0x18], raw[0x19]]) as u32;
        let links_count = u16::from_le_bytes([raw[0x1A], raw[0x1B]]);
        let blocks_lo = u32::from_le_bytes(raw[0x1C..0x20].try_into().ok()?) as u64;
        let flags = u32::from_le_bytes(raw[0x20..0x24].try_into().ok()?);
        let mut i_block = [0u8; 60];
        i_block.copy_from_slice(&raw[0x28..0x64]);
        let file_acl_lo = u32::from_le_bytes(raw[0x68..0x6C].try_into().ok()?) as u64;
        let size_hi = if (mode & S_IFMT) == S_IFREG {
            u32::from_le_bytes(raw[0x6C..0x70].try_into().ok()?) as u64
        } else {
            0
        };
        let file_acl_hi = u16::from_le_bytes([raw[0x76], raw[0x77]]) as u64;
        let uid_hi = u16::from_le_bytes([raw[0x78], raw[0x79]]) as u32;
        let gid_hi = u16::from_le_bytes([raw[0x7A], raw[0x7B]]) as u32;
        let extra_isize = if raw.len() >= 0x82 {
            u16::from_le_bytes([raw[0x80], raw[0x81]]) as usize
        } else {
            0
        };
        let crtime = if raw.len() >= 0x94 && extra_isize >= 20 {
            let raw_cr = u32::from_le_bytes(raw[0x90..0x94].try_into().ok()?) as i32 as i64;
            (raw_cr != 0).then_some(raw_cr)
        } else {
            None
        };
        let inline_xattr_tail = if (flags & EXT4_INLINE_DATA_FL) != 0
            && raw.len() > 128 + extra_isize + 4
        {
            raw[128 + extra_isize..].to_vec()
        } else {
            Vec::new()
        };

        Some(ParsedInode {
            ino,
            mode,
            uid: uid_lo | (uid_hi << 16),
            gid: gid_lo | (gid_hi << 16),
            size: size_lo | (size_hi << 32),
            atime,
            ctime,
            mtime,
            dtime,
            crtime,
            links_count,
            blocks_512: blocks_lo,
            flags,
            i_block,
            file_acl: file_acl_lo | (file_acl_hi << 32),
            inline_xattr_tail,
        })
    }

    fn collect_extents(
        &self,
        image: &DiskImageBackend,
        node: &[u8],
        depth_guard: u16,
        out: &mut Vec<BlockRun>,
    ) -> io::Result<()> {
        if node.len() < 12 || depth_guard > MAX_EXTENT_DEPTH {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid ext4 extent node"));
        }
        let magic = u16::from_le_bytes([node[0], node[1]]);
        if magic != EXT4_EXTENT_MAGIC {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad ext4 extent magic"));
        }
        let entries = u16::from_le_bytes([node[2], node[3]]) as usize;
        let depth = u16::from_le_bytes([node[6], node[7]]);
        if 12 + entries * 12 > node.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "ext4 extent entries overflow"));
        }
        if depth == 0 {
            for i in 0..entries {
                let off = 12 + i * 12;
                let logical_block = u32::from_le_bytes(node[off..off + 4].try_into().unwrap()) as u64;
                let raw_len = u16::from_le_bytes([node[off + 4], node[off + 5]]);
                let start_hi = u16::from_le_bytes([node[off + 6], node[off + 7]]) as u64;
                let start_lo = u32::from_le_bytes(node[off + 8..off + 12].try_into().unwrap()) as u64;
                // Unwritten (preallocated) extents have bit 15 set and read as zeros.
                let (unwritten, len) = if raw_len > 32768 {
                    (true, (raw_len - 32768) as u64)
                } else {
                    (false, raw_len as u64)
                };
                if len == 0 {
                    continue;
                }
                let phys = if unwritten {
                    None
                } else {
                    Some((start_hi << 32) | start_lo)
                };
                out.push(BlockRun {
                    logical_block,
                    physical_block: phys,
                    len_blocks: len,
                });
            }
            return Ok(());
        }

        let mut child_buf = vec![0u8; self.block_size as usize];
        for i in 0..entries {
            let off = 12 + i * 12;
            let leaf_lo = u32::from_le_bytes(node[off + 4..off + 8].try_into().unwrap()) as u64;
            let leaf_hi = u16::from_le_bytes([node[off + 8], node[off + 9]]) as u64;
            let child_block = (leaf_hi << 32) | leaf_lo;
            if child_block == 0 || child_block >= self.blocks_count {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "ext4 extent child OOB"));
            }
            let disk_off = self
                .fs_offset
                .checked_add(child_block * self.block_size)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "offset overflow"))?;
            image.read_exact(disk_off, &mut child_buf)?;
            self.collect_extents(image, &child_buf, depth_guard + 1, out)?;
        }
        Ok(())
    }

    fn resolve_indirect_block(
        &self,
        image: &DiskImageBackend,
        inode: &ParsedInode,
        logical_block: u64,
    ) -> io::Result<Option<u64>> {
        let ptrs_per_block = self.block_size / 4;
        if logical_block < 12 {
            let off = (logical_block as usize) * 4;
            let blk = u32::from_le_bytes(inode.i_block[off..off + 4].try_into().unwrap()) as u64;
            return Ok((blk != 0).then_some(blk));
        }
        let mut idx = logical_block - 12;
        // Single indirect (i_block[12])
        if idx < ptrs_per_block {
            let ind = u32::from_le_bytes(inode.i_block[48..52].try_into().unwrap()) as u64;
            return self.read_block_ptr(image, ind, idx);
        }
        idx -= ptrs_per_block;
        // Double indirect (i_block[13])
        let dbl_cap = ptrs_per_block * ptrs_per_block;
        if idx < dbl_cap {
            let dind = u32::from_le_bytes(inode.i_block[52..56].try_into().unwrap()) as u64;
            let Some(l1) = self.read_block_ptr(image, dind, idx / ptrs_per_block)? else {
                return Ok(None);
            };
            return self.read_block_ptr(image, l1, idx % ptrs_per_block);
        }
        idx -= dbl_cap;
        // Triple indirect (i_block[14])
        let tind = u32::from_le_bytes(inode.i_block[56..60].try_into().unwrap()) as u64;
        let Some(l1) = self.read_block_ptr(image, tind, idx / dbl_cap)? else {
            return Ok(None);
        };
        let rem = idx % dbl_cap;
        let Some(l2) = self.read_block_ptr(image, l1, rem / ptrs_per_block)? else {
            return Ok(None);
        };
        self.read_block_ptr(image, l2, rem % ptrs_per_block)
    }

    fn read_block_ptr(
        &self,
        image: &DiskImageBackend,
        table_block: u64,
        entry_idx: u64,
    ) -> io::Result<Option<u64>> {
        if table_block == 0 || table_block >= self.blocks_count {
            return Ok(None);
        }
        let disk_off = self
            .fs_offset
            .checked_add(table_block * self.block_size)
            .and_then(|base| base.checked_add(entry_idx * 4))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "indirect ptr overflow"))?;
        let mut b = [0u8; 4];
        image.read_exact(disk_off, &mut b)?;
        let val = u32::from_le_bytes(b) as u64;
        Ok((val != 0).then_some(val))
    }

    fn stream_inode_slice<W: Write>(
        &self,
        image: &DiskImageBackend,
        inode: &ParsedInode,
        mut offset: u64,
        mut remaining: u64,
        writer: &mut W,
    ) -> io::Result<bool> {
        if remaining == 0 {
            return Ok(true);
        }
        if inode.uses_inline_data() {
            let Some(full_inline) = self.read_inline_data(image, inode) else {
                return Ok(false);
            };
            let start = usize::try_from(offset).ok();
            let end = offset
                .checked_add(remaining)
                .and_then(|v| usize::try_from(v).ok());
            let (Some(start), Some(end)) = (start, end) else {
                return Ok(false);
            };
            if end > full_inline.len() {
                return Ok(false);
            }
            writer.write_all(&full_inline[start..end])?;
            return Ok(true);
        }
        // Fast inline symlink stored directly inside i_block[0..60].
        if inode.is_lnk() && inode.blocks_512 == 0 && inode.size <= 60 {
            let end = offset.saturating_add(remaining).min(inode.size);
            if offset < end {
                writer.write_all(&inode.i_block[offset as usize..end as usize])?;
            }
            return Ok(true);
        }

        static ZERO_BUF: [u8; 4096] = [0u8; 4096];
        let bs = self.block_size;

        if inode.uses_extents() {
            let mut runs = Vec::new();
            self.collect_extents(image, &inode.i_block, 0, &mut runs)?;
            runs.sort_unstable_by_key(|r| r.logical_block);

            let mut stack_buf = [0u8; 8192];
            let mut heap_buf: Vec<u8> = if remaining > stack_buf.len() as u64 {
                vec![0u8; (remaining as usize).min(256 * 1024).max(bs as usize)]
            } else {
                Vec::new()
            };
            let buf: &mut [u8] = if heap_buf.is_empty() {
                &mut stack_buf
            } else {
                &mut heap_buf
            };
            while remaining > 0 {
                let lblock = offset / bs;
                let in_block = (offset % bs) as usize;
                // Binary search the run covering `lblock`.
                let pos = runs.partition_point(|r| r.logical_block + r.len_blocks <= lblock);
                if let Some(run) = runs.get(pos)
                    && lblock >= run.logical_block
                {
                    let block_in_run = lblock - run.logical_block;
                    let run_rem_bytes = (run.len_blocks - block_in_run) * bs - in_block as u64;
                    let take = remaining.min(run_rem_bytes).min(buf.len() as u64) as usize;
                    match run.physical_block {
                        Some(pstart) => {
                            let disk_off = self
                                .fs_offset
                                .checked_add((pstart + block_in_run) * bs)
                                .and_then(|o| o.checked_add(in_block as u64))
                                .ok_or_else(|| {
                                    io::Error::new(io::ErrorKind::InvalidData, "extent offset overflow")
                                })?;
                            image.read_exact(disk_off, &mut buf[..take])?;
                            writer.write_all(&buf[..take])?;
                        }
                        None => {
                            write_zeros(writer, take, &ZERO_BUF)?;
                        }
                    }
                    offset += take as u64;
                    remaining -= take as u64;
                } else {
                    // Sparse hole up to next extent or end of requested slice.
                    let next_block_byte = runs
                        .get(pos)
                        .map(|r| r.logical_block * bs)
                        .unwrap_or(u64::MAX);
                    let hole_bytes = next_block_byte.saturating_sub(offset).min(remaining) as usize;
                    let take = hole_bytes.max(1).min(remaining as usize);
                    write_zeros(writer, take, &ZERO_BUF)?;
                    offset += take as u64;
                    remaining -= take as u64;
                }
            }
            return Ok(true);
        }

        // Classic ext2/3 block pointers (direct + single/double/triple indirect).
        let mut stack_buf = [0u8; 8192];
        let mut heap_buf = if (bs as usize) > stack_buf.len() {
            vec![0u8; bs as usize]
        } else {
            Vec::new()
        };
        let block_buf: &mut [u8] = if heap_buf.is_empty() {
            &mut stack_buf[..bs as usize]
        } else {
            &mut heap_buf
        };
        while remaining > 0 {
            let lblock = offset / bs;
            let in_block = (offset % bs) as usize;
            let take = remaining.min(bs - in_block as u64) as usize;
            match self.resolve_indirect_block(image, inode, lblock)? {
                Some(pblk) if pblk < self.blocks_count => {
                    let disk_off = self
                        .fs_offset
                        .checked_add(pblk * bs)
                        .and_then(|o| o.checked_add(in_block as u64))
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "block offset overflow")
                        })?;
                    image.read_exact(disk_off, &mut block_buf[..take])?;
                    writer.write_all(&block_buf[..take])?;
                }
                _ => {
                    write_zeros(writer, take, &ZERO_BUF)?;
                }
            }
            offset += take as u64;
            remaining -= take as u64;
        }
        Ok(true)
    }

    /// Direct in-process random-access read for `OpenedImage`.
    pub(crate) fn stream_file_slice<W: Write>(
        &self,
        image: &DiskImageBackend,
        meta_addr: u64,
        expected_size: u64,
        offset: u64,
        length: u64,
        writer: &mut W,
    ) -> io::Result<bool> {
        let Ok(ino) = u32::try_from(meta_addr) else {
            return Ok(false);
        };
        let Some(inode) = self.read_inode(image, ino) else {
            return Ok(false);
        };
        if inode.size != expected_size {
            return Ok(false);
        }
        if offset.saturating_add(length) > inode.size {
            return Ok(false);
        }
        self.stream_inode_slice(image, &inode, offset, length, writer)
    }

    fn read_inline_data(&self, image: &DiskImageBackend, inode: &ParsedInode) -> Option<Vec<u8>> {
        let size = usize::try_from(inode.size).ok()?;
        let mut out = Vec::with_capacity(size);
        let head_len = size.min(60);
        out.extend_from_slice(&inode.i_block[..head_len]);
        if size > 60 {
            let extra = find_xattr_system_data(&inode.inline_xattr_tail, 4, 4).or_else(|| {
                if inode.file_acl == 0 || inode.file_acl >= self.blocks_count {
                    return None;
                }
                let off = self
                    .fs_offset
                    .checked_add(inode.file_acl.checked_mul(self.block_size)?)?;
                let mut blk = vec![0u8; self.block_size as usize];
                image.read_exact(off, &mut blk).ok()?;
                find_xattr_system_data(&blk, 32, 0)
            })?;
            let need = size - 60;
            if extra.len() < need {
                return None;
            }
            out.extend_from_slice(&extra[..need]);
        }
        Some(out)
    }

    fn read_inode_bytes(
        &self,
        image: &DiskImageBackend,
        inode: &ParsedInode,
        max_bytes: usize,
    ) -> io::Result<Vec<u8>> {
        let len = (inode.size as usize).min(max_bytes);
        let mut out = Vec::with_capacity(len);
        let ok = self.stream_inode_slice(image, inode, 0, len as u64, &mut out)?;
        if !ok {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported inline dir"));
        }
        Ok(out)
    }

    /// Catalogs the entire ext2/3/4 volume into `builder`, including allocated
    /// files, deleted directory entries, and deleted/orphan inodes.
    pub(crate) fn catalog_into(
        &self,
        image: &DiskImageBackend,
        parent_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) -> usize {
        let fs_obj_id = builder.alloc_obj_id();
        let fs_label = if self.volume_label.is_empty() {
            match self.fs_type {
                FS_TYPE_EXT4 => "ext4".into(),
                FS_TYPE_EXT3 => "ext3".into(),
                _ => "ext2".into(),
            }
        } else {
            self.volume_label.clone()
        };
        builder.filesystems.push(CatalogFsInfo {
            obj_id: fs_obj_id,
            parent_obj_id,
            img_offset: self.fs_offset,
            fs_type: self.fs_type,
            block_size: self.block_size,
            block_count: self.blocks_count,
            root_inum: EXT_ROOT_INO as i64,
            first_inum: 1,
            last_inum: self.inodes_count as i64,
            label: fs_label,
        });

        let start_count = builder.files.len();
        let mut visited_dirs: HashSet<u32> = HashSet::new();
        let mut seen_inodes: HashSet<u32> = HashSet::new();
        let mut dir_stack: Vec<(u32, i64, Vec<u8>, usize)> = Vec::new();
        dir_stack.push((EXT_ROOT_INO, fs_obj_id, b"/".to_vec(), 0));
        visited_dirs.insert(EXT_ROOT_INO);
        seen_inodes.insert(EXT_ROOT_INO);

        while let Some((dir_ino, dir_obj_id, parent_path, depth)) = dir_stack.pop() {
            if depth > MAX_DIR_DEPTH || builder.files.len() >= MAX_CATALOG_ENTRIES {
                continue;
            }
            let Some(dir_inode) = self.read_inode(image, dir_ino) else {
                continue;
            };
            let Ok(dir_bytes) = self.read_inode_bytes(image, &dir_inode, 64 * 1024 * 1024) else {
                continue;
            };
            let entries = parse_ext_dir_entries(&dir_bytes, self.block_size as usize);
            for entry in entries {
                if builder.files.len() >= MAX_CATALOG_ENTRIES {
                    break;
                }
                if entry.name == b"." || entry.name == b".." || entry.name.is_empty() {
                    continue;
                }
                let inode_opt = self.read_inode(image, entry.ino);
                let (dir_type, meta_type, size, ctime, crtime, atime, mtime, mode, uid, gid, inode_deleted) =
                    if let Some(ref ino_data) = inode_opt {
                        let (dt, mt) = if ino_data.is_dir() {
                            (DIR_TYPE_DIR, META_TYPE_DIR)
                        } else if ino_data.is_lnk() {
                            (DIR_TYPE_LNK, META_TYPE_LNK)
                        } else {
                            (DIR_TYPE_REG, META_TYPE_REG)
                        };
                        (
                            dt,
                            mt,
                            ino_data.size as i64,
                            Some(ino_data.ctime),
                            ino_data.crtime,
                            Some(ino_data.atime),
                            Some(ino_data.mtime),
                            ino_data.mode as i64,
                            Some(ino_data.uid as i64),
                            Some(ino_data.gid as i64),
                            ino_data.is_deleted(),
                        )
                    } else {
                        let (dt, mt) = match entry.file_type {
                            2 => (DIR_TYPE_DIR, META_TYPE_DIR),
                            7 => (DIR_TYPE_LNK, META_TYPE_LNK),
                            _ => (DIR_TYPE_REG, META_TYPE_REG),
                        };
                        (dt, mt, 0, None, None, None, None, 0, None, None, true)
                    };

                let is_deleted = entry.deleted || inode_deleted;
                let dir_flags = if entry.deleted { FLAG_UNALLOC } else { FLAG_ALLOC };
                let meta_flags = if inode_deleted { FLAG_UNALLOC } else { FLAG_ALLOC };
                let obj_id = builder.alloc_obj_id();
                let ext = if dir_type == DIR_TYPE_DIR {
                    String::new()
                } else {
                    extract_extension(&entry.name)
                };
                builder.files.push(CatalogFileRow {
                    obj_id,
                    parent_obj_id: dir_obj_id,
                    fs_obj_id,
                    data_source_obj_id: builder.image_obj_id,
                    db_type: FILE_DB_TYPE_FS,
                    attr_type: None,
                    attr_id: None,
                    name: entry.name.clone(),
                    meta_addr: entry.ino as i64,
                    meta_seq: 0,
                    dir_type,
                    meta_type,
                    dir_flags,
                    meta_flags,
                    size,
                    ctime,
                    crtime,
                    atime,
                    mtime,
                    mode,
                    uid,
                    gid,
                    parent_path: parent_path.clone(),
                    extension: ext,
                    has_layout: false,
                });
                seen_inodes.insert(entry.ino);

                if !is_deleted && dir_type == DIR_TYPE_DIR && visited_dirs.insert(entry.ino) {
                    let mut child_path = Vec::with_capacity(parent_path.len() + entry.name.len() + 1);
                    child_path.extend_from_slice(&parent_path);
                    child_path.extend_from_slice(&entry.name);
                    child_path.push(b'/');
                    dir_stack.push((entry.ino, obj_id, child_path, depth + 1));
                }
            }
        }

        // Enumerate orphan/deleted regular inodes not referenced by any directory entry.
        if self.inodes_count <= MAX_ORPHAN_INODE_SCAN && builder.files.len() < MAX_CATALOG_ENTRIES {
            let mut orphan_dir_id: Option<i64> = None;
            let first_non_reserved = 11_u32;
            let mut table_buf: Vec<u8> = Vec::new();
            for (g_idx, group) in self.groups.iter().enumerate() {
                if builder.files.len() >= MAX_CATALOG_ENTRIES {
                    break;
                }
                if group.inode_table == 0 {
                    continue;
                }
                // Batch-read the group's inode table reusing a single buffer.
                let group_base_ino = (g_idx as u32) * self.inodes_per_group + 1;
                let group_inodes = self
                    .inodes_per_group
                    .min(self.inodes_count.saturating_sub(group_base_ino - 1));
                if group_inodes == 0 {
                    continue;
                }
                let table_bytes = (group_inodes as usize) * self.inode_size;
                let Some(table_disk_off) = self
                    .fs_offset
                    .checked_add(group.inode_table * self.block_size)
                else {
                    continue;
                };
                if table_bytes > 32 * 1024 * 1024 {
                    continue;
                }
                table_buf.resize(table_bytes, 0);
                if image.read_exact(table_disk_off, &mut table_buf).is_err() {
                    continue;
                }
                for local_idx in 0..group_inodes {
                    let ino = group_base_ino + local_idx;
                    if ino < first_non_reserved || seen_inodes.contains(&ino) {
                        continue;
                    }
                    let off = (local_idx as usize) * self.inode_size;
                    let raw = &table_buf[off..off + self.inode_size];
                    let mode = u16::from_le_bytes([raw[0], raw[1]]);
                    if (mode & S_IFMT) != S_IFREG {
                        continue;
                    }
                    let size_lo = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as u64;
                    let size_hi = u32::from_le_bytes(raw[0x6C..0x70].try_into().unwrap()) as u64;
                    let size = size_lo | (size_hi << 32);
                    let blocks_lo = u32::from_le_bytes(raw[0x1C..0x20].try_into().unwrap());
                    let dtime = u32::from_le_bytes(raw[0x14..0x18].try_into().unwrap());
                    let links = u16::from_le_bytes([raw[0x1A], raw[0x1B]]);
                    if size == 0 || blocks_lo == 0 || (dtime == 0 && links > 0) {
                        continue;
                    }
                    let orph_parent = *orphan_dir_id.get_or_insert_with(|| {
                        let id = builder.alloc_obj_id();
                        builder.files.push(CatalogFileRow {
                            obj_id: id,
                            parent_obj_id: fs_obj_id,
                            fs_obj_id,
                            data_source_obj_id: builder.image_obj_id,
                            db_type: FILE_DB_TYPE_FS,
                            attr_type: None,
                            attr_id: None,
                            name: b"$OrphanFiles".to_vec(),
                            meta_addr: 0,
                            meta_seq: 0,
                            dir_type: DIR_TYPE_DIR,
                            meta_type: META_TYPE_DIR,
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
                    let atime = u32::from_le_bytes(raw[0x08..0x0C].try_into().unwrap()) as i32 as i64;
                    let ctime = u32::from_le_bytes(raw[0x0C..0x10].try_into().unwrap()) as i32 as i64;
                    let mtime = u32::from_le_bytes(raw[0x10..0x14].try_into().unwrap()) as i32 as i64;
                    let uid = u16::from_le_bytes([raw[2], raw[3]]) as i64;
                    let gid = u16::from_le_bytes([raw[0x18], raw[0x19]]) as i64;
                    let obj_id = builder.alloc_obj_id();
                    builder.files.push(CatalogFileRow {
                        obj_id,
                        parent_obj_id: orph_parent,
                        fs_obj_id,
                        data_source_obj_id: builder.image_obj_id,
                        db_type: FILE_DB_TYPE_FS,
                        attr_type: None,
                        attr_id: None,
                        name: format!("OrphanFile-{ino}").into_bytes(),
                        meta_addr: ino as i64,
                        meta_seq: 0,
                        dir_type: DIR_TYPE_REG,
                        meta_type: META_TYPE_REG,
                        dir_flags: FLAG_UNALLOC,
                        meta_flags: FLAG_UNALLOC,
                        size: size as i64,
                        ctime: Some(ctime),
                        crtime: None,
                        atime: Some(atime),
                        mtime: Some(mtime),
                        mode: mode as i64,
                        uid: Some(uid),
                        gid: Some(gid),
                        parent_path: b"/$OrphanFiles/".to_vec(),
                        extension: String::new(),
                        has_layout: false,
                    });
                    if builder.files.len() >= MAX_CATALOG_ENTRIES {
                        break;
                    }
                }
            }
        }

        // Emit contiguous unallocated block runs from ext2/3/4 block bitmaps so
        // unallocated carving works natively on Linux/Android volumes.
        self.catalog_unallocated_blocks(image, fs_obj_id, builder);

        builder.files.len() - start_count
    }

    fn catalog_unallocated_blocks(
        &self,
        image: &DiskImageBackend,
        fs_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) {
        const MAX_UNALLOC_RUNS: usize = 32_768;
        let bs = self.block_size;
        let bpg = u64::from(self.blocks_per_group);
        let max_fs_end = self
            .fs_offset
            .saturating_add(self.blocks_count.saturating_mul(bs))
            .min(builder.image_size);
        let mut bmp_buf = vec![0u8; bs as usize];
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut cur_start: Option<u64> = None;

        for (g_idx, group) in self.groups.iter().enumerate() {
            if runs.len() >= MAX_UNALLOC_RUNS {
                break;
            }
            let group_first_blk = u64::from(self.first_data_block) + (g_idx as u64) * bpg;
            if group_first_blk >= self.blocks_count {
                break;
            }
            let group_blocks = bpg.min(self.blocks_count - group_first_blk);
            if group.block_bitmap == 0 || group.block_bitmap >= self.blocks_count {
                if let Some(s) = cur_start.take() {
                    runs.push((s, group_first_blk - s));
                }
                continue;
            }
            let Some(bmp_off) = self.fs_offset.checked_add(group.block_bitmap * bs) else {
                continue;
            };
            if image.read_exact(bmp_off, &mut bmp_buf).is_err() {
                if let Some(s) = cur_start.take() {
                    runs.push((s, group_first_blk - s));
                }
                continue;
            }
            let mut local = 0u64;
            let bytes_needed = group_blocks.div_ceil(8).min(bmp_buf.len() as u64) as usize;
            for &byte in &bmp_buf[..bytes_needed] {
                if local >= group_blocks || runs.len() >= MAX_UNALLOC_RUNS {
                    break;
                }
                let blk_base = group_first_blk + local;
                if byte == 0xFF {
                    if let Some(s) = cur_start.take() {
                        runs.push((s, blk_base - s));
                    }
                    local += 8;
                    continue;
                }
                if byte == 0x00 && local + 8 <= group_blocks {
                    if cur_start.is_none() {
                        cur_start = Some(blk_base);
                    }
                    local += 8;
                    continue;
                }
                for bit in 0..8u64 {
                    if local >= group_blocks {
                        break;
                    }
                    let blk = group_first_blk + local;
                    if (byte & (1 << bit)) == 0 {
                        if cur_start.is_none() {
                            cur_start = Some(blk);
                        }
                    } else if let Some(s) = cur_start.take() {
                        runs.push((s, blk - s));
                        if runs.len() >= MAX_UNALLOC_RUNS {
                            break;
                        }
                    }
                    local += 1;
                }
            }
        }
        if let Some(s) = cur_start.take()
            && self.blocks_count > s
            && runs.len() < MAX_UNALLOC_RUNS
        {
            runs.push((s, self.blocks_count - s));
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
        for (idx, (start_blk, len_blks)) in runs.into_iter().enumerate() {
            let Some(rel_start) = start_blk.checked_mul(bs) else {
                continue;
            };
            let Some(byte_len) = len_blks.checked_mul(bs) else {
                continue;
            };
            let Some(byte_start) = self.fs_offset.checked_add(rel_start) else {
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
}

#[derive(Debug)]
struct ExtDirEntry {
    ino: u32,
    file_type: u8,
    name: Vec<u8>,
    deleted: bool,
}

fn parse_ext_dir_entries(data: &[u8], block_size: usize) -> Vec<ExtDirEntry> {
    let mut out = Vec::new();
    let bs = block_size.max(1024);
    let mut block_start = 0usize;
    while block_start < data.len() {
        let block_end = (block_start + bs).min(data.len());
        let mut pos = block_start;
        while pos + 8 <= block_end {
            let ino = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
            let rec_len = u16::from_le_bytes([data[pos + 4], data[pos + 5]]) as usize;
            let name_len = data[pos + 6] as usize;
            let file_type = data[pos + 7];
            if rec_len < 8 || pos + rec_len > block_end {
                break;
            }
            // Checksum tail marker in metadata_csum ext4 directories (file_type == 0xDE, ino == 0).
            if ino == 0 && file_type == 0xDE && rec_len == 12 {
                break;
            }
            if ino != 0 && name_len > 0 && 8 + name_len <= rec_len {
                let name = data[pos + 8..pos + 8 + name_len].to_vec();
                out.push(ExtDirEntry {
                    ino,
                    file_type,
                    name,
                    deleted: false,
                });
            }
            // Inspect slack space inside `rec_len` for deleted directory entries.
            let actual_len = if ino == 0 {
                8
            } else {
                ((8 + name_len + 3) & !3).max(8)
            };
            let mut slack = pos + actual_len;
            let entry_end = pos + rec_len;
            while slack + 8 <= entry_end {
                let d_ino = u32::from_le_bytes(data[slack..slack + 4].try_into().unwrap());
                let d_rec = u16::from_le_bytes([data[slack + 4], data[slack + 5]]) as usize;
                let d_nlen = data[slack + 6] as usize;
                let d_ft = data[slack + 7];
                if d_ino != 0
                    && d_nlen > 0
                    && d_nlen <= 255
                    && d_ft <= 7
                    && d_rec >= 8 + d_nlen
                    && slack + 8 + d_nlen <= entry_end
                {
                    let d_name = &data[slack + 8..slack + 8 + d_nlen];
                    if !d_name.contains(&0) && !d_name.contains(&b'/') {
                        out.push(ExtDirEntry {
                            ino: d_ino,
                            file_type: d_ft,
                            name: d_name.to_vec(),
                            deleted: true,
                        });
                        let step = ((8 + d_nlen + 3) & !3).max(8);
                        slack += step;
                        continue;
                    }
                }
                break;
            }
            pos += rec_len;
        }
        block_start = block_end;
    }
    out
}

fn find_xattr_system_data(
    buf: &[u8],
    entries_start: usize,
    value_base: usize,
) -> Option<Vec<u8>> {
    if buf.len() < entries_start + 4 {
        return None;
    }
    let magic = u32::from_le_bytes(buf[0..4].try_into().ok()?);
    if magic != EXT4_XATTR_MAGIC {
        return None;
    }
    let mut pos = entries_start;
    while pos + 16 <= buf.len() {
        let name_len = buf[pos] as usize;
        let name_index = buf[pos + 1];
        let value_offs = u16::from_le_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        let value_inum = u32::from_le_bytes(buf[pos + 4..pos + 8].try_into().ok()?);
        let value_size = u32::from_le_bytes(buf[pos + 8..pos + 12].try_into().ok()?) as usize;
        if name_len == 0 && name_index == 0 && value_offs == 0 && value_inum == 0 {
            break;
        }
        let name_start = pos + 16;
        let name_end = name_start.checked_add(name_len)?;
        if name_end > buf.len() {
            break;
        }
        if name_index == EXT4_XATTR_INDEX_SYSTEM
            && &buf[name_start..name_end] == b"data"
            && value_inum == 0
        {
            let val_start = value_base.checked_add(value_offs)?;
            let val_end = val_start.checked_add(value_size)?;
            return buf.get(val_start..val_end).map(|s| s.to_vec());
        }
        // ext4_xattr_entry is 4-byte aligned: (16 + name_len + 3) & !3
        let entry_len = (16 + name_len + 3) & !3;
        pos = pos.checked_add(entry_len)?;
    }
    None
}

fn write_zeros<W: Write>(writer: &mut W, mut count: usize, zeros: &[u8]) -> io::Result<()> {
    while count > 0 {
        let take = count.min(zeros.len());
        writer.write_all(&zeros[..take])?;
        count -= take;
    }
    Ok(())
}
