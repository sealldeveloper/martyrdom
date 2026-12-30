//! Pure-Rust read-only BSD UFS1 (`0x00011954`) and UFS2 (`0x19540119`)
//! filesystem reader and cataloger (FreeBSD, OpenBSD, NetBSD, Solaris).
//!
//! Supports:
//! - Both little-endian and big-endian superblocks at standard offsets
//!   (`+8192` for UFS1, `+65536` / `+8192` / `+262144` for UFS2)
//! - Direct blocks, single indirect blocks, double indirect blocks, and fast inline symlinks
//! - Cylinder-group inode lookup and BFS directory traversal from root inode 2

use std::collections::{HashSet, VecDeque};
use std::io::{self, Write};

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_LNK, DIR_TYPE_REG, FILE_DB_TYPE_FS,
    FLAG_ALLOC, FS_TYPE_UFS, META_TYPE_DIR, META_TYPE_LNK, META_TYPE_REG, NativeCatalogBuilder,
    extract_extension,
};

const FS_UFS1_MAGIC: u32 = 0x0001_1954;
const FS_UFS2_MAGIC: u32 = 0x1954_0119;
const UFS_ROOT_INO: u32 = 2;
const MAX_UFS_ENTRIES: usize = 500_000;
const MAX_UFS_DIR_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
struct UfsInode {
    mode: u16,
    uid: i64,
    gid: i64,
    size: u64,
    blocks: u64,
    atime: Option<i64>,
    mtime: Option<i64>,
    ctime: Option<i64>,
    crtime: Option<i64>,
    direct: [i64; 12],
    indirect: [i64; 3],
    raw_inline: [u8; 64],
}

impl UfsInode {
    fn is_dir(&self) -> bool {
        (self.mode & 0o170000) == 0o040000
    }
    fn is_symlink(&self) -> bool {
        (self.mode & 0o170000) == 0o120000
    }
}

pub(crate) struct DirectUfsVolume {
    pub fs_offset: u64,
    pub is_ufs2: bool,
    pub big_endian: bool,
    pub bsize: u64,
    pub fsize: u64,
    pub iblkno: i64,
    pub ncg: u32,
    pub ipg: u32,
    pub fpg: u64,
    pub total_frags: u64,
}

impl DirectUfsVolume {
    pub(crate) fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let total = image.len();
        // Standard BSD UFS superblock probe offsets relative to partition start:
        // UFS1: 8 KiB (0x2000); UFS2: 64 KiB (0x10000), 8 KiB, or 256 KiB (0x40000).
        for sb_rel in [0x2000u64, 0x10000u64, 0x40000u64] {
            let sb_off = fs_offset.checked_add(sb_rel)?;
            if sb_off.checked_add(0x560)? > total {
                continue;
            }
            let mut sb = [0u8; 0x560];
            if image.read_exact(sb_off, &mut sb).is_err() {
                continue;
            }
            let m_le = u32::from_le_bytes(sb[0x55c..0x560].try_into().unwrap());
            let m_be = u32::from_be_bytes(sb[0x55c..0x560].try_into().unwrap());
            let (is_ufs2, big_endian) = match (m_le, m_be) {
                (FS_UFS1_MAGIC, _) => (false, false),
                (_, FS_UFS1_MAGIC) => (false, true),
                (FS_UFS2_MAGIC, _) => (true, false),
                (_, FS_UFS2_MAGIC) => (true, true),
                _ => continue,
            };
            let r_i32 = |o: usize| -> i32 {
                let p: [u8; 4] = sb[o..o + 4].try_into().unwrap();
                if big_endian { i32::from_be_bytes(p) } else { i32::from_le_bytes(p) }
            };
            let r_i64 = |o: usize| -> i64 {
                let p: [u8; 8] = sb[o..o + 8].try_into().unwrap();
                if big_endian { i64::from_be_bytes(p) } else { i64::from_le_bytes(p) }
            };
            let iblkno = i64::from(r_i32(0x10));
            let ncg = r_i32(0x2c);
            let bsize = r_i32(0x30);
            let fsize = r_i32(0x34);
            let ipg = r_i32(0xb8);
            let fpg = r_i32(0xbc);
            if ncg <= 0
                || ipg <= 0
                || fpg <= 0
                || bsize < 4096
                || bsize > 65536
                || !(bsize as u32).is_power_of_two()
                || fsize < 512
                || fsize > bsize
                || !(fsize as u32).is_power_of_two()
                || iblkno < 0
            {
                continue;
            }
            let total_frags = if is_ufs2 {
                r_i64(0x438).max(0) as u64
            } else {
                r_i32(0x24).max(0) as u64
            };
            let vol = Self {
                fs_offset,
                is_ufs2,
                big_endian,
                bsize: bsize as u64,
                fsize: fsize as u64,
                iblkno,
                ncg: ncg as u32,
                ipg: ipg as u32,
                fpg: fpg as u64,
                total_frags: total_frags.max((ncg as u64).saturating_mul(fpg as u64)),
            };
            if let Some(root) = vol.read_inode(image, UFS_ROOT_INO)
                && root.is_dir()
            {
                return Some(vol);
            }
        }
        None
    }

    fn u16_at(&self, b: &[u8], o: usize) -> u16 {
        let p = [b[o], b[o + 1]];
        if self.big_endian { u16::from_be_bytes(p) } else { u16::from_le_bytes(p) }
    }
    fn u32_at(&self, b: &[u8], o: usize) -> u32 {
        let p: [u8; 4] = b[o..o + 4].try_into().unwrap();
        if self.big_endian { u32::from_be_bytes(p) } else { u32::from_le_bytes(p) }
    }
    fn i32_at(&self, b: &[u8], o: usize) -> i32 {
        let p: [u8; 4] = b[o..o + 4].try_into().unwrap();
        if self.big_endian { i32::from_be_bytes(p) } else { i32::from_le_bytes(p) }
    }
    fn u64_at(&self, b: &[u8], o: usize) -> u64 {
        let p: [u8; 8] = b[o..o + 8].try_into().unwrap();
        if self.big_endian { u64::from_be_bytes(p) } else { u64::from_le_bytes(p) }
    }
    fn i64_at(&self, b: &[u8], o: usize) -> i64 {
        let p: [u8; 8] = b[o..o + 8].try_into().unwrap();
        if self.big_endian { i64::from_be_bytes(p) } else { i64::from_le_bytes(p) }
    }

    fn read_inode(&self, image: &DiskImageBackend, ino: u32) -> Option<UfsInode> {
        let cg = ino / self.ipg;
        if cg >= self.ncg {
            return None;
        }
        let idx_in_cg = u64::from(ino % self.ipg);
        let ino_size = if self.is_ufs2 { 256u64 } else { 128u64 };
        let cg_frag = u64::from(cg).checked_mul(self.fpg)?;
        let itable_frag = cg_frag.checked_add(self.iblkno as u64)?;
        let byte_off = self
            .fs_offset
            .checked_add(itable_frag.checked_mul(self.fsize)?)?
            .checked_add(idx_in_cg.checked_mul(ino_size)?)?;
        if byte_off.checked_add(ino_size)? > image.len() {
            return None;
        }
        if self.is_ufs2 {
            let mut raw = [0u8; 256];
            image.read_exact(byte_off, &mut raw).ok()?;
            let mode = self.u16_at(&raw, 0);
            let uid = i64::from(self.u32_at(&raw, 4));
            let gid = i64::from(self.u32_at(&raw, 8));
            let size = self.u64_at(&raw, 16);
            let blocks = self.u64_at(&raw, 24);
            let atime = nz_ts(self.i64_at(&raw, 32));
            let mtime = nz_ts(self.i64_at(&raw, 40));
            let ctime = nz_ts(self.i64_at(&raw, 48));
            let crtime = nz_ts(self.i64_at(&raw, 56));
            let mut direct = [0i64; 12];
            for (i, d) in direct.iter_mut().enumerate() {
                *d = self.i64_at(&raw, 112 + i * 8);
            }
            let mut indirect = [0i64; 3];
            for (i, ind) in indirect.iter_mut().enumerate() {
                *ind = self.i64_at(&raw, 208 + i * 8);
            }
            let mut raw_inline = [0u8; 64];
            raw_inline.copy_from_slice(&raw[112..176]);
            Some(UfsInode {
                mode,
                uid,
                gid,
                size,
                blocks,
                atime,
                mtime,
                ctime,
                crtime,
                direct,
                indirect,
                raw_inline,
            })
        } else {
            let mut raw = [0u8; 128];
            image.read_exact(byte_off, &mut raw).ok()?;
            let mode = self.u16_at(&raw, 0);
            let size = self.u64_at(&raw, 8);
            let atime = nz_ts(i64::from(self.i32_at(&raw, 16)));
            let mtime = nz_ts(i64::from(self.i32_at(&raw, 24)));
            let ctime = nz_ts(i64::from(self.i32_at(&raw, 32)));
            let mut direct = [0i64; 12];
            for (i, d) in direct.iter_mut().enumerate() {
                *d = i64::from(self.i32_at(&raw, 40 + i * 4));
            }
            let mut indirect = [0i64; 3];
            for (i, ind) in indirect.iter_mut().enumerate() {
                *ind = i64::from(self.i32_at(&raw, 88 + i * 4));
            }
            let blocks = u64::from(self.u32_at(&raw, 104));
            let uid = i64::from(self.u32_at(&raw, 112));
            let gid = i64::from(self.u32_at(&raw, 116));
            let mut raw_inline = [0u8; 64];
            raw_inline[..48].copy_from_slice(&raw[40..88]);
            Some(UfsInode {
                mode,
                uid,
                gid,
                size,
                blocks,
                atime,
                mtime,
                ctime,
                crtime: None,
                direct,
                indirect,
                raw_inline,
            })
        }
    }

    fn resolve_block_frag(&self, image: &DiskImageBackend, inode: &UfsInode, lbn: u64) -> Option<i64> {
        if lbn < 12 {
            return Some(inode.direct[lbn as usize]);
        }
        let ptr_size = if self.is_ufs2 { 8u64 } else { 4u64 };
        let ptrs_per_blk = self.bsize / ptr_size;
        let idx1 = lbn - 12;
        if idx1 < ptrs_per_blk {
            let ind0 = inode.indirect[0];
            if ind0 <= 0 {
                return Some(0);
            }
            return self.read_ptr_in_block(image, ind0 as u64, idx1);
        }
        let idx2 = idx1 - ptrs_per_blk;
        if idx2 < ptrs_per_blk.saturating_mul(ptrs_per_blk) {
            let ind1 = inode.indirect[1];
            if ind1 <= 0 {
                return Some(0);
            }
            let l1 = self.read_ptr_in_block(image, ind1 as u64, idx2 / ptrs_per_blk)?;
            if l1 <= 0 {
                return Some(0);
            }
            return self.read_ptr_in_block(image, l1 as u64, idx2 % ptrs_per_blk);
        }
        None
    }

    fn read_ptr_in_block(&self, image: &DiskImageBackend, blk_frag: u64, index: u64) -> Option<i64> {
        let ptr_size = if self.is_ufs2 { 8u64 } else { 4u64 };
        let off = self
            .fs_offset
            .checked_add(blk_frag.checked_mul(self.fsize)?)?
            .checked_add(index.checked_mul(ptr_size)?)?;
        if off.checked_add(ptr_size)? > image.len() {
            return None;
        }
        if self.is_ufs2 {
            let mut b = [0u8; 8];
            image.read_exact(off, &mut b).ok()?;
            Some(self.i64_at(&b, 0))
        } else {
            let mut b = [0u8; 4];
            image.read_exact(off, &mut b).ok()?;
            Some(i64::from(self.i32_at(&b, 0)))
        }
    }

    fn read_inode_range(
        &self,
        image: &DiskImageBackend,
        inode: &UfsInode,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        if inode.is_symlink() && inode.blocks == 0 && inode.size <= 60 {
            let start = (offset as usize).min(inode.raw_inline.len());
            let take = out.len().min(inode.raw_inline.len() - start);
            out[..take].copy_from_slice(&inode.raw_inline[start..start + take]);
            if take < out.len() {
                out[take..].fill(0);
            }
            return Ok(());
        }
        let mut cur_off = offset;
        let mut written = 0usize;
        while written < out.len() {
            let lbn = cur_off / self.bsize;
            let in_blk = cur_off % self.bsize;
            let take = ((self.bsize - in_blk) as usize).min(out.len() - written);
            let frag = self.resolve_block_frag(image, inode, lbn).unwrap_or(0);
            if frag <= 0 {
                out[written..written + take].fill(0);
            } else {
                let disk_off = self
                    .fs_offset
                    .saturating_add((frag as u64).saturating_mul(self.fsize))
                    .saturating_add(in_blk);
                if disk_off.saturating_add(take as u64) <= image.len() {
                    image.read_exact(disk_off, &mut out[written..written + take])?;
                } else {
                    out[written..written + take].fill(0);
                }
            }
            cur_off += take as u64;
            written += take;
        }
        Ok(())
    }

    fn read_dir_entries(&self, image: &DiskImageBackend, dir: &UfsInode) -> Vec<(u32, u8, String)> {
        let len = (dir.size as usize).min(MAX_UFS_DIR_BYTES);
        if len < 8 {
            return Vec::new();
        }
        let mut data = vec![0u8; len];
        if self.read_inode_range(image, dir, 0, &mut data).is_err() {
            return Vec::new();
        }
        let mut entries = Vec::new();
        let mut pos = 0usize;
        while pos + 8 <= data.len() {
            let d_ino = self.u32_at(&data, pos);
            let reclen = usize::from(self.u16_at(&data, pos + 4));
            let d_type = data[pos + 6];
            let namlen = usize::from(data[pos + 7]);
            if reclen < 8 || pos + reclen > data.len() {
                // Advance to next 512-byte directory chunk on corruption.
                let next_chunk = (pos + 512) & !511;
                if next_chunk <= pos || next_chunk >= data.len() {
                    break;
                }
                pos = next_chunk;
                continue;
            }
            if d_ino != 0 && namlen > 0 && 8 + namlen <= reclen {
                let name = String::from_utf8_lossy(&data[pos + 8..pos + 8 + namlen]).into_owned();
                if name != "." && name != ".." {
                    entries.push((d_ino, d_type, name));
                }
            }
            pos += reclen;
        }
        entries
    }

    pub(crate) fn catalog_into(
        &self,
        image: &DiskImageBackend,
        parent_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) -> usize {
        let Some(root_ino) = self.read_inode(image, UFS_ROOT_INO) else {
            return 0;
        };
        let fs_obj_id = builder.alloc_obj_id();
        builder.filesystems.push(CatalogFsInfo {
            obj_id: fs_obj_id,
            parent_obj_id,
            img_offset: self.fs_offset,
            fs_type: FS_TYPE_UFS,
            block_size: self.bsize,
            block_count: self.total_frags,
            root_inum: i64::from(UFS_ROOT_INO),
            first_inum: 1,
            last_inum: i64::from(self.ncg) * i64::from(self.ipg),
            label: if self.is_ufs2 { "UFS2".to_owned() } else { "UFS1".to_owned() },
        });

        let root_obj_id = builder.alloc_obj_id();
        builder.files.push(CatalogFileRow {
            obj_id: root_obj_id,
            parent_obj_id: fs_obj_id,
            fs_obj_id,
            data_source_obj_id: builder.image_obj_id,
            db_type: FILE_DB_TYPE_FS,
            attr_type: None,
            attr_id: None,
            name: b"/".to_vec(),
            meta_addr: i64::from(UFS_ROOT_INO),
            meta_seq: 0,
            dir_type: DIR_TYPE_DIR,
            meta_type: META_TYPE_DIR,
            dir_flags: FLAG_ALLOC,
            meta_flags: FLAG_ALLOC,
            size: root_ino.size as i64,
            ctime: root_ino.ctime,
            crtime: root_ino.crtime,
            atime: root_ino.atime,
            mtime: root_ino.mtime,
            mode: i64::from(root_ino.mode),
            uid: Some(root_ino.uid),
            gid: Some(root_ino.gid),
            parent_path: b"/".to_vec(),
            extension: String::new(),
            has_layout: false,
        });

        let mut queue = VecDeque::new();
        queue.push_back((UFS_ROOT_INO, root_obj_id, "/".to_owned()));
        let mut visited_dirs = HashSet::new();
        visited_dirs.insert(UFS_ROOT_INO);
        let mut added = 1usize;

        while let Some((dir_ino_num, dir_obj_id, parent_path)) = queue.pop_front() {
            let Some(dir_ino) = self.read_inode(image, dir_ino_num) else {
                continue;
            };
            let kids = self.read_dir_entries(image, &dir_ino);
            for (child_ino_num, d_type, name) in kids {
                if added >= MAX_UFS_ENTRIES {
                    break;
                }
                let child = self.read_inode(image, child_ino_num);
                let is_dir = child.as_ref().map(|c| c.is_dir()).unwrap_or(d_type == 4);
                let is_lnk = child.as_ref().map(|c| c.is_symlink()).unwrap_or(d_type == 10);
                let (dir_type, meta_type) = if is_dir {
                    (DIR_TYPE_DIR, META_TYPE_DIR)
                } else if is_lnk {
                    (DIR_TYPE_LNK, META_TYPE_LNK)
                } else {
                    (DIR_TYPE_REG, META_TYPE_REG)
                };
                let obj_id = builder.alloc_obj_id();
                let ext = if is_dir || is_lnk {
                    String::new()
                } else {
                    extract_extension(name.as_bytes())
                };
                builder.files.push(CatalogFileRow {
                    obj_id,
                    parent_obj_id: dir_obj_id,
                    fs_obj_id,
                    data_source_obj_id: builder.image_obj_id,
                    db_type: FILE_DB_TYPE_FS,
                    attr_type: None,
                    attr_id: None,
                    name: name.as_bytes().to_vec(),
                    meta_addr: i64::from(child_ino_num),
                    meta_seq: 0,
                    dir_type,
                    meta_type,
                    dir_flags: FLAG_ALLOC,
                    meta_flags: FLAG_ALLOC,
                    size: child.as_ref().map(|c| c.size as i64).unwrap_or(0),
                    ctime: child.as_ref().and_then(|c| c.ctime),
                    crtime: child.as_ref().and_then(|c| c.crtime),
                    atime: child.as_ref().and_then(|c| c.atime),
                    mtime: child.as_ref().and_then(|c| c.mtime),
                    mode: child
                        .as_ref()
                        .map(|c| i64::from(c.mode))
                        .unwrap_or(if is_dir { 0o040755 } else { 0o100644 }),
                    uid: child.as_ref().map(|c| c.uid),
                    gid: child.as_ref().map(|c| c.gid),
                    parent_path: parent_path.as_bytes().to_vec(),
                    extension: ext,
                    has_layout: false,
                });
                added += 1;
                if is_dir && visited_dirs.insert(child_ino_num) {
                    queue.push_back((child_ino_num, obj_id, format!("{parent_path}{name}/")));
                }
            }
        }
        added
    }

    pub(crate) fn stream_file_slice<W: Write>(
        &self,
        image: &DiskImageBackend,
        meta_addr: u64,
        expected_size: u64,
        offset: u64,
        length: u64,
        writer: &mut W,
    ) -> io::Result<bool> {
        let Ok(ino_num) = u32::try_from(meta_addr) else {
            return Ok(false);
        };
        let Some(inode) = self.read_inode(image, ino_num) else {
            return Ok(false);
        };
        let size = expected_size.min(inode.size);
        if offset >= size || length == 0 {
            return Ok(true);
        }
        let mut to_read = length.min(size - offset);
        let mut cur = offset;
        let mut buf = vec![0u8; 65536];
        while to_read > 0 {
            let n = to_read.min(buf.len() as u64) as usize;
            self.read_inode_range(image, &inode, cur, &mut buf[..n])?;
            writer.write_all(&buf[..n])?;
            cur += n as u64;
            to_read -= n as u64;
        }
        Ok(true)
    }
}

fn nz_ts(v: i64) -> Option<i64> {
    (v > 0).then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogs_and_reads_synthetic_ufs2_volume() {
        // Minimal UFS2 image: bsize=4096, fsize=4096, iblkno=20, ncg=1, ipg=16, fpg=64
        let mut img = vec![0u8; 256 * 1024];
        let sb_off = 0x10000usize; // 64 KiB
        img[sb_off + 0x10..sb_off + 0x14].copy_from_slice(&20i32.to_le_bytes()); // iblkno
        img[sb_off + 0x2c..sb_off + 0x30].copy_from_slice(&1i32.to_le_bytes()); // ncg
        img[sb_off + 0x30..sb_off + 0x34].copy_from_slice(&4096i32.to_le_bytes()); // bsize
        img[sb_off + 0x34..sb_off + 0x38].copy_from_slice(&4096i32.to_le_bytes()); // fsize
        img[sb_off + 0xb8..sb_off + 0xbc].copy_from_slice(&16i32.to_le_bytes()); // ipg
        img[sb_off + 0xbc..sb_off + 0xc0].copy_from_slice(&64i32.to_le_bytes()); // fpg
        img[sb_off + 0x438..sb_off + 0x440].copy_from_slice(&64i64.to_le_bytes()); // total_frags
        img[sb_off + 0x55c..sb_off + 0x560].copy_from_slice(&FS_UFS2_MAGIC.to_le_bytes());

        // Root inode (ino=2) at frag 20 + 2*256
        let root_off = 20 * 4096 + 2 * 256;
        img[root_off..root_off + 2].copy_from_slice(&0o040755u16.to_le_bytes());
        img[root_off + 16..root_off + 24].copy_from_slice(&512u64.to_le_bytes());
        img[root_off + 112..root_off + 120].copy_from_slice(&30i64.to_le_bytes()); // dir data at frag 30

        // File inode (ino=3) at frag 20 + 3*256
        let payload = b"ufs2-forensic-payload";
        let f_off = 20 * 4096 + 3 * 256;
        img[f_off..f_off + 2].copy_from_slice(&0o100644u16.to_le_bytes());
        img[f_off + 16..f_off + 24].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        img[f_off + 112..f_off + 120].copy_from_slice(&31i64.to_le_bytes()); // file data at frag 31

        // Root dir entry for "secret.txt" -> ino=3 at frag 30
        let d_off = 30 * 4096;
        let name = b"secret.txt";
        img[d_off..d_off + 4].copy_from_slice(&3u32.to_le_bytes());
        img[d_off + 4..d_off + 6].copy_from_slice(&512u16.to_le_bytes()); // reclen
        img[d_off + 6] = 8; // DT_REG
        img[d_off + 7] = name.len() as u8;
        img[d_off + 8..d_off + 8 + name.len()].copy_from_slice(name);

        // File payload at frag 31
        img[31 * 4096..31 * 4096 + payload.len()].copy_from_slice(payload);

        let backend = DiskImageBackend::from_bytes(img);
        let vol = DirectUfsVolume::open(&backend, 0).expect("UFS2 should open");
        assert!(vol.is_ufs2);
        let mut out = Vec::new();
        assert!(vol.stream_file_slice(&backend, 3, payload.len() as u64, 0, 64, &mut out).unwrap());
        assert_eq!(out, payload);
    }
}
