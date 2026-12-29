//! Pure-Rust IoT & embedded firmware filesystem catalogers:
//! - **RomFS** (`-rom1fs-`, big-endian)
//! - **CramFS** (`0x28cd3d45`, LE & BE, zlib-compressed 4 KiB pages)
//! - **JFFS2** (`0x1985`, LE & BE, raw / zero / rtime / zlib inode decompression)
//! - **ESP32 Flash Partition Table** (`0xAA 0x50` at `0x8000`/`0x9000`/`0xA000`/`0x10000`)

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Write};

use flate2::read::ZlibDecoder;

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_LNK, DIR_TYPE_REG, FILE_DB_TYPE_FS,
    FLAG_ALLOC, FS_TYPE_CRAMFS, FS_TYPE_ESP32, FS_TYPE_JFFS2, FS_TYPE_ROMFS, META_TYPE_DIR,
    META_TYPE_LNK, META_TYPE_REG, NativeCatalogBuilder,
};

const MAX_IOT_IMAGE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_IOT_ENTRIES: usize = 32_768;
const MAX_IOT_FILE_BYTES: usize = 32 * 1024 * 1024;

#[inline]
fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
#[inline]
fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}
#[inline]
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
#[inline]
fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IotFsKind {
    Romfs,
    Cramfs,
    Jffs2,
    Esp32Flash,
}

#[derive(Clone)]
struct IotEntry {
    meta_addr: u64,
    parent_path: String,
    name: String,
    is_dir: bool,
    is_symlink: bool,
    mode: i64,
    uid: Option<i64>,
    gid: Option<i64>,
    mtime: Option<i64>,
    data: Vec<u8>,
}

pub(crate) struct DirectIotVolume {
    pub fs_offset: u64,
    pub kind: IotFsKind,
    entries: Vec<IotEntry>,
}

impl DirectIotVolume {
    pub(crate) fn kind_name(&self) -> &'static str {
        match self.kind {
            IotFsKind::Romfs => "RomFS",
            IotFsKind::Cramfs => "CramFS",
            IotFsKind::Jffs2 => "JFFS2",
            IotFsKind::Esp32Flash => "ESP32 Flash",
        }
    }

    pub(crate) fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let total = image.len();
        if fs_offset >= total || total.saturating_sub(fs_offset) < 64 {
            return None;
        }
        let mut head = [0u8; 64];
        image.read_exact(fs_offset, &mut head).ok()?;

        // 1. RomFS (`-rom1fs-`)
        if &head[0..8] == b"-rom1fs-" {
            return Self::open_romfs(image, fs_offset);
        }

        // 2. CramFS (`0x28cd3d45` LE or BE)
        let magic_le = le32(&head, 0);
        let magic_be = be32(&head, 0);
        if (magic_le == 0x28cd_3d45 || magic_be == 0x28cd_3d45)
            && &head[16..32] == b"Compressed ROMFS"
        {
            return Self::open_cramfs(image, fs_offset, magic_be == 0x28cd_3d45);
        }

        // 3. JFFS2 (`0x1985` LE or BE)
        let j_le = le16(&head, 0);
        let j_be = be16(&head, 0);
        if j_le == 0x1985 || j_be == 0x1985 {
            let nodetype = if j_le == 0x1985 {
                le16(&head, 2)
            } else {
                be16(&head, 2)
            };
            if matches!(nodetype, 0xE001 | 0xE002 | 0x2003 | 0x2004 | 0xE006) {
                return Self::open_jffs2(image, fs_offset, j_be == 0x1985);
            }
        }

        // 4. ESP32 Flash Image (only probed at offset 0)
        if fs_offset == 0 {
            if let Some(vol) = Self::open_esp32(image) {
                return Some(vol);
            }
        }
        None
    }

    fn open_romfs(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let avail = image.len().saturating_sub(fs_offset).min(MAX_IOT_IMAGE_BYTES) as usize;
        let mut raw = vec![0u8; avail];
        image.read_exact(fs_offset, &mut raw).ok()?;
        if raw.len() < 32 || &raw[0..8] != b"-rom1fs-" {
            return None;
        }
        let full_size = be32(&raw, 8) as usize;
        if full_size < 32 || full_size > raw.len() {
            return None;
        }
        let vol_name_end = raw[16..full_size].iter().position(|&b| b == 0)?;
        let first_hdr = (16 + vol_name_end + 1 + 15) & !15;

        let mut entries = Vec::new();
        let mut visited = std::collections::HashSet::new();
        let mut next_meta = 2u64;
        walk_romfs(
            &raw[..full_size],
            first_hdr,
            "/",
            &mut visited,
            &mut next_meta,
            &mut entries,
        );
        if entries.is_empty() {
            return None;
        }
        Some(Self {
            fs_offset,
            kind: IotFsKind::Romfs,
            entries,
        })
    }

    fn open_cramfs(image: &DiskImageBackend, fs_offset: u64, big_endian: bool) -> Option<Self> {
        let avail = image.len().saturating_sub(fs_offset).min(MAX_IOT_IMAGE_BYTES) as usize;
        let mut raw = vec![0u8; avail];
        image.read_exact(fs_offset, &mut raw).ok()?;
        if raw.len() < 76 {
            return None;
        }
        let r32 = |o: usize| if big_endian { be32(&raw, o) } else { le32(&raw, o) };
        let fs_size = r32(4) as usize;
        if fs_size < 76 || fs_size > raw.len() {
            return None;
        }
        let root_inode = parse_cramfs_inode(&raw[64..76], big_endian);
        let mut entries = Vec::new();
        let mut next_meta = 2u64;
        walk_cramfs(
            &raw[..fs_size],
            root_inode.offset,
            root_inode.size,
            "/",
            big_endian,
            0,
            &mut next_meta,
            &mut entries,
        );
        if entries.is_empty() {
            return None;
        }
        Some(Self {
            fs_offset,
            kind: IotFsKind::Cramfs,
            entries,
        })
    }

    fn open_jffs2(image: &DiskImageBackend, fs_offset: u64, big_endian: bool) -> Option<Self> {
        let avail = image.len().saturating_sub(fs_offset).min(MAX_IOT_IMAGE_BYTES) as usize;
        let mut raw = vec![0u8; avail];
        image.read_exact(fs_offset, &mut raw).ok()?;

        let r16 = |o: usize| if big_endian { be16(&raw, o) } else { le16(&raw, o) };
        let r32 = |o: usize| if big_endian { be32(&raw, o) } else { le32(&raw, o) };

        struct Dirent {
            version: u32,
            ino: u32,
            dtype: u8,
            name: String,
        }
        struct InodeChunk {
            version: u32,
            offset: usize,
            dsize: usize,
            isize_val: usize,
            mode: u32,
            uid: u16,
            gid: u16,
            mtime: u32,
            compr: u8,
            payload: Vec<u8>,
        }

        // (pino, name) -> Dirent with highest version
        let mut dirents: HashMap<(u32, String), Dirent> = HashMap::new();
        let mut inodes: BTreeMap<u32, Vec<InodeChunk>> = BTreeMap::new();

        let mut pos = 0usize;
        while pos + 12 <= raw.len() {
            if r16(pos) != 0x1985 {
                pos += 4;
                continue;
            }
            let nodetype = r16(pos + 2);
            let totlen = r32(pos + 4) as usize;
            if totlen < 12 || pos + totlen > raw.len() {
                pos += 4;
                continue;
            }
            match nodetype {
                // JFFS2_NODETYPE_DIRENT
                0xE001 if totlen >= 40 => {
                    let pino = r32(pos + 12);
                    let version = r32(pos + 16);
                    let ino = r32(pos + 20);
                    let nsize = raw[pos + 28] as usize;
                    let dtype = raw[pos + 29];
                    if 40 + nsize <= totlen && nsize > 0 {
                        let name = String::from_utf8_lossy(&raw[pos + 40..pos + 40 + nsize])
                            .into_owned();
                        let key = (pino, name.clone());
                        match dirents.get(&key) {
                            Some(prev) if prev.version >= version => {}
                            _ => {
                                dirents.insert(
                                    key,
                                    Dirent {
                                        version,
                                        ino,
                                        dtype,
                                        name,
                                    },
                                );
                            }
                        }
                    }
                }
                // JFFS2_NODETYPE_INODE
                0xE002 if totlen >= 68 => {
                    let ino = r32(pos + 12);
                    let version = r32(pos + 16);
                    let mode = r32(pos + 20);
                    let uid = r16(pos + 24);
                    let gid = r16(pos + 26);
                    let isize_val = r32(pos + 28) as usize;
                    let mtime = r32(pos + 36);
                    let offset = r32(pos + 44) as usize;
                    let csize = r32(pos + 48) as usize;
                    let dsize = r32(pos + 52) as usize;
                    let compr = raw[pos + 56];
                    if 68 + csize <= totlen && isize_val <= MAX_IOT_FILE_BYTES {
                        inodes.entry(ino).or_default().push(InodeChunk {
                            version,
                            offset,
                            dsize,
                            isize_val,
                            mode,
                            uid,
                            gid,
                            mtime,
                            compr,
                            payload: raw[pos + 68..pos + 68 + csize].to_vec(),
                        });
                    }
                }
                _ => {}
            }
            pos = (pos + totlen + 3) & !3;
        }

        if dirents.is_empty() {
            return None;
        }

        // Group live dirents (ino != 0) by parent inode.
        let mut children: HashMap<u32, Vec<&Dirent>> = HashMap::new();
        for d in dirents.values() {
            if d.ino != 0 {
                children.entry(0).or_default(); // ensure map initialized
            }
        }
        for ((pino, _), d) in &dirents {
            if d.ino != 0 {
                children.entry(*pino).or_default().push(d);
            }
        }

        let mut entries = Vec::new();
        let mut queue = std::collections::VecDeque::new();
        queue.push_back((1u32, "/".to_owned()));
        let mut seen_dirs = std::collections::HashSet::new();
        seen_dirs.insert(1u32);

        while let Some((dir_ino, parent_path)) = queue.pop_front() {
            if entries.len() >= MAX_IOT_ENTRIES {
                break;
            }
            let Some(kids) = children.get(&dir_ino) else {
                continue;
            };
            let mut sorted = kids.clone();
            sorted.sort_by(|a, b| a.name.cmp(&b.name));
            for d in sorted {
                if entries.len() >= MAX_IOT_ENTRIES {
                    break;
                }
                let is_dir = d.dtype == 4;
                let is_symlink = d.dtype == 10;
                let (mode, uid, gid, mtime, data) = if let Some(chunks) = inodes.get(&d.ino) {
                    let mut sorted_chunks: Vec<&InodeChunk> = chunks.iter().collect();
                    sorted_chunks.sort_by_key(|c| c.version);
                    let latest = sorted_chunks.last().copied().unwrap();
                    let final_len = latest.isize_val.min(MAX_IOT_FILE_BYTES);
                    let mut buf = if is_dir { Vec::new() } else { vec![0u8; final_len] };
                    if !is_dir {
                        for c in &sorted_chunks {
                            let decoded = jffs2_decompress(c.compr, &c.payload, c.dsize);
                            if let Some(dec) = decoded {
                                let end = c.offset.saturating_add(dec.len()).min(buf.len());
                                if c.offset < end {
                                    buf[c.offset..end].copy_from_slice(&dec[..end - c.offset]);
                                }
                            }
                        }
                    }
                    (
                        latest.mode as i64,
                        Some(i64::from(latest.uid)),
                        Some(i64::from(latest.gid)),
                        Some(i64::from(latest.mtime)),
                        buf,
                    )
                } else {
                    (
                        if is_dir { 0o040755 } else { 0o100644 },
                        Some(0),
                        Some(0),
                        None,
                        Vec::new(),
                    )
                };
                entries.push(IotEntry {
                    meta_addr: u64::from(d.ino) + 1,
                    parent_path: parent_path.clone(),
                    name: d.name.clone(),
                    is_dir,
                    is_symlink,
                    mode,
                    uid,
                    gid,
                    mtime,
                    data,
                });
                if is_dir && seen_dirs.insert(d.ino) {
                    queue.push_back((d.ino, format!("{parent_path}{}/", d.name)));
                }
            }
        }

        if entries.is_empty() {
            return None;
        }
        Some(Self {
            fs_offset,
            kind: IotFsKind::Jffs2,
            entries,
        })
    }

    fn open_esp32(image: &DiskImageBackend) -> Option<Self> {
        let total = image.len();
        if total < 0x9000 || total > MAX_IOT_IMAGE_BYTES {
            return None;
        }
        let mut entries = Vec::new();
        let mut next_meta = 2u64;

        // Probe standard ESP-IDF partition table offsets.
        let mut found_pt = false;
        for &pt_off in &[0x8000u64, 0x9000, 0xA000, 0x10000] {
            if pt_off + 96 > total {
                continue;
            }
            let mut tbl = [0u8; 3072];
            let read_len = total.saturating_sub(pt_off).min(tbl.len() as u64) as usize;
            if image.read_exact(pt_off, &mut tbl[..read_len]).is_err() {
                continue;
            }
            let mut parts = Vec::new();
            for i in 0..(read_len / 32) {
                let rec = &tbl[i * 32..(i + 1) * 32];
                if rec[0..2] != [0xAA, 0x50] {
                    break;
                }
                let p_off = le32(rec, 4) as u64;
                let p_sz = le32(rec, 8) as u64;
                let name_bytes = rec[12..28].split(|&b| b == 0).next().unwrap_or(&[]);
                if name_bytes.is_empty()
                    || !name_bytes
                        .iter()
                        .all(|&b| b.is_ascii_graphic() || b == b' ')
                    || p_sz == 0
                    || p_off.saturating_add(p_sz) > total
                {
                    parts.clear();
                    break;
                }
                let name = String::from_utf8_lossy(name_bytes).trim().to_owned();
                parts.push((name, p_off, p_sz));
            }
            if !parts.is_empty() {
                found_pt = true;
                entries.push(IotEntry {
                    meta_addr: next_meta,
                    parent_path: "/".to_owned(),
                    name: "partitions".to_owned(),
                    is_dir: true,
                    is_symlink: false,
                    mode: 0o040755,
                    uid: Some(0),
                    gid: Some(0),
                    mtime: None,
                    data: Vec::new(),
                });
                next_meta += 1;

                // Expose the bootloader at 0x1000 if ESP32 image magic 0xE9 is present.
                let mut bl_hdr = [0u8; 4];
                if image.read_exact(0x1000, &mut bl_hdr).is_ok()
                    && bl_hdr[0] == 0xE9
                    && pt_off > 0x1000
                {
                    let bl_len = (pt_off - 0x1000) as usize;
                    let mut data = vec![0u8; bl_len];
                    if image.read_exact(0x1000, &mut data).is_ok() {
                        entries.push(IotEntry {
                            meta_addr: next_meta,
                            parent_path: "/".to_owned(),
                            name: "bootloader.bin".to_owned(),
                            is_dir: false,
                            is_symlink: false,
                            mode: 0o100644,
                            uid: Some(0),
                            gid: Some(0),
                            mtime: None,
                            data,
                        });
                        next_meta += 1;
                    }
                }

                for (name, p_off, p_sz) in parts {
                    let mut data = vec![0u8; (p_sz as usize).min(MAX_IOT_FILE_BYTES)];
                    if image.read_exact(p_off, &mut data).is_ok() {
                        entries.push(IotEntry {
                            meta_addr: next_meta,
                            parent_path: "/partitions/".to_owned(),
                            name: format!("{name}.bin"),
                            is_dir: false,
                            is_symlink: false,
                            mode: 0o100644,
                            uid: Some(0),
                            gid: Some(0),
                            mtime: None,
                            data,
                        });
                        next_meta += 1;
                    }
                }
                break;
            }
        }

        if !found_pt {
            return None;
        }
        Some(Self {
            fs_offset: 0,
            kind: IotFsKind::Esp32Flash,
            entries,
        })
    }

    pub(crate) fn catalog_into(
        &self,
        _image: &DiskImageBackend,
        parent_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) -> usize {
        let fs_type = match self.kind {
            IotFsKind::Romfs => FS_TYPE_ROMFS,
            IotFsKind::Cramfs => FS_TYPE_CRAMFS,
            IotFsKind::Jffs2 => FS_TYPE_JFFS2,
            IotFsKind::Esp32Flash => FS_TYPE_ESP32,
        };
        let fs_obj_id = builder.alloc_obj_id();
        builder.filesystems.push(CatalogFsInfo {
            obj_id: fs_obj_id,
            parent_obj_id,
            img_offset: self.fs_offset,
            fs_type,
            block_size: 4096,
            block_count: self.entries.len() as u64,
            root_inum: 1,
            first_inum: 1,
            last_inum: self
                .entries
                .iter()
                .map(|e| e.meta_addr as i64)
                .max()
                .unwrap_or(2),
            label: self.kind_name().to_owned(),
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
            meta_addr: 1,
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
            mode: 0o040755,
            uid: Some(0),
            gid: Some(0),
            parent_path: b"/".to_vec(),
            extension: String::new(),
            has_layout: false,
        });

        let mut path_to_obj = HashMap::<String, i64>::new();
        path_to_obj.insert("/".to_owned(), root_obj_id);
        let mut added = 1usize;

        for e in &self.entries {
            let parent_id = path_to_obj
                .get(&e.parent_path)
                .copied()
                .unwrap_or(root_obj_id);
            let obj_id = builder.alloc_obj_id();
            if e.is_dir {
                path_to_obj.insert(format!("{}{}/", e.parent_path, e.name), obj_id);
            }
            let (dir_type, meta_type) = if e.is_dir {
                (DIR_TYPE_DIR, META_TYPE_DIR)
            } else if e.is_symlink {
                (DIR_TYPE_LNK, META_TYPE_LNK)
            } else {
                (DIR_TYPE_REG, META_TYPE_REG)
            };
            let ext = if e.is_dir {
                String::new()
            } else {
                e.name
                    .rsplit_once('.')
                    .map(|(_, s)| s.to_ascii_lowercase())
                    .unwrap_or_default()
            };
            builder.files.push(CatalogFileRow {
                obj_id,
                parent_obj_id: parent_id,
                fs_obj_id,
                data_source_obj_id: builder.image_obj_id,
                db_type: FILE_DB_TYPE_FS,
                attr_type: None,
                attr_id: None,
                name: e.name.as_bytes().to_vec(),
                meta_addr: e.meta_addr as i64,
                meta_seq: 0,
                dir_type,
                meta_type,
                dir_flags: FLAG_ALLOC,
                meta_flags: FLAG_ALLOC,
                size: e.data.len() as i64,
                ctime: e.mtime,
                crtime: None,
                atime: e.mtime,
                mtime: e.mtime,
                mode: e.mode,
                uid: e.uid,
                gid: e.gid,
                parent_path: e.parent_path.as_bytes().to_vec(),
                extension: ext,
                has_layout: false,
            });
            added += 1;
        }
        added
    }

    pub(crate) fn stream_file_slice<W: Write>(
        &self,
        _image: &DiskImageBackend,
        meta_addr: u64,
        expected_size: u64,
        offset: u64,
        length: u64,
        writer: &mut W,
    ) -> io::Result<bool> {
        let Some(entry) = self.entries.iter().find(|e| e.meta_addr == meta_addr) else {
            return Ok(false);
        };
        let size = expected_size.min(entry.data.len() as u64);
        if offset >= size {
            return Ok(true);
        }
        let end = offset.saturating_add(length).min(size) as usize;
        writer.write_all(&entry.data[offset as usize..end])?;
        Ok(true)
    }
}

fn walk_romfs(
    raw: &[u8],
    mut off: usize,
    parent_path: &str,
    visited: &mut std::collections::HashSet<usize>,
    next_meta: &mut u64,
    out: &mut Vec<IotEntry>,
) {
    while off != 0 && off + 16 <= raw.len() && out.len() < MAX_IOT_ENTRIES {
        if !visited.insert(off) {
            break;
        }
        let next_field = be32(raw, off) as usize;
        let next_off = next_field & !0xF;
        let ftype = next_field & 0x7;
        let spec_info = be32(raw, off + 4) as usize;
        let size = be32(raw, off + 8) as usize;
        let Some(nul) = raw[off + 16..].iter().position(|&b| b == 0) else {
            break;
        };
        let name = String::from_utf8_lossy(&raw[off + 16..off + 16 + nul]).into_owned();
        let data_off = (off + 16 + nul + 1 + 15) & !15;
        if name != "." && name != ".." && !name.is_empty() {
            let meta = *next_meta;
            *next_meta += 1;
            let is_dir = ftype == 1;
            let is_symlink = ftype == 3;
            let data = if !is_dir && data_off + size <= raw.len() && size <= MAX_IOT_FILE_BYTES {
                raw[data_off..data_off + size].to_vec()
            } else {
                Vec::new()
            };
            out.push(IotEntry {
                meta_addr: meta,
                parent_path: parent_path.to_owned(),
                name: name.clone(),
                is_dir,
                is_symlink,
                mode: if is_dir {
                    0o040755
                } else if is_symlink {
                    0o120777
                } else {
                    0o100644
                },
                uid: Some(0),
                gid: Some(0),
                mtime: None,
                data,
            });
            if is_dir && spec_info != 0 && spec_info < raw.len() {
                walk_romfs(
                    raw,
                    spec_info,
                    &format!("{parent_path}{name}/"),
                    visited,
                    next_meta,
                    out,
                );
            }
        }
        off = next_off;
    }
}

struct CramfsInode {
    mode: u16,
    uid: u16,
    size: usize,
    gid: u8,
    namelen: usize,
    offset: usize,
}

fn parse_cramfs_inode(b: &[u8], big_endian: bool) -> CramfsInode {
    let mode = if big_endian { be16(b, 0) } else { le16(b, 0) };
    let uid = if big_endian { be16(b, 2) } else { le16(b, 2) };
    let w1 = if big_endian { be32(b, 4) } else { le32(b, 4) };
    let w2 = if big_endian { be32(b, 8) } else { le32(b, 8) };
    let (size, gid, namelen, offset) = if big_endian {
        (
            ((w1 >> 8) & 0x00ff_ffff) as usize,
            (w1 & 0xff) as u8,
            ((w2 >> 26) & 0x3f) as usize * 4,
            (w2 & 0x03ff_ffff) as usize * 4,
        )
    } else {
        (
            (w1 & 0x00ff_ffff) as usize,
            ((w1 >> 24) & 0xff) as u8,
            (w2 & 0x3f) as usize * 4,
            ((w2 >> 6) & 0x03ff_ffff) as usize * 4,
        )
    };
    CramfsInode {
        mode,
        uid,
        size,
        gid,
        namelen,
        offset,
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_cramfs(
    raw: &[u8],
    dir_off: usize,
    dir_size: usize,
    parent_path: &str,
    big_endian: bool,
    depth: usize,
    next_meta: &mut u64,
    out: &mut Vec<IotEntry>,
) {
    if depth > 32 || dir_off + dir_size > raw.len() {
        return;
    }
    let mut pos = dir_off;
    let end = dir_off + dir_size;
    while pos + 12 <= end && out.len() < MAX_IOT_ENTRIES {
        let ino = parse_cramfs_inode(&raw[pos..pos + 12], big_endian);
        pos += 12;
        if ino.namelen == 0 || pos + ino.namelen > end {
            break;
        }
        let name = String::from_utf8_lossy(&raw[pos..pos + ino.namelen])
            .trim_end_matches('\0')
            .to_owned();
        pos += ino.namelen;
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let ftype = ino.mode & 0o170000;
        let is_dir = ftype == 0o040000;
        let is_symlink = ftype == 0o120000;
        let data = if !is_dir && ino.size > 0 && ino.size <= MAX_IOT_FILE_BYTES {
            decompress_cramfs_file(raw, ino.offset, ino.size, big_endian)
        } else {
            Vec::new()
        };
        let meta = *next_meta;
        *next_meta += 1;
        out.push(IotEntry {
            meta_addr: meta,
            parent_path: parent_path.to_owned(),
            name: name.clone(),
            is_dir,
            is_symlink,
            mode: i64::from(ino.mode),
            uid: Some(i64::from(ino.uid)),
            gid: Some(i64::from(ino.gid)),
            mtime: None,
            data,
        });
        if is_dir && ino.offset > 0 && ino.size > 0 {
            walk_cramfs(
                raw,
                ino.offset,
                ino.size,
                &format!("{parent_path}{name}/"),
                big_endian,
                depth + 1,
                next_meta,
                out,
            );
        }
    }
}

fn decompress_cramfs_file(raw: &[u8], off: usize, size: usize, big_endian: bool) -> Vec<u8> {
    let nblocks = size.div_ceil(4096);
    if off + nblocks * 4 > raw.len() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(size);
    let mut blk_start = off + nblocks * 4;
    for i in 0..nblocks {
        let p = off + i * 4;
        let blk_end = (if big_endian { be32(raw, p) } else { le32(raw, p) }) as usize;
        if blk_end < blk_start || blk_end > raw.len() {
            break;
        }
        let comp = &raw[blk_start..blk_end];
        if comp.is_empty() {
            let chunk = (size - out.len()).min(4096);
            out.extend(std::iter::repeat_n(0u8, chunk));
        } else {
            let dec = ZlibDecoder::new(comp);
            let mut page = Vec::new();
            if dec.take(4096).read_to_end(&mut page).is_ok() {
                out.extend_from_slice(&page);
            }
        }
        blk_start = blk_end;
    }
    out.truncate(size);
    out
}

fn jffs2_decompress(compr: u8, input: &[u8], dsize: usize) -> Option<Vec<u8>> {
    match compr {
        // JFFS2_COMPR_NONE
        0 => Some(input.to_vec()),
        // JFFS2_COMPR_ZERO
        1 => Some(vec![0u8; dsize.min(MAX_IOT_FILE_BYTES)]),
        // JFFS2_COMPR_RTIME
        2 => {
            let mut out = vec![0u8; dsize.min(MAX_IOT_FILE_BYTES)];
            let mut positions = [0usize; 256];
            let mut pos = 0usize;
            let mut outpos = 0usize;
            while outpos < out.len() && pos + 2 <= input.len() {
                let value = input[pos];
                pos += 1;
                let repeat = input[pos] as usize;
                pos += 1;
                out[outpos] = value;
                outpos += 1;
                let mut backoffs = positions[value as usize];
                positions[value as usize] = outpos;
                if repeat > 0 {
                    if backoffs + repeat >= outpos {
                        for _ in 0..repeat {
                            if outpos >= out.len() {
                                break;
                            }
                            out[outpos] = out[backoffs];
                            outpos += 1;
                            backoffs += 1;
                        }
                    } else {
                        for _ in 0..repeat {
                            if outpos >= out.len() {
                                break;
                            }
                            out[outpos] = out[backoffs];
                            outpos += 1;
                            backoffs += 1;
                        }
                    }
                }
            }
            Some(out)
        }
        // JFFS2_COMPR_ZLIB
        6 => {
            let dec = ZlibDecoder::new(input);
            let mut out = Vec::new();
            dec.take(dsize.min(MAX_IOT_FILE_BYTES) as u64)
                .read_to_end(&mut out)
                .ok()?;
            Some(out)
        }
        _ => None,
    }
}
