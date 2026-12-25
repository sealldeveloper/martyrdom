//! Pure-Rust read-only ISO 9660 (+ Joliet UTF-16BE) cataloger and direct
//! in-process random-access reader (`DirectIsoVolume`).

use std::collections::HashSet;
use std::io::{self, Write};

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_REG, FILE_DB_TYPE_FS, FLAG_ALLOC,
    FS_TYPE_ISO9660, META_TYPE_DIR, META_TYPE_REG, NativeCatalogBuilder, extract_extension,
};

const ISO_SECTOR_SIZE: u64 = 2048;
const MAX_DIR_DEPTH: usize = 64;
const MAX_CATALOG_ENTRIES: usize = 2_000_000;

#[derive(Debug, Clone)]
pub(crate) struct DirectIsoVolume {
    fs_offset: u64,
    block_size: u64,
    volume_blocks: u64,
    root_extent_lba: u32,
    root_data_len: u32,
    is_joliet: bool,
    label: String,
}

impl DirectIsoVolume {
    pub(crate) fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let mut pvd: Option<(u64, u64, u32, u32, String)> = None;
        let mut joliet: Option<(u64, u64, u32, u32, String)> = None;

        let mut sec = [0u8; 2048];
        for vd_idx in 0..32u64 {
            let off = fs_offset.checked_add((16 + vd_idx) * ISO_SECTOR_SIZE)?;
            if image.read_exact(off, &mut sec).is_err() {
                break;
            }
            if &sec[1..6] != b"CD001" {
                break;
            }
            let vd_type = sec[0];
            if vd_type == 255 {
                break;
            }
            if vd_type == 1 || vd_type == 2 {
                let vol_blocks = u32::from_le_bytes(sec[80..84].try_into().ok()?) as u64;
                let block_size = (u16::from_le_bytes([sec[128], sec[129]]) as u64).max(ISO_SECTOR_SIZE);
                let root_lba = u32::from_le_bytes(sec[156 + 2..156 + 6].try_into().ok()?);
                let root_len = u32::from_le_bytes(sec[156 + 10..156 + 14].try_into().ok()?);
                if vd_type == 1 && pvd.is_none() {
                    let lbl = String::from_utf8_lossy(&sec[40..72]).trim().to_owned();
                    pvd = Some((block_size, vol_blocks, root_lba, root_len, lbl));
                } else if vd_type == 2 {
                    // Joliet escape sequences at bytes 88..91: %/@, %/C, or %/E
                    let esc = &sec[88..91];
                    if esc == b"%/@" || esc == b"%/C" || esc == b"%/E" {
                        let lbl = decode_utf16be(&sec[40..72]);
                        joliet = Some((block_size, vol_blocks, root_lba, root_len, lbl));
                    }
                }
            }
        }

        let (is_joliet, (block_size, volume_blocks, root_extent_lba, root_data_len, label)) =
            if let Some(j) = joliet {
                (true, j)
            } else if let Some(p) = pvd {
                (false, p)
            } else {
                return None;
            };
        if root_data_len == 0 || root_extent_lba == 0 {
            return None;
        }
        Some(Self {
            fs_offset,
            block_size,
            volume_blocks,
            root_extent_lba,
            root_data_len,
            is_joliet,
            label,
        })
    }

    /// `meta_addr` directly stores the file's starting `extent_lba`!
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
        let Some(mut disk_off) = self
            .fs_offset
            .checked_add(meta_addr.checked_mul(self.block_size).unwrap_or(u64::MAX))
            .and_then(|base| base.checked_add(offset))
        else {
            return Ok(false);
        };
        if disk_off.checked_add(remaining).is_none_or(|e| e > image.len()) {
            return Ok(false);
        }
        let mut stack_buf = [0u8; 8192];
        let mut heap_buf = if remaining > stack_buf.len() as u64 {
            vec![0u8; remaining.min(256 * 1024) as usize]
        } else {
            Vec::new()
        };
        let buf: &mut [u8] = if heap_buf.is_empty() {
            &mut stack_buf
        } else {
            &mut heap_buf
        };
        while remaining > 0 {
            let take = remaining.min(buf.len() as u64) as usize;
            image.read_exact(disk_off, &mut buf[..take])?;
            writer.write_all(&buf[..take])?;
            disk_off += take as u64;
            remaining -= take as u64;
        }
        Ok(true)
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
            fs_type: FS_TYPE_ISO9660,
            block_size: self.block_size,
            block_count: self.volume_blocks,
            root_inum: self.root_extent_lba as i64,
            first_inum: 0,
            last_inum: self.volume_blocks as i64,
            label: if self.label.is_empty() {
                "ISO 9660".into()
            } else {
                self.label.clone()
            },
        });

        let start_count = builder.files.len();
        let mut visited: HashSet<u32> = HashSet::new();
        visited.insert(self.root_extent_lba);
        let mut stack = vec![(
            self.root_extent_lba,
            self.root_data_len,
            fs_obj_id,
            b"/".to_vec(),
            0usize,
        )];

        while let Some((dir_lba, dir_len, dir_obj_id, parent_path, depth)) = stack.pop() {
            if depth > MAX_DIR_DEPTH || builder.files.len() >= MAX_CATALOG_ENTRIES {
                continue;
            }
            let capped_len = (dir_len as usize).min(16 * 1024 * 1024);
            let Some(disk_off) = self
                .fs_offset
                .checked_add(u64::from(dir_lba) * self.block_size)
            else {
                continue;
            };
            let mut buf = vec![0u8; capped_len];
            if image.read_exact(disk_off, &mut buf).is_err() {
                continue;
            }

            let mut pos = 0usize;
            while pos < buf.len() {
                let rec_len = buf[pos] as usize;
                if rec_len == 0 {
                    // Advance to next 2048-byte sector boundary
                    let bs = self.block_size as usize;
                    pos = ((pos / bs) + 1) * bs;
                    continue;
                }
                if rec_len < 34 || pos + rec_len > buf.len() {
                    break;
                }
                let rec = &buf[pos..pos + rec_len];
                let extent_lba = u32::from_le_bytes(rec[2..6].try_into().unwrap());
                let data_len = u32::from_le_bytes(rec[10..14].try_into().unwrap());
                let mtime = parse_iso_datetime(&rec[18..25]);
                let flags = rec[25];
                let is_dir = (flags & 0x02) != 0;
                let id_len = rec[32] as usize;
                pos += rec_len;

                if 33 + id_len > rec.len() || id_len == 0 {
                    continue;
                }
                let raw_id = &rec[33..33 + id_len];
                if raw_id == [0x00] || raw_id == [0x01] {
                    continue;
                }
                let mut name = if self.is_joliet {
                    decode_utf16be(raw_id)
                } else {
                    String::from_utf8_lossy(raw_id).into_owned()
                };
                // Strip ISO version suffix `;1`
                if let Some(semi) = name.rfind(';') {
                    name.truncate(semi);
                }
                if name.ends_with('.') && !is_dir {
                    name.pop();
                }
                if name.is_empty() || name == "." || name == ".." {
                    continue;
                }
                if builder.files.len() >= MAX_CATALOG_ENTRIES {
                    break;
                }
                let obj_id = builder.alloc_obj_id();
                let (dir_type, meta_type) = if is_dir {
                    (DIR_TYPE_DIR, META_TYPE_DIR)
                } else {
                    (DIR_TYPE_REG, META_TYPE_REG)
                };
                let ext = if is_dir {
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
                    meta_addr: extent_lba as i64,
                    meta_seq: 0,
                    dir_type,
                    meta_type,
                    dir_flags: FLAG_ALLOC,
                    meta_flags: FLAG_ALLOC,
                    size: if is_dir { 0 } else { data_len as i64 },
                    ctime: mtime,
                    crtime: mtime,
                    atime: mtime,
                    mtime,
                    mode: 0,
                    uid: None,
                    gid: None,
                    parent_path: parent_path.clone(),
                    extension: ext,
                    has_layout: false,
                });

                if is_dir && visited.insert(extent_lba) {
                    let mut child_path = Vec::with_capacity(parent_path.len() + name.len() + 1);
                    child_path.extend_from_slice(&parent_path);
                    child_path.extend_from_slice(name.as_bytes());
                    child_path.push(b'/');
                    stack.push((extent_lba, data_len, obj_id, child_path, depth + 1));
                }
            }
        }
        builder.files.len() - start_count
    }
}

fn decode_utf16be(bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for ch in bytes.chunks_exact(2) {
        let v = u16::from_be_bytes([ch[0], ch[1]]);
        if v == 0 {
            break;
        }
        u16s.push(v);
    }
    String::from_utf16_lossy(&u16s).trim().to_owned()
}

fn parse_iso_datetime(b: &[u8]) -> Option<i64> {
    if b.len() < 7 || b[0] == 0 {
        return None;
    }
    let year = 1900 + i32::from(b[0]);
    let month = u32::from(b[1]);
    let day = u32::from(b[2]);
    let hour = u32::from(b[3]);
    let min = u32::from(b[4]);
    let sec = u32::from(b[5]);
    let tz_quarter_hours = i64::from(b[6] as i8);
    chrono::NaiveDate::from_ymd_opt(year, month, day)?
        .and_hms_opt(hour.min(23), min.min(59), sec.min(59))
        .map(|dt| dt.and_utc().timestamp() - tz_quarter_hours * 15 * 60)
}
