//! Read-only, single-segment AD1 v4. All logical pointers are relative to
//! the logical header, not the start of the segment. No extraction to disk.
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use flate2::{Decompress, FlushDecompress, Status};

const BASE: u64 = 512;
const MAX_READ: u64 = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 500_000;
const MAX_PATH_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Entry {
    pub path: String,
    pub directory: bool,
    pub size: u64,
    /// Logical item header pointer, not a physical data offset.
    pub offset: u64,
}

pub fn index(path: &Path) -> Result<Vec<Entry>, String> {
    Image::open(path)?.entries()
}

pub(crate) fn entry_at(path: &Path, offset: u64) -> Result<Entry, String> {
    Ok(Image::open(path)?.item(offset)?.entry)
}

/// Read up to 64 MiB, stopping at EOF. Only touched chunks are inflated.
pub fn read_range(
    path: &Path,
    entry_offset: u64,
    offset: u64,
    length: u64,
) -> Result<Vec<u8>, String> {
    Image::open(path)?.range(entry_offset, offset, length)
}

pub(crate) struct OpenImage(Image<File>);

impl OpenImage {
    pub(crate) fn open(path: &Path) -> Result<Self, String> {
        Image::open(path).map(Self)
    }

    pub(crate) fn stream_chunks<E>(
        &mut self,
        entry_offset: u64,
        offset: u64,
        length: u64,
        on_chunk: impl FnMut(&[u8]) -> Result<(), E>,
        map_ad1: impl Fn(String) -> E,
    ) -> Result<u64, E> {
        let mut on_chunk = on_chunk;
        self.0
            .stream_chunks(entry_offset, offset, length, |chunk, _| on_chunk(chunk), map_ad1)
    }
}

struct Image<R> {
    source: R,
    len: u64,
    first: u64,
    chunk: u64,
}

struct Item {
    next: u64,
    child: u64,
    metadata: u64,
    table: u64,
    entry: Entry,
}

// Only called with fixed field offsets into fully read headers.
fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn dword(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn io_error(err: std::io::Error) -> String {
    format!("AD1 read failed: {err}")
}

impl Image<File> {
    fn open(path: &Path) -> Result<Self, String> {
        Self::parse(File::open(path).map_err(io_error)?)
    }
}

impl<R: Read + Seek> Image<R> {
    fn parse(mut source: R) -> Result<Self, String> {
        let physical = source.seek(SeekFrom::End(0)).map_err(io_error)?;
        source.rewind().map_err(io_error)?;
        let mut header = [0; BASE as usize + 48];
        source.read_exact(&mut header).map_err(io_error)?;
        if &header[..8] == b"ADCRYPT\0" {
            return Err("Encrypted AD1 container (ADCRYPT) requires decryption before logical browsing".into());
        }
        if &header[..16] != b"ADSEGMENTEDFILE\0"
            || dword(&header, 24) != 1
            || dword(&header, 28) != 1
        {
            return Err("Expected a single AD1 segment".into());
        }
        let logical = &header[BASE as usize..];
        let chunk = u64::from(dword(logical, 24));
        let first = word(logical, 36);
        if &logical[..16] != b"ADLOGICALIMAGE\0\0"
            || dword(logical, 16) != 4
            || !(4096..=1024 * 1024).contains(&chunk)
            || first < 48
        {
            return Err("Invalid or unsupported AD1 logical header (expected v4)".into());
        }
        Ok(Self {
            source,
            len: physical - BASE,
            first,
            chunk,
        })
    }

    fn read_at(&mut self, at: u64, buf: &mut [u8]) -> Result<(), String> {
        if at > self.len || buf.len() as u64 > self.len - at {
            return Err("AD1 pointer outside segment".into());
        }
        self.source
            .seek(SeekFrom::Start(BASE + at))
            .map_err(io_error)?;
        self.source.read_exact(buf).map_err(io_error)
    }

    fn item(&mut self, at: u64) -> Result<Item, String> {
        if at < 48 {
            return Err("Invalid AD1 item pointer".into());
        }
        let mut h = [0; 48];
        self.read_at(at, &mut h)?;
        let next = word(&h, 0);
        let child = word(&h, 8);
        let metadata = word(&h, 16);
        let table = word(&h, 24);
        let size = word(&h, 32);
        let directory = match dword(&h, 40) {
            0 if child == 0 => false,
            5 if size == 0 => true,
            _ => return Err("Unsupported AD1 item type or layout".into()),
        };
        let name_len = dword(&h, 44) as usize;
        if !(1..=4096).contains(&name_len) {
            return Err("Invalid AD1 name length".into());
        }
        if metadata > self.len || (size == 0 && table != 0) {
            return Err("Invalid AD1 item pointers".into());
        }
        let table_info = if size != 0 {
            let count = size.div_ceil(self.chunk);
            // Count followed by count + 1 logical offsets (including end).
            let table_len = 16 + count * 8;
            if table != at + 56 + name_len as u64 || table_len >= metadata.saturating_sub(table) {
                return Err("Invalid AD1 chunk table bounds".into());
            }
            Some((count, table_len))
        } else {
            None
        };
        // The name is followed by an eight-byte parent pointer, and for non-empty
        // files immediately followed by the chunk table (starting with count and
        // first offset; for a single-chunk file, the full 24-byte table).
        let inline_table_bytes = match table_info {
            Some((1, _)) => 24,
            Some(_) => 16,
            None => 0,
        };
        let mut tail = vec![0; name_len + 8 + inline_table_bytes];
        self.read_at(at + 48, &mut tail)?;
        if let Some((count, table_len)) = table_info {
            let start = &tail[name_len + 8..name_len + 24];
            let end_offset = if count == 1 {
                word(&tail, name_len + 24)
            } else {
                let mut end = [0; 8];
                self.read_at(table + table_len - 8, &mut end)?;
                u64::from_le_bytes(end)
            };
            if word(start, 0) != count
                || word(start, 8) != table + table_len
                || end_offset != metadata
            {
                return Err("Invalid AD1 chunk table".into());
            }
        }
        tail.truncate(name_len);
        let path = String::from_utf8(tail).map_err(|_| "Invalid AD1 name encoding")?;
        if matches!(path.as_str(), "." | "..") || path.contains(['/', '\\', '\0', ':']) {
            return Err("Invalid AD1 path component".into());
        }
        Ok(Item {
            next,
            child,
            metadata,
            table,
            entry: Entry {
                path,
                directory,
                size,
                offset: at,
            },
        })
    }

    fn entries(&mut self) -> Result<Vec<Entry>, String> {
        let mut result: Vec<Entry> = Vec::new();
        let mut seen = HashSet::new();
        let mut remaining = MAX_PATH_BYTES;
        let mut pending = vec![(self.first, None::<usize>)];
        while let Some((at, parent)) = pending.pop() {
            if result.len() >= MAX_ENTRIES || !seen.insert(at) {
                return Err("AD1 item limit or repeated item pointer".into());
            }
            let mut item = self.item(at)?;
            if let Some(i) = parent {
                item.entry.path = format!("{}/{}", result[i].path, item.entry.path);
            }
            let len = item.entry.path.len();
            if len > 16_384 || len > remaining {
                return Err("AD1 path limit exceeded".into());
            }
            remaining -= len;
            if item.next != 0 {
                pending.push((item.next, parent));
            }
            if item.child != 0 {
                pending.push((item.child, Some(result.len())));
            }
            result.push(item.entry);
        }
        Ok(result)
    }

    fn range(&mut self, at: u64, offset: u64, length: u64) -> Result<Vec<u8>, String> {
        if length > MAX_READ {
            return Err("AD1 range exceeds 64 MiB".into());
        }
        let mut result = Vec::new();
        let mut reserved = false;
        self.stream_chunks(
            at,
            offset,
            length,
            |chunk, total_length| {
                if !reserved {
                    result.reserve(total_length as usize);
                    reserved = true;
                }
                result.extend_from_slice(chunk);
                Ok(())
            },
            |err| err,
        )?;
        Ok(result)
    }

    fn stream_chunks<E>(
        &mut self,
        at: u64,
        offset: u64,
        length: u64,
        mut on_chunk: impl FnMut(&[u8], u64) -> Result<(), E>,
        map_ad1: impl Fn(String) -> E,
    ) -> Result<u64, E> {
        const TABLE_BATCH_CHUNKS: u64 = 4_096;
        let item = self.item(at).map_err(&map_ad1)?;
        if item.entry.directory {
            return Err(map_ad1("Cannot read an AD1 directory".into()));
        }
        let size = item.entry.size;
        let length = length.min(size.saturating_sub(offset));
        if length == 0 {
            return Ok(0);
        }
        let end = offset + length;
        let data = item.table + 16 + 8 * size.div_ceil(self.chunk);
        let first_chunk = offset / self.chunk;
        let last_chunk = end.div_ceil(self.chunk);
        let mut packed = Vec::new();
        let mut plain = vec![0; self.chunk as usize + 1];
        let mut table_bytes = Vec::new();
        let mut decoder = Decompress::new(true);
        let mut first_decode = true;
        let mut written = 0_u64;

        let mut batch_start = first_chunk;
        while batch_start < last_chunk {
            let batch_end = (batch_start + TABLE_BATCH_CHUNKS).min(last_chunk);
            let batch_count = (batch_end - batch_start) as usize;
            table_bytes.resize((batch_count + 1) * 8, 0);
            self.read_at(item.table + 8 + 8 * batch_start, &mut table_bytes)
                .map_err(&map_ad1)?;
            for idx in 0..batch_count {
                let i = batch_start + idx as u64;
                let start = word(&table_bytes, idx * 8);
                let stop = word(&table_bytes, (idx + 1) * 8);
                if start < data
                    || stop > item.metadata
                    || stop <= start
                    || stop - start > self.chunk * 2
                {
                    return Err(map_ad1("Invalid AD1 chunk bounds".into()));
                }
                packed.resize((stop - start) as usize, 0);
                self.read_at(start, &mut packed).map_err(&map_ad1)?;
                let base = i * self.chunk;
                let expected = self.chunk.min(size - base);
                if first_decode {
                    first_decode = false;
                } else {
                    decoder.reset(true);
                }
                let status = decoder
                    .decompress(&packed, &mut plain, FlushDecompress::Finish)
                    .map_err(|_| map_ad1("Corrupt AD1 zlib stream".into()))?;
                if status != Status::StreamEnd
                    || decoder.total_in() != stop - start
                    || decoder.total_out() != expected
                {
                    return Err(map_ad1("Invalid AD1 chunk length".into()));
                }
                let lo = offset.saturating_sub(base) as usize;
                let hi = expected.min(end - base) as usize;
                let slice = &plain[lo..hi];
                on_chunk(slice, length)?;
                written += slice.len() as u64;
            }
            batch_start = batch_end;
        }
        Ok(written)
    }
}

#[cfg(test)]
pub(crate) fn test_image() -> Vec<u8> {
    use flate2::{Compression, read::ZlibEncoder};
    let mut bytes = vec![0; BASE as usize + 352];
    bytes[..16].copy_from_slice(b"ADSEGMENTEDFILE\0");
    bytes[16] = 1;
    bytes[20] = 2;
    bytes[24] = 1;
    bytes[28] = 1;
    let logical = &mut bytes[BASE as usize..];
    logical[..16].copy_from_slice(b"ADLOGICALIMAGE\0\0");
    logical[16] = 4;
    logical[20] = 1;
    logical[24..28].copy_from_slice(&4096u32.to_le_bytes());
    logical[36] = 152;
    let dir = &mut logical[152..];
    dir[8..16].copy_from_slice(&256u64.to_le_bytes());
    dir[40] = 5;
    dir[44] = 4;
    dir[48..52].copy_from_slice(b"docs");
    let file = &mut logical[256..];
    file[24..32].copy_from_slice(&320u64.to_le_bytes());
    file[32..40].copy_from_slice(&4099u64.to_le_bytes());
    file[44] = 8;
    file[48..56].copy_from_slice(b"note.txt");
    file[56] = 152;
    file[64] = 2;
    for (i, chunk) in [&[b'A'; 4096][..], b"xyz"].into_iter().enumerate() {
        let at = BASE as usize + 328 + i * 8;
        let start = bytes.len() as u64 - BASE;
        bytes[at..at + 8].copy_from_slice(&start.to_le_bytes());
        ZlibEncoder::new(chunk, Compression::default())
            .read_to_end(&mut bytes)
            .unwrap();
    }
    let end = bytes.len() as u64 - BASE;
    for i in [272, 344] {
        let at = BASE as usize + i;
        bytes[at..at + 8].copy_from_slice(&end.to_le_bytes());
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn nested_ranges_and_limits() {
        let bytes = test_image();
        let mut image = Image::parse(Cursor::new(bytes.as_slice())).unwrap();
        let entries = image.entries().unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].directory);
        assert_eq!(entries[1].path, "docs/note.txt");
        let file = entries[1].offset;
        assert_eq!(image.range(file, 4094, 4).unwrap(), b"AAxy");
        assert_eq!(image.range(file, 4097, 10).unwrap(), b"yz");
        assert!(image.range(file, u64::MAX, 10).unwrap().is_empty());
        assert!(image.range(file, 10, 0).unwrap().is_empty());
        assert!(image.range(file, 0, MAX_READ + 1).is_err());
        assert!(image.range(entries[0].offset, 0, 1).is_err());
        assert!(image.range(u64::MAX, 0, 1).is_err());
    }

    #[test]
    fn skips_unrequested_corrupt_chunk() {
        let mut bytes = test_image();
        bytes[BASE as usize + 352] ^= 255;
        let mut image = Image::parse(Cursor::new(bytes.as_slice())).unwrap();
        assert_eq!(image.range(256, 4096, 3).unwrap(), b"xyz");
        assert!(image.range(256, 0, 1).is_err());
    }

    #[test]
    fn rejects_cycles_invalid_names_bad_tables_and_truncation() {
        for (pos, value) in [(152, 152), (200, b'/'), (320, 255), (344, 0)] {
            let mut bytes = test_image();
            bytes[BASE as usize + pos] = value;
            assert!(
                Image::parse(Cursor::new(bytes.as_slice()))
                    .unwrap()
                    .entries()
                    .is_err()
            );
        }
        let bytes = test_image();
        for len in 0..bytes.len() {
            assert!(
                Image::parse(Cursor::new(&bytes[..len]))
                    .and_then(|mut img| img.entries())
                    .is_err()
            );
        }
    }

    #[test]
    fn detects_encrypted_adcrypt_container() {
        let mut bytes = vec![0u8; 600];
        bytes[0..8].copy_from_slice(b"ADCRYPT\0");
        let err = Image::parse(Cursor::new(bytes.as_slice()))
            .err()
            .expect("ADCRYPT should fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("ADCRYPT") || msg.to_ascii_lowercase().contains("encrypted"),
            "unexpected error for ADCRYPT: {msg}"
        );
    }
}
