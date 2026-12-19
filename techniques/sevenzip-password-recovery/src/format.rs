//! Pure-Rust 7-Zip (`.7z`) container parser, header/folder structures, and bounded codec pipeline.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};

use flate2::read::DeflateDecoder;
use lzma_rust::{LZMA2Reader, LZMAReader, lzma_get_memery_usage_by_props, lzma2_get_memery_usage};
use zeroize::Zeroizing;

use crate::crypto::{Aes256CbcReader, CryptoError, SevenZAesProperties};

/// 7-Zip signature bytes: `37 7A BC AF 27 1C`.
pub const SEVENZ_MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
pub const SIGNATURE_HEADER_LEN: u64 = 32;

/// Hard cap on raw or decoded 7-Zip header size (32 MiB).
pub const MAX_HEADER_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_FOLDERS: usize = 10_000;
pub const MAX_PACK_STREAMS: usize = 10_000;
pub const MAX_CODERS_PER_FOLDER: usize = 16;
pub const MAX_CODER_PROPS_BYTES: usize = 256;

/// Hard codec dictionary and memory ceilings to prevent OOM DoS (within 512 MiB worker limit).
pub const MAX_CODEC_DICT_BYTES: u32 = 128 * 1024 * 1024;
pub const MAX_CODEC_MEMORY_KB: u32 = 256 * 1024;

// 7-Zip Property / NID constants.
pub const NID_END: u8 = 0x00;
pub const NID_HEADER: u8 = 0x01;
pub const NID_ARCHIVE_PROPERTIES: u8 = 0x02;
pub const NID_ADDITIONAL_STREAMS_INFO: u8 = 0x03;
pub const NID_MAIN_STREAMS_INFO: u8 = 0x04;
pub const NID_FILES_INFO: u8 = 0x05;
pub const NID_PACK_INFO: u8 = 0x06;
pub const NID_UNPACK_INFO: u8 = 0x07;
pub const NID_SUB_STREAMS_INFO: u8 = 0x08;
pub const NID_SIZE: u8 = 0x09;
pub const NID_CRC: u8 = 0x0A;
pub const NID_FOLDER: u8 = 0x0B;
pub const NID_CODERS_UNPACK_SIZE: u8 = 0x0C;
pub const NID_NUM_UNPACK_STREAM: u8 = 0x0D;
pub const NID_EMPTY_STREAM: u8 = 0x0E;
pub const NID_EMPTY_FILE: u8 = 0x0F;
pub const NID_ANTI: u8 = 0x10;
pub const NID_NAME: u8 = 0x11;
pub const NID_CTIME: u8 = 0x12;
pub const NID_ATIME: u8 = 0x13;
pub const NID_MTIME: u8 = 0x14;
pub const NID_WIN_ATTRIBUTES: u8 = 0x15;
pub const NID_COMMENT: u8 = 0x16;
pub const NID_ENCODED_HEADER: u8 = 0x17;
pub const NID_START_POS: u8 = 0x18;
pub const NID_DUMMY: u8 = 0x19;

// Supported 7-Zip method IDs.
pub const CODEC_COPY: &[u8] = &[0x00];
pub const CODEC_LZMA: &[u8] = &[0x03, 0x01, 0x01];
pub const CODEC_LZMA2: &[u8] = &[0x21];
pub const CODEC_DEFLATE: &[u8] = &[0x04, 0x01, 0x08];
pub const CODEC_7ZAES: &[u8] = &[0x06, 0xF1, 0x07, 0x01];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatError {
    Malformed,
    Unsupported,
    Limit,
    Authentication,
    Cancelled,
    Io,
}

impl From<CryptoError> for FormatError {
    fn from(value: CryptoError) -> Self {
        match value {
            CryptoError::InvalidProperties => Self::Malformed,
            CryptoError::KdfWorkFactorExceeded => Self::Limit,
            CryptoError::Cancelled => Self::Cancelled,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SignatureHeader {
    pub major_version: u8,
    pub minor_version: u8,
    pub next_header_offset: u64,
    pub next_header_size: u64,
    pub next_header_crc: u32,
}

#[derive(Debug, Clone)]
pub struct PackInfo {
    pub pack_pos: u64,
    pub pack_sizes: Vec<u64>,
    pub pack_crcs: Vec<Option<u32>>,
}

#[derive(Debug, Clone)]
pub struct Coder {
    pub codec_id: Vec<u8>,
    pub num_in_streams: u64,
    pub num_out_streams: u64,
    pub properties: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
pub struct BindPair {
    pub in_index: u64,
    pub out_index: u64,
}

#[derive(Debug, Clone)]
pub struct Folder {
    pub coders: Vec<Coder>,
    pub total_in_streams: usize,
    pub total_out_streams: usize,
    pub bind_pairs: Vec<BindPair>,
    pub packed_stream_indices: Vec<u64>,
    pub unpack_sizes: Vec<u64>,
    pub crc: Option<u32>,
}

impl Folder {
    pub fn find_bind_pair_for_in_stream(&self, index: usize) -> Option<usize> {
        let idx = index as u64;
        self.bind_pairs.iter().position(|pair| pair.in_index == idx)
    }

    pub fn find_bind_pair_for_out_stream(&self, index: usize) -> Option<usize> {
        let idx = index as u64;
        self.bind_pairs
            .iter()
            .position(|pair| pair.out_index == idx)
    }

    /// Return the single unbound output stream's unpack size.
    pub fn final_unpack_size(&self) -> Result<u64, FormatError> {
        if self.total_out_streams == 0 || self.unpack_sizes.len() != self.total_out_streams {
            return Err(FormatError::Malformed);
        }
        let mut found = None;
        for i in 0..self.total_out_streams {
            if self.find_bind_pair_for_out_stream(i).is_none() {
                if found.is_some() {
                    return Err(FormatError::Unsupported);
                }
                found = Some(self.unpack_sizes[i]);
            }
        }
        found.ok_or(FormatError::Malformed)
    }

    /// Return coder execution order starting from the packed stream on disk.
    pub fn ordered_coder_indices(&self) -> Result<Vec<usize>, FormatError> {
        if self.coders.is_empty() || self.packed_stream_indices.len() != 1 {
            return Err(FormatError::Unsupported);
        }
        for coder in &self.coders {
            if coder.num_in_streams != 1 || coder.num_out_streams != 1 {
                return Err(FormatError::Unsupported);
            }
        }
        if self.total_in_streams != self.coders.len()
            || self.total_out_streams != self.coders.len()
            || self.unpack_sizes.len() != self.coders.len()
            || self.bind_pairs.len() + 1 != self.coders.len()
        {
            return Err(FormatError::Malformed);
        }

        let start = usize::try_from(self.packed_stream_indices[0]).map_err(|_| FormatError::Malformed)?;
        let mut order = Vec::with_capacity(self.coders.len());
        let mut visited = vec![false; self.coders.len()];
        let mut current = Some(start);
        while let Some(idx) = current {
            if idx >= self.coders.len() || visited[idx] {
                return Err(FormatError::Malformed);
            }
            visited[idx] = true;
            order.push(idx);
            current = if let Some(pair_idx) = self.find_bind_pair_for_out_stream(idx) {
                let next = usize::try_from(self.bind_pairs[pair_idx].in_index)
                    .map_err(|_| FormatError::Malformed)?;
                Some(next)
            } else {
                None
            };
        }
        if order.len() != self.coders.len() {
            return Err(FormatError::Malformed);
        }
        Ok(order)
    }

    /// Inspect whether this folder uses 7zAES and parse its properties.
    pub fn aes_properties(&self) -> Result<Option<SevenZAesProperties>, FormatError> {
        let mut found: Option<SevenZAesProperties> = None;
        for coder in &self.coders {
            if coder.codec_id.as_slice() == CODEC_7ZAES {
                if found.is_some() {
                    return Err(FormatError::Unsupported);
                }
                found = Some(SevenZAesProperties::parse(&coder.properties)?);
            }
        }
        Ok(found)
    }

    /// Return a human-readable compression codec summary (excluding 7zAES).
    pub fn compression_label(&self) -> String {
        let mut names = Vec::new();
        for coder in &self.coders {
            let label = match coder.codec_id.as_slice() {
                CODEC_7ZAES => continue,
                CODEC_COPY => "copy",
                CODEC_LZMA => "lzma",
                CODEC_LZMA2 => "lzma2",
                CODEC_DEFLATE => "deflate",
                _ => "unsupported",
            };
            names.push(label);
        }
        if names.is_empty() {
            "copy".to_string()
        } else {
            names.join("+")
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SubStream {
    pub size: u64,
    pub crc: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct StreamsInfo {
    pub pack_info: Option<PackInfo>,
    pub folders: Vec<Folder>,
    pub folder_substreams: Vec<Vec<SubStream>>,
}

#[derive(Debug, Clone, Copy)]
pub struct FolderPackSpan {
    pub offset: u64,
    pub size: u64,
    pub pack_crc: Option<u32>,
    pub single_pack_stream: bool,
}

impl StreamsInfo {
    /// Compute file offset and packed byte length for each folder.
    pub fn folder_pack_spans(&self, file_size: u64) -> Result<Vec<FolderPackSpan>, FormatError> {
        if self.folders.is_empty() {
            return Ok(Vec::new());
        }
        let pack_info = self.pack_info.as_ref().ok_or(FormatError::Malformed)?;
        let mut byte_offset = SIGNATURE_HEADER_LEN
            .checked_add(pack_info.pack_pos)
            .ok_or(FormatError::Malformed)?;
        let mut pack_cursor = 0usize;
        let mut spans = Vec::with_capacity(self.folders.len());

        for folder in &self.folders {
            let n_packed = folder.packed_stream_indices.len();
            if n_packed == 0 || pack_cursor + n_packed > pack_info.pack_sizes.len() {
                return Err(FormatError::Malformed);
            }
            let start = byte_offset;
            let mut total_size = 0u64;
            for i in 0..n_packed {
                let sz = pack_info.pack_sizes[pack_cursor + i];
                total_size = total_size.checked_add(sz).ok_or(FormatError::Malformed)?;
            }
            let end = start
                .checked_add(total_size)
                .ok_or(FormatError::Malformed)?;
            if end > file_size {
                return Err(FormatError::Malformed);
            }
            let pack_crc = if n_packed == 1 {
                pack_info.pack_crcs.get(pack_cursor).copied().flatten()
            } else {
                None
            };
            spans.push(FolderPackSpan {
                offset: start,
                size: total_size,
                pack_crc,
                single_pack_stream: n_packed == 1,
            });
            byte_offset = end;
            pack_cursor += n_packed;
        }
        Ok(spans)
    }
}

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub name: String,
    pub has_stream: bool,
    pub is_empty_file: bool,
    pub is_anti: bool,
    pub mtime: Option<u64>,
    pub win_attributes: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ArchiveHeader {
    pub main_streams: Option<StreamsInfo>,
    pub files: Vec<FileEntry>,
}

#[derive(Debug, Clone)]
pub enum NextHeader {
    Plain(ArchiveHeader),
    Encoded(StreamsInfo),
}

/// Read and strictly verify the 32-byte 7-Zip Signature Header and Next Header bytes (both CRC32s).
pub fn read_signature_and_next_header(
    file: &mut File,
    file_size: u64,
) -> Result<(SignatureHeader, Vec<u8>), FormatError> {
    if file_size < SIGNATURE_HEADER_LEN {
        return Err(FormatError::Malformed);
    }
    let mut sig = [0u8; 32];
    file.seek(SeekFrom::Start(0)).map_err(|_| FormatError::Io)?;
    file.read_exact(&mut sig).map_err(|_| FormatError::Io)?;

    if sig[0..6] != SEVENZ_MAGIC {
        return Err(FormatError::Malformed);
    }
    let major_version = sig[6];
    let minor_version = sig[7];
    if major_version != 0 {
        return Err(FormatError::Unsupported);
    }

    let start_header_crc = u32::from_le_bytes(sig[8..12].try_into().unwrap());
    if crc32fast::hash(&sig[12..32]) != start_header_crc {
        return Err(FormatError::Malformed);
    }

    let next_header_offset = u64::from_le_bytes(sig[12..20].try_into().unwrap());
    let next_header_size = u64::from_le_bytes(sig[20..28].try_into().unwrap());
    let next_header_crc = u32::from_le_bytes(sig[28..32].try_into().unwrap());

    if next_header_size == 0 {
        return Err(FormatError::Malformed);
    }
    if next_header_size > MAX_HEADER_BYTES {
        return Err(FormatError::Limit);
    }

    let next_start = SIGNATURE_HEADER_LEN
        .checked_add(next_header_offset)
        .ok_or(FormatError::Malformed)?;
    let next_end = next_start
        .checked_add(next_header_size)
        .ok_or(FormatError::Malformed)?;
    if next_end > file_size {
        return Err(FormatError::Malformed);
    }

    let mut next_bytes = vec![0u8; next_header_size as usize];
    file.seek(SeekFrom::Start(next_start))
        .map_err(|_| FormatError::Io)?;
    file.read_exact(&mut next_bytes)
        .map_err(|_| FormatError::Io)?;

    if crc32fast::hash(&next_bytes) != next_header_crc {
        return Err(FormatError::Malformed);
    }

    Ok((
        SignatureHeader {
            major_version,
            minor_version,
            next_header_offset,
            next_header_size,
            next_header_crc,
        },
        next_bytes,
    ))
}

/// Cursor over a 7-Zip header byte buffer.
pub struct HeaderReader<'a> {
    data: &'a [u8],
    pos: usize,
    max_members: usize,
}

impl<'a> HeaderReader<'a> {
    pub fn new(data: &'a [u8], max_members: usize) -> Self {
        Self {
            data,
            pos: 0,
            max_members,
        }
    }

    pub fn is_end(&self) -> bool {
        self.pos == self.data.len()
    }

    pub fn read_u8(&mut self) -> Result<u8, FormatError> {
        if self.pos >= self.data.len() {
            return Err(FormatError::Malformed);
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    pub fn read_u32_le(&mut self) -> Result<u32, FormatError> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    }

    pub fn read_u64_le(&mut self) -> Result<u64, FormatError> {
        let bytes = self.read_bytes(8)?;
        Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
    }

    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], FormatError> {
        let end = self.pos.checked_add(len).ok_or(FormatError::Malformed)?;
        if end > self.data.len() {
            return Err(FormatError::Malformed);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Decode a 7-Zip variable-length `u64` (`NUMBER`).
    pub fn read_7z_u64(&mut self) -> Result<u64, FormatError> {
        let first = self.read_u8()?;
        let mut mask = 0x80u8;
        let mut value = 0u64;
        for i in 0..8 {
            if (first & mask) == 0 {
                value |= u64::from(first & (mask - 1)) << (8 * i);
                return Ok(value);
            }
            value |= u64::from(self.read_u8()?) << (8 * i);
            mask >>= 1;
        }
        Ok(value)
    }

    fn read_bit_vector(&mut self, count: usize) -> Result<Vec<bool>, FormatError> {
        let num_bytes = count.div_ceil(8);
        let raw = self.read_bytes(num_bytes)?;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let bit = (raw[i / 8] & (0x80u8 >> (i % 8))) != 0;
            out.push(bit);
        }
        Ok(out)
    }

    fn read_all_or_bits(&mut self, count: usize) -> Result<Vec<bool>, FormatError> {
        let all_defined = self.read_u8()?;
        if all_defined != 0 {
            Ok(vec![true; count])
        } else {
            self.read_bit_vector(count)
        }
    }

    fn read_digests(&mut self, count: usize) -> Result<Vec<Option<u32>>, FormatError> {
        let defined = self.read_all_or_bits(count)?;
        let mut digests = Vec::with_capacity(count);
        for is_def in defined {
            if is_def {
                digests.push(Some(self.read_u32_le()?));
            } else {
                digests.push(None);
            }
        }
        Ok(digests)
    }

    pub fn parse_next_header(&mut self) -> Result<NextHeader, FormatError> {
        let nid = self.read_u8()?;
        let header = match nid {
            NID_HEADER => NextHeader::Plain(self.parse_header_body()?),
            NID_ENCODED_HEADER => NextHeader::Encoded(self.parse_streams_info()?),
            _ => return Err(FormatError::Malformed),
        };
        if !self.is_end() {
            return Err(FormatError::Malformed);
        }
        Ok(header)
    }

    pub fn parse_plain_header_exact(&mut self) -> Result<ArchiveHeader, FormatError> {
        let nid = self.read_u8()?;
        if nid != NID_HEADER {
            return Err(FormatError::Malformed);
        }
        let header = self.parse_header_body()?;
        if !self.is_end() {
            return Err(FormatError::Malformed);
        }
        Ok(header)
    }

    fn parse_header_body(&mut self) -> Result<ArchiveHeader, FormatError> {
        let mut main_streams: Option<StreamsInfo> = None;
        let mut files: Vec<FileEntry> = Vec::new();
        let mut seen_files = false;

        loop {
            let nid = self.read_u8()?;
            match nid {
                NID_END => break,
                NID_ARCHIVE_PROPERTIES => {
                    loop {
                        let prop_id = self.read_u8()?;
                        if prop_id == NID_END {
                            break;
                        }
                        let prop_size = usize::try_from(self.read_7z_u64()?)
                            .map_err(|_| FormatError::Malformed)?;
                        let _ = self.read_bytes(prop_size)?;
                    }
                }
                NID_ADDITIONAL_STREAMS_INFO => {
                    let _ = self.parse_streams_info()?;
                }
                NID_MAIN_STREAMS_INFO => {
                    if main_streams.is_some() {
                        return Err(FormatError::Malformed);
                    }
                    main_streams = Some(self.parse_streams_info()?);
                }
                NID_FILES_INFO => {
                    if seen_files {
                        return Err(FormatError::Malformed);
                    }
                    seen_files = true;
                    files = self.parse_files_info()?;
                }
                _ => return Err(FormatError::Malformed),
            }
        }

        Ok(ArchiveHeader {
            main_streams,
            files,
        })
    }

    fn parse_streams_info(&mut self) -> Result<StreamsInfo, FormatError> {
        let mut pack_info: Option<PackInfo> = None;
        let mut folders: Option<Vec<Folder>> = None;
        let mut folder_substreams: Option<Vec<Vec<SubStream>>> = None;

        loop {
            let nid = self.read_u8()?;
            match nid {
                NID_END => break,
                NID_PACK_INFO => {
                    if pack_info.is_some() {
                        return Err(FormatError::Malformed);
                    }
                    pack_info = Some(self.parse_pack_info()?);
                }
                NID_UNPACK_INFO => {
                    if folders.is_some() {
                        return Err(FormatError::Malformed);
                    }
                    folders = Some(self.parse_unpack_info()?);
                }
                NID_SUB_STREAMS_INFO => {
                    if folder_substreams.is_some() {
                        return Err(FormatError::Malformed);
                    }
                    let parsed_folders = folders.as_ref().ok_or(FormatError::Malformed)?;
                    folder_substreams = Some(self.parse_sub_streams_info(parsed_folders)?);
                }
                _ => return Err(FormatError::Malformed),
            }
        }

        let folders = folders.unwrap_or_default();
        let folder_substreams = match folder_substreams {
            Some(subs) => subs,
            None => {
                // Default: one substream per folder with folder's unpack size and folder's CRC.
                let mut default_subs = Vec::with_capacity(folders.len());
                for folder in &folders {
                    let size = folder.final_unpack_size()?;
                    default_subs.push(vec![SubStream {
                        size,
                        crc: folder.crc,
                    }]);
                }
                default_subs
            }
        };

        Ok(StreamsInfo {
            pack_info,
            folders,
            folder_substreams,
        })
    }

    fn parse_pack_info(&mut self) -> Result<PackInfo, FormatError> {
        let pack_pos = self.read_7z_u64()?;
        let num_pack_streams_u64 = self.read_7z_u64()?;
        let num_pack_streams =
            usize::try_from(num_pack_streams_u64).map_err(|_| FormatError::Limit)?;
        if num_pack_streams > MAX_PACK_STREAMS {
            return Err(FormatError::Limit);
        }

        let mut pack_sizes: Option<Vec<u64>> = None;
        let mut pack_crcs: Option<Vec<Option<u32>>> = None;

        loop {
            let nid = self.read_u8()?;
            match nid {
                NID_END => break,
                NID_SIZE => {
                    if pack_sizes.is_some() {
                        return Err(FormatError::Malformed);
                    }
                    let mut sizes = Vec::with_capacity(num_pack_streams);
                    for _ in 0..num_pack_streams {
                        sizes.push(self.read_7z_u64()?);
                    }
                    pack_sizes = Some(sizes);
                }
                NID_CRC => {
                    if pack_crcs.is_some() {
                        return Err(FormatError::Malformed);
                    }
                    pack_crcs = Some(self.read_digests(num_pack_streams)?);
                }
                _ => return Err(FormatError::Malformed),
            }
        }

        Ok(PackInfo {
            pack_pos,
            pack_sizes: pack_sizes.unwrap_or_else(|| vec![0; num_pack_streams]),
            pack_crcs: pack_crcs.unwrap_or_else(|| vec![None; num_pack_streams]),
        })
    }

    fn parse_unpack_info(&mut self) -> Result<Vec<Folder>, FormatError> {
        let mut folders: Option<Vec<Folder>> = None;
        let mut seen_sizes = false;
        let mut seen_crc = false;

        loop {
            let nid = self.read_u8()?;
            match nid {
                NID_END => break,
                NID_FOLDER => {
                    if folders.is_some() {
                        return Err(FormatError::Malformed);
                    }
                    let num_folders =
                        usize::try_from(self.read_7z_u64()?).map_err(|_| FormatError::Limit)?;
                    if num_folders > MAX_FOLDERS {
                        return Err(FormatError::Limit);
                    }
                    let external = self.read_u8()?;
                    if external != 0 {
                        return Err(FormatError::Unsupported);
                    }
                    let mut parsed = Vec::with_capacity(num_folders);
                    for _ in 0..num_folders {
                        parsed.push(self.parse_folder()?);
                    }
                    folders = Some(parsed);
                }
                NID_CODERS_UNPACK_SIZE => {
                    if seen_sizes {
                        return Err(FormatError::Malformed);
                    }
                    seen_sizes = true;
                    let list = folders.as_mut().ok_or(FormatError::Malformed)?;
                    for folder in list.iter_mut() {
                        let mut sizes = Vec::with_capacity(folder.total_out_streams);
                        for _ in 0..folder.total_out_streams {
                            sizes.push(self.read_7z_u64()?);
                        }
                        folder.unpack_sizes = sizes;
                    }
                }
                NID_CRC => {
                    if seen_crc {
                        return Err(FormatError::Malformed);
                    }
                    seen_crc = true;
                    let list = folders.as_mut().ok_or(FormatError::Malformed)?;
                    let digests = self.read_digests(list.len())?;
                    for (folder, crc) in list.iter_mut().zip(digests) {
                        folder.crc = crc;
                    }
                }
                _ => return Err(FormatError::Malformed),
            }
        }

        let list = folders.ok_or(FormatError::Malformed)?;
        if !list.is_empty() && !seen_sizes {
            return Err(FormatError::Malformed);
        }
        Ok(list)
    }

    fn parse_folder(&mut self) -> Result<Folder, FormatError> {
        let num_coders = usize::try_from(self.read_7z_u64()?).map_err(|_| FormatError::Limit)?;
        if num_coders == 0 || num_coders > MAX_CODERS_PER_FOLDER {
            return Err(FormatError::Malformed);
        }

        let mut coders = Vec::with_capacity(num_coders);
        let mut total_in_streams = 0usize;
        let mut total_out_streams = 0usize;

        for _ in 0..num_coders {
            let flags = self.read_u8()?;
            let id_size = usize::from(flags & 0x0F);
            let is_complex = (flags & 0x10) != 0;
            let has_attributes = (flags & 0x20) != 0;
            let reserved = (flags & 0xC0) != 0;
            if id_size == 0 || reserved {
                return Err(FormatError::Malformed);
            }
            let codec_id = self.read_bytes(id_size)?.to_vec();
            let (num_in_streams, num_out_streams) = if is_complex {
                let ins = self.read_7z_u64()?;
                let outs = self.read_7z_u64()?;
                if ins == 0 || outs == 0 || ins > 64 || outs > 64 {
                    return Err(FormatError::Malformed);
                }
                (ins, outs)
            } else {
                (1u64, 1u64)
            };
            let properties = if has_attributes {
                let prop_size =
                    usize::try_from(self.read_7z_u64()?).map_err(|_| FormatError::Malformed)?;
                if prop_size > MAX_CODER_PROPS_BYTES {
                    return Err(FormatError::Limit);
                }
                self.read_bytes(prop_size)?.to_vec()
            } else {
                Vec::new()
            };
            total_in_streams = total_in_streams
                .checked_add(num_in_streams as usize)
                .ok_or(FormatError::Malformed)?;
            total_out_streams = total_out_streams
                .checked_add(num_out_streams as usize)
                .ok_or(FormatError::Malformed)?;
            coders.push(Coder {
                codec_id,
                num_in_streams,
                num_out_streams,
                properties,
            });
        }

        if total_out_streams == 0 || total_in_streams < total_out_streams {
            return Err(FormatError::Malformed);
        }
        let num_bind_pairs = total_out_streams - 1;
        let mut bind_pairs = Vec::with_capacity(num_bind_pairs);
        for _ in 0..num_bind_pairs {
            let in_index = self.read_7z_u64()?;
            let out_index = self.read_7z_u64()?;
            if in_index >= total_in_streams as u64 || out_index >= total_out_streams as u64 {
                return Err(FormatError::Malformed);
            }
            bind_pairs.push(BindPair {
                in_index,
                out_index,
            });
        }

        let num_packed_streams = total_in_streams - num_bind_pairs;
        let mut packed_stream_indices = Vec::with_capacity(num_packed_streams);
        if num_packed_streams == 1 {
            let unbound = (0..total_in_streams)
                .find(|&idx| !bind_pairs.iter().any(|p| p.in_index == idx as u64))
                .ok_or(FormatError::Malformed)?;
            packed_stream_indices.push(unbound as u64);
        } else {
            for _ in 0..num_packed_streams {
                let idx = self.read_7z_u64()?;
                if idx >= total_in_streams as u64 {
                    return Err(FormatError::Malformed);
                }
                packed_stream_indices.push(idx);
            }
        }

        Ok(Folder {
            coders,
            total_in_streams,
            total_out_streams,
            bind_pairs,
            packed_stream_indices,
            unpack_sizes: Vec::new(),
            crc: None,
        })
    }

    fn parse_sub_streams_info(
        &mut self,
        folders: &[Folder],
    ) -> Result<Vec<Vec<SubStream>>, FormatError> {
        let mut counts = vec![1usize; folders.len()];
        let mut sizes_per_folder: Option<Vec<Vec<u64>>> = None;
        let mut sub_crcs: Option<Vec<Option<u32>>> = None;
        let mut seen_counts = false;

        loop {
            let nid = self.read_u8()?;
            match nid {
                NID_END => break,
                NID_NUM_UNPACK_STREAM => {
                    if seen_counts {
                        return Err(FormatError::Malformed);
                    }
                    seen_counts = true;
                    let mut total_streams = 0usize;
                    for count in counts.iter_mut() {
                        let n =
                            usize::try_from(self.read_7z_u64()?).map_err(|_| FormatError::Limit)?;
                        total_streams = total_streams.checked_add(n).ok_or(FormatError::Limit)?;
                        if total_streams > self.max_members {
                            return Err(FormatError::Limit);
                        }
                        *count = n;
                    }
                }
                NID_SIZE => {
                    if sizes_per_folder.is_some() {
                        return Err(FormatError::Malformed);
                    }
                    let mut all_sizes = Vec::with_capacity(folders.len());
                    for (folder, &count) in folders.iter().zip(counts.iter()) {
                        if count == 0 {
                            all_sizes.push(Vec::new());
                            continue;
                        }
                        let folder_total = folder.final_unpack_size()?;
                        let mut sizes = Vec::with_capacity(count);
                        let mut sum = 0u64;
                        for _ in 0..(count - 1) {
                            let sz = self.read_7z_u64()?;
                            sum = sum.checked_add(sz).ok_or(FormatError::Malformed)?;
                            sizes.push(sz);
                        }
                        let last = folder_total
                            .checked_sub(sum)
                            .ok_or(FormatError::Malformed)?;
                        sizes.push(last);
                        all_sizes.push(sizes);
                    }
                    sizes_per_folder = Some(all_sizes);
                }
                NID_CRC => {
                    if sub_crcs.is_some() {
                        return Err(FormatError::Malformed);
                    }
                    let crc_count: usize = folders
                        .iter()
                        .zip(counts.iter())
                        .map(|(folder, &count)| {
                            if count == 1 && folder.crc.is_some() {
                                0
                            } else {
                                count
                            }
                        })
                        .sum();
                    sub_crcs = Some(self.read_digests(crc_count)?);
                }
                _ => return Err(FormatError::Malformed),
            }
        }

        let sizes_per_folder = match sizes_per_folder {
            Some(s) => s,
            None => {
                let mut defaults = Vec::with_capacity(folders.len());
                for (folder, &count) in folders.iter().zip(counts.iter()) {
                    match count {
                        0 => defaults.push(Vec::new()),
                        1 => defaults.push(vec![folder.final_unpack_size()?]),
                        _ => return Err(FormatError::Malformed),
                    }
                }
                defaults
            }
        };

        let mut crc_iter = sub_crcs.unwrap_or_default().into_iter();
        let mut result = Vec::with_capacity(folders.len());
        for (folder, (&count, sizes)) in folders
            .iter()
            .zip(counts.iter().zip(sizes_per_folder.into_iter()))
        {
            let mut subs = Vec::with_capacity(count);
            if count == 1 && folder.crc.is_some() {
                subs.push(SubStream {
                    size: sizes[0],
                    crc: folder.crc,
                });
            } else {
                for sz in sizes {
                    let crc = crc_iter.next().flatten();
                    subs.push(SubStream { size: sz, crc });
                }
            }
            result.push(subs);
        }

        Ok(result)
    }

    fn parse_files_info(&mut self) -> Result<Vec<FileEntry>, FormatError> {
        let num_files_u64 = self.read_7z_u64()?;
        let num_files = usize::try_from(num_files_u64).map_err(|_| FormatError::Limit)?;
        if num_files > self.max_members {
            return Err(FormatError::Limit);
        }

        let mut names: Option<Vec<String>> = None;
        let mut empty_streams: Option<Vec<bool>> = None;
        let mut empty_files: Option<Vec<bool>> = None;
        let mut anti_flags: Option<Vec<bool>> = None;
        let mut mtimes: Option<Vec<Option<u64>>> = None;
        let mut win_attributes: Option<Vec<Option<u32>>> = None;

        loop {
            let prop_id = self.read_u8()?;
            if prop_id == NID_END {
                break;
            }
            let prop_size =
                usize::try_from(self.read_7z_u64()?).map_err(|_| FormatError::Malformed)?;
            let prop_bytes = self.read_bytes(prop_size)?;
            let mut sub = HeaderReader::new(prop_bytes, self.max_members);

            match prop_id {
                NID_EMPTY_STREAM => {
                    empty_streams = Some(sub.read_bit_vector(num_files)?);
                }
                NID_EMPTY_FILE => {
                    let num_empty = empty_streams
                        .as_ref()
                        .map(|v| v.iter().filter(|&&b| b).count())
                        .ok_or(FormatError::Malformed)?;
                    empty_files = Some(sub.read_bit_vector(num_empty)?);
                }
                NID_ANTI => {
                    let num_empty = empty_streams
                        .as_ref()
                        .map(|v| v.iter().filter(|&&b| b).count())
                        .ok_or(FormatError::Malformed)?;
                    anti_flags = Some(sub.read_bit_vector(num_empty)?);
                }
                NID_NAME => {
                    let external = sub.read_u8()?;
                    if external != 0 {
                        return Err(FormatError::Unsupported);
                    }
                    let mut parsed_names = Vec::with_capacity(num_files);
                    for _ in 0..num_files {
                        let mut units = Vec::new();
                        loop {
                            let lo = sub.read_u8()?;
                            let hi = sub.read_u8()?;
                            let unit = u16::from_le_bytes([lo, hi]);
                            if unit == 0 {
                                break;
                            }
                            if units.len() >= 4096 {
                                return Err(FormatError::Malformed);
                            }
                            units.push(unit);
                        }
                        let name = String::from_utf16(&units).map_err(|_| FormatError::Malformed)?;
                        parsed_names.push(name);
                    }
                    if !sub.is_end() {
                        return Err(FormatError::Malformed);
                    }
                    names = Some(parsed_names);
                }
                NID_MTIME => {
                    let defined = sub.read_all_or_bits(num_files)?;
                    let external = sub.read_u8()?;
                    if external != 0 {
                        return Err(FormatError::Unsupported);
                    }
                    let mut values = Vec::with_capacity(num_files);
                    for is_def in defined {
                        if is_def {
                            values.push(Some(sub.read_u64_le()?));
                        } else {
                            values.push(None);
                        }
                    }
                    mtimes = Some(values);
                }
                NID_WIN_ATTRIBUTES => {
                    let defined = sub.read_all_or_bits(num_files)?;
                    let external = sub.read_u8()?;
                    if external != 0 {
                        return Err(FormatError::Unsupported);
                    }
                    let mut values = Vec::with_capacity(num_files);
                    for is_def in defined {
                        if is_def {
                            values.push(Some(sub.read_u32_le()?));
                        } else {
                            values.push(None);
                        }
                    }
                    win_attributes = Some(values);
                }
                NID_CTIME | NID_ATIME | NID_START_POS | NID_DUMMY | NID_COMMENT => {
                    // Safely bounded by prop_size and ignored.
                }
                _ => {
                    // Unknown FilesInfo properties are bounded by prop_size and skipped safely.
                }
            }
        }

        let names = names.unwrap_or_else(|| vec![String::new(); num_files]);
        let empty_streams = empty_streams.unwrap_or_else(|| vec![false; num_files]);
        let mut empty_file_iter = empty_files.unwrap_or_default().into_iter();
        let mut anti_iter = anti_flags.unwrap_or_default().into_iter();

        let mut entries = Vec::with_capacity(num_files);
        for i in 0..num_files {
            let is_empty_stream = empty_streams[i];
            let (is_empty_file, is_anti) = if is_empty_stream {
                (
                    empty_file_iter.next().unwrap_or(false),
                    anti_iter.next().unwrap_or(false),
                )
            } else {
                (false, false)
            };
            entries.push(FileEntry {
                name: names[i].clone(),
                has_stream: !is_empty_stream,
                is_empty_file,
                is_anti,
                mtime: mtimes.as_ref().and_then(|v| v[i]),
                win_attributes: win_attributes.as_ref().and_then(|v| v[i]),
            });
        }

        Ok(entries)
    }
}

/// Per-archive KDF key cache (zeroized on drop; never shared across inputs).
pub type KeyCache = Vec<(u8, Vec<u8>, Zeroizing<[u8; 32]>)>;

/// Decode an LZMA2 single-byte dictionary size property per the 7-Zip/XZ spec.
pub fn decode_lzma2_dict_size(prop: u8) -> Result<u32, FormatError> {
    if prop > 40 {
        return Err(FormatError::Malformed);
    }
    if prop == 40 {
        // 4 GiB - 1 exceeds our 128 MiB dictionary safety ceiling.
        return Err(FormatError::Limit);
    }
    let dict = (2u32 | u32::from(prop & 1)) << (u32::from(prop / 2) + 11);
    if dict > MAX_CODEC_DICT_BYTES {
        return Err(FormatError::Limit);
    }
    Ok(dict)
}

/// Build the streaming decompression/decryption reader chain for a single folder.
pub fn build_folder_reader<'a, R: Read + 'a>(
    packed_reader: R,
    pack_size: u64,
    folder: &Folder,
    password: Option<&str>,
    key_cache: &mut KeyCache,
    cancel: &AtomicBool,
) -> Result<Box<dyn Read + 'a>, FormatError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(FormatError::Cancelled);
    }

    let order = folder.ordered_coder_indices()?;
    let mut reader: Box<dyn Read + 'a> = Box::new(packed_reader.take(pack_size));
    let mut prev_stream_size = pack_size;

    for coder_idx in order {
        if cancel.load(Ordering::Relaxed) {
            return Err(FormatError::Cancelled);
        }
        let coder = &folder.coders[coder_idx];
        let unpack_size = folder.unpack_sizes[coder_idx];

        match coder.codec_id.as_slice() {
            CODEC_7ZAES => {
                let pw = password.ok_or(FormatError::Authentication)?;
                let props = SevenZAesProperties::parse(&coder.properties)?;
                if prev_stream_size % 16 != 0 || unpack_size > prev_stream_size {
                    return Err(FormatError::Authentication);
                }
                let key = if let Some((_, _, cached)) = key_cache
                    .iter()
                    .find(|(p, s, _)| *p == props.num_cycles_power && *s == props.salt)
                {
                    Zeroizing::new(**cached)
                } else {
                    let derived = props.derive_key(pw, cancel)?;
                    key_cache.push((
                        props.num_cycles_power,
                        props.salt.clone(),
                        Zeroizing::new(*derived),
                    ));
                    derived
                };
                reader = Box::new(Aes256CbcReader::new(reader, &key, &props.iv, unpack_size));
            }
            CODEC_COPY => {
                if !coder.properties.is_empty() {
                    return Err(FormatError::Unsupported);
                }
                if unpack_size > prev_stream_size {
                    return Err(FormatError::Malformed);
                }
                reader = Box::new(reader.take(unpack_size));
            }
            CODEC_LZMA => {
                if coder.properties.len() != 5 {
                    return Err(FormatError::Malformed);
                }
                let props_byte = coder.properties[0];
                if props_byte > 224 {
                    return Err(FormatError::Malformed);
                }
                let dict_size = u32::from_le_bytes(coder.properties[1..5].try_into().unwrap());
                let effective_dict = if unpack_size < u64::from(dict_size) {
                    (unpack_size as u32).max(4096)
                } else {
                    dict_size
                };
                if effective_dict > MAX_CODEC_DICT_BYTES {
                    return Err(FormatError::Limit);
                }
                let mem_kb = lzma_get_memery_usage_by_props(effective_dict, props_byte)
                    .map_err(|_| FormatError::Malformed)?;
                if mem_kb > MAX_CODEC_MEMORY_KB {
                    return Err(FormatError::Limit);
                }
                let lzma = LZMAReader::new_with_props(reader, unpack_size, props_byte, dict_size, None)
                    .map_err(|_| FormatError::Malformed)?;
                reader = Box::new(lzma);
            }
            CODEC_LZMA2 => {
                if coder.properties.len() != 1 {
                    return Err(FormatError::Malformed);
                }
                let dict_size = decode_lzma2_dict_size(coder.properties[0])?;
                let mem_kb = lzma2_get_memery_usage(dict_size);
                if mem_kb > MAX_CODEC_MEMORY_KB {
                    return Err(FormatError::Limit);
                }
                reader = Box::new(LZMA2Reader::new(reader, dict_size, None));
            }
            CODEC_DEFLATE => {
                if !coder.properties.is_empty() {
                    return Err(FormatError::Unsupported);
                }
                reader = Box::new(DeflateDecoder::new(reader));
            }
            _ => return Err(FormatError::Unsupported),
        }

        prev_stream_size = unpack_size;
    }

    Ok(reader)
}

/// Read exact `expected_size` bytes from `reader`, checking cancellation and rejecting
/// both truncation and trailing extra uncompressed bytes.
pub fn read_exact_bounded<R: Read + ?Sized>(
    reader: &mut R,
    expected_size: u64,
    cancel: &AtomicBool,
    encrypted_context: bool,
) -> Result<Vec<u8>, FormatError> {
    let cap = usize::try_from(expected_size).map_err(|_| FormatError::Limit)?;
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    let mut buf = [0u8; 32 * 1024];
    let mut total = 0u64;

    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(FormatError::Cancelled);
        }
        let n = reader.read(&mut buf).map_err(|_| {
            if encrypted_context {
                FormatError::Authentication
            } else {
                FormatError::Malformed
            }
        })?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(FormatError::Limit)?;
        if total > expected_size {
            return Err(if encrypted_context {
                FormatError::Authentication
            } else {
                FormatError::Limit
            });
        }
        out.extend_from_slice(&buf[..n]);
    }

    if total != expected_size {
        return Err(if encrypted_context {
            FormatError::Authentication
        } else {
            FormatError::Malformed
        });
    }
    Ok(out)
}

/// Verify that `reader` is cleanly at EOF (no unexpected trailing bytes beyond declared size).
pub fn verify_reader_eof<R: Read + ?Sized>(
    reader: &mut R,
    encrypted_context: bool,
) -> Result<(), FormatError> {
    let mut probe = [0u8; 1];
    match reader.read(&mut probe) {
        Ok(0) => Ok(()),
        Ok(_) => Err(if encrypted_context {
            FormatError::Authentication
        } else {
            FormatError::Limit
        }),
        Err(_) => Err(if encrypted_context {
            FormatError::Authentication
        } else {
            FormatError::Malformed
        }),
    }
}

/// Read `len` bytes from `reader` into a callback, checking cancellation and returning an error on truncation.
pub fn stream_exact<R: Read + ?Sized, F>(
    reader: &mut R,
    len: u64,
    cancel: &AtomicBool,
    encrypted_context: bool,
    mut on_chunk: F,
) -> Result<(), FormatError>
where
    F: FnMut(&[u8]) -> Result<(), FormatError>,
{
    let mut remaining = len;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        if cancel.load(Ordering::Relaxed) {
            return Err(FormatError::Cancelled);
        }
        let want = (remaining.min(buf.len() as u64)) as usize;
        let n = reader.read(&mut buf[..want]).map_err(|_| {
            if encrypted_context {
                FormatError::Authentication
            } else {
                FormatError::Malformed
            }
        })?;
        if n == 0 {
            return Err(if encrypted_context {
                FormatError::Authentication
            } else {
                FormatError::Malformed
            });
        }
        on_chunk(&buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

/// Read packed bytes for a folder from a regular file.
pub fn open_folder_pack_slice(
    file: &mut File,
    span: FolderPackSpan,
) -> Result<io::Take<&mut File>, FormatError> {
    file.seek(SeekFrom::Start(span.offset))
        .map_err(|_| FormatError::Io)?;
    Ok(file.take(span.size))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_7z_u64(v: u64) -> Vec<u8> {
        let mut first_byte = 0u8;
        let mut mask = 0x80u8;
        let mut out = Vec::new();
        for i in 0..8 {
            if v < (1u64 << (7 * (i + 1))) {
                first_byte |= (v >> (8 * i)) as u8;
                out.insert(0, first_byte);
                return out;
            }
            first_byte |= mask;
            mask >>= 1;
            out.push(((v >> (8 * i)) & 0xFF) as u8);
        }
        out.insert(0, 0xFF);
        out
    }

    #[test]
    fn roundtrip_7z_u64_edge_values() {
        for &val in &[
            0u64,
            1,
            127,
            128,
            16383,
            16384,
            (1 << 21) - 1,
            1 << 21,
            u32::MAX as u64,
            (1u64 << 56) - 1,
            1u64 << 56,
            u64::MAX,
        ] {
            let enc = encode_7z_u64(val);
            let mut r = HeaderReader::new(&enc, 100);
            assert_eq!(r.read_7z_u64().unwrap(), val);
            assert!(r.is_end());
        }
    }

    #[test]
    fn lzma2_dict_size_decoding_and_limits() {
        assert_eq!(decode_lzma2_dict_size(0).unwrap(), 4096);
        assert_eq!(decode_lzma2_dict_size(1).unwrap(), 6144);
        assert_eq!(decode_lzma2_dict_size(2).unwrap(), 8192);
        assert_eq!(decode_lzma2_dict_size(22).unwrap(), 8 << 20);
        assert_eq!(decode_lzma2_dict_size(30).unwrap(), 128 << 20);
        assert_eq!(decode_lzma2_dict_size(31), Err(FormatError::Limit));
        assert_eq!(decode_lzma2_dict_size(40), Err(FormatError::Limit));
        assert_eq!(decode_lzma2_dict_size(41), Err(FormatError::Malformed));
    }
}
