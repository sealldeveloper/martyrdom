//! Allocation-free, fail-closed classic TIFF preflight for complete evidence bytes.
//!
//! Call `check_tiff` *before* constructing `image::codecs::tiff::TiffDecoder`
//! (including `ImageReader::into_dimensions`): image 0.25.10 constructs
//! `tiff::Decoder` 0.11.3 and reads its first IFD with default (unbounded)
//! decoder limits. This validates the exact first IFD the decoder will read,
//! including all tag value references and all strip/tile payload extents.
//! It accepts only one classic TIFF IFD, unsigned chunky 1/8/16-bit samples,
//! and a small subset of compression methods. It does NOT decompress the
//! payload: a compressed stream whose declared extent is in bounds can still
//! be internally corrupt. The bounded image decoder must handle that case.

pub const MAX_TIFF_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_TIFF_DIMENSION: u32 = 4096;
pub const MAX_TIFF_PIXELS: u64 = 1_048_576;
const MAX_TAGS: usize = 64;
const MAX_CHUNKS: usize = 4096;
const MAX_TAG_ELEMENTS: usize = 4096;
const MAX_TAG_BYTES: usize = 16 * 1024;
const MAX_TOTAL_TAG_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TiffPreflightError {
    EncodedLimit,
    DimensionLimit,
    Malformed,
    UnsupportedLayout,
}

#[derive(Clone, Copy)]
enum Order {
    Little,
    Big,
}

impl Order {
    fn u16(self, bytes: &[u8]) -> u16 {
        let raw = [bytes[0], bytes[1]];
        match self {
            Self::Little => u16::from_le_bytes(raw),
            Self::Big => u16::from_be_bytes(raw),
        }
    }

    fn u32(self, bytes: &[u8]) -> u32 {
        let raw: [u8; 4] = bytes[..4].try_into().unwrap();
        match self {
            Self::Little => u32::from_le_bytes(raw),
            Self::Big => u32::from_be_bytes(raw),
        }
    }
}

#[derive(Clone, Copy)]
struct Entry<'a> {
    tag: u16,
    kind: u16,
    count: usize,
    values: &'a [u8],
}

impl Entry<'_> {
    fn unsigned(&self, order: Order, index: usize) -> Result<u32, TiffPreflightError> {
        if index >= self.count {
            return Err(TiffPreflightError::Malformed);
        }
        let stride = match self.kind {
            3 => 2,
            4 => 4,
            _ => return Err(TiffPreflightError::UnsupportedLayout),
        };
        let start = index * stride; // count * stride was bounds-checked in `entry`.
        Ok(if stride == 2 {
            u32::from(order.u16(&self.values[start..start + 2]))
        } else {
            order.u32(&self.values[start..start + 4])
        })
    }
}

struct Directory<'a> {
    order: Order,
    entries: [Option<Entry<'a>>; MAX_TAGS],
    count: usize,
}

impl<'a> Directory<'a> {
    fn parse(
        bytes: &'a [u8],
        order: Order,
        start: usize,
        count: usize,
    ) -> Result<Self, TiffPreflightError> {
        use TiffPreflightError::{Malformed, UnsupportedLayout};
        let mut entries: [Option<Entry<'a>>; MAX_TAGS] = [None; MAX_TAGS];
        let mut tag_bytes = 0usize;
        for i in 0..count {
            let rec_start = start + 2 + i * 12;
            let record = &bytes[rec_start..rec_start + 12];
            let tag = order.u16(record);
            let kind = order.u16(&record[2..]);
            // Recognized classic TIFF value widths. Unknown/exotic value types
            // cannot be range-checked or faithfully mirrored, so reject them.
            let stride: usize = match kind {
                1 | 2 | 6 | 7 => 1,   // BYTE, ASCII, SBYTE, UNDEFINED
                3 | 8 => 2,           // SHORT, SSHORT
                4 | 9 | 11 | 13 => 4, // LONG, SLONG, FLOAT, IFD
                5 | 10 | 12 => 8,     // RATIONAL, SRATIONAL, DOUBLE
                _ => return Err(UnsupportedLayout),
            };
            let elem_count = usize::try_from(order.u32(&record[4..8])).map_err(|_| Malformed)?;
            let size = elem_count.checked_mul(stride).ok_or(Malformed)?;
            if elem_count == 0 || elem_count > MAX_TAG_ELEMENTS || size > MAX_TAG_BYTES {
                return Err(Malformed);
            }
            let values = if size <= 4 {
                &record[8..8 + size]
            } else {
                let offset = usize::try_from(order.u32(&record[8..12])).map_err(|_| Malformed)?;
                let end = offset.checked_add(size).ok_or(Malformed)?;
                bytes.get(offset..end).ok_or(Malformed)?
            };
            // This is also the size used by the TIFF library for constructor tag
            // materialization. Bound the entire directory, not just known tags.
            tag_bytes = tag_bytes.checked_add(values.len()).ok_or(Malformed)?;
            if tag_bytes > MAX_TOTAL_TAG_BYTES {
                return Err(Malformed);
            }
            let entry = Entry {
                tag,
                kind,
                count: elem_count,
                values,
            };
            // The TIFF decoder inserts entries into a BTreeMap, last tag wins.
            // Reject duplicates rather than accidentally validating a different one.
            match entries[..i].binary_search_by_key(&tag, |e| e.expect("populated").tag) {
                Ok(_) => return Err(Malformed),
                Err(pos) => {
                    entries.copy_within(pos..i, pos + 1);
                    entries[pos] = Some(entry);
                }
            }
        }
        Ok(Self {
            order,
            entries,
            count,
        })
    }

    fn tag(&self, tag: u16) -> Option<Entry<'a>> {
        let idx = self.entries[..self.count]
            .binary_search_by_key(&tag, |e| e.expect("populated").tag)
            .ok()?;
        self.entries[idx]
    }

    fn required(&self, tag: u16) -> Result<Entry<'a>, TiffPreflightError> {
        self.tag(tag).ok_or(TiffPreflightError::Malformed)
    }

    fn scalar(&self, tag: u16) -> Result<u32, TiffPreflightError> {
        let entry = self.required(tag)?;
        if entry.count != 1 {
            return Err(TiffPreflightError::UnsupportedLayout);
        }
        entry.unsigned(self.order, 0)
    }

    fn optional_scalar(&self, tag: u16, default: u32) -> Result<u32, TiffPreflightError> {
        match self.tag(tag) {
            None => Ok(default),
            Some(entry) if entry.count == 1 => entry.unsigned(self.order, 0),
            _ => Err(TiffPreflightError::UnsupportedLayout),
        }
    }
}

/// Validate the first image of complete classic TIFF bytes without allocation.
/// On success returns the only IFD's dimensions. The caller must still use
/// `ImageReader::limits` and verify the decoder dimensions equal these values.
/// Do not use this on a prefix, a mutable buffer, or as a decoder replacement.
pub fn check_tiff(bytes: &[u8]) -> Result<(u32, u32), TiffPreflightError> {
    use TiffPreflightError::{DimensionLimit, Malformed, UnsupportedLayout};

    if bytes.len() > MAX_TIFF_BYTES {
        return Err(TiffPreflightError::EncodedLimit);
    }
    if bytes.len() < 14 {
        return Err(Malformed);
    }
    let order = match &bytes[..2] {
        b"II" => Order::Little,
        b"MM" => Order::Big,
        _ => return Err(Malformed),
    };
    if order.u16(&bytes[2..4]) != 42 {
        return Err(UnsupportedLayout); // BigTIFF (43) and unknown signatures.
    }
    let start = usize::try_from(order.u32(&bytes[4..8])).map_err(|_| Malformed)?;
    if start < 8 {
        return Err(Malformed);
    }
    let count_end = start.checked_add(2).ok_or(Malformed)?;
    let count_bytes = bytes.get(start..count_end).ok_or(Malformed)?;
    let count = usize::from(order.u16(count_bytes));
    if count == 0 || count > MAX_TAGS {
        return Err(Malformed);
    }
    let end = start.checked_add(2 + count * 12 + 4).ok_or(Malformed)?;
    if end > bytes.len() {
        return Err(Malformed);
    }
    if order.u32(&bytes[end - 4..end]) != 0 {
        return Err(UnsupportedLayout); // Do not expose chained/subsequent IFDs.
    }
    let dir = Directory::parse(bytes, order, start, count)?;

    let width = dir.scalar(256)?;
    let height = dir.scalar(257)?;
    if width == 0
        || height == 0
        || width > MAX_TIFF_DIMENSION
        || height > MAX_TIFF_DIMENSION
        || u64::from(width) * u64::from(height) > MAX_TIFF_PIXELS
    {
        return Err(DimensionLimit);
    }
    // Restrict to the formats actually supported by image's TIFF adapter.
    // The decoder's constructor also reads SampleFormat and ChromaSubsampling.
    let photometric = dir.scalar(262)?;
    if !matches!(photometric, 0 | 1 | 2 | 5) {
        return Err(UnsupportedLayout);
    }
    let compression = dir.optional_scalar(259, 1)?;
    if !matches!(compression, 1 | 5 | 8 | 32946 | 32773) {
        return Err(UnsupportedLayout); // In particular, reject JPEG tables.
    }
    let samples = dir.optional_scalar(277, 1)?;
    if !(1..=4).contains(&samples) || dir.optional_scalar(284, 1)? != 1 {
        return Err(UnsupportedLayout); // No planar multiband layout.
    }
    let bits = if let Some(entry) = dir.tag(258) {
        if entry.count != 1 && entry.count != samples as usize {
            return Err(UnsupportedLayout);
        }
        let first = entry.unsigned(order, 0)?;
        for i in 1..entry.count {
            if entry.unsigned(order, i)? != first {
                return Err(UnsupportedLayout);
            }
        }
        first
    } else {
        1
    };
    if !matches!(bits, 1 | 8 | 16) || (bits == 1 && samples != 1) {
        return Err(UnsupportedLayout);
    }
    for tag in [338, 339] {
        if let Some(entry) = dir.tag(tag) {
            if entry.count > samples as usize {
                return Err(UnsupportedLayout);
            }
            for i in 0..entry.count {
                let value = entry.unsigned(order, i)?;
                if (tag == 339 && value != 1) || (tag == 338 && value > 2) {
                    return Err(UnsupportedLayout);
                }
            }
        }
    }
    if let Some(entry) = dir.tag(530) {
        if entry.count != 2 || entry.unsigned(order, 0)? == 0 || entry.unsigned(order, 1)? == 0 {
            return Err(UnsupportedLayout);
        }
        for i in 0..2 {
            if entry.unsigned(order, i)? > 16 {
                return Err(UnsupportedLayout);
            }
        }
    }
    if dir.optional_scalar(317, 1)? > 3 {
        return Err(UnsupportedLayout);
    }

    let strip_offsets = dir.tag(273);
    let strip_counts = dir.tag(279);
    let tile_offsets = dir.tag(324);
    let tile_counts = dir.tag(325);
    let strip = strip_offsets.is_some() || strip_counts.is_some();
    let tile = tile_offsets.is_some() || tile_counts.is_some();
    let (offsets, counts, expected, tile_dimensions, strip_rows) = match (strip, tile) {
        (true, false) => {
            let rows = dir.optional_scalar(278, height)?;
            // TIFF writers may declare a strip capacity larger than the
            // image height (including the standard all-rows default). The
            // effective rows below are still capped by `height`; zero alone
            // is invalid. Rejecting rows > height also rejects image's own
            // otherwise valid TIFF encoder output for small images.
            if rows == 0 {
                return Err(UnsupportedLayout);
            }
            (
                strip_offsets.ok_or(Malformed)?,
                strip_counts.ok_or(Malformed)?,
                height.div_ceil(rows),
                None,
                rows,
            )
        }
        (false, true) => {
            let tw = dir.scalar(322)?;
            let th = dir.scalar(323)?;
            if tw == 0
                || th == 0
                || tw > MAX_TIFF_DIMENSION
                || th > MAX_TIFF_DIMENSION
                || u64::from(tw) * u64::from(th) > MAX_TIFF_PIXELS
            {
                return Err(UnsupportedLayout);
            }
            let expected = u64::from(width.div_ceil(tw)) * u64::from(height.div_ceil(th));
            (
                tile_offsets.ok_or(Malformed)?,
                tile_counts.ok_or(Malformed)?,
                u32::try_from(expected).map_err(|_| Malformed)?,
                Some((tw, th)),
                0,
            )
        }
        _ => return Err(UnsupportedLayout),
    };
    if expected == 0
        || expected as usize > MAX_CHUNKS
        || offsets.count != expected as usize
        || counts.count != expected as usize
    {
        return Err(Malformed);
    }
    for i in 0..expected as usize {
        let offset = usize::try_from(offsets.unsigned(order, i)?).map_err(|_| Malformed)?;
        let size = usize::try_from(counts.unsigned(order, i)?).map_err(|_| Malformed)?;
        if size == 0 || offset < 8 || offset.checked_add(size).is_none_or(|end| end > bytes.len()) {
            return Err(Malformed);
        }
    }
    // Uncompressed data must contain every pixel row *before* construction.
    // Compressed stream validity cannot be established without decompression;
    // the range and size of its declared compressed bytes were checked above.
    if compression == 1 {
        let (chunk_width, chunk_height) = match tile_dimensions {
            Some(dims) => dims,
            None => (width, strip_rows),
        };
        let row_bytes = (u64::from(chunk_width) * u64::from(samples) * u64::from(bits)).div_ceil(8);
        for i in 0..expected as usize {
            let rows = if tile_dimensions.is_some() {
                chunk_height // TIFF uncompressed tiles include padding at edges.
            } else {
                chunk_height.min(height - i as u32 * chunk_height)
            };
            if u64::from(counts.unsigned(order, i)?) < row_bytes * u64::from(rows) {
                return Err(Malformed);
            }
        }
    }
    Ok((width, height))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny(big: bool) -> Vec<u8> {
        tiny_layout(big, false)
    }

    fn tiny_layout(big: bool, tiled: bool) -> Vec<u8> {
        let mut out = if big {
            b"MM\0*\0\0\0\x08".to_vec()
        } else {
            b"II*\0\x08\0\0\0".to_vec()
        };
        let u16b = |v: u16| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let u32b = |v: u32| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let entries: &[(u16, u16, u32)] = if tiled {
            &[
                (256, 4, 1),
                (257, 4, 1),
                (258, 3, 8),
                (259, 3, 1),
                (262, 3, 1),
                (322, 4, 2),
                (323, 4, 1),
                (324, 4, 0),
                (325, 4, 2),
            ]
        } else {
            &[
                (256, 4, 1),
                (257, 4, 1),
                (258, 3, 8),
                (259, 3, 1),
                (262, 3, 1),
                (273, 4, 0),
                (277, 3, 1),
                (278, 4, 1),
                (279, 4, 1),
            ]
        };
        out.extend(u16b(entries.len() as u16));
        let pixel_offset = 8 + 2 + entries.len() as u32 * 12 + 4;
        for &(tag, kind, value) in entries {
            out.extend(u16b(tag));
            out.extend(u16b(kind));
            out.extend(u32b(1));
            if kind == 3 {
                out.extend(u16b(value as u16));
                out.extend([0, 0]);
            } else {
                out.extend(u32b(if tag == 273 || tag == 324 {
                    pixel_offset
                } else {
                    value
                }));
            }
        }
        out.extend(u32b(0));
        out.push(127);
        if tiled {
            out.push(0); // padding for an uncompressed 2x1 tile
        }
        out
    }

    fn value_pos(tag_index: usize) -> usize {
        8 + 2 + tag_index * 12 + 8
    }

    #[test]
    fn little_and_big_endian_grayscale() {
        for big in [false, true] {
            assert_eq!(check_tiff(&tiny(big)), Ok((1, 1)));
        }
    }

    #[test]
    fn invalid_headers_and_counts() {
        let mut t = tiny(false);
        t[2] = 43;
        assert_eq!(check_tiff(&t), Err(TiffPreflightError::UnsupportedLayout));
        let mut t = tiny(false);
        t[8..10].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(check_tiff(&t), Err(TiffPreflightError::Malformed));
        let mut t = tiny(false);
        let entry_count_pos = 8 + 2 + 8 * 12 + 4;
        t[entry_count_pos..entry_count_pos + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(check_tiff(&t), Err(TiffPreflightError::Malformed));
        let mut t = tiny(false);
        t[10 + 5 * 12 + 4..10 + 5 * 12 + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(check_tiff(&t), Err(TiffPreflightError::Malformed));
    }

    #[test]
    fn rejects_bad_pixel_extents_and_dimensions() {
        let mut t = tiny(false);
        t.pop();
        assert_eq!(check_tiff(&t), Err(TiffPreflightError::Malformed));
        let mut t = tiny(false);
        t[value_pos(5)..value_pos(5) + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(check_tiff(&t), Err(TiffPreflightError::Malformed));
        let mut t = tiny(false);
        t[value_pos(8)..value_pos(8) + 4].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(check_tiff(&t), Err(TiffPreflightError::Malformed));
        let mut t = tiny(false);
        t[value_pos(0)..value_pos(0) + 4].copy_from_slice(&4097u32.to_le_bytes());
        assert_eq!(check_tiff(&t), Err(TiffPreflightError::DimensionLimit));
        let mut t = tiny(false);
        t[value_pos(0)..value_pos(0) + 4].copy_from_slice(&2048u32.to_le_bytes());
        t[value_pos(1)..value_pos(1) + 4].copy_from_slice(&2048u32.to_le_bytes());
        assert_eq!(check_tiff(&t), Err(TiffPreflightError::DimensionLimit));
    }

    #[test]
    fn padded_tile_and_truncated_tile_are_checked() {
        let mut t = tiny_layout(false, true);
        assert_eq!(check_tiff(&t), Ok((1, 1)));
        t.pop();
        assert_eq!(check_tiff(&t), Err(TiffPreflightError::Malformed));
        t.push(0);
        t[value_pos(7)..value_pos(7) + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(check_tiff(&t), Err(TiffPreflightError::Malformed));
    }

    #[test]
    fn oversized_rows_per_strip_capacity_is_valid_but_zero_is_not() {
        let mut t = tiny(false);
        let rows = value_pos(7);
        for capacity in [333_334_u32, u32::MAX] {
            t[rows..rows + 4].copy_from_slice(&capacity.to_le_bytes());
            assert_eq!(check_tiff(&t), Ok((1, 1)));
        }
        t[rows..rows + 4].copy_from_slice(&0_u32.to_le_bytes());
        assert_eq!(check_tiff(&t), Err(TiffPreflightError::UnsupportedLayout));
    }

    #[test]
    fn compressed_strip_has_bounded_declared_extent() {
        let mut t = tiny(true);
        t[value_pos(3)..value_pos(3) + 2].copy_from_slice(&32773u16.to_be_bytes());
        t[value_pos(8)..value_pos(8) + 4].copy_from_slice(&2u32.to_be_bytes());
        // A valid PackBits literal run containing one grayscale pixel.
        *t.last_mut().unwrap() = 0;
        t.push(127);
        assert_eq!(check_tiff(&t), Ok((1, 1)));
        t.pop();
        assert_eq!(check_tiff(&t), Err(TiffPreflightError::Malformed));
    }

    #[test]
    fn rejects_metadata_value_reference_outside_file() {
        let mut t = tiny(false);
        // BitsPerSample: three SHORT values at an off-file LONG offset.
        let entry = 10 + 2 * 12;
        t[entry + 4..entry + 8].copy_from_slice(&3u32.to_le_bytes());
        t[entry + 8..entry + 12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(check_tiff(&t), Err(TiffPreflightError::Malformed));
    }
}
