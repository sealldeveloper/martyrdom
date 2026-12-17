use crate::model::MetadataBlock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Jpeg,
    Tiff,
    Png,
    Gif,
    Bmp,
    WebP,
    Heif,
    Avif,
}

impl ImageFormat {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Jpeg => "JPEG",
            Self::Tiff => "TIFF",
            Self::Png => "PNG",
            Self::Gif => "GIF",
            Self::Bmp => "BMP",
            Self::WebP => "WebP",
            Self::Heif => "HEIF/HEIC",
            Self::Avif => "AVIF",
        }
    }

    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Tiff => "image/tiff",
            Self::Png => "image/png",
            Self::Gif => "image/gif",
            Self::Bmp => "image/bmp",
            Self::WebP => "image/webp",
            Self::Heif => "image/heif",
            Self::Avif => "image/avif",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ContainerInfo {
    pub format: ImageFormat,
    pub dimensions: Option<(u32, u32)>,
    pub blocks: Vec<MetadataBlock>,
    pub xmp_packets: Vec<Packet>,
    pub iptc_packets: Vec<Packet>,
}

#[derive(Debug, Clone)]
pub struct Packet {
    pub offset: usize,
    pub data: Vec<u8>,
}

pub fn inspect(bytes: &[u8], max_xmp_bytes: usize) -> Option<ContainerInfo> {
    let format = detect(bytes)?;
    let dimensions = dimensions(bytes, format);
    let mut info = ContainerInfo {
        format,
        dimensions,
        blocks: Vec::new(),
        xmp_packets: Vec::new(),
        iptc_packets: Vec::new(),
    };
    match format {
        ImageFormat::Jpeg => inspect_jpeg(bytes, max_xmp_bytes, &mut info),
        ImageFormat::Png => inspect_png(bytes, max_xmp_bytes, &mut info),
        ImageFormat::WebP => inspect_webp(bytes, max_xmp_bytes, &mut info),
        ImageFormat::Tiff => info.blocks.push(MetadataBlock {
            kind: "EXIF/TIFF".into(),
            offset: 0,
            length: bytes.len() as u64,
        }),
        ImageFormat::Heif | ImageFormat::Avif => inspect_isobmff(bytes, max_xmp_bytes, &mut info),
        ImageFormat::Gif | ImageFormat::Bmp => find_embedded_xmp(bytes, max_xmp_bytes, &mut info),
    }
    info.blocks.sort();
    info.blocks.dedup();
    info.xmp_packets.sort_by_key(|packet| packet.offset);
    info.xmp_packets.dedup_by_key(|packet| packet.offset);
    Some(info)
}

pub(crate) fn detect(bytes: &[u8]) -> Option<ImageFormat> {
    if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some(ImageFormat::Jpeg);
    }
    if bytes.starts_with(b"II*\0") || bytes.starts_with(b"MM\0*") {
        return Some(ImageFormat::Tiff);
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(ImageFormat::Png);
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some(ImageFormat::Gif);
    }
    if bytes.starts_with(b"BM") {
        return Some(ImageFormat::Bmp);
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(ImageFormat::WebP);
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        let end = usize::try_from(be_u32(bytes, 0)?).ok()?.min(bytes.len());
        let brands = &bytes[8..end];
        if brands
            .chunks(4)
            .any(|brand| matches!(brand, b"avif" | b"avis"))
        {
            return Some(ImageFormat::Avif);
        }
        if brands.chunks(4).any(|brand| {
            matches!(
                brand,
                b"heic" | b"heix" | b"hevc" | b"hevx" | b"mif1" | b"msf1"
            )
        }) {
            return Some(ImageFormat::Heif);
        }
    }
    None
}

fn dimensions(bytes: &[u8], format: ImageFormat) -> Option<(u32, u32)> {
    match format {
        ImageFormat::Jpeg => jpeg_dimensions(bytes),
        ImageFormat::Png if bytes.len() >= 24 => Some((be_u32(bytes, 16)?, be_u32(bytes, 20)?)),
        ImageFormat::Gif if bytes.len() >= 10 => Some((
            u16::from_le_bytes([bytes[6], bytes[7]]) as u32,
            u16::from_le_bytes([bytes[8], bytes[9]]) as u32,
        )),
        ImageFormat::Bmp if bytes.len() >= 22 => {
            let dib_size = le_u32(bytes, 14)?;
            if dib_size == 12 {
                Some((
                    u16::from_le_bytes(bytes[18..20].try_into().ok()?) as u32,
                    u16::from_le_bytes(bytes[20..22].try_into().ok()?) as u32,
                ))
            } else if dib_size >= 40 && bytes.len() >= 26 {
                let width = i32::from_le_bytes(bytes[18..22].try_into().ok()?);
                let height = i32::from_le_bytes(bytes[22..26].try_into().ok()?);
                if width == i32::MIN || height == i32::MIN {
                    None
                } else {
                    Some((width.unsigned_abs(), height.unsigned_abs()))
                }
            } else {
                None
            }
        }
        ImageFormat::WebP => webp_dimensions(bytes),
        ImageFormat::Heif | ImageFormat::Avif => isobmff_dimensions(bytes),
        ImageFormat::Tiff => None,
        _ => None,
    }
    .filter(|(width, height)| *width > 0 && *height > 0)
}

fn jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut cursor = 2usize;
    while cursor + 4 <= bytes.len() {
        if bytes[cursor] != 0xff {
            cursor += 1;
            continue;
        }
        while cursor < bytes.len() && bytes[cursor] == 0xff {
            cursor += 1;
        }
        let marker = *bytes.get(cursor)?;
        cursor += 1;
        if marker == 0xd9 || marker == 0xda {
            break;
        }
        if matches!(marker, 0x01 | 0xd0..=0xd7) {
            continue;
        }
        let length = be_u16(bytes, cursor)? as usize;
        if length < 2 || cursor.checked_add(length)? > bytes.len() {
            break;
        }
        if matches!(marker, 0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf) && length >= 7 {
            let height = be_u16(bytes, cursor + 3)? as u32;
            let width = be_u16(bytes, cursor + 5)? as u32;
            return Some((width, height));
        }
        cursor += length;
    }
    None
}

fn webp_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut cursor = 12usize;
    while cursor + 8 <= bytes.len() {
        let kind = &bytes[cursor..cursor + 4];
        let size = le_u32(bytes, cursor + 4)? as usize;
        let data = cursor + 8;
        let end = data.checked_add(size)?;
        if end > bytes.len() {
            break;
        }
        match kind {
            b"VP8X" if size >= 10 => {
                let width = 1 + le_u24(bytes, data + 4)?;
                let height = 1 + le_u24(bytes, data + 7)?;
                return Some((width, height));
            }
            b"VP8L" if size >= 5 && bytes[data] == 0x2f => {
                let bits = le_u32(bytes, data + 1)?;
                let width = (bits & 0x3fff) + 1;
                let height = ((bits >> 14) & 0x3fff) + 1;
                return Some((width, height));
            }
            b"VP8 " if size >= 10 && bytes.get(data + 3..data + 6) == Some(&[0x9d, 0x01, 0x2a]) => {
                let width = u16::from_le_bytes([bytes[data + 6], bytes[data + 7]]) & 0x3fff;
                let height = u16::from_le_bytes([bytes[data + 8], bytes[data + 9]]) & 0x3fff;
                return Some((width as u32, height as u32));
            }
            _ => {}
        }
        cursor = end + (size & 1);
    }
    None
}

fn isobmff_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    for index in 4..bytes.len().saturating_sub(12) {
        if &bytes[index..index + 4] == b"ispe" {
            let width = be_u32(bytes, index + 8)?;
            let height = be_u32(bytes, index + 12)?;
            if width > 0 && height > 0 {
                return Some((width, height));
            }
        }
    }
    None
}

fn inspect_jpeg(bytes: &[u8], max_xmp_bytes: usize, info: &mut ContainerInfo) {
    let mut cursor = 2usize;
    while cursor + 4 <= bytes.len() {
        if bytes[cursor] != 0xff {
            cursor += 1;
            continue;
        }
        let marker_start = cursor;
        while cursor < bytes.len() && bytes[cursor] == 0xff {
            cursor += 1;
        }
        let Some(&marker) = bytes.get(cursor) else {
            break;
        };
        cursor += 1;
        if marker == 0xd9 || marker == 0xda {
            break;
        }
        if matches!(marker, 0x01 | 0xd0..=0xd7) {
            continue;
        }
        let Some(length) = be_u16(bytes, cursor).map(usize::from) else {
            break;
        };
        if length < 2 {
            break;
        }
        let data = cursor + 2;
        let Some(end) = cursor.checked_add(length) else {
            break;
        };
        if end > bytes.len() {
            break;
        }
        let payload = &bytes[data..end];
        if marker == 0xe1 && payload.starts_with(b"Exif\0\0") {
            info.blocks.push(MetadataBlock {
                kind: "EXIF".into(),
                offset: marker_start as u64,
                length: (end - marker_start) as u64,
            });
        } else if marker == 0xe1 && payload.starts_with(b"http://ns.adobe.com/xap/1.0/\0") {
            let header = b"http://ns.adobe.com/xap/1.0/\0".len();
            let packet = &payload[header..];
            if packet.len() <= max_xmp_bytes {
                info.blocks.push(MetadataBlock {
                    kind: "XMP".into(),
                    offset: (data + header) as u64,
                    length: packet.len() as u64,
                });
                info.xmp_packets.push(Packet {
                    offset: data + header,
                    data: packet.to_vec(),
                });
            }
        } else if marker == 0xed && payload.starts_with(b"Photoshop 3.0\0") {
            info.blocks.push(MetadataBlock {
                kind: "IPTC/Photoshop APP13".into(),
                offset: marker_start as u64,
                length: (end - marker_start) as u64,
            });
            info.iptc_packets.push(Packet {
                offset: data,
                data: payload.to_vec(),
            });
        }
        cursor = end;
    }
    if info.xmp_packets.is_empty() {
        find_embedded_xmp(bytes, max_xmp_bytes, info);
    }
}

fn inspect_png(bytes: &[u8], max_xmp_bytes: usize, info: &mut ContainerInfo) {
    let mut cursor = 8usize;
    while cursor + 12 <= bytes.len() {
        let Some(size) = be_u32(bytes, cursor).map(|value| value as usize) else {
            break;
        };
        let kind = &bytes[cursor + 4..cursor + 8];
        let data = cursor + 8;
        let Some(end) = data.checked_add(size) else {
            break;
        };
        if end + 4 > bytes.len() {
            break;
        }
        if kind == b"eXIf" {
            info.blocks.push(MetadataBlock {
                kind: "EXIF".into(),
                offset: data as u64,
                length: size as u64,
            });
        } else if kind == b"iTXt" || kind == b"tEXt" {
            let chunk = &bytes[data..end];
            if let Some(packet) = png_xmp_payload(chunk, kind == b"iTXt") {
                if packet.len() <= max_xmp_bytes {
                    let relative = chunk.len().saturating_sub(packet.len());
                    info.blocks.push(MetadataBlock {
                        kind: "XMP".into(),
                        offset: (data + relative) as u64,
                        length: packet.len() as u64,
                    });
                    info.xmp_packets.push(Packet {
                        offset: data + relative,
                        data: packet.to_vec(),
                    });
                }
            }
        }
        cursor = end + 4;
        if kind == b"IEND" {
            break;
        }
    }
    if info.xmp_packets.is_empty() {
        find_embedded_xmp(bytes, max_xmp_bytes, info);
    }
}

fn png_xmp_payload(chunk: &[u8], international: bool) -> Option<&[u8]> {
    let keyword_end = chunk.iter().position(|byte| *byte == 0)?;
    if !chunk[..keyword_end].eq_ignore_ascii_case(b"XML:com.adobe.xmp") {
        return None;
    }
    if !international {
        return chunk.get(keyword_end + 1..);
    }
    let flag = *chunk.get(keyword_end + 1)?;
    if flag != 0 {
        return None;
    }
    let mut cursor = keyword_end + 3;
    cursor += chunk.get(cursor..)?.iter().position(|byte| *byte == 0)? + 1;
    cursor += chunk.get(cursor..)?.iter().position(|byte| *byte == 0)? + 1;
    chunk.get(cursor..)
}

fn inspect_webp(bytes: &[u8], max_xmp_bytes: usize, info: &mut ContainerInfo) {
    let mut cursor = 12usize;
    while cursor + 8 <= bytes.len() {
        let kind = &bytes[cursor..cursor + 4];
        let Some(size) = le_u32(bytes, cursor + 4).map(|value| value as usize) else {
            break;
        };
        let data = cursor + 8;
        let Some(end) = data.checked_add(size) else {
            break;
        };
        if end > bytes.len() {
            break;
        }
        if kind == b"EXIF" {
            info.blocks.push(MetadataBlock {
                kind: "EXIF".into(),
                offset: data as u64,
                length: size as u64,
            });
        } else if kind == b"XMP " && size <= max_xmp_bytes {
            info.blocks.push(MetadataBlock {
                kind: "XMP".into(),
                offset: data as u64,
                length: size as u64,
            });
            info.xmp_packets.push(Packet {
                offset: data,
                data: bytes[data..end].to_vec(),
            });
        }
        cursor = end + (size & 1);
    }
    if info.xmp_packets.is_empty() {
        find_embedded_xmp(bytes, max_xmp_bytes, info);
    }
}

fn inspect_isobmff(bytes: &[u8], max_xmp_bytes: usize, info: &mut ContainerInfo) {
    if let Some(index) = find_bytes(bytes, b"Exif\0\0", 0) {
        info.blocks.push(MetadataBlock {
            kind: "EXIF".into(),
            offset: index as u64,
            length: bytes.len().saturating_sub(index) as u64,
        });
    }
    find_embedded_xmp(bytes, max_xmp_bytes, info);
}

fn find_embedded_xmp(bytes: &[u8], max_xmp_bytes: usize, info: &mut ContainerInfo) {
    for start_marker in [b"<x:xmpmeta".as_slice(), b"<xmpmeta".as_slice()] {
        let mut search_from = 0usize;
        while let Some(start) = find_bytes(bytes, start_marker, search_from) {
            let candidates = [b"</x:xmpmeta>".as_slice(), b"</xmpmeta>".as_slice()];
            let mut ending = None;
            for marker in candidates {
                if let Some(relative) = find_bytes(bytes, marker, start) {
                    let end = relative.saturating_add(marker.len());
                    if end.saturating_sub(start) <= max_xmp_bytes {
                        ending = Some(end);
                        break;
                    }
                }
            }
            if let Some(end) = ending {
                if !info.xmp_packets.iter().any(|packet| packet.offset == start) {
                    info.blocks.push(MetadataBlock {
                        kind: "XMP".into(),
                        offset: start as u64,
                        length: (end - start) as u64,
                    });
                    info.xmp_packets.push(Packet {
                        offset: start,
                        data: bytes[start..end].to_vec(),
                    });
                }
                search_from = end;
            } else {
                break;
            }
            if info.xmp_packets.len() >= 4 {
                break;
            }
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= haystack.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|position| from + position)
}

fn be_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn be_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn le_u24(bytes: &[u8], offset: usize) -> Option<u32> {
    let value = bytes.get(offset..offset + 3)?;
    Some(value[0] as u32 | (value[1] as u32) << 8 | (value[2] as u32) << 16)
}

#[cfg(test)]
mod tests {
    use super::{ImageFormat, inspect};

    #[test]
    fn finds_png_dimensions() {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        png.extend_from_slice(&640u32.to_be_bytes());
        png.extend_from_slice(&480u32.to_be_bytes());
        png.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
        let info = inspect(&png, 1024).unwrap();
        assert_eq!(info.format, ImageFormat::Png);
        assert_eq!(info.dimensions, Some((640, 480)));
    }
}
