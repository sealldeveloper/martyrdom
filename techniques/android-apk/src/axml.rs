use std::collections::BTreeMap;

use crate::PluginError;

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Element {
    pub name: String,
    pub attributes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XmlDocument {
    pub events: Vec<(bool, Element)>,
}

fn u16le(data: &[u8], offset: usize) -> Result<u16, PluginError> {
    let bytes = data.get(offset..offset + 2).ok_or_else(|| {
        PluginError::MalformedManifest(format!("u16 outside manifest at {offset}"))
    })?;
    Ok(u16::from_le_bytes(bytes.try_into().unwrap()))
}
fn u32le(data: &[u8], offset: usize) -> Result<u32, PluginError> {
    let bytes = data.get(offset..offset + 4).ok_or_else(|| {
        PluginError::MalformedManifest(format!("u32 outside manifest at {offset}"))
    })?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}
fn checked_range<'a>(
    data: &'a [u8],
    offset: usize,
    length: usize,
    what: &str,
) -> Result<&'a [u8], PluginError> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| PluginError::MalformedManifest(format!("{what} range overflow")))?;
    data.get(offset..end)
        .ok_or_else(|| PluginError::MalformedManifest(format!("{what} outside manifest")))
}

fn decode_length8(data: &[u8], offset: &mut usize) -> Result<usize, PluginError> {
    let first = *data
        .get(*offset)
        .ok_or_else(|| PluginError::MalformedManifest("truncated UTF-8 string length".into()))?;
    *offset += 1;
    if first & 0x80 == 0 {
        return Ok(first as usize);
    }
    let second = *data
        .get(*offset)
        .ok_or_else(|| PluginError::MalformedManifest("truncated UTF-8 string length".into()))?;
    *offset += 1;
    Ok((((first & 0x7f) as usize) << 8) | second as usize)
}
fn decode_length16(data: &[u8], offset: &mut usize) -> Result<usize, PluginError> {
    let first = u16le(data, *offset)?;
    *offset += 2;
    if first & 0x8000 == 0 {
        return Ok(first as usize);
    }
    let second = u16le(data, *offset)?;
    *offset += 2;
    Ok((((first & 0x7fff) as usize) << 16) | second as usize)
}

fn parse_string_pool(data: &[u8], chunk: usize, size: usize) -> Result<Vec<String>, PluginError> {
    let header_size = u16le(data, chunk + 2)? as usize;
    if header_size < 28 || header_size > size {
        return Err(PluginError::MalformedManifest(
            "invalid string-pool header".into(),
        ));
    }
    let count = u32le(data, chunk + 8)? as usize;
    if count > 1_000_000 {
        return Err(PluginError::MalformedManifest(
            "excessive string-pool count".into(),
        ));
    }
    let flags = u32le(data, chunk + 16)?;
    let strings_start = u32le(data, chunk + 20)? as usize;
    let offsets_start = chunk + header_size;
    checked_range(
        data,
        offsets_start,
        count
            .checked_mul(4)
            .ok_or_else(|| PluginError::MalformedManifest("string offset overflow".into()))?,
        "string offsets",
    )?;
    let pool_start = chunk
        .checked_add(strings_start)
        .ok_or_else(|| PluginError::MalformedManifest("string pool overflow".into()))?;
    let chunk_end = chunk + size;
    if pool_start > chunk_end {
        return Err(PluginError::MalformedManifest(
            "string data outside pool".into(),
        ));
    }
    let utf8 = flags & 0x100 != 0;
    let mut out = Vec::with_capacity(count);
    let mut utf16_buf = Vec::new();
    for index in 0..count {
        let relative = u32le(data, offsets_start + index * 4)? as usize;
        let mut cursor = pool_start
            .checked_add(relative)
            .ok_or_else(|| PluginError::MalformedManifest("string offset overflow".into()))?;
        if cursor >= chunk_end {
            return Err(PluginError::MalformedManifest(
                "string offset outside pool".into(),
            ));
        }
        let value = if utf8 {
            let _utf16_len = decode_length8(data, &mut cursor)?;
            let byte_len = decode_length8(data, &mut cursor)?;
            let bytes = checked_range(data, cursor, byte_len, "UTF-8 string")?;
            if cursor + byte_len >= chunk_end {
                return Err(PluginError::MalformedManifest(
                    "unterminated UTF-8 string".into(),
                ));
            }
            String::from_utf8_lossy(bytes).into_owned()
        } else {
            let units = decode_length16(data, &mut cursor)?;
            let bytes = checked_range(
                data,
                cursor,
                units.checked_mul(2).ok_or_else(|| {
                    PluginError::MalformedManifest("UTF-16 string overflow".into())
                })?,
                "UTF-16 string",
            )?;
            if cursor + units * 2 + 2 > chunk_end {
                return Err(PluginError::MalformedManifest(
                    "unterminated UTF-16 string".into(),
                ));
            }
            utf16_buf.clear();
            utf16_buf.extend(
                bytes
                    .chunks_exact(2)
                    .map(|b| u16::from_le_bytes([b[0], b[1]])),
            );
            String::from_utf16_lossy(&utf16_buf)
        };
        out.push(value);
    }
    Ok(out)
}

fn pool_string(pool: &[String], index: u32) -> Option<&str> {
    if index == u32::MAX {
        None
    } else {
        pool.get(index as usize).map(String::as_str)
    }
}
fn typed_value(pool: &[String], raw: u32, data_type: u8, value: u32) -> String {
    if let Some(raw) = pool_string(pool, raw) {
        return raw.to_owned();
    }
    match data_type {
        0x03 => pool_string(pool, value).unwrap_or("").to_owned(),
        0x10 => value.to_string(),
        0x11 => format!("0x{value:08x}"),
        0x12 => (value != 0).to_string(),
        0x01 => format!("@0x{value:08x}"),
        0x02 => format!("?0x{value:08x}"),
        0x04 => f32::from_bits(value).to_string(),
        _ => format!("0x{value:08x}"),
    }
}

pub fn parse_binary_xml(data: &[u8]) -> Result<XmlDocument, PluginError> {
    if data.len() < 8 || u16le(data, 0)? != 0x0003 {
        return Err(PluginError::MalformedManifest(
            "not Android binary XML".into(),
        ));
    }
    let declared = u32le(data, 4)? as usize;
    if declared > data.len() || declared < 8 {
        return Err(PluginError::MalformedManifest(
            "invalid XML container size".into(),
        ));
    }
    let mut strings = Vec::new();
    let mut resource_map = Vec::new();
    let mut document = XmlDocument::default();
    let mut offset = u16le(data, 2)? as usize;
    let mut chunks = 0usize;
    while offset < declared {
        chunks += 1;
        if chunks > 1_000_000 {
            return Err(PluginError::MalformedManifest(
                "excessive XML chunk count".into(),
            ));
        }
        let kind = u16le(data, offset)?;
        let header_size = u16le(data, offset + 2)? as usize;
        let size = u32le(data, offset + 4)? as usize;
        if header_size < 8
            || size < header_size
            || offset.checked_add(size).is_none_or(|end| end > declared)
        {
            return Err(PluginError::MalformedManifest(format!(
                "invalid chunk at {offset}"
            )));
        }
        match kind {
            RES_STRING_POOL_TYPE => strings = parse_string_pool(data, offset, size)?,
            RES_XML_RESOURCE_MAP_TYPE => {
                let count = (size - header_size) / 4;
                resource_map.clear();
                for i in 0..count {
                    resource_map.push(u32le(data, offset + header_size + i * 4)?);
                }
            }
            RES_XML_START_ELEMENT_TYPE => {
                if header_size < 16 || size < 36 {
                    return Err(PluginError::MalformedManifest(
                        "short start-element chunk".into(),
                    ));
                }
                let name_idx = u32le(data, offset + 20)?;
                let name = pool_string(&strings, name_idx)
                    .ok_or_else(|| {
                        PluginError::MalformedManifest("element name outside string pool".into())
                    })?
                    .to_owned();
                let attribute_start = u16le(data, offset + 24)? as usize;
                let attribute_size = u16le(data, offset + 26)? as usize;
                let attribute_count = u16le(data, offset + 28)? as usize;
                if attribute_size < 20 || attribute_count > 65_535 {
                    return Err(PluginError::MalformedManifest(
                        "invalid attribute table".into(),
                    ));
                }
                let base = offset + 16 + attribute_start;
                let bytes = attribute_count.checked_mul(attribute_size).ok_or_else(|| {
                    PluginError::MalformedManifest("attribute table overflow".into())
                })?;
                if base
                    .checked_add(bytes)
                    .is_none_or(|end| end > offset + size)
                {
                    return Err(PluginError::MalformedManifest(
                        "attribute table outside chunk".into(),
                    ));
                }
                let mut attributes = BTreeMap::new();
                for index in 0..attribute_count {
                    let at = base + index * attribute_size;
                    let name_index = u32le(data, at + 4)?;
                    let raw = u32le(data, at + 8)?;
                    let data_type = *data.get(at + 15).ok_or_else(|| {
                        PluginError::MalformedManifest("truncated typed attribute".into())
                    })?;
                    let value = u32le(data, at + 16)?;
                    let attr_name = pool_string(&strings, name_index)
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| {
                            let resource = resource_map
                                .get(name_index as usize)
                                .copied()
                                .unwrap_or_default();
                            format!("resource_0x{resource:08x}")
                        });
                    attributes.insert(attr_name, typed_value(&strings, raw, data_type, value));
                }
                document.events.push((true, Element { name, attributes }));
            }
            RES_XML_END_ELEMENT_TYPE => {
                let name_idx = u32le(data, offset + 20)?;
                let name = pool_string(&strings, name_idx).unwrap_or("").to_owned();
                document.events.push((
                    false,
                    Element {
                        name,
                        attributes: BTreeMap::new(),
                    },
                ));
            }
            _ => {}
        }
        offset += size;
    }
    if document.events.is_empty() {
        return Err(PluginError::MalformedManifest(
            "manifest contains no XML elements".into(),
        ));
    }
    Ok(document)
}

#[cfg(test)]
mod tests {
    use super::typed_value;
    #[test]
    fn renders_typed_values() {
        assert_eq!(typed_value(&[], u32::MAX, 0x12, 1), "true");
        assert_eq!(typed_value(&[], u32::MAX, 0x10, 33), "33");
        assert_eq!(typed_value(&[], u32::MAX, 0x01, 0x7f010001), "@0x7f010001");
    }
}
