//! Bounded gzip decompression and pure-Rust protobuf wire decoder for Apple Notes `ZDATA`.
//!
//! Apple Notes `ZICNOTEDATA.ZDATA` stores a gzip-compressed `NoteStoreProto`:
//! - Outer `NoteStoreProto`: field 2 (`Document`)
//! - `Document`: field 3 (`Note`)
//! - `Note`:
//!   - field 2 (`note_text`: UTF-8 string)
//!   - field 5 (`attribute_run`: repeated `AttributeRun`)
//! - `AttributeRun`:
//!   - field 1 (`length`: uint32 UTF-16 code-unit length)
//!   - field 2 (`paragraph_style`: `ParagraphStyle`)
//!     - field 1 (`style_type`: int32; 103 = checklist)
//!     - field 5 (`checklist`: `Checklist`)
//!       - field 1 (`uuid`: bytes)
//!       - field 2 (`done`: uint32; 0 = todo, 1 = done)
//!   - field 9 (`link`: UTF-8 string URL)
//!   - field 12 (`attachment_info`: `AttachmentInfo`)
//!     - field 1 (`attachment_identifier`: UTF-8 string)
//!     - field 2 (`type_uti`: UTF-8 string)

use flate2::read::GzDecoder;
use serde::Serialize;
use std::io::Read;
use thiserror::Error;
use zeroize::Zeroizing;

/// Maximum decompressed `ZDATA` size (16 MiB).
pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
/// Maximum allowed gzip expansion ratio (100:1 zip-bomb guard).
pub const MAX_COMPRESSION_RATIO: usize = 100;
/// Maximum protobuf nesting depth.
const MAX_PROTO_DEPTH: usize = 16;
/// Maximum number of attribute runs decoded per note.
const MAX_ATTRIBUTE_RUNS: usize = 100_000;
/// Maximum number of checklist items / links / attachments recorded per note.
const MAX_EXTRACTED_ITEMS: usize = 4_096;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ZDataError {
    #[error("ZDATA payload is empty or not gzip-compressed")]
    NotGzip,
    #[error("ZDATA decompression exceeded safety or zip-bomb limits")]
    DecompressionLimit,
    #[error("ZDATA gzip stream is corrupted")]
    CorruptGzip,
    #[error("ZDATA protobuf payload is malformed")]
    MalformedProtobuf,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ChecklistItem {
    pub text: String,
    pub done: bool,
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NoteAttachment {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_uti: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecodedNoteBody {
    pub text: String,
    pub checklists: Vec<ChecklistItem>,
    pub links: Vec<String>,
    pub attachment_utis: Vec<String>,
    pub attachments: Vec<NoteAttachment>,
    pub run_count: usize,
}

/// Decompress a gzip-encoded `ZDATA` blob with a 16 MiB absolute cap and 100:1 zip-bomb guard.
pub fn decompress_zdata(compressed: &[u8]) -> Result<Zeroizing<Vec<u8>>, ZDataError> {
    if compressed.len() < 2 || compressed[0] != 0x1f || compressed[1] != 0x8b {
        return Err(ZDataError::NotGzip);
    }

    let ratio_limit = compressed
        .len()
        .saturating_mul(MAX_COMPRESSION_RATIO)
        .min(MAX_DECOMPRESSED_BYTES);

    let mut decoder = GzDecoder::new(compressed);
    let mut output = Zeroizing::new(Vec::with_capacity(compressed.len().min(64 * 1024)));
    let mut chunk = [0u8; 8192];

    loop {
        let read = decoder
            .read(&mut chunk)
            .map_err(|_| ZDataError::CorruptGzip)?;
        if read == 0 {
            break;
        }
        let next_len = output
            .len()
            .checked_add(read)
            .ok_or(ZDataError::DecompressionLimit)?;
        if next_len > ratio_limit || next_len > MAX_DECOMPRESSED_BYTES {
            return Err(ZDataError::DecompressionLimit);
        }
        output.extend_from_slice(&chunk[..read]);
    }

    Ok(output)
}

/// Decompress gzip `ZDATA` and decode its Apple Notes `NoteStoreProto` payload.
pub fn decode_zdata(compressed: &[u8]) -> Result<DecodedNoteBody, ZDataError> {
    let raw_proto = decompress_zdata(compressed)?;
    decode_notestore_proto(&raw_proto)
}

#[derive(Debug, Default)]
struct RawChecklist {
    uuid: Option<Vec<u8>>,
    done: bool,
}

#[derive(Debug, Default)]
struct RawParagraphStyle {
    style_type: Option<i32>,
    checklist: Option<RawChecklist>,
}

#[derive(Debug, Default)]
struct RawAttachmentInfo {
    identifier: Option<String>,
    type_uti: Option<String>,
}

#[derive(Debug, Default)]
struct RawAttributeRun {
    length: u32,
    paragraph_style: Option<RawParagraphStyle>,
    link: Option<String>,
    attachment_info: Option<RawAttachmentInfo>,
}

/// Decode a decompressed Apple Notes `NoteStoreProto` protobuf buffer.
pub fn decode_notestore_proto(bytes: &[u8]) -> Result<DecodedNoteBody, ZDataError> {
    if bytes.is_empty() {
        return Err(ZDataError::MalformedProtobuf);
    }

    let mut document_bytes: Option<&[u8]> = None;
    let mut reader = ProtoReader::new(bytes, 0);
    while !reader.is_empty() {
        let (field_num, wire_type) = reader.read_tag()?;
        match (field_num, wire_type) {
            (2, 2) => {
                document_bytes = Some(reader.read_bytes()?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    let doc = document_bytes.ok_or(ZDataError::MalformedProtobuf)?;
    let mut note_bytes: Option<&[u8]> = None;
    let mut doc_reader = ProtoReader::new(doc, 1);
    while !doc_reader.is_empty() {
        let (field_num, wire_type) = doc_reader.read_tag()?;
        match (field_num, wire_type) {
            (3, 2) => {
                note_bytes = Some(doc_reader.read_bytes()?);
            }
            _ => doc_reader.skip_field(wire_type)?,
        }
    }

    let note = note_bytes.ok_or(ZDataError::MalformedProtobuf)?;
    parse_note_message(note, 2)
}

fn parse_note_message(bytes: &[u8], depth: usize) -> Result<DecodedNoteBody, ZDataError> {
    let mut note_text = String::new();
    let mut has_text = false;
    let mut runs = Vec::new();
    let mut reader = ProtoReader::new(bytes, depth);

    while !reader.is_empty() {
        let (field_num, wire_type) = reader.read_tag()?;
        match (field_num, wire_type) {
            (2, 2) => {
                let raw = reader.read_bytes()?;
                note_text = std::str::from_utf8(raw)
                    .map_err(|_| ZDataError::MalformedProtobuf)?
                    .to_owned();
                has_text = true;
            }
            (5, 2) => {
                let run_bytes = reader.read_bytes()?;
                if runs.len() < MAX_ATTRIBUTE_RUNS {
                    runs.push(parse_attribute_run(run_bytes, depth + 1)?);
                }
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    if !has_text && runs.is_empty() {
        return Err(ZDataError::MalformedProtobuf);
    }

    let mut body = DecodedNoteBody {
        run_count: runs.len(),
        ..DecodedNoteBody::default()
    };

    // Map UTF-16 code-unit positions to UTF-8 byte indices for Apple NSString attribute runs.
    let utf16_map = build_utf16_offset_map(&note_text);
    let total_utf16 = utf16_map.len().saturating_sub(1);
    let mut cursor: usize = 0;

    for run in runs {
        let start = cursor.min(total_utf16);
        let end = cursor.saturating_add(run.length as usize).min(total_utf16);
        cursor = end;

        let span = slice_utf16(&note_text, &utf16_map, start, end);

        if let Some(style) = run.paragraph_style {
            let is_checklist = style.checklist.is_some() || style.style_type == Some(103);
            if is_checklist && body.checklists.len() < MAX_EXTRACTED_ITEMS {
                let (done, uuid_hex) = match style.checklist {
                    Some(cl) => (
                        cl.done,
                        cl.uuid
                            .filter(|u| !u.is_empty())
                            .map(|u| hex::encode(u)),
                    ),
                    None => (false, None),
                };

                // Merge consecutive runs sharing the same checklist UUID (e.g., styled text inside one checklist row).
                let merged = if let (Some(last), Some(cur_uuid)) =
                    (body.checklists.last_mut(), uuid_hex.as_ref())
                {
                    if last.uuid.as_deref() == Some(cur_uuid.as_str()) {
                        last.text.push_str(span);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };

                if !merged {
                    body.checklists.push(ChecklistItem {
                        text: span.to_owned(),
                        done,
                        state: if done { "done" } else { "todo" },
                        uuid: uuid_hex,
                    });
                }
            }
        }

        if let Some(link) = run.link {
            let trimmed = link.trim();
            if !trimmed.is_empty()
                && body.links.len() < MAX_EXTRACTED_ITEMS
                && !body.links.iter().any(|existing| existing == trimmed)
            {
                body.links.push(trimmed.to_owned());
            }
        }

        if let Some(att) = run.attachment_info {
            let identifier = att
                .identifier
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let type_uti = att
                .type_uti
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());

            if let Some(uti) = type_uti.as_ref()
                && body.attachment_utis.len() < MAX_EXTRACTED_ITEMS
                && !body.attachment_utis.iter().any(|existing| existing == uti)
            {
                body.attachment_utis.push(uti.clone());
            }

            if (identifier.is_some() || type_uti.is_some())
                && body.attachments.len() < MAX_EXTRACTED_ITEMS
            {
                let item = NoteAttachment {
                    identifier,
                    type_uti,
                };
                if !body.attachments.contains(&item) {
                    body.attachments.push(item);
                }
            }
        }
    }

    // Normalize whitespace/trailing newlines on checklist item texts and drop empty runs.
    for item in &mut body.checklists {
        item.text = item.text.trim_matches(['\r', '\n']).trim().to_owned();
    }
    body.checklists.retain(|item| !item.text.is_empty());
    body.text = note_text;

    Ok(body)
}

fn parse_attribute_run(bytes: &[u8], depth: usize) -> Result<RawAttributeRun, ZDataError> {
    let mut run = RawAttributeRun::default();
    let mut reader = ProtoReader::new(bytes, depth);
    while !reader.is_empty() {
        let (field_num, wire_type) = reader.read_tag()?;
        match (field_num, wire_type) {
            (1, 0) => {
                let len = reader.read_varint()?;
                run.length = u32::try_from(len).unwrap_or(u32::MAX);
            }
            (2, 2) => {
                let ps_bytes = reader.read_bytes()?;
                run.paragraph_style = Some(parse_paragraph_style(ps_bytes, depth + 1)?);
            }
            (9, 2) => {
                let raw = reader.read_bytes()?;
                if let Ok(s) = std::str::from_utf8(raw) {
                    run.link = Some(s.to_owned());
                }
            }
            (12, 2) => {
                let att_bytes = reader.read_bytes()?;
                run.attachment_info = Some(parse_attachment_info(att_bytes, depth + 1)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(run)
}

fn parse_paragraph_style(bytes: &[u8], depth: usize) -> Result<RawParagraphStyle, ZDataError> {
    let mut ps = RawParagraphStyle::default();
    let mut reader = ProtoReader::new(bytes, depth);
    while !reader.is_empty() {
        let (field_num, wire_type) = reader.read_tag()?;
        match (field_num, wire_type) {
            (1, 0) => {
                ps.style_type = Some(reader.read_varint()? as i32);
            }
            (5, 2) => {
                let cl_bytes = reader.read_bytes()?;
                ps.checklist = Some(parse_checklist(cl_bytes, depth + 1)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(ps)
}

fn parse_checklist(bytes: &[u8], depth: usize) -> Result<RawChecklist, ZDataError> {
    let mut cl = RawChecklist::default();
    let mut reader = ProtoReader::new(bytes, depth);
    while !reader.is_empty() {
        let (field_num, wire_type) = reader.read_tag()?;
        match (field_num, wire_type) {
            (1, 2) => {
                let raw = reader.read_bytes()?;
                if raw.len() <= 64 {
                    cl.uuid = Some(raw.to_vec());
                }
            }
            (2, 0) => {
                cl.done = reader.read_varint()? != 0;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(cl)
}

fn parse_attachment_info(bytes: &[u8], depth: usize) -> Result<RawAttachmentInfo, ZDataError> {
    let mut info = RawAttachmentInfo::default();
    let mut reader = ProtoReader::new(bytes, depth);
    while !reader.is_empty() {
        let (field_num, wire_type) = reader.read_tag()?;
        match (field_num, wire_type) {
            (1, 2) => {
                let raw = reader.read_bytes()?;
                if let Ok(s) = std::str::from_utf8(raw) {
                    info.identifier = Some(s.to_owned());
                }
            }
            (2, 2) => {
                let raw = reader.read_bytes()?;
                if let Ok(s) = std::str::from_utf8(raw) {
                    info.type_uti = Some(s.to_owned());
                }
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(info)
}

/// Build a table mapping each UTF-16 code-unit index `0..=utf16_len` to a valid UTF-8 byte index.
fn build_utf16_offset_map(text: &str) -> Vec<usize> {
    let mut map = Vec::with_capacity(text.len() + 1);
    for (byte_idx, ch) in text.char_indices() {
        let units = ch.len_utf16();
        for _ in 0..units {
            map.push(byte_idx);
        }
    }
    map.push(text.len());
    map
}

fn slice_utf16<'a>(text: &'a str, utf16_map: &[usize], start: usize, end: usize) -> &'a str {
    if start >= end || end >= utf16_map.len() {
        return "";
    }
    let byte_start = utf16_map[start];
    let byte_end = utf16_map[end];
    if byte_start <= byte_end && byte_end <= text.len() {
        &text[byte_start..byte_end]
    } else {
        ""
    }
}

struct ProtoReader<'a> {
    data: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> ProtoReader<'a> {
    fn new(data: &'a [u8], depth: usize) -> Self {
        Self {
            data,
            pos: 0,
            depth,
        }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read_varint(&mut self) -> Result<u64, ZDataError> {
        let mut value: u64 = 0;
        let mut shift: u32 = 0;
        for _ in 0..10 {
            let byte = *self
                .data
                .get(self.pos)
                .ok_or(ZDataError::MalformedProtobuf)?;
            self.pos += 1;
            let low = u64::from(byte & 0x7F);
            if shift >= 64 || (shift == 63 && low > 1) {
                return Err(ZDataError::MalformedProtobuf);
            }
            value |= low << shift;
            if (byte & 0x80) == 0 {
                return Ok(value);
            }
            shift += 7;
        }
        Err(ZDataError::MalformedProtobuf)
    }

    fn read_tag(&mut self) -> Result<(u32, u8), ZDataError> {
        if self.depth > MAX_PROTO_DEPTH {
            return Err(ZDataError::MalformedProtobuf);
        }
        let tag = self.read_varint()?;
        let wire_type = (tag & 0x07) as u8;
        let field_number = u32::try_from(tag >> 3).map_err(|_| ZDataError::MalformedProtobuf)?;
        if field_number == 0 {
            return Err(ZDataError::MalformedProtobuf);
        }
        Ok((field_number, wire_type))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], ZDataError> {
        let len_u64 = self.read_varint()?;
        let len = usize::try_from(len_u64).map_err(|_| ZDataError::MalformedProtobuf)?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or(ZDataError::MalformedProtobuf)?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or(ZDataError::MalformedProtobuf)?;
        self.pos = end;
        Ok(slice)
    }

    fn skip_field(&mut self, wire_type: u8) -> Result<(), ZDataError> {
        match wire_type {
            0 => {
                let _ = self.read_varint()?;
                Ok(())
            }
            1 => self.skip_fixed(8),
            2 => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            5 => self.skip_fixed(4),
            _ => Err(ZDataError::MalformedProtobuf),
        }
    }

    fn skip_fixed(&mut self, count: usize) -> Result<(), ZDataError> {
        let end = self
            .pos
            .checked_add(count)
            .ok_or(ZDataError::MalformedProtobuf)?;
        if end > self.data.len() {
            return Err(ZDataError::MalformedProtobuf);
        }
        self.pos = end;
        Ok(())
    }
}

/// Helper for encoding protobuf messages in unit/integration tests and synthetic fixtures.
#[doc(hidden)]
pub mod test_encode {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    pub fn write_varint(buf: &mut Vec<u8>, mut value: u64) {
        loop {
            let mut byte = (value & 0x7F) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            buf.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    pub fn write_tag(buf: &mut Vec<u8>, field_number: u32, wire_type: u8) {
        write_varint(buf, (u64::from(field_number) << 3) | u64::from(wire_type));
    }

    pub fn write_len_delimited(buf: &mut Vec<u8>, field_number: u32, payload: &[u8]) {
        write_tag(buf, field_number, 2);
        write_varint(buf, payload.len() as u64);
        buf.extend_from_slice(payload);
    }

    pub fn write_varint_field(buf: &mut Vec<u8>, field_number: u32, value: u64) {
        write_tag(buf, field_number, 0);
        write_varint(buf, value);
    }

    pub struct RunSpec<'a> {
        pub length: u32,
        pub checklist: Option<(&'a [u8], bool)>,
        pub link: Option<&'a str>,
        pub attachment: Option<(&'a str, &'a str)>,
    }

    pub fn build_notestore_proto(note_text: &str, runs: &[RunSpec<'_>]) -> Vec<u8> {
        let mut note_msg = Vec::new();
        write_len_delimited(&mut note_msg, 2, note_text.as_bytes());
        for run in runs {
            let mut run_msg = Vec::new();
            write_varint_field(&mut run_msg, 1, u64::from(run.length));
            if let Some((uuid, done)) = run.checklist {
                let mut cl_msg = Vec::new();
                write_len_delimited(&mut cl_msg, 1, uuid);
                write_varint_field(&mut cl_msg, 2, u64::from(done));
                let mut ps_msg = Vec::new();
                write_varint_field(&mut ps_msg, 1, 103);
                write_len_delimited(&mut ps_msg, 5, &cl_msg);
                write_len_delimited(&mut run_msg, 2, &ps_msg);
            }
            if let Some(link) = run.link {
                write_len_delimited(&mut run_msg, 9, link.as_bytes());
            }
            if let Some((id, uti)) = run.attachment {
                let mut att_msg = Vec::new();
                write_len_delimited(&mut att_msg, 1, id.as_bytes());
                write_len_delimited(&mut att_msg, 2, uti.as_bytes());
                write_len_delimited(&mut run_msg, 12, &att_msg);
            }
            write_len_delimited(&mut note_msg, 5, &run_msg);
        }

        let mut doc_msg = Vec::new();
        write_varint_field(&mut doc_msg, 2, 1);
        write_len_delimited(&mut doc_msg, 3, &note_msg);

        let mut outer = Vec::new();
        write_len_delimited(&mut outer, 2, &doc_msg);
        outer
    }

    pub fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::{test_encode::*, *};

    #[test]
    fn decodes_gzip_protobuf_text_checklists_links_and_attachments() {
        let text = "Project Plan\nBuy milk\nSend report\nSee https://example.test\n\u{FFFC}";
        let runs = vec![
            RunSpec {
                length: "Project Plan\n".encode_utf16().count() as u32,
                checklist: None,
                link: None,
                attachment: None,
            },
            RunSpec {
                length: "Buy milk\n".encode_utf16().count() as u32,
                checklist: Some((&[0x01; 16], true)),
                link: None,
                attachment: None,
            },
            RunSpec {
                length: "Send report\n".encode_utf16().count() as u32,
                checklist: Some((&[0x02; 16], false)),
                link: None,
                attachment: None,
            },
            RunSpec {
                length: "See https://example.test\n".encode_utf16().count() as u32,
                checklist: None,
                link: Some("https://example.test"),
                attachment: None,
            },
            RunSpec {
                length: 1,
                checklist: None,
                link: None,
                attachment: Some(("ATT-UUID-1", "public.jpeg")),
            },
        ];

        let proto = build_notestore_proto(text, &runs);
        let zdata = gzip_bytes(&proto);
        let decoded = decode_zdata(&zdata).unwrap();

        assert_eq!(decoded.text, text);
        assert_eq!(decoded.checklists.len(), 2);
        assert_eq!(decoded.checklists[0].text, "Buy milk");
        assert!(decoded.checklists[0].done);
        assert_eq!(decoded.checklists[0].state, "done");
        assert_eq!(decoded.checklists[1].text, "Send report");
        assert!(!decoded.checklists[1].done);
        assert_eq!(decoded.checklists[1].state, "todo");
        assert_eq!(decoded.links, vec!["https://example.test"]);
        assert_eq!(decoded.attachment_utis, vec!["public.jpeg"]);
        assert_eq!(decoded.attachments.len(), 1);
        assert_eq!(
            decoded.attachments[0].identifier.as_deref(),
            Some("ATT-UUID-1")
        );
    }

    #[test]
    fn rejects_zip_bomb_exceeding_100_to_1_ratio() {
        let bomb_plain = vec![b'A'; 512 * 1024];
        let compressed = gzip_bytes(&bomb_plain);
        assert!(compressed.len() * MAX_COMPRESSION_RATIO < bomb_plain.len());
        assert_eq!(
            decompress_zdata(&compressed).unwrap_err(),
            ZDataError::DecompressionLimit
        );
    }

    #[test]
    fn rejects_non_gzip_and_truncated_protobuf() {
        assert_eq!(decompress_zdata(b"not gzip").unwrap_err(), ZDataError::NotGzip);
        assert_eq!(
            decode_notestore_proto(&[0x12, 0xFF, 0x01]).unwrap_err(),
            ZDataError::MalformedProtobuf
        );
    }

    #[test]
    fn handles_utf16_surrogate_pair_attribute_run_lengths() {
        let header = "🔒 Vault\n";
        let item = "🔑 Rotate key\n";
        let text = format!("{header}{item}");
        let runs = vec![
            RunSpec {
                length: header.encode_utf16().count() as u32,
                checklist: None,
                link: None,
                attachment: None,
            },
            RunSpec {
                length: item.encode_utf16().count() as u32,
                checklist: Some((&[0x44; 16], true)),
                link: None,
                attachment: None,
            },
        ];
        let zdata = gzip_bytes(&build_notestore_proto(&text, &runs));
        let decoded = decode_zdata(&zdata).unwrap();
        assert_eq!(decoded.checklists.len(), 1);
        assert_eq!(decoded.checklists[0].text, "🔑 Rotate key");
        assert!(decoded.checklists[0].done);
    }
}
