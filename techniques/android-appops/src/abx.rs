use crate::model::{HARD_MAX_STRING_BYTES, PluginError};

const MAGIC: &[u8; 4] = b"ABX\0";
const START_DOCUMENT: u8 = 0;
const END_DOCUMENT: u8 = 1;
const START_TAG: u8 = 2;
const END_TAG: u8 = 3;
const TEXT: u8 = 4;
const ATTRIBUTE: u8 = 15;
const TYPE_NULL: u8 = 0x10;
const TYPE_STRING: u8 = 0x20;
const TYPE_STRING_INTERNED: u8 = 0x30;
const TYPE_BYTES_HEX: u8 = 0x40;
const TYPE_BYTES_BASE64: u8 = 0x50;
const TYPE_INT: u8 = 0x60;
const TYPE_INT_HEX: u8 = 0x70;
const TYPE_LONG: u8 = 0x80;
const TYPE_LONG_HEX: u8 = 0x90;
const TYPE_FLOAT: u8 = 0xa0;
const TYPE_DOUBLE: u8 = 0xb0;
const TYPE_BOOLEAN_TRUE: u8 = 0xc0;
const TYPE_BOOLEAN_FALSE: u8 = 0xd0;

// Raw decoded strings/opaque bodies are not safe diagnostic output.
#[derive(Clone, PartialEq)]
pub enum AbxValue {
    Null,
    String(String),
    Bytes(Vec<u8>),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    Bool(bool),
}
impl AbxValue {
    pub fn display(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::String(v) => v.clone(),
            Self::Bytes(value) => format!("[opaque bytes omitted: {} bytes]", value.len()),
            Self::Int(v) => v.to_string(),
            Self::Long(v) => v.to_string(),
            Self::Float(v) => v.to_string(),
            Self::Double(v) => v.to_string(),
            Self::Bool(v) => v.to_string(),
        }
    }
    pub fn i64(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v as i64),
            Self::Long(v) => Some(*v),
            Self::String(v) => v.parse().ok(),
            _ => None,
        }
    }
}
#[derive(Clone)]
pub struct Node {
    pub name: String,
    pub attributes: Vec<(String, AbxValue)>,
    pub children: Vec<Node>,
    pub offset: u64,
}
impl Node {
    pub fn attr(&self, n: &str) -> Option<&AbxValue> {
        self.attributes.iter().find(|(k, _)| k == n).map(|(_, v)| v)
    }
}

pub fn parse(bytes: &[u8], max_nodes: usize, max_depth: usize) -> Result<Node, PluginError> {
    if !bytes.starts_with(MAGIC) {
        return Err(PluginError::MalformedAbx(
            "missing ABX version-0 magic".into(),
        ));
    }
    let mut p = Parser {
        b: bytes,
        pos: 4,
        pool: Vec::new(),
        nodes: 0,
        max_nodes,
        max_depth,
    };
    let mut stack: Vec<Node> = Vec::new();
    let mut root = None;
    while p.pos < p.b.len() {
        let off = p.pos as u64;
        let token = p.u8()?;
        let event = token & 0x0f;
        let ty = token & 0xf0;
        match event {
            START_DOCUMENT | END_DOCUMENT => {}
            START_TAG => {
                let name = p.interned()?;
                p.nodes += 1;
                if p.nodes > p.max_nodes {
                    return Err(PluginError::MalformedAbx(format!(
                        "node count exceeds {}",
                        p.max_nodes
                    )));
                }
                if stack.len() >= p.max_depth {
                    return Err(PluginError::MalformedAbx(format!(
                        "depth exceeds {}",
                        p.max_depth
                    )));
                }
                stack.push(Node {
                    name,
                    attributes: Vec::new(),
                    children: Vec::new(),
                    offset: off,
                });
            }
            ATTRIBUTE => {
                let name = p.interned()?;
                let value = p.value(ty)?;
                stack
                    .last_mut()
                    .ok_or_else(|| PluginError::MalformedAbx("attribute outside start tag".into()))?
                    .attributes
                    .push((name, value));
            }
            END_TAG => {
                let name = p.interned()?;
                let node = stack
                    .pop()
                    .ok_or_else(|| PluginError::MalformedAbx("unbalanced end tag".into()))?;
                if node.name != name {
                    return Err(PluginError::MalformedAbx(format!(
                        "end tag {name:?} does not match {:?}",
                        node.name
                    )));
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node)
                } else if root.replace(node).is_some() {
                    return Err(PluginError::MalformedAbx("multiple roots".into()));
                }
            }
            TEXT => {
                let _ = p.value(ty)?;
            }
            other => {
                return Err(PluginError::MalformedAbx(format!(
                    "unsupported event token {other} at {off}"
                )));
            }
        }
    }
    if !stack.is_empty() {
        return Err(PluginError::MalformedAbx("unterminated tag".into()));
    }
    root.ok_or_else(|| PluginError::MalformedAbx("document has no root".into()))
}
struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
    pool: Vec<String>,
    nodes: usize,
    max_nodes: usize,
    max_depth: usize,
}
impl Parser<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], PluginError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| self.bad("offset overflow"))?;
        if end > self.b.len() {
            return Err(self.bad("truncated value"));
        }
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn bad(&self, m: &str) -> PluginError {
        PluginError::MalformedAbx(format!("{m} at byte {}", self.pos))
    }
    fn u8(&mut self) -> Result<u8, PluginError> {
        Ok(self.take(1)?[0])
    }
    fn i16(&mut self) -> Result<i16, PluginError> {
        Ok(i16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u16(&mut self) -> Result<u16, PluginError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn i32(&mut self) -> Result<i32, PluginError> {
        Ok(i32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn i64(&mut self) -> Result<i64, PluginError> {
        Ok(i64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn utf(&mut self) -> Result<String, PluginError> {
        let len = self.u16()? as usize;
        if len > HARD_MAX_STRING_BYTES {
            return Err(self.bad("string exceeds hard limit"));
        }
        let bytes = self.take(len)?;
        decode_modified_utf8(bytes).map_err(|m| self.bad(&m))
    }
    fn interned(&mut self) -> Result<String, PluginError> {
        let index = self.i16()?;
        if index >= 0 {
            return self
                .pool
                .get(index as usize)
                .cloned()
                .ok_or_else(|| self.bad("invalid interned string index"));
        }
        if index != -1 {
            return Err(self.bad("invalid negative interned string index"));
        }
        let s = self.utf()?;
        if self.pool.len() >= i16::MAX as usize {
            return Err(self.bad("interned string pool limit reached"));
        }
        self.pool.push(s.clone());
        Ok(s)
    }
    fn value(&mut self, ty: u8) -> Result<AbxValue, PluginError> {
        Ok(match ty {
            TYPE_NULL => AbxValue::Null,
            TYPE_STRING => AbxValue::String(self.utf()?),
            TYPE_STRING_INTERNED => AbxValue::String(self.interned()?),
            TYPE_BYTES_HEX | TYPE_BYTES_BASE64 => {
                let n = self.u16()? as usize;
                if n > HARD_MAX_STRING_BYTES {
                    return Err(self.bad("byte array length is invalid"));
                }
                AbxValue::Bytes(self.take(n)?.to_vec())
            }
            TYPE_INT | TYPE_INT_HEX => AbxValue::Int(self.i32()?),
            TYPE_LONG | TYPE_LONG_HEX => AbxValue::Long(self.i64()?),
            TYPE_FLOAT => AbxValue::Float(f32::from_bits(self.i32()? as u32)),
            TYPE_DOUBLE => AbxValue::Double(f64::from_bits(self.i64()? as u64)),
            TYPE_BOOLEAN_TRUE => AbxValue::Bool(true),
            TYPE_BOOLEAN_FALSE => AbxValue::Bool(false),
            _ => return Err(self.bad(&format!("unsupported data type {ty:#x}"))),
        })
    }
}
fn decode_modified_utf8(b: &[u8]) -> Result<String, String> {
    if b.iter().all(|&byte| byte != 0 && byte < 0x80) {
        return Ok(String::from_utf8(b.to_vec()).expect("ASCII bytes are valid UTF-8"));
    }
    let mut out = Vec::<u16>::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let x = b[i];
        if x & 0x80 == 0 {
            if x == 0 {
                return Err("NUL byte in modified UTF-8".into());
            }
            out.push(x as u16);
            i += 1
        } else if x & 0xe0 == 0xc0 {
            if i + 1 >= b.len() || b[i + 1] & 0xc0 != 0x80 {
                return Err("invalid modified UTF-8 sequence".into());
            }
            out.push((((x & 0x1f) as u16) << 6) | ((b[i + 1] & 0x3f) as u16));
            i += 2
        } else if x & 0xf0 == 0xe0 {
            if i + 2 >= b.len() || b[i + 1] & 0xc0 != 0x80 || b[i + 2] & 0xc0 != 0x80 {
                return Err("invalid modified UTF-8 sequence".into());
            }
            out.push(
                (((x & 0x0f) as u16) << 12)
                    | (((b[i + 1] & 0x3f) as u16) << 6)
                    | ((b[i + 2] & 0x3f) as u16),
            );
            i += 3
        } else {
            return Err("unsupported modified UTF-8 lead byte".into());
        }
    }
    String::from_utf16(&out).map_err(|_| "unpaired UTF-16 surrogate in modified UTF-8".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_minimal_abx() {
        let mut b =
            b"ABX\0\x10\x32\xff\xff\x00\x01r\x6f\xff\xff\x00\x01v\x00\x00\x00\x01\x33\x00\x00\x11"
                .to_vec();
        let n = parse(&b, 10, 5).unwrap();
        assert_eq!(n.name, "r");
        assert_eq!(n.attr("v").unwrap().i64(), Some(1));
        b[4] = 0xff;
        assert!(parse(&b, 10, 5).is_err());
    }
    fn intern(out: &mut Vec<u8>, name: &str) {
        out.extend_from_slice(&[255, 255]);
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
    }
    fn opaque_prefix(kind: u8) -> Vec<u8> {
        let mut out = b"ABX\0\x10\x32".to_vec();
        intern(&mut out, "r");
        out.push(kind | ATTRIBUTE);
        intern(&mut out, "opaque");
        out
    }
    fn opaque_document(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = opaque_prefix(kind);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out.push(TYPE_INT | ATTRIBUTE);
        intern(&mut out, "next");
        out.extend_from_slice(&17i32.to_be_bytes());
        // Root name is intern index zero; this also checks end-tag alignment.
        out.extend_from_slice(&[0x33, 0, 0, 0x11]);
        out
    }
    #[test]
    fn opaque_hex_and_base64_use_u16_lengths_and_preserve_following_tokens() {
        for kind in [TYPE_BYTES_HEX, TYPE_BYTES_BASE64] {
            for length in [0usize, 3, 65535] {
                let body = vec![0xa5; length];
                let document = opaque_document(kind, &body);
                let root = parse(&document, 10, 5).unwrap();
                assert!(matches!(root.attr("opaque"),Some(AbxValue::Bytes(value)) if value==&body));
                assert_eq!(root.attr("next").and_then(AbxValue::i64), Some(17));
                assert_eq!(
                    root.attr("opaque").unwrap().display(),
                    format!("[opaque bytes omitted: {length} bytes]")
                );
            }
        }
    }
    #[test]
    fn truncated_opaque_lengths_and_bodies_fail_without_echoing_bodies() {
        for kind in [TYPE_BYTES_HEX, TYPE_BYTES_BASE64] {
            let prefix = opaque_prefix(kind);
            let mut partial_length = prefix.clone();
            partial_length.push(0);
            let mut missing_body = prefix.clone();
            missing_body.extend_from_slice(&1u16.to_be_bytes());
            let mut partial_body = prefix.clone();
            partial_body.extend_from_slice(&30u16.to_be_bytes());
            partial_body.extend_from_slice(b"PRIVATE_OPAQUE_SENTINEL");
            let mut maximum_missing = prefix.clone();
            maximum_missing.extend_from_slice(&65535u16.to_be_bytes());
            for bytes in [
                prefix,
                partial_length,
                missing_body,
                partial_body,
                maximum_missing,
            ] {
                match parse(&bytes, 10, 5) {
                    Err(error) => assert!(!error.to_string().contains("PRIVATE_OPAQUE_SENTINEL")),
                    Ok(_) => panic!("truncated opaque input was accepted"),
                }
            }
        }
    }
    #[test]
    fn opaque_documents_still_obey_node_and_depth_limits() {
        let bytes = opaque_document(TYPE_BYTES_HEX, &[1, 2, 3]);
        assert!(parse(&bytes, 0, 5).is_err());
        assert!(parse(&bytes, 10, 0).is_err());
    }
}
