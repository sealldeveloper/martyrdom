//! Shared strict ABX-v0 wire reader extracted from the package reader.
//! No Debug/Serialize and no source strings in diagnostics. Both visitors select
//! attributes before retention; unknown text/opaque payloads are consumed only.
use crate::{PluginError, parser::check_cancelled};
use std::{collections::BTreeSet, sync::atomic::AtomicBool};

pub(super) enum Value {
    Text(String),
    Integer(i64),
    Boolean(bool),
    Unsupported,
}
pub(super) struct Attribute {
    pub name: String,
    pub value: Value,
    pub kind: u8,
}
pub(super) struct Node {
    pub path: String,
    pub attributes: Vec<Attribute>,
    pub attribute_count: usize,
    pub parent: Option<usize>,
    pub offset: u64,
    pub length: u64,
}
impl Node {
    pub fn attr(&self, name: &str) -> Option<&Attribute> {
        self.attributes.iter().find(|a| a.name == name)
    }
}
#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub events: usize,
    pub depth: usize,
    pub nodes: usize,
    pub selected: usize,
    pub pool_bytes: usize,
    pub selected_bytes: usize,
    pub selected_string: usize,
}
impl Limits {
    pub const PACKAGES: Self = Self {
        events: 1_000_000,
        depth: 64,
        nodes: 500_000,
        selected: 50_000,
        pool_bytes: 16 * 1024 * 1024,
        selected_bytes: 64 * 1024 * 1024,
        selected_string: 8192,
    };
    pub const POLICY: Self = Self {
        events: 200_000,
        depth: 32,
        nodes: 20_000,
        selected: 10_000,
        pool_bytes: 4 * 1024 * 1024,
        selected_bytes: 8 * 1024 * 1024,
        selected_string: 8192,
    };
}
struct Frame {
    name: String,
    path: String,
    offset: usize,
    attributes_open: bool,
    seen: BTreeSet<String>,
    selected: Option<usize>,
}
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    pool: Vec<String>,
    pool_bytes: usize,
    max_pool_bytes: usize,
}
fn bad(message: &str) -> PluginError {
    PluginError::MalformedAbx(message.into())
}
impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], PluginError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| bad("offset overflow"))?;
        let s = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| bad("truncated value"))?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, PluginError> {
        Ok(self.take(1)?[0])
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
    fn text(&mut self) -> Result<String, PluginError> {
        let n = self.u16()? as usize;
        modified_utf8(self.take(n)?)
    }
    fn interned(&mut self) -> Result<String, PluginError> {
        let index = self.u16()?;
        if index != u16::MAX {
            return self
                .pool
                .get(index as usize)
                .cloned()
                .ok_or_else(|| bad("invalid intern index"));
        }
        let text = self.text()?;
        self.pool_bytes = self
            .pool_bytes
            .checked_add(text.len())
            .ok_or_else(|| bad("pool size overflow"))?;
        if self.pool.len() >= 32767 || self.pool_bytes > self.max_pool_bytes {
            return Err(bad("intern pool bound exceeded"));
        }
        self.pool.push(text.clone());
        Ok(text)
    }
    fn value(&mut self, kind: u8) -> Result<Value, PluginError> {
        Ok(match kind {
            0x10 => Value::Unsupported,
            0x20 => Value::Text(self.text()?),
            0x30 => Value::Text(self.interned()?),
            // AOSP opaque lengths are unsigned u16, NOT u32/i32.
            0x40 | 0x50 => {
                let n = self.u16()? as usize;
                self.take(n)?;
                Value::Unsupported
            }
            0x60 | 0x70 => Value::Integer(self.i32()? as i64),
            0x80 | 0x90 => Value::Integer(self.i64()?),
            0xa0 => {
                self.take(4)?;
                Value::Unsupported
            }
            0xb0 => {
                self.take(8)?;
                Value::Unsupported
            }
            0xc0 => Value::Boolean(true),
            0xd0 => Value::Boolean(false),
            _ => return Err(bad("unknown value type")),
        })
    }
}

pub(super) fn parse(
    bytes: &[u8],
    expected_root: &str,
    limits: Limits,
    cancelled: &AtomicBool,
    select_node: impl Fn(&str) -> bool,
    select_attribute: impl Fn(&str, &str) -> bool,
) -> Result<Vec<Node>, PluginError> {
    check_cancelled(cancelled)?;
    if !bytes.starts_with(b"ABX\0") {
        return Err(bad("unsupported ABX version"));
    }
    let mut reader = Reader {
        bytes,
        pos: 4,
        pool: Vec::new(),
        pool_bytes: 0,
        max_pool_bytes: limits.pool_bytes,
    };
    let mut stack: Vec<Frame> = Vec::new();
    let mut selected_nodes: Vec<Node> = Vec::new();
    let (mut started, mut ended, mut root_seen, mut root_closed) = (false, false, false, false);
    let (mut events, mut nodes, mut selected_bytes) = (0usize, 0usize, 0usize);
    while reader.pos < bytes.len() {
        check_cancelled(cancelled)?;
        events += 1;
        if events > limits.events {
            return Err(bad("event bound exceeded"));
        }
        if ended {
            return Err(bad("data after end document"));
        }
        let offset = reader.pos;
        let token = reader.u8()?;
        let (event, kind) = (token & 15, token & 0xf0);
        match event {
            0 => {
                if kind != 0x10 || started || root_seen {
                    return Err(bad("invalid start document"));
                }
                started = true;
            }
            1 => {
                if kind != 0x10 || !started || !root_closed || !stack.is_empty() {
                    return Err(bad("invalid end document"));
                }
                ended = true;
            }
            2 => {
                if kind != 0x30 || !started || root_closed || stack.len() >= limits.depth {
                    return Err(bad("invalid start tag or depth bound"));
                }
                nodes += 1;
                if nodes > limits.nodes {
                    return Err(bad("node bound exceeded"));
                }
                let name = reader.interned()?;
                if name.len() > 256 {
                    return Err(bad("tag name bound exceeded"));
                }
                if !xml_name(&name) {
                    return Err(bad("invalid XML tag name"));
                }
                if let Some(parent) = stack.last_mut() {
                    parent.attributes_open = false;
                } else {
                    if root_seen || name != expected_root {
                        return Err(bad("unexpected root"));
                    }
                    root_seen = true;
                }
                let path = if let Some(parent) = stack.last() {
                    format!("{}/{}", parent.path, name)
                } else {
                    format!("/{name}")
                };
                let selected = if select_node(&path) {
                    if selected_nodes.len() >= limits.selected {
                        return Err(bad("selected node bound exceeded"));
                    }
                    selected_bytes += path.len();
                    if selected_bytes > limits.selected_bytes {
                        return Err(bad("selected data bound exceeded"));
                    }
                    let parent = stack.iter().rev().find_map(|f| f.selected);
                    let index = selected_nodes.len();
                    selected_nodes.push(Node {
                        path: path.clone(),
                        attributes: vec![],
                        attribute_count: 0,
                        parent,
                        offset: offset as u64,
                        length: 0,
                    });
                    Some(index)
                } else {
                    None
                };
                stack.push(Frame {
                    name,
                    path,
                    offset,
                    attributes_open: true,
                    seen: BTreeSet::new(),
                    selected,
                });
            }
            15 => {
                let name = reader.interned()?;
                if name.len() > 256 {
                    return Err(bad("attribute name bound exceeded"));
                }
                if !xml_name(&name) {
                    return Err(bad("invalid XML attribute name"));
                }
                let frame = stack
                    .last_mut()
                    .ok_or_else(|| bad("attribute outside tag"))?;
                if !frame.attributes_open
                    || frame.seen.len() >= 256
                    || !frame.seen.insert(name.clone())
                {
                    return Err(bad("late, duplicate or excessive attribute"));
                }
                let value = reader.value(kind)?;
                if let Some(index) = frame.selected {
                    selected_nodes[index].attribute_count += 1;
                    if select_attribute(&frame.path, &name) {
                        let text_bytes = match &value {
                            Value::Text(v) => v.len(),
                            _ => 0,
                        };
                        if text_bytes > limits.selected_string {
                            return Err(bad("selected string bound exceeded"));
                        }
                        selected_bytes = selected_bytes
                            .checked_add(name.len() + text_bytes + 16)
                            .ok_or_else(|| bad("selected data overflow"))?;
                        if selected_bytes > limits.selected_bytes {
                            return Err(bad("selected data bound exceeded"));
                        }
                        selected_nodes[index]
                            .attributes
                            .push(Attribute { name, value, kind });
                    }
                }
            }
            3 => {
                if kind != 0x30 {
                    return Err(bad("invalid end tag type"));
                }
                let name = reader.interned()?;
                if !xml_name(&name) {
                    return Err(bad("invalid XML end-tag name"));
                }
                let frame = stack.pop().ok_or_else(|| bad("unbalanced end tag"))?;
                if frame.name != name {
                    return Err(bad("mismatched end tag"));
                }
                if let Some(index) = frame.selected {
                    selected_nodes[index].length = (reader.pos - frame.offset) as u64;
                }
                if stack.is_empty() {
                    root_closed = true;
                }
            }
            4 => {
                let frame = stack.last_mut().ok_or_else(|| bad("text outside root"))?;
                frame.attributes_open = false;
                if !matches!(kind, 0x20 | 0x30) {
                    return Err(bad("TEXT requires a string wire type"));
                }
                let Value::Text(text) = reader.value(kind)? else {
                    return Err(bad("invalid TEXT value"));
                };
                if !text.chars().all(xml_char) {
                    return Err(bad("invalid XML text character"));
                }
            }
            _ => return Err(bad("unsupported event token")),
        }
    }
    if !ended || !root_closed || !stack.is_empty() {
        return Err(bad("incomplete document"));
    }
    Ok(selected_nodes)
}

// XML 1.0 (fifth edition) Name/Char productions. Namespaces are not resolved,
// but legal colon/Unicode/dot/hyphen names remain valid structural components.
fn name_start(c: char) -> bool {
    matches!(c,':'|'_'|'A'..='Z'|'a'..='z')
        || matches!(c as u32,
        0xc0..=0xd6|0xd8..=0xf6|0xf8..=0x2ff|0x370..=0x37d|0x37f..=0x1fff|
        0x200c..=0x200d|0x2070..=0x218f|0x2c00..=0x2fef|0x3001..=0xd7ff|
        0xf900..=0xfdcf|0xfdf0..=0xfffd|0x10000..=0xeffff)
}
fn xml_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(name_start)
        && chars.all(|c| {
            name_start(c)
                || matches!(c, '-' | '.' | '0'..='9')
                || matches!(c as u32,0xb7|0x300..=0x36f|0x203f..=0x2040)
        })
}
fn xml_char(c: char) -> bool {
    matches!(c as u32,9|10|13|0x20..=0xd7ff|0xe000..=0xfffd|0x10000..=0x10ffff)
}

fn modified_utf8(bytes: &[u8]) -> Result<String, PluginError> {
    let mut units = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if (1..=127).contains(&b) {
            units.push(b as u16);
            i += 1;
        } else if b & 0xe0 == 0xc0 {
            let c = *bytes
                .get(i + 1)
                .ok_or_else(|| bad("truncated modified UTF-8"))?;
            if c & 0xc0 != 0x80 {
                return Err(bad("invalid modified UTF-8"));
            }
            let value = (((b & 31) as u16) << 6) | ((c & 63) as u16);
            if value != 0 && value < 128 {
                return Err(bad("overlong modified UTF-8"));
            }
            units.push(value);
            i += 2;
        } else if b & 0xf0 == 0xe0 {
            let c = *bytes
                .get(i + 1)
                .ok_or_else(|| bad("truncated modified UTF-8"))?;
            let d = *bytes
                .get(i + 2)
                .ok_or_else(|| bad("truncated modified UTF-8"))?;
            if c & 0xc0 != 0x80 || d & 0xc0 != 0x80 {
                return Err(bad("invalid modified UTF-8"));
            }
            let value = (((b & 15) as u16) << 12) | (((c & 63) as u16) << 6) | ((d & 63) as u16);
            if value < 2048 {
                return Err(bad("overlong modified UTF-8"));
            }
            units.push(value);
            i += 3;
        } else {
            return Err(bad("invalid modified UTF-8 lead"));
        }
    }
    String::from_utf16(&units).map_err(|_| bad("unpaired modified UTF-8 surrogate"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn modified_utf8_rejects_invalid_forms_and_decodes_surrogate_pairs() {
        assert_eq!(modified_utf8(b"a\xc0\x80b").unwrap(), "a\0b");
        assert_eq!(modified_utf8(b"\xed\xa0\xbd\xed\xb8\x80").unwrap(), "😀");
        for b in [
            b"\0".as_slice(),
            b"\xc1\x81",
            b"\xe0\x80\x80",
            b"\xed\xa0\x80",
            b"\xf0\x9f\x98\x80",
            b"\xc2",
            b"\xe2\x82",
        ] {
            assert!(modified_utf8(b).is_err());
        }
    }
    #[test]
    fn intern_pool_references_and_bounds_are_checked() {
        let mut r = Reader {
            bytes: &[0, 0],
            pos: 0,
            pool: vec!["existing".into()],
            pool_bytes: 8,
            max_pool_bytes: 16,
        };
        assert_eq!(r.interned().unwrap(), "existing");
        let mut r = Reader {
            bytes: &[0, 1],
            pos: 0,
            pool: vec!["existing".into()],
            pool_bytes: 8,
            max_pool_bytes: 16,
        };
        assert!(r.interned().is_err());
        let mut r = Reader {
            bytes: &[255, 255, 0, 1, b'x'],
            pos: 0,
            pool: vec![],
            pool_bytes: 16,
            max_pool_bytes: 16,
        };
        assert!(r.interned().is_err());
    }
    fn sample() -> Vec<u8> {
        let mut b = b"ABX\0\x10\x32\xff\xff\x00\x01r\x2f\xff\xff\x00\x01a\x00\x01x".to_vec();
        b.extend_from_slice(b"\x33\x00\x00\x11");
        b
    }
    #[test]
    fn all_wire_resource_limits_and_mid_event_cancellation_are_enforced() {
        let bytes = sample();
        let cancel = AtomicBool::new(false);
        let base = Limits::POLICY;
        for limits in [
            Limits { events: 0, ..base },
            Limits { depth: 0, ..base },
            Limits { nodes: 0, ..base },
            Limits {
                selected: 0,
                ..base
            },
            Limits {
                pool_bytes: 0,
                ..base
            },
            Limits {
                selected_bytes: 0,
                ..base
            },
            Limits {
                selected_string: 0,
                ..base
            },
        ] {
            assert!(parse(&bytes, "r", limits, &cancel, |_| true, |_, _| true).is_err());
        }
        let result = parse(
            &bytes,
            "r",
            base,
            &cancel,
            |_| true,
            |_, _| {
                cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                true
            },
        );
        assert!(matches!(result, Err(PluginError::Cancelled)));
    }
    #[test]
    fn unsupported_types_and_opaque_unsigned_lengths_fail_closed() {
        let mut r = Reader {
            bytes: &[],
            pos: 0,
            pool: vec![],
            pool_bytes: 0,
            max_pool_bytes: 16,
        };
        assert!(r.value(0xe0).is_err());
        let mut r = Reader {
            bytes: &[255, 255, 255, 255],
            pos: 0,
            pool: vec![],
            pool_bytes: 0,
            max_pool_bytes: 16,
        };
        assert!(r.value(0x40).is_err());
        let mut data = vec![255, 255];
        data.extend(vec![0xa5; 65535]);
        let mut r = Reader {
            bytes: &data,
            pos: 0,
            pool: vec![],
            pool_bytes: 0,
            max_pool_bytes: 16,
        };
        assert!(matches!(r.value(0x50), Ok(Value::Unsupported)));
        assert_eq!(r.pos, data.len());
    }
}
