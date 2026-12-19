//! Minimal, bounded, pure-Rust MessagePack decoder (and test encoder) for BorgBackup keyfiles.

use std::collections::BTreeMap;

const MAX_DEPTH: usize = 8;
const MAX_COLLECTION_ITEMS: usize = 256;
const MAX_BYTES_LEN: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsgPackValue {
    Nil,
    Bool(bool),
    Uint(u64),
    Int(i64),
    Str(String),
    Bin(Vec<u8>),
    Array(Vec<MsgPackValue>),
    Map(BTreeMap<String, MsgPackValue>),
}

impl MsgPackValue {
    pub fn as_map(&self) -> Option<&BTreeMap<String, MsgPackValue>> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            Self::Bin(b) => std::str::from_utf8(b).ok(),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bin(b) => Some(b),
            Self::Str(s) => Some(s.as_bytes()),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(u) => Some(*u),
            Self::Int(i) if *i >= 0 => Some(*i as u64),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgPackError {
    Truncated,
    Unsupported,
    DepthExceeded,
    LimitExceeded,
    InvalidKey,
    TrailingBytes,
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn read_u8(&mut self) -> Result<u8, MsgPackError> {
        if self.pos >= self.data.len() {
            return Err(MsgPackError::Truncated);
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], MsgPackError> {
        if len > MAX_BYTES_LEN {
            return Err(MsgPackError::LimitExceeded);
        }
        let end = self.pos.checked_add(len).ok_or(MsgPackError::Truncated)?;
        if end > self.data.len() {
            return Err(MsgPackError::Truncated);
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u16(&mut self) -> Result<u16, MsgPackError> {
        let s = self.read_slice(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, MsgPackError> {
        let s = self.read_slice(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, MsgPackError> {
        let s = self.read_slice(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn decode_value(&mut self, depth: usize) -> Result<MsgPackValue, MsgPackError> {
        if depth > MAX_DEPTH {
            return Err(MsgPackError::DepthExceeded);
        }
        let marker = self.read_u8()?;
        match marker {
            0x00..=0x7f => Ok(MsgPackValue::Uint(u64::from(marker))),
            0x80..=0x8f => self.decode_map(usize::from(marker & 0x0f), depth + 1),
            0x90..=0x9f => self.decode_array(usize::from(marker & 0x0f), depth + 1),
            0xa0..=0xbf => self.decode_str(usize::from(marker & 0x1f)),
            0xc0 => Ok(MsgPackValue::Nil),
            0xc2 => Ok(MsgPackValue::Bool(false)),
            0xc3 => Ok(MsgPackValue::Bool(true)),
            0xc4 => {
                let len = usize::from(self.read_u8()?);
                Ok(MsgPackValue::Bin(self.read_slice(len)?.to_vec()))
            }
            0xc5 => {
                let len = usize::from(self.read_u16()?);
                Ok(MsgPackValue::Bin(self.read_slice(len)?.to_vec()))
            }
            0xc6 => {
                let len = self.read_u32()? as usize;
                Ok(MsgPackValue::Bin(self.read_slice(len)?.to_vec()))
            }
            0xcc => Ok(MsgPackValue::Uint(u64::from(self.read_u8()?))),
            0xcd => Ok(MsgPackValue::Uint(u64::from(self.read_u16()?))),
            0xce => Ok(MsgPackValue::Uint(u64::from(self.read_u32()?))),
            0xcf => Ok(MsgPackValue::Uint(self.read_u64()?)),
            0xd0 => Ok(MsgPackValue::Int(i64::from(self.read_u8()? as i8))),
            0xd1 => Ok(MsgPackValue::Int(i64::from(self.read_u16()? as i16))),
            0xd2 => Ok(MsgPackValue::Int(i64::from(self.read_u32()? as i32))),
            0xd3 => Ok(MsgPackValue::Int(self.read_u64()? as i64)),
            0xd9 => {
                let len = usize::from(self.read_u8()?);
                self.decode_str(len)
            }
            0xda => {
                let len = usize::from(self.read_u16()?);
                self.decode_str(len)
            }
            0xdb => {
                let len = self.read_u32()? as usize;
                self.decode_str(len)
            }
            0xdc => {
                let len = usize::from(self.read_u16()?);
                self.decode_array(len, depth + 1)
            }
            0xdd => {
                let len = self.read_u32()? as usize;
                self.decode_array(len, depth + 1)
            }
            0xde => {
                let len = usize::from(self.read_u16()?);
                self.decode_map(len, depth + 1)
            }
            0xdf => {
                let len = self.read_u32()? as usize;
                self.decode_map(len, depth + 1)
            }
            0xe0..=0xff => Ok(MsgPackValue::Int(i64::from(marker as i8))),
            _ => Err(MsgPackError::Unsupported),
        }
    }

    fn decode_str(&mut self, len: usize) -> Result<MsgPackValue, MsgPackError> {
        let bytes = self.read_slice(len)?;
        match std::str::from_utf8(bytes) {
            Ok(s) => Ok(MsgPackValue::Str(s.to_string())),
            // Borg 1.x sometimes uses raw/str markers for binary blobs in older msgpack
            Err(_) => Ok(MsgPackValue::Bin(bytes.to_vec())),
        }
    }

    fn decode_array(&mut self, len: usize, depth: usize) -> Result<MsgPackValue, MsgPackError> {
        if len > MAX_COLLECTION_ITEMS {
            return Err(MsgPackError::LimitExceeded);
        }
        let mut items = Vec::with_capacity(len);
        for _ in 0..len {
            items.push(self.decode_value(depth)?);
        }
        Ok(MsgPackValue::Array(items))
    }

    fn decode_map(&mut self, len: usize, depth: usize) -> Result<MsgPackValue, MsgPackError> {
        if len > MAX_COLLECTION_ITEMS {
            return Err(MsgPackError::LimitExceeded);
        }
        let mut map = BTreeMap::new();
        for _ in 0..len {
            let k = self.decode_value(depth)?;
            let key = match k {
                MsgPackValue::Str(s) => s,
                MsgPackValue::Bin(b) => String::from_utf8(b).map_err(|_| MsgPackError::InvalidKey)?,
                _ => return Err(MsgPackError::InvalidKey),
            };
            let v = self.decode_value(depth)?;
            map.insert(key, v);
        }
        Ok(MsgPackValue::Map(map))
    }
}

/// Decode a single MessagePack value, rejecting trailing bytes.
pub fn decode_exact(data: &[u8]) -> Result<MsgPackValue, MsgPackError> {
    let mut cursor = Cursor { data, pos: 0 };
    let val = cursor.decode_value(0)?;
    if cursor.pos != data.len() {
        return Err(MsgPackError::TrailingBytes);
    }
    Ok(val)
}

/// Encode a MessagePack value (used for test fixtures).
pub fn encode(value: &MsgPackValue, out: &mut Vec<u8>) {
    match value {
        MsgPackValue::Nil => out.push(0xc0),
        MsgPackValue::Bool(false) => out.push(0xc2),
        MsgPackValue::Bool(true) => out.push(0xc3),
        MsgPackValue::Uint(v) => {
            if *v <= 0x7f {
                out.push(*v as u8);
            } else if *v <= u64::from(u8::MAX) {
                out.push(0xcc);
                out.push(*v as u8);
            } else if *v <= u64::from(u16::MAX) {
                out.push(0xcd);
                out.extend_from_slice(&(*v as u16).to_be_bytes());
            } else if *v <= u64::from(u32::MAX) {
                out.push(0xce);
                out.extend_from_slice(&(*v as u32).to_be_bytes());
            } else {
                out.push(0xcf);
                out.extend_from_slice(&v.to_be_bytes());
            }
        }
        MsgPackValue::Int(v) => {
            if *v >= 0 {
                encode(&MsgPackValue::Uint(*v as u64), out);
            } else if *v >= -32 {
                out.push(*v as u8);
            } else {
                out.push(0xd3);
                out.extend_from_slice(&v.to_be_bytes());
            }
        }
        MsgPackValue::Str(s) => {
            let b = s.as_bytes();
            if b.len() <= 31 {
                out.push(0xa0 | (b.len() as u8));
            } else if b.len() <= 255 {
                out.push(0xd9);
                out.push(b.len() as u8);
            } else {
                out.push(0xda);
                out.extend_from_slice(&(b.len() as u16).to_be_bytes());
            }
            out.extend_from_slice(b);
        }
        MsgPackValue::Bin(b) => {
            if b.len() <= 255 {
                out.push(0xc4);
                out.push(b.len() as u8);
            } else if b.len() <= 65535 {
                out.push(0xc5);
                out.extend_from_slice(&(b.len() as u16).to_be_bytes());
            } else {
                out.push(0xc6);
                out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            }
            out.extend_from_slice(b);
        }
        MsgPackValue::Array(items) => {
            if items.len() <= 15 {
                out.push(0x90 | (items.len() as u8));
            } else {
                out.push(0xdc);
                out.extend_from_slice(&(items.len() as u16).to_be_bytes());
            }
            for item in items {
                encode(item, out);
            }
        }
        MsgPackValue::Map(map) => {
            if map.len() <= 15 {
                out.push(0x80 | (map.len() as u8));
            } else {
                out.push(0xde);
                out.extend_from_slice(&(map.len() as u16).to_be_bytes());
            }
            for (k, v) in map {
                encode(&MsgPackValue::Str(k.clone()), out);
                encode(v, out);
            }
        }
    }
}
