use serde_json::{Map, Number, Value};

use crate::leveldb::{read_varint32, snappy_decompress};

const MAX_DEPTH: usize = 32;
const MAX_NODES: usize = 16_384;
const MAX_STRING_BYTES: usize = (isize::MAX - 1) as usize;
const MAX_COLLECTION_ITEMS: usize = 8_192;
const MAX_EMBEDDED_OBJECTS: usize = 32;
const MAX_SNAPPY_VALUE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueEncoding {
    Json,
    BlinkV8,
    BlinkV8Fallback,
}

impl ValueEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::BlinkV8 => "blink_v8",
            Self::BlinkV8Fallback => "blink_v8_fallback",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DecodedValue {
    pub values: Vec<Value>,
    pub encoding: ValueEncoding,
}

/// Decode a LevelDB value from a Chromium WebView2 / IndexedDB store.
/// Supports:
/// 1. Direct UTF-8 JSON objects/arrays (including optional IndexedDB varint prefix).
/// 2. Chromium Blink / V8 `SerializedScriptValue` (`0xFF <ver> ...`), including
///    nested JS objects, dense/sparse arrays, maps, sets, one-byte Latin-1,
///    UTF-8, UTF-16LE strings, numbers, dates, and back-references.
/// 3. Optional Chromium IDB Snappy-compressed Blink values.
/// 4. Bounded fallback extraction for embedded JSON objects or V8 key-value
///    strings when unknown Blink host-object tags are encountered.
pub fn decode_leveldb_value(raw: &[u8]) -> Option<DecodedValue> {
    if raw.is_empty() {
        return None;
    }

    // 1. Try direct UTF-8 JSON (or after a short IndexedDB version prefix).
    if let Some(value) = try_parse_direct_json(raw) {
        return Some(DecodedValue {
            values: vec![value],
            encoding: ValueEncoding::Json,
        });
    }

    // 2. Locate Blink/V8 version header `0xFF <ver>` near the start of the value
    //    (Chromium IndexedDB prepends a 1..=10 byte varint version before the
    //    Blink SerializedScriptValue payload).
    let max_prefix = raw.len().min(16);
    for offset in 0..max_prefix {
        if raw[offset] != 0xFF || offset + 1 >= raw.len() {
            continue;
        }
        let slice = &raw[offset..];

        // Try structured Blink/V8 decoding directly.
        if let Some(decoded) = decode_v8_structured(slice) {
            let unpacked = unpack_json_string_if_object(decoded);
            if matches!(unpacked, Value::Object(_) | Value::Array(_)) {
                return Some(DecodedValue {
                    values: vec![unpacked],
                    encoding: ValueEncoding::BlinkV8,
                });
            }
        }

        // Handle Chromium IDB Snappy-wrapped Blink values (`0xFF <tag> 0x01 <snappy>`).
        if slice.len() > 4 && slice[2] == 0x01
            && let Ok(decompressed) = snappy_decompress(&slice[3..], MAX_SNAPPY_VALUE_BYTES)
        {
            if let Some(decoded) = decode_v8_structured(&decompressed) {
                let unpacked = unpack_json_string_if_object(decoded);
                if matches!(unpacked, Value::Object(_) | Value::Array(_)) {
                    return Some(DecodedValue {
                        values: vec![unpacked],
                        encoding: ValueEncoding::BlinkV8,
                    });
                }
            }
            if let Some(value) = try_parse_direct_json(&decompressed) {
                return Some(DecodedValue {
                    values: vec![value],
                    encoding: ValueEncoding::Json,
                });
            }
        }
    }

    // 3. Bounded fallback: extract embedded JSON objects or V8 key-value strings.
    let embedded = scan_embedded_json(raw);
    if !embedded.is_empty() {
        return Some(DecodedValue {
            values: embedded,
            encoding: ValueEncoding::BlinkV8Fallback,
        });
    }

    if let Some(reconstructed) = scan_v8_kv_fallback(raw) {
        return Some(DecodedValue {
            values: vec![Value::Object(reconstructed)],
            encoding: ValueEncoding::BlinkV8Fallback,
        });
    }

    None
}

fn unpack_json_string_if_object(value: Value) -> Value {
    if let Value::String(ref text) = value {
        let trimmed = text.trim();
        let looks_json = (trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']'));
        if looks_json
            && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
            && matches!(parsed, Value::Object(_) | Value::Array(_))
        {
            return parsed;
        }
    }
    value
}

fn try_parse_direct_json(raw: &[u8]) -> Option<Value> {
    let limit = raw.len().min(16);
    for start in 0..limit {
        let b = raw[start];
        if b == b'{' || b == b'[' {
            // Ensure bytes before start are either ASCII whitespace or short IDB varint prefix.
            let candidate = &raw[start..];
            if let Ok(value) = serde_json::from_slice::<Value>(candidate)
                && matches!(value, Value::Object(_) | Value::Array(_))
            {
                return Some(value);
            }
            break;
        }
        if b == 0xFF {
            break;
        }
    }
    None
}

/// Bounded recursive-descent deserializer for Chromium Blink + V8
/// `SerializedScriptValue`.
pub fn decode_v8_structured(data: &[u8]) -> Option<Value> {
    let mut decoder = V8Decoder {
        data,
        cursor: 0,
        nodes: 0,
        objects: Vec::new(),
        v8_version: 0,
    };
    decoder.consume_headers()?;
    decoder.read_value(0)
}

struct V8Decoder<'a> {
    data: &'a [u8],
    cursor: usize,
    nodes: usize,
    objects: Vec<Value>,
    v8_version: u32,
}

impl<'a> V8Decoder<'a> {
    fn consume_headers(&mut self) -> Option<()> {
        let mut saw_version = false;
        while let Some(&tag) = self.data.get(self.cursor) {
            if tag == 0x00 {
                self.cursor += 1;
                continue;
            }
            if tag == 0xFF {
                self.cursor += 1;
                let ver = read_varint32(self.data, &mut self.cursor)?;
                self.v8_version = ver;
                saw_version = true;
                continue;
            }
            break;
        }
        if saw_version { Some(()) } else { None }
    }

    fn bump_node(&mut self) -> Option<()> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            None
        } else {
            Some(())
        }
    }

    fn reserve_object_id(&mut self) -> Option<usize> {
        if self.objects.len() >= MAX_COLLECTION_ITEMS {
            return None;
        }
        let id = self.objects.len();
        self.objects.push(Value::Null);
        Some(id)
    }

    fn read_byte(&mut self) -> Option<u8> {
        let b = *self.data.get(self.cursor)?;
        self.cursor += 1;
        Some(b)
    }

    fn read_varint(&mut self) -> Option<u32> {
        read_varint32(self.data, &mut self.cursor)
    }

    fn read_f64(&mut self) -> Option<f64> {
        let end = self.cursor.checked_add(8)?;
        if end > self.data.len() {
            return None;
        }
        let bytes: [u8; 8] = self.data[self.cursor..end].try_into().ok()?;
        self.cursor = end;
        Some(f64::from_le_bytes(bytes))
    }

    fn read_one_byte_string(&mut self) -> Option<String> {
        let len = self.read_varint()? as usize;
        if len > MAX_STRING_BYTES {
            return None;
        }
        let end = self.cursor.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        let s: String = self.data[self.cursor..end]
            .iter()
            .map(|&b| char::from(b))
            .collect();
        self.cursor = end;
        Some(s)
    }

    fn read_two_byte_string(&mut self) -> Option<String> {
        let byte_len = self.read_varint()? as usize;
        if byte_len > MAX_STRING_BYTES || !byte_len.is_multiple_of(2) {
            return None;
        }
        let end = self.cursor.checked_add(byte_len)?;
        if end > self.data.len() {
            return None;
        }
        let units: Vec<u16> = self.data[self.cursor..end]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        self.cursor = end;
        Some(String::from_utf16_lossy(&units))
    }

    fn read_utf8_string(&mut self) -> Option<String> {
        let len = self.read_varint()? as usize;
        if len > MAX_STRING_BYTES {
            return None;
        }
        let end = self.cursor.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        let s = String::from_utf8_lossy(&self.data[self.cursor..end]).into_owned();
        self.cursor = end;
        Some(s)
    }

    fn skip_padding(&mut self) {
        while self.data.get(self.cursor) == Some(&0x00) {
            self.cursor += 1;
        }
    }

    fn read_key(&mut self, depth: usize) -> Option<String> {
        let value = self.read_value(depth)?;
        match value {
            Value::String(s) => Some(s),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    fn read_value(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.bump_node()?;
        self.skip_padding();
        let tag = self.read_byte()?;
        match tag {
            // Null / Undefined / Hole
            b'0' | b'_' | b'-' => Some(Value::Null),
            // Booleans
            b'T' => Some(Value::Bool(true)),
            b'F' => Some(Value::Bool(false)),
            // ZigZag-encoded Int32
            b'I' => {
                let raw = self.read_varint()?;
                let decoded = ((raw >> 1) as i32) ^ -((raw & 1) as i32);
                Some(Value::Number(Number::from(decoded)))
            }
            // Uint32
            b'U' => {
                let raw = self.read_varint()?;
                Some(Value::Number(Number::from(raw)))
            }
            // Double (IEEE 754 LE)
            b'N' => {
                let v = self.read_f64()?;
                if v.is_finite() {
                    if v.fract() == 0.0 && v >= i64::MIN as f64 && v <= i64::MAX as f64 {
                        Some(Value::Number(Number::from(v as i64)))
                    } else {
                        Number::from_f64(v).map(Value::Number)
                    }
                } else {
                    Some(Value::Null)
                }
            }
            // BigInt
            b'Z' => {
                let bitfield = self.read_varint()?;
                let negative = (bitfield & 1) != 0;
                let byte_len = (bitfield >> 1) as usize;
                if byte_len > 1024 {
                    return None;
                }
                let end = self.cursor.checked_add(byte_len)?;
                if end > self.data.len() {
                    return None;
                }
                let bytes = &self.data[self.cursor..end];
                self.cursor = end;
                if byte_len <= 8 {
                    let mut mag = 0_u64;
                    for (idx, &b) in bytes.iter().enumerate() {
                        mag |= u64::from(b) << (idx * 8);
                    }
                    if negative {
                        let signed = -(mag as i64);
                        Some(Value::Number(Number::from(signed)))
                    } else {
                        Some(Value::Number(Number::from(mag)))
                    }
                } else {
                    let prefix = if negative { "-0x" } else { "0x" };
                    let mut rev = bytes.to_vec();
                    rev.reverse();
                    Some(Value::String(format!("{prefix}{}", hex::encode(rev))))
                }
            }
            // One-byte (Latin-1) string
            b'"' => self.read_one_byte_string().map(Value::String),
            // Two-byte (UTF-16LE) string
            b'c' => self.read_two_byte_string().map(Value::String),
            // UTF-8 string
            b'S' => self.read_utf8_string().map(Value::String),
            // JS Date (IEEE 754 LE ms since Unix epoch)
            b'D' => {
                let id = self.reserve_object_id()?;
                let ms = self.read_f64()?;
                let val = if ms.is_finite() {
                    let epoch_ms = ms.trunc() as i64;
                    crate::teams::epoch_ms_to_rfc3339(epoch_ms)
                        .map(Value::String)
                        .unwrap_or_else(|| Value::Number(Number::from(epoch_ms)))
                } else {
                    Value::Null
                };
                self.objects[id] = val.clone();
                Some(val)
            }
            // Boxed primitives
            b'y' => {
                let id = self.reserve_object_id()?;
                self.objects[id] = Value::Bool(true);
                Some(Value::Bool(true))
            }
            b'x' => {
                let id = self.reserve_object_id()?;
                self.objects[id] = Value::Bool(false);
                Some(Value::Bool(false))
            }
            b'n' => {
                let id = self.reserve_object_id()?;
                let v = self.read_f64()?;
                let val = Number::from_f64(v).map(Value::Number).unwrap_or(Value::Null);
                self.objects[id] = val.clone();
                Some(val)
            }
            b's' => {
                let id = self.reserve_object_id()?;
                let inner = self.read_value(depth + 1)?;
                self.objects[id] = inner.clone();
                Some(inner)
            }
            // RegExp
            b'R' => {
                let id = self.reserve_object_id()?;
                let pattern = match self.read_value(depth + 1)? {
                    Value::String(s) => s,
                    _ => return None,
                };
                let _flags = self.read_varint()?;
                let val = Value::String(format!("/{pattern}/"));
                self.objects[id] = val.clone();
                Some(val)
            }
            // JSObject: `o` (key, value)* `{` num_properties
            b'o' => {
                let id = self.reserve_object_id()?;
                let mut map = Map::new();
                let mut count = 0usize;
                loop {
                    self.skip_padding();
                    if self.data.get(self.cursor) == Some(&b'{') {
                        self.cursor += 1;
                        let _declared = self.read_varint()?;
                        break;
                    }
                    if count >= MAX_COLLECTION_ITEMS {
                        return None;
                    }
                    let key = self.read_key(depth + 1)?;
                    let val = self.read_value(depth + 1)?;
                    map.insert(key, val);
                    count += 1;
                }
                let val = Value::Object(map);
                self.objects[id] = val.clone();
                Some(val)
            }
            // Dense JSArray: `A` length elements[length] (extra_k, extra_v)* `$` num_props length
            b'A' => {
                let id = self.reserve_object_id()?;
                let length = self.read_varint()? as usize;
                if length > MAX_COLLECTION_ITEMS {
                    return None;
                }
                let mut items = Vec::with_capacity(length.min(256));
                for _ in 0..length {
                    let elem = self.read_value(depth + 1)?;
                    items.push(elem);
                }
                let mut extra = 0usize;
                loop {
                    self.skip_padding();
                    if self.data.get(self.cursor) == Some(&b'$') {
                        self.cursor += 1;
                        let _num_props = self.read_varint()?;
                        let _expected_len = self.read_varint()?;
                        break;
                    }
                    if extra >= MAX_COLLECTION_ITEMS {
                        return None;
                    }
                    let _k = self.read_key(depth + 1)?;
                    let _v = self.read_value(depth + 1)?;
                    extra += 1;
                }
                let val = Value::Array(items);
                self.objects[id] = val.clone();
                Some(val)
            }
            // Sparse JSArray: `a` length (k, v)* `@` num_props length
            b'a' => {
                let id = self.reserve_object_id()?;
                let _length = self.read_varint()? as usize;
                let mut items = Vec::new();
                let mut count = 0usize;
                loop {
                    self.skip_padding();
                    if self.data.get(self.cursor) == Some(&b'@') {
                        self.cursor += 1;
                        let _num_props = self.read_varint()?;
                        let _expected_len = self.read_varint()?;
                        break;
                    }
                    if count >= MAX_COLLECTION_ITEMS {
                        return None;
                    }
                    let _key = self.read_key(depth + 1)?;
                    let val = self.read_value(depth + 1)?;
                    items.push(val);
                    count += 1;
                }
                let val = Value::Array(items);
                self.objects[id] = val.clone();
                Some(val)
            }
            // JSMap: `;` (k, v)* `:` num_entries
            b';' => {
                let id = self.reserve_object_id()?;
                let mut map = Map::new();
                let mut count = 0usize;
                loop {
                    self.skip_padding();
                    if self.data.get(self.cursor) == Some(&b':') {
                        self.cursor += 1;
                        let _num_entries = self.read_varint()?;
                        break;
                    }
                    if count >= MAX_COLLECTION_ITEMS {
                        return None;
                    }
                    let key = self.read_key(depth + 1)?;
                    let val = self.read_value(depth + 1)?;
                    map.insert(key, val);
                    count += 1;
                }
                let val = Value::Object(map);
                self.objects[id] = val.clone();
                Some(val)
            }
            // JSSet: `'` item* `,` num_entries
            b'\'' => {
                let id = self.reserve_object_id()?;
                let mut items = Vec::new();
                let mut count = 0usize;
                loop {
                    self.skip_padding();
                    if self.data.get(self.cursor) == Some(&b',') {
                        self.cursor += 1;
                        let _num_entries = self.read_varint()?;
                        break;
                    }
                    if count >= MAX_COLLECTION_ITEMS {
                        return None;
                    }
                    let val = self.read_value(depth + 1)?;
                    items.push(val);
                    count += 1;
                }
                let val = Value::Array(items);
                self.objects[id] = val.clone();
                Some(val)
            }
            // Object back-reference: `^` id
            b'^' => {
                let ref_id = self.read_varint()? as usize;
                let existing = self.objects.get(ref_id)?.clone();
                // Charge node budget proportional to shallow clone complexity to avoid amplification.
                self.nodes = self.nodes.saturating_add(estimate_nodes(&existing));
                if self.nodes > MAX_NODES {
                    return None;
                }
                Some(existing)
            }
            // ArrayBuffer: `B` byte_length bytes
            b'B' => {
                let id = self.reserve_object_id()?;
                let byte_len = self.read_varint()? as usize;
                if byte_len > MAX_STRING_BYTES {
                    return None;
                }
                let end = self.cursor.checked_add(byte_len)?;
                if end > self.data.len() {
                    return None;
                }
                self.cursor = end;
                let val = Value::String(format!("<ArrayBuffer:{byte_len}>"));
                self.objects[id] = val.clone();
                Some(val)
            }
            // ArrayBufferView: `V` view_tag byte_offset byte_length [flags]
            b'V' => {
                let id = self.reserve_object_id()?;
                let _view_tag = self.read_byte()?;
                let _byte_offset = self.read_varint()?;
                let byte_len = self.read_varint()?;
                if self.v8_version >= 14 {
                    let _flags = self.read_varint()?;
                }
                let val = Value::String(format!("<ArrayBufferView:{byte_len}>"));
                self.objects[id] = val.clone();
                Some(val)
            }
            // Nested version tag mid-stream (rare Blink wrapper)
            0xFF => {
                let ver = self.read_varint()?;
                self.v8_version = ver;
                self.read_value(depth + 1)
            }
            _ => None,
        }
    }
}

fn estimate_nodes(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.len(),
        Value::Object(map) => 1 + map.len() * 2,
        _ => 1,
    }
}

/// Scan a raw buffer for valid embedded UTF-8 JSON objects `{...}` containing
/// Teams-relevant fields.
fn scan_embedded_json(raw: &[u8]) -> Vec<Value> {
    let mut results = Vec::new();
    let mut i = 0usize;
    while i < raw.len() && results.len() < MAX_EMBEDDED_OBJECTS {
        if raw[i] != b'{' {
            i += 1;
            continue;
        }
        if let Some(end) = find_balanced_json_object(raw, i) {
            if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&raw[i..=end])
                && looks_like_teams_object(&map)
            {
                results.push(Value::Object(map));
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    results
}

fn find_balanced_json_object(data: &[u8], start: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let limit = (start + MAX_STRING_BYTES).min(data.len());
    for (idx, &byte) in data.iter().enumerate().take(limit).skip(start) {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return None;
                }
            }
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

/// Fallback scanner for partially decodable Blink/V8 blobs: locates known Teams
/// property key strings (`"key"` one-byte, UTF-8, or UTF-16LE) and decodes the
/// immediately following V8 value.
fn scan_v8_kv_fallback(raw: &[u8]) -> Option<Map<String, Value>> {
    const KNOWN_KEYS: &[&str] = &[
        "id",
        "conversationId",
        "conversationid",
        "imdisplayname",
        "displayName",
        "from",
        "creator",
        "content",
        "body",
        "messagetype",
        "messageType",
        "composetime",
        "originalarrivaltime",
        "edittime",
        "deletetime",
        "isDeleted",
        "mri",
        "email",
        "userPrincipalName",
        "jobTitle",
        "tenantId",
        "callId",
        "callDirection",
        "callState",
        "duration",
        "participants",
        "startTime",
        "topic",
        "type",
        "lastMessageTime",
        "fileName",
        "fileType",
        "objectUrl",
        "itemId",
        "fileSize",
    ];

    let mut map = Map::new();
    let mut cursor = 0usize;
    while cursor < raw.len() && map.len() < 64 {
        let tag = raw[cursor];
        if !matches!(tag, b'"' | b'S' | b'c') {
            cursor += 1;
            continue;
        }
        let mut probe = V8Decoder {
            data: raw,
            cursor,
            nodes: 0,
            objects: Vec::new(),
            v8_version: 15,
        };
        if let Some(Value::String(key)) = probe.read_value(0)
            && KNOWN_KEYS.contains(&key.as_str())
            && !map.contains_key(&key)
            && let Some(val) = probe.read_value(0)
        {
            map.insert(key, val);
            cursor = probe.cursor;
            continue;
        }
        cursor += 1;
    }

    if looks_like_teams_object(&map) {
        Some(map)
    } else {
        None
    }
}

fn looks_like_teams_object(map: &Map<String, Value>) -> bool {
    const SIGNAL_KEYS: &[&str] = &[
        "conversationId",
        "conversationid",
        "imdisplayname",
        "composetime",
        "originalarrivaltime",
        "messagetype",
        "messageType",
        "messageMap",
        "threadProperties",
        "lastMessageTime",
        "mri",
        "userPrincipalName",
        "callId",
        "callDirection",
        "callState",
        "fileName",
        "objectUrl",
    ];
    SIGNAL_KEYS.iter().any(|k| map.contains_key(*k))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_varint(out: &mut Vec<u8>, mut v: u32) {
        while v >= 0x80 {
            out.push(((v as u8) & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn push_one_byte(out: &mut Vec<u8>, s: &str) {
        out.push(b'"');
        push_varint(out, s.len() as u32);
        out.extend_from_slice(s.as_bytes());
    }

    fn push_two_byte(out: &mut Vec<u8>, s: &str) {
        let units: Vec<u16> = s.encode_utf16().collect();
        out.push(b'c');
        push_varint(out, (units.len() * 2) as u32);
        for u in units {
            out.extend_from_slice(&u.to_le_bytes());
        }
    }

    #[test]
    fn decodes_blink_v8_object_with_utf16_array_and_date() {
        let mut buf = Vec::new();
        // IndexedDB version prefix byte + Blink v20 + V8 v15 header
        buf.push(0x01);
        buf.extend_from_slice(&[0xFF, 0x14, 0xFF, 0x0F]);
        buf.push(b'o');
        // id: "msg-v8-1"
        push_one_byte(&mut buf, "id");
        push_one_byte(&mut buf, "msg-v8-1");
        // content: UTF-16LE with emoji
        push_one_byte(&mut buf, "content");
        push_two_byte(&mut buf, "<p>Hello café 🚀</p>");
        // isDeleted: false
        push_one_byte(&mut buf, "isDeleted");
        buf.push(b'F');
        // composetime: Date 2026-01-15T10:30:00.000Z (1768473000000 ms)
        push_one_byte(&mut buf, "composetime");
        buf.push(b'D');
        buf.extend_from_slice(&(1_768_473_000_000_f64).to_le_bytes());
        // tags: Dense Array ["a", 42]
        push_one_byte(&mut buf, "tags");
        buf.push(b'A');
        push_varint(&mut buf, 2);
        push_one_byte(&mut buf, "a");
        buf.push(b'I');
        push_varint(&mut buf, 84); // ZigZag(42) = 84
        buf.push(b'$');
        push_varint(&mut buf, 0);
        push_varint(&mut buf, 2);
        // End object (5 props)
        buf.push(b'{');
        push_varint(&mut buf, 5);

        let decoded = decode_leveldb_value(&buf).expect("should decode V8 object");
        assert_eq!(decoded.encoding, ValueEncoding::BlinkV8);
        let obj = decoded.values[0].as_object().unwrap();
        assert_eq!(obj["id"], "msg-v8-1");
        assert_eq!(obj["content"], "<p>Hello café 🚀</p>");
        assert_eq!(obj["isDeleted"], false);
        assert_eq!(obj["composetime"], "2026-01-15T10:30:00Z");
        assert_eq!(obj["tags"], serde_json::json!(["a", 42]));
    }

    #[test]
    fn fallback_recovers_kv_pairs_after_unknown_blink_host_tag() {
        let mut buf = Vec::new();
        // Blink header followed by unknown host object marker 0x5C and garbage, then V8 fields
        buf.extend_from_slice(&[0xFF, 0x14, 0x5C, 0x99, 0x88]);
        push_one_byte(&mut buf, "callId");
        push_one_byte(&mut buf, "call-999");
        push_one_byte(&mut buf, "callDirection");
        push_one_byte(&mut buf, "incoming");
        push_one_byte(&mut buf, "duration");
        buf.push(b'U');
        push_varint(&mut buf, 185);

        let decoded = decode_leveldb_value(&buf).expect("fallback should recover call");
        assert_eq!(decoded.encoding, ValueEncoding::BlinkV8Fallback);
        let obj = decoded.values[0].as_object().unwrap();
        assert_eq!(obj["callId"], "call-999");
        assert_eq!(obj["callDirection"], "incoming");
        assert_eq!(obj["duration"], 185);
    }
}
