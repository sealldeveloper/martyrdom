#![allow(dead_code)]
use martyrdom_password_vault_inventory::{InputMessage, KDBX_MAGIC};
use serde_json::{Map, Value};
use std::path::Path;

pub const SENTINEL: &str = "DO_NOT_EMIT_HEADER_PASSWORD_HASH";

pub fn field(version: u32, id: u8, payload: &[u8]) -> Vec<u8> {
    let mut output = vec![id];
    if version >> 16 == 3 {
        output.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    } else {
        output.extend_from_slice(&(payload.len() as i32).to_le_bytes());
    }
    output.extend_from_slice(payload);
    output
}

pub fn start(version: u32) -> Vec<u8> {
    let mut output = KDBX_MAGIC.to_vec();
    output.extend_from_slice(&version.to_le_bytes());
    output
}

/// Synthetic headers, not complete encrypted databases. Cipher/KDF UUIDs are
/// standard AES/AES-KDF identifiers; sensitive payloads are generated filler.
pub fn kdbx(version: u32) -> Vec<u8> {
    let mut output = start(version);
    let mut add = |id, payload: &[u8]| output.extend(field(version, id, payload));
    add(
        2,
        &[
            0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc,
            0x5a, 0xff,
        ],
    );
    add(3, &0_u32.to_le_bytes());
    let mut opaque = [0_u8; 32];
    opaque[..SENTINEL.len()].copy_from_slice(SENTINEL.as_bytes());
    add(4, &opaque);
    if version >> 16 == 3 {
        add(5, &opaque);
        add(6, &100_u64.to_le_bytes());
    }
    add(7, &[0xa5; 16]);
    if version >> 16 == 3 {
        add(8, &opaque);
        add(9, &opaque);
        add(10, &2_u32.to_le_bytes());
    } else {
        // VariantDictionary v1.0: byte-array $UUID and UInt64 R, then terminator.
        let mut dictionary = vec![0x00, 0x01, 0x42];
        dictionary.extend_from_slice(&5_i32.to_le_bytes());
        dictionary.extend_from_slice(b"$UUID");
        dictionary.extend_from_slice(&16_i32.to_le_bytes());
        dictionary.extend_from_slice(&[
            0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a,
            0x4f, 0xea,
        ]);
        dictionary.push(0x05);
        dictionary.extend_from_slice(&1_i32.to_le_bytes());
        dictionary.push(b'R');
        dictionary.extend_from_slice(&8_i32.to_le_bytes());
        dictionary.extend_from_slice(&100_u64.to_le_bytes());
        dictionary.push(0);
        add(11, &dictionary);
    }
    add(0, b"\r\n\r\n");
    output
}

pub fn input(path: &Path, source: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), Value::String(source.into()));
    InputMessage {
        input_id: "fixture-1".into(),
        object_id: None,
        staged_path: path.to_owned(),
        companions: Vec::new(),
        metadata,
    }
}
