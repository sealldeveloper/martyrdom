use crate::model::provenance;
use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, check_cancelled,
    emit, warning,
};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use des::TdesEde3;
use pbkdf2::pbkdf2_hmac;
use serde_json::{Map, json};
use sha1::Sha1;
use std::{collections::BTreeMap, fs::File, io::Read, sync::atomic::AtomicBool};
use zeroize::Zeroizing;

const HEADER_BYTES: usize = 20;
const TABLE_HEADER_BYTES: usize = 28;
const DB_BLOB_BYTES: usize = 92;
const KEY_RECORD_HEADER_BYTES: usize = 132;
const GENERIC_HEADER_BYTES: usize = 88;
const INTERNET_HEADER_BYTES: usize = 104;
const DB_BLOB_MAGIC: u32 = 0xfade0711;
const TABLE_GENERIC: u32 = 0x8000_0000;
const TABLE_INTERNET: u32 = 0x8000_0001;
const TABLE_METADATA: u32 = 0x8000_8000;
const TABLE_SYMMETRIC_KEY: u32 = 17;
const MAGIC_CMS_IV: [u8; 8] = [0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05];
const MAX_TABLES: usize = 4096;
const MAX_RECORD_BYTES: usize = (isize::MAX - 1) as usize;
const MAX_SECRET_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Default)]
pub struct RecoveryConfig<'a> {
    pub password: Option<&'a str>,
    pub master_key: Option<&'a [u8]>,
}

#[derive(Clone, Copy)]
struct Table {
    base: usize,
    size: usize,
    id: u32,
    records: usize,
}

pub fn parse(
    input: &InputMessage,
    config: ParseConfig,
    recovery: RecoveryConfig<'_>,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let metadata = std::fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged legacy keychain is not a regular non-symlink file".into(),
        ));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    let length = usize::try_from(metadata.len()).map_err(|_| PluginError::InputTooLarge {
        actual: metadata.len(),
        limit: config.max_input_bytes,
    })?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(length));
    File::open(&input.staged_path)?
        .take(config.max_input_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() != length {
        return Err(PluginError::Malformed(
            "legacy keychain changed while it was being read".into(),
        ));
    }
    let tables = parse_tables(&bytes)?;
    let mut stats = ParseStats {
        bytes_read: metadata.len(),
        ..Default::default()
    };
    let key = match (recovery.password, recovery.master_key) {
        (Some(_), Some(_)) => {
            return Err(PluginError::InvalidConfig(
                "supply either keychainPassword or keychainMasterKeyHex, not both".into(),
            ));
        }
        (Some(password), None) => {
            if password.as_bytes().contains(&0) || password.len() > 1024 {
                return Err(PluginError::InvalidConfig(
                    "keychainPassword must be at most 1024 bytes and contain no NUL".into(),
                ));
            }
            Some(unlock_with_password(&bytes, &tables, password, cancelled)?)
        }
        (None, Some(master)) => {
            if master.len() != 24 {
                return Err(PluginError::InvalidConfig(
                    "keychainMasterKeyHex must contain exactly 24 bytes".into(),
                ));
            }
            Some(unlock_with_master(&bytes, &tables, master, cancelled)?)
        }
        (None, None) => return Err(PluginError::KeychainLocked),
    };
    let key_map = if let Some(db_key) = key.as_ref() {
        let keys = unwrap_symmetric_keys(&bytes, &tables, db_key.as_slice(), config, cancelled)?;
        if keys.is_empty() {
            return Err(PluginError::KeychainLocked);
        }
        Some(keys)
    } else {
        None
    };
    let mut supported = 0;
    for table in &tables {
        if table.id == TABLE_GENERIC {
            supported += 1;
            parse_password_table(
                &bytes,
                *table,
                false,
                key_map.as_ref(),
                input,
                config,
                cancelled,
                &mut stats,
                sink,
            )?;
        } else if table.id == TABLE_INTERNET {
            supported += 1;
            parse_password_table(
                &bytes,
                *table,
                true,
                key_map.as_ref(),
                input,
                config,
                cancelled,
                &mut stats,
                sink,
            )?;
        }
    }
    if supported == 0 {
        return Err(PluginError::Malformed(
            "legacy keychain has no generic- or internet-password table".into(),
        ));
    }
    if key_map.is_none() {
        warning(
            "KEYCHAIN_SECRET_REQUIRED",
            "Legacy keychain password records were inventoried without decryption because no unlock secret was supplied",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn parse_tables(bytes: &[u8]) -> Result<Vec<Table>, PluginError> {
    if bytes.len() < HEADER_BYTES || &bytes[..4] != b"kych" {
        return Err(PluginError::Malformed(
            "input does not have a legacy kych header".into(),
        ));
    }
    let header_size =
        usize::try_from(be_u32(bytes, 8)?).map_err(|_| malformed("header size overflow"))?;
    let schema =
        usize::try_from(be_u32(bytes, 12)?).map_err(|_| malformed("schema offset overflow"))?;
    // Historical files commonly store 16 here even though the fixed header,
    // including AuthOffset, occupies 20 bytes. Offsets remain relative to the
    // full fixed header.
    if !matches!(header_size, 16 | HEADER_BYTES)
        || schema < HEADER_BYTES
        || schema.checked_add(8).is_none_or(|end| end > bytes.len())
    {
        return Err(malformed("invalid legacy keychain header or schema offset"));
    }
    let schema_size =
        usize::try_from(be_u32(bytes, schema)?).map_err(|_| malformed("schema size overflow"))?;
    let count = usize::try_from(be_u32(bytes, schema + 4)?)
        .map_err(|_| malformed("table count overflow"))?;
    if count == 0
        || count > MAX_TABLES
        || schema_size < 8 + count * 4
        || schema
            .checked_add(schema_size)
            .is_none_or(|end| end > bytes.len())
    {
        return Err(malformed("invalid legacy keychain schema"));
    }
    let mut out = Vec::with_capacity(count);
    let mut ranges = Vec::with_capacity(count);
    for index in 0..count {
        let relative = usize::try_from(be_u32(bytes, schema + 8 + index * 4)?)
            .map_err(|_| malformed("table offset overflow"))?;
        let base = HEADER_BYTES
            .checked_add(relative)
            .ok_or_else(|| malformed("table offset overflow"))?;
        if base
            .checked_add(TABLE_HEADER_BYTES)
            .is_none_or(|end| end > bytes.len())
        {
            return Err(malformed("legacy keychain table header is out of bounds"));
        }
        let size =
            usize::try_from(be_u32(bytes, base)?).map_err(|_| malformed("table size overflow"))?;
        let id = be_u32(bytes, base + 4)?;
        let records = usize::try_from(be_u32(bytes, base + 8)?)
            .map_err(|_| malformed("record count overflow"))?;
        if size < TABLE_HEADER_BYTES
            || base.checked_add(size).is_none_or(|end| end > bytes.len())
            || records > 2_000_000
        {
            return Err(malformed("invalid legacy keychain table bounds"));
        }
        let range = base..base + size;
        if ranges
            .iter()
            .any(|old: &std::ops::Range<usize>| old.start < range.end && range.start < old.end)
        {
            return Err(malformed("legacy keychain tables overlap"));
        }
        ranges.push(range);
        out.push(Table {
            base,
            size,
            id,
            records,
        });
    }
    Ok(out)
}

fn record_offsets(bytes: &[u8], table: Table) -> Result<Vec<usize>, PluginError> {
    if table.records == 0 {
        return Ok(Vec::new());
    }
    let mut result = Vec::with_capacity(table.records.min(4096));
    let mut cursor = table.base + TABLE_HEADER_BYTES;
    let end = table.base + table.size;
    while result.len() < table.records {
        if cursor.checked_add(4).is_none_or(|next| next > end) {
            return Err(malformed("legacy keychain record offset list is truncated"));
        }
        let offset = usize::try_from(be_u32(bytes, cursor)?)
            .map_err(|_| malformed("record offset overflow"))?;
        cursor += 4;
        if offset == 0 {
            continue;
        }
        if !offset.is_multiple_of(4) || offset < TABLE_HEADER_BYTES || offset >= table.size {
            return Err(malformed("legacy keychain record offset is invalid"));
        }
        result.push(table.base + offset);
    }
    result.sort_unstable();
    result.dedup();
    if result.len() != table.records {
        return Err(malformed("legacy keychain record offsets are duplicated"));
    }
    Ok(result)
}

fn db_blob<'a>(bytes: &'a [u8], tables: &[Table]) -> Result<&'a [u8], PluginError> {
    let table = tables
        .iter()
        .find(|table| table.id == TABLE_METADATA)
        .ok_or_else(|| malformed("legacy keychain metadata table is missing"))?;
    let start = table
        .base
        .checked_add(56)
        .ok_or_else(|| malformed("metadata offset overflow"))?;
    let blob = get(bytes, start, DB_BLOB_BYTES)?;
    if be_u32(blob, 0)? != DB_BLOB_MAGIC {
        return Err(malformed("legacy keychain DB blob magic is invalid"));
    }
    let crypto = usize::try_from(be_u32(blob, 8)?)
        .map_err(|_| malformed("DB blob crypto offset overflow"))?;
    let total =
        usize::try_from(be_u32(blob, 12)?).map_err(|_| malformed("DB blob length overflow"))?;
    if crypto < DB_BLOB_BYTES || total <= crypto || !total.saturating_sub(crypto).is_multiple_of(8)
    {
        return Err(malformed(
            "legacy keychain DB blob crypto bounds are invalid",
        ));
    }
    let absolute_total = start
        .checked_add(total)
        .ok_or_else(|| malformed("DB blob length overflow"))?;
    if absolute_total > table.base + table.size || absolute_total > bytes.len() {
        return Err(malformed("legacy keychain DB blob exceeds its table"));
    }
    Ok(&bytes[start..absolute_total])
}

fn unlock_with_password(
    bytes: &[u8],
    tables: &[Table],
    password: &str,
    cancelled: &AtomicBool,
) -> Result<Zeroizing<[u8; 24]>, PluginError> {
    check_cancelled(cancelled)?;
    let blob = db_blob(bytes, tables)?;
    let mut master = Zeroizing::new([0u8; 24]);
    pbkdf2_hmac::<Sha1>(password.as_bytes(), get(blob, 44, 20)?, 1000, &mut *master);
    unlock_with_blob(blob, master.as_slice())
}

fn unlock_with_master(
    bytes: &[u8],
    tables: &[Table],
    master: &[u8],
    cancelled: &AtomicBool,
) -> Result<Zeroizing<[u8; 24]>, PluginError> {
    check_cancelled(cancelled)?;
    unlock_with_blob(db_blob(bytes, tables)?, master)
}

fn unlock_with_blob(blob: &[u8], master: &[u8]) -> Result<Zeroizing<[u8; 24]>, PluginError> {
    let crypto = usize::try_from(be_u32(blob, 8)?)
        .map_err(|_| malformed("DB blob crypto offset overflow"))?;
    let total =
        usize::try_from(be_u32(blob, 12)?).map_err(|_| malformed("DB blob length overflow"))?;
    let plain = decrypt_3des(
        master,
        get(blob, 64, 8)?,
        get(blob, crypto, total - crypto)?,
    )
    .map_err(|_| PluginError::KeychainLocked)?;
    if plain.len() < 24 {
        return Err(PluginError::KeychainLocked);
    }
    let mut out = Zeroizing::new([0u8; 24]);
    out.copy_from_slice(&plain[..24]);
    Ok(out)
}

fn unwrap_symmetric_keys(
    bytes: &[u8],
    tables: &[Table],
    db_key: &[u8],
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<[u8; 20], Zeroizing<[u8; 24]>>, PluginError> {
    let table = tables
        .iter()
        .find(|table| table.id == TABLE_SYMMETRIC_KEY)
        .ok_or_else(|| malformed("legacy keychain symmetric-key table is missing"))?;
    let mut result = BTreeMap::new();
    for offset in record_offsets(bytes, *table)? {
        check_cancelled(cancelled)?;
        let header = get(bytes, offset, KEY_RECORD_HEADER_BYTES)?;
        let record_size = usize::try_from(be_u32(header, 0)?)
            .map_err(|_| malformed("key record size overflow"))?;
        if record_size < KEY_RECORD_HEADER_BYTES + 24
            || record_size > MAX_RECORD_BYTES
            || offset
                .checked_add(record_size)
                .is_none_or(|end| end > table.base + table.size)
        {
            return Err(malformed("legacy symmetric-key record bounds are invalid"));
        }
        let body = get(
            bytes,
            offset + KEY_RECORD_HEADER_BYTES,
            record_size - KEY_RECORD_HEADER_BYTES,
        )?;
        if be_u32(body, 0)? != DB_BLOB_MAGIC {
            continue;
        }
        let crypto = usize::try_from(be_u32(body, 8)?)
            .map_err(|_| malformed("key blob crypto offset overflow"))?;
        let total = usize::try_from(be_u32(body, 12)?)
            .map_err(|_| malformed("key blob length overflow"))?;
        if crypto < 24
            || total <= crypto
            || total + 28 > body.len()
            || !(total - crypto).is_multiple_of(8)
        {
            continue;
        }
        let label_bytes = get(body, total + 8, 20)?;
        if &label_bytes[..4] != b"ssgp" {
            continue;
        }
        let mut label = [0u8; 20];
        label.copy_from_slice(label_bytes);
        let first = match decrypt_3des(db_key, &MAGIC_CMS_IV, get(body, crypto, total - crypto)?) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if first.len() < 32 {
            continue;
        }
        let mut reversed = Zeroizing::new([0u8; 32]);
        reversed.copy_from_slice(&first[..32]);
        reversed.reverse();
        let second = match decrypt_3des(db_key, get(body, 16, 8)?, reversed.as_slice()) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if second.len() != 28 {
            continue;
        }
        let mut unwrapped = Zeroizing::new([0u8; 24]);
        unwrapped.copy_from_slice(&second[4..28]);
        result.insert(label, unwrapped);
        if result.len() as u64 > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
    }
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn parse_password_table(
    bytes: &[u8],
    table: Table,
    internet: bool,
    keys: Option<&BTreeMap<[u8; 20], Zeroizing<[u8; 24]>>>,
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let header_len = if internet {
        INTERNET_HEADER_BYTES
    } else {
        GENERIC_HEADER_BYTES
    };
    for offset in record_offsets(bytes, table)? {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let header = get(bytes, offset, header_len)?;
        let record_size = usize::try_from(be_u32(header, 0)?)
            .map_err(|_| malformed("password record size overflow"))?;
        let ssgp_len =
            usize::try_from(be_u32(header, 16)?).map_err(|_| malformed("SSGP size overflow"))?;
        if record_size < header_len
            || record_size > MAX_RECORD_BYTES
            || offset
                .checked_add(record_size)
                .is_none_or(|end| end > table.base + table.size)
            || ssgp_len > record_size - header_len
        {
            return Err(malformed("legacy password record bounds are invalid"));
        }
        let record = get(bytes, offset, record_size)?;
        let mut attrs = Map::new();
        attrs.insert(
            "itemClass".into(),
            json!(if internet {
                "internet-password"
            } else {
                "generic-password"
            }),
        );
        attrs.insert("recordId".into(), json!(be_u32(header, 4)?.to_string()));
        if let Some(value) = lv(record, be_u32(header, 76)?)? {
            attrs.insert("account".into(), json!(value));
        }
        if internet {
            if let Some(value) = lv(record, be_u32(header, 84)?)? {
                attrs.insert("server".into(), json!(value));
            }
            if let Some(value) = lv(record, be_u32(header, 100)?)? {
                attrs.insert("path".into(), json!(value));
            }
            attrs.insert("port".into(), json!(be_u32(header, 96)?.to_string()));
            attrs.insert("protocolCode".into(), json!(fourcc(be_u32(header, 88)?)));
        } else if let Some(value) = lv(record, be_u32(header, 80)?)? {
            attrs.insert("service".into(), json!(value));
        }
        let mut sensitivity = "restricted";
        if ssgp_len == 0 {
            attrs.insert("decryption_state".into(), json!("no_protected_value"));
        } else {
            let ssgp = get(record, header_len, ssgp_len)?;
            if ssgp.len() < 28
                || &ssgp[..4] != b"ssgp"
                || !(ssgp.len() - 28).is_multiple_of(8)
                || ssgp.len() - 28 > MAX_SECRET_BYTES
            {
                attrs.insert(
                    "decryption_state".into(),
                    json!("malformed_protected_value"),
                );
            } else if let Some(keys) = keys {
                let mut label = [0u8; 20];
                label.copy_from_slice(&ssgp[..20]);
                if let Some(key) = keys.get(&label) {
                    match decrypt_3des(key.as_slice(), &ssgp[20..28], &ssgp[28..]) {
                        Ok(secret) if secret.len() <= MAX_SECRET_BYTES => {
                            attrs.insert("decryption_state".into(), json!("decrypted"));
                            attrs.insert(
                                "decryption_method".into(),
                                json!("legacy_keychain_3des_cbc"),
                            );
                            attrs.insert("decryption_authenticated".into(), json!(false));
                            match std::str::from_utf8(&secret) {
                                Ok(text) => {
                                    attrs.insert("secret".into(), json!(text));
                                    attrs.insert("secretEncoding".into(), json!("utf8"));
                                    attrs.insert("secret_fields".into(), json!(["secret"]));
                                }
                                Err(_) => {
                                    attrs.insert("secretBase64".into(), json!(base64(&secret)));
                                    attrs.insert("secretEncoding".into(), json!("base64"));
                                    attrs.insert("secret_fields".into(), json!(["secretBase64"]));
                                }
                            }
                            sensitivity = "highly_sensitive";
                        }
                        _ => {
                            attrs.insert("decryption_state".into(), json!("decryption_failed"));
                        }
                    }
                } else {
                    attrs.insert("decryption_state".into(), json!("key_unavailable"));
                }
            } else {
                attrs.insert("decryption_state".into(), json!("requires_secret"));
            }
            attrs.insert(
                "encryptedPayload".into(),
                json!({"byteLength":(ssgp.len()-28).to_string(),"content":"not-emitted"}),
            );
        }
        emit(
            Artifact {
                artifact_type: "os.keychain_item".into(),
                category: "operating-system".into(),
                timestamp: None,
                attributes: attrs,
                provenance: provenance(
                    input,
                    if internet {
                        "legacy-inet"
                    } else {
                        "legacy-genp"
                    },
                    i64::from(be_u32(header, 4)?),
                ),
                sensitivity: sensitivity.into(),
            },
            config,
            stats,
            sink,
        )?;
    }
    Ok(())
}

fn decrypt_3des(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, ()> {
    if key.len() != 24
        || iv.len() != 8
        || ciphertext.is_empty()
        || !ciphertext.len().is_multiple_of(8)
    {
        return Err(());
    }
    let decryptor = cbc::Decryptor::<TdesEde3>::new_from_slices(key, iv).map_err(|_| ())?;
    decryptor
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| ())
}

fn lv(record: &[u8], raw_offset: u32) -> Result<Option<String>, PluginError> {
    let offset = usize::try_from(raw_offset & 0xffff_fffe)
        .map_err(|_| malformed("attribute offset overflow"))?;
    if offset == 0 {
        return Ok(None);
    }
    let length = usize::try_from(be_u32(record, offset)?)
        .map_err(|_| malformed("attribute length overflow"))?;
    if length > 4096 {
        return Ok(None);
    }
    let value = get(record, offset + 4, length)?;
    let text = std::str::from_utf8(value)
        .ok()
        .filter(|text| !text.chars().any(char::is_control));
    Ok(text.map(str::to_owned))
}
fn fourcc(value: u32) -> String {
    String::from_utf8_lossy(&value.to_be_bytes()).into_owned()
}
fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = *chunk.get(1).unwrap_or(&0);
        let c = *chunk.get(2).unwrap_or(&0);
        out.push(T[(a >> 2) as usize] as char);
        out.push(T[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[(((b & 15) << 2) | (c >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
fn be_u32(bytes: &[u8], offset: usize) -> Result<u32, PluginError> {
    get(bytes, offset, 4)?
        .try_into()
        .map(u32::from_be_bytes)
        .map_err(|_| malformed("truncated integer"))
}
fn get(bytes: &[u8], offset: usize, length: usize) -> Result<&[u8], PluginError> {
    offset
        .checked_add(length)
        .and_then(|end| bytes.get(offset..end))
        .ok_or_else(|| malformed("legacy keychain structure is truncated"))
}
fn malformed(message: &str) -> PluginError {
    PluginError::Malformed(message.into())
}
