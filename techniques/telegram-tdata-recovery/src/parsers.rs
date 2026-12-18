//! Bounded forensic parsers for decrypted Telegram Desktop `tdata` streams.
//!
//! Covers:
//! - `key_datas` (`salt`, `key_encrypted`, `info_encrypted` -> account index table)
//! - Account key files (`D877F783D5D3EF8Cs`, `A7FDF864FBC10B77s`, ...) containing
//!   `dbiMtpAuthorization` (`0x4B`) or legacy `0x02` streams
//! - Account map files (`<16hex>/map0`, `map1`, `maps`) containing `lsk*` file-key tables
//! - Settings files (`settings0`, `settings1`, `settingss`) containing `dbi*` blocks

use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{
    CryptoError, KdfVariant, LOCAL_KEY_LEN, MAX_SALT_BYTES, QtReader, account_data_name,
    decrypt_local, derive_passcode_key, parse_tdf,
};

pub const MAX_ACCOUNTS: usize = 64;
pub const MAX_DC_KEYS: usize = 64;
pub const MAX_MAP_TAGS: usize = 4096;
pub const MAX_MAP_LIST_ENTRIES: usize = 65_536;
pub const MAX_SETTINGS_BLOCKS: usize = 1024;
pub const MAX_QSTRING_BYTES: usize = 8192;

pub const DBI_MTP_AUTHORIZATION: u32 = 0x4B;
pub const DBI_MTP_AUTHORIZATION_LEGACY: u32 = 0x02;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("key_datas payload is malformed")]
    MalformedKeyDatas,
    #[error("recovered local key length is invalid")]
    InvalidLocalKeyLength,
    #[error("account key stream is malformed or unsupported")]
    MalformedAccountKey,
    #[error("map stream is malformed or could not be decrypted")]
    MalformedMap,
    #[error("settings stream is malformed or could not be decrypted")]
    MalformedSettings,
}

/// Extracted `QByteArray` segments from a verified `key_datas` TDF container.
#[derive(Debug, Clone, Copy)]
pub struct KeyDatasParts<'a> {
    pub tdf_version: u32,
    pub salt: &'a [u8],
    pub key_encrypted: &'a [u8],
    pub info_encrypted: &'a [u8],
}

/// Parsed account index table from decrypted `key_datas` `info_encrypted`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyDatasInfo {
    pub account_count: u32,
    pub account_indices: Vec<u32>,
    pub account_data_names: Vec<String>,
    pub main_account_index: Option<u32>,
}

/// A single recovered MTProto datacenter authorization key.
///
/// The raw 256-byte key is stored in `Zeroizing` and is only serialized when
/// `telegramRecoverAuthKeys: true` is explicitly configured.
#[derive(Clone)]
pub struct ParsedDcAuthKey {
    pub dc_id: i32,
    pub key_sha256: String,
    pub auth_key: Zeroizing<[u8; LOCAL_KEY_LEN]>,
}

/// Parsed Telegram account key file (`<16hex>s` / `<16hex>0` / `<16hex>1`).
#[derive(Clone)]
pub struct ParsedAccountKey {
    pub tdf_version: u32,
    pub block_id: u32,
    pub user_id: u64,
    pub main_dc_id: i32,
    pub dc_keys: Vec<ParsedDcAuthKey>,
    pub keys_to_destroy_count: u32,
}

/// Parsed bounded inventory from `<16hex>/map0`, `map1`, or `maps`.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ParsedMapFile {
    pub account_data_name: String,
    pub source_file: String,
    pub tdf_version: u32,
    pub drafts_count: u64,
    pub draft_positions_count: u64,
    pub legacy_cache_count: u64,
    pub file_keys_count: u64,
    pub has_self_serialized: bool,
    pub self_serialized_bytes: Option<u64>,
    pub locations_key_present: bool,
    pub key_tags: Vec<String>,
    pub unknown_tag: Option<String>,
}

/// Non-secret proxy metadata parsed from `settings0`/`settings1`/`settingss`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ParsedProxySettings {
    pub connection_type: i32,
    pub host: Option<String>,
    pub port: Option<i32>,
    pub has_credentials: bool,
}

/// Parsed bounded settings from `settings0`/`settings1`/`settingss`.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ParsedSettingsFile {
    pub source_file: String,
    pub tdf_version: u32,
    pub auto_start: Option<bool>,
    pub start_minimized: Option<bool>,
    pub auto_update: Option<bool>,
    pub auto_lock_seconds: Option<i32>,
    pub download_path: Option<String>,
    pub lang_id: Option<i32>,
    pub lang_file: Option<String>,
    pub system_lang_code: Option<String>,
    pub logged_phone_number: Option<String>,
    pub proxy: Option<ParsedProxySettings>,
    pub has_application_settings: bool,
    pub application_settings_bytes: Option<u64>,
    pub has_proxy_settings_blob: bool,
    pub parsed_setting_ids: Vec<String>,
    pub unknown_setting_ids: Vec<String>,
}

/// Parses a `key_datas` TDF file into its three `QByteArray` fields (`salt`, `key_encrypted`,
/// `info_encrypted`) after verifying the trailing TDF MD5 digest.
pub fn parse_key_datas_tdf(bytes: &[u8]) -> Result<KeyDatasParts<'_>, ParseError> {
    let tdf = parse_tdf(bytes)?;
    let mut reader = QtReader::new(tdf.payload);
    let salt = reader
        .read_qbytearray()
        .map_err(|_| ParseError::MalformedKeyDatas)?;
    let key_encrypted = reader
        .read_qbytearray()
        .map_err(|_| ParseError::MalformedKeyDatas)?;
    let info_encrypted = reader
        .read_qbytearray()
        .map_err(|_| ParseError::MalformedKeyDatas)?;

    if salt.is_empty()
        || salt.len() > MAX_SALT_BYTES
        || key_encrypted.is_empty()
        || info_encrypted.is_empty()
    {
        return Err(ParseError::MalformedKeyDatas);
    }

    Ok(KeyDatasParts {
        tdf_version: tdf.version,
        salt,
        key_encrypted,
        info_encrypted,
    })
}

/// Parses decrypted `key_datas` `info_encrypted` payload.
pub fn parse_key_datas_info(plain: &[u8]) -> Result<KeyDatasInfo, ParseError> {
    let mut reader = QtReader::new(plain);
    let account_count = reader
        .read_u32()
        .map_err(|_| ParseError::MalformedKeyDatas)?;
    if account_count as usize > MAX_ACCOUNTS {
        return Err(ParseError::MalformedKeyDatas);
    }

    let mut account_indices = Vec::with_capacity(account_count as usize);
    let mut account_data_names = Vec::with_capacity(account_count as usize);
    for _ in 0..account_count {
        let idx = reader
            .read_u32()
            .map_err(|_| ParseError::MalformedKeyDatas)?;
        account_indices.push(idx);
        account_data_names.push(account_data_name(idx));
    }

    let main_account_index = if reader.remaining() >= 4 {
        Some(
            reader
                .read_u32()
                .map_err(|_| ParseError::MalformedKeyDatas)?,
        )
    } else {
        None
    };

    Ok(KeyDatasInfo {
        account_count,
        account_indices,
        account_data_names,
        main_account_index,
    })
}

/// Verifies, decrypts, and parses an account key TDF file (e.g. `D877F783D5D3EF8Cs`).
pub fn parse_account_key_file(
    tdf_bytes: &[u8],
    local_key: &[u8; LOCAL_KEY_LEN],
) -> Result<ParsedAccountKey, ParseError> {
    let tdf = parse_tdf(tdf_bytes)?;
    let mut outer = QtReader::new(tdf.payload);
    let encrypted = outer
        .read_qbytearray()
        .map_err(|_| ParseError::MalformedAccountKey)?;
    let decrypted = decrypt_local(encrypted, local_key)?;

    let mut stream = QtReader::new(&decrypted);
    let block_id = stream
        .read_u32()
        .map_err(|_| ParseError::MalformedAccountKey)?;

    let auth_payload = match block_id {
        DBI_MTP_AUTHORIZATION => stream
            .read_qbytearray()
            .map_err(|_| ParseError::MalformedAccountKey)?,
        DBI_MTP_AUTHORIZATION_LEGACY => {
            // Support either QByteArray-wrapped or inline legacy MTP authorization payloads.
            let rem = stream.remaining_slice();
            if rem.len() >= 4 {
                let maybe_len = u32::from_be_bytes([rem[0], rem[1], rem[2], rem[3]]) as usize;
                if maybe_len == rem.len() - 4 {
                    stream
                        .read_qbytearray()
                        .map_err(|_| ParseError::MalformedAccountKey)?
                } else {
                    rem
                }
            } else {
                return Err(ParseError::MalformedAccountKey);
            }
        }
        _ => return Err(ParseError::MalformedAccountKey),
    };

    let (user_id, main_dc_id, dc_keys, keys_to_destroy_count) =
        parse_mtp_authorization_payload(auth_payload)?;

    Ok(ParsedAccountKey {
        tdf_version: tdf.version,
        block_id,
        user_id,
        main_dc_id,
        dc_keys,
        keys_to_destroy_count,
    })
}

fn parse_mtp_authorization_payload(
    payload: &[u8],
) -> Result<(u64, i32, Vec<ParsedDcAuthKey>, u32), ParseError> {
    // Format A (modern Telegram Desktop 64-bit user IDs):
    //   [legacy_user_id: i32 == -1][legacy_main_dc_id: i32 == -1]
    //   [user_id: u64 BE][main_dc_id: i32 BE][keys_count: u32 BE]
    //   keys_count * ([dc_id: i32 BE][key: 256B])
    //   optional [keys_to_destroy_count: u32 BE] ...
    if payload.len() >= 24 {
        let first = i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let second = i32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
        if first == -1 && second == -1 {
            let mut r = QtReader::new(&payload[8..]);
            let user_id = r.read_u64().map_err(|_| ParseError::MalformedAccountKey)?;
            let main_dc_id = r.read_i32().map_err(|_| ParseError::MalformedAccountKey)?;
            let (keys, destroy_count) = parse_dc_key_table(&mut r)?;
            return Ok((user_id, main_dc_id, keys, destroy_count));
        }
    }

    // Format B (pre-2021 32-bit user IDs):
    //   [user_id_32: i32 BE (>0)][main_dc_id: i32 BE][keys_count: u32 BE]
    //   keys_count * ([dc_id: i32 BE][key: 256B])
    if payload.len() >= 12 {
        let mut r = QtReader::new(payload);
        let user_id_32 = r.read_i32().map_err(|_| ParseError::MalformedAccountKey)?;
        let main_dc_id = r.read_i32().map_err(|_| ParseError::MalformedAccountKey)?;
        if user_id_32 > 0
            && (1..=10_000).contains(&main_dc_id)
            && let Ok((keys, destroy_count)) = parse_dc_key_table_exact(&mut r)
        {
            return Ok((user_id_32 as u64, main_dc_id, keys, destroy_count));
        }
    }

    // Format C (direct 64-bit user_id without -1/-1 sentinel):
    //   [user_id: u64 BE][main_dc_id: i32 BE][keys_count: u32 BE]
    //   keys_count * ([dc_id: i32 BE][key: 256B])
    if payload.len() >= 16 {
        let mut r = QtReader::new(payload);
        let user_id = r.read_u64().map_err(|_| ParseError::MalformedAccountKey)?;
        let main_dc_id = r.read_i32().map_err(|_| ParseError::MalformedAccountKey)?;
        let (keys, destroy_count) = parse_dc_key_table(&mut r)?;
        return Ok((user_id, main_dc_id, keys, destroy_count));
    }

    Err(ParseError::MalformedAccountKey)
}

fn parse_dc_key_table_exact(
    r: &mut QtReader<'_>,
) -> Result<(Vec<ParsedDcAuthKey>, u32), ParseError> {
    let (keys, destroy_count) = parse_dc_key_table(r)?;
    if r.is_empty() {
        Ok((keys, destroy_count))
    } else {
        Err(ParseError::MalformedAccountKey)
    }
}

fn parse_dc_key_table(r: &mut QtReader<'_>) -> Result<(Vec<ParsedDcAuthKey>, u32), ParseError> {
    let keys_count = r.read_u32().map_err(|_| ParseError::MalformedAccountKey)?;
    if keys_count as usize > MAX_DC_KEYS {
        return Err(ParseError::MalformedAccountKey);
    }
    let required = (keys_count as usize)
        .checked_mul(4 + LOCAL_KEY_LEN)
        .ok_or(ParseError::MalformedAccountKey)?;
    if r.remaining() < required {
        return Err(ParseError::MalformedAccountKey);
    }

    let mut keys = Vec::with_capacity(keys_count as usize);
    for _ in 0..keys_count {
        let dc_id = r.read_i32().map_err(|_| ParseError::MalformedAccountKey)?;
        let raw_key = r
            .read_exact(LOCAL_KEY_LEN)
            .map_err(|_| ParseError::MalformedAccountKey)?;
        let mut key = Zeroizing::new([0u8; LOCAL_KEY_LEN]);
        key.copy_from_slice(raw_key);
        let key_sha256 = hex::encode(Sha256::digest(&key[..]));
        keys.push(ParsedDcAuthKey {
            dc_id,
            key_sha256,
            auth_key: key,
        });
    }

    let mut keys_to_destroy_count = 0u32;
    if r.remaining() >= 4 {
        let destroy_count = r.read_u32().map_err(|_| ParseError::MalformedAccountKey)?;
        if destroy_count as usize > MAX_DC_KEYS {
            return Err(ParseError::MalformedAccountKey);
        }
        let destroy_bytes = (destroy_count as usize)
            .checked_mul(4 + LOCAL_KEY_LEN)
            .ok_or(ParseError::MalformedAccountKey)?;
        if r.remaining() < destroy_bytes {
            return Err(ParseError::MalformedAccountKey);
        }
        let _ = r
            .read_exact(destroy_bytes)
            .map_err(|_| ParseError::MalformedAccountKey)?;
        keys_to_destroy_count = destroy_count;
    }

    Ok((keys, keys_to_destroy_count))
}

/// Verifies, decrypts, and parses a Telegram Desktop `map0`/`map1`/`maps` file.
pub fn parse_map_file(
    tdf_bytes: &[u8],
    local_key: &[u8; LOCAL_KEY_LEN],
    passcode: Option<&str>,
    account_data_name: &str,
    source_file: &str,
) -> Result<ParsedMapFile, ParseError> {
    let tdf = parse_tdf(tdf_bytes)?;
    let mut outer = QtReader::new(tdf.payload);

    let first = outer
        .read_qbytearray()
        .map_err(|_| ParseError::MalformedMap)?;

    let decrypted = if outer.is_empty() {
        // Direct single QByteArray encrypted with `local_key`.
        decrypt_local(first, local_key).map_err(|_| ParseError::MalformedMap)?
    } else {
        // Standard Telegram Desktop `map`: [legacy_salt][legacy_key_encrypted][map_encrypted].
        let second = outer
            .read_qbytearray()
            .map_err(|_| ParseError::MalformedMap)?;
        let third = outer
            .read_qbytearray()
            .map_err(|_| ParseError::MalformedMap)?;
        if third.is_empty() {
            return Err(ParseError::MalformedMap);
        }
        if !first.is_empty() && !second.is_empty() {
            let pass_bytes = passcode.unwrap_or("").as_bytes();
            let mut decrypted_with_legacy = None;
            for variant in KdfVariant::ALL {
                if let Ok(pass_key) = derive_passcode_key(pass_bytes, first, variant)
                    && let Ok(map_key_vec) = decrypt_local(second, &pass_key)
                    && map_key_vec.len() == LOCAL_KEY_LEN
                {
                    let mut map_key = Zeroizing::new([0u8; LOCAL_KEY_LEN]);
                    map_key.copy_from_slice(&map_key_vec);
                    if let Ok(plain) = decrypt_local(third, &map_key) {
                        decrypted_with_legacy = Some(plain);
                        break;
                    }
                }
            }
            match decrypted_with_legacy {
                Some(plain) => plain,
                None => decrypt_local(third, local_key).map_err(|_| ParseError::MalformedMap)?,
            }
        } else {
            decrypt_local(third, local_key).map_err(|_| ParseError::MalformedMap)?
        }
    };

    let mut out = ParsedMapFile {
        account_data_name: account_data_name.to_owned(),
        source_file: source_file.to_owned(),
        tdf_version: tdf.version,
        ..Default::default()
    };

    let mut stream = QtReader::new(&decrypted);
    let mut tags_parsed = 0usize;
    while !stream.is_empty() && tags_parsed < MAX_MAP_TAGS {
        let tag = stream.read_u32().map_err(|_| ParseError::MalformedMap)?;
        tags_parsed += 1;
        match tag {
            0x01 => {
                // lskDraft: count * (file_key: u64, peer_id: u64)
                let count = read_bounded_count(&mut stream, 16)?;
                out.drafts_count = out.drafts_count.saturating_add(count as u64);
                push_unique_tag(&mut out.key_tags, "lskDraft");
            }
            0x02 => {
                // lskSelfSerialized: QByteArray
                let blob = stream
                    .read_qbytearray()
                    .map_err(|_| ParseError::MalformedMap)?;
                out.has_self_serialized = true;
                out.self_serialized_bytes = Some(blob.len() as u64);
                push_unique_tag(&mut out.key_tags, "lskSelfSerialized");
            }
            0x03 => {
                // lskDraftPosition: count * (file_key: u64, peer_id: u64)
                let count = read_bounded_count(&mut stream, 16)?;
                out.draft_positions_count = out.draft_positions_count.saturating_add(count as u64);
                push_unique_tag(&mut out.key_tags, "lskDraftPosition");
            }
            0x04 => {
                // lskLegacyImages: count * (file_key: u64, first: u64, second: u64, size: i32)
                let count = read_bounded_count(&mut stream, 28)?;
                out.legacy_cache_count = out.legacy_cache_count.saturating_add(count as u64);
                push_unique_tag(&mut out.key_tags, "lskLegacyImages");
            }
            0x05 => {
                let _ = stream.read_u64().map_err(|_| ParseError::MalformedMap)?;
                out.locations_key_present = true;
                out.file_keys_count = out.file_keys_count.saturating_add(1);
                push_unique_tag(&mut out.key_tags, "lskLocations");
            }
            0x06..=0x10 | 0x12 | 0x13 | 0x17..=0x19 => {
                let _ = stream.read_u64().map_err(|_| ParseError::MalformedMap)?;
                out.file_keys_count = out.file_keys_count.saturating_add(1);
                push_unique_tag(&mut out.key_tags, map_single_key_tag_name(tag));
            }
            0x11 => {
                // lskStickersKeys: 4 * FileKey (u64)
                let _ = stream
                    .read_exact(32)
                    .map_err(|_| ParseError::MalformedMap)?;
                out.file_keys_count = out.file_keys_count.saturating_add(4);
                push_unique_tag(&mut out.key_tags, "lskStickersKeys");
            }
            0x14 => {
                // lskBackground: day + night FileKey (2 * u64)
                let _ = stream
                    .read_exact(16)
                    .map_err(|_| ParseError::MalformedMap)?;
                out.file_keys_count = out.file_keys_count.saturating_add(2);
                push_unique_tag(&mut out.key_tags, "lskBackground");
            }
            0x15 => {
                // lskMasksKeys: 3 * FileKey (u64)
                let _ = stream
                    .read_exact(24)
                    .map_err(|_| ParseError::MalformedMap)?;
                out.file_keys_count = out.file_keys_count.saturating_add(3);
                push_unique_tag(&mut out.key_tags, "lskMasksKeys");
            }
            0x16 => {
                // lskCustomEmojiKeys: 3 * FileKey (u64)
                let _ = stream
                    .read_exact(24)
                    .map_err(|_| ParseError::MalformedMap)?;
                out.file_keys_count = out.file_keys_count.saturating_add(3);
                push_unique_tag(&mut out.key_tags, "lskCustomEmojiKeys");
            }
            other => {
                out.unknown_tag = Some(format!("0x{other:02x}"));
                break;
            }
        }
    }

    Ok(out)
}

fn read_bounded_count(stream: &mut QtReader<'_>, item_bytes: usize) -> Result<usize, ParseError> {
    let count = stream.read_u32().map_err(|_| ParseError::MalformedMap)? as usize;
    if count > MAX_MAP_LIST_ENTRIES {
        return Err(ParseError::MalformedMap);
    }
    let total = count
        .checked_mul(item_bytes)
        .ok_or(ParseError::MalformedMap)?;
    let _ = stream
        .read_exact(total)
        .map_err(|_| ParseError::MalformedMap)?;
    Ok(count)
}

fn map_single_key_tag_name(tag: u32) -> &'static str {
    match tag {
        0x06 => "lskReportSpamStatusesOld",
        0x07 => "lskTrustedBots",
        0x08 => "lskRecentStickersOld",
        0x09 => "lskBackgroundOldOld",
        0x0A => "lskUserSettings",
        0x0B => "lskRecentHashtagsAndBots",
        0x0C => "lskStickersOld",
        0x0D => "lskSavedPeersOld",
        0x0E => "lskReportSpamStatuses",
        0x0F => "lskSavedGifsOld",
        0x10 => "lskSavedGifs",
        0x12 => "lskFavedStickers",
        0x13 => "lskExportSettings",
        0x17 => "lskSearchSuggestions",
        0x18 => "lskWebviewTokens",
        0x19 => "lskPeerColors",
        _ => "lskUnknown",
    }
}

fn push_unique_tag(tags: &mut Vec<String>, name: &str) {
    if !tags.iter().any(|existing| existing == name) {
        tags.push(name.to_owned());
    }
}

/// Verifies, decrypts, and parses a Telegram Desktop `settings0`/`settings1`/`settingss` file.
///
/// Standard `tdesktop` encrypts `settings` with an empty passcode + the file's own `salt`
/// (`[salt][settings_encrypted]`). Also supports direct `local_key` decryption when `settings`
/// is encrypted with the `key_datas` local key.
pub fn parse_settings_file(
    tdf_bytes: &[u8],
    local_key: Option<&[u8; LOCAL_KEY_LEN]>,
    source_file: &str,
) -> Result<ParsedSettingsFile, ParseError> {
    let tdf = parse_tdf(tdf_bytes)?;
    let mut outer = QtReader::new(tdf.payload);
    let first = outer
        .read_qbytearray()
        .map_err(|_| ParseError::MalformedSettings)?;

    let decrypted = if outer.is_empty() {
        let lk = local_key.ok_or(ParseError::MalformedSettings)?;
        decrypt_local(first, lk).map_err(|_| ParseError::MalformedSettings)?
    } else {
        let second = outer
            .read_qbytearray()
            .map_err(|_| ParseError::MalformedSettings)?;
        if second.is_empty() {
            return Err(ParseError::MalformedSettings);
        }
        let mut plain = None;
        if !first.is_empty() && first.len() <= MAX_SALT_BYTES {
            for variant in KdfVariant::ALL {
                if let Ok(default_key) = derive_passcode_key(b"", first, variant)
                    && let Ok(dec) = decrypt_local(second, &default_key)
                {
                    plain = Some(dec);
                    break;
                }
            }
        }
        if plain.is_none()
            && let Some(lk) = local_key
            && let Ok(dec) = decrypt_local(second, lk)
        {
            plain = Some(dec);
        }
        plain.ok_or(ParseError::MalformedSettings)?
    };

    let mut out = ParsedSettingsFile {
        source_file: source_file.to_owned(),
        tdf_version: tdf.version,
        ..Default::default()
    };

    let mut stream = QtReader::new(&decrypted);
    let mut blocks = 0usize;
    while !stream.is_empty() && blocks < MAX_SETTINGS_BLOCKS {
        let block_id = stream
            .read_u32()
            .map_err(|_| ParseError::MalformedSettings)?;
        blocks += 1;
        match block_id {
            0x01 => {
                let v = stream
                    .read_i32()
                    .map_err(|_| ParseError::MalformedSettings)?;
                out.auto_start = Some(v != 0);
                push_unique_tag(&mut out.parsed_setting_ids, "dbiAutoStart");
            }
            0x02 => {
                let v = stream
                    .read_i32()
                    .map_err(|_| ParseError::MalformedSettings)?;
                out.start_minimized = Some(v != 0);
                push_unique_tag(&mut out.parsed_setting_ids, "dbiStartMinimized");
            }
            0x03 => {
                let _ = stream
                    .read_i32()
                    .map_err(|_| ParseError::MalformedSettings)?;
                push_unique_tag(&mut out.parsed_setting_ids, "dbiSendToMenu");
            }
            0x04 => {
                let _ = stream
                    .read_i32()
                    .map_err(|_| ParseError::MalformedSettings)?;
                push_unique_tag(&mut out.parsed_setting_ids, "dbiWorkMode");
            }
            0x05 => {
                let _ = stream
                    .read_i32()
                    .map_err(|_| ParseError::MalformedSettings)?;
                push_unique_tag(&mut out.parsed_setting_ids, "dbiSeenTrayTooltip");
            }
            0x06 => {
                let v = stream
                    .read_i32()
                    .map_err(|_| ParseError::MalformedSettings)?;
                out.auto_update = Some(v != 0);
                push_unique_tag(&mut out.parsed_setting_ids, "dbiAutoUpdate");
            }
            0x07 => {
                let _ = stream
                    .read_i32()
                    .map_err(|_| ParseError::MalformedSettings)?;
                push_unique_tag(&mut out.parsed_setting_ids, "dbiLastUpdateCheck");
            }
            0x08 => {
                let _ = stream
                    .read_exact(24)
                    .map_err(|_| ParseError::MalformedSettings)?;
                push_unique_tag(&mut out.parsed_setting_ids, "dbiWindowPosition");
            }
            0x09 | 0x34 => {
                let name = if block_id == 0x09 {
                    "dbiConnectionTypeOld"
                } else {
                    "dbiConnectionType"
                };
                let conn_type = stream
                    .read_i32()
                    .map_err(|_| ParseError::MalformedSettings)?;
                if conn_type == 2 || conn_type == 3 {
                    let host = sanitize_text(
                        stream
                            .read_qstring(MAX_QSTRING_BYTES)
                            .map_err(|_| ParseError::MalformedSettings)?,
                    );
                    let port = stream
                        .read_i32()
                        .map_err(|_| ParseError::MalformedSettings)?;
                    let user = Zeroizing::new(
                        stream
                            .read_qstring(MAX_QSTRING_BYTES)
                            .map_err(|_| ParseError::MalformedSettings)?,
                    );
                    let pass = Zeroizing::new(
                        stream
                            .read_qstring(MAX_QSTRING_BYTES)
                            .map_err(|_| ParseError::MalformedSettings)?,
                    );
                    let has_credentials = !user.is_empty() || !pass.is_empty();
                    out.proxy = Some(ParsedProxySettings {
                        connection_type: conn_type,
                        host: (!host.is_empty()).then_some(host),
                        port: Some(port),
                        has_credentials,
                    });
                } else {
                    out.proxy = Some(ParsedProxySettings {
                        connection_type: conn_type,
                        host: None,
                        port: None,
                        has_credentials: false,
                    });
                }
                push_unique_tag(&mut out.parsed_setting_ids, name);
            }
            0x0E => {
                let path = sanitize_text(
                    stream
                        .read_qstring(MAX_QSTRING_BYTES)
                        .map_err(|_| ParseError::MalformedSettings)?,
                );
                if !path.is_empty() {
                    out.download_path = Some(path);
                }
                push_unique_tag(&mut out.parsed_setting_ids, "dbiDownloadPathOld");
            }
            0x12 => {
                let phone = sanitize_text(
                    stream
                        .read_qstring(MAX_QSTRING_BYTES)
                        .map_err(|_| ParseError::MalformedSettings)?,
                );
                if !phone.is_empty() {
                    out.logged_phone_number = Some(phone);
                }
                push_unique_tag(&mut out.parsed_setting_ids, "dbiLoggedPhoneNumber");
            }
            0x1A => {
                let _ = stream
                    .read_exact(12)
                    .map_err(|_| ParseError::MalformedSettings)?;
                push_unique_tag(&mut out.parsed_setting_ids, "dbiAutoDownload");
            }
            0x1B => {
                let _ = stream
                    .read_exact(8)
                    .map_err(|_| ParseError::MalformedSettings)?;
                push_unique_tag(&mut out.parsed_setting_ids, "dbiDialogsMode");
            }
            0x2A => {
                let secs = stream
                    .read_i32()
                    .map_err(|_| ParseError::MalformedSettings)?;
                out.auto_lock_seconds = Some(secs);
                push_unique_tag(&mut out.parsed_setting_ids, "dbiAutoLock");
            }
            0x2B => {
                let _ = stream
                    .read_qbytearray()
                    .map_err(|_| ParseError::MalformedSettings)?;
                push_unique_tag(&mut out.parsed_setting_ids, "dbiCallSettings");
            }
            0x2C => {
                let lang_id = stream
                    .read_i32()
                    .map_err(|_| ParseError::MalformedSettings)?;
                out.lang_id = Some(lang_id);
                push_unique_tag(&mut out.parsed_setting_ids, "dbiLang");
            }
            0x2D => {
                let lang_file = sanitize_text(
                    stream
                        .read_qstring(MAX_QSTRING_BYTES)
                        .map_err(|_| ParseError::MalformedSettings)?,
                );
                if !lang_file.is_empty() {
                    out.lang_file = Some(lang_file);
                }
                push_unique_tag(&mut out.parsed_setting_ids, "dbiLangFile");
            }
            0x2E => {
                let code = sanitize_text(
                    stream
                        .read_qstring(MAX_QSTRING_BYTES)
                        .map_err(|_| ParseError::MalformedSettings)?,
                );
                if !code.is_empty() {
                    out.system_lang_code = Some(code);
                }
                push_unique_tag(&mut out.parsed_setting_ids, "dbiMtpSystemLangCode");
            }
            0x2F => {
                let path = sanitize_text(
                    stream
                        .read_qstring(MAX_QSTRING_BYTES)
                        .map_err(|_| ParseError::MalformedSettings)?,
                );
                let _bookmark = stream
                    .read_qbytearray()
                    .map_err(|_| ParseError::MalformedSettings)?;
                if !path.is_empty() {
                    out.download_path = Some(path);
                }
                push_unique_tag(&mut out.parsed_setting_ids, "dbiDownloadPath");
            }
            0x32 => {
                let _ = stream
                    .read_qbytearray()
                    .map_err(|_| ParseError::MalformedSettings)?;
                push_unique_tag(&mut out.parsed_setting_ids, "dbiFallbackProductionConfig");
            }
            0x35 => {
                let blob = stream
                    .read_qbytearray()
                    .map_err(|_| ParseError::MalformedSettings)?;
                out.has_application_settings = true;
                out.application_settings_bytes = Some(blob.len() as u64);
                push_unique_tag(&mut out.parsed_setting_ids, "dbiApplicationSettings");
            }
            0x44 => {
                let _ = stream
                    .read_qbytearray()
                    .map_err(|_| ParseError::MalformedSettings)?;
                out.has_proxy_settings_blob = true;
                push_unique_tag(&mut out.parsed_setting_ids, "dbiProxySettings");
            }
            0x0A..=0x0D
            | 0x0F
            | 0x10
            | 0x14..=0x19
            | 0x1C..=0x25
            | 0x27..=0x29
            | 0x30
            | 0x31
            | 0x36..=0x38 => {
                let _ = stream
                    .read_i32()
                    .map_err(|_| ParseError::MalformedSettings)?;
                push_unique_tag(&mut out.parsed_setting_ids, settings_i32_tag_name(block_id));
            }
            unknown => {
                out.unknown_setting_ids.push(format!("0x{unknown:02x}"));
                break;
            }
        }
    }

    Ok(out)
}

fn settings_i32_tag_name(block_id: u32) -> &'static str {
    match block_id {
        0x0A => "dbiDefaultAttach",
        0x0B => "dbiCatsAndDogs",
        0x0C => "dbiReplaceEmoji",
        0x0D => "dbiAskDownloadPath",
        0x0F => "dbiScaleOld",
        0x10 => "dbiEmojiTabOld",
        0x14 => "dbiNotifyView",
        0x15 => "dbiSendKey",
        0x16 => "dbiNightMode",
        0x17 => "dbiGreenColor",
        0x18 => "dbiForceSnow",
        0x19 => "dbiSoundNotify",
        0x1C => "dbiModerateMode",
        0x1D => "dbiIncludeMuted",
        0x1E => "dbiShowingSavedGifsOld",
        0x1F => "dbiDesktopNotify",
        0x20 => "dbiWindowsNotifications",
        0x21 => "dbiNativeNotifications",
        0x22 => "dbiNotificationsCount",
        0x23 => "dbiNotificationsCorner",
        0x24 => "dbiDialogsWidthRatioOld",
        0x25 => "dbiUseExternalVideoPlayer",
        0x27 => "dbiMtpUseIPv6",
        0x28 => "dbiTryIPv6",
        0x29 => "dbiShareGameScore",
        0x30 => "dbiScale",
        0x31 => "dbiPowerSaving",
        0x36 => "dbiScalePercent",
        0x37 => "dbiTileBackground",
        0x38 => "dbiAdaptiveForWide",
        _ => "dbiSetting",
    }
}

fn sanitize_text(s: String) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(4096)
        .collect::<String>()
        .trim()
        .to_owned()
}
