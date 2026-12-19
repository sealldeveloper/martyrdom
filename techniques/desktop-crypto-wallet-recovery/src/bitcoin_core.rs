//! Bitcoin Core / Litecoin `wallet.dat` parser and authenticated master-key recovery.
//!
//! Supports:
//! - SQLite 3 descriptor wallets (`main` table `key`/`value` BLOBs) opened safely in a private
//!   `TempDir` with `-wal`/`-shm` support and `PRAGMA query_only = ON`.
//! - Legacy Berkeley DB (BDB) B-tree `wallet.dat` files via bounded pure-Rust B-tree leaf page
//!   (`P_LBTREE`) and overflow page (`P_OVERFLOW`) parsing.
//! - Bitcoin Core `mkey` (`EVP_BytesToKey` SHA-512 + AES-256-CBC PKCS#7) master key unlock and
//!   `ckey` decryption verification.

use std::{
    collections::HashSet,
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use zeroize::Zeroizing;

use crate::{
    crypto::{
        CryptoError, MAX_BITCOIN_ITERATIONS, aes_256_cbc_decrypt_pkcs7, evp_bytes_to_key_sha512,
        sha256d,
    },
    model::{WalletRecoveryOutcome, Warning, push_unique_bounded},
};

pub const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const BDB_BTREE_MAGIC_LE: [u8; 4] = [0x62, 0x31, 0x05, 0x00];
const BDB_BTREE_MAGIC_BE: [u8; 4] = [0x00, 0x05, 0x31, 0x62];
const BDB_PAGE_TYPE_BTREEMETA: u8 = 9;
const BDB_PAGE_TYPE_LBTREE: u8 = 5;
const BDB_PAGE_TYPE_OVERFLOW: u8 = 7;
const BDB_ITEM_KEYDATA: u8 = 1;
const BDB_ITEM_OVERFLOW: u8 = 3;
const BDB_ITEM_DELETE_FLAG: u8 = 0x80;
const BDB_PAGE_HEADER_LEN: usize = 26;
const MAX_OVERFLOW_BYTES: usize = 1024 * 1024;
const MAX_OVERFLOW_HOPS: usize = 512;
const MAX_ADDRESSES: usize = 2_048;
const MAX_XPUBS: usize = 128;
const MAX_STORED_CKEYS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitcoinParseError {
    NotBitcoinWallet,
    Malformed(&'static str),
    InputLimit,
    Cancelled,
    Io,
}

/// Detect SQLite 3 header magic.
pub fn is_sqlite_header(bytes: &[u8]) -> bool {
    bytes.len() >= 16 && &bytes[0..16] == SQLITE_MAGIC
}

/// Detect Berkeley DB B-tree page 0 header magic.
pub fn is_bdb_btree_bytes(bytes: &[u8]) -> bool {
    if bytes.len() < 512 {
        return false;
    }
    let magic = &bytes[12..16];
    let little_endian = if magic == BDB_BTREE_MAGIC_LE {
        true
    } else if magic == BDB_BTREE_MAGIC_BE {
        false
    } else {
        return false;
    };
    let pagesize = if little_endian {
        u32::from_le_bytes(bytes[20..24].try_into().unwrap())
    } else {
        u32::from_be_bytes(bytes[20..24].try_into().unwrap())
    };
    pagesize >= 512
        && pagesize <= 65536
        && pagesize.is_power_of_two()
        && bytes[25] == BDB_PAGE_TYPE_BTREEMETA
}

// ---------------------------------------------------------------------------
// Bitcoin Core CompactSize & Record Parsing
// ---------------------------------------------------------------------------

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_u16_le(&mut self) -> Option<u16> {
        let s = self.buf.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32_le(&mut self) -> Option<u32> {
        let s = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64_le(&mut self) -> Option<u64> {
        let s = self.buf.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_compact_size(&mut self) -> Option<usize> {
        let first = self.read_u8()?;
        let val: u64 = match first {
            0x00..=0xfc => u64::from(first),
            0xfd => u64::from(self.read_u16_le()?),
            0xfe => u64::from(self.read_u32_le()?),
            0xff => self.read_u64_le()?,
        };
        usize::try_from(val).ok()
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn read_compact_bytes(&mut self, max_len: usize) -> Option<&'a [u8]> {
        let len = self.read_compact_size()?;
        if len > max_len {
            return None;
        }
        self.read_bytes(len)
    }
}

struct MasterKeyRecord {
    id: u32,
    encrypted_key: Vec<u8>,
    salt: Vec<u8>,
    derivation_method: u32,
    iterations: u32,
}

struct CryptedKeyRecord {
    pubkey: Vec<u8>,
    encrypted_secret: Vec<u8>,
}

#[derive(Default)]
struct WalletRecordAccumulator {
    mkeys: Vec<MasterKeyRecord>,
    ckeys: Vec<CryptedKeyRecord>,
    ckey_count: u64,
    extra_encrypted_keys: u64,
    unencrypted_keys: u64,
    addresses: Vec<String>,
    xpubs: Vec<String>,
    minversion: Option<u32>,
    wallet_version: Option<u32>,
    records_seen: u64,
    wallet_markers_seen: u64,
}

impl WalletRecordAccumulator {
    fn ingest(&mut self, key: &[u8], value: &[u8]) {
        self.records_seen += 1;
        let mut kc = Cursor::new(key);
        let Some(rec_type) = kc.read_compact_bytes(64) else {
            return;
        };

        match rec_type {
            b"mkey" => {
                self.wallet_markers_seen += 1;
                let id = kc.read_u32_le().unwrap_or(1);
                if let Some(mkey) = parse_mkey_value(id, value) {
                    self.mkeys.push(mkey);
                }
            }
            b"ckey" => {
                self.wallet_markers_seen += 1;
                self.ckey_count += 1;
                if self.ckeys.len() < MAX_STORED_CKEYS {
                    if let Some(pubkey) = kc.read_compact_bytes(65) {
                        if pubkey.len() == 33 || pubkey.len() == 65 {
                            if let Some(enc_secret) = parse_ckey_value(value) {
                                self.ckeys.push(CryptedKeyRecord {
                                    pubkey: pubkey.to_vec(),
                                    encrypted_secret: enc_secret,
                                });
                            }
                        }
                    }
                }
            }
            b"walletdescriptorckey" | b"chdseed" => {
                self.wallet_markers_seen += 1;
                self.extra_encrypted_keys += 1;
            }
            b"key" | b"wkey" | b"walletdescriptorkey" | b"hdseed" => {
                self.wallet_markers_seen += 1;
                self.unencrypted_keys += 1;
            }
            b"name" | b"purpose" => {
                self.wallet_markers_seen += 1;
                if let Some(addr_bytes) = kc.read_compact_bytes(128) {
                    if let Ok(addr) = std::str::from_utf8(addr_bytes) {
                        let trimmed = addr.trim();
                        if !trimmed.is_empty() && !trimmed.chars().any(char::is_control) {
                            push_unique_bounded(
                                &mut self.addresses,
                                trimmed.to_owned(),
                                MAX_ADDRESSES,
                            );
                        }
                    }
                }
            }
            b"minversion" => {
                self.wallet_markers_seen += 1;
                if value.len() >= 4 {
                    self.minversion = Some(u32::from_le_bytes([
                        value[0], value[1], value[2], value[3],
                    ]));
                }
            }
            b"version" => {
                self.wallet_markers_seen += 1;
                if value.len() >= 4 {
                    self.wallet_version = Some(u32::from_le_bytes([
                        value[0], value[1], value[2], value[3],
                    ]));
                }
            }
            b"walletdescriptor" => {
                self.wallet_markers_seen += 1;
                extract_xpubs_from_bytes(value, &mut self.xpubs);
            }
            b"defaultkey" | b"bestblock" | b"bestblock_nomerkle" | b"flags" | b"hdchain"
            | b"orderposnext" | b"pool" | b"keymeta" | b"tx" => {
                self.wallet_markers_seen += 1;
            }
            _ => {}
        }
    }

    fn finalize(
        mut self,
        storage_format: &'static str,
        password: Option<&str>,
        cancelled: &AtomicBool,
    ) -> Result<WalletRecoveryOutcome, BitcoinParseError> {
        if self.wallet_markers_seen == 0 && self.mkeys.is_empty() {
            return Err(BitcoinParseError::NotBitcoinWallet);
        }

        self.mkeys.sort_by_key(|m| m.id);

        let mut extra_metadata = Map::new();
        extra_metadata.insert("storage_format".into(), json!(storage_format));
        extra_metadata.insert("ckey_count".into(), json!(self.ckey_count));
        extra_metadata.insert("unencrypted_key_count".into(), json!(self.unencrypted_keys));
        if let Some(mv) = self.minversion {
            extra_metadata.insert("minversion".into(), json!(mv));
        }
        if let Some(wv) = self.wallet_version {
            extra_metadata.insert("wallet_version".into(), json!(wv));
        }

        let encrypted_key_count = self.ckey_count + self.extra_encrypted_keys;

        if self.mkeys.is_empty() {
            extra_metadata.insert("master_key_verified".into(), json!(false));
            return Ok(WalletRecoveryOutcome {
                wallet_app: "Bitcoin Core",
                decryption_status: "plaintext",
                operation: "offline Bitcoin Core wallet metadata extraction (unencrypted wallet)",
                wallet_id: None,
                addresses: self.addresses,
                xpubs: self.xpubs,
                seed_phrase: None,
                private_key: None,
                master_key_hex: None,
                entropy_hex: None,
                encrypted_key_count,
                kdf_summary: None,
                extra_metadata,
                warnings: Vec::new(),
                records_seen: self.records_seen,
            });
        }

        let primary_mkey = &self.mkeys[0];
        let kdf_summary = format!(
            "EVP_BytesToKey-SHA512(method={},iterations={},salt_bytes={})+AES-256-CBC",
            primary_mkey.derivation_method,
            primary_mkey.iterations,
            primary_mkey.salt.len()
        );
        let mut warnings = Vec::new();

        if primary_mkey.derivation_method != 0
            || primary_mkey.iterations == 0
            || primary_mkey.iterations > MAX_BITCOIN_ITERATIONS
        {
            extra_metadata.insert("master_key_verified".into(), json!(false));
            warnings.push(Warning {
                code: "KDF_PARAMS_OUT_OF_BOUNDS".into(),
                message: "Bitcoin Core mkey derivation method or iteration count is unsupported or out of bounds".into(),
            });
            return Ok(WalletRecoveryOutcome {
                wallet_app: "Bitcoin Core",
                decryption_status: "locked",
                operation: "offline Bitcoin Core wallet inspection (mkey parameters rejected)",
                wallet_id: Some(format!("mkey-{}", primary_mkey.id)),
                addresses: self.addresses,
                xpubs: self.xpubs,
                seed_phrase: None,
                private_key: None,
                master_key_hex: None,
                entropy_hex: None,
                encrypted_key_count: encrypted_key_count.max(1),
                kdf_summary: Some(kdf_summary),
                extra_metadata,
                warnings,
                records_seen: self.records_seen,
            });
        }

        let Some(pass) = password else {
            extra_metadata.insert("master_key_verified".into(), json!(false));
            return Ok(WalletRecoveryOutcome {
                wallet_app: "Bitcoin Core",
                decryption_status: "locked",
                operation: "offline Bitcoin Core wallet metadata extraction (password required)",
                wallet_id: Some(format!("mkey-{}", primary_mkey.id)),
                addresses: self.addresses,
                xpubs: self.xpubs,
                seed_phrase: None,
                private_key: None,
                master_key_hex: None,
                entropy_hex: None,
                encrypted_key_count: encrypted_key_count.max(1),
                kdf_summary: Some(kdf_summary),
                extra_metadata,
                warnings,
                records_seen: self.records_seen,
            });
        };

        let mut unlocked_master_key: Option<(u32, Zeroizing<[u8; 32]>)> = None;
        for mkey in &self.mkeys {
            if mkey.derivation_method != 0
                || mkey.iterations == 0
                || mkey.iterations > MAX_BITCOIN_ITERATIONS
            {
                continue;
            }
            let (aes_key, iv) = match evp_bytes_to_key_sha512(
                pass.as_bytes(),
                &mkey.salt,
                mkey.iterations,
                Some(cancelled),
            ) {
                Ok(pair) => pair,
                Err(CryptoError::Cancelled) => return Err(BitcoinParseError::Cancelled),
                Err(_) => continue,
            };

            if let Ok(decrypted) = aes_256_cbc_decrypt_pkcs7(&aes_key, &iv, &mkey.encrypted_key) {
                if decrypted.len() == 32 {
                    let mut mk = Zeroizing::new([0u8; 32]);
                    mk.copy_from_slice(&decrypted);
                    unlocked_master_key = Some((mkey.id, mk));
                    break;
                }
            }
        }

        let Some((unlocked_id, master_key)) = unlocked_master_key else {
            extra_metadata.insert("master_key_verified".into(), json!(false));
            warnings.push(Warning {
                code: "MASTER_KEY_DECRYPTION_FAILED".into(),
                message: "Bitcoin Core mkey AES-256-CBC decryption failed (wrong password)".into(),
            });
            return Ok(WalletRecoveryOutcome {
                wallet_app: "Bitcoin Core",
                decryption_status: "wrong_password",
                operation: "offline Bitcoin Core wallet inspection (master key decryption failed)",
                wallet_id: Some(format!("mkey-{}", primary_mkey.id)),
                addresses: self.addresses,
                xpubs: self.xpubs,
                seed_phrase: None,
                private_key: None,
                master_key_hex: None,
                entropy_hex: None,
                encrypted_key_count: encrypted_key_count.max(1),
                kdf_summary: Some(kdf_summary),
                extra_metadata,
                warnings,
                records_seen: self.records_seen,
            });
        };

        // Optionally verify ckey records using the unlocked master key
        let mut decrypted_ckey_count = 0u64;
        for ck in &self.ckeys {
            let hash = sha256d(&ck.pubkey);
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&hash[0..16]);
            if let Ok(pt) = aes_256_cbc_decrypt_pkcs7(&master_key, &iv, &ck.encrypted_secret) {
                if pt.len() == 32 && pt.iter().any(|&b| b != 0) {
                    decrypted_ckey_count += 1;
                }
            }
        }

        extra_metadata.insert("master_key_verified".into(), json!(true));
        if self.ckey_count > 0 {
            extra_metadata.insert("decrypted_ckey_count".into(), json!(decrypted_ckey_count));
        }

        let master_key_hex = Zeroizing::new(hex::encode(&*master_key));

        Ok(WalletRecoveryOutcome {
            wallet_app: "Bitcoin Core",
            decryption_status: "decrypted",
            operation: "authenticated offline Bitcoin Core master key recovery",
            wallet_id: Some(format!("mkey-{unlocked_id}")),
            addresses: self.addresses,
            xpubs: self.xpubs,
            seed_phrase: None,
            private_key: None,
            master_key_hex: Some(master_key_hex),
            entropy_hex: None,
            encrypted_key_count: encrypted_key_count.max(1),
            kdf_summary: Some(kdf_summary),
            extra_metadata,
            warnings,
            records_seen: self.records_seen,
        })
    }
}

fn parse_mkey_value(id: u32, value: &[u8]) -> Option<MasterKeyRecord> {
    let mut c = Cursor::new(value);
    let encrypted_key = c.read_compact_bytes(256)?;
    if encrypted_key.is_empty() || encrypted_key.len() % 16 != 0 {
        return None;
    }
    let salt = c.read_compact_bytes(64)?;
    if salt.is_empty() {
        return None;
    }
    let derivation_method = c.read_u32_le()?;
    let iterations = c.read_u32_le()?;
    // Optional vchOtherDerivationParameters follows
    if c.remaining() > 0 {
        let _ = c.read_compact_bytes(1024);
    }
    Some(MasterKeyRecord {
        id,
        encrypted_key: encrypted_key.to_vec(),
        salt: salt.to_vec(),
        derivation_method,
        iterations,
    })
}

fn parse_ckey_value(value: &[u8]) -> Option<Vec<u8>> {
    let mut c = Cursor::new(value);
    if let Some(prefixed) = c.read_compact_bytes(256) {
        if !prefixed.is_empty() && prefixed.len() % 16 == 0 {
            return Some(prefixed.to_vec());
        }
    }
    if !value.is_empty() && value.len() <= 256 && value.len() % 16 == 0 {
        return Some(value.to_vec());
    }
    None
}

fn extract_xpubs_from_bytes(value: &[u8], xpubs: &mut Vec<String>) {
    const PREFIXES: &[&str] = &["xpub", "tpub", "ypub", "zpub", "Ypub", "Zpub", "Ltub", "Mtub"];
    let mut i = 0;
    while i + 4 < value.len() {
        let matched = PREFIXES
            .iter()
            .any(|p| value[i..].starts_with(p.as_bytes()));
        if matched {
            let start = i;
            let mut end = i + 4;
            while end < value.len() && end - start < 128 && value[end].is_ascii_alphanumeric() {
                end += 1;
            }
            if end - start >= 100 {
                if let Ok(token) = std::str::from_utf8(&value[start..end]) {
                    push_unique_bounded(xpubs, token.to_owned(), MAX_XPUBS);
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// SQLite Descriptor Wallet Reader (Safe Private TempDir + WAL/SHM Support)
// ---------------------------------------------------------------------------

fn copy_regular_bounded(
    src: &Path,
    dst: &Path,
    limit: u64,
    cancelled: &AtomicBool,
    mut hasher: Option<&mut Sha256>,
) -> Result<(u64, [u8; 32]), BitcoinParseError> {
    let meta = fs::symlink_metadata(src).map_err(|_| BitcoinParseError::Io)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > limit {
        return Err(BitcoinParseError::InputLimit);
    }
    let mut reader = File::open(src).map_err(|_| BitcoinParseError::Io)?;
    let mut writer = File::create(dst).map_err(|_| BitcoinParseError::Io)?;
    let mut buf = [0u8; 64 * 1024];
    let mut header = [0u8; 32];
    let mut header_filled = 0usize;
    let mut total = 0u64;

    loop {
        if cancelled.load(Ordering::Relaxed) {
            return Err(BitcoinParseError::Cancelled);
        }
        let n = reader.read(&mut buf).map_err(|_| BitcoinParseError::Io)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(BitcoinParseError::InputLimit)?;
        if total > limit {
            return Err(BitcoinParseError::InputLimit);
        }
        if header_filled < header.len() {
            let take = (header.len() - header_filled).min(n);
            header[header_filled..header_filled + take].copy_from_slice(&buf[..take]);
            header_filled += take;
        }
        if let Some(h) = hasher.as_deref_mut() {
            h.update(&buf[..n]);
        }
        writer
            .write_all(&buf[..n])
            .map_err(|_| BitcoinParseError::Io)?;
    }
    writer.flush().map_err(|_| BitcoinParseError::Io)?;
    Ok((total, header))
}

fn sqlite_uri(path: &Path, immutable: bool) -> Option<String> {
    let raw = path.to_str()?;
    let mut uri = String::from("file:");
    for b in raw.bytes() {
        match b {
            b'?' => uri.push_str("%3F"),
            b'#' => uri.push_str("%23"),
            b'%' => uri.push_str("%25"),
            _ => uri.push(b as char),
        }
    }
    if immutable {
        uri.push_str("?mode=ro&immutable=1");
    } else {
        uri.push_str("?mode=ro");
    }
    Some(uri)
}

fn open_temp_sqlite_wallet(
    primary: &Path,
    wal_companion: Option<&Path>,
    shm_companion: Option<&Path>,
    max_input_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<(TempDir, Connection, String, u64), BitcoinParseError> {
    let temp = tempfile::Builder::new()
        .prefix("martyrdom-btc-wallet-")
        .tempdir()
        .map_err(|_| BitcoinParseError::Io)?;
    let db_target = temp.path().join("wallet.dat");

    let mut hasher = Sha256::new();
    let (bytes_read, header) = copy_regular_bounded(
        primary,
        &db_target,
        max_input_bytes,
        cancelled,
        Some(&mut hasher),
    )?;
    if !is_sqlite_header(&header) {
        return Err(BitcoinParseError::NotBitcoinWallet);
    }
    let sha256 = format!("{:x}", hasher.finalize());

    let has_wal = if let Some(wal) = wal_companion {
        let wal_target = temp.path().join("wallet.dat-wal");
        copy_regular_bounded(wal, &wal_target, max_input_bytes, cancelled, None)?;
        true
    } else {
        false
    };
    if let Some(shm) = shm_companion {
        let shm_target = temp.path().join("wallet.dat-shm");
        copy_regular_bounded(shm, &shm_target, max_input_bytes, cancelled, None)?;
    }

    let wal_mode = has_wal || header[18] == 2 || header[19] == 2;
    let conn = if wal_mode {
        // Private temp copy opened RW so SQLite can replay WAL frames locally without
        // modifying staged evidence, then immediately locked down with query_only = ON.
        Connection::open_with_flags(
            &db_target,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| BitcoinParseError::Malformed("failed to open SQLite wallet database"))?
    } else if let Some(uri) = sqlite_uri(&db_target, true) {
        Connection::open_with_flags(
            &uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(|_| BitcoinParseError::Malformed("failed to open SQLite wallet database"))?
    } else {
        Connection::open_with_flags(
            &db_target,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| BitcoinParseError::Malformed("failed to open SQLite wallet database"))?
    };

    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|_| BitcoinParseError::Malformed("failed to configure SQLite timeout"))?;
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;")
        .map_err(|_| BitcoinParseError::Malformed("failed to lock down SQLite connection"))?;

    Ok((temp, conn, sha256, bytes_read))
}

/// Parse and optionally unlock a SQLite descriptor `wallet.dat` safely via a private TempDir.
pub fn recover_bitcoin_sqlite(
    primary: &Path,
    wal_companion: Option<&Path>,
    shm_companion: Option<&Path>,
    max_input_bytes: u64,
    max_records: u64,
    password: Option<&str>,
    cancelled: &AtomicBool,
) -> Result<(WalletRecoveryOutcome, String, u64), BitcoinParseError> {
    let (_temp, conn, sha256, bytes_read) = open_temp_sqlite_wallet(
        primary,
        wal_companion,
        shm_companion,
        max_input_bytes,
        cancelled,
    )?;

    let has_main: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'main')",
            [],
            |row| row.get(0),
        )
        .map_err(|_| BitcoinParseError::Malformed("failed querying sqlite_master"))?;
    if !has_main {
        return Err(BitcoinParseError::NotBitcoinWallet);
    }

    let mut stmt = conn
        .prepare("SELECT key, value FROM main")
        .map_err(|_| BitcoinParseError::Malformed("wallet main table missing key/value columns"))?;
    let mut rows = stmt
        .query([])
        .map_err(|_| BitcoinParseError::Malformed("failed reading wallet main table"))?;

    let mut acc = WalletRecordAccumulator::default();
    let mut row_count = 0u64;
    while let Some(row) = rows
        .next()
        .map_err(|_| BitcoinParseError::Malformed("failed iterating wallet main table"))?
    {
        if row_count & 0xff == 0 && cancelled.load(Ordering::Relaxed) {
            return Err(BitcoinParseError::Cancelled);
        }
        row_count += 1;
        if row_count > max_records {
            break;
        }
        let key: Vec<u8> = match row.get(0) {
            Ok(k) => k,
            Err(_) => continue,
        };
        let value: Vec<u8> = match row.get(1) {
            Ok(v) => v,
            Err(_) => continue,
        };
        acc.ingest(&key, &value);
    }

    let outcome = acc.finalize("sqlite", password, cancelled)?;
    Ok((outcome, sha256, bytes_read))
}

// ---------------------------------------------------------------------------
// Berkeley DB (BDB) B-Tree Leaf Page Parser
// ---------------------------------------------------------------------------

#[inline]
fn read_u16_end(buf: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = buf.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        u16::from_be_bytes([s[0], s[1]])
    })
}

#[inline]
fn read_u32_end(buf: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = buf.get(off..off + 4)?;
    Some(if le {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    })
}

fn read_bdb_item(
    file_bytes: &[u8],
    page: &[u8],
    item_offset: usize,
    pagesize: usize,
    le: bool,
) -> Option<Vec<u8>> {
    if item_offset + 3 > page.len() {
        return None;
    }
    let item_type = page[item_offset + 2];
    if (item_type & BDB_ITEM_DELETE_FLAG) != 0 {
        return None;
    }
    match item_type & 0x7f {
        BDB_ITEM_KEYDATA => {
            let len = read_u16_end(page, item_offset, le)? as usize;
            let start = item_offset + 3;
            let end = start.checked_add(len)?;
            Some(page.get(start..end)?.to_vec())
        }
        BDB_ITEM_OVERFLOW => {
            if item_offset + 12 > page.len() {
                return None;
            }
            let mut pgno = read_u32_end(page, item_offset + 4, le)? as usize;
            let total_len = read_u32_end(page, item_offset + 8, le)? as usize;
            if total_len == 0 || total_len > MAX_OVERFLOW_BYTES {
                return None;
            }
            let num_pages = file_bytes.len() / pagesize;
            let mut out = Vec::with_capacity(total_len.min(64 * 1024));
            let mut visited = HashSet::new();
            let mut hops = 0usize;

            while pgno != 0 && out.len() < total_len {
                hops += 1;
                if hops > MAX_OVERFLOW_HOPS || pgno >= num_pages || !visited.insert(pgno) {
                    return None;
                }
                let pstart = pgno.checked_mul(pagesize)?;
                let opage = file_bytes.get(pstart..pstart + pagesize)?;
                if opage[25] != BDB_PAGE_TYPE_OVERFLOW {
                    return None;
                }
                let next_pgno = read_u32_end(opage, 16, le)? as usize;
                let max_chunk = pagesize.saturating_sub(BDB_PAGE_HEADER_LEN);
                let chunk_len = if next_pgno == 0 {
                    let hf = read_u16_end(opage, 22, le)? as usize;
                    hf.min(max_chunk).min(total_len - out.len())
                } else {
                    max_chunk.min(total_len - out.len())
                };
                out.extend_from_slice(&opage[BDB_PAGE_HEADER_LEN..BDB_PAGE_HEADER_LEN + chunk_len]);
                pgno = next_pgno;
            }
            if out.len() == total_len {
                Some(out)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Parse and optionally unlock a Berkeley DB `wallet.dat` from in-memory bytes.
pub fn recover_bitcoin_bdb(
    bytes: &[u8],
    max_records: u64,
    password: Option<&str>,
    cancelled: &AtomicBool,
) -> Result<WalletRecoveryOutcome, BitcoinParseError> {
    if !is_bdb_btree_bytes(bytes) {
        return Err(BitcoinParseError::NotBitcoinWallet);
    }
    let le = bytes[12..16] == BDB_BTREE_MAGIC_LE;
    let pagesize = read_u32_end(bytes, 20, le)
        .ok_or(BitcoinParseError::Malformed("missing BDB pagesize"))? as usize;
    let num_pages = bytes.len() / pagesize;

    let mut acc = WalletRecordAccumulator::default();
    let mut pairs_seen = 0u64;

    for pgno in 1..num_pages {
        if pgno & 0x3f == 0 && cancelled.load(Ordering::Relaxed) {
            return Err(BitcoinParseError::Cancelled);
        }
        let page = &bytes[pgno * pagesize..(pgno + 1) * pagesize];
        if page[25] != BDB_PAGE_TYPE_LBTREE {
            continue;
        }
        let entries = read_u16_end(page, 20, le).unwrap_or(0) as usize;
        if entries < 2 || BDB_PAGE_HEADER_LEN + entries * 2 > pagesize {
            continue;
        }
        let pairs = entries / 2;
        for pair_idx in 0..pairs {
            pairs_seen += 1;
            if pairs_seen > max_records {
                break;
            }
            let k_inp_off = BDB_PAGE_HEADER_LEN + (pair_idx * 2) * 2;
            let v_inp_off = BDB_PAGE_HEADER_LEN + (pair_idx * 2 + 1) * 2;
            let Some(k_off) = read_u16_end(page, k_inp_off, le).map(|v| v as usize) else {
                continue;
            };
            let Some(v_off) = read_u16_end(page, v_inp_off, le).map(|v| v as usize) else {
                continue;
            };
            let Some(key_bytes) = read_bdb_item(bytes, page, k_off, pagesize, le) else {
                continue;
            };
            let Some(val_bytes) = read_bdb_item(bytes, page, v_off, pagesize, le) else {
                continue;
            };
            acc.ingest(&key_bytes, &val_bytes);
        }
        if pairs_seen >= max_records {
            break;
        }
    }

    acc.finalize("berkeley_db", password, cancelled)
}
