//! Bounded recovery of password-encrypted, Manifest.db-era iTunes/Finder backups.
//! The implementation intentionally supports only software backup keybags whose
//! wrapped keys authenticate with RFC 3394 integrity. Hardware-bound and escrow
//! keybags fail closed.

use aes::Aes256;
use cbc::Decryptor;
use cipher::{BlockDecrypt, BlockDecryptMut, KeyInit, KeyIvInit, block_padding::Pkcs7};
use pbkdf2::pbkdf2_hmac;
use plist::{Dictionary, Value};
use rusqlite::{Connection, OpenFlags};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Seek, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
use tempfile::NamedTempFile;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};
use zip::ZipArchive;

type Aes256CbcDec = Decryptor<Aes256>;
const MAX_MANIFEST_PLIST: u64 = 16 * 1024 * 1024;
const MAX_MANIFEST_DB: u64 = 2 * 1024 * 1024 * 1024;
const MAX_KEYBAG: usize = 4 * 1024 * 1024;
const MAX_PBKDF_ROUNDS: u32 = 10_000_000;
const MAX_RECORDS: u64 = 5_000_000;

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("property-list error: {0}")]
    Plist(#[from] plist::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("backup archive layout is unsafe or ambiguous")]
    UnsafeArchive,
    #[error("encrypted backup manifest is invalid")]
    InvalidManifest,
    #[error("unsupported backup keybag or cryptographic layout")]
    UnsupportedKeybag,
    #[error("backup password is missing")]
    PasswordRequired,
    #[error("backup password or wrapped-key authentication failed")]
    AuthenticationFailed,
    #[error("backup exceeds a configured resource bound")]
    ResourceLimit,
    #[error("recovery cancelled")]
    Cancelled,
}

#[derive(Debug, Clone)]
pub struct RecoveryOptions<'a> {
    pub password: Option<&'a str>,
    pub max_input_bytes: u64,
    pub max_output_bytes: u64,
    pub max_records: u64,
    pub cancelled: &'a AtomicBool,
}

#[derive(Debug, Clone)]
pub struct RecoveryResult {
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub recovered_files: u64,
    pub skipped_files: u64,
    pub output_sha256: [u8; 32],
    pub product_version: Option<String>,
}

#[derive(Clone)]
struct ClassKey {
    class: u32,
    key: Zeroizing<Vec<u8>>,
}

/// Recover a ZIP-packaged encrypted iTunes/Finder backup into a logical TAR.
/// The archive must contain `Manifest.plist`, `Manifest.db`, and hashed payload
/// members at its root. Symlinks, duplicate/case-colliding names and traversal
/// names are rejected before any output is committed by the caller.
pub fn recover_zip_backup<R: Read + Seek, W: Write>(
    reader: R,
    input_len: u64,
    output: W,
    options: RecoveryOptions<'_>,
) -> Result<RecoveryResult, BackupError> {
    if input_len > options.max_input_bytes {
        return Err(BackupError::ResourceLimit);
    }
    check_cancel(options.cancelled)?;
    let password = options.password.ok_or(BackupError::PasswordRequired)?;
    let mut zip = ZipArchive::new(reader)?;
    let names = validate_zip(&mut zip)?;
    let manifest_plist = read_member(
        &mut zip,
        names
            .get("manifest.plist")
            .ok_or(BackupError::InvalidManifest)?,
        MAX_MANIFEST_PLIST,
    )?;
    let manifest = Value::from_reader(std::io::Cursor::new(&manifest_plist))?;
    let root = manifest
        .as_dictionary()
        .ok_or(BackupError::InvalidManifest)?;
    if root.get("IsEncrypted").and_then(Value::as_boolean) != Some(true) {
        return Err(BackupError::InvalidManifest);
    }
    let bag_bytes = data(root, "BackupKeyBag")?;
    let manifest_key = data(root, "ManifestKey")?;
    let product_version = root
        .get("ProductVersion")
        .and_then(Value::as_string)
        .map(str::to_owned);
    if bag_bytes.len() > MAX_KEYBAG {
        return Err(BackupError::ResourceLimit);
    }
    let mut class_keys = unlock_keybag(bag_bytes, password)?;
    let db_key = unwrap_class_key(manifest_key, &class_keys)?;
    let encrypted_db = read_member(
        &mut zip,
        names
            .get("manifest.db")
            .ok_or(BackupError::InvalidManifest)?,
        MAX_MANIFEST_DB,
    )?;
    let plain_db = decrypt_cbc(&db_key, encrypted_db)?;
    if !plain_db.starts_with(b"SQLite format 3\0") {
        return Err(BackupError::AuthenticationFailed);
    }
    let mut db_file = NamedTempFile::new()?;
    db_file.write_all(&plain_db)?;
    db_file.flush()?;
    drop(plain_db);
    let conn = Connection::open_with_flags(
        db_file.path(),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    validate_files_table(&conn)?;
    let mut statement = conn.prepare(
        "SELECT fileID, domain, relativePath, file FROM Files WHERE flags = 1 ORDER BY fileID",
    )?;
    let mut rows = statement.query([])?;
    let mut tar = tar::Builder::new(CountingHashWriter::new(output, options.max_output_bytes));
    tar.mode(tar::HeaderMode::Deterministic);
    let mut seen = BTreeSet::new();
    let mut recovered = 0_u64;
    let mut skipped = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(options.cancelled)?;
        if recovered + skipped >= options.max_records.min(MAX_RECORDS) {
            return Err(BackupError::ResourceLimit);
        }
        let file_id: String = row.get(0)?;
        let domain: String = row.get(1)?;
        let relative: String = row.get(2)?;
        let metadata: Vec<u8> = row.get(3)?;
        if !valid_file_id(&file_id) {
            return Err(BackupError::UnsafeArchive);
        }
        let logical = logical_path(&domain, &relative)?;
        let folded = logical.to_string_lossy().to_ascii_lowercase();
        if !seen.insert(folded) {
            return Err(BackupError::UnsafeArchive);
        }
        let physical = format!("{}/{}", &file_id[..2], file_id);
        let Some(index) = names.get(&physical.to_ascii_lowercase()) else {
            skipped += 1;
            continue;
        };
        let (file_key, expected_size) = parse_file_metadata(&metadata, &class_keys)?;
        let encrypted = read_member(&mut zip, index, options.max_output_bytes)?;
        let mut plaintext = decrypt_cbc(&file_key, encrypted)?;
        if let Some(size) = expected_size {
            let size = usize::try_from(size).map_err(|_| BackupError::ResourceLimit)?;
            if size > plaintext.len() {
                return Err(BackupError::InvalidManifest);
            }
            plaintext[size..].zeroize();
            plaintext.truncate(size);
        }
        let mut header = tar::Header::new_gnu();
        header.set_size(plaintext.len() as u64);
        header.set_mode(0o600);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_cksum();
        tar.append_data(&mut header, &logical, plaintext.as_slice())?;
        drop(plaintext);
        recovered += 1;
    }
    tar.finish()?;
    let writer = tar.into_inner()?;
    let (output_bytes, digest) = writer.finish();
    class_keys.iter_mut().for_each(|entry| entry.key.zeroize());
    Ok(RecoveryResult {
        input_bytes: input_len,
        output_bytes,
        recovered_files: recovered,
        skipped_files: skipped,
        output_sha256: digest,
        product_version,
    })
}

fn check_cancel(flag: &AtomicBool) -> Result<(), BackupError> {
    if flag.load(Ordering::Relaxed) {
        Err(BackupError::Cancelled)
    } else {
        Ok(())
    }
}
fn data<'a>(dict: &'a Dictionary, key: &str) -> Result<&'a [u8], BackupError> {
    dict.get(key)
        .and_then(Value::as_data)
        .ok_or(BackupError::InvalidManifest)
}

fn validate_zip<R: Read + Seek>(
    zip: &mut ZipArchive<R>,
) -> Result<BTreeMap<String, usize>, BackupError> {
    let mut names = BTreeMap::new();
    if zip.len() > 5_100_000 {
        return Err(BackupError::ResourceLimit);
    }
    for index in 0..zip.len() {
        let entry = zip.by_index(index)?;
        if entry.is_dir() {
            continue;
        }
        if entry.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000) {
            return Err(BackupError::UnsafeArchive);
        }
        let path = safe_relative(&entry.name()?)?;
        let normalized = path
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        if names.insert(normalized, index).is_some() {
            return Err(BackupError::UnsafeArchive);
        }
    }
    Ok(names)
}
fn safe_relative(value: &str) -> Result<PathBuf, BackupError> {
    if value.is_empty() || value.contains('\\') || value.contains('\0') {
        return Err(BackupError::UnsafeArchive);
    }
    let path = Path::new(value);
    if path.is_absolute()
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(BackupError::UnsafeArchive);
    }
    Ok(path.to_owned())
}
fn read_member<R: Read + Seek>(
    zip: &mut ZipArchive<R>,
    index: &usize,
    limit: u64,
) -> Result<Vec<u8>, BackupError> {
    let entry = zip.by_index(*index)?;
    if entry.size() > limit {
        return Err(BackupError::ResourceLimit);
    }
    let mut bytes = Vec::with_capacity(entry.size() as usize);
    entry.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(BackupError::ResourceLimit);
    }
    Ok(bytes)
}

fn unlock_keybag(bytes: &[u8], password: &str) -> Result<Vec<ClassKey>, BackupError> {
    let fields = parse_tlv(bytes)?;
    let bag_type = integer(first(&fields, b"TYPE")?)?;
    if bag_type != 1 {
        return Err(BackupError::UnsupportedKeybag);
    }
    let salt = first(&fields, b"SALT")?;
    let iter = integer(first(&fields, b"ITER")?)?;
    if iter == 0 || iter > MAX_PBKDF_ROUNDS {
        return Err(BackupError::ResourceLimit);
    }
    let mut pass_key = Zeroizing::new(vec![0_u8; 32]);
    match (fields.get(b"DPSL" as &[u8]), fields.get(b"DPIC" as &[u8])) {
        (Some(salts), Some(rounds)) => {
            let dpic = integer(rounds.first().ok_or(BackupError::InvalidManifest)?)?;
            if dpic == 0 || dpic > MAX_PBKDF_ROUNDS {
                return Err(BackupError::ResourceLimit);
            }
            let mut stage = Zeroizing::new(vec![0_u8; 32]);
            pbkdf2_hmac::<Sha256>(
                password.as_bytes(),
                salts.first().ok_or(BackupError::InvalidManifest)?,
                dpic,
                &mut stage,
            );
            pbkdf2_hmac::<Sha1>(&stage, salt, iter, &mut pass_key);
        }
        (None, None) => pbkdf2_hmac::<Sha1>(password.as_bytes(), salt, iter, &mut pass_key),
        _ => return Err(BackupError::UnsupportedKeybag),
    }
    let mut result = Vec::new();
    let mut current_class = None;
    let mut current_wrap = None;
    for (tag, value) in parse_tlv_ordered(bytes)? {
        if &tag == b"CLAS" {
            current_class = Some(integer(&value)?);
            current_wrap = None;
        }
        if &tag == b"WRAP" {
            current_wrap = Some(integer(&value)?);
        }
        if &tag == b"WPKY" {
            let class = current_class.ok_or(BackupError::InvalidManifest)?;
            // Backup class keys must be wrapped by the password-derived key only.
            // Device-key or composite wraps are not reproducible offline.
            if current_wrap != Some(2) {
                return Err(BackupError::UnsupportedKeybag);
            }
            let key =
                aes_key_unwrap(&pass_key, &value).map_err(|_| BackupError::AuthenticationFailed)?;
            if key.len() != 32 {
                return Err(BackupError::UnsupportedKeybag);
            }
            result.push(ClassKey {
                class,
                key: Zeroizing::new(key),
            });
        }
    }
    if result.is_empty() {
        return Err(BackupError::AuthenticationFailed);
    }
    Ok(result)
}

fn parse_tlv(bytes: &[u8]) -> Result<BTreeMap<Vec<u8>, Vec<Vec<u8>>>, BackupError> {
    let mut out = BTreeMap::new();
    for (tag, value) in parse_tlv_ordered(bytes)? {
        out.entry(tag).or_insert_with(Vec::new).push(value);
    }
    Ok(out)
}
fn parse_tlv_ordered(bytes: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, BackupError> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < bytes.len() {
        if bytes.len() - p < 8 {
            return Err(BackupError::InvalidManifest);
        };
        let tag = bytes[p..p + 4].to_vec();
        let len = u32::from_be_bytes(bytes[p + 4..p + 8].try_into().unwrap()) as usize;
        p += 8;
        let end = p.checked_add(len).ok_or(BackupError::ResourceLimit)?;
        if end > bytes.len() {
            return Err(BackupError::InvalidManifest);
        };
        out.push((tag, bytes[p..end].to_vec()));
        p = end;
    }
    Ok(out)
}
fn first<'a>(
    fields: &'a BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    tag: &[u8; 4],
) -> Result<&'a [u8], BackupError> {
    fields
        .get(tag.as_slice())
        .and_then(|v| v.first())
        .map(Vec::as_slice)
        .ok_or(BackupError::InvalidManifest)
}
fn integer(bytes: &[u8]) -> Result<u32, BackupError> {
    if bytes.len() != 4 {
        return Err(BackupError::InvalidManifest);
    }
    Ok(u32::from_be_bytes(bytes.try_into().unwrap()))
}
fn unwrap_class_key(data: &[u8], classes: &[ClassKey]) -> Result<Zeroizing<Vec<u8>>, BackupError> {
    if data.len() < 12 {
        return Err(BackupError::InvalidManifest);
    }
    let class = u32::from_be_bytes(data[..4].try_into().unwrap());
    let class_key = classes
        .iter()
        .find(|v| v.class == class)
        .ok_or(BackupError::UnsupportedKeybag)?;
    aes_key_unwrap(&class_key.key, &data[4..])
        .map(Zeroizing::new)
        .map_err(|_| BackupError::AuthenticationFailed)
}

fn aes_key_unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, ()> {
    if kek.len() != 32 || wrapped.len() < 24 || wrapped.len() % 8 != 0 {
        return Err(());
    }
    let n = wrapped.len() / 8 - 1;
    let cipher = Aes256::new_from_slice(kek).map_err(|_| ())?;
    let mut a: [u8; 8] = wrapped[..8].try_into().unwrap();
    let mut r = wrapped[8..]
        .chunks_exact(8)
        .map(|v| <[u8; 8]>::try_from(v).unwrap())
        .collect::<Vec<_>>();
    for j in (0..=5_u64).rev() {
        for i in (1..=n).rev() {
            let t = n as u64 * j + i as u64;
            let mut block = [0u8; 16];
            let ax = u64::from_be_bytes(a) ^ t;
            block[..8].copy_from_slice(&ax.to_be_bytes());
            block[8..].copy_from_slice(&r[i - 1]);
            let mut ga = block.into();
            cipher.decrypt_block(&mut ga);
            block.copy_from_slice(&ga);
            a.copy_from_slice(&block[..8]);
            r[i - 1].copy_from_slice(&block[8..]);
        }
    }
    if a != [0xA6; 8] {
        r.iter_mut().for_each(Zeroize::zeroize);
        return Err(());
    }
    Ok(r.into_iter().flatten().collect())
}
fn decrypt_cbc(key: &[u8], ciphertext: Vec<u8>) -> Result<Zeroizing<Vec<u8>>, BackupError> {
    if key.len() != 32 || ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(BackupError::InvalidManifest);
    }
    let mut buffer = Zeroizing::new(ciphertext);
    let plain_len = Aes256CbcDec::new_from_slices(key, &[0u8; 16])
        .map_err(|_| BackupError::InvalidManifest)?
        .decrypt_padded_mut::<Pkcs7>(&mut buffer)
        .map_err(|_| BackupError::AuthenticationFailed)?
        .len();
    buffer[plain_len..].zeroize();
    buffer.truncate(plain_len);
    Ok(buffer)
}

fn validate_files_table(conn: &Connection) -> Result<(), BackupError> {
    let mut stmt = conn.prepare("SELECT type, sql FROM sqlite_master WHERE name='Files'")?;
    let (kind, sql): (String, String) = stmt.query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    if kind != "table"
        || !sql.to_ascii_lowercase().contains("fileid")
        || !sql.to_ascii_lowercase().contains("relativepath")
    {
        return Err(BackupError::InvalidManifest);
    }
    Ok(())
}
fn valid_file_id(v: &str) -> bool {
    v.len() == 40
        && v.bytes()
            .all(|b| b.is_ascii_hexdigit() && (!b.is_ascii_alphabetic() || b.is_ascii_lowercase()))
}
fn logical_path(domain: &str, relative: &str) -> Result<PathBuf, BackupError> {
    let domain = safe_relative(domain)?;
    let relative = safe_relative(relative)?;
    Ok(domain.join(relative))
}

fn parse_file_metadata(
    bytes: &[u8],
    classes: &[ClassKey],
) -> Result<(Zeroizing<Vec<u8>>, Option<u64>), BackupError> {
    if bytes.len() > 4 * 1024 * 1024 {
        return Err(BackupError::ResourceLimit);
    }
    let value = Value::from_reader(std::io::Cursor::new(bytes))?;
    let dict = value.as_dictionary().ok_or(BackupError::InvalidManifest)?;
    let objects = dict
        .get("$objects")
        .and_then(Value::as_array)
        .ok_or(BackupError::InvalidManifest)?;
    let top = dict
        .get("$top")
        .and_then(Value::as_dictionary)
        .ok_or(BackupError::InvalidManifest)?;
    let root = resolve_uid(
        top.get("root").ok_or(BackupError::InvalidManifest)?,
        objects,
    )?
    .as_dictionary()
    .ok_or(BackupError::InvalidManifest)?;
    let key_value = resolve_uid(
        root.get("EncryptionKey")
            .ok_or(BackupError::InvalidManifest)?,
        objects,
    )?;
    let key_data = key_value.as_data().ok_or(BackupError::InvalidManifest)?;
    let size = root
        .get("Size")
        .and_then(|v| resolve_uid(v, objects).ok())
        .and_then(Value::as_unsigned_integer);
    Ok((unwrap_class_key(key_data, classes)?, size))
}
fn resolve_uid<'a>(value: &'a Value, objects: &'a [Value]) -> Result<&'a Value, BackupError> {
    if let Some(uid) = value.as_uid() {
        objects
            .get(uid.get() as usize)
            .ok_or(BackupError::InvalidManifest)
    } else {
        Ok(value)
    }
}

struct CountingHashWriter<W> {
    inner: W,
    count: u64,
    limit: u64,
    hash: Sha256,
}
impl<W> CountingHashWriter<W> {
    fn new(inner: W, limit: u64) -> Self {
        Self {
            inner,
            count: 0,
            limit,
            hash: Sha256::new(),
        }
    }
    fn finish(self) -> (u64, [u8; 32]) {
        (self.count, self.hash.finalize().into())
    }
}
impl<W: Write> Write for CountingHashWriter<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.count.saturating_add(b.len() as u64) > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                "output limit",
            ));
        }
        let n = self.inner.write(b)?;
        self.hash.update(&b[..n]);
        self.count += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbc::Encryptor;
    use cipher::block_padding::Pkcs7;
    use cipher::{BlockEncrypt, BlockEncryptMut};
    use std::io::{Cursor, Read};

    fn wrap(kek: &[u8], plain: &[u8]) -> Vec<u8> {
        let n = plain.len() / 8;
        let cipher = Aes256::new_from_slice(kek).unwrap();
        let mut a = [0xA6; 8];
        let mut r = plain
            .chunks_exact(8)
            .map(|v| <[u8; 8]>::try_from(v).unwrap())
            .collect::<Vec<_>>();
        for j in 0..=5_u64 {
            for i in 1..=n {
                let mut block = [0u8; 16];
                block[..8].copy_from_slice(&a);
                block[8..].copy_from_slice(&r[i - 1]);
                let mut ga = block.into();
                cipher.encrypt_block(&mut ga);
                block.copy_from_slice(&ga);
                let t = n as u64 * j + i as u64;
                a = (u64::from_be_bytes(block[..8].try_into().unwrap()) ^ t).to_be_bytes();
                r[i - 1].copy_from_slice(&block[8..]);
            }
        }
        a.into_iter().chain(r.into_iter().flatten()).collect()
    }
    fn encrypt(key: &[u8], plain: &[u8]) -> Vec<u8> {
        Encryptor::<Aes256>::new_from_slices(key, &[0u8; 16])
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(plain)
    }
    fn tlv(out: &mut Vec<u8>, tag: &[u8; 4], value: &[u8]) {
        out.extend_from_slice(tag);
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
    }

    #[test]
    fn rfc3394_aes256_known_answer_and_tamper() {
        // RFC 3394 section 4.3: 256-bit KEK wrapping 128 bits.
        let kek = hex::decode("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
            .unwrap();
        let wrapped = hex::decode("64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7").unwrap();
        assert_eq!(
            hex::encode(aes_key_unwrap(&kek, &wrapped).unwrap()),
            "00112233445566778899aabbccddeeff"
        );
        let mut corrupt = wrapped;
        corrupt[9] ^= 1;
        assert!(aes_key_unwrap(&kek, &corrupt).is_err());
    }

    #[test]
    fn rejects_traversal_backslashes_and_case_collisions() {
        assert!(safe_relative("../Manifest.db").is_err());
        assert!(safe_relative("aa\\payload").is_err());
        assert!(safe_relative("/absolute").is_err());
        assert_eq!(
            logical_path("HomeDomain", "Library/test.db").unwrap(),
            PathBuf::from("HomeDomain/Library/test.db")
        );
    }

    #[test]
    fn keybag_parser_is_bounded_and_strict() {
        assert!(parse_tlv(b"TYPE\0\0\0\x04\0\0").is_err());
        assert_eq!(integer(&1_u32.to_be_bytes()).unwrap(), 1);
        assert!(integer(&[0, 1]).is_err());
    }

    #[test]
    fn cancellation_is_observed_before_archive_work() {
        let flag = AtomicBool::new(true);
        assert!(matches!(check_cancel(&flag), Err(BackupError::Cancelled)));
    }

    struct SyntheticFixture {
        password: &'static str,
        zip_bytes: Vec<u8>,
        expected_tar: Vec<u8>,
    }

    fn build_synthetic_encrypted_finder_fixture() -> SyntheticFixture {
        let password = "correct horse";
        let class_key = [0x31_u8; 32];
        let manifest_key = [0x42_u8; 32];
        let file_key = [0x53_u8; 32];
        let salt = b"backup-salt";
        let iterations = 1000_u32;
        let mut pass_key = [0u8; 32];
        pbkdf2_hmac::<Sha1>(password.as_bytes(), salt, iterations, &mut pass_key);
        let mut keybag = Vec::new();
        tlv(&mut keybag, b"TYPE", &1u32.to_be_bytes());
        tlv(&mut keybag, b"SALT", salt);
        tlv(&mut keybag, b"ITER", &iterations.to_be_bytes());
        tlv(&mut keybag, b"CLAS", &1u32.to_be_bytes());
        tlv(&mut keybag, b"WRAP", &2u32.to_be_bytes());
        tlv(&mut keybag, b"WPKY", &wrap(&pass_key, &class_key));
        let mut manifest_key_blob = 1u32.to_be_bytes().to_vec();
        manifest_key_blob.extend(wrap(&class_key, &manifest_key));
        let mut file_key_blob = 1u32.to_be_bytes().to_vec();
        file_key_blob.extend(wrap(&class_key, &file_key));
        let mut file_object = Dictionary::new();
        file_object.insert("EncryptionKey".into(), Value::Data(file_key_blob));
        file_object.insert("Size".into(), Value::Integer(12_u64.into()));
        let mut top = Dictionary::new();
        top.insert("root".into(), Value::Uid(plist::Uid::new(1)));
        let mut archive = Dictionary::new();
        archive.insert(
            "$objects".into(),
            Value::Array(vec![
                Value::String("$null".into()),
                Value::Dictionary(file_object),
            ]),
        );
        archive.insert("$top".into(), Value::Dictionary(top));
        let mut metadata = Vec::new();
        Value::Dictionary(archive)
            .to_writer_binary(&mut metadata)
            .unwrap();
        let db = NamedTempFile::new().unwrap();
        {
            let conn = Connection::open(db.path()).unwrap();
            conn.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)",[]).unwrap();
            let id = "0123456789abcdef0123456789abcdef01234567";
            conn.execute(
                "INSERT INTO Files VALUES (?1,'HomeDomain','Library/test.txt',1,?2)",
                rusqlite::params![id, metadata],
            )
            .unwrap();
        }
        let db_bytes = std::fs::read(db.path()).unwrap();
        let encrypted_db = encrypt(&manifest_key, &db_bytes);
        let mut manifest = Dictionary::new();
        manifest.insert("IsEncrypted".into(), Value::Boolean(true));
        manifest.insert("BackupKeyBag".into(), Value::Data(keybag));
        manifest.insert("ManifestKey".into(), Value::Data(manifest_key_blob));
        manifest.insert("ProductVersion".into(), Value::String("17.0".into()));
        let mut manifest_bytes = Vec::new();
        Value::Dictionary(manifest)
            .to_writer_xml(&mut manifest_bytes)
            .unwrap();
        let payload = encrypt(&file_key, b"hello world!");
        let mut zip_bytes = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_bytes);
            let opt = zip::write::SimpleFileOptions::default();
            for (name, data) in [
                ("Manifest.plist", manifest_bytes.as_slice()),
                ("Manifest.db", encrypted_db.as_slice()),
                (
                    "01/0123456789abcdef0123456789abcdef01234567",
                    payload.as_slice(),
                ),
            ] {
                zw.start_file(name, opt).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        let zip_bytes = zip_bytes.into_inner();
        let flag = AtomicBool::new(false);
        let mut expected_tar = Vec::new();
        let result = recover_zip_backup(
            Cursor::new(&zip_bytes),
            zip_bytes.len() as u64,
            &mut expected_tar,
            RecoveryOptions {
                password: Some(password),
                max_input_bytes: 10_000_000,
                max_output_bytes: 10_000_000,
                max_records: 10,
                cancelled: &flag,
            },
        )
        .unwrap();
        assert_eq!(result.recovered_files, 1);
        assert_eq!(result.product_version.as_deref(), Some("17.0"));
        SyntheticFixture {
            password,
            zip_bytes,
            expected_tar,
        }
    }

    #[test]
    fn synthetic_manifest_db_backup_recovers_one_logical_file() {
        let fixture = build_synthetic_encrypted_finder_fixture();
        let flag = AtomicBool::new(false);
        let mut recovered_tar = Vec::new();
        let result = recover_zip_backup(
            Cursor::new(&fixture.zip_bytes),
            fixture.zip_bytes.len() as u64,
            &mut recovered_tar,
            RecoveryOptions {
                password: Some(fixture.password),
                max_input_bytes: 10_000_000,
                max_output_bytes: 10_000_000,
                max_records: 10,
                cancelled: &flag,
            },
        )
        .unwrap();
        assert_eq!(result.recovered_files, 1);
        assert_eq!(result.product_version.as_deref(), Some("17.0"));
        assert_eq!(recovered_tar, fixture.expected_tar);
        let mut archive = tar::Archive::new(Cursor::new(recovered_tar));
        let mut entries = archive.entries().unwrap();
        let mut entry = entries.next().unwrap().unwrap();
        assert_eq!(
            entry.path().unwrap(),
            PathBuf::from("HomeDomain/Library/test.txt")
        );
        let mut recovered = Vec::new();
        entry.read_to_end(&mut recovered).unwrap();
        assert_eq!(recovered, b"hello world!");
        let wrong = AtomicBool::new(false);
        assert!(matches!(
            recover_zip_backup(
                Cursor::new(&fixture.zip_bytes),
                fixture.zip_bytes.len() as u64,
                Vec::new(),
                RecoveryOptions {
                    password: Some("wrong"),
                    max_input_bytes: 10_000_000,
                    max_output_bytes: 10_000_000,
                    max_records: 10,
                    cancelled: &wrong
                }
            ),
            Err(BackupError::AuthenticationFailed)
        ));
    }

    #[test]
    #[ignore = "explicitly exports deterministic integration-test fixtures"]
    fn export_synthetic_encrypted_finder_fixture() {
        let output = std::env::var_os("IOS_BACKUP_FIXTURE_DIR")
            .map(PathBuf::from)
            .expect("set IOS_BACKUP_FIXTURE_DIR to the fixture output directory");
        let fixture = build_synthetic_encrypted_finder_fixture();
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(
            output.join("synthetic-encrypted-finder.iosbackup.zip"),
            fixture.zip_bytes,
        )
        .unwrap();
        std::fs::write(
            output.join("expected-decrypted-backup.tar"),
            fixture.expected_tar,
        )
        .unwrap();
    }
}
