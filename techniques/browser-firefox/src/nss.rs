//! Firefox credential decryption against isolated staged profile copies.
//!
//! Modern `key4.db` uses bounds-checked RustCrypto decoding of NSS's documented
//! PBE containers. Legacy `key3.db` is delegated to the installed NSS library,
//! initialized only against the staged profile directory. Neither backend emits
//! ciphertext, logs secrets, or writes to the evidence copy.

use std::{
    ffi::{CString, c_char, c_int, c_uint, c_void},
    path::{Path, PathBuf},
    ptr,
};

use aes::Aes256;
use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding, block_padding::Pkcs7};
use des::TdesEde3;
use hmac::{Hmac, Mac};
use libloading::Library;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use sha1::{Digest, Sha1};
use zeroize::{Zeroize, Zeroizing};

use crate::asn1::{
    OID_AES256_CBC, OID_DES_EDE3_CBC, PbeItem, decode_key3_private_key, decode_login_blob,
    decode_pbe_item,
};

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type TDesCbcDec = cbc::Decryptor<TdesEde3>;
type HmacSha1 = Hmac<Sha1>;

const CKA_ID: &[u8; 16] = &[
    0xf8, 0, 0, 0, // 0..3
    0, 0, 0, 0, // 4..7
    0, 0, 0, 0, // 8..11
    0, 0, 0, 1, // 12..15
];
const PASSWORD_CHECK: &[u8] = b"password-check\x02\x02";
pub(crate) const MAX_LOGIN_FIELD_ENCODED_BYTES: usize = 1024 * 1024;
const MAX_LOGIN_FIELD_DER_BYTES: usize = 1024 * 1024;
const MAX_LOGIN_FIELD_PLAINTEXT_BYTES: usize = 1024 * 1024;
const MAX_KEY_DATABASE_FIELD_BYTES: usize = 1024 * 1024;
const MAX_PBKDF2_ITERATIONS: u32 = 1_000_000;

#[repr(C)]
struct SecItem {
    item_type: c_int,
    data: *mut u8,
    len: c_uint,
}

type NssInit = unsafe extern "C" fn(*const c_char) -> c_int;
type NssShutdown = unsafe extern "C" fn() -> c_int;
type Pk11SdrDecrypt = unsafe extern "C" fn(*mut SecItem, *mut SecItem, *mut c_void) -> c_int;
type SecItemZFree = unsafe extern "C" fn(*mut SecItem, c_int);
type Pk11SetPasswordFunc = unsafe extern "C" fn(PasswordCallback);
type Pk11GetInternalKeySlot = unsafe extern "C" fn() -> *mut c_void;
type Pk11Authenticate = unsafe extern "C" fn(*mut c_void, c_int, *mut c_void) -> c_int;
type Pk11FreeSlot = unsafe extern "C" fn(*mut c_void);
type PortStrdup = unsafe extern "C" fn(*const c_char) -> *mut c_char;
type PasswordCallback =
    Option<unsafe extern "C" fn(*mut c_void, c_int, *mut c_void) -> *mut c_char>;

struct PasswordContext {
    // NSS requires a NUL-terminated password and returns its own PORT_Strdup
    // allocation from the callback. Keep both the bytes and function pointer
    // in the callback context so no pointer outlives its owning library.
    password: Zeroizing<Vec<u8>>,
    port_strdup: PortStrdup,
}

impl PasswordContext {
    fn new(password: &str, port_strdup: PortStrdup) -> Result<Self> {
        if password.as_bytes().contains(&0) {
            bail!("Firefox primary password contained a NUL byte");
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(password.len() + 1));
        bytes.extend_from_slice(password.as_bytes());
        bytes.push(0);
        Ok(Self {
            password: bytes,
            port_strdup,
        })
    }
}

unsafe extern "C" fn password_callback(
    _slot: *mut c_void,
    retry: c_int,
    context: *mut c_void,
) -> *mut c_char {
    if retry != 0 || context.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: NSS invokes this synchronously while the context is alive. The
    // callback-local function pointer belongs to the still-loaded NSS library.
    let password = unsafe { &*(context.cast::<PasswordContext>()) };
    // SAFETY: the zeroizing buffer is NUL terminated and PORT_Strdup returns an
    // NSS-owned copy as required by the callback contract.
    unsafe { (password.port_strdup)(password.password.as_ptr().cast()) }
}

struct NssLibrary {
    _library: Library,
    shutdown: NssShutdown,
    decrypt: Pk11SdrDecrypt,
    zfree: SecItemZFree,
}

impl NssLibrary {
    fn initialize_legacy(profile_dir: &Path, primary_password: &str) -> Result<Self> {
        let names: &[&str] = if cfg!(target_os = "windows") {
            &["nss3.dll"]
        } else if cfg!(target_os = "macos") {
            &["libnss3.dylib", "libnss3.so"]
        } else {
            &["libnss3.so"]
        };
        let mut last_error = None;
        for name in names {
            // SAFETY: the library remains owned by the returned structure.
            let library = match unsafe { Library::new(name) } {
                Ok(value) => value,
                Err(error) => {
                    last_error = Some(error.to_string());
                    continue;
                }
            };
            // SAFETY: symbol names/signatures are the stable public NSS ABI.
            unsafe {
                let init = *library.get::<NssInit>(b"NSS_Init\0")?;
                let shutdown = *library.get::<NssShutdown>(b"NSS_Shutdown\0")?;
                let decrypt = *library.get::<Pk11SdrDecrypt>(b"PK11SDR_Decrypt\0")?;
                let zfree = *library.get::<SecItemZFree>(b"SECITEM_ZfreeItem\0")?;
                let set_password_func =
                    *library.get::<Pk11SetPasswordFunc>(b"PK11_SetPasswordFunc\0")?;
                let get_internal_slot =
                    *library.get::<Pk11GetInternalKeySlot>(b"PK11_GetInternalKeySlot\0")?;
                let authenticate = *library.get::<Pk11Authenticate>(b"PK11_Authenticate\0")?;
                let free_slot = *library.get::<Pk11FreeSlot>(b"PK11_FreeSlot\0")?;
                let port_strdup = *library.get::<PortStrdup>(b"PORT_Strdup\0")?;
                let profile_path = profile_dir.to_string_lossy();
                let profiles = [
                    profile_path.into_owned(),
                    format!("dbm:{}", profile_dir.to_string_lossy()),
                ];
                let mut initialized = false;
                let mut password_context = PasswordContext::new(primary_password, port_strdup)?;
                set_password_func(Some(password_callback));
                for profile in profiles {
                    let profile = CString::new(profile)
                        .map_err(|_| anyhow!("staged Firefox profile path contained a NUL byte"))?;
                    if init(profile.as_ptr()) == 0 {
                        initialized = true;
                        break;
                    }
                }
                if !initialized {
                    continue;
                }
                let slot = get_internal_slot();
                if slot.is_null() {
                    let _ = shutdown();
                    bail!("NSS did not expose the staged Firefox internal key slot");
                }
                let authenticated = authenticate(
                    slot,
                    1,
                    (&mut password_context as *mut PasswordContext).cast(),
                );
                free_slot(slot);
                if authenticated != 0 {
                    let _ = shutdown();
                    bail!("Firefox primary password is required or incorrect");
                }
                return Ok(Self {
                    _library: library,
                    shutdown,
                    decrypt,
                    zfree,
                });
            }
        }
        bail!(
            "system NSS could not initialize the staged legacy key3.db profile{}",
            last_error
                .as_deref()
                .map(|value| format!(": {value}"))
                .unwrap_or_default()
        )
    }
}

enum Backend {
    RawKey(Zeroizing<Vec<u8>>),
    Key3Nss(NssLibrary),
}

pub struct NssDecryptor {
    backend: Backend,
}

impl NssDecryptor {
    pub fn open(key_database: &Path, primary_password: &str) -> Result<Self> {
        let profile_dir = key_database
            .parent()
            .context("staged Firefox key database had no profile directory")?;
        let is_key4 = key_database
            .file_name()
            .and_then(|value| value.to_str())
            .is_some_and(|value| value.eq_ignore_ascii_case("key4.db"));
        let backend = if is_key4 {
            Backend::RawKey(Zeroizing::new(derive_key4_master_key(
                key_database,
                primary_password.as_bytes(),
            )?))
        } else {
            match derive_key3_master_key(key_database, primary_password.as_bytes()) {
                Ok(key) => Backend::RawKey(Zeroizing::new(key)),
                Err(pure_error) => {
                    match NssLibrary::initialize_legacy(profile_dir, primary_password) {
                        Ok(nss) => Backend::Key3Nss(nss),
                        Err(_) => return Err(pure_error),
                    }
                }
            }
        };
        Ok(Self { backend })
    }

    pub fn decrypt_field(&self, encrypted: &str) -> Result<Zeroizing<String>> {
        let encrypted = encrypted.trim();
        if encrypted.len() > MAX_LOGIN_FIELD_ENCODED_BYTES {
            bail!(
                "Firefox encrypted login field exceeded the {} byte encoded limit",
                MAX_LOGIN_FIELD_ENCODED_BYTES
            );
        }
        match &self.backend {
            Backend::RawKey(master_key) => decrypt_key4_field(encrypted, master_key),
            Backend::Key3Nss(nss) => decrypt_legacy_field(encrypted, nss),
        }
    }
}

impl Drop for NssDecryptor {
    fn drop(&mut self) {
        if let Backend::Key3Nss(nss) = &self.backend {
            // SAFETY: this backend successfully initialized NSS exactly once.
            unsafe {
                let _ = (nss.shutdown)();
            }
        }
    }
}

fn derive_key3_master_key(key3_db: &Path, password: &[u8]) -> Result<Vec<u8>> {
    let records = read_bsd_db_185(key3_db)?;
    let global_salt = records
        .get(b"global-salt".as_slice())
        .context("legacy Firefox key3.db lacked global-salt")?;
    let password_check = records
        .get(b"password-check".as_slice())
        .context("legacy Firefox key3.db lacked password-check")?;
    if password_check.len() < 19 {
        bail!("legacy Firefox password-check record was truncated");
    }
    let salt_length = usize::from(password_check[1]);
    let salt_end = 3_usize
        .checked_add(salt_length)
        .context("legacy Firefox password-check salt length overflow")?;
    if salt_end > password_check.len() || password_check.len() < 16 {
        bail!("legacy Firefox password-check salt was truncated");
    }
    let entry_salt = &password_check[3..salt_end];
    let encrypted_check = &password_check[password_check.len() - 16..];
    let (mut key, mut iv) = moz_3des_key_iv(global_salt, password, entry_salt);
    let mut clear_check = cbc_nopad::<TDesCbcDec>(&key, &iv, encrypted_check)?;
    key.zeroize();
    iv.zeroize();
    let correct = clear_check.as_slice() == PASSWORD_CHECK;
    clear_check.zeroize();
    if !correct {
        bail!("Firefox primary password is required or incorrect");
    }

    let private_entry = records
        .get(CKA_ID.as_slice())
        .context("legacy Firefox key3.db lacked the SDR private key")?;
    if private_entry.len() < 3 {
        bail!("legacy Firefox private-key record was truncated");
    }
    let salt_length = usize::from(private_entry[1]);
    let name_length = usize::from(private_entry[2]);
    let der_offset = 3_usize
        .checked_add(salt_length)
        .and_then(|value| value.checked_add(name_length))
        .context("legacy Firefox private-key record length overflow")?;
    let wrapped = private_entry
        .get(der_offset..)
        .context("legacy Firefox private-key record was truncated")?;
    let item = decode_pbe_item(wrapped)?;
    let mut private_key = decrypt_pbe(&item, password, global_salt)?;
    let extracted = decode_key3_private_key(&private_key)?;
    private_key.zeroize();
    if extracted.len() > 32 {
        bail!("legacy Firefox SDR key exceeded supported length");
    }
    if extracted.len() < 24 {
        let mut padded = vec![0_u8; 24 - extracted.len()];
        padded.extend_from_slice(&extracted);
        Ok(padded)
    } else {
        Ok(extracted)
    }
}

fn read_bsd_db_185(path: &Path) -> Result<std::collections::HashMap<Vec<u8>, Vec<u8>>> {
    let bytes = std::fs::read(path).context("read staged legacy Firefox key3.db")?;
    if bytes.len() < 60 {
        bail!("legacy Firefox key3.db header was truncated");
    }
    let be_u32 = |offset: usize| -> Result<u32> {
        let value = bytes
            .get(offset..offset + 4)
            .context("legacy Firefox key3.db header field was truncated")?;
        Ok(u32::from_be_bytes(
            value.try_into().expect("four-byte slice"),
        ))
    };
    if be_u32(0)? != 0x0006_1561 {
        bail!("legacy Firefox key3.db had invalid BSD DB magic");
    }
    if be_u32(4)? != 2 {
        bail!("legacy Firefox key3.db was not BSD DB 1.85 hash version 2");
    }
    let page_size = usize::try_from(be_u32(12)?).context("key3 page size overflow")?;
    let key_count = usize::try_from(be_u32(0x38)?).context("key3 key count overflow")?;
    if page_size < 512 || page_size > 16 * 1024 * 1024 || key_count > 1_000_000 {
        bail!("legacy Firefox key3.db declared unsafe dimensions");
    }
    let mut chunks = Vec::with_capacity(key_count.saturating_mul(2));
    let mut read_keys = 0_usize;
    let mut page = 1_usize;
    while read_keys < key_count {
        let page_start = page
            .checked_mul(page_size)
            .context("legacy Firefox key3 page offset overflow")?;
        let page_end = page_start
            .checked_add(page_size)
            .context("legacy Firefox key3 page end overflow")?;
        if page_end > bytes.len() {
            bail!("legacy Firefox key3.db ended before all declared keys");
        }
        let page_bytes = &bytes[page_start..page_end];
        let le_u16 = |offset: usize| -> Result<usize> {
            let value = page_bytes
                .get(offset..offset + 2)
                .context("legacy Firefox key3 page offsets were truncated")?;
            Ok(usize::from(u16::from_le_bytes(
                value.try_into().expect("two-byte slice"),
            )))
        };
        let mut offsets = Vec::new();
        let mut index = 0_usize;
        let mut pairs = 0_usize;
        loop {
            let key = le_u16(2 + index)?;
            let value = le_u16(4 + index)?;
            let next_value = le_u16(8 + index)?;
            if key > page_size || value > page_size || next_value > page_size {
                bail!("legacy Firefox key3 page offset exceeded page size");
            }
            offsets.push(page_start + key);
            offsets.push(page_start + value);
            read_keys += 1;
            pairs += 1;
            index = index
                .checked_add(4)
                .context("legacy Firefox key3 offset-table overflow")?;
            if next_value == value || read_keys >= key_count {
                break;
            }
            if pairs > key_count {
                bail!("legacy Firefox key3 offset table did not terminate");
            }
        }
        offsets.push(page_end);
        offsets.sort_unstable();
        for pair in offsets.windows(2).take(pairs.saturating_mul(2)) {
            if pair[0] > pair[1] || pair[1] > bytes.len() {
                bail!("legacy Firefox key3 record boundary was invalid");
            }
            chunks.push(bytes[pair[0]..pair[1]].to_vec());
        }
        page += 1;
    }
    let mut records = std::collections::HashMap::new();
    for pair in chunks.chunks_exact(2) {
        records.insert(pair[1].clone(), pair[0].clone());
    }
    Ok(records)
}

fn derive_key4_master_key(key4_db: &Path, password: &[u8]) -> Result<Vec<u8>> {
    let connection = Connection::open_with_flags(
        key4_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .context("open staged Firefox key4.db")?;
    connection.pragma_update(None, "query_only", true)?;
    let (global_salt, global_salt_length, password_item, password_item_length): (
        Option<Vec<u8>>,
        i64,
        Option<Vec<u8>>,
        i64,
    ) = connection
        .query_row(
            "SELECT CASE WHEN length(item1)<=?1 THEN item1 END,length(item1),\
                    CASE WHEN length(item2)<=?1 THEN item2 END,length(item2) \
             FROM metadata WHERE id='password'",
            [MAX_KEY_DATABASE_FIELD_BYTES as i64],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .context("read Firefox key4.db password metadata")?;
    if global_salt_length < 0
        || password_item_length < 0
        || global_salt_length as usize > MAX_KEY_DATABASE_FIELD_BYTES
        || password_item_length as usize > MAX_KEY_DATABASE_FIELD_BYTES
    {
        bail!("Firefox key4.db password metadata exceeded safe field limits");
    }
    let global_salt = global_salt.context("Firefox key4.db global salt was unavailable")?;
    let password_item = password_item.context("Firefox key4.db password item was unavailable")?;
    let mut check = decrypt_pbe(&decode_pbe_item(&password_item)?, password, &global_salt)?;
    let correct = check.starts_with(PASSWORD_CHECK);
    check.zeroize();
    if !correct {
        bail!("Firefox primary password is required or incorrect");
    }
    let (wrapped, wrapped_length): (Option<Vec<u8>>, i64) = connection
        .query_row(
            "SELECT CASE WHEN length(a11)<=?2 THEN a11 END,length(a11) \
             FROM nssPrivate WHERE a102=?1 LIMIT 1",
            rusqlite::params![CKA_ID.as_slice(), MAX_KEY_DATABASE_FIELD_BYTES as i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .context("read Firefox key4.db SDR private key")?
        .context("Firefox key4.db did not contain the SDR private key")?;
    if wrapped_length < 0 || wrapped_length as usize > MAX_KEY_DATABASE_FIELD_BYTES {
        bail!("Firefox key4.db wrapped SDR key exceeded safe field limits");
    }
    let wrapped = wrapped.context("Firefox NSS private key row lacked wrapped key bytes")?;
    decrypt_pbe(&decode_pbe_item(&wrapped)?, password, &global_salt)
}

fn decrypt_pbe(item: &PbeItem, password: &[u8], global_salt: &[u8]) -> Result<Vec<u8>> {
    match item {
        PbeItem::TripleDes {
            entry_salt,
            ciphertext,
        } => {
            let (mut key, mut iv) = moz_3des_key_iv(global_salt, password, entry_salt);
            let result = cbc_nopad::<TDesCbcDec>(&key, &iv, ciphertext);
            key.zeroize();
            iv.zeroize();
            result
        }
        PbeItem::Pbes2 {
            entry_salt,
            iteration_count,
            key_length,
            iv,
            ciphertext,
        } => {
            if *key_length != 32 {
                bail!("unsupported Firefox PBES2 key length {key_length}");
            }
            if *iteration_count == 0 || *iteration_count > MAX_PBKDF2_ITERATIONS {
                bail!("unsafe Firefox PBES2 iteration count {iteration_count}");
            }
            let mut hasher = Sha1::new();
            hasher.update(global_salt);
            hasher.update(password);
            let mut base = hasher.finalize().to_vec();
            let mut key =
                pbkdf2::pbkdf2_hmac_array::<sha2::Sha256, 32>(&base, entry_salt, *iteration_count);
            base.zeroize();
            let mut real_iv = Vec::with_capacity(16);
            match iv.len() {
                14 => {
                    real_iv.extend_from_slice(&[0x04, 0x0e]);
                    real_iv.extend_from_slice(iv);
                }
                16 => real_iv.extend_from_slice(iv),
                length => bail!("unsupported Firefox PBES2 IV length {length}"),
            }
            let result = cbc_nopad::<Aes256CbcDec>(&key, &real_iv, ciphertext);
            key.zeroize();
            real_iv.zeroize();
            result
        }
    }
}

fn moz_3des_key_iv(global_salt: &[u8], password: &[u8], entry_salt: &[u8]) -> ([u8; 24], [u8; 8]) {
    let mut hasher = Sha1::new();
    hasher.update(global_salt);
    hasher.update(password);
    let hp = hasher.finalize();
    let mut padded_salt = [0_u8; 20];
    let salt_len = entry_salt.len().min(20);
    padded_salt[..salt_len].copy_from_slice(&entry_salt[..salt_len]);
    let mut hasher = Sha1::new();
    hasher.update(hp);
    hasher.update(entry_salt);
    let chp = hasher.finalize();
    let k1 = hmac_sha1(&chp, &[&padded_salt, entry_salt]);
    let temporary = hmac_sha1(&chp, &[&padded_salt]);
    let k2 = hmac_sha1(&chp, &[&temporary, entry_salt]);
    let mut combined = [0_u8; 40];
    combined[..20].copy_from_slice(&k1);
    combined[20..].copy_from_slice(&k2);
    let mut key = [0_u8; 24];
    key.copy_from_slice(&combined[..24]);
    let mut iv = [0_u8; 8];
    iv.copy_from_slice(&combined[32..]);
    combined.zeroize();
    (key, iv)
}

fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    let mut mac = <HmacSha1 as hmac::digest::KeyInit>::new_from_slice(key)
        .expect("HMAC accepts arbitrary key lengths");
    for part in parts {
        mac.update(part);
    }
    let bytes = mac.finalize().into_bytes();
    let mut result = [0_u8; 20];
    result.copy_from_slice(&bytes);
    result
}

fn decrypt_key4_field(encrypted: &str, master_key: &[u8]) -> Result<Zeroizing<String>> {
    let mut der = Zeroizing::new(
        STANDARD
            .decode(encrypted)
            .context("decode Firefox login field")?,
    );
    if der.len() > MAX_LOGIN_FIELD_DER_BYTES {
        bail!(
            "Firefox encrypted login field exceeded the {} byte DER limit",
            MAX_LOGIN_FIELD_DER_BYTES
        );
    }
    let blob = decode_login_blob(&der)?;
    der.zeroize();
    if blob.ciphertext.len() > MAX_LOGIN_FIELD_PLAINTEXT_BYTES {
        bail!("Firefox encrypted login ciphertext exceeded safe field limits");
    }
    let mut plaintext = match blob.cipher_oid.as_slice() {
        OID_DES_EDE3_CBC => cbc_pkcs7::<TDesCbcDec>(
            master_key
                .get(..24)
                .context("Firefox master key was shorter than 24 bytes")?,
            &blob.iv,
            &blob.ciphertext,
        )?,
        OID_AES256_CBC => cbc_pkcs7::<Aes256CbcDec>(
            master_key
                .get(..32)
                .context("Firefox master key was shorter than 32 bytes")?,
            &blob.iv,
            &blob.ciphertext,
        )?,
        _ => bail!("unsupported Firefox login cipher"),
    };
    if plaintext.len() > MAX_LOGIN_FIELD_PLAINTEXT_BYTES {
        plaintext.zeroize();
        bail!(
            "decrypted Firefox login field exceeded the {} byte plaintext limit",
            MAX_LOGIN_FIELD_PLAINTEXT_BYTES
        );
    }
    match String::from_utf8(plaintext) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(error) => {
            let mut bytes = error.into_bytes();
            bytes.zeroize();
            bail!("decrypted Firefox login was not UTF-8")
        }
    }
}

fn decrypt_legacy_field(encrypted: &str, nss: &NssLibrary) -> Result<Zeroizing<String>> {
    let mut der = Zeroizing::new(
        STANDARD
            .decode(encrypted)
            .context("decode Firefox login field")?,
    );
    if der.len() > MAX_LOGIN_FIELD_DER_BYTES {
        bail!(
            "Firefox encrypted login field exceeded the {} byte DER limit",
            MAX_LOGIN_FIELD_DER_BYTES
        );
    }
    let mut input = SecItem {
        item_type: 0,
        data: der.as_mut_ptr(),
        len: der.len() as u32,
    };
    let mut output = SecItem {
        item_type: 0,
        data: ptr::null_mut(),
        len: 0,
    };
    // SAFETY: input remains live; NSS owns output until its matching zero-free.
    let status = unsafe { (nss.decrypt)(&mut input, &mut output, ptr::null_mut()) };
    if status != 0 || output.data.is_null() {
        if !output.data.is_null() {
            unsafe { (nss.zfree)(&mut output, 0) };
        }
        bail!("NSS could not decrypt the Firefox login field");
    }
    if output.len as usize > MAX_LOGIN_FIELD_PLAINTEXT_BYTES {
        unsafe { (nss.zfree)(&mut output, 0) };
        bail!(
            "decrypted Firefox login field exceeded the {} byte plaintext limit",
            MAX_LOGIN_FIELD_PLAINTEXT_BYTES
        );
    }
    let plaintext = unsafe { std::slice::from_raw_parts(output.data, output.len as usize) };
    let text = std::str::from_utf8(plaintext)
        .map(str::to_owned)
        .context("decrypted Firefox login field was not UTF-8");
    unsafe { (nss.zfree)(&mut output, 0) };
    Ok(Zeroizing::new(text?))
}

fn cbc_pkcs7<C>(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>>
where
    C: KeyIvInit + BlockDecryptMut,
{
    C::new_from_slices(key, iv)?
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| anyhow!("Firefox login decryption failed padding validation"))
}

fn cbc_nopad<C>(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>>
where
    C: KeyIvInit + BlockDecryptMut,
{
    C::new_from_slices(key, iv)?
        .decrypt_padded_vec_mut::<NoPadding>(ciphertext)
        .map_err(|_| anyhow!("Firefox NSS PBE decryption failed"))
}

pub fn find_key_database(primary: &Path, companions: &[PathBuf]) -> Result<Option<PathBuf>> {
    let primary_parent = primary
        .parent()
        .ok_or_else(|| anyhow!("Firefox login input has no staging directory"))?;
    let mut key4 = Vec::new();
    let mut key3 = Vec::new();
    for path in companions {
        let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        let (wanted, matches) = if name.eq_ignore_ascii_case("key4.db") {
            ("key4.db", &mut key4)
        } else if name.eq_ignore_ascii_case("key3.db") {
            ("key3.db", &mut key3)
        } else {
            continue;
        };
        if path.parent() != Some(primary_parent) {
            bail!("staged Firefox {wanted} companion was outside the login input directory");
        }
        matches.push(path.clone());
    }
    if key4.len() > 1 {
        bail!("multiple case-insensitive key4.db companions were supplied");
    }
    if key3.len() > 1 {
        bail!("multiple case-insensitive key3.db companions were supplied");
    }
    Ok(key4.pop().or_else(|| key3.pop()))
}

pub fn companion_source_path<'a>(
    metadata: &'a serde_json::Map<String, serde_json::Value>,
    key_database: &Path,
) -> Option<&'a str> {
    let basename = key_database.file_name()?.to_str()?;
    metadata
        .get("companion_source_paths")
        .and_then(serde_json::Value::as_object)
        .and_then(|paths| {
            paths.iter().find_map(|(name, value)| {
                name.eq_ignore_ascii_case(basename)
                    .then(|| value.as_str())
                    .flatten()
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key4_fixture_decrypts_known_credentials() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nss-key4");
        let decryptor = NssDecryptor::open(&directory.join("key4.db"), "").unwrap();
        let logins: serde_json::Value =
            serde_json::from_slice(&std::fs::read(directory.join("logins.json")).unwrap()).unwrap();
        let login = &logins["logins"][0];
        assert_eq!(
            decryptor
                .decrypt_field(login["encryptedUsername"].as_str().unwrap())
                .unwrap()
                .as_str(),
            "alice@example.com"
        );
        assert_eq!(
            decryptor
                .decrypt_field(login["encryptedPassword"].as_str().unwrap())
                .unwrap()
                .as_str(),
            "S3cr3t-Passw0rd!"
        );
    }

    #[test]
    fn key3_fixture_decrypts_known_credentials_without_system_nss() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nss-key3");
        let decryptor = NssDecryptor::open(&directory.join("key3.db"), "").unwrap();
        let logins: serde_json::Value =
            serde_json::from_slice(&std::fs::read(directory.join("logins.json")).unwrap()).unwrap();
        let login = &logins["logins"][0];
        assert_eq!(
            decryptor
                .decrypt_field(login["encryptedUsername"].as_str().unwrap())
                .unwrap()
                .as_str(),
            "alice@example.com"
        );
        assert_eq!(
            decryptor
                .decrypt_field(login["encryptedPassword"].as_str().unwrap())
                .unwrap()
                .as_str(),
            "S3cr3t-Passw0rd!"
        );
    }

    #[test]
    fn examiner_primary_password_unlocks_only_in_memory() {
        let directory =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nss-key3-primary");
        assert!(NssDecryptor::open(&directory.join("key3.db"), "").is_err());
        let decryptor = NssDecryptor::open(&directory.join("key3.db"), "examiner-secret").unwrap();
        let logins: serde_json::Value =
            serde_json::from_slice(&std::fs::read(directory.join("logins.json")).unwrap()).unwrap();
        assert_eq!(
            decryptor
                .decrypt_field(logins["logins"][0]["encryptedPassword"].as_str().unwrap())
                .unwrap()
                .as_str(),
            "S3cr3t-Passw0rd!"
        );
    }

    #[test]
    fn wrong_primary_password_is_rejected() {
        let key = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nss-key4/key4.db");
        let result = NssDecryptor::open(&key, "wrong");
        assert!(matches!(result, Err(error) if error.to_string().contains("primary password")));
    }

    #[test]
    fn firefox_141_pbes2_password_check_uses_sha256_and_aes256() {
        fn hex(value: &str) -> Vec<u8> {
            value
                .as_bytes()
                .chunks_exact(2)
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect()
        }

        // Captured from the empty-Primary-Password metadata row of the Firefox 141
        // profile in the ICC 2026 corpus. It contains no user credential material.
        let global_salt = hex("06b11ff44045458b2fde7b76f2c4a4e01d84ee22");
        let item = hex(
            "308181306d06092a864886f70d01050d3060304106092a864886f70d01050c303404207201791d3a263e19e95c848b11f7df1ae97504e38ae02eeef7d068d39960607d020101020120300a06082a864886f70d0209301b060960864801650304012a040e1e572415552f9be6e8d28e849c330410febd5ac13f38312a0b9d1f408772a47f",
        );
        let decoded = decode_pbe_item(&item).unwrap();
        match &decoded {
            PbeItem::Pbes2 {
                iteration_count,
                key_length,
                iv,
                ciphertext,
                ..
            } => {
                assert_eq!(*iteration_count, 1);
                assert_eq!(*key_length, 32);
                assert_eq!(iv.len(), 14);
                assert_eq!(ciphertext.len(), 16);
            }
            PbeItem::TripleDes { .. } => panic!("Firefox 141 metadata was not PBES2"),
        }
        let mut clear = decrypt_pbe(&decoded, b"", &global_salt).unwrap();
        assert_eq!(clear.as_slice(), PASSWORD_CHECK);
        clear.zeroize();
    }

    #[test]
    fn encrypted_login_field_encoded_limit_is_enforced_before_decode() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nss-key4");
        let decryptor = NssDecryptor::open(&directory.join("key4.db"), "").unwrap();
        let oversized = "A".repeat(MAX_LOGIN_FIELD_ENCODED_BYTES + 1);
        let error = decryptor.decrypt_field(&oversized).unwrap_err();
        assert!(error.to_string().contains("encoded limit"));
    }

    #[test]
    fn encrypted_login_field_der_limit_is_enforced() {
        let encoded = STANDARD.encode(vec![0_u8; MAX_LOGIN_FIELD_DER_BYTES + 1]);
        let error = decrypt_key4_field(&encoded, &[0_u8; 32]).unwrap_err();
        assert!(error.to_string().contains("DER limit"));
    }

    #[test]
    fn key4_is_preferred_over_key3_when_both_are_profile_local() {
        let primary = Path::new("profile/logins.json");
        let companions = vec![
            PathBuf::from("profile/key3.db"),
            PathBuf::from("profile/key4.db"),
        ];
        assert_eq!(
            find_key_database(primary, &companions).unwrap(),
            Some(PathBuf::from("profile/key4.db"))
        );
    }

    #[test]
    fn key3_is_selected_when_key4_is_absent() {
        let primary = Path::new("profile/signons.sqlite");
        let companions = vec![PathBuf::from("profile/key3.db")];
        assert_eq!(
            find_key_database(primary, &companions).unwrap(),
            Some(PathBuf::from("profile/key3.db"))
        );
    }

    #[test]
    fn key_database_selection_rejects_case_collisions() {
        let primary = Path::new("profile/logins.json");
        let error = find_key_database(
            primary,
            &[
                PathBuf::from("profile/key4.db"),
                PathBuf::from("profile/KEY4.DB"),
            ],
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("multiple case-insensitive key4.db")
        );

        let error = find_key_database(
            primary,
            &[
                PathBuf::from("profile/key3.db"),
                PathBuf::from("profile/Key3.Db"),
            ],
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("multiple case-insensitive key3.db")
        );
    }

    #[test]
    fn key_database_selection_rejects_wrong_directory_companions() {
        let primary = Path::new("profile/logins.json");
        let error = find_key_database(
            primary,
            &[
                PathBuf::from("profile/key4.db"),
                PathBuf::from("other/key3.db"),
            ],
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("outside the login input directory")
        );
    }
}
