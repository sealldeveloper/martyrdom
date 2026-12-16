//! Bounded, offline Linux keyring recovery primitives.
//!
//! Supports legacy GNOME Keyring binary files and password-encrypted classic
//! KWallet files. It performs no file I/O, D-Bus access, live keyring queries,
//! persistence, GPG invocation, or network activity.

mod kwallet;
pub use kwallet::{
    DecryptedKWallet, KWalletCipher, KWalletEntry, KWalletEntryType, KWalletHash, KWalletMetadata,
    decrypt_kwallet, inspect_kwallet,
};

use aes::Aes128;
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
use md5::{Digest as _, Md5};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

const GNOME_MAGIC: &[u8; 16] = b"GnomeKeyring\n\r\0\n";
pub const MAX_KEYRING_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_ITEMS: usize = 4_096;
pub const MAX_ATTRIBUTES_PER_ITEM: usize = 256;
pub const MAX_ACLS_PER_ITEM: usize = 256;
pub const MAX_STRING_BYTES: usize = 64 * 1024;
pub const MAX_SECRET_BYTES: usize = 64 * 1024;
pub const MAX_HASH_ITERATIONS: u32 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxKeyringFormat {
    GnomeLegacy,
    KWallet,
    Unknown,
}

/// Classic password-encrypted KWallet is supported. GPG-backed wallets remain
/// deliberately unsupported and are never passed to an external GPG process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KWalletSupport {
    pub supported: bool,
    pub reason: &'static str,
}

pub const KWALLET_SUPPORT: KWalletSupport = KWalletSupport {
    supported: true,
    reason: "classic Blowfish KWallet recovery is supported; GPG-backed wallets require private-key infrastructure and remain unsupported",
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnomeKeyringMetadata {
    pub name: Option<String>,
    pub created_at: u64,
    pub modified_at: u64,
    pub lock_on_idle: bool,
    pub lock_after: bool,
    pub lock_timeout_seconds: u32,
    pub hash_iterations: u32,
    pub item_count: usize,
    pub encrypted_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyringAttributeValue {
    String(String),
    U32(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyringAttribute {
    pub name: Option<String>,
    pub value: KeyringAttributeValue,
}

pub struct GnomeKeyringItem {
    pub id: u32,
    pub item_type: u32,
    pub display_name: Option<String>,
    pub created_at: u64,
    pub modified_at: u64,
    pub attributes: Vec<KeyringAttribute>,
    secret: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for GnomeKeyringItem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GnomeKeyringItem")
            .field("id", &self.id)
            .field("item_type", &self.item_type)
            .field("display_name", &self.display_name)
            .field("created_at", &self.created_at)
            .field("modified_at", &self.modified_at)
            .field("attributes", &self.attributes)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl GnomeKeyringItem {
    pub fn secret(&self) -> &[u8] {
        self.secret.as_slice()
    }
}

pub struct DecryptedGnomeKeyring {
    pub metadata: GnomeKeyringMetadata,
    pub items: Vec<GnomeKeyringItem>,
}

impl core::fmt::Debug for DecryptedGnomeKeyring {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecryptedGnomeKeyring")
            .field("metadata", &self.metadata)
            .field("items", &self.items)
            .finish()
    }
}

impl DecryptedGnomeKeyring {
    /// Return one exact, case-sensitive display-name match. Ambiguous matches
    /// fail closed, preventing accidental handoff of another application's key.
    pub fn unique_secret_by_display_name(
        &self,
        accepted_names: &[&str],
    ) -> Result<Zeroizing<Vec<u8>>, LinuxKeyringError> {
        if accepted_names.is_empty() || accepted_names.len() > 64 {
            return Err(LinuxKeyringError::InvalidQuery);
        }
        let mut found = None;
        for item in &self.items {
            if item
                .display_name
                .as_deref()
                .is_some_and(|name| accepted_names.contains(&name))
            {
                if found.is_some() {
                    return Err(LinuxKeyringError::AmbiguousSecret);
                }
                found = Some(Zeroizing::new(item.secret().to_vec()));
            }
        }
        found.ok_or(LinuxKeyringError::SecretNotFound)
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LinuxKeyringError {
    #[error("keyring input exceeds the bounded file limit")]
    InputTooLarge,
    #[error("keyring password contains NUL or exceeds the bounded input limit")]
    InvalidPassword,
    #[error("keyring structure is truncated or has invalid lengths")]
    Malformed,
    #[error("unsupported keyring format")]
    UnsupportedFormat,
    #[error("unsupported GNOME Keyring version or algorithm")]
    UnsupportedVersion,
    #[error("GNOME Keyring work factor is outside the bounded range")]
    WorkFactor,
    #[error("a required keyring companion is missing")]
    MissingCompanion,
    #[error("a keyring companion has an invalid bounded structure")]
    MalformedCompanion,
    #[error("GNOME Keyring password verification or integrity check failed")]
    Integrity,
    #[error("keyring item text is not valid UTF-8")]
    InvalidUtf8,
    #[error("secret lookup query is empty or exceeds its bound")]
    InvalidQuery,
    #[error("no matching keyring secret was found")]
    SecretNotFound,
    #[error("more than one keyring item matched the requested secret")]
    AmbiguousSecret,
}

pub fn identify_keyring_format(bytes: &[u8]) -> LinuxKeyringFormat {
    if bytes.starts_with(GNOME_MAGIC) {
        LinuxKeyringFormat::GnomeLegacy
    } else if bytes.starts_with(b"KWALLET\n\r\0\r\n") {
        LinuxKeyringFormat::KWallet
    } else {
        LinuxKeyringFormat::Unknown
    }
}

pub fn inspect_gnome_keyring(bytes: &[u8]) -> Result<GnomeKeyringMetadata, LinuxKeyringError> {
    Ok(parse_public(bytes)?.metadata)
}

pub fn decrypt_gnome_keyring(
    bytes: &[u8],
    password: &str,
) -> Result<DecryptedGnomeKeyring, LinuxKeyringError> {
    if password.len() > 1_024 || password.contains('\0') {
        return Err(LinuxKeyringError::InvalidPassword);
    }
    let public = parse_public(bytes)?;
    let mut digest = Zeroizing::new(Vec::with_capacity(password.len() + 8));
    digest.extend_from_slice(password.as_bytes());
    digest.extend_from_slice(&public.salt);
    let mut derived = Zeroizing::new(Sha256::digest(digest.as_slice()).to_vec());
    for _ in 1..public.metadata.hash_iterations {
        derived = Zeroizing::new(Sha256::digest(derived.as_slice()).to_vec());
    }
    let mut clear = Zeroizing::new(public.ciphertext.to_vec());
    cbc::Decryptor::<Aes128>::new_from_slices(&derived[..16], &derived[16..32])
        .map_err(|_| LinuxKeyringError::Malformed)?
        .decrypt_padded_mut::<NoPadding>(&mut clear)
        .map_err(|_| LinuxKeyringError::Malformed)?;
    if clear.len() < 16 {
        return Err(LinuxKeyringError::Malformed);
    }
    let expected = Md5::digest(&clear[16..]);
    if clear[..16].ct_eq(expected.as_slice()).unwrap_u8() != 1 {
        return Err(LinuxKeyringError::Integrity);
    }
    let mut reader = Reader::new(&clear[16..]);
    let mut items = Vec::with_capacity(public.item_headers.len());
    for header in public.item_headers {
        let display_name = reader.utf8_string()?;
        let secret = Zeroizing::new(reader.byte_array(MAX_SECRET_BYTES)?.unwrap_or_default());
        let created_at = reader.u64()?;
        let modified_at = reader.u64()?;
        let _reserved = reader.utf8_string()?;
        for _ in 0..4 {
            reader.reserved_u32()?;
        }
        let attributes = reader.attributes(true)?;
        let acl_count = reader.bounded_count(MAX_ACLS_PER_ITEM)?;
        for _ in 0..acl_count {
            let _allowed = reader.u32()?;
            let _display = reader.utf8_string()?;
            let _path = reader.utf8_string()?;
            let _reserved = reader.utf8_string()?;
            reader.reserved_u32()?;
        }
        items.push(GnomeKeyringItem {
            id: header.id,
            item_type: header.item_type,
            display_name,
            created_at,
            modified_at,
            attributes,
            secret,
        });
    }
    if reader.remaining().iter().any(|byte| *byte != 0) {
        return Err(LinuxKeyringError::Malformed);
    }
    Ok(DecryptedGnomeKeyring {
        metadata: public.metadata,
        items,
    })
}

struct ItemHeader {
    id: u32,
    item_type: u32,
}
struct ParsedPublic<'a> {
    metadata: GnomeKeyringMetadata,
    salt: [u8; 8],
    item_headers: Vec<ItemHeader>,
    ciphertext: &'a [u8],
}

fn parse_public(bytes: &[u8]) -> Result<ParsedPublic<'_>, LinuxKeyringError> {
    if bytes.len() > MAX_KEYRING_BYTES {
        return Err(LinuxKeyringError::InputTooLarge);
    }
    if identify_keyring_format(bytes) != LinuxKeyringFormat::GnomeLegacy {
        return Err(LinuxKeyringError::UnsupportedFormat);
    }
    let mut reader = Reader::new(bytes);
    reader.take(16)?;
    let major = reader.u8()?;
    let minor = reader.u8()?;
    let crypto = reader.u8()?;
    let hash = reader.u8()?;
    if major != 0 || minor != 0 || crypto != 0 || hash != 0 {
        return Err(LinuxKeyringError::UnsupportedVersion);
    }
    let name = reader.utf8_string()?;
    let created_at = reader.u64()?;
    let modified_at = reader.u64()?;
    let flags = reader.u32()?;
    let lock_timeout_seconds = reader.u32()?;
    let hash_iterations = reader.u32()?;
    if hash_iterations == 0 || hash_iterations > MAX_HASH_ITERATIONS {
        return Err(LinuxKeyringError::WorkFactor);
    }
    let salt: [u8; 8] = reader
        .take(8)?
        .try_into()
        .map_err(|_| LinuxKeyringError::Malformed)?;
    for _ in 0..4 {
        reader.reserved_u32()?;
    }
    let item_count = reader.bounded_count(MAX_ITEMS)?;
    let mut item_headers = Vec::with_capacity(item_count);
    for _ in 0..item_count {
        let id = reader.u32()?;
        let item_type = reader.u32()?;
        reader.hashed_attributes()?;
        item_headers.push(ItemHeader { id, item_type });
    }
    let encrypted_bytes = reader.u32()? as usize;
    if encrypted_bytes < 16 || !encrypted_bytes.is_multiple_of(16) {
        return Err(LinuxKeyringError::Malformed);
    }
    let ciphertext = reader.take(encrypted_bytes)?;
    if !reader.remaining().is_empty() {
        return Err(LinuxKeyringError::Malformed);
    }
    Ok(ParsedPublic {
        metadata: GnomeKeyringMetadata {
            name,
            created_at,
            modified_at,
            lock_on_idle: flags & 1 != 0,
            lock_after: flags & 2 != 0,
            lock_timeout_seconds,
            hash_iterations,
            item_count,
            encrypted_bytes,
        },
        salt,
        item_headers,
        ciphertext,
    })
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.offset..]
    }
    fn take(&mut self, length: usize) -> Result<&'a [u8], LinuxKeyringError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(LinuxKeyringError::Malformed)?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or(LinuxKeyringError::Malformed)?;
        self.offset = end;
        Ok(value)
    }
    fn u8(&mut self) -> Result<u8, LinuxKeyringError> {
        Ok(*self.take(1)?.first().unwrap())
    }
    fn u32(&mut self) -> Result<u32, LinuxKeyringError> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| LinuxKeyringError::Malformed)?,
        ))
    }
    fn u64(&mut self) -> Result<u64, LinuxKeyringError> {
        Ok((u64::from(self.u32()?) << 32) | u64::from(self.u32()?))
    }
    fn reserved_u32(&mut self) -> Result<(), LinuxKeyringError> {
        if self.u32()? != 0 {
            return Err(LinuxKeyringError::Malformed);
        }
        Ok(())
    }
    fn bounded_count(&mut self, maximum: usize) -> Result<usize, LinuxKeyringError> {
        let value = self.u32()? as usize;
        if value > maximum {
            return Err(LinuxKeyringError::Malformed);
        }
        Ok(value)
    }
    fn raw_string(&mut self, maximum: usize) -> Result<Option<Vec<u8>>, LinuxKeyringError> {
        let length = self.u32()?;
        if length == u32::MAX {
            return Ok(None);
        }
        let length = length as usize;
        if length > maximum {
            return Err(LinuxKeyringError::Malformed);
        }
        let bytes = self.take(length)?;
        if bytes.contains(&0) {
            return Err(LinuxKeyringError::Malformed);
        }
        Ok(Some(bytes.to_vec()))
    }
    fn utf8_string(&mut self) -> Result<Option<String>, LinuxKeyringError> {
        self.raw_string(MAX_STRING_BYTES)?
            .map(|bytes| String::from_utf8(bytes).map_err(|_| LinuxKeyringError::InvalidUtf8))
            .transpose()
    }
    fn byte_array(&mut self, maximum: usize) -> Result<Option<Vec<u8>>, LinuxKeyringError> {
        let length = self.u32()?;
        if length == u32::MAX {
            return Ok(None);
        }
        let length = length as usize;
        if length > maximum {
            return Err(LinuxKeyringError::Malformed);
        }
        Ok(Some(self.take(length)?.to_vec()))
    }
    fn hashed_attributes(&mut self) -> Result<(), LinuxKeyringError> {
        let count = self.bounded_count(MAX_ATTRIBUTES_PER_ITEM)?;
        for _ in 0..count {
            let _name = self.utf8_string()?;
            match self.u32()? {
                0 => {
                    self.take(16)?;
                }
                1 => {
                    self.u32()?;
                }
                _ => return Err(LinuxKeyringError::Malformed),
            }
        }
        Ok(())
    }
    fn attributes(&mut self, retain: bool) -> Result<Vec<KeyringAttribute>, LinuxKeyringError> {
        let count = self.bounded_count(MAX_ATTRIBUTES_PER_ITEM)?;
        let mut output = Vec::with_capacity(if retain { count } else { 0 });
        for _ in 0..count {
            let name = self.utf8_string()?;
            let kind = self.u32()?;
            let value = match kind {
                0 => KeyringAttributeValue::String(self.utf8_string()?.unwrap_or_default()),
                1 => KeyringAttributeValue::U32(self.u32()?),
                _ => return Err(LinuxKeyringError::Malformed),
            };
            if retain {
                output.push(KeyringAttribute { name, value });
            }
        }
        Ok(output)
    }
}
