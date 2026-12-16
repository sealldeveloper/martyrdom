use blowfish::Blowfish;
use cbc::cipher::{
    BlockDecrypt, BlockDecryptMut, KeyInit, KeyIvInit, block_padding::NoPadding,
    generic_array::GenericArray,
};
use pbkdf2::pbkdf2_hmac;
use sha1::{Digest as _, Sha1};
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{LinuxKeyringError, MAX_ITEMS, MAX_KEYRING_BYTES, MAX_SECRET_BYTES, MAX_STRING_BYTES};

const MAGIC: &[u8; 12] = b"KWALLET\n\r\0\r\n";
const MAX_FOLDERS: usize = 4_096;
const MAX_ENTRIES_PER_FOLDER: usize = 16_384;
const SALT_BYTES: usize = 56;
const PBKDF2_ITERATIONS: u32 = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KWalletCipher {
    BlowfishEcb,
    BlowfishCbc,
    Gpg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KWalletHash {
    LegacySha1,
    Pbkdf2Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KWalletMetadata {
    pub major_version: u8,
    pub minor_version: u8,
    pub cipher: KWalletCipher,
    pub hash: KWalletHash,
    pub folder_count: usize,
    pub indexed_entry_count: usize,
    pub encrypted_bytes: usize,
    pub requires_salt: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KWalletEntryType {
    Password,
    Stream,
    Map,
}

pub struct KWalletEntry {
    pub folder: String,
    pub key: String,
    pub entry_type: KWalletEntryType,
    value: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for KWalletEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KWalletEntry")
            .field("folder", &self.folder)
            .field("key", &self.key)
            .field("entry_type", &self.entry_type)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

impl KWalletEntry {
    pub fn value(&self) -> &[u8] {
        self.value.as_slice()
    }
}

pub struct DecryptedKWallet {
    pub metadata: KWalletMetadata,
    pub entries: Vec<KWalletEntry>,
}

impl core::fmt::Debug for DecryptedKWallet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecryptedKWallet")
            .field("metadata", &self.metadata)
            .field("entries", &self.entries)
            .finish()
    }
}

impl DecryptedKWallet {
    /// Select one exact, case-sensitive password-entry key. Folder names are not
    /// guessed because Chromium-family KWallet folder names changed across KDE
    /// and product versions. More than one exact key still fails closed.
    pub fn unique_password_by_key(
        &self,
        accepted_keys: &[&str],
    ) -> Result<Zeroizing<Vec<u8>>, LinuxKeyringError> {
        if accepted_keys.is_empty() || accepted_keys.len() > 64 {
            return Err(LinuxKeyringError::InvalidQuery);
        }
        let mut found = None;
        for entry in &self.entries {
            if entry.entry_type == KWalletEntryType::Password
                && accepted_keys.contains(&entry.key.as_str())
            {
                if found.is_some() {
                    return Err(LinuxKeyringError::AmbiguousSecret);
                }
                found = Some(Zeroizing::new(entry.value().to_vec()));
            }
        }
        found.ok_or(LinuxKeyringError::SecretNotFound)
    }
}

pub fn inspect_kwallet(bytes: &[u8]) -> Result<KWalletMetadata, LinuxKeyringError> {
    Ok(parse_public(bytes)?.metadata)
}

pub fn decrypt_kwallet(
    bytes: &[u8],
    password: &str,
    salt: Option<&[u8]>,
) -> Result<DecryptedKWallet, LinuxKeyringError> {
    if password.len() > 1_024 || password.contains('\0') {
        return Err(LinuxKeyringError::InvalidPassword);
    }
    let public = parse_public(bytes)?;
    if public.metadata.cipher == KWalletCipher::Gpg {
        return Err(LinuxKeyringError::UnsupportedVersion);
    }
    let key = match public.metadata.hash {
        KWalletHash::LegacySha1 => legacy_password_hash(password.as_bytes()),
        KWalletHash::Pbkdf2Sha512 => {
            let salt = salt.ok_or(LinuxKeyringError::MissingCompanion)?;
            if salt.len() != SALT_BYTES {
                return Err(LinuxKeyringError::MalformedCompanion);
            }
            let mut key = Zeroizing::new(vec![0u8; 56]);
            pbkdf2_hmac::<Sha512>(password.as_bytes(), salt, PBKDF2_ITERATIONS, &mut key);
            key
        }
    };
    let mut clear = Zeroizing::new(public.ciphertext.to_vec());
    match public.metadata.cipher {
        KWalletCipher::BlowfishCbc => {
            cbc::Decryptor::<Blowfish>::new_from_slices(key.as_slice(), &[0u8; 8])
                .map_err(|_| LinuxKeyringError::Malformed)?
                .decrypt_padded_mut::<NoPadding>(&mut clear)
                .map_err(|_| LinuxKeyringError::Malformed)?;
        }
        KWalletCipher::BlowfishEcb => {
            let cipher: Blowfish = Blowfish::new_from_slice(key.as_slice())
                .map_err(|_| LinuxKeyringError::Malformed)?;
            for block in clear.chunks_exact_mut(8) {
                cipher.decrypt_block(GenericArray::from_mut_slice(block));
            }
        }
        KWalletCipher::Gpg => unreachable!(),
    }
    if clear.len() < 32 || !clear.len().is_multiple_of(8) {
        return Err(LinuxKeyringError::Malformed);
    }
    let size = u32::from_be_bytes(
        clear[8..12]
            .try_into()
            .map_err(|_| LinuxKeyringError::Malformed)?,
    ) as usize;
    let data_end = 12usize
        .checked_add(size)
        .ok_or(LinuxKeyringError::Malformed)?;
    let hash_start = clear
        .len()
        .checked_sub(20)
        .ok_or(LinuxKeyringError::Malformed)?;
    if data_end > hash_start {
        return Err(LinuxKeyringError::Malformed);
    }
    let expected = Sha1::digest(&clear[12..data_end]);
    if expected.as_slice().ct_eq(&clear[hash_start..]).unwrap_u8() != 1 {
        return Err(LinuxKeyringError::Integrity);
    }
    let entries = parse_entries(&clear[12..data_end])?;
    if entries.len() != public.metadata.indexed_entry_count {
        return Err(LinuxKeyringError::Integrity);
    }
    Ok(DecryptedKWallet {
        metadata: public.metadata,
        entries,
    })
}

struct Public<'a> {
    metadata: KWalletMetadata,
    ciphertext: &'a [u8],
}

fn parse_public(bytes: &[u8]) -> Result<Public<'_>, LinuxKeyringError> {
    if bytes.len() > MAX_KEYRING_BYTES {
        return Err(LinuxKeyringError::InputTooLarge);
    }
    let mut reader = QtReader::new(bytes);
    if reader.take(12)? != MAGIC {
        return Err(LinuxKeyringError::UnsupportedFormat);
    }
    let major = reader.u8()?;
    let minor = reader.u8()?;
    let cipher = match reader.u8()? {
        0 => KWalletCipher::BlowfishEcb,
        2 => KWalletCipher::Gpg,
        3 => KWalletCipher::BlowfishCbc,
        _ => return Err(LinuxKeyringError::UnsupportedVersion),
    };
    let hash = match reader.u8()? {
        0 if cipher != KWalletCipher::Gpg => KWalletHash::LegacySha1,
        2 if cipher != KWalletCipher::Gpg => KWalletHash::Pbkdf2Sha512,
        0 if cipher == KWalletCipher::Gpg => KWalletHash::LegacySha1,
        _ => return Err(LinuxKeyringError::UnsupportedVersion),
    };
    if major != 0 || minor > 1 {
        return Err(LinuxKeyringError::UnsupportedVersion);
    }
    if cipher == KWalletCipher::Gpg {
        return Ok(Public {
            metadata: KWalletMetadata {
                major_version: major,
                minor_version: minor,
                cipher,
                hash,
                folder_count: 0,
                indexed_entry_count: 0,
                encrypted_bytes: reader.remaining().len(),
                requires_salt: false,
            },
            ciphertext: reader.remaining(),
        });
    }
    if (minor == 1) != (hash == KWalletHash::Pbkdf2Sha512) {
        return Err(LinuxKeyringError::UnsupportedVersion);
    }
    let folder_count = reader.bounded_count(MAX_FOLDERS)?;
    let mut indexed_entry_count = 0usize;
    for _ in 0..folder_count {
        reader.take(16)?;
        let count = reader.bounded_count(MAX_ENTRIES_PER_FOLDER)?;
        indexed_entry_count = indexed_entry_count
            .checked_add(count)
            .ok_or(LinuxKeyringError::Malformed)?;
        if indexed_entry_count > MAX_ITEMS {
            return Err(LinuxKeyringError::Malformed);
        }
        reader.take(count.checked_mul(16).ok_or(LinuxKeyringError::Malformed)?)?;
    }
    let ciphertext = reader.remaining();
    if ciphertext.len() < 32 || !ciphertext.len().is_multiple_of(8) {
        return Err(LinuxKeyringError::Malformed);
    }
    Ok(Public {
        metadata: KWalletMetadata {
            major_version: major,
            minor_version: minor,
            cipher,
            hash,
            folder_count,
            indexed_entry_count,
            encrypted_bytes: ciphertext.len(),
            requires_salt: hash == KWalletHash::Pbkdf2Sha512,
        },
        ciphertext,
    })
}

fn parse_entries(bytes: &[u8]) -> Result<Vec<KWalletEntry>, LinuxKeyringError> {
    let mut reader = QtReader::new(bytes);
    let mut output = Vec::new();
    while !reader.remaining().is_empty() {
        if output.len() >= MAX_ITEMS {
            return Err(LinuxKeyringError::Malformed);
        }
        let folder = reader.qstring()?.ok_or(LinuxKeyringError::Malformed)?;
        let count = reader.bounded_count(MAX_ENTRIES_PER_FOLDER)?;
        for _ in 0..count {
            if output.len() >= MAX_ITEMS {
                return Err(LinuxKeyringError::Malformed);
            }
            let key = reader.qstring()?.ok_or(LinuxKeyringError::Malformed)?;
            let entry_type = match reader.i32()? {
                1 => KWalletEntryType::Password,
                2 => KWalletEntryType::Stream,
                3 => KWalletEntryType::Map,
                _ => return Err(LinuxKeyringError::Malformed),
            };
            let value = Zeroizing::new(reader.qbytearray(MAX_SECRET_BYTES)?.unwrap_or_default());
            output.push(KWalletEntry {
                folder: folder.clone(),
                key,
                entry_type,
                value,
            });
        }
    }
    Ok(output)
}

fn legacy_password_hash(password: &[u8]) -> Zeroizing<Vec<u8>> {
    let chunks = password.chunks(16).take(4).collect::<Vec<_>>();
    let chunks = if chunks.is_empty() {
        vec![&[][..]]
    } else {
        chunks
    };
    let mut blocks = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let mut digest = Sha1::digest(chunk).to_vec();
        for _ in 1..2_000 {
            digest = Sha1::digest(&digest).to_vec();
        }
        blocks.push(Zeroizing::new(digest));
    }
    let mut output = Zeroizing::new(Vec::new());
    match blocks.len() {
        1 => output.extend_from_slice(&blocks[0]),
        2 => {
            output.extend_from_slice(&blocks[0]);
            output.extend_from_slice(&blocks[1]);
        }
        3 => {
            output.extend_from_slice(&blocks[0]);
            output.extend_from_slice(&blocks[1]);
            output.extend_from_slice(&blocks[2][..16]);
        }
        _ => {
            for block in &blocks[..4] {
                output.extend_from_slice(&block[..14]);
            }
        }
    }
    output
}

struct QtReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> QtReader<'a> {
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
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, LinuxKeyringError> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| LinuxKeyringError::Malformed)?,
        ))
    }
    fn i32(&mut self) -> Result<i32, LinuxKeyringError> {
        Ok(i32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| LinuxKeyringError::Malformed)?,
        ))
    }
    fn bounded_count(&mut self, max: usize) -> Result<usize, LinuxKeyringError> {
        let n = self.u32()? as usize;
        if n > max {
            Err(LinuxKeyringError::Malformed)
        } else {
            Ok(n)
        }
    }
    fn qbytearray(&mut self, max: usize) -> Result<Option<Vec<u8>>, LinuxKeyringError> {
        let n = self.u32()?;
        if n == u32::MAX {
            return Ok(None);
        }
        let n = n as usize;
        if n > max {
            return Err(LinuxKeyringError::Malformed);
        }
        Ok(Some(self.take(n)?.to_vec()))
    }
    fn qstring(&mut self) -> Result<Option<String>, LinuxKeyringError> {
        let n = self.u32()?;
        if n == u32::MAX {
            return Ok(None);
        }
        let n = n as usize;
        if n > MAX_STRING_BYTES || !n.is_multiple_of(2) {
            return Err(LinuxKeyringError::Malformed);
        }
        let bytes = self.take(n)?;
        let units = bytes
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect::<Vec<_>>();
        String::from_utf16(&units)
            .map(Some)
            .map_err(|_| LinuxKeyringError::InvalidUtf8)
    }
}
