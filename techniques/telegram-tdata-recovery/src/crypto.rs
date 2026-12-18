//! Pure-Rust Telegram Desktop (`tdesktop`) cryptographic primitives and container parsing.
//!
//! Implements:
//! - TDF$ container parsing with mandatory constant-time MD5 integrity verification.
//! - Strictly bounded big-endian Qt `QDataStream` (`QByteArray`, `QString`, integer) reading.
//! - Telegram Desktop local passcode KDF (`CreateLocalKey`: SHA-512 prehash + PBKDF2-HMAC-SHA512
//!   into 256 bytes, direct PBKDF2-HMAC-SHA512 into 256 bytes, and bounded legacy PBKDF2-HMAC-SHA1).
//! - `prepareAES_oldMTP` (`x = 8`, local storage direction) key/IV expansion.
//! - AES-256-IGE encryption and decryption over `aes::Aes256`.
//! - Authenticated local decryption (`decrypt_local`) verifying `SHA1(plaintext)[0..16] == msg_key`
//!   in constant time.
//! - Telegram account folder/file name derivation (`ToFilePart(MD5("data" | "data#N"))`).

use aes::{
    Aes256,
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray},
};
use md5::{Digest, Md5};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use sha2::Sha512;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Four-byte TDF container magic.
pub const TDF_MAGIC: &[u8; 4] = b"TDF$";
/// Minimum valid TDF file length: 4-byte magic + 4-byte version + 16-byte trailing MD5.
pub const TDF_MIN_BYTES: usize = 24;
/// Length of a Telegram Desktop local / MTProto auth key in bytes.
pub const LOCAL_KEY_LEN: usize = 256;
/// Modern Telegram Desktop PBKDF2 iteration count for non-empty passcodes.
pub const PBKDF2_STRONG_ITERATIONS: u32 = 100_000;
/// Legacy Telegram Desktop PBKDF2-HMAC-SHA1 iteration count for non-empty passcodes.
pub const PBKDF2_LEGACY_ITERATIONS: u32 = 4_000;
/// Iteration count when passcode is empty (default unlocked `tdata`).
pub const PBKDF2_EMPTY_ITERATIONS: u32 = 1;
/// Maximum accepted salt length in bytes.
pub const MAX_SALT_BYTES: usize = 256;
/// Telegram Desktop local encryption `prepareAES_oldMTP` offset (`send = false` -> `x = 8`).
const OLDMTP_LOCAL_OFFSET: usize = 8;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("TDF container is malformed or truncated")]
    MalformedTdf,
    #[error("TDF container MD5 integrity verification failed")]
    TdfIntegrityFailed,
    #[error("Qt data stream is malformed or out of bounds")]
    MalformedStream,
    #[error("invalid salt parameters")]
    InvalidSalt,
    #[error("invalid AES-256-IGE block length")]
    InvalidBlockLength,
    #[error("encrypted local payload authentication failed")]
    AuthenticationFailed,
    #[error("decrypted local payload length prefix is invalid")]
    InvalidPayloadLength,
}

/// Verified view of a Telegram Desktop `TDF$` container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TdfFile<'a> {
    pub version: u32,
    pub payload: &'a [u8],
}

/// Parses and strictly authenticates a `TDF$` container before exposing its payload.
///
/// Format: `[b"TDF$": 4B][version: u32 LE][payload][md5: 16B]`
/// Verification: `MD5(payload || (payload.len() as u32 LE) || version_le || b"TDF$") == md5`.
pub fn parse_tdf(bytes: &[u8]) -> Result<TdfFile<'_>, CryptoError> {
    if bytes.len() < TDF_MIN_BYTES || &bytes[..4] != TDF_MAGIC {
        return Err(CryptoError::MalformedTdf);
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let payload_end = bytes.len() - 16;
    let payload = &bytes[8..payload_end];
    let trailing_md5 = &bytes[payload_end..];
    let payload_len = u32::try_from(payload.len()).map_err(|_| CryptoError::MalformedTdf)?;

    let mut hasher = Md5::new();
    hasher.update(payload);
    hasher.update(payload_len.to_le_bytes());
    hasher.update(version.to_le_bytes());
    hasher.update(TDF_MAGIC);
    let computed = hasher.finalize();

    if !bool::from(computed.as_slice().ct_eq(trailing_md5)) {
        return Err(CryptoError::TdfIntegrityFailed);
    }

    Ok(TdfFile { version, payload })
}

/// Encodes a payload into a valid `TDF$` container with its trailing MD5 digest.
pub fn encode_tdf(version: u32, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let payload_len = u32::try_from(payload.len()).map_err(|_| CryptoError::MalformedTdf)?;
    let mut hasher = Md5::new();
    hasher.update(payload);
    hasher.update(payload_len.to_le_bytes());
    hasher.update(version.to_le_bytes());
    hasher.update(TDF_MAGIC);
    let digest = hasher.finalize();

    let mut out = Vec::with_capacity(TDF_MIN_BYTES + payload.len());
    out.extend_from_slice(TDF_MAGIC);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&digest);
    Ok(out)
}

/// Strictly bounded big-endian Qt `QDataStream` reader.
#[derive(Debug, Clone)]
pub struct QtReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> QtReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining_slice(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], CryptoError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(CryptoError::MalformedStream)?;
        if end > self.data.len() {
            return Err(CryptoError::MalformedStream);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_u32(&mut self) -> Result<u32, CryptoError> {
        let b = self.read_exact(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_i32(&mut self) -> Result<i32, CryptoError> {
        let b = self.read_exact(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_u64(&mut self) -> Result<u64, CryptoError> {
        let b = self.read_exact(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn read_i64(&mut self) -> Result<i64, CryptoError> {
        let b = self.read_exact(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Reads a Qt `QByteArray`: big-endian `u32` length (`0xFFFFFFFF` = null/empty).
    pub fn read_qbytearray(&mut self) -> Result<&'a [u8], CryptoError> {
        let len = self.read_u32()?;
        if len == u32::MAX {
            return Ok(&[]);
        }
        self.read_exact(len as usize)
    }

    /// Reads a Qt `QString`: big-endian `u32` byte length (`0xFFFFFFFF` = null/empty)
    /// followed by UTF-16BE code units.
    pub fn read_qstring(&mut self, max_bytes: usize) -> Result<String, CryptoError> {
        let byte_len = self.read_u32()?;
        if byte_len == u32::MAX {
            return Ok(String::new());
        }
        let byte_len = byte_len as usize;
        if byte_len > max_bytes || !byte_len.is_multiple_of(2) {
            return Err(CryptoError::MalformedStream);
        }
        let raw = self.read_exact(byte_len)?;
        let iter = raw
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]));
        let mut out = String::with_capacity(byte_len / 2);
        for decoded in char::decode_utf16(iter) {
            out.push(decoded.map_err(|_| CryptoError::MalformedStream)?);
        }
        Ok(out)
    }
}

/// Appends a Qt `QByteArray` (big-endian `u32` length prefix + raw bytes) to `out`.
pub fn write_qbytearray(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("QByteArray length fits u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Appends a Qt null `QByteArray` (`0xFFFFFFFF`) to `out`.
pub fn write_null_qbytearray(out: &mut Vec<u8>) {
    out.extend_from_slice(&u32::MAX.to_be_bytes());
}

/// Appends a Qt `QString` (big-endian `u32` byte length + UTF-16BE units) to `out`.
pub fn write_qstring(out: &mut Vec<u8>, text: &str) {
    let units: Vec<u16> = text.encode_utf16().collect();
    let byte_len = u32::try_from(units.len() * 2).expect("QString length fits u32");
    out.extend_from_slice(&byte_len.to_be_bytes());
    for unit in units {
        out.extend_from_slice(&unit.to_be_bytes());
    }
}

/// Supported Telegram Desktop passcode KDF variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfVariant {
    /// Modern `tdesktop` `CreateLocalKey`:
    /// `PBKDF2-HMAC-SHA512(SHA512(salt || passcode || salt), salt, 1 | 100_000) -> 256B`.
    TdesktopPbkdf2Sha512,
    /// Direct `PBKDF2-HMAC-SHA512(passcode, salt, 1 | 100_000) -> 256B`.
    DirectPbkdf2Sha512,
    /// Legacy pre-2018 `tdesktop` `CreateLegacyLocalKey`:
    /// `PBKDF2-HMAC-SHA1(passcode, salt, 1 | 4_000) -> 256B`.
    LegacyPbkdf2Sha1,
}

impl KdfVariant {
    pub const ALL: [Self; 3] = [
        Self::TdesktopPbkdf2Sha512,
        Self::DirectPbkdf2Sha512,
        Self::LegacyPbkdf2Sha1,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::TdesktopPbkdf2Sha512 => "tdesktop_pbkdf2_sha512",
            Self::DirectPbkdf2Sha512 => "pbkdf2_sha512",
            Self::LegacyPbkdf2Sha1 => "tdesktop_legacy_pbkdf2_sha1",
        }
    }
}

/// Derives a 256-byte Telegram local passcode key using the requested KDF variant.
pub fn derive_passcode_key(
    passcode: &[u8],
    salt: &[u8],
    variant: KdfVariant,
) -> Result<Zeroizing<[u8; LOCAL_KEY_LEN]>, CryptoError> {
    if salt.is_empty() || salt.len() > MAX_SALT_BYTES {
        return Err(CryptoError::InvalidSalt);
    }
    let mut out = Zeroizing::new([0u8; LOCAL_KEY_LEN]);
    match variant {
        KdfVariant::TdesktopPbkdf2Sha512 => {
            let iterations = if passcode.is_empty() {
                PBKDF2_EMPTY_ITERATIONS
            } else {
                PBKDF2_STRONG_ITERATIONS
            };
            let mut hasher = Sha512::new();
            hasher.update(salt);
            hasher.update(passcode);
            hasher.update(salt);
            let mut prehash = Zeroizing::new([0u8; 64]);
            prehash.copy_from_slice(&hasher.finalize());
            pbkdf2_hmac::<Sha512>(&prehash[..], salt, iterations, &mut out[..]);
        }
        KdfVariant::DirectPbkdf2Sha512 => {
            let iterations = if passcode.is_empty() {
                PBKDF2_EMPTY_ITERATIONS
            } else {
                PBKDF2_STRONG_ITERATIONS
            };
            pbkdf2_hmac::<Sha512>(passcode, salt, iterations, &mut out[..]);
        }
        KdfVariant::LegacyPbkdf2Sha1 => {
            let iterations = if passcode.is_empty() {
                PBKDF2_EMPTY_ITERATIONS
            } else {
                PBKDF2_LEGACY_ITERATIONS
            };
            pbkdf2_hmac::<Sha1>(passcode, salt, iterations, &mut out[..]);
        }
    }
    Ok(out)
}

/// Telegram Desktop `prepareAES_oldMTP` with `send = false` (`x = 8`), used for local storage.
///
/// Produces `(aes_key: 32B, aes_iv: 32B)` from a 256-byte auth key and 16-byte `msg_key`.
pub fn prepare_aes_oldmtp(
    auth_key: &[u8; LOCAL_KEY_LEN],
    msg_key: &[u8; 16],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let x = OLDMTP_LOCAL_OFFSET;

    let mut sha1_a = Zeroizing::new([0u8; 20]);
    {
        let mut h = Sha1::new();
        h.update(msg_key);
        h.update(&auth_key[x..x + 32]);
        sha1_a.copy_from_slice(&h.finalize());
    }

    let mut sha1_b = Zeroizing::new([0u8; 20]);
    {
        let mut h = Sha1::new();
        h.update(&auth_key[x + 32..x + 48]);
        h.update(msg_key);
        h.update(&auth_key[x + 48..x + 64]);
        sha1_b.copy_from_slice(&h.finalize());
    }

    let mut sha1_c = Zeroizing::new([0u8; 20]);
    {
        let mut h = Sha1::new();
        h.update(&auth_key[x + 64..x + 96]);
        h.update(msg_key);
        sha1_c.copy_from_slice(&h.finalize());
    }

    let mut sha1_d = Zeroizing::new([0u8; 20]);
    {
        let mut h = Sha1::new();
        h.update(msg_key);
        h.update(&auth_key[x + 96..x + 128]);
        sha1_d.copy_from_slice(&h.finalize());
    }

    let mut aes_key = Zeroizing::new([0u8; 32]);
    aes_key[0..8].copy_from_slice(&sha1_a[0..8]);
    aes_key[8..20].copy_from_slice(&sha1_b[8..20]);
    aes_key[20..32].copy_from_slice(&sha1_c[4..16]);

    let mut aes_iv = Zeroizing::new([0u8; 32]);
    aes_iv[0..12].copy_from_slice(&sha1_a[8..20]);
    aes_iv[12..20].copy_from_slice(&sha1_b[0..8]);
    aes_iv[20..24].copy_from_slice(&sha1_c[16..20]);
    aes_iv[24..32].copy_from_slice(&sha1_d[0..8]);

    (aes_key, aes_iv)
}

/// Pure-Rust AES-256-IGE decryption matching OpenSSL `AES_ige_encrypt(..., AES_DECRYPT)`.
///
/// `iv[0..16]` is `C_prev` and `iv[16..32]` is `P_prev`.
/// For each 16-byte ciphertext block `C_i`:
/// `P_i = AES_256_DEC(C_i ^ P_prev) ^ C_prev`, then `C_prev = C_i`, `P_prev = P_i`.
pub fn aes256_ige_decrypt(
    ciphertext: &[u8],
    key: &[u8; 32],
    iv: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(CryptoError::InvalidBlockLength);
    }
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut c_prev = Zeroizing::new([0u8; 16]);
    let mut p_prev = Zeroizing::new([0u8; 16]);
    c_prev.copy_from_slice(&iv[0..16]);
    p_prev.copy_from_slice(&iv[16..32]);

    let mut out = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    let mut block_buf = [0u8; 16];
    for c_block in ciphertext.chunks_exact(16) {
        for i in 0..16 {
            block_buf[i] = c_block[i] ^ p_prev[i];
        }
        let block = GenericArray::from_mut_slice(&mut block_buf);
        cipher.decrypt_block(block);
        for i in 0..16 {
            block_buf[i] ^= c_prev[i];
        }
        out.extend_from_slice(&block_buf);
        c_prev.copy_from_slice(c_block);
        p_prev.copy_from_slice(&block_buf);
    }
    block_buf.zeroize();
    Ok(out)
}

/// Pure-Rust AES-256-IGE encryption matching OpenSSL `AES_ige_encrypt(..., AES_ENCRYPT)`.
///
/// `iv[0..16]` is `C_prev` and `iv[16..32]` is `P_prev`.
/// For each 16-byte plaintext block `P_i`:
/// `C_i = AES_256_ENC(P_i ^ C_prev) ^ P_prev`, then `C_prev = C_i`, `P_prev = P_i`.
pub fn aes256_ige_encrypt(
    plaintext: &[u8],
    key: &[u8; 32],
    iv: &[u8; 32],
) -> Result<Vec<u8>, CryptoError> {
    if plaintext.is_empty() || !plaintext.len().is_multiple_of(16) {
        return Err(CryptoError::InvalidBlockLength);
    }
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut c_prev = Zeroizing::new([0u8; 16]);
    let mut p_prev = Zeroizing::new([0u8; 16]);
    c_prev.copy_from_slice(&iv[0..16]);
    p_prev.copy_from_slice(&iv[16..32]);

    let mut out = Vec::with_capacity(plaintext.len());
    let mut block_buf = [0u8; 16];
    for p_block in plaintext.chunks_exact(16) {
        for i in 0..16 {
            block_buf[i] = p_block[i] ^ c_prev[i];
        }
        let block = GenericArray::from_mut_slice(&mut block_buf);
        cipher.encrypt_block(block);
        for i in 0..16 {
            block_buf[i] ^= p_prev[i];
        }
        out.extend_from_slice(&block_buf);
        c_prev.copy_from_slice(&block_buf);
        p_prev.copy_from_slice(p_block);
    }
    block_buf.zeroize();
    Ok(out)
}

/// Authenticated Telegram Desktop local decryption (`Storage::Details::DecryptLocal`).
///
/// Expects `encrypted = [msg_key: 16B][ciphertext]` where `ciphertext.len() >= 16` and is a
/// multiple of 16. Verifies `SHA1(plaintext)[0..16] == msg_key` in constant time before parsing
/// the little-endian `u32` `data_len` prefix (`4 <= data_len <= plaintext.len()`).
pub fn decrypt_local(
    encrypted: &[u8],
    auth_key: &[u8; LOCAL_KEY_LEN],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if encrypted.len() < 32 || !(encrypted.len() - 16).is_multiple_of(16) {
        return Err(CryptoError::InvalidBlockLength);
    }
    let mut msg_key = [0u8; 16];
    msg_key.copy_from_slice(&encrypted[0..16]);
    let ciphertext = &encrypted[16..];

    let (aes_key, aes_iv) = prepare_aes_oldmtp(auth_key, &msg_key);
    let plaintext = aes256_ige_decrypt(ciphertext, &aes_key, &aes_iv)?;

    let mut digest = Zeroizing::new([0u8; 20]);
    digest.copy_from_slice(&Sha1::digest(&plaintext[..]));
    if !bool::from(digest[0..16].ct_eq(&msg_key)) {
        return Err(CryptoError::AuthenticationFailed);
    }

    let data_len =
        u32::from_le_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]) as usize;
    if data_len < 4 || data_len > plaintext.len() {
        return Err(CryptoError::InvalidPayloadLength);
    }
    Ok(Zeroizing::new(plaintext[4..data_len].to_vec()))
}

/// Authenticated Telegram Desktop local encryption (`Storage::Details::EncryptLocal`).
///
/// Prepends `data_len = (data.len() + 4) as u32 LE`, pads to a 16-byte multiple, computes
/// `msg_key = SHA1(plaintext)[0..16]`, encrypts with AES-256-IGE, and returns `msg_key || ct`.
pub fn encrypt_local(
    data: &[u8],
    auth_key: &[u8; LOCAL_KEY_LEN],
    padding_seed: u8,
) -> Result<Vec<u8>, CryptoError> {
    let data_len = data
        .len()
        .checked_add(4)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(CryptoError::InvalidPayloadLength)?;
    let full_len = (data_len as usize).div_ceil(16) * 16;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(full_len));
    plaintext.extend_from_slice(&data_len.to_le_bytes());
    plaintext.extend_from_slice(data);
    let mut pad_byte = padding_seed;
    while plaintext.len() < full_len {
        pad_byte = pad_byte.wrapping_mul(31).wrapping_add(17);
        plaintext.push(pad_byte);
    }

    let mut digest = Zeroizing::new([0u8; 20]);
    digest.copy_from_slice(&Sha1::digest(&plaintext[..]));
    let mut msg_key = [0u8; 16];
    msg_key.copy_from_slice(&digest[0..16]);

    let (aes_key, aes_iv) = prepare_aes_oldmtp(auth_key, &msg_key);
    let ciphertext = aes256_ige_encrypt(&plaintext, &aes_key, &aes_iv)?;

    let mut out = Vec::with_capacity(16 + ciphertext.len());
    out.extend_from_slice(&msg_key);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Computes Telegram Desktop's 16-hex account data name from an account index.
///
/// Account 0 -> `"data"` -> `"D877F783D5D3EF8C"`,
/// Account 1 -> `"data#2"` -> `"A7FDF864FBC10B77"`,
/// Account 2 -> `"data#3"` -> `"F8806DD0C461824F"`, etc.
pub fn account_data_name(account_index: u32) -> String {
    let raw = if account_index == 0 {
        "data".to_owned()
    } else {
        format!("data#{}", account_index.saturating_add(1))
    };
    let digest = Md5::digest(raw.as_bytes());
    let key = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    to_file_part(key)
}

/// Matches `tdesktop`'s `Storage::Details::ToFilePart(FileKey val)`.
pub fn to_file_part(mut val: u64) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(16);
    for _ in 0..16 {
        out.push(HEX[(val & 0x0F) as usize] as char);
        val >>= 4;
    }
    out
}

/// Returns true if `s` is exactly 16 ASCII hex digits.
pub fn is_hex16(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
