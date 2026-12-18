//! 7zAES (method ID `06 F1 07 01`) property parsing, SHA-256 iterated KDF, and
//! streaming AES-256-CBC decryption.

use std::io::{self, ErrorKind, Read};
use std::sync::atomic::{AtomicBool, Ordering};

use aes::Aes256;
use aes::cipher::{BlockDecryptMut, KeyIvInit, generic_array::GenericArray};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Hard DoS ceiling on 7zAES KDF `num_cycles_power` (`2^24 = 16,777,216` SHA-256 iterations).
pub const MAX_KDF_CYCLES_POWER: u8 = 24;

/// Check cooperative cancellation every 4096 KDF iterations.
const KDF_CANCEL_CHECK_MASK: u64 = 0x0FFF;

type Aes256CbcDec = cbc::Decryptor<Aes256>;

/// Parsed 7zAES coder properties (`06 F1 07 01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SevenZAesProperties {
    pub num_cycles_power: u8,
    pub has_salt: bool,
    pub has_iv: bool,
    pub salt: Vec<u8>,
    pub iv: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidProperties,
    KdfWorkFactorExceeded,
    Cancelled,
}

impl SevenZAesProperties {
    /// Parse 7zAES coder properties bytes per the 7-Zip specification.
    pub fn parse(props: &[u8]) -> Result<Self, CryptoError> {
        if props.is_empty() {
            return Err(CryptoError::InvalidProperties);
        }
        let b0 = props[0];
        let num_cycles_power = b0 & 0x3F;
        let has_salt = (b0 & 0x80) != 0;
        let has_iv = (b0 & 0x40) != 0;

        if !has_salt && !has_iv {
            if props.len() != 1 {
                return Err(CryptoError::InvalidProperties);
            }
            return Ok(Self {
                num_cycles_power,
                has_salt,
                has_iv,
                salt: Vec::new(),
                iv: [0u8; 16],
            });
        }

        if props.len() < 2 {
            return Err(CryptoError::InvalidProperties);
        }
        let b1 = props[1];
        let salt_size = usize::from((b0 >> 7) & 1) + usize::from(b1 >> 4);
        let iv_size = usize::from((b0 >> 6) & 1) + usize::from(b1 & 0x0F);

        if salt_size > 16 || iv_size > 16 || props.len() != 2 + salt_size + iv_size {
            return Err(CryptoError::InvalidProperties);
        }

        let salt = props[2..2 + salt_size].to_vec();
        let mut iv = [0u8; 16];
        iv[..iv_size].copy_from_slice(&props[2 + salt_size..2 + salt_size + iv_size]);

        Ok(Self {
            num_cycles_power,
            has_salt,
            has_iv,
            salt,
            iv,
        })
    }

    /// Derive the 32-byte AES-256 key using 7zAES's iterated SHA-256 KDF.
    ///
    /// Enforces `num_cycles_power <= MAX_KDF_CYCLES_POWER` (24 = 16,777,216 iterations)
    /// and checks cooperative cancellation every 4096 iterations.
    pub fn derive_key(
        &self,
        password: &str,
        cancel: &AtomicBool,
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        if self.num_cycles_power > MAX_KDF_CYCLES_POWER {
            return Err(CryptoError::KdfWorkFactorExceeded);
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(CryptoError::Cancelled);
        }

        let mut pw_utf16le = Zeroizing::new(Vec::with_capacity(password.len().saturating_mul(2)));
        for unit in password.encode_utf16() {
            pw_utf16le.extend_from_slice(&unit.to_le_bytes());
        }

        let iterations = 1u64 << u32::from(self.num_cycles_power);
        let mut hasher = Sha256::new();
        for counter in 0..iterations {
            if (counter & KDF_CANCEL_CHECK_MASK) == 0 && cancel.load(Ordering::Relaxed) {
                return Err(CryptoError::Cancelled);
            }
            if !self.salt.is_empty() {
                hasher.update(&self.salt);
            }
            hasher.update(&*pw_utf16le);
            hasher.update(counter.to_le_bytes());
        }

        let digest = hasher.finalize();
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&digest);
        Ok(key)
    }
}

/// Streaming AES-256-CBC decryptor (no padding removal; truncated to exact coder unpack size).
pub struct Aes256CbcReader<R: Read> {
    decryptor: Aes256CbcDec,
    inner: R,
    remaining_out: u64,
    buf: Zeroizing<[u8; 4096]>,
    pos: usize,
    len: usize,
    eof: bool,
}

impl<R: Read> Aes256CbcReader<R> {
    pub fn new(inner: R, key: &[u8; 32], iv: &[u8; 16], unpack_size: u64) -> Self {
        let decryptor = Aes256CbcDec::new(key.into(), iv.into());
        Self {
            decryptor,
            inner,
            remaining_out: unpack_size,
            buf: Zeroizing::new([0u8; 4096]),
            pos: 0,
            len: 0,
            eof: false,
        }
    }

    fn fill_buffer(&mut self) -> io::Result<()> {
        let mut filled = 0usize;
        while filled < self.buf.len() {
            match self.inner.read(&mut self.buf[filled..]) {
                Ok(0) => {
                    self.eof = true;
                    break;
                }
                Ok(n) => filled += n,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        if filled == 0 {
            self.pos = 0;
            self.len = 0;
            return Ok(());
        }
        if filled % 16 != 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "7zAES ciphertext length is not a multiple of 16 bytes",
            ));
        }
        for block in self.buf[..filled].chunks_exact_mut(16) {
            self.decryptor
                .decrypt_block_mut(GenericArray::from_mut_slice(block));
        }
        self.pos = 0;
        self.len = filled;
        Ok(())
    }
}

impl<R: Read> Read for Aes256CbcReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() || self.remaining_out == 0 {
            return Ok(0);
        }
        if self.pos >= self.len {
            if self.eof {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "truncated 7zAES ciphertext stream",
                ));
            }
            self.fill_buffer()?;
            if self.len == 0 {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "truncated 7zAES ciphertext stream",
                ));
            }
        }
        let available = (self.len - self.pos)
            .min(self.remaining_out.min(usize::MAX as u64) as usize)
            .min(dst.len());
        dst[..available].copy_from_slice(&self.buf[self.pos..self.pos + available]);
        self.pos += available;
        self.remaining_out -= available as u64;
        Ok(available)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockEncryptMut;

    #[test]
    fn parses_minimal_no_salt_no_iv_props() {
        let props = SevenZAesProperties::parse(&[19]).unwrap();
        assert_eq!(props.num_cycles_power, 19);
        assert!(!props.has_salt);
        assert!(!props.has_iv);
        assert!(props.salt.is_empty());
        assert_eq!(props.iv, [0u8; 16]);
        assert_eq!(
            SevenZAesProperties::parse(&[19, 0]),
            Err(CryptoError::InvalidProperties)
        );
    }

    #[test]
    fn parses_salt_and_iv_props() {
        // has_salt=1, has_iv=1, power=10; b1 = ((4-1) << 4) | (8-1) = 0x37 -> salt=4, iv=8
        let mut raw = vec![0xC0 | 10, 0x37];
        raw.extend_from_slice(&[1, 2, 3, 4]);
        raw.extend_from_slice(&[10, 11, 12, 13, 14, 15, 16, 17]);
        let props = SevenZAesProperties::parse(&raw).unwrap();
        assert_eq!(props.num_cycles_power, 10);
        assert_eq!(props.salt, vec![1, 2, 3, 4]);
        assert_eq!(
            props.iv,
            [10, 11, 12, 13, 14, 15, 16, 17, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn enforces_kdf_power_cap_and_cancellation() {
        let too_high = SevenZAesProperties::parse(&[25]).unwrap();
        assert_eq!(
            too_high.derive_key("pw", &AtomicBool::new(false)),
            Err(CryptoError::KdfWorkFactorExceeded)
        );
        let cancelled = AtomicBool::new(true);
        let ok = SevenZAesProperties::parse(&[10]).unwrap();
        assert_eq!(ok.derive_key("pw", &cancelled), Err(CryptoError::Cancelled));
    }

    #[test]
    fn streaming_cbc_roundtrip_and_unaligned_rejection() {
        let props = SevenZAesProperties::parse(&[0x40 | 4, 0x07, 1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let key = props.derive_key("secret", &AtomicBool::new(false)).unwrap();
        let plaintext = b"hello 7zAES world! non-block-aligned payload";
        let padded_len = plaintext.len().div_ceil(16) * 16;
        let mut ct = vec![0u8; padded_len];
        ct[..plaintext.len()].copy_from_slice(plaintext);
        let mut enc = cbc::Encryptor::<Aes256>::new((&*key).into(), (&props.iv).into());
        for block in ct.chunks_exact_mut(16) {
            enc.encrypt_block_mut(GenericArray::from_mut_slice(block));
        }

        let mut reader = Aes256CbcReader::new(&ct[..], &key, &props.iv, plaintext.len() as u64);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, plaintext);

        // Unaligned ciphertext must fail.
        let mut bad_reader =
            Aes256CbcReader::new(&ct[..15], &key, &props.iv, plaintext.len() as u64);
        let mut bad_out = Vec::new();
        assert!(bad_reader.read_to_end(&mut bad_out).is_err());
    }
}
