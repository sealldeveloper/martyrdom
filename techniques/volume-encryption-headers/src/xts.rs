//! Pure-Rust IEEE 1619 AES-XTS and LUKS sector cipher primitives.
//!
//! Implements IEEE Std 1619-2007 AES-256-XTS and AES-128-XTS over `aes::Aes256`
//! and `aes::Aes128`, plus AES-CBC-ESSIV (SHA-256) and AES-CBC-plain64/plain
//! for LUKS1/LUKS2 keyslot decryption.

use aes::{
    Aes128, Aes256,
    cipher::{BlockDecrypt, BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit},
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const AES_BLOCK_SIZE: usize = 16;
pub const LUKS_SECTOR_SIZE: usize = 512;

type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CipherError {
    #[error("invalid key length for cipher")]
    InvalidKeyLength,
    #[error("data length must be a non-empty multiple of 16 bytes")]
    InvalidDataLength,
    #[error("unsupported cipher specification")]
    UnsupportedCipher,
}

/// Multiply a 128-bit tweak element by primitive polynomial `x` in GF(2^128)
/// modulo `x^128 + x^7 + x^2 + x + 1` (IEEE 1619-2007 Section 5.2).
#[inline]
pub fn gf128_mul_alpha(tweak: &mut [u8; 16]) {
    let mut carry = 0u8;
    for byte in tweak.iter_mut() {
        let next_carry = (*byte >> 7) & 1;
        *byte = (*byte << 1) | carry;
        carry = next_carry;
    }
    if carry != 0 {
        tweak[0] ^= 0x87;
    }
}

/// Convert a 64-bit data unit / sector sequence number into a 128-bit little-endian tweak.
#[inline]
pub fn data_unit_tweak(data_unit_seq: u64) -> [u8; 16] {
    let mut tweak = [0u8; 16];
    tweak[..8].copy_from_slice(&data_unit_seq.to_le_bytes());
    tweak
}

/// IEEE 1619 AES-256-XTS (64-byte key: `key1[32] || key2[32]`).
pub struct Aes256Xts {
    data_cipher: Aes256,
    tweak_cipher: Aes256,
}

impl Aes256Xts {
    pub fn new(key: &[u8]) -> Result<Self, CipherError> {
        if key.len() != 64 {
            return Err(CipherError::InvalidKeyLength);
        }
        let data_cipher =
            Aes256::new_from_slice(&key[..32]).map_err(|_| CipherError::InvalidKeyLength)?;
        let tweak_cipher =
            Aes256::new_from_slice(&key[32..64]).map_err(|_| CipherError::InvalidKeyLength)?;
        Ok(Self {
            data_cipher,
            tweak_cipher,
        })
    }

    /// Encrypt one XTS data unit in place (must be a non-empty multiple of 16 bytes).
    pub fn encrypt_data_unit(
        &self,
        data_unit_seq: u64,
        buf: &mut [u8],
    ) -> Result<(), CipherError> {
        self.encrypt_with_tweak(data_unit_tweak(data_unit_seq), buf)
    }

    /// Decrypt one XTS data unit in place (must be a non-empty multiple of 16 bytes).
    pub fn decrypt_data_unit(
        &self,
        data_unit_seq: u64,
        buf: &mut [u8],
    ) -> Result<(), CipherError> {
        self.decrypt_with_tweak(data_unit_tweak(data_unit_seq), buf)
    }

    pub fn encrypt_with_tweak(&self, tweak_input: [u8; 16], buf: &mut [u8]) -> Result<(), CipherError> {
        if buf.is_empty() || !buf.len().is_multiple_of(AES_BLOCK_SIZE) {
            return Err(CipherError::InvalidDataLength);
        }
        let mut tweak = Zeroizing::new(tweak_input);
        self.tweak_cipher
            .encrypt_block((&mut *tweak).into());

        for chunk in buf.chunks_exact_mut(AES_BLOCK_SIZE) {
            let mut block = Zeroizing::new([0u8; AES_BLOCK_SIZE]);
            for i in 0..AES_BLOCK_SIZE {
                block[i] = chunk[i] ^ tweak[i];
            }
            self.data_cipher.encrypt_block((&mut *block).into());
            for i in 0..AES_BLOCK_SIZE {
                chunk[i] = block[i] ^ tweak[i];
            }
            gf128_mul_alpha(&mut tweak);
        }
        Ok(())
    }

    pub fn decrypt_with_tweak(&self, tweak_input: [u8; 16], buf: &mut [u8]) -> Result<(), CipherError> {
        if buf.is_empty() || !buf.len().is_multiple_of(AES_BLOCK_SIZE) {
            return Err(CipherError::InvalidDataLength);
        }
        let mut tweak = Zeroizing::new(tweak_input);
        self.tweak_cipher
            .encrypt_block((&mut *tweak).into());

        for chunk in buf.chunks_exact_mut(AES_BLOCK_SIZE) {
            let mut block = Zeroizing::new([0u8; AES_BLOCK_SIZE]);
            for i in 0..AES_BLOCK_SIZE {
                block[i] = chunk[i] ^ tweak[i];
            }
            self.data_cipher.decrypt_block((&mut *block).into());
            for i in 0..AES_BLOCK_SIZE {
                chunk[i] = block[i] ^ tweak[i];
            }
            gf128_mul_alpha(&mut tweak);
        }
        Ok(())
    }
}

/// IEEE 1619 AES-128-XTS (32-byte key: `key1[16] || key2[16]`).
pub struct Aes128Xts {
    data_cipher: Aes128,
    tweak_cipher: Aes128,
}

impl Aes128Xts {
    pub fn new(key: &[u8]) -> Result<Self, CipherError> {
        if key.len() != 32 {
            return Err(CipherError::InvalidKeyLength);
        }
        let data_cipher =
            Aes128::new_from_slice(&key[..16]).map_err(|_| CipherError::InvalidKeyLength)?;
        let tweak_cipher =
            Aes128::new_from_slice(&key[16..32]).map_err(|_| CipherError::InvalidKeyLength)?;
        Ok(Self {
            data_cipher,
            tweak_cipher,
        })
    }

    pub fn encrypt_data_unit(
        &self,
        data_unit_seq: u64,
        buf: &mut [u8],
    ) -> Result<(), CipherError> {
        self.encrypt_with_tweak(data_unit_tweak(data_unit_seq), buf)
    }

    pub fn decrypt_data_unit(
        &self,
        data_unit_seq: u64,
        buf: &mut [u8],
    ) -> Result<(), CipherError> {
        self.decrypt_with_tweak(data_unit_tweak(data_unit_seq), buf)
    }

    pub fn encrypt_with_tweak(&self, tweak_input: [u8; 16], buf: &mut [u8]) -> Result<(), CipherError> {
        if buf.is_empty() || !buf.len().is_multiple_of(AES_BLOCK_SIZE) {
            return Err(CipherError::InvalidDataLength);
        }
        let mut tweak = Zeroizing::new(tweak_input);
        self.tweak_cipher
            .encrypt_block((&mut *tweak).into());

        for chunk in buf.chunks_exact_mut(AES_BLOCK_SIZE) {
            let mut block = Zeroizing::new([0u8; AES_BLOCK_SIZE]);
            for i in 0..AES_BLOCK_SIZE {
                block[i] = chunk[i] ^ tweak[i];
            }
            self.data_cipher.encrypt_block((&mut *block).into());
            for i in 0..AES_BLOCK_SIZE {
                chunk[i] = block[i] ^ tweak[i];
            }
            gf128_mul_alpha(&mut tweak);
        }
        Ok(())
    }

    pub fn decrypt_with_tweak(&self, tweak_input: [u8; 16], buf: &mut [u8]) -> Result<(), CipherError> {
        if buf.is_empty() || !buf.len().is_multiple_of(AES_BLOCK_SIZE) {
            return Err(CipherError::InvalidDataLength);
        }
        let mut tweak = Zeroizing::new(tweak_input);
        self.tweak_cipher
            .encrypt_block((&mut *tweak).into());

        for chunk in buf.chunks_exact_mut(AES_BLOCK_SIZE) {
            let mut block = Zeroizing::new([0u8; AES_BLOCK_SIZE]);
            for i in 0..AES_BLOCK_SIZE {
                block[i] = chunk[i] ^ tweak[i];
            }
            self.data_cipher.decrypt_block((&mut *block).into());
            for i in 0..AES_BLOCK_SIZE {
                chunk[i] = block[i] ^ tweak[i];
            }
            gf128_mul_alpha(&mut tweak);
        }
        Ok(())
    }
}

/// Supported LUKS keyslot encryption modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LuksCipherMode {
    AesXtsPlain64,
    AesXtsPlain,
    AesCbcEssivSha256,
    AesCbcPlain64,
    AesCbcPlain,
}

impl LuksCipherMode {
    pub fn parse(cipher_spec: &str) -> Option<Self> {
        match cipher_spec.trim().to_ascii_lowercase().as_str() {
            "aes-xts-plain64" => Some(Self::AesXtsPlain64),
            "aes-xts-plain" => Some(Self::AesXtsPlain),
            "aes-cbc-essiv:sha256" => Some(Self::AesCbcEssivSha256),
            "aes-cbc-plain64" => Some(Self::AesCbcPlain64),
            "aes-cbc-plain" => Some(Self::AesCbcPlain),
            _ => None,
        }
    }
}

/// Decrypt a LUKS keyslot area in 512-byte sectors starting at sector index 0.
pub fn decrypt_luks_keyslot_area(
    mode: LuksCipherMode,
    key: &[u8],
    data: &mut [u8],
) -> Result<(), CipherError> {
    if data.is_empty() || !data.len().is_multiple_of(AES_BLOCK_SIZE) {
        return Err(CipherError::InvalidDataLength);
    }

    match mode {
        LuksCipherMode::AesXtsPlain64 | LuksCipherMode::AesXtsPlain => {
            if key.len() == 64 {
                let xts = Aes256Xts::new(key)?;
                for (sector_idx, sector) in data.chunks_mut(LUKS_SECTOR_SIZE).enumerate() {
                    let seq = if mode == LuksCipherMode::AesXtsPlain {
                        (sector_idx as u32) as u64
                    } else {
                        sector_idx as u64
                    };
                    xts.decrypt_data_unit(seq, sector)?;
                }
                Ok(())
            } else if key.len() == 32 {
                let xts = Aes128Xts::new(key)?;
                for (sector_idx, sector) in data.chunks_mut(LUKS_SECTOR_SIZE).enumerate() {
                    let seq = if mode == LuksCipherMode::AesXtsPlain {
                        (sector_idx as u32) as u64
                    } else {
                        sector_idx as u64
                    };
                    xts.decrypt_data_unit(seq, sector)?;
                }
                Ok(())
            } else {
                Err(CipherError::InvalidKeyLength)
            }
        }
        LuksCipherMode::AesCbcEssivSha256 => {
            let mut essiv_key = Zeroizing::new([0u8; 32]);
            essiv_key.copy_from_slice(&Sha256::digest(key));
            let essiv_cipher = Aes256::new_from_slice(&*essiv_key)
                .map_err(|_| CipherError::InvalidKeyLength)?;
            for (sector_idx, sector) in data.chunks_mut(LUKS_SECTOR_SIZE).enumerate() {
                let mut iv = Zeroizing::new(data_unit_tweak(sector_idx as u64));
                essiv_cipher.encrypt_block((&mut *iv).into());
                decrypt_aes_cbc_sector(key, &iv, sector)?;
            }
            Ok(())
        }
        LuksCipherMode::AesCbcPlain64 | LuksCipherMode::AesCbcPlain => {
            for (sector_idx, sector) in data.chunks_mut(LUKS_SECTOR_SIZE).enumerate() {
                let seq = if mode == LuksCipherMode::AesCbcPlain {
                    (sector_idx as u32) as u64
                } else {
                    sector_idx as u64
                };
                let iv = data_unit_tweak(seq);
                decrypt_aes_cbc_sector(key, &iv, sector)?;
            }
            Ok(())
        }
    }
}

/// Encrypt a LUKS keyslot area in 512-byte sectors starting at sector index 0 (used in tests).
pub fn encrypt_luks_keyslot_area(
    mode: LuksCipherMode,
    key: &[u8],
    data: &mut [u8],
) -> Result<(), CipherError> {
    if data.is_empty() || !data.len().is_multiple_of(AES_BLOCK_SIZE) {
        return Err(CipherError::InvalidDataLength);
    }

    match mode {
        LuksCipherMode::AesXtsPlain64 | LuksCipherMode::AesXtsPlain => {
            if key.len() == 64 {
                let xts = Aes256Xts::new(key)?;
                for (sector_idx, sector) in data.chunks_mut(LUKS_SECTOR_SIZE).enumerate() {
                    let seq = if mode == LuksCipherMode::AesXtsPlain {
                        (sector_idx as u32) as u64
                    } else {
                        sector_idx as u64
                    };
                    xts.encrypt_data_unit(seq, sector)?;
                }
                Ok(())
            } else if key.len() == 32 {
                let xts = Aes128Xts::new(key)?;
                for (sector_idx, sector) in data.chunks_mut(LUKS_SECTOR_SIZE).enumerate() {
                    let seq = if mode == LuksCipherMode::AesXtsPlain {
                        (sector_idx as u32) as u64
                    } else {
                        sector_idx as u64
                    };
                    xts.encrypt_data_unit(seq, sector)?;
                }
                Ok(())
            } else {
                Err(CipherError::InvalidKeyLength)
            }
        }
        LuksCipherMode::AesCbcEssivSha256 => {
            let mut essiv_key = Zeroizing::new([0u8; 32]);
            essiv_key.copy_from_slice(&Sha256::digest(key));
            let essiv_cipher = Aes256::new_from_slice(&*essiv_key)
                .map_err(|_| CipherError::InvalidKeyLength)?;
            for (sector_idx, sector) in data.chunks_mut(LUKS_SECTOR_SIZE).enumerate() {
                let mut iv = Zeroizing::new(data_unit_tweak(sector_idx as u64));
                essiv_cipher.encrypt_block((&mut *iv).into());
                encrypt_aes_cbc_sector(key, &iv, sector)?;
            }
            Ok(())
        }
        LuksCipherMode::AesCbcPlain64 | LuksCipherMode::AesCbcPlain => {
            for (sector_idx, sector) in data.chunks_mut(LUKS_SECTOR_SIZE).enumerate() {
                let seq = if mode == LuksCipherMode::AesCbcPlain {
                    (sector_idx as u32) as u64
                } else {
                    sector_idx as u64
                };
                let iv = data_unit_tweak(seq);
                encrypt_aes_cbc_sector(key, &iv, sector)?;
            }
            Ok(())
        }
    }
}

fn decrypt_aes_cbc_sector(key: &[u8], iv: &[u8; 16], sector: &mut [u8]) -> Result<(), CipherError> {
    if !sector.len().is_multiple_of(AES_BLOCK_SIZE) {
        return Err(CipherError::InvalidDataLength);
    }
    match key.len() {
        32 => {
            let mut dec =
                Aes256CbcDec::new_from_slices(key, iv).map_err(|_| CipherError::InvalidKeyLength)?;
            for chunk in sector.chunks_exact_mut(AES_BLOCK_SIZE) {
                dec.decrypt_block_mut(chunk.into());
            }
            Ok(())
        }
        16 => {
            let mut dec =
                Aes128CbcDec::new_from_slices(key, iv).map_err(|_| CipherError::InvalidKeyLength)?;
            for chunk in sector.chunks_exact_mut(AES_BLOCK_SIZE) {
                dec.decrypt_block_mut(chunk.into());
            }
            Ok(())
        }
        _ => Err(CipherError::InvalidKeyLength),
    }
}

fn encrypt_aes_cbc_sector(key: &[u8], iv: &[u8; 16], sector: &mut [u8]) -> Result<(), CipherError> {
    if !sector.len().is_multiple_of(AES_BLOCK_SIZE) {
        return Err(CipherError::InvalidDataLength);
    }
    match key.len() {
        32 => {
            let mut enc =
                Aes256CbcEnc::new_from_slices(key, iv).map_err(|_| CipherError::InvalidKeyLength)?;
            for chunk in sector.chunks_exact_mut(AES_BLOCK_SIZE) {
                enc.encrypt_block_mut(chunk.into());
            }
            Ok(())
        }
        16 => {
            let mut enc =
                Aes128CbcEnc::new_from_slices(key, iv).map_err(|_| CipherError::InvalidKeyLength)?;
            for chunk in sector.chunks_exact_mut(AES_BLOCK_SIZE) {
                enc.encrypt_block_mut(chunk.into());
            }
            Ok(())
        }
        _ => Err(CipherError::InvalidKeyLength),
    }
}

/// Zeroize a mutable byte buffer safely (helper re-export).
pub fn zeroize_slice(buf: &mut [u8]) {
    buf.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ieee_1619_test_vector_10_aes_256_xts() {
        // IEEE Std 1619-2007 Annex B, Vector 10 (AES-256-XTS)
        // Key1 = digits of e, Key2 = digits of pi
        // Data Unit Sequence Number = 0x9a78563412 (tweak = 123456789a0000000000000000000000)
        let key = hex::decode(
            "2718281828459045235360287471352662497757247093699959574966967627\
             3141592653589793238462643383279502884197169399375105820974944592",
        )
        .unwrap();
        let xts = Aes256Xts::new(&key).unwrap();

        // 32-byte (2-block) check
        let plaintext: Vec<u8> = (0u8..32).collect();
        let expected_ct = hex::decode(
            "3162b656583330233f51774fb65ffa76fe1aaf9259d8c1f770f545a018e28574",
        )
        .unwrap();

        let mut buf = plaintext.clone();
        xts.encrypt_data_unit(0x9a78_5634_12, &mut buf).unwrap();
        assert_eq!(buf, expected_ct);

        xts.decrypt_data_unit(0x9a78_5634_12, &mut buf).unwrap();
        assert_eq!(buf, plaintext);

        // Full 512-byte (32-block) check exercising GF(2^128) carries across 32 blocks
        let pt512: Vec<u8> = (0usize..512).map(|i| (i & 0xff) as u8).collect();
        let mut buf512 = pt512.clone();
        xts.encrypt_data_unit(0x9a78_5634_12, &mut buf512).unwrap();
        assert_eq!(
            &buf512[..32],
            hex::decode("3162b656583330233f51774fb65ffa76fe1aaf9259d8c1f770f545a018e28574")
                .unwrap()
                .as_slice()
        );
        assert_eq!(
            &buf512[480..512],
            hex::decode("ea45659fd1b9f1f5a96f63cfcb975b5596af65065eed9a4aebd55140233e46f1")
                .unwrap()
                .as_slice()
        );
        xts.decrypt_data_unit(0x9a78_5634_12, &mut buf512).unwrap();
        assert_eq!(buf512, pt512);
    }

    #[test]
    fn ieee_1619_aes_256_xts_seq_zero_and_ff() {
        let key = hex::decode(
            "2718281828459045235360287471352662497757247093699959574966967627\
             3141592653589793238462643383279502884197169399375105820974944592",
        )
        .unwrap();
        let xts = Aes256Xts::new(&key).unwrap();
        let pt: Vec<u8> = (0u8..32).collect();

        let mut ct0 = pt.clone();
        xts.encrypt_data_unit(0, &mut ct0).unwrap();
        assert_eq!(
            hex::encode(&ct0),
            "3a060a8cad115a6f44572e3759e43c8fcad8bfcb233ff6ad71b7c1e7ca651508"
        );

        let mut ctff = pt.clone();
        xts.encrypt_data_unit(0xff, &mut ctff).unwrap();
        assert_eq!(
            hex::encode(&ctff),
            "1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b"
        );
    }

    #[test]
    fn aes_128_xts_and_cbc_essiv_roundtrip() {
        let key32 = [0x42u8; 32];
        let pt: Vec<u8> = (0usize..1024).map(|i| ((i * 7 + 13) & 0xff) as u8).collect();

        let mut xts_buf = pt.clone();
        encrypt_luks_keyslot_area(LuksCipherMode::AesXtsPlain64, &key32, &mut xts_buf).unwrap();
        assert_ne!(xts_buf, pt);
        decrypt_luks_keyslot_area(LuksCipherMode::AesXtsPlain64, &key32, &mut xts_buf).unwrap();
        assert_eq!(xts_buf, pt);

        let mut cbc_buf = pt.clone();
        encrypt_luks_keyslot_area(LuksCipherMode::AesCbcEssivSha256, &key32, &mut cbc_buf)
            .unwrap();
        assert_ne!(cbc_buf, pt);
        decrypt_luks_keyslot_area(LuksCipherMode::AesCbcEssivSha256, &key32, &mut cbc_buf)
            .unwrap();
        assert_eq!(cbc_buf, pt);
    }
}
