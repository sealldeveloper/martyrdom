//! Bounded primitives for offline recovery of Windows 7+ AES-256 EFS files.
//!
//! This crate deliberately does not parse NTFS or recover EFS private keys.
//! Callers must supply the raw `$LOGGED_UTILITY_STREAM:$EFS` value, raw
//! sector-aligned encrypted `$DATA`, and an already recovered PKCS#8 RSA key.
//! Legacy DES/DESX/3DES FEKs and unvalidated EFS layouts fail closed.

use aes::{
    Aes256,
    cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray},
};
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey, pkcs8::DecodePrivateKey, traits::PublicKeyParts};
use std::io::{Read, Write};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const MAX_EFS_METADATA_BYTES: usize = 256 * 1024;
pub const MAX_DDF_ENTRIES: usize = 64;
pub const SECTOR_SIZE: usize = 512;
pub const CALG_AES_256: u32 = 0x6610;

#[derive(Debug, Error)]
pub enum EfsError {
    #[error("EFS metadata is malformed or uses an unsupported layout")]
    InvalidMetadata,
    #[error("EFS metadata exceeds the 256 KiB bound")]
    MetadataTooLarge,
    #[error("no matching certificate-thumbprint DDF was found")]
    DdfNotFound,
    #[error("the PKCS#8 RSA private key is invalid or encrypted")]
    InvalidPrivateKey,
    #[error("RSA FEK unwrap failed")]
    FekUnwrap,
    #[error("the FEK algorithm or structure is unsupported")]
    UnsupportedFek,
    #[error("encrypted EFS data must be non-empty and 512-byte aligned")]
    InvalidCiphertext,
    #[error("the declared logical size exceeds encrypted allocation")]
    InvalidLogicalSize,
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DdfEntry {
    pub thumbprint: Vec<u8>,
    pub encrypted_fek: Vec<u8>,
}

fn u32le(data: &[u8], at: usize) -> Result<u32, EfsError> {
    let bytes: [u8; 4] = data
        .get(at..at + 4)
        .ok_or(EfsError::InvalidMetadata)?
        .try_into()
        .map_err(|_| EfsError::InvalidMetadata)?;
    Ok(u32::from_le_bytes(bytes))
}
fn region<'a>(data: &'a [u8], base: usize, rel: u32, len: usize) -> Result<&'a [u8], EfsError> {
    let start = base
        .checked_add(rel as usize)
        .ok_or(EfsError::InvalidMetadata)?;
    let end = start.checked_add(len).ok_or(EfsError::InvalidMetadata)?;
    data.get(start..end).ok_or(EfsError::InvalidMetadata)
}

/// Strictly parse certificate-thumbprint DDF entries from a V1 `$EFS` stream.
pub fn parse_ddfs(data: &[u8]) -> Result<Vec<DdfEntry>, EfsError> {
    if data.len() > MAX_EFS_METADATA_BYTES {
        return Err(EfsError::MetadataTooLarge);
    }
    if data.len() < 0x4c || u32le(data, 0)? as usize != data.len() || u32le(data, 8)? != 2 {
        return Err(EfsError::InvalidMetadata);
    }
    let ddf = u32le(data, 0x40)? as usize;
    if ddf < 0x4c || ddf.checked_add(4).is_none_or(|end| end > data.len()) {
        return Err(EfsError::InvalidMetadata);
    }
    let count = u32le(data, ddf)? as usize;
    if count == 0 || count > MAX_DDF_ENTRIES {
        return Err(EfsError::InvalidMetadata);
    }
    let mut cursor = ddf + 4;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if cursor.checked_add(20).is_none_or(|end| end > data.len()) {
            return Err(EfsError::InvalidMetadata);
        }
        let df_len = u32le(data, cursor)? as usize;
        let cred_rel = u32le(data, cursor + 4)?;
        let fek_len = u32le(data, cursor + 8)? as usize;
        let fek_rel = u32le(data, cursor + 12)?;
        if df_len < 20
            || cursor
                .checked_add(df_len)
                .is_none_or(|end| end > data.len())
            || !(128..=512).contains(&fek_len)
        {
            return Err(EfsError::InvalidMetadata);
        }
        let cred = cursor
            .checked_add(cred_rel as usize)
            .ok_or(EfsError::InvalidMetadata)?;
        if cred < cursor + 20 || cred + 28 > cursor + df_len {
            return Err(EfsError::InvalidMetadata);
        }
        let cred_len = u32le(data, cred)? as usize;
        if cred_len < 28 || cred + cred_len > cursor + df_len || u32le(data, cred + 8)? != 3 {
            return Err(EfsError::InvalidMetadata);
        }
        let cert_size = u32le(data, cred + 12)? as usize;
        let cert_rel = u32le(data, cred + 16)?;
        if cert_size < 20 {
            return Err(EfsError::InvalidMetadata);
        }
        let cert = cred
            .checked_add(cert_rel as usize)
            .ok_or(EfsError::InvalidMetadata)?;
        if cert < cred + 28 || cert + cert_size > cred + cred_len {
            return Err(EfsError::InvalidMetadata);
        }
        let thumb_rel = u32le(data, cert)?;
        let thumb_len = u32le(data, cert + 4)? as usize;
        if !(16..=64).contains(&thumb_len) {
            return Err(EfsError::InvalidMetadata);
        }
        let thumbprint = region(data, cert, thumb_rel, thumb_len)?.to_vec();
        let encrypted_fek = region(data, cursor, fek_rel, fek_len)?.to_vec();
        out.push(DdfEntry {
            thumbprint,
            encrypted_fek,
        });
        cursor += df_len;
    }
    Ok(out)
}

/// Unwrap exactly one DDF with an unencrypted PKCS#8 PEM/DER RSA key.
pub fn unwrap_aes256_fek(
    pkcs8: &[u8],
    pem: bool,
    encrypted_fek_le: &[u8],
) -> Result<Zeroizing<[u8; 32]>, EfsError> {
    let key = if pem {
        let text = std::str::from_utf8(pkcs8).map_err(|_| EfsError::InvalidPrivateKey)?;
        RsaPrivateKey::from_pkcs8_pem(text).map_err(|_| EfsError::InvalidPrivateKey)?
    } else {
        RsaPrivateKey::from_pkcs8_der(pkcs8).map_err(|_| EfsError::InvalidPrivateKey)?
    };
    if encrypted_fek_le.len() != key.size() {
        return Err(EfsError::FekUnwrap);
    }
    let mut reversed = Zeroizing::new(encrypted_fek_le.to_vec());
    reversed.reverse();
    let plain = key
        .decrypt(Pkcs1v15Encrypt, &reversed)
        .map_err(|_| EfsError::FekUnwrap)?;
    let plain = Zeroizing::new(plain);
    if plain.len() != 48
        || u32::from_le_bytes(plain[0..4].try_into().unwrap()) != 32
        || u32::from_le_bytes(plain[4..8].try_into().unwrap()) != 32
        || u32::from_le_bytes(plain[8..12].try_into().unwrap()) != CALG_AES_256
        || plain[12..16] != [0; 4]
    {
        return Err(EfsError::UnsupportedFek);
    }
    let mut fek = Zeroizing::new([0u8; 32]);
    fek.copy_from_slice(&plain[16..48]);
    Ok(fek)
}

/// Decrypt Windows AES-256 EFS `$DATA` sector-by-sector and truncate to logical size.
pub fn decrypt_aes256<R: Read, W: Write>(
    mut input: R,
    mut output: W,
    allocation_size: u64,
    logical_size: u64,
    fek: &[u8; 32],
    mut cancelled: impl FnMut() -> bool,
) -> Result<(), EfsError> {
    if allocation_size == 0 || allocation_size % SECTOR_SIZE as u64 != 0 {
        return Err(EfsError::InvalidCiphertext);
    }
    if logical_size > allocation_size {
        return Err(EfsError::InvalidLogicalSize);
    }
    let cipher = Aes256::new_from_slice(fek).map_err(|_| EfsError::UnsupportedFek)?;
    let mut sector = Zeroizing::new([0u8; SECTOR_SIZE]);
    let mut written = 0u64;
    for offset in (0..allocation_size).step_by(SECTOR_SIZE) {
        if cancelled() {
            return Err(EfsError::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            )));
        }
        input.read_exact(&mut sector[..])?;
        let mut previous = [0u8; 16];
        for block in sector.chunks_exact_mut(16) {
            let ciphertext: [u8; 16] = block.try_into().unwrap();
            cipher.decrypt_block(GenericArray::from_mut_slice(block));
            for (byte, chain) in block.iter_mut().zip(previous) {
                *byte ^= chain;
            }
            previous = ciphertext;
        }
        let first = u64::from_le_bytes(sector[0..8].try_into().unwrap())
            ^ (0x5816657be9161312u64.wrapping_add(offset));
        let second = u64::from_le_bytes(sector[8..16].try_into().unwrap())
            ^ (0x1989adbe44918961u64.wrapping_add(offset));
        sector[0..8].copy_from_slice(&first.to_le_bytes());
        sector[8..16].copy_from_slice(&second.to_le_bytes());
        let take = (logical_size - written).min(SECTOR_SIZE as u64) as usize;
        output.write_all(&sector[..take])?;
        written += take as u64;
        sector.zeroize();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockEncrypt, KeyInit};
    use rand::thread_rng;
    use rsa::{
        RsaPublicKey,
        pkcs8::{EncodePrivateKey, LineEnding},
    };

    fn fixture() -> (Vec<u8>, String, [u8; 32], Vec<u8>) {
        let key = RsaPrivateKey::new(&mut thread_rng(), 2048).unwrap();
        let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let fek = [0x42; 32];
        let mut raw = vec![0u8; 48];
        raw[0..4].copy_from_slice(&32u32.to_le_bytes());
        raw[4..8].copy_from_slice(&32u32.to_le_bytes());
        raw[8..12].copy_from_slice(&CALG_AES_256.to_le_bytes());
        raw[16..].copy_from_slice(&fek);
        let mut enc = RsaPublicKey::from(&key)
            .encrypt(&mut thread_rng(), Pkcs1v15Encrypt, &raw)
            .unwrap();
        enc.reverse();
        let thumb = vec![0x11; 20];
        let ddf = 0x4cusize;
        let cursor = ddf + 4;
        let cred = cursor + 20;
        let cert = cred + 28;
        let thumb_at = cert + 20;
        let fek_at = thumb_at + thumb.len();
        let df_len = fek_at + enc.len() - cursor;
        let mut meta = vec![0u8; cursor + df_len];
        let total = meta.len() as u32;
        meta[0..4].copy_from_slice(&total.to_le_bytes());
        meta[8..12].copy_from_slice(&2u32.to_le_bytes());
        meta[0x40..0x44].copy_from_slice(&(ddf as u32).to_le_bytes());
        meta[ddf..ddf + 4].copy_from_slice(&1u32.to_le_bytes());
        meta[cursor..cursor + 4].copy_from_slice(&(df_len as u32).to_le_bytes());
        meta[cursor + 4..cursor + 8].copy_from_slice(&20u32.to_le_bytes());
        meta[cursor + 8..cursor + 12].copy_from_slice(&(enc.len() as u32).to_le_bytes());
        meta[cursor + 12..cursor + 16].copy_from_slice(&((fek_at - cursor) as u32).to_le_bytes());
        meta[cred..cred + 4].copy_from_slice(&((fek_at - cred) as u32).to_le_bytes());
        meta[cred + 8..cred + 12].copy_from_slice(&3u32.to_le_bytes());
        meta[cred + 12..cred + 16].copy_from_slice(&20u32.to_le_bytes());
        meta[cred + 16..cred + 20].copy_from_slice(&28u32.to_le_bytes());
        meta[cert..cert + 4].copy_from_slice(&20u32.to_le_bytes());
        meta[cert + 4..cert + 8].copy_from_slice(&(thumb.len() as u32).to_le_bytes());
        meta[thumb_at..fek_at].copy_from_slice(&thumb);
        meta[fek_at..].copy_from_slice(&enc);
        (meta, pem, fek, thumb)
    }
    fn encrypt_sector(mut p: [u8; 512], fek: &[u8; 32], offset: u64) -> [u8; 512] {
        let a = u64::from_le_bytes(p[0..8].try_into().unwrap()) ^ (0x5816657be9161312u64 + offset);
        let b = u64::from_le_bytes(p[8..16].try_into().unwrap()) ^ (0x1989adbe44918961u64 + offset);
        p[0..8].copy_from_slice(&a.to_le_bytes());
        p[8..16].copy_from_slice(&b.to_le_bytes());
        let c = Aes256::new_from_slice(fek).unwrap();
        let mut prev = [0u8; 16];
        for block in p.chunks_exact_mut(16) {
            for (i, x) in block.iter_mut().enumerate() {
                *x ^= prev[i]
            }
            c.encrypt_block(GenericArray::from_mut_slice(block));
            prev.copy_from_slice(block)
        }
        p
    }
    #[test]
    fn parses_unwraps_and_decrypts_aes256() {
        let (meta, pem, fek, thumb) = fixture();
        let d = parse_ddfs(&meta).unwrap();
        assert_eq!(d[0].thumbprint, thumb);
        let got = unwrap_aes256_fek(pem.as_bytes(), true, &d[0].encrypted_fek).unwrap();
        assert_eq!(&*got, &fek);
        let mut p = [0u8; 512];
        p[..17].copy_from_slice(b"validated-content");
        let ct = encrypt_sector(p, &fek, 0);
        let mut out = Vec::new();
        decrypt_aes256(&ct[..], &mut out, 512, 17, &fek, || false).unwrap();
        assert_eq!(out, b"validated-content");
    }
    #[test]
    fn rejects_legacy_and_malformed_inputs() {
        let (meta, pem, _, _) = fixture();
        let d = parse_ddfs(&meta).unwrap();
        let key = RsaPrivateKey::from_pkcs8_pem(&pem).unwrap();
        let mut raw = vec![0u8; 48];
        raw[0..4].copy_from_slice(&8u32.to_le_bytes());
        raw[4..8].copy_from_slice(&8u32.to_le_bytes());
        raw[8..12].copy_from_slice(&0x6604u32.to_le_bytes());
        let mut enc = RsaPublicKey::from(&key)
            .encrypt(&mut thread_rng(), Pkcs1v15Encrypt, &raw)
            .unwrap();
        enc.reverse();
        assert!(matches!(
            unwrap_aes256_fek(pem.as_bytes(), true, &enc),
            Err(EfsError::UnsupportedFek)
        ));
        assert!(parse_ddfs(&meta[..20]).is_err());
        assert!(decrypt_aes256(&[0u8; 511][..], Vec::new(), 511, 1, &[0u8; 32], || false).is_err());
        assert_eq!(d.len(), 1);
    }
}
