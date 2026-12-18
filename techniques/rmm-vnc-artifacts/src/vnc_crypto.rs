//! Documented fixed-key DES-ECB decryption for VNC passwords.
//!
//! Standard RFB / RealVNC / TightVNC / UltraVNC `vncauth.c` stores passwords encrypted
//! with DES-ECB using the fixed 8-byte key `[23, 82, 107, 6, 35, 78, 88, 7]`
//! (`[0x17, 0x52, 0x6B, 0x06, 0x23, 0x4E, 0x58, 0x07]`). Because VNC's `d3des.c`
//! reverses the bit order of each byte in the key, standard NIST DES (`des::Des`)
//! requires the bit-reversed key `[0xE8, 0x4A, 0xD6, 0x60, 0xC4, 0x72, 0x1A, 0xE0]`.

use des::{
    Des,
    cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray},
};
use zeroize::Zeroizing;

/// Original RFB/VNC `fixedkey` byte array before `d3des` per-byte bit reversal.
pub const VNC_RAW_FIXED_KEY: [u8; 8] = [0x17, 0x52, 0x6B, 0x06, 0x23, 0x4E, 0x58, 0x07];

/// Bit-reversed VNC DES key for standard NIST DES-ECB implementations.
pub const VNC_NIST_DES_KEY: [u8; 8] = [0xE8, 0x4A, 0xD6, 0x60, 0xC4, 0x72, 0x1A, 0xE0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VncCryptoError {
    InvalidHex,
    InvalidLength,
    EmptyPassword,
    NonPrintablePlaintext,
}

/// Derive the standard NIST DES key by reversing the bits of each byte in `VNC_RAW_FIXED_KEY`.
pub fn derive_vnc_nist_key() -> Zeroizing<[u8; 8]> {
    let mut key = Zeroizing::new([0u8; 8]);
    for (dst, &src) in key.iter_mut().zip(VNC_RAW_FIXED_KEY.iter()) {
        *dst = src.reverse_bits();
    }
    key
}

/// Decrypt a VNC password from raw binary bytes.
///
/// Supports:
/// - 8-byte standard VNC / TightVNC / RealVNC / UltraVNC ciphertext (1 DES block)
/// - 9-byte UltraVNC ciphertext (8-byte DES block + 1 trailing flag/checksum byte)
/// - 16-byte UltraVNC extended ciphertext (two 8-byte DES-ECB blocks)
pub fn decrypt_vnc_password_bytes(ciphertext: &[u8]) -> Result<Zeroizing<String>, VncCryptoError> {
    let blocks_len = match ciphertext.len() {
        8 => 8,
        9 => 8,
        16 => 16,
        _ => return Err(VncCryptoError::InvalidLength),
    };

    let key = derive_vnc_nist_key();
    let cipher = Des::new(GenericArray::from_slice(key.as_slice()));
    drop(key);

    let mut plain_bytes = Zeroizing::new(Vec::with_capacity(blocks_len));
    for chunk in ciphertext[..blocks_len].chunks_exact(8) {
        let mut block = Zeroizing::new([0u8; 8]);
        block.copy_from_slice(chunk);
        cipher.decrypt_block(GenericArray::from_mut_slice(block.as_mut_slice()));
        plain_bytes.extend_from_slice(block.as_slice());
    }

    // VNC null-pads passwords to 8-byte boundaries; truncate at the first NUL byte.
    let end = plain_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(plain_bytes.len());
    if end == 0 {
        return Err(VncCryptoError::EmptyPassword);
    }

    let slice = &plain_bytes[..end];
    let text = std::str::from_utf8(slice).map_err(|_| VncCryptoError::NonPrintablePlaintext)?;
    if text
        .chars()
        .any(|c| c.is_control() && c != '\t')
    {
        return Err(VncCryptoError::NonPrintablePlaintext);
    }

    Ok(Zeroizing::new(text.to_owned()))
}

/// Decrypt a hex-encoded VNC password blob (16, 18, or 32 hex chars).
pub fn decrypt_vnc_password_hex(raw_hex: &str) -> Result<Zeroizing<String>, VncCryptoError> {
    let trimmed = raw_hex.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.is_empty() || stripped.len() % 2 != 0 || stripped.len() > 64 {
        return Err(VncCryptoError::InvalidHex);
    }
    let decoded = Zeroizing::new(hex::decode(stripped).map_err(|_| VncCryptoError::InvalidHex)?);
    decrypt_vnc_password_bytes(decoded.as_slice())
}

#[cfg(test)]
pub(crate) fn encrypt_vnc_password_bytes(password: &str) -> Vec<u8> {
    use des::cipher::BlockEncrypt;

    let key = derive_vnc_nist_key();
    let cipher = Des::new(GenericArray::from_slice(key.as_slice()));
    let bytes = password.as_bytes();
    let total_len = if bytes.len() <= 8 { 8 } else { 16 };
    let mut buf = vec![0u8; total_len];
    let copy_len = bytes.len().min(total_len);
    buf[..copy_len].copy_from_slice(&bytes[..copy_len]);

    for chunk in buf.chunks_exact_mut(8) {
        cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
    }
    buf
}

#[cfg(test)]
pub(crate) fn encrypt_vnc_password_hex(password: &str) -> String {
    hex::encode(encrypt_vnc_password_bytes(password))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_reversal_matches_documented_vnc_nist_key() {
        let derived = derive_vnc_nist_key();
        assert_eq!(*derived, VNC_NIST_DES_KEY);
        assert_eq!(hex::encode(*derived), "e84ad660c4721ae0");
    }

    #[test]
    fn decrypts_known_answer_vnc_des_vectors() {
        // Independently verified against OpenSSL DES-ECB with bit-reversed RFB fixed key e84ad660c4721ae0:
        // "password" -> dbd83cfd727a1458
        let pw1 = decrypt_vnc_password_hex("dbd83cfd727a1458").unwrap();
        assert_eq!(pw1.as_str(), "password");

        // "123456\0\0" -> 494015f9a35e8b22
        let pw2 = decrypt_vnc_password_hex("494015f9a35e8b22").unwrap();
        assert_eq!(pw2.as_str(), "123456");

        // Case-insensitive hex and optional 0x prefix
        let pw3 = decrypt_vnc_password_hex("0xDBD83CFD727A1458").unwrap();
        assert_eq!(pw3.as_str(), "password");
    }

    #[test]
    fn decrypts_ultravnc_9_byte_and_16_byte_passwords() {
        // 9-byte UltraVNC blob: 8-byte DES block + 1 trailing byte
        let mut nine_bytes = encrypt_vnc_password_bytes("Admin#9");
        nine_bytes.push(0x00);
        assert_eq!(nine_bytes.len(), 9);
        assert_eq!(
            decrypt_vnc_password_bytes(&nine_bytes).unwrap().as_str(),
            "Admin#9"
        );

        // 16-byte UltraVNC two-block password (12 chars)
        let sixteen_hex = encrypt_vnc_password_hex("LongVncPass!");
        assert_eq!(sixteen_hex.len(), 32);
        assert_eq!(
            decrypt_vnc_password_hex(&sixteen_hex).unwrap().as_str(),
            "LongVncPass!"
        );
    }

    #[test]
    fn rejects_invalid_lengths_and_empty_password() {
        assert_eq!(
            decrypt_vnc_password_bytes(&[0u8; 7]),
            Err(VncCryptoError::InvalidLength)
        );
        assert_eq!(
            decrypt_vnc_password_bytes(&[0u8; 12]),
            Err(VncCryptoError::InvalidLength)
        );
        assert_eq!(
            decrypt_vnc_password_hex("not-hex!"),
            Err(VncCryptoError::InvalidHex)
        );
        let empty_ct = encrypt_vnc_password_bytes("");
        assert_eq!(
            decrypt_vnc_password_bytes(&empty_ct),
            Err(VncCryptoError::EmptyPassword)
        );
    }
}
