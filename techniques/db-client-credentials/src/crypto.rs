//! Offline decryption and de-obfuscation routines for DBeaver, Navicat,
//! HeidiSQL, and pgAdmin 4.
//!
//! All key material and intermediate plaintext buffers are wrapped in
//! `Zeroizing` so they are wiped on drop. Error variants intentionally avoid
//! carrying secret values or raw ciphertext.

use aes::{
    Aes128, Aes256,
    cipher::{
        BlockDecrypt, BlockDecryptMut, BlockEncrypt, KeyInit, KeyIvInit,
        block_padding::Pkcs7,
        generic_array::GenericArray,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use blowfish::Blowfish;
use sha1::{Digest as _, Sha1};
use zeroize::Zeroizing;

type Aes128CbcDec = cbc::Decryptor<Aes128>;

/// Documented fixed AES-128-CBC key used by DBeaver CE (`credentials-config.json`).
const DBEAVER_KEY: [u8; 16] = [
    0xba, 0xbb, 0x4a, 0x9f, 0x77, 0x4a, 0xb8, 0x53, 0xc9, 0x6c, 0x2d, 0x65, 0x3d, 0xfe, 0x54,
    0x4a,
];

/// Documented fixed key and IV used by Navicat 12+ (AES-128-CBC).
const NAVICAT_V12_KEY: &[u8; 16] = b"libcckeylibcckey";
const NAVICAT_V12_IV: &[u8; 16] = b"libcciv libcciv ";

/// Documented SHA-1 seeds used to derive the 20-byte Blowfish key in Navicat 11.
/// Upstream Navicat 11 binaries hash `"3DC5CA39"`; some references cite `"3DC5CA39A1"`.
const NAVICAT_V11_SEED_PRIMARY: &[u8] = b"3DC5CA39";
const NAVICAT_V11_SEED_ALT: &[u8] = b"3DC5CA39A1";

/// Bound on individual encoded password values to prevent excessive allocations.
const MAX_PASSWORD_HEX_BYTES: usize = 32 * 1024;
const MAX_PASSWORD_B64_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidFormat,
    InvalidPadding,
    InvalidUtf8,
    CipherInit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavicatVersionHint {
    V11,
    V12Plus,
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbeaverDecryptMethod {
    Aes128CbcLeadingIv,
    Aes128CbcZeroIv,
    PlaintextJson,
}

impl DbeaverDecryptMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes128CbcLeadingIv => "dbeaver_aes128_cbc",
            Self::Aes128CbcZeroIv => "dbeaver_aes128_cbc_zero_iv",
            Self::PlaintextJson => "plaintext",
        }
    }
}

/// Decrypt DBeaver `credentials-config.json`.
///
/// Modern DBeaver (>= 6.1.3) prefixes a 16-byte IV before AES-128-CBC PKCS#7
/// ciphertext. Older DBeaver (< 6.1.3) used an all-zero 16-byte IV with no
/// leading IV. Plaintext UTF-8 JSON objects are accepted as a fallback.
pub fn decrypt_dbeaver_credentials(
    raw: &[u8],
) -> Result<(Zeroizing<String>, DbeaverDecryptMethod), CryptoError> {
    if raw.is_empty() {
        return Err(CryptoError::InvalidFormat);
    }

    // 1. Modern DBeaver: [iv: 16B][ciphertext]
    if raw.len() >= 32 && (raw.len() - 16) % 16 == 0 {
        let iv = &raw[..16];
        let mut buf = Zeroizing::new(raw[16..].to_vec());
        if let Ok(dec) = Aes128CbcDec::new_from_slices(&DBEAVER_KEY, iv) {
            if let Ok(plain) = dec.decrypt_padded_mut::<Pkcs7>(&mut buf) {
                if let Ok(text) = std::str::from_utf8(plain) {
                    if text.trim_start().starts_with('{') {
                        return Ok((
                            Zeroizing::new(text.to_owned()),
                            DbeaverDecryptMethod::Aes128CbcLeadingIv,
                        ));
                    }
                }
            }
        }
    }

    // 2. Legacy DBeaver: zero IV, no IV prefix
    if raw.len() >= 16 && raw.len() % 16 == 0 {
        let zero_iv = [0u8; 16];
        let mut buf = Zeroizing::new(raw.to_vec());
        if let Ok(dec) = Aes128CbcDec::new_from_slices(&DBEAVER_KEY, &zero_iv) {
            if let Ok(plain) = dec.decrypt_padded_mut::<Pkcs7>(&mut buf) {
                if let Ok(text) = std::str::from_utf8(plain) {
                    if text.trim_start().starts_with('{') {
                        return Ok((
                            Zeroizing::new(text.to_owned()),
                            DbeaverDecryptMethod::Aes128CbcZeroIv,
                        ));
                    }
                }
            }
        }
    }

    // 3. Plaintext JSON fallback
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim_start_matches('\u{feff}').trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            return Ok((
                Zeroizing::new(trimmed.to_owned()),
                DbeaverDecryptMethod::PlaintextJson,
            ));
        }
    }

    Err(CryptoError::InvalidPadding)
}

/// Decrypt a Navicat v12+ hex-encoded password using AES-128-CBC with the
/// documented key `libcckeylibcckey` and IV `libcciv libcciv `.
pub fn decrypt_navicat_v12(hex_ct: &str) -> Result<Zeroizing<String>, CryptoError> {
    let trimmed = hex_ct.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PASSWORD_HEX_BYTES || trimmed.len() % 32 != 0 {
        return Err(CryptoError::InvalidFormat);
    }
    let mut buf = Zeroizing::new(hex::decode(trimmed).map_err(|_| CryptoError::InvalidFormat)?);
    if buf.is_empty() || buf.len() % 16 != 0 {
        return Err(CryptoError::InvalidFormat);
    }
    let dec = Aes128CbcDec::new_from_slices(NAVICAT_V12_KEY, NAVICAT_V12_IV)
        .map_err(|_| CryptoError::CipherInit)?;
    let plain = dec
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| CryptoError::InvalidPadding)?;
    validate_password_utf8(plain)
}

/// Decrypt a Navicat v11 hex-encoded password using Blowfish with key
/// `SHA-1(seed)` and XOR-chained 8-byte blocks + CFB-like partial tail.
///
/// Supports both the upstream Navicat 11 seed (`"3DC5CA39"`) and the
/// alternate documented seed (`"3DC5CA39A1"`).
pub fn decrypt_navicat_v11(hex_ct: &str) -> Result<Zeroizing<String>, CryptoError> {
    let trimmed = hex_ct.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PASSWORD_HEX_BYTES || trimmed.len() % 2 != 0 {
        return Err(CryptoError::InvalidFormat);
    }
    let ct = Zeroizing::new(hex::decode(trimmed).map_err(|_| CryptoError::InvalidFormat)?);
    if ct.is_empty() {
        return Err(CryptoError::InvalidFormat);
    }

    // Prefer printable ASCII matches first to reliably disambiguate between seeds.
    if let Ok(pw) = decrypt_navicat_v11_raw(&ct, NAVICAT_V11_SEED_PRIMARY, true) {
        return Ok(pw);
    }
    if let Ok(pw) = decrypt_navicat_v11_raw(&ct, NAVICAT_V11_SEED_ALT, true) {
        return Ok(pw);
    }
    // Fall back to general valid UTF-8 (for non-ASCII passwords).
    if let Ok(pw) = decrypt_navicat_v11_raw(&ct, NAVICAT_V11_SEED_PRIMARY, false) {
        return Ok(pw);
    }
    decrypt_navicat_v11_raw(&ct, NAVICAT_V11_SEED_ALT, false)
}

fn decrypt_navicat_v11_raw(
    ct: &[u8],
    seed: &[u8],
    require_printable_ascii: bool,
) -> Result<Zeroizing<String>, CryptoError> {
    let digest = Sha1::digest(seed);
    let mut key = Zeroizing::new([0u8; 20]);
    key.copy_from_slice(&digest);

    let cipher: Blowfish = Blowfish::new_from_slice(&*key).map_err(|_| CryptoError::CipherInit)?;

    // Initial current vector: Blowfish_ECB_Encrypt(key, [0xFF; 8])
    let mut cv = Zeroizing::new([0xFFu8; 8]);
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut *cv));

    let full_blocks = ct.len() / 8;
    let rem = ct.len() % 8;
    let mut out = Zeroizing::new(Vec::with_capacity(ct.len()));

    for chunk in ct[..full_blocks * 8].chunks_exact(8) {
        let mut block = Zeroizing::new([0u8; 8]);
        block.copy_from_slice(chunk);
        cipher.decrypt_block(GenericArray::from_mut_slice(&mut *block));
        for i in 0..8 {
            out.push(block[i] ^ cv[i]);
            cv[i] ^= chunk[i];
        }
    }

    if rem > 0 {
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut *cv));
        let tail = &ct[full_blocks * 8..];
        for i in 0..rem {
            out.push(tail[i] ^ cv[i]);
        }
    }

    if require_printable_ascii {
        if out.iter().all(|b| (0x20..=0x7E).contains(b)) {
            let text = std::str::from_utf8(&out).map_err(|_| CryptoError::InvalidUtf8)?;
            return Ok(Zeroizing::new(text.to_owned()));
        }
        return Err(CryptoError::InvalidUtf8);
    }

    validate_password_utf8(&out)
}

/// Decrypt a Navicat hex-encoded password, honoring an optional version hint
/// and falling back to the alternative scheme when unambiguous.
pub fn decrypt_navicat_password(
    hex_ct: &str,
    hint: NavicatVersionHint,
) -> Result<(Zeroizing<String>, &'static str), CryptoError> {
    match hint {
        NavicatVersionHint::V11 => {
            if let Ok(pw) = decrypt_navicat_v11(hex_ct) {
                return Ok((pw, "navicat_v11_blowfish"));
            }
            if let Ok(pw) = decrypt_navicat_v12(hex_ct) {
                return Ok((pw, "navicat_v12_aes128_cbc"));
            }
            Err(CryptoError::InvalidPadding)
        }
        NavicatVersionHint::V12Plus | NavicatVersionHint::Auto => {
            if let Ok(pw) = decrypt_navicat_v12(hex_ct) {
                return Ok((pw, "navicat_v12_aes128_cbc"));
            }
            if let Ok(pw) = decrypt_navicat_v11(hex_ct) {
                return Ok((pw, "navicat_v11_blowfish"));
            }
            Err(CryptoError::InvalidPadding)
        }
    }
}

/// De-obfuscate a HeidiSQL stored password (`portable_settings.txt` or
/// `NTUSER.DAT\Software\HeidiSQL\Servers\*`).
///
/// The last ASCII hex character specifies the shift `s` (0..=15), and each
/// preceding hex byte has `s` subtracted (`byte.wrapping_sub(s)`).
/// Returns `Ok(None)` for empty or shift-only (`"0"`) values.
pub fn decrypt_heidisql_password(raw: &str) -> Result<Option<Zeroizing<String>>, CryptoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() == 1 {
        let b = trimmed.as_bytes()[0];
        if hex_nibble(b).is_some() {
            return Ok(None);
        }
        return Err(CryptoError::InvalidFormat);
    }
    if trimmed.len() > MAX_PASSWORD_HEX_BYTES || trimmed.len() % 2 != 1 {
        return Err(CryptoError::InvalidFormat);
    }
    let bytes = trimmed.as_bytes();
    let shift = hex_nibble(*bytes.last().ok_or(CryptoError::InvalidFormat)?)
        .ok_or(CryptoError::InvalidFormat)?;
    let mut decoded =
        Zeroizing::new(hex::decode(&trimmed[..trimmed.len() - 1]).map_err(|_| CryptoError::InvalidFormat)?);
    for b in decoded.iter_mut() {
        *b = b.wrapping_sub(shift);
    }
    let text = validate_password_utf8(&decoded)?;
    Ok(Some(text))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Pad/truncate a pgAdmin 4 master password to a 32-byte AES-256 key per
/// `pgadmin/utils/crypto.py` (`padding_string = b'}'`).
fn derive_pgadmin_key(master_password: &str) -> Zeroizing<[u8; 32]> {
    let bytes = master_password.as_bytes();
    let mut key = Zeroizing::new([b'}'; 32]);
    let take = bytes.len().min(32);
    key[..take].copy_from_slice(&bytes[..take]);
    key
}

/// Decrypt a pgAdmin 4 base64-encoded (`iv[16] || AES-256-CFB128(ct)`) value
/// using the supplied `pgadminMasterPassword`.
pub fn decrypt_pgadmin_password(
    b64_ct: &str,
    master_password: &str,
) -> Result<Zeroizing<String>, CryptoError> {
    let trimmed = b64_ct.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PASSWORD_B64_BYTES {
        return Err(CryptoError::InvalidFormat);
    }
    let raw = Zeroizing::new(
        BASE64_STANDARD
            .decode(trimmed)
            .map_err(|_| CryptoError::InvalidFormat)?,
    );
    if raw.len() <= 16 {
        return Err(CryptoError::InvalidFormat);
    }

    let key = derive_pgadmin_key(master_password);
    let cipher = Aes256::new_from_slice(&*key).map_err(|_| CryptoError::CipherInit)?;

    let mut shift_reg = Zeroizing::new([0u8; 16]);
    shift_reg.copy_from_slice(&raw[..16]);

    let ct = &raw[16..];
    let mut plain = Zeroizing::new(Vec::with_capacity(ct.len()));

    for chunk in ct.chunks(16) {
        let mut keystream = Zeroizing::new(*shift_reg);
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut *keystream));
        for i in 0..chunk.len() {
            plain.push(chunk[i] ^ keystream[i]);
        }
        if chunk.len() == 16 {
            shift_reg.copy_from_slice(chunk);
        }
    }

    validate_password_utf8(&plain)
}

/// Verify a pgAdmin 4 `user.masterpass_check` token against `master_password`.
///
/// pgAdmin 4 encrypts `"test"` (or `"verified"` in some builds) as its master
/// password sentinel.
pub fn verify_pgadmin_master_password(masterpass_check: &str, master_password: &str) -> bool {
    match decrypt_pgadmin_password(masterpass_check, master_password) {
        Ok(plain) => plain.as_str() == "test" || plain.as_str() == "verified",
        Err(_) => false,
    }
}

fn validate_password_utf8(bytes: &[u8]) -> Result<Zeroizing<String>, CryptoError> {
    let text = std::str::from_utf8(bytes).map_err(|_| CryptoError::InvalidUtf8)?;
    if text
        .chars()
        .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\t' | '\n' | '\r')))
    {
        return Err(CryptoError::InvalidUtf8);
    }
    Ok(Zeroizing::new(text.to_owned()))
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use aes::cipher::BlockEncryptMut;

    type Aes128CbcEnc = cbc::Encryptor<Aes128>;

    fn cbc_encrypt_pkcs7(key: &[u8], iv: &[u8], plain: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; plain.len() + 16];
        buf[..plain.len()].copy_from_slice(plain);
        let enc = Aes128CbcEnc::new_from_slices(key, iv).unwrap();
        let ct_len = enc
            .encrypt_padded_mut::<Pkcs7>(&mut buf, plain.len())
            .unwrap()
            .len();
        buf.truncate(ct_len);
        buf
    }

    pub fn encrypt_dbeaver(json: &str, iv: [u8; 16]) -> Vec<u8> {
        let ct = cbc_encrypt_pkcs7(&DBEAVER_KEY, &iv, json.as_bytes());
        let mut out = Vec::with_capacity(16 + ct.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        out
    }

    pub fn encrypt_dbeaver_legacy_zero_iv(json: &str) -> Vec<u8> {
        cbc_encrypt_pkcs7(&DBEAVER_KEY, &[0u8; 16], json.as_bytes())
    }

    pub fn encrypt_navicat_v12(plain: &str) -> String {
        let ct = cbc_encrypt_pkcs7(NAVICAT_V12_KEY, NAVICAT_V12_IV, plain.as_bytes());
        hex::encode_upper(ct)
    }

    pub fn encrypt_navicat_v11(plain: &str) -> String {
        encrypt_navicat_v11_with_seed(plain, NAVICAT_V11_SEED_PRIMARY)
    }

    pub fn encrypt_navicat_v11_alt(plain: &str) -> String {
        encrypt_navicat_v11_with_seed(plain, NAVICAT_V11_SEED_ALT)
    }

    fn encrypt_navicat_v11_with_seed(plain: &str, seed: &[u8]) -> String {
        let digest = Sha1::digest(seed);
        let cipher: Blowfish = Blowfish::new_from_slice(&digest).unwrap();
        let mut cv = [0xFFu8; 8];
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut cv));

        let bytes = plain.as_bytes();
        let full_blocks = bytes.len() / 8;
        let rem = bytes.len() % 8;
        let mut out = Vec::with_capacity(bytes.len());

        for chunk in bytes[..full_blocks * 8].chunks_exact(8) {
            let mut block = [0u8; 8];
            for i in 0..8 {
                block[i] = chunk[i] ^ cv[i];
            }
            cipher.encrypt_block(GenericArray::from_mut_slice(&mut block));
            out.extend_from_slice(&block);
            for i in 0..8 {
                cv[i] ^= block[i];
            }
        }
        if rem > 0 {
            cipher.encrypt_block(GenericArray::from_mut_slice(&mut cv));
            let tail = &bytes[full_blocks * 8..];
            for i in 0..rem {
                out.push(tail[i] ^ cv[i]);
            }
        }
        hex::encode_upper(out)
    }

    pub fn encrypt_heidisql(plain: &str, shift: u8) -> String {
        assert!(shift <= 15);
        let shifted: Vec<u8> = plain.bytes().map(|b| b.wrapping_add(shift)).collect();
        format!("{}{:X}", hex::encode_upper(shifted), shift)
    }

    pub fn encrypt_pgadmin(plain: &str, master_password: &str, iv: [u8; 16]) -> String {
        let key = derive_pgadmin_key(master_password);
        let cipher = Aes256::new_from_slice(&*key).unwrap();
        let mut shift_reg = iv;
        let mut out = Vec::with_capacity(16 + plain.len());
        out.extend_from_slice(&iv);

        for chunk in plain.as_bytes().chunks(16) {
            let mut ks = shift_reg;
            cipher.encrypt_block(GenericArray::from_mut_slice(&mut ks));
            let mut ct_chunk = [0u8; 16];
            for i in 0..chunk.len() {
                let c = chunk[i] ^ ks[i];
                out.push(c);
                ct_chunk[i] = c;
            }
            if chunk.len() == 16 {
                shift_reg = ct_chunk;
            }
        }
        BASE64_STANDARD.encode(out)
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;

    #[test]
    fn dbeaver_modern_and_legacy_roundtrip() {
        let payload = r##"{"pg-1":{"#connection":{"user":"alice","password":"DbSecret!42"}}}"##;
        let enc = encrypt_dbeaver(payload, [0x11; 16]);
        let (dec, method) = decrypt_dbeaver_credentials(&enc).unwrap();
        assert_eq!(dec.as_str(), payload);
        assert_eq!(method, DbeaverDecryptMethod::Aes128CbcLeadingIv);

        let legacy = encrypt_dbeaver_legacy_zero_iv(payload);
        let (dec2, method2) = decrypt_dbeaver_credentials(&legacy).unwrap();
        assert_eq!(dec2.as_str(), payload);
        assert_eq!(method2, DbeaverDecryptMethod::Aes128CbcZeroIv);
    }

    #[test]
    fn navicat_v11_known_public_vector_and_multiblock() {
        // Known documented Navicat 11 test vector (seed "3DC5CA39"): "123456" -> "15057D7BA390"
        let dec = decrypt_navicat_v11("15057D7BA390").unwrap();
        assert_eq!(dec.as_str(), "123456");
        assert_eq!(encrypt_navicat_v11("123456"), "15057D7BA390");

        // Alternate documented seed ("3DC5CA39A1"): "123456" -> "95C6C2142E26"
        assert_eq!(encrypt_navicat_v11_alt("123456"), "95C6C2142E26");
        assert_eq!(decrypt_navicat_v11("95C6C2142E26").unwrap().as_str(), "123456");

        // Multi-block + partial tail (21 bytes = 2 full 8B blocks + 5B tail)
        let pw = "NavicatV11!LongSecret";
        let ct = encrypt_navicat_v11(pw);
        assert_eq!(decrypt_navicat_v11(&ct).unwrap().as_str(), pw);
        let ct_alt = encrypt_navicat_v11_alt(pw);
        assert_eq!(decrypt_navicat_v11(&ct_alt).unwrap().as_str(), pw);
    }

    #[test]
    fn navicat_v12_roundtrip_and_auto_detection() {
        let pw = "NavicatV12#Pass!";
        let ct = encrypt_navicat_v12(pw);
        let (dec, method) = decrypt_navicat_password(&ct, NavicatVersionHint::Auto).unwrap();
        assert_eq!(dec.as_str(), pw);
        assert_eq!(method, "navicat_v12_aes128_cbc");

        let (dec11, method11) =
            decrypt_navicat_password("15057D7BA390", NavicatVersionHint::Auto).unwrap();
        assert_eq!(dec11.as_str(), "123456");
        assert_eq!(method11, "navicat_v11_blowfish");
    }

    #[test]
    fn heidisql_deobfuscation_roundtrip_and_edge_cases() {
        let enc = encrypt_heidisql("Heidi!Pass99", 7);
        assert_eq!(
            decrypt_heidisql_password(&enc).unwrap().unwrap().as_str(),
            "Heidi!Pass99"
        );
        // Shift 0 and shift 15 (0xF)
        let enc_f = encrypt_heidisql("s3cr3t", 0xF);
        assert_eq!(
            decrypt_heidisql_password(&enc_f).unwrap().unwrap().as_str(),
            "s3cr3t"
        );
        assert!(decrypt_heidisql_password("").unwrap().is_none());
        assert!(decrypt_heidisql_password("0").unwrap().is_none());
        assert!(decrypt_heidisql_password("ABCD").is_err()); // even length invalid
    }

    #[test]
    fn pgadmin_aes256_cfb_roundtrip_and_master_check() {
        let mp = "MasterPass!2026";
        let check_ct = encrypt_pgadmin("test", mp, [0x42; 16]);
        assert!(verify_pgadmin_master_password(&check_ct, mp));
        assert!(!verify_pgadmin_master_password(&check_ct, "WrongPassword"));

        let pw = "PgAdminLongSavedPassword#2026_ExtraBlock";
        let pw_ct = encrypt_pgadmin(pw, mp, [0x7A; 16]);
        assert_eq!(decrypt_pgadmin_password(&pw_ct, mp).unwrap().as_str(), pw);
    }
}
