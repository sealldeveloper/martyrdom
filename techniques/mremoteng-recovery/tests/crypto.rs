use aes::{Aes128, Aes256};
use aes_gcm::{
    Aes256Gcm, AesGcm, KeyInit,
    aead::{Aead, Payload, consts::U16},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use martyrdom_mremoteng_recovery::crypto::{
    CipherSuite, CryptoError, DEFAULT_MASTER_PASSWORD, MAX_PASSWORD_B64_BYTES, METHOD_AES256_GCM,
    METHOD_LEGACY_AES128_CBC, PROTECTED_CANARY, decode_password_utf8, decrypt_blob,
    decrypt_legacy_cbc, decrypt_modern_gcm, verify_canary,
};
use md5::{Digest as _, Md5};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;

type Aes256Gcm16 = AesGcm<Aes256, U16>;

fn encrypt_gcm_16(
    plaintext: &[u8],
    password: &str,
    salt: &[u8; 16],
    nonce: &[u8; 16],
    iterations: u32,
    use_salt_aad: bool,
) -> String {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha1>(password.as_bytes(), salt, iterations, &mut key);
    let cipher = Aes256Gcm16::new_from_slice(&key).unwrap();
    let aad: &[u8] = if use_salt_aad { salt } else { &[] };
    let ct = cipher
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .unwrap();
    let mut out = Vec::with_capacity(16 + 16 + ct.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    BASE64.encode(out)
}

fn encrypt_gcm_12(
    plaintext: &[u8],
    password: &str,
    salt: &[u8; 16],
    nonce: &[u8; 12],
    iterations: u32,
    use_salt_aad: bool,
) -> String {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha1>(password.as_bytes(), salt, iterations, &mut key);
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let aad: &[u8] = if use_salt_aad { salt } else { &[] };
    let ct = cipher
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .unwrap();
    let mut out = Vec::with_capacity(16 + 12 + ct.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    BASE64.encode(out)
}

fn encrypt_legacy_cbc(plaintext: &[u8], password: &str, iv: &[u8; 16]) -> String {
    let key = Md5::digest(password.as_bytes());
    let ct = cbc::Encryptor::<Aes128>::new_from_slices(&key, iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let mut out = Vec::with_capacity(16 + ct.len());
    out.extend_from_slice(iv);
    out.extend_from_slice(&ct);
    BASE64.encode(out)
}

#[test]
fn modern_aes256_gcm_16byte_nonce_salt_aad_roundtrip() {
    let salt = [0x11u8; 16];
    let nonce = [0x22u8; 16];
    let blob = encrypt_gcm_16(
        b"SuperSecretRDP!2026",
        DEFAULT_MASTER_PASSWORD,
        &salt,
        &nonce,
        1000,
        true,
    );

    let dec = decrypt_modern_gcm(&blob, DEFAULT_MASTER_PASSWORD, 1000, MAX_PASSWORD_B64_BYTES)
        .unwrap();
    assert_eq!(dec.method, METHOD_AES256_GCM);
    assert!(dec.authenticated);
    assert_eq!(
        decode_password_utf8(dec.plaintext).unwrap().as_str(),
        "SuperSecretRDP!2026"
    );

    // Wrong password fails authentication.
    assert_eq!(
        decrypt_modern_gcm(&blob, "wrong-password", 1000, MAX_PASSWORD_B64_BYTES).err(),
        Some(CryptoError::AuthenticationFailed)
    );

    // Tampered tag byte fails authentication.
    let mut raw = BASE64.decode(&blob).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    let tampered = BASE64.encode(raw);
    assert_eq!(
        decrypt_modern_gcm(&tampered, DEFAULT_MASTER_PASSWORD, 1000, MAX_PASSWORD_B64_BYTES)
            .err(),
        Some(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn modern_aes256_gcm_supports_empty_aad_and_12byte_nonce_variants() {
    let salt = [0x33u8; 16];
    let nonce16 = [0x44u8; 16];
    let blob_no_aad = encrypt_gcm_16(b"NoAadPass", "custom-key", &salt, &nonce16, 1000, false);
    let dec = decrypt_modern_gcm(&blob_no_aad, "custom-key", 1000, MAX_PASSWORD_B64_BYTES).unwrap();
    assert!(dec.authenticated);
    assert_eq!(dec.plaintext.as_slice(), b"NoAadPass");

    let nonce12 = [0x55u8; 12];
    let blob_12_aad = encrypt_gcm_12(b"Nonce12Aad", "custom-key", &salt, &nonce12, 1000, true);
    let dec12 =
        decrypt_modern_gcm(&blob_12_aad, "custom-key", 1000, MAX_PASSWORD_B64_BYTES).unwrap();
    assert!(dec12.authenticated);
    assert_eq!(dec12.plaintext.as_slice(), b"Nonce12Aad");

    let blob_12_empty =
        encrypt_gcm_12(b"Nonce12Empty", "custom-key", &salt, &nonce12, 1000, false);
    let dec12e =
        decrypt_modern_gcm(&blob_12_empty, "custom-key", 1000, MAX_PASSWORD_B64_BYTES).unwrap();
    assert!(dec12e.authenticated);
    assert_eq!(dec12e.plaintext.as_slice(), b"Nonce12Empty");
}

#[test]
fn legacy_aes128_cbc_md5_roundtrip_and_canary() {
    let iv = [0x7au8; 16];
    let canary = encrypt_legacy_cbc(PROTECTED_CANARY.as_bytes(), DEFAULT_MASTER_PASSWORD, &iv);
    assert!(
        verify_canary(CipherSuite::LegacyAes128Cbc, &canary, DEFAULT_MASTER_PASSWORD).unwrap()
    );
    assert!(!verify_canary(CipherSuite::LegacyAes128Cbc, &canary, "not-the-key").unwrap());

    let pw_blob = encrypt_legacy_cbc(b"LegacyVncPass99", "CustomLegacyKey", &iv);
    let dec = decrypt_legacy_cbc(&pw_blob, "CustomLegacyKey", MAX_PASSWORD_B64_BYTES).unwrap();
    assert_eq!(dec.method, METHOD_LEGACY_AES128_CBC);
    assert!(!dec.authenticated);
    assert_eq!(
        decode_password_utf8(dec.plaintext).unwrap().as_str(),
        "LegacyVncPass99"
    );

    // Unsupported cipher returns UnsupportedCipher.
    assert_eq!(
        decrypt_blob(
            CipherSuite::Unsupported,
            &pw_blob,
            "CustomLegacyKey",
            MAX_PASSWORD_B64_BYTES
        )
        .err(),
        Some(CryptoError::UnsupportedCipher)
    );
}

#[test]
fn independent_openssl_oracle_vectors_decrypt_accurately() {
    // Generated independently via OpenSSL (Python cryptography AESGCM with 16-byte nonce + 16-byte salt AAD,
    // PBKDF2-HMAC-SHA1 1000 iterations, password "mR3m", plaintext "ThisIsProtected").
    const OPENSSL_GCM16_VECTOR: &str =
        "ERERERERERERERERERERESIiIiIiIiIiIiIiIiIiIiJo+I4yKkyWYExMKeeC8FrRiNyhFabhiVW2PQcbnI6/";
    assert!(
        verify_canary(
            CipherSuite::Aes256Gcm {
                kdf_iterations: 1000
            },
            OPENSSL_GCM16_VECTOR,
            DEFAULT_MASTER_PASSWORD,
        )
        .unwrap()
    );

    // Generated independently via OpenSSL (Python cryptography AES-128-CBC + PKCS7,
    // key = MD5("mR3m"), iv = 0x33*16, plaintext "ThisIsProtected").
    const OPENSSL_CBC_VECTOR: &str = "MzMzMzMzMzMzMzMzMzMzM2/R1EVlZxe8ihPiZf2KoKE=";
    assert!(
        verify_canary(
            CipherSuite::LegacyAes128Cbc,
            OPENSSL_CBC_VECTOR,
            DEFAULT_MASTER_PASSWORD,
        )
        .unwrap()
    );
}
