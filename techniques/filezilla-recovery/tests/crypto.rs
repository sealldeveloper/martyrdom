use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use martyrdom_filezilla_recovery::crypto::{
    CryptoError, MasterKeyCache, decode_base64_password, decrypt_crypt_password,
    encrypt_crypt_password_for_test, parse_pubkey, x25519, x25519_basepoint,
};

fn hex32(s: &str) -> [u8; 32] {
    let bytes = hex::decode(s).expect("valid hex");
    bytes.try_into().expect("32 bytes")
}

#[test]
fn rfc7748_section_5_2_test_vectors() {
    // RFC 7748 §5.2 Vector 1
    let scalar1 = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    let u1 = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    let expected1 = hex32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    assert_eq!(x25519(&scalar1, &u1), expected1);

    // RFC 7748 §5.2 Vector 2
    let scalar2 = hex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
    let u2 = hex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
    let expected2 = hex32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
    assert_eq!(x25519(&scalar2, &u2), expected2);
}

#[test]
fn rfc7748_section_6_1_diffie_hellman_vector() {
    let alice_priv = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let alice_pub_expected =
        hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob_priv = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let bob_pub_expected =
        hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared_expected =
        hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    let alice_pub = x25519_basepoint(&alice_priv);
    let bob_pub = x25519_basepoint(&bob_priv);
    assert_eq!(alice_pub, alice_pub_expected);
    assert_eq!(bob_pub, bob_pub_expected);

    assert_eq!(x25519(&alice_priv, &bob_pub), shared_expected);
    assert_eq!(x25519(&bob_priv, &alice_pub), shared_expected);
}

#[test]
fn filezilla_crypt_roundtrip_space_delimited_and_single_blob() {
    let master = "MasterPass#2026!";
    let master_salt = [0x42u8; 32];
    let eph_priv = [0x17u8; 32];
    let eph_salt = [0x99u8; 32];
    let mut cache = MasterKeyCache::default();

    // 1. 3-token space-delimited format with 32B pubkey (salt in pass body).
    let (pubkey_32, body_3tok) =
        encrypt_crypt_password_for_test(b"SftpSecret!1", master, None, eph_priv, eph_salt, true);
    let recovered = decrypt_crypt_password(&body_3tok, Some(&pubkey_32), None, master, &mut cache)
        .expect("decrypt 3-token 32B pubkey");
    assert_eq!(recovered.as_str(), "SftpSecret!1");

    // 2. 3-token format with 64B pubkey (recipient_pub || master_salt).
    let (pubkey_64, body_3tok_msalt) = encrypt_crypt_password_for_test(
        b"FtpsSecret#2",
        master,
        Some(master_salt),
        eph_priv,
        eph_salt,
        true,
    );
    let recovered2 = decrypt_crypt_password(
        &body_3tok_msalt,
        Some(&pubkey_64),
        None,
        master,
        &mut cache,
    )
    .expect("decrypt 3-token 64B pubkey");
    assert_eq!(recovered2.as_str(), "FtpsSecret#2");

    // 3. Single-blob libfilezilla format using file_encryptor fallback.
    let (pubkey_enc, body_blob) = encrypt_crypt_password_for_test(
        b"LastServer$3",
        master,
        Some(master_salt),
        eph_priv,
        eph_salt,
        false,
    );
    let encryptor = parse_pubkey(&pubkey_enc).expect("valid encryptor");
    let recovered3 =
        decrypt_crypt_password(&body_blob, None, Some(&encryptor), master, &mut cache)
            .expect("decrypt single-blob with encryptor");
    assert_eq!(recovered3.as_str(), "LastServer$3");

    // 4. Wrong master password fails closed.
    let err = decrypt_crypt_password(&body_3tok, Some(&pubkey_32), None, "wrong-master", &mut cache)
        .unwrap_err();
    assert_eq!(err, CryptoError::AuthenticationFailed);

    // 5. Tampered ciphertext fails GCM authentication.
    let mut parts: Vec<String> = body_3tok
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect();
    let mut ct = BASE64.decode(&parts[2]).unwrap();
    ct[0] ^= 0x01;
    parts[2] = BASE64.encode(ct);
    let tampered = parts.join(" ");
    let err_tamper =
        decrypt_crypt_password(&tampered, Some(&pubkey_32), None, master, &mut cache).unwrap_err();
    assert_eq!(err_tamper, CryptoError::AuthenticationFailed);
}

#[test]
fn filezilla_crypt_rejects_small_order_ephemeral_point() {
    let master = "MasterPass#2026!";
    let master_salt = [0x11u8; 32];
    let (pubkey_64, _) = encrypt_crypt_password_for_test(
        b"test",
        master,
        Some(master_salt),
        [0x22u8; 32],
        [0x33u8; 32],
        true,
    );
    // Ephemeral pubkey = all zeros (small-order point on Curve25519 -> shared secret = 0).
    let zero_eph = BASE64.encode([0u8; 32]);
    let salt = BASE64.encode([0x33u8; 32]);
    let fake_ct = BASE64.encode([0x55u8; 24]);
    let body = format!("{zero_eph} {salt} {fake_ct}");
    let mut cache = MasterKeyCache::default();
    let err = decrypt_crypt_password(&body, Some(&pubkey_64), None, master, &mut cache).unwrap_err();
    assert_eq!(err, CryptoError::WeakSharedSecret);
}

#[test]
fn base64_password_decoding_and_validation() {
    let decoded = decode_base64_password(&BASE64.encode("p@ssw0rd!")).unwrap();
    assert_eq!(decoded.as_str(), "p@ssw0rd!");
    assert_eq!(
        decode_base64_password("!!!not-base64!!!").unwrap_err(),
        CryptoError::InvalidBase64
    );
    assert_eq!(
        decode_base64_password(&BASE64.encode([0xffu8, 0xfe, 0xfd])).unwrap_err(),
        CryptoError::InvalidSecretEncoding
    );
}
