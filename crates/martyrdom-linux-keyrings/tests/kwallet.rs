use martyrdom_linux_keyrings::{
    KWalletCipher, KWalletHash, LinuxKeyringError, LinuxKeyringFormat, decrypt_kwallet,
    identify_keyring_format, inspect_kwallet,
};

const LEGACY: &[u8] = include_bytes!("vectors/kdewallet-legacy.kwl");
const MODERN: &[u8] = include_bytes!("vectors/kdewallet-modern.kwl");
const SALT: &[u8] = include_bytes!("vectors/kdewallet-modern.salt");

#[test]
fn decrypts_independent_legacy_and_modern_vectors() {
    let legacy_meta = inspect_kwallet(LEGACY).unwrap();
    assert_eq!(legacy_meta.cipher, KWalletCipher::BlowfishCbc);
    assert_eq!(legacy_meta.hash, KWalletHash::LegacySha1);
    assert!(!legacy_meta.requires_salt);
    let legacy = decrypt_kwallet(LEGACY, "correct horse battery staple", None).unwrap();
    assert_eq!(
        legacy
            .unique_password_by_key(&["Chrome Safe Storage"])
            .unwrap()
            .as_slice(),
        b"kwallet-chrome-safe-storage"
    );

    let modern_meta = inspect_kwallet(MODERN).unwrap();
    assert_eq!(modern_meta.hash, KWalletHash::Pbkdf2Sha512);
    assert!(modern_meta.requires_salt);
    let modern = decrypt_kwallet(MODERN, "correct horse battery staple", Some(SALT)).unwrap();
    assert_eq!(
        modern
            .unique_password_by_key(&["Chrome Safe Storage"])
            .unwrap()
            .as_slice(),
        b"kwallet-chrome-safe-storage"
    );
}

#[test]
fn passwords_are_not_reflected_and_integrity_fails_closed() {
    let marker = "DO-NOT-REFLECT-KWALLET-PASSWORD";
    let error = decrypt_kwallet(LEGACY, marker, None).unwrap_err();
    assert!(matches!(
        error,
        LinuxKeyringError::Integrity | LinuxKeyringError::Malformed
    ));
    assert!(!format!("{error:?} {error}").contains(marker));

    assert_eq!(
        decrypt_kwallet(MODERN, "correct horse battery staple", None).unwrap_err(),
        LinuxKeyringError::MissingCompanion
    );
    assert_eq!(
        decrypt_kwallet(MODERN, "correct horse battery staple", Some(b"short")).unwrap_err(),
        LinuxKeyringError::MalformedCompanion
    );
    let mut corrupt = LEGACY.to_vec();
    *corrupt.last_mut().unwrap() ^= 1;
    assert_eq!(
        decrypt_kwallet(&corrupt, "correct horse battery staple", None).unwrap_err(),
        LinuxKeyringError::Integrity
    );
}

#[test]
fn gpg_wallet_is_explicitly_unsupported() {
    let mut gpg = b"KWALLET\n\r\0\r\n".to_vec();
    gpg.extend_from_slice(&[0, 0, 2, 0]);
    gpg.extend_from_slice(b"opaque-gpg-packet");
    assert_eq!(identify_keyring_format(&gpg), LinuxKeyringFormat::KWallet);
    assert_eq!(
        decrypt_kwallet(&gpg, "password", None).unwrap_err(),
        LinuxKeyringError::UnsupportedVersion
    );
}
