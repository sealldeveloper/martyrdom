use martyrdom_linux_keyrings::{
    KWALLET_SUPPORT, LinuxKeyringError, LinuxKeyringFormat, decrypt_gnome_keyring,
    identify_keyring_format, inspect_gnome_keyring,
};

const VECTOR: &[u8] = include_bytes!("vectors/login.keyring");
const PASSWORD: &str = "correct horse battery staple";

#[test]
fn independent_legacy_vector_recovers_exact_safe_storage_secret() {
    let metadata = inspect_gnome_keyring(VECTOR).unwrap();
    assert_eq!(metadata.name.as_deref(), Some("login"));
    assert_eq!(metadata.item_count, 2);
    assert_eq!(metadata.hash_iterations, 2048);
    assert!(metadata.lock_on_idle && metadata.lock_after);

    let keyring = decrypt_gnome_keyring(VECTOR, PASSWORD).unwrap();
    assert_eq!(
        keyring.items[0].display_name.as_deref(),
        Some("Chrome Safe Storage")
    );
    assert_eq!(keyring.items[0].attributes.len(), 2);
    let secret = keyring
        .unique_secret_by_display_name(&["Chrome Safe Storage"])
        .unwrap();
    assert_eq!(secret.as_slice(), b"raw-keyring-secret-12345");
    assert_eq!(keyring.items[1].secret(), &[0, 255, 1, 2]);
}

#[test]
fn wrong_password_and_ciphertext_corruption_fail_integrity() {
    assert_eq!(
        decrypt_gnome_keyring(VECTOR, "wrong password").unwrap_err(),
        LinuxKeyringError::Integrity
    );
    let mut corrupt = VECTOR.to_vec();
    *corrupt.last_mut().unwrap() ^= 1;
    assert_eq!(
        decrypt_gnome_keyring(&corrupt, PASSWORD).unwrap_err(),
        LinuxKeyringError::Integrity
    );
}

#[test]
fn lookup_is_exact_and_ambiguous_queries_fail_closed() {
    let keyring = decrypt_gnome_keyring(VECTOR, PASSWORD).unwrap();
    assert_eq!(
        keyring
            .unique_secret_by_display_name(&["chrome safe storage"])
            .unwrap_err(),
        LinuxKeyringError::SecretNotFound
    );
    assert_eq!(
        keyring
            .unique_secret_by_display_name(&["Chrome Safe Storage", "Unrelated Secret"])
            .unwrap_err(),
        LinuxKeyringError::AmbiguousSecret
    );
    assert_eq!(
        keyring.unique_secret_by_display_name(&[]).unwrap_err(),
        LinuxKeyringError::InvalidQuery
    );
}

#[test]
fn secret_debug_output_is_redacted() {
    let keyring = decrypt_gnome_keyring(VECTOR, PASSWORD).unwrap();
    let debug = format!("{keyring:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("raw-keyring-secret-12345"));
    assert!(!debug.contains(PASSWORD));
}

#[test]
fn structural_bounds_and_versions_fail_closed() {
    assert_eq!(
        inspect_gnome_keyring(&VECTOR[..40]).unwrap_err(),
        LinuxKeyringError::Malformed
    );
    let mut version = VECTOR.to_vec();
    version[16] = 1;
    assert_eq!(
        inspect_gnome_keyring(&version).unwrap_err(),
        LinuxKeyringError::UnsupportedVersion
    );
    let mut work = VECTOR.to_vec();
    let marker = 2048_u32.to_be_bytes();
    let offset = work.windows(4).position(|window| window == marker).unwrap();
    work[offset..offset + 4].copy_from_slice(&1_000_001_u32.to_be_bytes());
    assert_eq!(
        inspect_gnome_keyring(&work).unwrap_err(),
        LinuxKeyringError::WorkFactor
    );
    assert_eq!(
        inspect_gnome_keyring(&vec![0; 32 * 1024 * 1024 + 1]).unwrap_err(),
        LinuxKeyringError::InputTooLarge
    );
}

#[test]
fn invalid_password_shape_is_rejected_without_reflection() {
    assert_eq!(
        decrypt_gnome_keyring(VECTOR, "bad\0password").unwrap_err(),
        LinuxKeyringError::InvalidPassword
    );
    assert_eq!(
        decrypt_gnome_keyring(VECTOR, &"x".repeat(1_025)).unwrap_err(),
        LinuxKeyringError::InvalidPassword
    );
}

#[test]
fn kwallet_has_a_separate_strict_parser() {
    let header = b"KWALLET\n\r\0\r\n\0\0\x03\0";
    assert_eq!(identify_keyring_format(header), LinuxKeyringFormat::KWallet);
    assert!(KWALLET_SUPPORT.supported);
    assert!(KWALLET_SUPPORT.reason.contains("GPG-backed"));
    assert_eq!(
        inspect_gnome_keyring(header).unwrap_err(),
        LinuxKeyringError::UnsupportedFormat
    );
}
