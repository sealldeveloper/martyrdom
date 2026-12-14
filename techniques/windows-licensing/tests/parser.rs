use martyrdom_windows_licensing::{
    MAX_BYTES, RegistryValue, Values, audit_file_limited, decode_legacy_product_id, parse_values,
    valid_product_key,
};
use notatin::cell_value::CellValue;
use std::{path::PathBuf, sync::atomic::AtomicBool};
fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}
fn string(values: &mut Values, name: &str, value: &str) {
    values.insert(
        name.to_ascii_lowercase(),
        RegistryValue {
            value: CellValue::String(value.into()),
            offset: 123,
        },
    );
}
#[test]
fn parses_synthetic_hive_with_exact_stored_key_and_does_not_assume_activation() {
    let result = audit_file_limited(
        &fixture("SOFTWARE.synthetic"),
        "C/Windows/System32/config/SOFTWARE",
        None,
        &AtomicBool::new(false),
        MAX_BYTES,
        &[],
    )
    .unwrap();
    assert_eq!(
        result[0]["attributes"]["productName"],
        "Windows 10 Synthetic"
    );
    assert_eq!(result[0]["attributes"]["recoveredKeyCount"], 1);
    assert_eq!(
        result[1]["attributes"]["productKey"],
        "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"
    );
    assert_eq!(result[1]["sensitivity"], "secret");
    assert_eq!(
        result[1]["attributes"]["activationValidity"],
        "not_assessed"
    );
    assert_eq!(
        result[2]["attributes"]["productKey"],
        serde_json::Value::Null
    );
    assert_eq!(
        result[2]["attributes"]["reason"],
        "unsupported_version_or_encoding"
    );
    assert!(result[1]["attributes"]["keySource"]["valueCellOffset"].is_number());
    assert_eq!(
        result[0]["provenance"]["registryLastWrittenFiletime"],
        "133486382450000000"
    );
}
#[test]
fn legacy_vector_is_version_gated_and_matches_independent_integer_decode() {
    let mut bytes = vec![0; 164];
    bytes[52..67].copy_from_slice(&(1u8..16).collect::<Vec<_>>());
    assert_eq!(
        decode_legacy_product_id(&bytes, "6.1").unwrap(),
        "QWXBG-9RBY2-MCG7P-KT6GW-XP4VP"
    );
    for version in ["6.2", "6.3", "10.0", "", "invalid"] {
        assert!(decode_legacy_product_id(&bytes, version).is_none());
    }
    assert!(decode_legacy_product_id(&[0; 164], "6.1").is_none());
    assert!(decode_legacy_product_id(&bytes[..60], "6.1").is_none());
    let result = audit_file_limited(
        &fixture("SOFTWARE.legacy"),
        "SOFTWARE",
        None,
        &AtomicBool::new(false),
        MAX_BYTES,
        &[],
    )
    .unwrap();
    assert_eq!(
        result[1]["attributes"]["productKey"],
        "QWXBG-9RBY2-MCG7P-KT6GW-XP4VP"
    );
}
#[test]
fn malformed_backup_value_is_not_echoed_as_a_recovered_key() {
    let mut spp = Values::new();
    string(
        &mut spp,
        "BackupProductKeyDefault",
        "PRIVATE_MALFORMED_SENTINEL",
    );
    let result = parse_values(&Values::new(), &spp, "SOFTWARE", 0, 0, &[]).unwrap();
    assert_eq!(result[1]["attributes"]["recovered"], false);
    assert_eq!(
        result[1]["attributes"]["productKey"],
        serde_json::Value::Null
    );
    assert!(
        !serde_json::to_string(&result)
            .unwrap()
            .contains("PRIVATE_MALFORMED_SENTINEL")
    );
    assert!(!valid_product_key("AAAAA-BBBBB-CCCCC-DDDDD-EEEE!"));
}
#[test]
fn cancellation_bounds_bad_hive_and_companions_fail_closed() {
    let path = fixture("SOFTWARE.synthetic");
    assert!(audit_file_limited(&path, "p", None, &AtomicBool::new(true), MAX_BYTES, &[]).is_err());
    assert!(audit_file_limited(&path, "p", None, &AtomicBool::new(false), 4096, &[]).is_err());
    let temp = tempfile::tempdir().unwrap();
    let bad = temp.path().join("SOFTWARE");
    std::fs::write(&bad, [0; 4096]).unwrap();
    assert!(audit_file_limited(&bad, "p", None, &AtomicBool::new(false), MAX_BYTES, &[]).is_err());
    assert!(
        audit_file_limited(
            &path,
            "p",
            None,
            &AtomicBool::new(false),
            MAX_BYTES,
            &[temp.path().join("unrelated.LOG1")]
        )
        .is_err()
    );
    #[cfg(unix)]
    {
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(path, &link).unwrap();
        assert!(
            audit_file_limited(&link, "p", None, &AtomicBool::new(false), MAX_BYTES, &[]).is_err()
        );
    }
}
#[test]
fn empty_transaction_logs_are_not_reported_as_replayed() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("SOFTWARE");
    std::fs::copy(fixture("SOFTWARE.synthetic"), &path).unwrap();
    let log = temp.path().join("SOFTWARE.LOG1");
    std::fs::write(&log, []).unwrap();
    let result = audit_file_limited(
        &path,
        "SOFTWARE",
        None,
        &AtomicBool::new(false),
        MAX_BYTES,
        &[log.clone()],
    )
    .unwrap();
    assert_eq!(
        result[0]["provenance"]["transactionLogNames"],
        serde_json::json!([])
    );
    assert!(
        audit_file_limited(
            &path,
            "SOFTWARE",
            None,
            &AtomicBool::new(false),
            MAX_BYTES,
            &[log.clone(), log]
        )
        .is_err()
    );
}
#[test]
fn selected_scalar_bounds_are_not_silently_truncated() {
    let mut current = Values::new();
    string(&mut current, "ProductName", &"x".repeat(4097));
    assert!(parse_values(&current, &Values::new(), "p", 0, 0, &[]).is_err());
}
