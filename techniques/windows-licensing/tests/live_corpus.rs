use martyrdom_windows_licensing::{MAX_BYTES, audit_file_limited};
use std::{path::PathBuf, sync::atomic::AtomicBool};
#[test]
fn inventories_explicit_original_software_hive_without_logging_licensing_keys() {
    let Some(path) = std::env::var_os("MARTYRDOM_LICENSING_SOFTWARE") else {
        eprintln!("not run: set MARTYRDOM_LICENSING_SOFTWARE");
        return;
    };
    let result = audit_file_limited(
        &PathBuf::from(path),
        "original/SOFTWARE",
        None,
        &AtomicBool::new(false),
        MAX_BYTES,
        &[],
    )
    .unwrap();
    assert_eq!(result[0]["type"], "os.licensing_installation");
    assert!(result[0]["attributes"]["productName"].is_string());
    for artifact in &result {
        assert_eq!(artifact["attributes"]["activationValidity"], "not_assessed");
    }
    eprintln!(
        "validated {} licensing artifacts; product-key values suppressed",
        result.len()
    );
}
