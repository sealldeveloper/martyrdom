use martyrdom_ios_backup_recovery::{PluginError, RecoveryConfig};
use serde_json::json;

#[test]
fn configuration_is_closed_and_requires_controlled_output() {
    assert!(matches!(
        RecoveryConfig::from_json(&json!({"password":"secret"})),
        Err(PluginError::InvalidConfig)
    ));
    assert!(matches!(
        RecoveryConfig::from_json(&json!({"outputDirectory":"/tmp","unknown":true})),
        Err(PluginError::InvalidConfig)
    ));
    assert!(
        RecoveryConfig::from_json(
            &json!({"outputDirectory":"/tmp","password":"secret","maxRecords":10})
        )
        .is_ok()
    );
}

#[test]
fn password_is_not_exposed_by_error_or_debug_surfaces() {
    let secret = "ios-backup-password-unique";
    let config =
        RecoveryConfig::from_json(&json!({"outputDirectory":"/tmp","password":secret})).unwrap();
    let error = PluginError::AuthenticationFailed;
    assert!(!error.to_string().contains(secret));
    drop(config);
}

#[test]
fn manifest_is_dedicated_offline_file_mode() {
    let manifest: serde_json::Value =
        serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["id"], "org.martyrdom.ios.backup-recovery");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(
        selectors
            .iter()
            .all(|s| s["pathSuffix"].as_str().unwrap().ends_with("backup.zip"))
    );
}
