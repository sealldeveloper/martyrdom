use martyrdom_firefox_credential_audit::{CollectingSink, InputMessage, ParseConfig, audit_input};
use serde_json::{Map, json};
use std::sync::atomic::AtomicBool;

#[test]
fn audits_opt_in_cursed_credential_profile_read_only() {
    let Some(root) = std::env::var_os("MARTYRDOM_FIREFOX_CREDENTIAL_PROFILE") else {
        eprintln!("skipping: set MARTYRDOM_FIREFOX_CREDENTIAL_PROFILE");
        return;
    };
    let root = std::path::PathBuf::from(root);
    let config = ParseConfig::default();
    let mut key_sink = CollectingSink::default();
    let key = InputMessage {
        input_id: "key".into(),
        object_id: None,
        staged_path: root.join("key4.db"),
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!("profile/key4.db"))]),
    };
    audit_input(&key, &config, &AtomicBool::new(false), &mut key_sink).unwrap();
    let key_attributes = &key_sink.artifacts[0].attributes;
    assert_eq!(key_attributes["primaryPasswordState"], "set");
    assert_eq!(
        key_attributes["offlineRecoveryState"],
        "ready_requires_primary_password_candidate"
    );
    assert_eq!(key_attributes["keyInventory"]["sdrPrivateKeyPresent"], true);

    let mut login_sink = CollectingSink::default();
    let logins = InputMessage {
        input_id: "logins".into(),
        object_id: None,
        staged_path: root.join("logins.json"),
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!("profile/logins.json"))]),
    };
    audit_input(&logins, &config, &AtomicBool::new(false), &mut login_sink).unwrap();
    let login_attributes = &login_sink.artifacts[0].attributes;
    assert_eq!(login_attributes["loginInventory"]["loginCount"], 1);
    assert_eq!(login_attributes["compatibility"], "supported");
    assert_eq!(login_attributes["credentialPlaintextEmitted"], false);
    eprintln!(
        "validated protected key4.db and {} structurally compatible login",
        login_attributes["loginInventory"]["loginCount"]
    );
}
