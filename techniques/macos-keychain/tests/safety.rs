#[cfg(unix)]
#[test]
fn rejects_symlink_primary() {
    use martyrdom_macos_keychain::{
        CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
    };
    use serde_json::{Map, json};
    use std::{
        os::unix::fs::symlink,
        sync::{Arc, atomic::AtomicBool},
    };
    let d = tempfile::tempdir().unwrap();
    let real = d.path().join("real");
    std::fs::write(&real, b"SQLite format 3\0").unwrap();
    let link = d.path().join("keychain-2.db");
    symlink(real, &link).unwrap();
    let i = InputMessage {
        input_id: "x".into(),
        object_id: None,
        staged_path: link,
        companions: vec![],
        metadata: Map::from_iter([("basename".into(), json!("keychain-2.db"))]),
    };
    let mut s = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &i,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut s
        ),
        Err(PluginError::UnsupportedInput(_))
    ));
}
