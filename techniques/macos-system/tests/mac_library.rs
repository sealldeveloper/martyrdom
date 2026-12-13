use postmortem_macos_system::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::json;
use std::{path::Path, sync::atomic::AtomicBool};
fn run(p: &Path, source: &str, c: ParseConfig) -> Result<CollectingSink, PluginError> {
    let input = InputMessage {
        input_id: "synthetic".into(),
        object_id: None,
        staged_path: p.into(),
        companions: vec![],
        metadata: json!({"source_path":source}).as_object().unwrap().clone(),
    };
    let mut s = CollectingSink::default();
    parse_input(&input, c, &AtomicBool::new(false), &mut s)?;
    for a in &s.artifacts {
        assert_eq!(a.provenance.source, source);
        assert_eq!(a.sensitivity, "private");
        assert!(!serde_json::to_string(a).unwrap().contains("CANARY"));
    }
    Ok(s)
}
fn prefs(name: &str, data: serde_json::Value) -> CollectingSink {
    let file = tempfile::NamedTempFile::new().unwrap();
    plist::to_file_binary(file.path(), &data).unwrap();
    run(
        file.path(),
        &format!("/Library/Preferences/{name}.plist"),
        ParseConfig::default(),
    )
    .unwrap()
}
#[test]
fn networks() {
    let s = prefs(
        "com.apple.wifi.known-networks",
        json!({"wifi.network.ssid.CANARY":{"SSIDString":"Lab","Password":"CANARY","JoinedBySystemAt":"2020-03-02T00:00:00Z"}}),
    );
    assert_eq!(s.artifacts[0].attributes["ssid"], "Lab");
    assert!(s.artifacts[0].timestamp.is_some());
    let s = prefs(
        "SystemConfiguration/com.apple.airport.preferences",
        json!({"KnownNetworks":{"key":{"SSIDString":"Old"}}}),
    );
    assert_eq!(s.artifacts[0].attributes["ssid"], "Old");
    let s = prefs(
        "com.apple.Bluetooth",
        json!({"DeviceCache":{"00-11-22-33-44-AA":{"Name":"Mouse","LinkKey":"CANARY"}},"PairedDevices":["00:11:22:33:44:aa"]}),
    );
    assert_eq!(s.artifacts.len(), 1);
    assert_eq!(s.artifacts[0].attributes["paired"], true);
}
#[test]
fn history_and_shares() {
    let s = prefs(
        "com.apple.finder",
        json!({"FXRecentFolders":[{"name":"Work","file-bookmark":"CANARY"}],"GoToFieldHistory":["/tmp","smb://user:CANARY@files.test/Team/sub?token=CANARY"]}),
    );
    assert_eq!(s.artifacts[0].artifact_type, "os.finder_history");
    assert_eq!(s.artifacts[1].attributes["path"], "/tmp");
    assert_eq!(s.artifacts[2].artifact_type, "os.mac_network");
    assert_eq!(s.artifacts[2].attributes["host"], "files.test");
    assert_eq!(s.artifacts[2].attributes["share"], "Team");
}
#[test]
fn path_only() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), b"CANARY").unwrap();
    for (source, ty) in [
        ("/Users/u/.Trash/.bash_history", "os.trash"),
        ("/Volumes/v/.Trashes/501/a", "os.trash"),
        (
            "/Users/u/Library/Mobile Documents/com~apple~CloudDocs/a",
            "os.mac_cloud",
        ),
    ] {
        let s = run(file.path(), source, ParseConfig::default()).unwrap();
        assert_eq!(s.artifacts[0].artifact_type, ty);
        assert_eq!(s.artifacts[0].attributes["size_bytes"], 6);
        assert!(s.artifacts[0].timestamp.is_none());
    }
}
#[test]
fn cloud() {
    let s = prefs(
        "MobileMeAccounts",
        json!({"Accounts":[{"AccountID":"CANARY","Services":[{"Name":"CLOUDDOCS","Enabled":true,"AuthToken":"CANARY"}]}]}),
    );
    assert_eq!(s.artifacts[0].attributes["enabled"], true);
    let file = tempfile::NamedTempFile::new().unwrap();
    rusqlite::Connection::open(file.path()).unwrap().execute_batch("CREATE TABLE client_items(item_filename TEXT,item_size INTEGER,token TEXT);INSERT INTO client_items VALUES('Report',42,'CANARY');CREATE VIEW server_items AS SELECT token AS name FROM client_items;").unwrap();
    let s = run(
        file.path(),
        "/Users/u/Library/Application Support/CloudDocs/session/db/client.db",
        ParseConfig::default(),
    )
    .unwrap();
    assert_eq!(s.artifacts.len(), 1);
    assert_eq!(s.artifacts[0].attributes["size_bytes"], 42);
}
#[test]
fn limits() {
    let f = tempfile::NamedTempFile::new().unwrap();
    plist::to_file_xml(f.path(), &json!({"GoToFieldHistory":["/a","/b"]})).unwrap();
    let source = "/Library/Preferences/com.apple.finder.plist";
    assert!(matches!(
        run(
            f.path(),
            source,
            ParseConfig {
                max_records: 1,
                ..Default::default()
            }
        ),
        Err(PluginError::RecordLimit(1))
    ));
    assert!(matches!(
        run(
            f.path(),
            source,
            ParseConfig {
                max_plist_depth: 1,
                ..Default::default()
            }
        ),
        Err(PluginError::PlistDepthLimit(1))
    ));
    assert!(
        run(
            f.path(),
            source,
            ParseConfig {
                include_recent_targets: false,
                ..Default::default()
            }
        )
        .unwrap()
        .artifacts
        .is_empty()
    );
}
