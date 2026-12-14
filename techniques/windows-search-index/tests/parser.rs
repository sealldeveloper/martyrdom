use martyrdom_windows_search_index::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, json};
use std::{path::PathBuf, sync::atomic::AtomicBool};

fn input(path: &str) -> InputMessage {
    InputMessage {
        input_id: "search".into(),
        object_id: Some(json!(7)),
        staged_path: PathBuf::from(path),
        companions: vec![],
        metadata: Map::from_iter([(
            "source_path".into(),
            json!("/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.db"),
        )]),
    }
}

#[test]
fn parses_safe_property_store_fields_and_omits_content() {
    let fixture = format!("{}/fixtures/Windows.db", env!("CARGO_MANIFEST_DIR"));
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(&fixture),
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let a = &sink.artifacts[0];
    assert_eq!(a.artifact_type, "os.search_index_item");
    assert_eq!(a.attributes["work_id"], 42);
    assert_eq!(a.attributes["path"], r"C:\Users\Ada\notes.txt");
    assert_eq!(a.attributes["size_bytes"], 1234);
    assert_eq!(a.attributes["kind"], "document");
    assert!(
        a.attributes["gather_time"]["utc"]
            .as_str()
            .unwrap()
            .ends_with('Z')
    );
    let encoded = serde_json::to_string(a).unwrap();
    assert!(!encoded.contains("TOP SECRET BODY CONTENT"));
    assert!(encoded.contains("indexed body text"));
}
#[test]
fn rejects_private_content_option() {
    assert!(matches!(
        ParseConfig::from_json(&json!({"includePrivateContent":true})),
        Err(PluginError::InvalidConfig(_))
    ));
}
#[test]
#[cfg(unix)]
fn rejects_symlink_input() {
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir().unwrap();
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/Windows.db");
    let link = temp.path().join("Windows.db");
    symlink(fixture, &link).unwrap();
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &input(link.to_str().unwrap()),
            ParseConfig::default(),
            &AtomicBool::new(false),
            &mut sink
        ),
        Err(PluginError::UnsupportedInput(_))
    ));
}
#[test]
fn record_limit_fails_closed() {
    let fixture = format!("{}/fixtures/Windows.db", env!("CARGO_MANIFEST_DIR"));
    let config = ParseConfig::from_json(&json!({"maxRecords":2})).unwrap();
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(&input(&fixture), config, &AtomicBool::new(false), &mut sink),
        Err(PluginError::RecordLimit(2))
    ));
}
