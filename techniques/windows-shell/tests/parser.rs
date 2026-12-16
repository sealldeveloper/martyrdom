use std::{
    io::Write,
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_windows_shell::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}
fn input(path: std::path::PathBuf, basename: &str, source: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("basename".into(), Value::String(basename.into()));
    metadata.insert("source_path".into(), Value::String(source.into()));
    InputMessage {
        input_id: basename.into(),
        object_id: Some(Value::String("file-42".into())),
        staged_path: path,
        companions: Vec::new(),
        metadata,
    }
}
fn parse(input: InputMessage) -> CollectingSink {
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    sink
}

#[test]
fn parses_standalone_shortcut_with_profile_and_byte_provenance() {
    let sink = parse(input(
        fixture("sample.lnk"),
        "sample.lnk",
        r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\sample.lnk",
    ));
    assert_eq!(sink.artifacts.len(), 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "os.shortcut");
    assert_eq!(artifact.attributes["evidence_kind"], "shortcut");
    assert_eq!(
        artifact.attributes["target_path"],
        r"..\Documents\report.docx"
    );
    assert_eq!(artifact.attributes["profile_name"], "alice");
    assert_eq!(artifact.attributes["recent_document"], true);
    assert_eq!(artifact.provenance.byte_offset, Some(0));
    assert_eq!(artifact.provenance.byte_length, Some(130));
    let expected: Value = serde_json::from_slice(
        &std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("expected/sample-shortcut.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(expected["type"], artifact.artifact_type);
    assert_eq!(
        expected["evidence_kind"],
        artifact.attributes["evidence_kind"]
    );
    assert_eq!(expected["target_path"], artifact.attributes["target_path"]);
    assert_eq!(
        expected["target_write_time"],
        artifact.attributes["target_write_time"]
    );
    assert_eq!(expected["format"], artifact.provenance.format);
}

#[test]
fn parses_custom_destinations_without_executing_targets() {
    let sink = parse(input(
        fixture("sample.customDestinations-ms"),
        "f01b4d95cf55d32a.customDestinations-ms",
        r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\f01b4d95cf55d32a.customDestinations-ms",
    ));
    assert_eq!(sink.artifacts.len(), 2);
    assert!(sink.artifacts.iter().all(|artifact| {
        artifact.artifact_type == "os.jump_list"
            && artifact.attributes["evidence_kind"] == "jump_list"
            && artifact.attributes["jump_list_kind"] == "custom"
            && artifact.attributes["app_id"] == "f01b4d95cf55d32a"
            && artifact.provenance.byte_offset.is_some()
    }));
}

#[test]
fn parses_automatic_destinations_compound_stream_and_destlist() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp
        .path()
        .join("1b4dd67f29cb1962.automaticDestinations-ms");
    let mut compound = cfb::create(&path).unwrap();
    let mut dest = vec![0u8; 32 + 114 + 8];
    dest[0..4].copy_from_slice(&1u32.to_le_bytes());
    dest[4..8].copy_from_slice(&1u32.to_le_bytes());
    dest[32 + 88..32 + 96].copy_from_slice(&1u64.to_le_bytes());
    dest[32 + 108..32 + 112].copy_from_slice(&5u32.to_le_bytes());
    dest[32 + 112..32 + 114].copy_from_slice(&4u16.to_le_bytes());
    for (index, word) in "test".encode_utf16().enumerate() {
        let offset = 32 + 114 + index * 2;
        dest[offset..offset + 2].copy_from_slice(&word.to_le_bytes());
    }
    compound
        .create_stream("/DestList")
        .unwrap()
        .write_all(&dest)
        .unwrap();
    compound
        .create_stream("/1")
        .unwrap()
        .write_all(&std::fs::read(fixture("sample.lnk")).unwrap())
        .unwrap();
    drop(compound);

    let sink = parse(input(
        path,
        "1b4dd67f29cb1962.automaticDestinations-ms",
        r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\1b4dd67f29cb1962.automaticDestinations-ms",
    ));
    assert_eq!(sink.artifacts.len(), 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "os.jump_list");
    assert_eq!(artifact.attributes["jump_list_kind"], "automatic");
    assert_eq!(artifact.attributes["destination_entry_id"], 1);
    assert_eq!(artifact.attributes["access_count"], 5);
    assert_eq!(artifact.provenance.locator, "cfb:/1");
}

#[test]
fn rejects_malformed_shortcuts_and_honors_cancellation() {
    let malformed = input(
        fixture("malformed.lnk"),
        "malformed.lnk",
        r"C:\Users\alice\Desktop\malformed.lnk",
    );
    let mut sink = CollectingSink::default();
    let error = parse_input(
        &malformed,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::Malformed(_)));

    let mut sink = CollectingSink::default();
    let error = parse_input(
        &input(
            fixture("sample.lnk"),
            "sample.lnk",
            r"C:\Users\alice\Desktop\sample.lnk",
        ),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));
}
