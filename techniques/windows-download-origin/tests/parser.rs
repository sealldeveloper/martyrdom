use std::sync::{Arc, atomic::AtomicBool};

use martyrdom_windows_download_origin::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, json};

fn fixture() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/payload.exe.Zone.Identifier")
}

fn sidecar_input() -> InputMessage {
    InputMessage {
        input_id: "motw".into(),
        object_id: Some(json!("ads-object-7")),
        staged_path: fixture(),
        companions: Vec::new(),
        metadata: Map::from_iter([
            (
                "source_path".into(),
                json!("/Users/Alice/Downloads/payload.exe.Zone.Identifier"),
            ),
            ("parent_object_id".into(), json!(42)),
            (
                "timestamps".into(),
                json!({
                    "downloaded":{
                        "raw":"133485408000000000",
                        "epoch":"windows-filetime",
                        "unit":"100ns",
                        "precision":"100ns",
                        "timezone":"UTC"
                    }
                }),
            ),
        ]),
    }
}

#[test]
fn parses_motw_and_preserves_full_urls() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &sidecar_input(),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    assert_eq!(sink.artifacts.len(), 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "os.download_origin");
    assert_eq!(artifact.category, "operating-system");
    assert_eq!(artifact.sensitivity, "private");
    assert_eq!(
        artifact.timestamp.as_deref(),
        Some("2024-01-01T00:00:00.000000000Z")
    );
    assert_eq!(artifact.attributes["zoneId"], 3);
    assert_eq!(artifact.attributes["zoneIdRaw"], "3");
    assert_eq!(artifact.attributes["zoneName"], "internet");
    assert_eq!(artifact.attributes["appZoneId"], "4");
    assert_eq!(artifact.attributes["appZoneIdNumber"], 4);
    assert_eq!(
        artifact.attributes["lastWriterPackageFamilyName"],
        "Microsoft.MicrosoftEdge_8wekyb3d8bbwe"
    );
    assert_eq!(artifact.attributes["hostUrl"]["parseStatus"], "parsed");
    assert_eq!(artifact.attributes["hostUrl"]["scheme"], "https");
    assert_eq!(artifact.attributes["hostUrl"]["host"], "downloads.example");
    assert_eq!(
        artifact.attributes["hostUrl"]["origin"],
        "https://downloads.example"
    );
    assert_eq!(artifact.attributes["hostUrl"]["userinfoRedacted"], false);
    assert_eq!(artifact.attributes["hostUrl"]["pathRedacted"], false);
    assert_eq!(artifact.attributes["hostUrl"]["queryRedacted"], false);
    assert_eq!(artifact.attributes["hostUrl"]["fragmentRedacted"], false);
    assert_eq!(artifact.attributes["hostUrl"]["rawValueEmitted"], true);
    assert_eq!(
        artifact.attributes["hostUrl"]["path"],
        "/private/build/payload.exe"
    );
    assert_eq!(
        artifact.attributes["hostUrl"]["query"],
        "sig=HOST_SECRET&key=ANOTHER_SECRET"
    );
    assert_eq!(artifact.attributes["hostUrl"]["fragment"], "download-fragment");
    assert_eq!(
        artifact.attributes["hostUrl"]["url"],
        "https://download-user:download-password@downloads.example/private/build/payload.exe?sig=HOST_SECRET&key=ANOTHER_SECRET#download-fragment"
    );
    assert_eq!(
        artifact.attributes["hostUrl"]["safeDisplay"],
        artifact.attributes["hostUrl"]["url"]
    );
    assert_eq!(artifact.attributes["parentEvidence"]["objectId"], 42);
    assert_eq!(
        artifact.attributes["parentEvidence"]["path"],
        "/Users/Alice/Downloads/payload.exe"
    );
    assert_eq!(
        artifact.attributes["parentEvidence"]["relationship"],
        "download_origin_of"
    );
    assert_eq!(
        artifact.provenance.source_object_id,
        Some(json!("ads-object-7"))
    );

    let serialized = serde_json::to_string(artifact).unwrap();
    assert!(serialized.contains("/private/build/payload.exe"));
    assert!(!serialized.contains("SHOULD_NOT_LEAK"));
}

#[test]
fn field_provenance_points_to_the_exact_value_bytes() {
    let bytes = std::fs::read(fixture()).unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &sidecar_input(),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let provenance = &sink.artifacts[0].attributes["fieldProvenance"];
    let host = &provenance["hostUrl"]["effective"];
    let offset: usize = host["byteOffset"].as_str().unwrap().parse().unwrap();
    let length: usize = host["byteLength"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        std::str::from_utf8(&bytes[offset..offset + length]).unwrap(),
        "https://download-user:download-password@downloads.example/private/build/payload.exe?sig=HOST_SECRET&key=ANOTHER_SECRET#download-fragment"
    );
    assert_eq!(provenance["hostUrl"]["sourceField"], "ZoneTransfer.HostUrl");
}

#[test]
fn parses_utf16le_ads_and_metadata_parent_relationship() {
    let text =
        "[ZoneTransfer]\r\nZoneId=2\r\nHostUrl=file:///C:/Users/Alice/secret/payload.zip\r\n";
    let mut bytes = vec![0xff, 0xfe];
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("staged-stream");
    std::fs::write(&path, bytes).unwrap();
    let input = InputMessage {
        input_id: "utf16".into(),
        object_id: Some(json!("stream-object")),
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::from_iter([
            (
                "source_path".into(),
                json!("/Users/Alice/Downloads/payload.zip"),
            ),
            ("stream_name".into(), json!("Zone.Identifier")),
            (
                "parent_source_path".into(),
                json!("/Users/Alice/Downloads/payload.zip"),
            ),
            ("parent_object_id".into(), json!("file-object")),
        ]),
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["encoding"], "utf-16le");
    assert_eq!(
        artifact.attributes["streamRepresentation"],
        "coordinator-staged-ads"
    );
    assert_eq!(artifact.attributes["zoneName"], "trusted-sites");
    assert_eq!(artifact.attributes["hostUrl"]["scheme"], "file");
    assert_eq!(artifact.attributes["hostUrl"]["rawValueEmitted"], true);
    assert_eq!(
        artifact.attributes["hostUrl"]["url"],
        "file:///C:/Users/Alice/secret/payload.zip"
    );
    assert_eq!(
        artifact.attributes["hostUrl"]["path"],
        "/C:/Users/Alice/secret/payload.zip"
    );
    assert_eq!(
        artifact.attributes["parentEvidence"]["objectId"],
        "file-object"
    );
    assert_eq!(
        artifact.attributes["parentEvidence"]["targetResolved"],
        true
    );
}

#[test]
fn duplicate_fields_use_last_occurrence_with_all_locations() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("sample.exe.Zone.Identifier");
    std::fs::write(&path, b"[ZoneTransfer]\nZoneId=1\nZoneId=4\n").unwrap();
    let input = InputMessage {
        input_id: "duplicate".into(),
        object_id: None,
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::from_iter([(
            "source_path".into(),
            json!("/Downloads/sample.exe.Zone.Identifier"),
        )]),
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts[0].attributes["zoneId"], 4);
    assert_eq!(
        sink.artifacts[0].attributes["fieldProvenance"]["zoneId"]["occurrenceCount"],
        2
    );
    assert_eq!(sink.warnings[0].code, "DUPLICATE_ZONE_FIELD");
}

#[test]
fn malformed_url_preserves_raw_value_and_warns() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("payload.exe.Zone.Identifier");
    std::fs::write(
        &path,
        b"[ZoneTransfer]\nZoneId=3\nHostUrl=not a URL with TOKEN_CANARY\n",
    )
    .unwrap();
    let input = InputMessage {
        input_id: "invalid-url".into(),
        object_id: None,
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::from_iter([(
            "source_path".into(),
            json!("/Downloads/payload.exe.Zone.Identifier"),
        )]),
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(
        sink.artifacts[0].attributes["hostUrl"]["parseStatus"],
        "invalid"
    );
    assert_eq!(
        sink.artifacts[0].attributes["hostUrl"]["url"],
        "not a URL with TOKEN_CANARY"
    );
    assert_eq!(sink.warnings[0].code, "INVALID_URL");
}

#[test]
fn rejects_generic_text_without_ads_or_sidecar_identity() {
    let input = InputMessage {
        input_id: "generic".into(),
        object_id: None,
        staged_path: fixture(),
        companions: Vec::new(),
        metadata: Map::from_iter([("source_path".into(), json!("/tmp/note.txt"))]),
    };
    let mut sink = CollectingSink::default();
    let result = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    );
    assert!(matches!(result, Err(PluginError::UnsupportedInput(_))));
    assert!(sink.artifacts.is_empty());
}

#[test]
fn honors_cancellation_and_configuration_bounds() {
    let mut sink = CollectingSink::default();
    let result = parse_input(
        &sidecar_input(),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    );
    assert!(matches!(result, Err(PluginError::Cancelled)));
    assert!(ParseConfig::from_json(&json!({"maxInputBytes":0})).is_err());
    assert!(ParseConfig::from_json(&json!({"maxLines":65537})).is_err());
    assert!(ParseConfig::from_json(&json!({"maxFieldBytes":"large"})).is_err());
}
