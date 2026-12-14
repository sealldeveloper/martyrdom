use std::sync::{Arc, atomic::AtomicBool};

use martyrdom_windows_defender::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, json};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn input(name: &str) -> InputMessage {
    InputMessage {
        input_id: name.into(),
        object_id: Some(json!(format!("object-{name}"))),
        staged_path: fixture(name),
        companions: Vec::new(),
        metadata: Map::from_iter([(
            "source_path".into(),
            json!(format!(
                "C:/ProgramData/Microsoft/Windows Defender/Support/{name}"
            )),
        )]),
    }
}

#[test]
fn parses_service_scan_and_product_events_with_exact_utc_timestamps() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input("MPLog-20250102-030405.log"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert!(stats.artifacts >= 8);
    assert!(sink.artifacts.iter().any(|artifact| {
        artifact.artifact_type == "analysis.scan_event"
            && artifact.attributes["eventKind"] == "scan-scheduled"
            && artifact.timestamp.as_deref() == Some("2025-01-02T03:05:00.000Z")
    }));
    assert!(sink.artifacts.iter().any(|artifact| {
        artifact.artifact_type == "analysis.scan_event"
            && artifact.attributes["eventKind"] == "scan-skipped"
    }));
    assert!(sink.artifacts.iter().any(|artifact| {
        artifact.artifact_type == "os.security_product_event"
            && artifact.attributes["eventKind"] == "product-version"
            && artifact.attributes["timestampStatus"] == "absent"
    }));
    assert!(sink.artifacts.iter().any(|artifact| {
        artifact.attributes["eventKind"] == "service-log-started"
            && artifact.timestamp.is_none()
            && artifact.attributes["timestampEvidence"]["timezone"] == "unknown"
    }));
    assert!(sink.artifacts.iter().all(|artifact| {
        artifact.provenance.source
            == "C:/ProgramData/Microsoft/Windows Defender/Support/MPLog-20250102-030405.log"
            && artifact.provenance.byte_length > 0
    }));
}

#[test]
fn parses_detection_block_without_decrypting_or_inventing_fields() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input("MPDetection-20250102-030405.log"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifact_types["analysis.malware_finding"], 1);
    let finding = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "analysis.malware_finding")
        .unwrap();
    assert_eq!(finding.attributes["threatName"], "Trojan:Win32/Fixture.A");
    assert_eq!(finding.attributes["fields"]["action"], "Quarantine");
    assert_eq!(
        finding.attributes["fields"]["resource"],
        "file:_C:\\Users\\Fixture\\Downloads\\sample.exe"
    );
    assert_eq!(
        finding.timestamp.as_deref(),
        Some("2025-01-02T03:08:00.000Z")
    );
    assert_eq!(finding.attributes["networkAccessed"], false);
}

#[test]
fn rejects_generic_or_wrong_path_logs_and_honors_bounds_and_cancellation() {
    let mut wrong = input("MPLog-20250102-030405.log");
    wrong.metadata.insert(
        "source_path".into(),
        json!("C:/Temp/MPLog-20250102-030405.log"),
    );
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &wrong,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        ),
        Err(PluginError::UnsupportedInput(_))
    ));

    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &input("MPLog-20250102-030405.log"),
            ParseConfig::default(),
            Arc::new(AtomicBool::new(true)),
            &mut sink,
        ),
        Err(PluginError::Cancelled)
    ));
    assert!(ParseConfig::from_json(&json!({"maxInputBytes":0})).is_err());
    assert!(ParseConfig::from_json(&json!({"maxLines":1000001})).is_err());
    assert!(ParseConfig::from_json(&json!({"maxRecords":"many"})).is_err());
}

#[test]
fn real_sample_is_supported_read_only_and_has_no_false_threat_stats() {
    let path = std::path::PathBuf::from(
        "/home/n/Documents/CTFs/25-l3ak/wifight/KAPEOUT/C/ProgramData/Microsoft/Windows Defender/Support/MPLog-20250513-172834.log",
    );
    if !path.is_file() {
        return;
    }
    let before = std::fs::metadata(&path).unwrap().modified().unwrap();
    let input = InputMessage {
        input_id: "real".into(),
        object_id: None,
        staged_path: path.clone(),
        companions: Vec::new(),
        metadata: Map::from_iter([(
            "source_path".into(),
            json!("C:/ProgramData/Microsoft/Windows Defender/Support/MPLog-20250513-172834.log"),
        )]),
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert!(stats.artifacts > 0);
    assert!(!sink.artifacts.iter().any(|artifact| {
        artifact.artifact_type == "analysis.malware_finding"
            && artifact.attributes["message"]
                .as_str()
                .is_some_and(|message| message.contains("Threat:0,0,0"))
    }));
    assert_eq!(
        before,
        std::fs::metadata(&path).unwrap().modified().unwrap()
    );
}
