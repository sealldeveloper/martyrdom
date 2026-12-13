use std::sync::{Arc, atomic::AtomicBool};

use postmortem_file_type::{
    CollectingSink, InputMessage, ParseConfig, PluginError, detect_type, parse_input,
};
use serde_json::{Map, Value, json};
use tempfile::NamedTempFile;

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn input(name: &str, source_path: &str, metadata: Value) -> InputMessage {
    let mut map = metadata.as_object().cloned().unwrap_or_default();
    map.insert("source_path".into(), Value::String(source_path.into()));
    InputMessage {
        input_id: name.into(),
        object_id: Some(json!(42)),
        staged_path: fixture(name),
        companions: Vec::new(),
        metadata: map,
    }
}

#[test]
fn identifies_pdf_from_bytes_and_preserves_signature_provenance() {
    let config = ParseConfig::from_json(&json!({})).unwrap();
    let input = input(
        "disguised.bin",
        "/evidence/photo.jpg",
        json!({"basename":"photo.jpg","mime_type":"image/jpeg"}),
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();

    assert_eq!(stats.artifacts, 1);
    assert_eq!(sink.artifacts.len(), 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "file.type");
    assert_eq!(artifact.attributes["mime_type"], "application/pdf");
    assert_eq!(artifact.attributes["reported_extension"], "jpg");
    assert_eq!(artifact.attributes["coordinator_mime_type"], "image/jpeg");
    assert_eq!(artifact.provenance.source, "/evidence/photo.jpg");
    assert_eq!(
        artifact.provenance.signature_id.as_deref(),
        Some("document.pdf")
    );
    assert_eq!(artifact.provenance.byte_ranges[0].offset, 0);
    assert_eq!(artifact.provenance.byte_ranges[0].length, 5);
}

#[test]
fn reports_coordinator_truncation_without_losing_identification() {
    let config = ParseConfig::from_json(&json!({})).unwrap();
    let input = input(
        "truncated-image.dat",
        "/evidence/truncated-image.dat",
        json!({"size":4096}),
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
    assert_eq!(sink.artifacts[0].attributes["mime_type"], "image/png");
    assert_eq!(sink.artifacts[0].attributes["partial_input"], true);
    assert_eq!(stats.warnings, 1);
    assert_eq!(sink.warnings[0].code, "PARTIAL_INPUT");
}

#[test]
fn read_window_is_hard_bounded_for_large_files() {
    use std::io::Write;

    let mut file = NamedTempFile::new().unwrap();
    file.write_all(&vec![0xa5; 2 * 1024 * 1024]).unwrap();
    file.flush().unwrap();
    let config = ParseConfig::from_json(&json!({
        "maxReadBytes":4096,
        "readChunkBytes":1024,
        "progressIntervalBytes":2048
    }))
    .unwrap();
    let input = InputMessage {
        input_id: "large".into(),
        object_id: None,
        staged_path: file.path().into(),
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
    assert_eq!(stats.bytes_read, 4096);
    assert_eq!(sink.artifacts[0].attributes["bytes_examined"], 4096);
    assert_eq!(
        sink.artifacts[0].attributes["identification_window_complete"],
        false
    );
    assert!(sink.progress_messages.len() >= 2);
}

#[test]
fn custom_ascii_rule_precedes_built_in_unknown() {
    let config = ParseConfig::from_json(&json!({
        "customSignatures":[{
            "id":"example.pdf-wrapper",
            "mimeType":"application/x-example",
            "description":"Example custom format",
            "confidence":99,
            "patterns":[{"offset":0,"ascii":"%PDF-"}]
        }]
    }))
    .unwrap();
    let bytes = std::fs::read(fixture("disguised.bin")).unwrap();
    let detected = detect_type(&bytes, bytes.len() as u64, &config.signatures);
    assert_eq!(detected.mime_type, "application/x-example");
    assert_eq!(detected.method, "custom-signature");
    assert_eq!(
        detected.signature_id.as_deref(),
        Some("example.pdf-wrapper")
    );
}

#[test]
fn rejects_custom_rule_outside_configured_read_window() {
    let error = ParseConfig::from_json(&json!({
        "maxReadBytes":512,
        "customSignatures":[{
            "id":"example.late",
            "mimeType":"application/x-late",
            "description":"Late marker",
            "patterns":[{"offset":600,"ascii":"LATE"}]
        }]
    }))
    .unwrap_err();
    assert!(matches!(error, PluginError::InvalidConfig(_)));
    assert!(error.to_string().contains("maxReadBytes"));
}

#[test]
fn cancellation_is_checked_before_reading() {
    let config = ParseConfig::from_json(&json!({})).unwrap();
    let input = input("disguised.bin", "/evidence/disguised.bin", json!({}));
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let error = parse_input(&input, &config, cancelled, &mut sink).unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());
}

#[test]
fn custom_rule_can_override_structural_pe_detection() {
    let config = ParseConfig::from_json(&json!({
        "customSignatures":[{
            "id":"example.mz",
            "mimeType":"application/x-custom-mz",
            "description":"Custom MZ container",
            "patterns":[{"offset":0,"ascii":"MZ"}]
        }]
    }))
    .unwrap();
    let pe = std::fs::read(fixture("portable.dat")).unwrap();
    let detected = detect_type(&pe, pe.len() as u64, &config.signatures);
    assert_eq!(detected.mime_type, "application/x-custom-mz");
    assert_eq!(detected.method, "custom-signature");
}

#[test]
fn validates_structural_container_refinements() {
    let config = ParseConfig::from_json(&json!({})).unwrap();
    let ooxml = std::fs::read(fixture("ooxml.bin")).unwrap();
    let detected = detect_type(&ooxml, ooxml.len() as u64, &config.signatures);
    assert_eq!(
        detected.mime_type,
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    );

    let pe = std::fs::read(fixture("portable.dat")).unwrap();
    let detected = detect_type(&pe, pe.len() as u64, &config.signatures);
    assert_eq!(
        detected.mime_type,
        "application/vnd.microsoft.portable-executable"
    );
}
