use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_document_metadata::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, PluginError, Warning, parse_input,
};
use serde_json::{Map, Value, json};

#[derive(Default)]
struct Sink {
    artifacts: Vec<Artifact>,
    warnings: Vec<Warning>,
}
impl ArtifactSink for Sink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }
    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}
fn input(name: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        json!(format!("Evidence/Documents/{name}")),
    );
    InputMessage {
        input_id: name.into(),
        object_id: Some(json!("file-1")),
        staged_path: fixture(name),
        companions: vec![],
        metadata,
    }
}
fn metadata<'a>(sink: &'a Sink) -> &'a Artifact {
    sink.artifacts
        .iter()
        .find(|a| a.artifact_type == "document.metadata")
        .unwrap()
}
fn reference<'a>(sink: &'a Sink) -> &'a Artifact {
    sink.artifacts
        .iter()
        .find(|a| a.artifact_type == "document.external_reference")
        .unwrap()
}

#[test]
fn parses_pdf_metadata_timestamps_flags_and_uri_with_offsets() {
    let expected: Value = serde_json::from_slice(
        &std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/expected/sample_pdf.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let mut sink = Sink::default();
    let stats = parse_input(
        &input("sample.pdf"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.format, "pdf");
    assert_eq!(stats.metadata_artifacts, 1);
    assert_eq!(stats.external_references, 1);
    let artifact = metadata(&sink);
    assert_eq!(artifact.attributes["format"], expected["format"]);
    assert_eq!(artifact.attributes["metadata"]["title"], expected["title"]);
    assert_eq!(
        artifact.attributes["metadata"]["author"],
        expected["author"]
    );
    assert_eq!(
        artifact.attributes["metadata"]["created_at"],
        expected["created_at"]
    );
    assert_eq!(
        artifact.attributes["metadata"]["modified_at"],
        expected["modified_at"]
    );
    assert_eq!(
        artifact.timestamp.as_deref(),
        expected["modified_at"].as_str()
    );
    assert_eq!(
        artifact.attributes["raw_timestamps"]["created_raw"],
        "D:20240102112233+10'00'"
    );
    assert_eq!(
        artifact.attributes["has_macros_or_active_content"],
        expected["has_macros_or_active_content"]
    );
    assert_eq!(
        artifact.attributes["has_embedded_objects"],
        expected["has_embedded_objects"]
    );
    assert_eq!(artifact.sensitivity, "private");
    assert!(
        artifact.provenance["metadata_sources"][0]["byte_offset_start"]
            .as_u64()
            .is_some()
    );
    let link = reference(&sink);
    assert_eq!(link.attributes["target"], expected["external_reference"]);
    assert!(link.provenance["byte_offset_start"].as_u64().is_some());
}

#[test]
fn parses_ooxml_metadata_relationships_and_presence_without_payloads() {
    let expected: Value = serde_json::from_slice(
        &std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/expected/sample_docm.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let mut sink = Sink::default();
    let stats = parse_input(
        &input("sample.docm"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.format, "ooxml-wordprocessing");
    assert!(stats.parsed_metadata_bytes > 0);
    let artifact = metadata(&sink);
    assert_eq!(artifact.attributes["metadata"]["title"], expected["title"]);
    assert_eq!(
        artifact.attributes["metadata"]["creator"],
        expected["creator"]
    );
    assert_eq!(
        artifact.attributes["metadata"]["created_at"],
        expected["created_at"]
    );
    assert_eq!(
        artifact.attributes["metadata"]["modified_at"],
        expected["modified_at"]
    );
    assert_eq!(artifact.attributes["has_macros_or_active_content"], true);
    assert_eq!(artifact.attributes["has_embedded_objects"], true);
    assert_eq!(
        artifact.attributes["macro_member_names"][0],
        "word/vbaProject.bin"
    );
    assert_eq!(
        artifact.attributes["embedded_object_member_names"][0],
        "word/embeddings/oleObject1.bin"
    );
    assert_eq!(
        reference(&sink).attributes["target"],
        expected["external_reference"]
    );
    let encoded = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!encoded.contains("not-real-macro"));
    assert!(!encoded.contains("not-real-ole"));
}

#[test]
fn parses_opendocument_metadata_without_reading_body_xml() {
    let mut sink = Sink::default();
    let stats = parse_input(
        &input("sample.odt"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.format, "opendocument");
    let artifact = metadata(&sink);
    assert_eq!(
        artifact.attributes["metadata"]["title"],
        "ODF Evidence Notes"
    );
    assert_eq!(
        artifact.attributes["metadata"]["initial_creator"],
        "Ada Analyst"
    );
    assert_eq!(
        artifact.attributes["metadata"]["created_at"],
        "2024-03-01T12:00:00Z"
    );
    assert_eq!(
        artifact.attributes["metadata"]["modified_at"],
        "2024-03-02T08:30:00Z"
    );
    assert_eq!(artifact.attributes["has_macros_or_active_content"], false);
    assert_eq!(artifact.attributes["has_embedded_objects"], false);
    assert!(
        !serde_json::to_string(&sink.artifacts)
            .unwrap()
            .contains("BODY MUST NOT BE EMITTED")
    );
}

#[test]
fn malformed_metadata_member_warns_while_other_members_are_retained() {
    let mut sink = Sink::default();
    let stats = parse_input(
        &input("partial.docx"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.warnings, 1);
    assert_eq!(sink.warnings[0].code, "MALFORMED_METADATA_XML");
    assert_eq!(
        metadata(&sink).attributes["metadata"]["application"],
        "Recoverable Writer"
    );
    assert_eq!(metadata(&sink).attributes["metadata"]["page_count"], "2");
}

#[test]
fn timestamp_without_timezone_is_preserved_raw_but_not_normalized() {
    let temp = tempfile::Builder::new().suffix(".pdf").tempfile().unwrap();
    std::fs::write(
        temp.path(),
        b"%PDF-1.4\n<< /Title (Local time) /CreationDate (D:20240102112233) >>\n%%EOF",
    )
    .unwrap();
    let item = InputMessage {
        input_id: "local".into(),
        object_id: None,
        staged_path: temp.path().into(),
        companions: vec![],
        metadata: Map::new(),
    };
    let mut sink = Sink::default();
    parse_input(
        &item,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let artifact = metadata(&sink);
    assert_eq!(
        artifact.attributes["raw_timestamps"]["created_raw"],
        "D:20240102112233"
    );
    assert!(artifact.attributes["metadata"].get("created_at").is_none());
    assert!(artifact.timestamp.is_none());
}

#[test]
fn warns_and_keeps_partial_metadata_for_truncated_pdf() {
    let temp = tempfile::Builder::new().suffix(".pdf").tempfile().unwrap();
    std::fs::write(temp.path(), b"%PDF-1.4\n<< /Title (Still useful) >>").unwrap();
    let item = InputMessage {
        input_id: "partial".into(),
        object_id: None,
        staged_path: temp.path().into(),
        companions: vec![],
        metadata: Map::new(),
    };
    let mut sink = Sink::default();
    let stats = parse_input(
        &item,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(
        metadata(&sink).attributes["metadata"]["title"],
        "Still useful"
    );
    assert_eq!(stats.warnings, 1);
    assert_eq!(sink.warnings[0].code, "MALFORMED_PDF");
}

#[test]
fn enforces_input_archive_and_cancellation_bounds() {
    let mut sink = Sink::default();
    let config = ParseConfig::from_json(&json!({"maxInputBytes":8}));
    assert!(matches!(
        parse_input(
            &input("sample.pdf"),
            config,
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::InputTooLarge { .. })
    ));

    let mut sink = Sink::default();
    let config = ParseConfig::from_json(&json!({"maxUncompressedBytes":32}));
    assert!(matches!(
        parse_input(
            &input("sample.docm"),
            config,
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::UncompressedLimit { .. })
    ));

    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = Sink::default();
    assert!(matches!(
        parse_input(
            &input("sample.pdf"),
            ParseConfig::default(),
            cancelled,
            &mut sink
        ),
        Err(PluginError::Cancelled)
    ));
}
