use std::{
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

use postmortem_email_parser::{
    ArtifactSink, CollectingSink, CompoundFormat, CompoundMailAdapter, InputMessage, ParseConfig,
    ParseStats, PluginError, parse_input, parse_input_with_adapter,
};
use serde_json::{Map, Value, json};
use tempfile::tempdir;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn input(path: PathBuf, source: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source));
    InputMessage {
        input_id: "input-1".into(),
        object_id: Some(json!("object-42")),
        staged_path: path,
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn parses_eml_addresses_bodies_and_attachment_metadata_without_secret_headers() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(fixture("sample.eml"), "Users/alice/Mail/sample.eml"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.messages, 1);
    assert_eq!(stats.attachments, 1);
    assert_eq!(stats.relationships, 1);
    assert_eq!(stats.artifacts, 3);
    let message = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "email.message")
        .unwrap();
    assert_eq!(message.attributes["subject"], "Quarterly ✓");
    assert_eq!(
        message.attributes["from"][0]["address_normalized"],
        "alice@example.test"
    );
    assert_eq!(message.attributes["to"][0]["group"], "Team");
    assert_eq!(message.attributes["message_id"], "sample-1@example.test");
    assert_eq!(
        message.timestamp.as_deref(),
        Some("2024-11-12T09:10:11+10:00")
    );
    assert!(
        message.attributes["body_text"]
            .as_str()
            .unwrap()
            .contains("plain body")
    );
    assert!(
        message.attributes["body_html"]
            .as_str()
            .unwrap()
            .contains("<html>")
    );
    assert_eq!(message.provenance.source, "Users/alice/Mail/sample.eml");
    assert_eq!(message.sensitivity, "sensitive");

    let attachment = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "email.attachment")
        .unwrap();
    assert_eq!(attachment.attributes["name"], "evidence.bin");
    assert_eq!(attachment.attributes["decoded_size"], 17);
    assert_eq!(attachment.attributes["content_emitted"], false);
    assert_eq!(attachment.provenance.mime_part_index, Some(3));

    let serialized = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!serialized.contains("SECRET-DKIM-VALUE"));
    assert!(!serialized.contains("SECRET-AUTH-VALUE"));
    assert!(!serialized.contains("AAECA3NlY3JldC1iaW5hcnk"));
    assert!(!serialized.contains("secret-binary"));
}

#[test]
fn parses_mbox_messages_with_offsets_and_mboxrd_unquoting() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(
            fixture("sample.mbox"),
            "home/alice/.thunderbird/demo/Mail/Inbox",
        ),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.messages, 2);
    assert_eq!(stats.skipped_messages, 0);
    let messages = sink
        .artifacts
        .iter()
        .filter(|artifact| artifact.artifact_type == "email.message")
        .collect::<Vec<_>>();
    assert_eq!(messages.len(), 2);
    assert_eq!(
        messages[0].attributes["mbox_envelope_from"],
        "alice@example.test"
    );
    assert!(
        messages[0].attributes["body_text"]
            .as_str()
            .unwrap()
            .contains("From escaped body line")
    );
    assert_eq!(messages[0].provenance.message_index, 0);
    assert_eq!(messages[1].provenance.message_index, 1);
    assert!(messages[0].provenance.container_offset_start.is_some());
    assert!(
        messages[0].provenance.container_offset_end.unwrap()
            < messages[1].provenance.container_offset_start.unwrap()
    );
}

#[test]
fn bodies_can_be_suppressed_while_hashes_and_lengths_remain() {
    let config = ParseConfig {
        include_bodies: false,
        ..ParseConfig::default()
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input(fixture("sample.eml"), "sample.eml"),
        config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let message = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "email.message")
        .unwrap();
    assert!(message.attributes["body_text"].is_null());
    assert!(message.attributes["body_text_chars"].as_u64().unwrap() > 0);
    assert_eq!(
        message.attributes["body_text_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert_eq!(message.attributes["bodies_included"], false);
}

#[test]
fn proprietary_signatures_are_honestly_reported_as_adapter_required() {
    let temp = tempdir().unwrap();
    let ost = temp.path().join("archive.ost");
    std::fs::write(&ost, b"!BDNnot-a-real-store").unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(ost, "Users/alice/archive.ost"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.adapter_required.as_deref(), Some("outlook-ost"));
    assert!(sink.artifacts.is_empty());
    assert_eq!(sink.warnings[0].code, "ADAPTER_REQUIRED");
}

struct TestAdapter;

impl CompoundMailAdapter for TestAdapter {
    fn supports(&self, format: CompoundFormat) -> bool {
        format == CompoundFormat::OutlookPst
    }

    fn parse(
        &self,
        format: CompoundFormat,
        _input: &InputMessage,
        _config: ParseConfig,
        _cancelled: Arc<AtomicBool>,
        sink: &mut dyn ArtifactSink,
    ) -> Result<ParseStats, PluginError> {
        sink.progress(1, Some(1), "test adapter invoked")?;
        let mut stats = ParseStats::default();
        stats.formats.insert(format.as_str().into(), 1);
        Ok(stats)
    }
}

#[test]
fn compound_adapter_seam_is_invoked_when_supported() {
    let temp = tempdir().unwrap();
    let pst = temp.path().join("archive.pst");
    std::fs::write(&pst, b"!BDNtest").unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input_with_adapter(
        &input(pst, "archive.pst"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
        &TestAdapter,
    )
    .unwrap();
    assert_eq!(stats.formats.get("outlook-pst"), Some(&1));
    assert_eq!(sink.progress.last().unwrap().2, "test adapter invoked");
}

#[test]
fn emits_nested_message_and_relationship_with_depth_provenance() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("nested.eml");
    std::fs::write(
        &path,
        b"From: parent@example.test\nTo: child@example.test\nMessage-ID: <parent@example.test>\nSubject: Parent\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=nested\n\n--nested\nContent-Type: message/rfc822\nContent-Disposition: attachment; filename=child.eml\n\nFrom: child@example.test\nTo: parent@example.test\nMessage-ID: <child@example.test>\nSubject: Child\nContent-Type: text/plain\n\nNested body\n--nested--\n",
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(path, "nested.eml"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.messages, 2);
    assert_eq!(stats.attachments, 1);
    assert_eq!(stats.relationships, 2);
    assert!(sink.artifacts.iter().any(|artifact| {
        artifact.artifact_type == "email.relationship"
            && artifact.attributes["relation"] == "contains_message"
            && artifact.attributes["target_key"] == "message-id:child@example.test"
    }));
    let child = sink
        .artifacts
        .iter()
        .find(|artifact| {
            artifact.artifact_type == "email.message" && artifact.attributes["subject"] == "Child"
        })
        .unwrap();
    assert_eq!(child.attributes["nested_depth"], 1);
    assert!(child.provenance.mime_part_index.is_some());
}

#[test]
fn body_output_is_bounded_and_marked_truncated() {
    let config = ParseConfig {
        max_body_chars: 8,
        ..ParseConfig::default()
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input(fixture("sample.eml"), "sample.eml"),
        config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let message = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "email.message")
        .unwrap();
    assert_eq!(
        message.attributes["body_text"]
            .as_str()
            .unwrap()
            .chars()
            .count(),
        8
    );
    assert_eq!(message.attributes["body_text_truncated"], true);
}

#[test]
fn rejects_mime_part_bombs_and_observes_pre_cancel() {
    let config = ParseConfig {
        max_mime_parts: 1,
        ..ParseConfig::default()
    };
    let mut sink = CollectingSink::default();
    let error = parse_input(
        &input(fixture("sample.eml"), "sample.eml"),
        config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::MimePartLimit { .. }));

    let cancelled = Arc::new(AtomicBool::new(true));
    let error = parse_input(
        &input(fixture("sample.eml"), "sample.eml"),
        ParseConfig::default(),
        cancelled,
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));
}

#[test]
fn configuration_is_clamped_to_hard_limits() {
    let config = ParseConfig::from_json(&json!({
        "maxInputBytes": u64::MAX,
        "maxMessageBytes": u64::MAX,
        "maxMessages": u64::MAX,
        "maxMimeParts": u64::MAX,
        "maxDecodedBytesTotal": u64::MAX,
        "maxBodyChars": u64::MAX,
        "maxNestedDepth": u64::MAX,
        "maxArtifacts": u64::MAX,
        "includeBodies": false
    }));
    assert_eq!(config.max_input_bytes, 128 * 1024 * 1024);
    assert_eq!(config.max_message_bytes, 64 * 1024 * 1024);
    assert_eq!(config.max_messages, 100_000);
    assert_eq!(config.max_mime_parts, 5_000);
    assert_eq!(config.max_decoded_bytes_total, 512 * 1024 * 1024);
    assert_eq!(config.max_body_chars, 1024 * 1024);
    assert_eq!(config.max_nested_depth, 16);
    assert_eq!(config.max_artifacts, 500_000);
    assert!(!config.include_bodies);
}

#[test]
fn artifact_json_contract_uses_expected_types() {
    let mut sink = CollectingSink::default();
    parse_input(
        &input(fixture("sample.eml"), "sample.eml"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let types = sink
        .artifacts
        .iter()
        .map(|artifact| artifact.artifact_type.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        types,
        vec!["email.message", "email.attachment", "email.relationship"]
    );
    let value = serde_json::to_value(&sink.artifacts[0]).unwrap();
    assert_eq!(value["category"], Value::String("communications".into()));
    assert_eq!(value["provenance"]["parser"], "org.postmortem.email.parser");
}
