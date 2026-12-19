use std::sync::{Arc, atomic::AtomicBool};

use martyrdom_mail_clients::{CollectingSink, InputMessage, ParseConfig, parse_input};
use rusqlite::Connection;
use serde_json::{Map, json};

fn input(path: std::path::PathBuf, source: &str) -> InputMessage {
    InputMessage {
        input_id: "test".into(),
        object_id: Some(json!("file-1")),
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::from_iter([("source_path".into(), json!(source))]),
    }
}
fn parse(input: InputMessage, config: ParseConfig) -> CollectingSink {
    let mut sink = CollectingSink::default();
    parse_input(&input, config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
    sink
}

#[test]
fn maps_thunderbird_accounts_and_preserves_preferences() {
    let fixture =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/prefs.js");
    let sink = parse(
        input(
            fixture,
            "C:/Users/Alice/AppData/Roaming/Thunderbird/Profiles/demo.default/prefs.js",
        ),
        ParseConfig::default(),
    );
    let account = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "email.account")
        .unwrap();
    assert_eq!(account.attributes["server_hostname"], "imap.example.test");
    assert_eq!(
        account.attributes["preferences"]["mail.server.server1.password"],
        "NEVER-EMIT-THIS"
    );
    assert_eq!(
        account.attributes["preferences"]["mail.server.server1.oauth2.scope"],
        "NEVER-EMIT-TOKEN"
    );
    let identity = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "email.identity")
        .unwrap();
    assert_eq!(
        identity.attributes["address_normalized"],
        "analyst@example.test"
    );
    assert!(
        sink.artifacts
            .iter()
            .any(|artifact| artifact.artifact_type == "email.relationship"
                && artifact.attributes["relation"] == "account_has_identity")
    );
}

#[test]
fn deduplicates_mbox_occurrences_and_never_emits_attachment_bytes() {
    let fixture =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/inbox.mbox");
    let sink = parse(
        input(
            fixture,
            "/home/alice/.thunderbird/demo.default/ImapMail/imap.example.test/Inbox.mbox",
        ),
        ParseConfig {
            include_bodies: false,
            ..ParseConfig::default()
        },
    );
    let messages = sink
        .artifacts
        .iter()
        .filter(|artifact| artifact.artifact_type == "email.message")
        .collect::<Vec<_>>();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].attributes["occurrence_count"], "2");
    assert_ne!(
        messages[0].attributes["evidence_occurrences"][0]["messageSha256"],
        messages[0].attributes["evidence_occurrences"][1]["messageSha256"]
    );
    assert_eq!(messages[0].attributes["body_text"], serde_json::Value::Null);
    let attachment = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "email.attachment")
        .unwrap();
    assert_eq!(attachment.attributes["content_emitted"], false);
    assert!(attachment.attributes["sha256"].as_str().unwrap().len() == 64);
    assert!(sink.artifacts.iter().any(|artifact| {
        artifact.artifact_type == "email.relationship"
            && artifact.attributes["relation"] == "message_observed_in_file"
    }));
    let output = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!output.contains("NEVER-EMIT-AUTH"));
    assert!(!output.contains("NEVER-EMIT-DKIM"));
    assert!(!output.contains("AAECA3NlY3JldC1iaW5hcnk"));
}

#[test]
fn parses_thunderbird_gloda_with_row_provenance_and_stable_dedupe() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("global-messages-db.sqlite");
    Connection::open(&path)
        .unwrap()
        .execute_batch(include_str!("fixtures/gloda.sql"))
        .unwrap();
    let sink = parse(
        input(
            path,
            "/home/alice/.thunderbird/demo.default/global-messages-db.sqlite",
        ),
        ParseConfig::default(),
    );
    let messages = sink
        .artifacts
        .iter()
        .filter(|artifact| artifact.artifact_type == "email.message")
        .collect::<Vec<_>>();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].attributes["occurrence_count"], "2");
    assert_eq!(
        messages[0].attributes["dedupe_key"],
        "message-id:gloda@example.test"
    );
    assert_eq!(
        messages[0].timestamp.as_deref(),
        Some("2023-11-14T22:13:20Z")
    );
    assert!(messages[0].provenance.locator.contains("rowid=10"));
}

#[test]
fn parses_apple_accounts_emlx_and_envelope_index() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let accounts = parse(
        input(
            root.join("Accounts.plist"),
            "/Users/alice/Library/Mail/V10/MailData/Accounts.plist",
        ),
        ParseConfig::default(),
    );
    assert!(
        accounts
            .artifacts
            .iter()
            .any(|artifact| artifact.artifact_type == "email.account"
                && artifact.attributes["email_addresses"][0] == "user@example.test")
    );
    assert!(
        !serde_json::to_string(&accounts.artifacts)
            .unwrap()
            .contains("NEVER-EMIT")
    );
    let emlx = parse(
        input(
            root.join("message.emlx"),
            "/Users/alice/Library/Mail/V10/apple-account/Inbox.mbox/Messages/123.emlx",
        ),
        ParseConfig::default(),
    );
    let message = emlx
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "email.message")
        .unwrap();
    assert_eq!(message.attributes["read"], true);
    assert_eq!(message.attributes["flagged"], true);
    assert_eq!(message.provenance.byte_offset.as_deref(), Some("4"));
    let directory = tempfile::tempdir().unwrap();
    let envelope = directory.path().join("Envelope Index");
    Connection::open(&envelope)
        .unwrap()
        .execute_batch(include_str!("fixtures/envelope.sql"))
        .unwrap();
    let indexed = parse(
        input(
            envelope,
            "/Users/alice/Library/Mail/V10/MailData/Envelope Index",
        ),
        ParseConfig::default(),
    );
    let message = indexed
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "email.message")
        .unwrap();
    assert_eq!(message.attributes["subject"], "Indexed Apple message");
    assert_eq!(message.timestamp.as_deref(), Some("2023-01-01T00:00:00Z"));
    assert_eq!(message.attributes["to"][0]["address"], "user@example.test");
}

#[test]
fn enforces_cancellation_and_configuration_bounds() {
    let fixture =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/prefs.js");
    let cancelled = Arc::new(AtomicBool::new(true));
    let error = parse_input(
        &input(fixture, "/home/alice/.thunderbird/demo.default/prefs.js"),
        ParseConfig::default(),
        cancelled,
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "CANCELLED");
    assert!(ParseConfig::from_json(&json!({"maxArtifacts":0})).is_err());
    assert!(ParseConfig::from_json(&json!({"includeBodies":"yes"})).is_err());
}

#[test]
fn emitted_artifacts_validate_against_versioned_schema() {
    let fixture =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/inbox.mbox");
    let sink = parse(
        input(
            fixture,
            "/home/alice/.thunderbird/demo.default/ImapMail/imap.example.test/Inbox.mbox",
        ),
        ParseConfig::default(),
    );
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../schemas/email-artifact-v1.schema.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for artifact in sink.artifacts {
        let value = serde_json::to_value(artifact).unwrap();
        let errors = validator
            .iter_errors(&value)
            .map(|error| error.to_string())
            .collect::<Vec<_>>();
        assert!(errors.is_empty(), "{}", errors.join("\n"));
    }
}

#[test]
fn outlook_is_signature_recognized_but_not_falsely_parsed() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("archive.pst");
    std::fs::write(&path, b"!BDNsynthetic").unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(path, "C:/Users/Alice/Documents/Outlook Files/archive.pst"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.adapter_required.as_deref(), Some("Outlook/PST"));
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "OUTLOOK_ADAPTER_REQUIRED")
    );
    assert!(
        !sink
            .artifacts
            .iter()
            .any(|artifact| artifact.artifact_type == "email.message")
    );
}
