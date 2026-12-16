//! Regression gates for provenance/identity/envelope review. Every assertion
//! below consumes an actual NDJSON protocol process, not a parser-only mock.
mod support;
use serde_json::json;
use support::*;

#[test]
fn export_directory_labels_are_separate_from_platform_ids() {
    let cases: &[(&str, &str, &[u8], &str, &str)] = &[
        (
            "slack",
            "/synthetic/slack/general/2023-11-14.json",
            include_bytes!("fixtures/slack-messages.json"),
            "/synthetic/slack/general",
            "general",
        ),
        (
            "discord",
            "/synthetic/messages/friendly-name/messages.json",
            include_bytes!("fixtures/discord-messages.json"),
            "/synthetic/messages/friendly-name",
            "friendly-name",
        ),
    ];
    for (service, source, bytes, directory, name) in cases {
        let (out, frames) = run(service, source, bytes, json!({}));
        success(&out, &frames);
        no_secret(&frames);
        for kind in ["chat.message", "chat.attachment"] {
            let observations = artifacts(&frames, kind);
            assert!(!observations.is_empty());
            for artifact in observations {
                let a = &artifact["attributes"];
                assert!(a.get("conversation_id").is_none());
                assert_eq!(a["conversation_key"], *directory);
                assert_eq!(a["source_directory"], *directory);
                assert_eq!(a["conversation_key_kind"], "export_directory");
                assert_eq!(a["conversation_name"], *name);
                assert_eq!(a["source_file"], *source);
            }
        }
    }
    let (out, frames) = run(
        "discord",
        "/synthetic/messages/c9007199254740993/messages.json",
        include_bytes!("fixtures/discord-messages.json"),
        json!({}),
    );
    success(&out, &frames);
    assert_eq!(
        artifacts(&frames, "chat.message")[0]["attributes"]["conversation_id"],
        "9007199254740993"
    );
    let (out,frames)=run("slack","/synthetic/general/2023-11-14.json",br#"[{"type":"message","ts":"1700000000.000001","channel":"C012ABCDEF","text":"Synthetic text"}]"#,json!({}));
    success(&out, &frames);
    assert_eq!(
        artifacts(&frames, "chat.message")[0]["attributes"]["conversation_id"],
        "C012ABCDEF"
    );
}

#[test]
fn staged_temp_paths_and_sourcepath_alias_never_create_conversation_identity() {
    let dir = temporary();
    let staged = dir.path().join("c9007199254740993");
    std::fs::create_dir(&staged).unwrap();
    for (service, basename, bytes) in [
        (
            "slack",
            "2023-11-14.json",
            include_bytes!("fixtures/slack-messages.json").as_slice(),
        ),
        (
            "discord",
            "messages.json",
            include_bytes!("fixtures/discord-messages.json").as_slice(),
        ),
    ] {
        let path = staged.join(basename);
        std::fs::write(&path, bytes).unwrap();
        for metadata in [
            json!({}),
            json!({"sourcePath":format!("/synthetic/c9007199254740993/{basename}")}),
        ] {
            let frame = json!({"type":"input","input_id":"synthetic-input","staged_path":path,"metadata":metadata});
            let (out, frames) = execute(
                &core(),
                Some(service),
                &[start(json!({})), frame, json!({"type":"finish"})],
            );
            success(&out, &frames);
            for kind in ["chat.message", "chat.attachment"] {
                for artifact in artifacts(&frames, kind) {
                    let a = &artifact["attributes"];
                    for field in [
                        "conversation_id",
                        "conversation_key",
                        "conversation_key_kind",
                        "conversation_name",
                        "source_directory",
                    ] {
                        assert!(a.get(field).is_none(), "staged/alias path became {field}");
                    }
                }
            }
        }
    }
}

#[test]
fn slack_edit_delete_envelopes_do_not_fabricate_posts_or_post_times() {
    let (out, frames) = run(
        "slack",
        "/synthetic/general/2023-11-15.json",
        include_bytes!("fixtures/slack-events.json"),
        json!({}),
    );
    success(&out, &frames);
    no_secret(&frames);
    let observations = artifacts(&frames, "chat.message");
    assert_eq!(observations.len(), 4);
    assert_eq!(
        observations[0]["attributes"]["message_type"],
        "export_current_version"
    );
    assert_eq!(
        observations[1]["attributes"]["message_type"],
        "export_previous_version"
    );
    assert_eq!(
        observations[0]["attributes"]["edited_timestamp_raw"],
        "1700000020.000001"
    );
    for artifact in &observations[..2] {
        let a = &artifact["attributes"];
        assert_eq!(a["message_id"], "1700000000.000001");
        assert_eq!(a["timestamp_raw"], "1700000000.000001");
        assert_eq!(a["event_type"], "message_changed");
        assert_eq!(a["event_timestamp_raw"], "1700000020.000002");
        assert_eq!(a["event_timestamp_format"], "unix_decimal_seconds");
    }
    let deleted = &observations[2]["attributes"];
    assert_eq!(deleted["message_type"], "export_deleted_previous_version");
    assert_eq!(deleted["timestamp_raw"], "1700000000.000001");
    assert_eq!(deleted["deletion_timestamp_raw"], "1700000030.000001");
    assert_eq!(deleted["deletion_timestamp_format"], "unix_decimal_seconds");
    assert_eq!(deleted["deleted"], true);
    let reference = &observations[3]["attributes"];
    assert_eq!(reference["message_type"], "deletion_reference");
    assert_eq!(reference["message_id"], "1699999900.000099");
    assert_eq!(reference["event_type"], "message_deleted");
    assert_eq!(reference["deletion_timestamp_raw"], "1700000040.000001");
    for field in [
        "body",
        "sender_id",
        "sender_name",
        "timestamp_raw",
        "timestamp_format",
    ] {
        assert!(reference.get(field).is_none());
    }
    assert!(observations[3].get("timestamp").is_none());
    assert_eq!(reference["record_locator"], "$[2].deleted_ts");
    for artifact in observations {
        assert!(
            ![
                "1700000020.000001",
                "1700000030.000001",
                "1700000040.000001"
            ]
            .iter()
            .any(|t| artifact["attributes"]["message_id"] == *t)
        );
    }
}

#[test]
fn duplicate_input_identity_is_fatal_before_second_parse_or_complete() {
    let dir = temporary();
    let first = dir.path().join("first.json");
    let second = dir.path().join("second.json");
    std::fs::write(&first,br#"[{"ID":"synthetic-id","Timestamp":"synthetic-time","Contents":"Synthetic first","Attachments":""}]"#).unwrap();
    std::fs::write(&second, b"{malformed second input must never be parsed").unwrap();
    let first_frame = input(&first, "/synthetic/c7/messages.json");
    let second_frame = input(&second, "/synthetic/c8/messages.json");
    let (out, frames) = execute(
        &core(),
        Some("discord"),
        &[
            start(json!({})),
            first_frame.clone(),
            second_frame.clone(),
            json!({"type":"finish"}),
        ],
    );
    assert!(!out.status.success());
    assert_eq!(complete(&frames), 1);
    assert_eq!(artifacts(&frames, "chat.message").len(), 1);
    let errors: Vec<_> = frames.iter().filter(|f| f["type"] == "error").collect();
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(errors[0]["recoverable"], false);
    assert_eq!(errors[0]["input_id"], "synthetic-input");
    assert_eq!(
        artifacts(&frames, "chat.message")[0]["attributes"]["conversation_id"],
        "7"
    );
}

#[test]
fn tdf_prefix_is_only_unsupported_header_inventory_even_with_24_bytes() {
    for count in [0, 20, 24, 64] {
        let mut bytes = b"TDF$".to_vec();
        bytes.extend(vec![0; count]);
        let (out, frames) = run("telegram", "/synthetic/tdata/fake/map0", &bytes, json!({}));
        success(&out, &frames);
        assert!(artifacts(&frames, "chat.message").is_empty());
        let store = artifacts(&frames, "chat.store");
        let a = &store[0]["attributes"];
        assert_eq!(a["state"], "unsupported");
        assert_eq!(a["format"], "telegram-tdf-header");
        assert!(
            a["reason"]
                .as_str()
                .unwrap()
                .starts_with("header_only_not_decoded")
        );
        assert!(a.get("message_count").is_none());
    }
}

#[test]
fn teams_conversation_locator_names_the_field_actually_observed() {
    let (out, frames) = run(
        "teams",
        "/synthetic/teams-messages.json",
        include_bytes!("fixtures/teams-channels.json"),
        json!({}),
    );
    success(&out, &frames);
    no_secret(&frames);
    let conversations = artifacts(&frames, "chat.conversation");
    assert_eq!(conversations.len(), 2);
    assert_eq!(
        conversations[0]["attributes"]["conversation_id"],
        "synthetic-channel"
    );
    assert_eq!(
        conversations[0]["provenance"]["locator"],
        "$.value[0].channelIdentity.channelId"
    );
    assert_eq!(
        conversations[0]["attributes"]["record_locator"],
        "$.value[0].channelIdentity.channelId"
    );
    assert_eq!(
        conversations[1]["provenance"]["locator"],
        "$.value[1].chatId"
    );
    assert_eq!(
        conversations[1]["attributes"]["record_locator"],
        "$.value[1].chatId"
    );
}
