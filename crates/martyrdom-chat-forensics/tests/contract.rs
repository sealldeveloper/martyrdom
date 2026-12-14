mod support;
use serde_json::{Value, json};
use std::collections::HashSet;
use support::*;

fn keys(value: &Value) -> HashSet<&str> {
    value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect()
}
#[test]
fn emitted_attributes_and_provenance_are_strict_allowlists() {
    let cases: &[(&str, &str, &[u8])] = &[
        (
            "slack",
            "/synthetic/c/2023-11-14.json",
            include_bytes!("fixtures/slack-messages.json"),
        ),
        (
            "slack",
            "/synthetic/c/2023-11-15.json",
            include_bytes!("fixtures/slack-events.json"),
        ),
        (
            "slack",
            "/synthetic/users.json",
            include_bytes!("fixtures/slack-users.json"),
        ),
        (
            "slack",
            "/synthetic/channels.json",
            include_bytes!("fixtures/slack-conversations.json"),
        ),
        (
            "telegram",
            "/synthetic/result.json",
            include_bytes!("fixtures/telegram-full.json"),
        ),
        (
            "discord",
            "/synthetic/c1/messages.json",
            include_bytes!("fixtures/discord-messages.json"),
        ),
        (
            "discord",
            "/synthetic/c1/channel.json",
            include_bytes!("fixtures/discord-channel.json"),
        ),
        (
            "teams",
            "/synthetic/teams-messages.json",
            include_bytes!("fixtures/teams-graph.json"),
        ),
        (
            "teams",
            "/synthetic/teams-messages.json",
            include_bytes!("fixtures/teams-channels.json"),
        ),
    ];
    let base: HashSet<&str> = [
        "schema_version",
        "service",
        "source_file",
        "source_kind",
        "record_locator",
    ]
    .into_iter()
    .collect();
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/chat-artifact.v1.json")).unwrap();
    for (service, name, bytes) in cases {
        let (out, frames) = run(service, name, bytes, json!({}));
        success(&out, &frames);
        no_secret(&frames);
        for f in frames.iter().filter(|f| f["type"] == "artifact") {
            let artifact = &f["artifact"];
            let top: HashSet<_> = [
                "type",
                "category",
                "sensitivity",
                "timestamp",
                "attributes",
                "provenance",
            ]
            .into_iter()
            .collect();
            assert!(keys(artifact).is_subset(&top));
            assert_eq!(artifact["category"], "communications");
            assert_eq!(artifact["sensitivity"], "private");
            let variant = artifact["type"]
                .as_str()
                .unwrap()
                .strip_prefix("chat.")
                .unwrap();
            let declared = &schema["$defs"][variant]["allOf"][1]["properties"];
            let allowed: HashSet<_> = keys(declared).union(&base).copied().collect();
            let attributes = &artifact["attributes"];
            assert!(keys(attributes).is_subset(&allowed));
            assert!(base.is_subset(&keys(attributes)));
            assert_eq!(attributes["schema_version"], "1");
            assert_eq!(attributes["service"], *service);
            let p = &artifact["provenance"];
            assert_eq!(
                keys(p),
                keys(&schema["properties"]["provenance"]["properties"])
            );
            assert_eq!(p["source"], attributes["source_file"]);
            assert_eq!(p["sourceKind"], attributes["source_kind"]);
            assert_eq!(attributes["source_kind"], "coordinator_source_path");
            assert_eq!(p["locator"], attributes["record_locator"]);
            if attributes.get("conversation_key").is_some() {
                assert_eq!(attributes["conversation_key_kind"], "export_directory");
                assert_eq!(
                    attributes["conversation_key"],
                    attributes["source_directory"]
                );
                assert!(attributes["conversation_name"].is_string());
                assert_eq!(
                    schema["$defs"][variant]["allOf"][1]["properties"]["conversation_key_kind"]["const"],
                    "export_directory"
                );
            }
            if attributes["message_type"] == "deletion_reference" {
                assert!(artifact.get("timestamp").is_none());
                for field in [
                    "body",
                    "sender_id",
                    "sender_name",
                    "timestamp_raw",
                    "timestamp_format",
                ] {
                    assert!(attributes.get(field).is_none());
                }
                assert_eq!(attributes["event_type"], "message_deleted");
                assert_eq!(attributes["deleted"], true);
            }
            if attributes.get("deletion_timestamp_raw").is_some() {
                assert_eq!(
                    attributes["deletion_timestamp_format"],
                    "unix_decimal_seconds"
                );
            }
            if variant == "attachment" {
                assert_eq!(attributes["recovered"], false);
                if let Some(reference) = attributes["reference"].as_str() {
                    assert!(!reference.contains(['?', '#', '@']));
                }
            }
        }
    }
}

#[test]
fn manifests_have_narrow_selectors_and_only_declared_outputs() {
    let repository = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let expected: HashSet<_> = [
        "chat.message",
        "chat.conversation",
        "chat.contact",
        "chat.attachment",
        "chat.store",
    ]
    .into_iter()
    .collect();
    for service in ["slack", "signal", "telegram", "discord", "teams"] {
        let file = repository
            .join("techniques")
            .join(format!("{service}-artifacts"))
            .join("technique.json");
        let manifest: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        assert_eq!(manifest["id"], format!("org.martyrdom.chat.{service}"));
        assert_eq!(manifest["network"], false);
        assert_eq!(manifest["mode"], "file");
        assert_eq!(
            manifest["executable"][0],
            format!("martyrdom-{service}-artifacts")
        );
        let actual: HashSet<_> = manifest["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(actual, expected);
        for selector in manifest["selectors"].as_array().unwrap() {
            assert!(selector.get("basename").is_some() || selector.get("basenamePrefix").is_some());
            let path_bound =
                selector.get("pathContains").is_some() || selector.get("pathContainsAny").is_some();
            let root_bound = selector["sourceRootOnly"] == true
                && selector["sourceRootMaxDepth"]
                    .as_u64()
                    .is_some_and(|n| n <= 16);
            assert!(path_bound || root_bound);
            assert!(selector["maximumBytes"].as_u64().unwrap() <= 32 * 1024 * 1024);
            let text = selector.to_string().to_ascii_lowercase();
            assert!(
                !["token", "password", "config.json", "key_data", "leveldb"]
                    .iter()
                    .any(|s| text.contains(s))
            );
        }
    }
}
