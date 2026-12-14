//! Actual-process proof that display provenance is labelled without changing
//! source selection or promoting legacy/staged paths into conversation identity.
mod support;
use serde_json::json;
use support::*;

#[test]
fn all_source_branches_are_labelled_without_inventing_original_provenance() {
    let dir = temporary();
    let staged_directory = dir.path().join("c9007199254740993");
    std::fs::create_dir(&staged_directory).unwrap();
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
        let staged = staged_directory.join(basename);
        std::fs::write(&staged, bytes).unwrap();
        let original = format!("/synthetic/friendly-name/{basename}");
        let legacy = format!("/synthetic/c9007199254740993/{basename}");
        let staged_display = staged.to_string_lossy().replace('\\', "/");
        for (metadata, kind, expected, association) in [
            (
                json!({"source_path":original}),
                "coordinator_source_path",
                original.clone(),
                true,
            ),
            (
                json!({"sourcePath":legacy}),
                "legacy_source_path",
                legacy.clone(),
                false,
            ),
            (json!({}), "staged_input", staged_display.clone(), false),
            // Preserve the existing presence-before-type-conversion behavior:
            // an invalid authoritative field blocks the alias, then uses staging.
            (
                json!({"source_path":42,"sourcePath":legacy}),
                "staged_input",
                staged_display.clone(),
                false,
            ),
            (
                json!({"source_path":original,"sourcePath":legacy}),
                "coordinator_source_path",
                original.clone(),
                true,
            ),
        ] {
            let frame = json!({"type":"input","input_id":"synthetic-source-kind","staged_path":staged,"metadata":metadata});
            let (out, frames) = execute(
                &core(),
                Some(service),
                &[start(json!({})), frame, json!({"type":"finish"})],
            );
            success(&out, &frames);
            no_secret(&frames);
            let artifacts: Vec<_> = frames
                .iter()
                .filter(|f| f["type"] == "artifact")
                .map(|f| &f["artifact"])
                .collect();
            assert!(!artifacts.is_empty());
            for artifact in artifacts {
                let attributes = &artifact["attributes"];
                let provenance = &artifact["provenance"];
                assert_eq!(attributes["source_kind"], kind);
                assert_eq!(provenance["sourceKind"], kind);
                assert_eq!(attributes["source_file"], expected);
                assert_eq!(provenance["source"], expected);
                if artifact["type"] == "chat.message" || artifact["type"] == "chat.attachment" {
                    // None of these source modes supplies an explicit platform ID.
                    assert!(attributes.get("conversation_id").is_none());
                    assert_eq!(attributes.get("conversation_key").is_some(), association);
                    if !association {
                        for field in [
                            "conversation_key_kind",
                            "conversation_name",
                            "source_directory",
                        ] {
                            assert!(attributes.get(field).is_none());
                        }
                    }
                }
            }
        }
    }
}
