//! Actual thin executable processes, not library-only parser assertions.
//! Requires MARTYRDOM_CHAT_BIN_DIR; parent builds wrappers before this suite.
mod support;
use serde_json::json;
use support::*;

#[test]
fn each_wrapper_and_every_supported_export_dialect() {
    let cases: &[(&str, &str, &[u8], usize)] = &[
        (
            "slack",
            "/synthetic/slack/general/2023-11-14.json",
            include_bytes!("fixtures/slack-messages.json"),
            2,
        ),
        (
            "slack",
            "/synthetic/slack/general/2023-11-15.json",
            include_bytes!("fixtures/slack-events.json"),
            4,
        ),
        (
            "slack",
            "/synthetic/slack/users.json",
            include_bytes!("fixtures/slack-users.json"),
            0,
        ),
        (
            "slack",
            "/synthetic/slack/channels.json",
            include_bytes!("fixtures/slack-conversations.json"),
            0,
        ),
        (
            "slack",
            "/synthetic/slack/groups.json",
            include_bytes!("fixtures/slack-conversations.json"),
            0,
        ),
        (
            "slack",
            "/synthetic/slack/dms.json",
            include_bytes!("fixtures/slack-conversations.json"),
            0,
        ),
        (
            "slack",
            "/synthetic/slack/mpims.json",
            include_bytes!("fixtures/slack-conversations.json"),
            0,
        ),
        (
            "telegram",
            "/synthetic/telegram/result.json",
            include_bytes!("fixtures/telegram-full.json"),
            1,
        ),
        (
            "telegram",
            "/synthetic/telegram/result.json",
            include_bytes!("fixtures/telegram-single.json"),
            1,
        ),
        (
            "discord",
            "/synthetic/messages/c9007199254740991/messages.json",
            include_bytes!("fixtures/discord-messages.json"),
            1,
        ),
        (
            "discord",
            "/synthetic/messages/c9007199254740991/messages.csv",
            include_bytes!("fixtures/discord-messages.csv"),
            1,
        ),
        (
            "discord",
            "/synthetic/messages/c9007199254740991/channel.json",
            include_bytes!("fixtures/discord-channel.json"),
            0,
        ),
        (
            "teams",
            "/synthetic/teams/teams-messages.json",
            include_bytes!("fixtures/teams-graph.json"),
            1,
        ),
        (
            "teams",
            "/synthetic/teams/teams-messages.json",
            include_bytes!("fixtures/teams-channels.json"),
            2,
        ),
    ];
    for (service, source, bytes, count) in cases {
        let dir = temporary();
        let path = dir.path().join(source.rsplit('/').next().unwrap());
        std::fs::write(&path, bytes).unwrap();
        let before = std::fs::read(&path).unwrap();
        let (output, frames) = execute(
            &wrapper(service),
            None,
            &[
                start(json!({})),
                input(&path, source),
                json!({"type":"finish"}),
            ],
        );
        success(&output, &frames);
        no_secret(&frames);
        assert_eq!(
            artifacts(&frames, "chat.message").len(),
            *count,
            "{service}:{source}"
        );
        for artifact in frames
            .iter()
            .filter(|f| f["type"] == "artifact")
            .map(|f| &f["artifact"])
        {
            assert_eq!(artifact["attributes"]["service"], *service);
            assert_eq!(
                artifact["provenance"]["parser"],
                format!("org.martyrdom.chat.{service}")
            );
            assert_eq!(artifact["attributes"]["source_file"], *source);
        }
        assert_eq!(std::fs::read(&path).unwrap(), before, "source changed");
    }
    let dir = temporary();
    let path = dir.path().join("db.sqlite");
    signal_fixture(&path);
    let before = std::fs::read(&path).unwrap();
    let (out, frames) = execute(
        &wrapper("signal"),
        None,
        &[
            start(json!({})),
            input(&path, "/synthetic/Signal/sql/db.sqlite"),
            json!({"type":"finish"}),
        ],
    );
    success(&out, &frames);
    no_secret(&frames);
    assert_eq!(artifacts(&frames, "chat.message").len(), 1);
    assert_eq!(artifacts(&frames, "chat.conversation").len(), 1);
    assert_eq!(artifacts(&frames, "chat.contact").len(), 1);
    assert_eq!(
        artifacts(&frames, "chat.attachment")[0]["attributes"]["reference"],
        "attachments/fake.txt"
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let map = dir.path().join("map0");
    let mut envelope = b"TDF$".to_vec();
    envelope.extend_from_slice(&[0; 20]);
    std::fs::write(&map, &envelope).unwrap();
    let (out, frames) = execute(
        &wrapper("telegram"),
        None,
        &[
            start(json!({})),
            input(&map, "/synthetic/tdata/fake/map0"),
            json!({"type":"finish"}),
        ],
    );
    success(&out, &frames);
    assert_eq!(
        artifacts(&frames, "chat.store")[0]["attributes"]["state"],
        "unsupported"
    );
    assert!(
        artifacts(&frames, "chat.store")[0]["attributes"]["reason"]
            .as_str()
            .unwrap()
            .starts_with("header_only_not_decoded")
    );
}

#[test]
fn every_wrapper_empty_and_unavailable_states_are_not_no_chat_claims() {
    for service in ["slack", "signal", "telegram", "discord", "teams"] {
        let (out, frames) = execute(
            &wrapper(service),
            None,
            &[start(json!({})), json!({"type":"finish"})],
        );
        assert!(out.status.success());
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0]["type"], "ready");
        let dir = temporary();
        let missing = dir.path().join("missing");
        let source = match service {
            "slack" => "/synthetic/users.json",
            "signal" => "/synthetic/db.sqlite",
            "telegram" => "/synthetic/result.json",
            "discord" => "/synthetic/messages.json",
            _ => "/synthetic/teams-messages.json",
        };
        let (out, frames) = execute(
            &wrapper(service),
            None,
            &[
                start(json!({})),
                input(&missing, source),
                json!({"type":"finish"}),
            ],
        );
        success(&out, &frames);
        let store = artifacts(&frames, "chat.store");
        assert_eq!(store[0]["attributes"]["state"], "unsupported");
        assert!(store[0]["attributes"].get("message_count").is_none());
    }
}
