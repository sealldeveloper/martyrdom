mod support;
use serde_json::json;
use support::*;

#[test]
fn raw_identifiers_timestamps_ordered_text_and_link_sanitization() {
    let (out, f) = run(
        "telegram",
        "/synthetic/result.json",
        include_bytes!("fixtures/telegram-full.json"),
        json!({}),
    );
    success(&out, &f);
    no_secret(&f);
    let messages = artifacts(&f, "chat.message");
    let m = &messages[0]["attributes"];
    assert_eq!(m["message_id"], "9007199254740995");
    assert_eq!(m["conversation_id"], "9007199254740993");
    assert_eq!(m["body"], "Synthetic ordered text");
    assert_eq!(m["timestamp_raw"], "1700000000");
    assert_eq!(m["edited_timestamp_raw"], "1700000010");
    let (out, f) = run(
        "slack",
        "/synthetic/general/2023-11-14.json",
        include_bytes!("fixtures/slack-messages.json"),
        json!({}),
    );
    success(&out, &f);
    no_secret(&f);
    let messages = artifacts(&f, "chat.message");
    assert_eq!(
        messages[0]["attributes"]["timestamp_raw"],
        "1700000000.000001"
    );
    assert_eq!(
        messages[0]["attributes"]["reactions"][0]["user_ids"][0],
        "U-synthetic"
    );
    assert_eq!(messages[1]["attributes"]["deleted"], true);
    assert_eq!(messages.len(), 2);
    assert_eq!(
        messages[1]["attributes"]["message_type"],
        "export_deleted_previous_version"
    );
    let a = artifacts(&f, "chat.attachment");
    assert_eq!(
        a[0]["attributes"]["reference"],
        "https://example.test/fake.txt"
    );
    assert_eq!(a[0]["attributes"]["recovered"], false);
    let (out, f) = run(
        "discord",
        "/synthetic/c7/messages.csv",
        include_bytes!("fixtures/discord-messages.csv"),
        json!({}),
    );
    success(&out, &f);
    no_secret(&f);
    assert_eq!(
        artifacts(&f, "chat.message")[0]["attributes"]["body"],
        "Synthetic comma, quote \"and\" multiline\nmessage"
    );
    assert_eq!(
        artifacts(&f, "chat.message")[0]["attributes"]["scope"],
        "account_owner_sent_messages_only"
    );
    let (out, f) = run(
        "teams",
        "/synthetic/teams-messages.json",
        include_bytes!("fixtures/teams-graph.json"),
        json!({}),
    );
    success(&out, &f);
    no_secret(&f);
    assert_eq!(
        artifacts(&f, "chat.message")[0]["attributes"]["content_format"],
        "untrusted_html_text"
    );
    assert!(
        artifacts(&f, "chat.message")[0]["attributes"]["body"]
            .as_str()
            .unwrap()
            .contains("onerror=")
    );
}

#[test]
fn stock_opaque_stores_have_no_fabricated_message_count() {
    let (out, f) = run(
        "signal",
        "/synthetic/Signal/sql/db.sqlite",
        b"synthetic opaque bytes not actual ciphertext",
        json!({}),
    );
    success(&out, &f);
    let s = artifacts(&f, "chat.store");
    assert_eq!(s[0]["attributes"]["state"], "unsupported");
    assert!(s[0]["attributes"].get("message_count").is_none());
    assert_eq!(artifacts(&f, "chat.message").len(), 0);
    let mut envelope = b"TDF$".to_vec();
    envelope.extend_from_slice(&[0; 20]);
    let (out, f) = run(
        "telegram",
        "/synthetic/tdata/fake/map0",
        &envelope,
        json!({}),
    );
    success(&out, &f);
    let s = artifacts(&f, "chat.store");
    assert_eq!(s[0]["attributes"]["state"], "unsupported");
    assert!(
        s[0]["attributes"]["reason"]
            .as_str()
            .unwrap()
            .starts_with("header_only_not_decoded")
    );
    assert!(s[0]["attributes"].get("message_count").is_none());
    let (out, f) = run(
        "telegram",
        "/synthetic/tdata/fake/map0",
        b"not an envelope",
        json!({}),
    );
    success(&out, &f);
    assert_eq!(
        artifacts(&f, "chat.store")[0]["attributes"]["state"],
        "unsupported"
    );
}

#[test]
fn generic_teams_json_is_not_a_teams_transcript_and_personal_dialect_is_not_claimed() {
    for input in [br#"{"value":[{"id":"fake","body":{"content":"Synthetic text"}}],"token":"FAKE_TOKEN_SENTINEL"}"#.as_slice(), br#"{"conversations":[{"messageList":[{"content":"Synthetic personal text"}]}]}"#.as_slice(), br#"{"@odata.context":"https://graph.microsoft.com/v1.0/$metadata#me/messages","value":[{"id":"synthetic-mail","createdDateTime":"2023-11-14T22:13:20Z","from":{"emailAddress":{"address":"synthetic@example.test"}},"body":{"content":"Synthetic email","contentType":"text"}}]}"#.as_slice()] {
        let (out,f)=run("teams","/synthetic/teams-messages.json",input,json!({})); success(&out,&f); no_secret(&f);
        assert_eq!(artifacts(&f,"chat.message").len(),0); assert_eq!(artifacts(&f,"chat.store")[0]["attributes"]["state"],"unrecognized");
    }
}

#[test]
fn malformed_supported_input_is_recoverable_and_emits_no_store() {
    let broken=br#"[{"type":"message","ts":"1700000000.0","text":"Synthetic first"},{"type":"message","text":"Synthetic malformed"}]"#;
    let (out, f) = run(
        "slack",
        "/synthetic/general/2023-11-14.json",
        broken,
        json!({}),
    );
    assert!(out.status.success());
    assert!(f.iter().any(|v| v["type"] == "error" && v["recoverable"] == true));
    assert_eq!(artifacts(&f, "chat.message").len(), 1);
    assert_eq!(artifacts(&f, "chat.store").len(), 0);
    for (service,name,input) in [
        ("slack","/synthetic/users.json",b"{".as_slice()),
        ("telegram","/synthetic/result.json",b"{}".as_slice()),
        ("discord","/synthetic/messages.csv",b"ID,Timestamp,Contents,Attachments\n1,2,3\n".as_slice()),
        ("discord","/synthetic/messages.json",b"[{\"ID\":\"1\"}]".as_slice()),
        ("teams","/synthetic/teams-messages.json",br#"{"@odata.context":"https://graph.microsoft.com/v1.0/$metadata#chats('synthetic')/messages","value":[{"id":"1"}]}"#.as_slice()),
        ("signal","/synthetic/db.sqlite",b"SQLite format 3\0not-a-database".as_slice()),
    ] {
        let (out,f)=run(service,name,input,json!({}));
        assert!(out.status.success(), "{service} {name}");
        assert!(f.iter().any(|v| v["type"] == "error" && v["recoverable"] == true), "{service} {name}: {f:?}");
        assert!(artifacts(&f,"chat.store").is_empty());
    }
    // Non-Discord Chrome extension locale messages.json object is cleanly marked unrecognized without failing.
    let (out, f) = run(
        "discord",
        "/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Extensions/abc/_locales/en/messages.json",
        br#"{"extName":{"message":"Sample Extension"}}"#,
        json!({}),
    );
    success(&out, &f);
    assert_eq!(artifacts(&f, "chat.message").len(), 0);
    assert_eq!(artifacts(&f, "chat.store")[0]["attributes"]["state"], "unrecognized");
}

#[test]
fn budget_limits_are_fatal_not_silent_truncation() {
    let input=br#"[{"type":"message","ts":"1.0","text":"Synthetic first"},{"type":"message","ts":"2.0","text":"Synthetic second"}]"#;
    for config in [
        json!({"maxRecords":1}),
        json!({"maxInputBytes":10}),
        json!({"maxOutputBytes":700}),
    ] {
        let (out, f) = run("slack", "/synthetic/c/2023-11-14.json", input, config);
        fatal(&out, &f);
        assert!(f.iter().any(|v| v["code"] == "LIMIT_EXCEEDED"));
    }
    let too_long = json!([{"type":"message","ts":"1.0","text":"s".repeat(65537)}]).to_string();
    let (out, f) = run(
        "slack",
        "/synthetic/c/2023-11-14.json",
        too_long.as_bytes(),
        json!({}),
    );
    fatal(&out, &f);
    assert!(artifacts(&f, "chat.message").is_empty());
    let deep = format!("{}0{}", "[".repeat(65), "]".repeat(65));
    let (out, f) = run(
        "slack",
        "/synthetic/c/2023-11-14.json",
        deep.as_bytes(),
        json!({}),
    );
    fatal(&out, &f);
}

#[test]
fn cancellation_and_protocol_errors_never_complete() {
    let (out, f) = execute(
        &core(),
        Some("slack"),
        &[start(json!({})), json!({"type":"cancel"})],
    );
    fatal(&out, &f);
    assert!(f.iter().any(|v| v["code"] == "CANCELLED"));
    for frames in [
        vec![json!({"type":"finish"})],
        vec![start(json!({})), start(json!({}))],
        vec![start(json!({"unknownOption":true}))],
        vec![start(json!({})), json!({"type":"unknown-command"})],
    ] {
        let (out, f) = execute(&core(), Some("slack"), &frames);
        fatal(&out, &f);
    }
}

#[test]
fn many_inputs_backpressure_without_queue_overflow_or_128_cap() {
    let dir = temporary();
    let path = dir.path().join("messages.json");
    std::fs::write(&path, br#"{"extName":{"message":"Locale file"}}"#).unwrap();
    let mut frames = vec![start(json!({}))];
    for i in 0..160 {
        let mut f = input(&path, &format!("/synthetic/ext{i}/_locales/en/messages.json"));
        f["input_id"] = json!(format!("synthetic-{i}"));
        frames.push(f);
    }
    frames.push(json!({"type":"finish"}));
    let (out, f) = execute(&core(), Some("discord"), &frames);
    assert!(out.status.success());
    assert!(!f.iter().any(|v| v["type"] == "error"));
    assert_eq!(complete(&f), 160);
}

#[test]
fn traversal_absolute_and_active_attachment_references_are_omitted() {
    for reference in [
        "../outside.txt",
        "/absolute.txt",
        "C:\\outside.txt",
        "file:///tmp/outside.txt",
        "javascript:alert(1)",
        "%2e%2e/outside.txt",
        "a/./b",
        "a//b",
    ] {
        let document = json!({"name":"Synthetic chat","type":"personal_chat","id":"7","messages":[{"id":"9","type":"message","text":"Synthetic text","file":reference}]});
        let (out, f) = run(
            "telegram",
            "/synthetic/result.json",
            document.to_string().as_bytes(),
            json!({}),
        );
        success(&out, &f);
        let a = artifacts(&f, "chat.attachment");
        assert_eq!(a[0]["attributes"]["reference_kind"], "omitted_unsafe");
        assert!(a[0]["attributes"].get("reference").is_none());
        assert_eq!(a[0]["attributes"]["recovered"], false);
    }
}

#[test]
fn signal_wrong_schema_is_explicitly_unsupported_and_companions_are_ignored() {
    let dir = temporary();
    let path = dir.path().join("db.sqlite");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TABLE unrelated(value TEXT); INSERT INTO unrelated VALUES ('FAKE_AUTH_SENTINEL');",
    )
    .unwrap();
    drop(db);
    let secret = dir.path().join("never-open");
    std::fs::write(&secret, b"FAKE_KEY_SENTINEL").unwrap();
    let mut frame = input(&path, "/synthetic/Signal/sql/db.sqlite");
    frame["companions"] = json!([secret]);
    let (out, f) = execute(
        &core(),
        Some("signal"),
        &[start(json!({})), frame, json!({"type":"finish"})],
    );
    success(&out, &f);
    no_secret(&f);
    assert_eq!(
        artifacts(&f, "chat.store")[0]["attributes"]["state"],
        "unsupported"
    );
}

#[cfg(unix)]
#[test]
fn symlink_leaf_and_ancestor_are_rejected_without_reading_targets() {
    use std::os::unix::fs::symlink;
    let dir = temporary();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::write(
        real.join("users.json"),
        include_bytes!("fixtures/slack-users.json"),
    )
    .unwrap();
    symlink(real.join("users.json"), dir.path().join("leaf")).unwrap();
    symlink(&real, dir.path().join("ancestor")).unwrap();
    for path in [
        dir.path().join("leaf"),
        dir.path().join("ancestor/users.json"),
    ] {
        let (out, f) = execute(
            &core(),
            Some("slack"),
            &[
                start(json!({})),
                input(&path, "/synthetic/users.json"),
                json!({"type":"finish"}),
            ],
        );
        fatal(&out, &f);
        assert!(artifacts(&f, "chat.contact").is_empty());
    }
}
