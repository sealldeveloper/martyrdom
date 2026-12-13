use serde_json::{Value, json};
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

#[test]
fn jsonl_protocol_emits_client_mapped_messages_without_secrets() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/inbox.mbox");
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-mail-clients"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for frame in [
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"protocol-test","config":{"includeBodies":false,"maxArtifacts":1000}}),
        json!({"type":"input","input_id":"mail-1","object_id":"file-1","staged_path":fixture,"companions":[],"metadata":{"source_path":"/home/alice/.thunderbird/demo.default/ImapMail/imap.example.test/Inbox.mbox","allocated":true,"is_regular_file":true}}),
        json!({"type":"finish"}),
    ] {
        serde_json::to_writer(&mut stdin, &frame).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(frames[0]["type"], "ready");
    assert!(frames.iter().any(|frame| frame["type"] == "artifact"
        && frame["artifact"]["type"] == "email.message"
        && frame["artifact"]["attributes"]["client_name"] == "Mozilla Thunderbird"));
    assert!(frames.iter().any(
        |frame| frame["type"] == "artifact" && frame["artifact"]["type"] == "email.attachment"
    ));
    let complete = frames
        .iter()
        .find(|frame| frame["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["messages"], 1);
    assert!(!stdout.contains("NEVER-EMIT"));
    assert!(!stdout.contains("AAECA3NlY3JldC1iaW5hcnk"));
}
