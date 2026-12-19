use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

#[test]
fn protocol_emits_ready_secret_safe_artifact_and_complete() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-windows-download-origin");
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/payload.exe.Zone.Identifier");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for frame in [
            json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
            json!({
                "type":"input",
                "input_id":"motw-1",
                "object_id":"ads-1",
                "staged_path":fixture,
                "metadata":{
                    "source_path":"/Users/Alice/Downloads/payload.exe:Zone.Identifier",
                    "parent_object_id":"file-1"
                }
            }),
            json!({"type":"finish"}),
        ] {
            writeln!(stdin, "{}", serde_json::to_string(&frame).unwrap()).unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "ready");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["type"], "os.download_origin");
    assert_eq!(
        artifact["artifact"]["attributes"]["parentEvidence"]["relationship"],
        "download_origin_of"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["streamRepresentation"],
        "ntfs-alternate-data-stream"
    );
    let complete = frames
        .iter()
        .find(|frame| frame["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["artifacts"], 1);
    assert_eq!(
        artifact["artifact"]["attributes"]["hostUrl"]["rawValueEmitted"],
        true
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["hostUrl"]["path"],
        "/private/build/payload.exe"
    );
    assert!(!stdout.contains("SHOULD_NOT_LEAK"));
}
