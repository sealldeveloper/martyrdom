use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn protocol_emits_ready_artifact_and_complete() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-windows-recycle-bin");
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/$IABC123.txt");
    let payload = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/$RABC123.txt");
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
            json!({"type":"input","input_id":"one","object_id":"object-1","staged_path":fixture,"companions":[payload],"metadata":{"source_path":"C:/$Recycle.Bin/S-1-5-18/$IABC123.txt"}}),
            json!({"type":"finish"}),
        ] {
            writeln!(stdin, "{}", frame).unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let frames: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "ready");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["type"], "os.deleted_item");
    assert_eq!(
        artifact["artifact"]["attributes"]["payload_state"],
        "supplied_not_parsed"
    );
    let complete = frames
        .iter()
        .find(|frame| frame["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["artifacts"], 1);
}

#[test]
fn invalid_configuration_is_rejected() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-windows-recycle-bin");
    let output = Command::new(binary).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().and_then(|mut child| {
        writeln!(child.stdin.as_mut().unwrap(), "{}", json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{"maxPathUnits":0}}))?;
        drop(child.stdin.take());
        child.wait_with_output()
    }).unwrap();
    let frame: Value =
        serde_json::from_slice(output.stdout.split(|byte| *byte == b'\n').next().unwrap()).unwrap();
    assert_eq!(frame["code"], "INVALID_CONFIG");
}
