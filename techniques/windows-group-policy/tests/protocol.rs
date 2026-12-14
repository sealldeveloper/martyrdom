use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn protocol_emits_ready_artifacts_and_complete_without_secret_on_stderr() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-windows-group-policy");
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/Groups.xml");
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
            json!({"type":"input","input_id":"one","object_id":"object-1","staged_path":fixture,"metadata":{"source_path":"rebels/Policies/{B6EF39A3-E84F-4C1D-A032-00F042BE99B5}/Machine/Preferences/Groups/Groups.xml"}}),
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
    assert!(!String::from_utf8_lossy(&output.stderr).contains("Password123!"));
    let frames: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "ready");
    assert!(frames.iter().any(|frame| frame["type"] == "artifact"
        && frame["artifact"]["type"] == "os.group_policy_preference_account"));
    assert!(
        frames.iter().any(|frame| frame["type"] == "complete"
            && frame["stats"]["artifacts"].as_u64().unwrap() >= 2)
    );
}

#[test]
fn invalid_configuration_is_rejected() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-windows-group-policy");
    let output = Command::new(binary).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().and_then(|mut child| {
        writeln!(child.stdin.as_mut().unwrap(), "{}", json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{"maxXmlDepth":0}}))?;
        drop(child.stdin.take()); child.wait_with_output()
    }).unwrap();
    let frame: Value =
        serde_json::from_slice(output.stdout.split(|byte| *byte == b'\n').next().unwrap()).unwrap();
    assert_eq!(frame["code"], "INVALID_CONFIG");
}
