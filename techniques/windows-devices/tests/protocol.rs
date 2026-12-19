use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

fn run_protocol(frames: &[Value]) -> (std::process::ExitStatus, Vec<Value>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-devices"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for frame in frames {
            writeln!(stdin, "{}", serde_json::to_string(frame).unwrap()).unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (
        output.status,
        frames,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn protocol_emits_wlan_profile_with_key_material() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/wlan-profile.xml");
    let (status, frames, stderr) = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"fixture","config":{}}),
        json!({"type":"input","input_id":"wlan","staged_path":path,"metadata":{"basename":"fixture.xml","source_path":"/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{fixture}/fixture.xml"}}),
        json!({"type":"finish"}),
    ]);
    assert!(status.success(), "{stderr}");
    assert_eq!(frames.first().unwrap()["type"], "ready");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["type"], "network.wifi");
    assert_eq!(
        artifact["artifact"]["attributes"]["key_material"],
        "NEVER-EMIT-WLAN-SECRET"
    );
    assert_eq!(artifact["artifact"]["attributes"]["key_type"], "passPhrase");
    assert_eq!(artifact["artifact"]["attributes"]["key_protected"], false);
    assert_eq!(
        artifact["artifact"]["attributes"]["credential_material_emitted"],
        true
    );
    assert_eq!(artifact["artifact"]["attributes"]["secrets_omitted"], false);
    assert!(
        frames
            .iter()
            .any(|frame| frame["type"] == "complete" && frame["input_id"] == "wlan")
    );
}

#[test]
fn protocol_rejects_non_wlan_xml_without_guessing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("not-wlan.xml");
    std::fs::write(
        &path,
        b"<configuration><password>NEVER-READ</password></configuration>",
    )
    .unwrap();
    let (status, frames, stderr) = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"fixture","config":{}}),
        json!({"type":"input","input_id":"xml","staged_path":path,"metadata":{"basename":"not-wlan.xml","source_path":"/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{fixture}/not-wlan.xml"}}),
        json!({"type":"finish"}),
    ]);
    assert!(status.success(), "{stderr}");
    assert!(
        frames
            .iter()
            .any(|frame| frame["type"] == "error" && frame["code"] == "UNSUPPORTED_INPUT")
    );
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
    assert!(
        !serde_json::to_string(&frames)
            .unwrap()
            .contains("NEVER-READ")
    );
}
