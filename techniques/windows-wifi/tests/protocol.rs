use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn run(frames: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-wifi"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for frame in frames {
        writeln!(stdin, "{frame}").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn protocol_roundtrip_never_emits_key_material_or_staging_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profile.xml");
    std::fs::write(&path, r#"<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>Test</name><MSM><security><sharedKey><keyMaterial>SECRET_SENTINEL</keyMaterial></sharedKey></security></MSM></WLANProfile>"#).unwrap();
    let output = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{"maxInputBytes":1048576}}),
        json!({"type":"input","input_id":"one","staged_path":path,"metadata":{"source_path":"evidence/profile.xml"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(output[0]["type"], "ready");
    assert_eq!(output[1]["artifact"]["type"], "network.wifi_profile");
    assert_eq!(output[2]["stats"]["artifacts"], 1);
    let encoded = serde_json::to_string(&output).unwrap();
    assert!(!encoded.contains("SECRET_SENTINEL"));
    assert!(!encoded.contains(dir.path().to_str().unwrap()));
}

#[test]
fn invalid_start_and_missing_provenance_fail_closed() {
    let frames = run(&[
        json!({"type":"start","protocol":"wrong","run_id":"x","config":{}}),
        json!({"type":"input","input_id":"x","staged_path":"/missing"}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "error");
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
}

#[test]
fn coordinator_input_limit_is_enforced_and_invalid_config_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profile.xml");
    std::fs::write(&path, "<WLANProfile/>").unwrap();
    let frames = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"small","config":{"maxInputBytes":1}}),
        json!({"type":"input","input_id":"one","staged_path":path,"metadata":{"source_path":"p.xml"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[1]["message"], "input byte limit exceeded");
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
    for config in [
        json!({"maxInputBytes":0}),
        json!({"maxInputBytes":1048577}),
        json!({"maxInputBytes":"1"}),
        json!({"unknown":true}),
    ] {
        let frames = run(&[
            json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad","config":config}),
            json!({"type":"finish"}),
        ]);
        assert_eq!(frames[0]["type"], "error");
    }
}

#[test]
fn manifest_and_schema_are_local_and_consistent() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/network.wifi_profile.v1.json")).unwrap();
    assert_eq!(manifest["id"], "org.martyrdom.windows.wifi");
    assert_eq!(manifest["network"], false);
    assert_eq!(
        manifest["outputs"][0],
        schema["properties"]["type"]["const"]
    );
    assert_eq!(manifest["limits"]["maxOutputMb"], 8);
}
