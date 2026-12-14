use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}
fn run(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-openwrt-config"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for m in messages {
            serde_json::to_writer(&mut *stdin, m).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "worker failed");
    assert!(output.stderr.is_empty());
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}
fn start(config: Value) -> Value {
    json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"synthetic","config":config})
}
fn input(source: Option<&str>) -> Value {
    json!({"type":"input","input_id":"one","staged_path":fixture("network"),"metadata":source.map(|s|json!({"source_path":s})).unwrap_or(json!({}))})
}
#[test]
fn protocol_only_emits_manifested_redacted_artifacts() {
    let frames = run(&[
        start(json!({})),
        input(Some("etc/config/network")),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 2);
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    for frame in frames.iter().filter(|f| f["type"] == "artifact") {
        assert!(
            manifest["outputs"]
                .as_array()
                .unwrap()
                .contains(&frame["artifact"]["type"])
        );
        assert_eq!(frame["input_id"], "one");
    }
    assert!(
        !serde_json::to_string(&frames)
            .unwrap()
            .contains("PRIVATE_NETWORK_SENTINEL")
    );
}
#[test]
fn invalid_config_and_input_before_start_fail() {
    let frames = run(&[
        start(json!({"unknown":true})),
        input(Some("etc/config/network")),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert_eq!(frames[1]["code"], "PROTOCOL_ERROR");
}
#[test]
fn missing_provenance_and_small_limit_are_rejected() {
    for (config, source) in [
        (json!({}), None),
        (json!({"maxInputBytes":1}), Some("etc/config/network")),
    ] {
        let frames = run(&[start(config), input(source), json!({"type":"finish"})]);
        assert_eq!(frames[1]["code"], "OPENWRT_INPUT_REJECTED");
        assert_eq!(frames[2]["stats"]["artifacts"], 0);
    }
}
#[test]
fn cancellation_prevents_artifact_emission() {
    let frames = run(&[
        start(json!({})),
        json!({"type":"cancel"}),
        input(Some("etc/config/network")),
        json!({"type":"finish"}),
    ]);
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));
    assert_eq!(frames.last().unwrap()["stats"]["cancelled"], true);
}
#[test]
fn malformed_and_oversized_frames_never_echo_input() {
    for payload in [b"{SECRET_MALFORMED\n".to_vec(), vec![b'x'; 65538]] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-openwrt-config"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&payload).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let frames: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(frames["code"], "PROTOCOL_ERROR");
        assert!(
            !String::from_utf8(output.stdout)
                .unwrap()
                .contains("SECRET_MALFORMED")
        );
    }
}
