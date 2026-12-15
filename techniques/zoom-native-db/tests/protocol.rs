use std::{io::Write, process::{Command,Stdio}};
use serde_json::Value;
#[test]
fn malformed_input_reports_only_state_and_not_an_examiner_secret(){
    let root=tempfile::tempdir().unwrap();
    let passphrase=base64::Engine::encode(&base64::engine::general_purpose::STANDARD,[0x31u8;32]);
    let mut child=Command::new(env!("CARGO_BIN_EXE_martyrdom-zoom-native-db"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let input=format!("{}\n{}\n{{\"type\":\"finish\"}}\n",
        serde_json::json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{"zoomDecrypt":true,"zoomFormatProfile":"crewcrow-legacy-4000-1024","zoomPassphrase":passphrase,"outputDirectory":root.path()}}),
        serde_json::json!({"type":"input","input_id":"fixture","staged_path":root.path().join("other.encks.db"),"metadata":{}}));
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let output=child.wait_with_output().unwrap();assert!(output.status.success());
    let frames=String::from_utf8(output.stdout).unwrap();
    assert!(!frames.contains(&passphrase));assert!(!String::from_utf8_lossy(&output.stderr).contains(&passphrase));
    let frames:Vec<Value>=frames.lines().map(|line|serde_json::from_str(line).unwrap()).collect();
    assert_eq!(frames.len(),3);assert_eq!(frames[0]["type"],"ready");
    assert_eq!(frames[1]["type"],"artifact");assert_eq!(frames[1]["artifact"]["attributes"]["state"],"unsupported_input");
    assert_eq!(frames[2]["type"],"complete");
}
