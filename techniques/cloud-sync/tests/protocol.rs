use std::{io::Write, process::{Command, Stdio}};
use serde_json::{Value, json};
use tempfile::tempdir;

#[test]
fn emits_bounded_account_artifact_over_plugin_v1() {
    let tmp = tempdir().unwrap();
    let file = tmp.path().join("info.json");
    std::fs::write(&file, r#"{"personal":{"path":"/Users/test/Dropbox","token":"never-emit"}}"#).unwrap();
    let mut process = Command::new(env!("CARGO_BIN_EXE_martyrdom-cloud-sync"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let stdin = process.stdin.as_mut().unwrap();
    for frame in [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test"}),
        json!({"type":"input","input_id":"a","staged_path":file,"metadata":{"source_path":"/Users/test/.dropbox/info.json"}}),
        json!({"type":"finish"})] {
        writeln!(stdin, "{frame}").unwrap();
    }
    drop(process.stdin.take());
    let output = process.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let lines: Vec<Value> = output.stdout.split(|&c| c == b'\n').filter(|s| !s.is_empty()).map(|s| serde_json::from_slice(s).unwrap()).collect();
    assert!(lines.iter().any(|line| line["type"] == "ready"));
    assert!(lines.iter().any(|line| line["type"] == "complete" && line["stats"]["artifacts"] == 1));
    let artifact = lines.iter().find(|line| line["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["provenance"]["json_pointer"], "/personal");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("never-emit"));
}
