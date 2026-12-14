use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

#[test]
fn protocol_emits_ready_artifact_and_complete() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-windows-prefetch");
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/synthetic-v30.pf");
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
                "input_id":"one",
                "object_id":"object-1",
                "staged_path":fixture,
                "metadata":{"source_path":"/Windows/Prefetch/DEMO.EXE-1234ABCD.pf"}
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
    assert_eq!(artifact["artifact"]["type"], "os.prefetch_execution");
    assert_eq!(
        artifact["artifact"]["attributes"]["semantic_type"],
        "os.program_execution"
    );
    let complete = frames
        .iter()
        .find(|frame| frame["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["artifacts"], 1);
}

#[test]
fn manifest_uses_dotted_coordinated_id() {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.windows.prefetch");
    assert!(
        manifest["outputs"]
            .as_array()
            .unwrap()
            .contains(&json!("os.prefetch_execution"))
    );
    assert!(
        manifest["outputs"]
            .as_array()
            .unwrap()
            .contains(&json!("os.program_execution"))
    );
}
