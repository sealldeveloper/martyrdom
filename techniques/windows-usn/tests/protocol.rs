use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

#[test]
fn protocol_emits_ready_records_and_complete() {
    let binary = env!("CARGO_BIN_EXE_postmortem-windows-usn");
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/synthetic-v2-v3.j");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for frame in [
            json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"test","config":{}}),
            json!({
                "type":"input",
                "input_id":"one",
                "object_id":"object-1",
                "staged_path":fixture,
                "metadata":{"source_path":"/$Extend/$UsnJrnl:$J"}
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
    let artifacts: Vec<&Value> = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect();
    assert_eq!(artifacts.len(), 2);
    assert!(
        artifacts
            .iter()
            .all(|frame| frame["artifact"]["type"] == "fs.usn_record")
    );
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["timestamps"]["journal_recorded"]["raw"],
        "133485408000000000"
    );
    let complete = frames
        .iter()
        .find(|frame| frame["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["artifacts"], 2);
    assert_eq!(complete["stats"]["partial"], false);
}

#[test]
fn invalid_configuration_is_rejected_before_input() {
    let binary = env!("CARGO_BIN_EXE_postmortem-windows-usn");
    let output = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            writeln!(
                child.stdin.as_mut().unwrap(),
                "{}",
                json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"test","config":{"maxRecords":0}})
            )?;
            drop(child.stdin.take());
            child.wait_with_output()
        })
        .unwrap();
    let frames: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
}
