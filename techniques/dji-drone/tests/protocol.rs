use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

#[test]
fn jsonl_worker_emits_ready_artifacts_and_complete() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("synthetic_dji_v3.dat");
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-dji-drone"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for frame in [
            json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{}}),
            json!({
                "type":"input",
                "input_id":"dat-1",
                "object_id":7,
                "staged_path":fixture,
                "metadata":{"source_path":"card/MISC/LOG/FLY001.DAT"}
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
    assert_eq!(frames.first().unwrap()["type"], "ready");
    assert!(frames.iter().any(|frame| {
        frame["type"] == "artifact" && frame["artifact"]["type"] == "drone.flight"
    }));
    assert_eq!(
        frames
            .iter()
            .filter(
                |frame| frame["type"] == "artifact" && frame["artifact"]["type"] == "geo.location"
            )
            .count(),
        2
    );
    let complete = frames
        .iter()
        .find(|frame| frame["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["artifacts"], json!(3));
    assert_eq!(complete["stats"]["points_emitted"], json!(2));
}

#[test]
fn protocol_rejects_invalid_configuration_without_ready() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-dji-drone"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type":"start",
                "protocol":"postmortem.plugin/v1",
                "run_id":"run-1",
                "config":{"maxPoints":0}
            })
        )
        .unwrap();
        writeln!(stdin, "{}", json!({"type":"finish"})).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let frames: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
}
