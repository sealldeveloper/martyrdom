use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{Command, Stdio},
};

use image::{ColorType, ImageFormat};
use serde_json::{Value, json};
use tempfile::TempDir;

const TEST_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn fixture(directory: &TempDir, name: &str, first: u8) -> std::path::PathBuf {
    let path = directory.path().join(name);
    let mut pixels = vec![4u8; 4 * 4 * 3];
    pixels[0] = first;
    image::save_buffer_with_format(&path, &pixels, 4, 4, ColorType::Rgb8, ImageFormat::Png)
        .unwrap();
    path
}

fn start_config(batch_size: usize) -> Value {
    json!({
        "enabled":true,
        "batchSize":batch_size,
        "provider":{"kind":"deterministic-test", "allowTestProvider":true},
        "model":{
            "id":"fixture.detector",
            "version":"1",
            "sha256":TEST_HASH,
            "capabilities":["object-detection", "normalized-bounding-boxes"],
            "labels":["fixture-object"]
        }
    })
}

fn spawn_worker() -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_postmortem-object-detection"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn run_protocol(messages: &[Value]) -> Vec<Value> {
    let mut child = spawn_worker();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for message in messages {
            serde_json::to_writer(&mut *stdin, message).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).expect("worker stdout must be JSONL"))
        .collect()
}

fn run_after_ready(start: Value, messages: &[Value]) -> Vec<Value> {
    let mut child = spawn_worker();
    {
        let stdin = child.stdin.as_mut().unwrap();
        serde_json::to_writer(&mut *stdin, &start).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut ready = String::new();
    reader.read_line(&mut ready).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&ready).unwrap()["type"],
        "ready"
    );
    {
        let stdin = child.stdin.as_mut().unwrap();
        for message in messages {
            serde_json::to_writer(&mut *stdin, message).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    drop(child.stdin.take());
    let mut remaining = String::new();
    reader.read_to_string(&mut remaining).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::iter::once(ready)
        .chain(remaining.lines().map(|line| format!("{line}\n")))
        .map(|line| serde_json::from_str(line.trim()).expect("worker stdout must be JSONL"))
        .collect()
}

#[test]
fn protocol_batches_inputs_and_emits_typed_detections() {
    let directory = TempDir::new().unwrap();
    let first = fixture(&directory, "first.png", 2);
    let second = fixture(&directory, "second.png", 4);
    let frames = run_protocol(&[
        json!({
            "type":"start", "protocol":"postmortem.plugin/v1", "run_id":"objects-1",
            "config":start_config(2)
        }),
        json!({
            "type":"input", "input_id":"image-1", "object_id":"file-1",
            "staged_path":first,
            "metadata":{"source_path":"Pictures/first.png"}
        }),
        json!({
            "type":"input", "input_id":"image-2", "object_id":"file-2",
            "staged_path":second,
            "metadata":{"source_path":"Pictures/second.png"}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.first().unwrap()["type"], "ready");
    let artifacts = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 2);
    assert_eq!(artifacts[0]["artifact"]["type"], "media.object.detection");
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["model"]["id"],
        "fixture.detector"
    );
    assert_eq!(
        artifacts[0]["artifact"]["provenance"]["coordinateSpace"],
        "normalized-top-left"
    );
    let completes = frames
        .iter()
        .filter(|frame| frame["type"] == "complete")
        .count();
    assert_eq!(completes, 2);
}

#[test]
fn empty_config_stays_disabled_and_never_becomes_ready() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"disabled","config":{}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "DISABLED");
    assert_eq!(frames[0]["recoverable"], false);
}

#[test]
fn cancellation_returns_a_bounded_completion() {
    let directory = TempDir::new().unwrap();
    let path = fixture(&directory, "cancel.png", 2);
    let frames = run_after_ready(
        json!({
            "type":"start", "protocol":"postmortem.plugin/v1", "run_id":"cancel",
            "config":start_config(1)
        }),
        &[
            json!({"type":"cancel"}),
            json!({
                "type":"input", "input_id":"cancelled", "staged_path":path,
                "metadata":{"source_path":"Pictures/cancel.png"}
            }),
            json!({"type":"finish"}),
        ],
    );
    assert!(
        frames.iter().any(|frame| {
            frame["type"] == "error"
                && frame["input_id"] == "cancelled"
                && frame["code"] == "CANCELLED"
        }),
        "frames: {frames:#?}"
    );
    assert!(
        frames
            .iter()
            .any(|frame| { frame["type"] == "complete" && frame["input_id"] == "cancelled" })
    );
}
