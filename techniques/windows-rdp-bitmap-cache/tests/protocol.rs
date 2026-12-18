use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn run_worker(lines: &[Value]) -> Vec<Value> {
    let binary = env!("CARGO_BIN_EXE_martyrdom-windows-rdp-bitmap-cache");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn worker binary");

    {
        let stdin = child.stdin.as_mut().expect("worker stdin");
        for line in lines {
            writeln!(stdin, "{}", serde_json::to_string(line).unwrap()).unwrap();
        }
    }

    let output = child.wait_with_output().expect("wait for worker");
    assert!(
        output.status.success(),
        "worker exited non-zero: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8(output.stdout)
        .expect("UTF-8 stdout")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("valid JSONL frame"))
        .collect()
}

fn sample_rdp8_bytes() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"RDP8bmp\0");
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&0x0123_4567_89AB_CDEFu64.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    // 16 BGRX pixels (bright green)
    for _ in 0..16 {
        out.extend_from_slice(&[0x00, 0xFF, 0x00, 0x00]);
    }
    out
}

#[test]
fn protocol_end_to_end_materializes_png_and_emits_derived_file_and_artifact() {
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("output");
    fs::create_dir(&out_dir).unwrap();
    let cache_path = tmp.path().join("Cache0000.bin");
    fs::write(&cache_path, sample_rdp8_bytes()).unwrap();

    let frames = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-1",
            "config": {
                "outputDirectory": out_dir,
                "maxTiles": 100
            }
        }),
        json!({
            "type": "input",
            "input_id": "inp-1",
            "staged_path": cache_path,
            "metadata": {
                "source_path": "Users/Bob/AppData/Local/Microsoft/Terminal Server Client/Cache/Cache0000.bin"
            }
        }),
        json!({ "type": "finish" }),
    ]);

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["derived_file"], true);
    assert_eq!(frames[0]["capabilities"]["metadata_only"], true);

    let derived = frames
        .iter()
        .find(|f| f["type"] == "derived_file")
        .expect("derived_file frame");
    assert_eq!(derived["input_id"], "inp-1");
    assert_eq!(derived["relationship"], "rdp_cache_tile");
    assert_eq!(derived["mime_type"], "image/png");
    assert_eq!(derived["name"], "tile-000000-0123456789abcdef.png");

    let exported_path = derived["path"].as_str().unwrap();
    let png_bytes = fs::read(exported_path).expect("read exported PNG");
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_eq!(png_bytes.len() as u64, derived["size"].as_u64().unwrap());
    assert_eq!(
        hex::encode(Sha256::digest(&png_bytes)),
        derived["sha256"].as_str().unwrap()
    );

    let artifact = frames
        .iter()
        .find(|f| f["type"] == "artifact")
        .expect("artifact frame");
    assert_eq!(artifact["artifact"]["type"], "windows.rdp_bitmap_tile");
    assert_eq!(artifact["artifact"]["category"], "remote-access");
    assert_eq!(artifact["artifact"]["sensitivity"], "private");
    assert_eq!(artifact["artifact"]["attributes"]["materialized"], true);
    assert_eq!(
        artifact["artifact"]["attributes"]["sha256"],
        derived["sha256"]
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["derived_relative_path"],
        derived["relative_path"]
    );

    let complete = frames.last().unwrap();
    assert_eq!(complete["type"], "complete");
    assert_eq!(complete["input_id"], "inp-1");
    assert_eq!(complete["stats"]["artifacts"], 1);
    assert_eq!(complete["stats"]["derived_files"], 1);
    assert_eq!(complete["stats"]["cancelled"], false);
}

#[test]
fn protocol_metadata_only_omits_derived_files() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_path = tmp.path().join("Cache0000.bin");
    fs::write(&cache_path, sample_rdp8_bytes()).unwrap();

    let frames = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-meta",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "inp-meta",
            "staged_path": cache_path,
            "metadata": { "source_path": "Cache0000.bin" }
        }),
        json!({ "type": "finish" }),
    ]);

    assert_eq!(frames[0]["type"], "ready");
    assert!(!frames.iter().any(|f| f["type"] == "derived_file"));
    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["attributes"]["materialized"], false);
    let complete = frames.last().unwrap();
    assert_eq!(complete["stats"]["derived_files"], 0);
    assert_eq!(complete["stats"]["artifacts"], 1);
}

#[test]
fn protocol_handles_cancel_invalid_protocol_and_input_before_start() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_path = tmp.path().join("Cache0000.bin");
    fs::write(&cache_path, sample_rdp8_bytes()).unwrap();

    // Input before start + unsupported protocol + invalid config
    let frames = run_worker(&[
        json!({
            "type": "input",
            "input_id": "early",
            "staged_path": cache_path
        }),
        json!({
            "type": "start",
            "protocol": "wrong/v0",
            "run_id": "bad",
            "config": {}
        }),
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "bad-cfg",
            "config": { "maxTiles": 99999 }
        }),
        json!({ "type": "finish" }),
    ]);
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[1]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[2]["code"], "INVALID_CONFIG");

    // Cancel before input arrives
    let cancelled_frames = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "cancel-run",
            "config": {}
        }),
        json!({ "type": "cancel" }),
        json!({
            "type": "input",
            "input_id": "inp-cancel",
            "staged_path": cache_path
        }),
        json!({ "type": "finish" }),
    ]);
    assert_eq!(cancelled_frames[0]["type"], "ready");
    assert_eq!(cancelled_frames[1]["type"], "error");
    assert_eq!(cancelled_frames[1]["code"], "CANCELLED");
    assert_eq!(cancelled_frames[2]["type"], "complete");
    assert_eq!(cancelled_frames[2]["stats"]["cancelled"], true);
}

#[test]
fn protocol_multiple_inputs_use_isolated_output_directories() {
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("output");
    fs::create_dir(&out_dir).unwrap();
    let cache_a = tmp.path().join("Cache0000.bin");
    let cache_b = tmp.path().join("Cache0001.bin");
    fs::write(&cache_a, sample_rdp8_bytes()).unwrap();
    fs::write(&cache_b, sample_rdp8_bytes()).unwrap();

    let frames = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-multi",
            "config": { "outputDirectory": out_dir }
        }),
        json!({
            "type": "input",
            "input_id": "inp-a",
            "staged_path": cache_a,
            "metadata": { "source_path": "Cache0000.bin" }
        }),
        json!({
            "type": "input",
            "input_id": "inp-b",
            "staged_path": cache_b,
            "metadata": { "source_path": "Cache0001.bin" }
        }),
        json!({ "type": "finish" }),
    ]);

    let derived: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "derived_file")
        .collect();
    assert_eq!(derived.len(), 2);
    assert_ne!(derived[0]["relative_path"], derived[1]["relative_path"]);
    assert_ne!(derived[0]["path"], derived[1]["path"]);
}
