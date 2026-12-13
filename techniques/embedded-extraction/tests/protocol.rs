use std::{
    fs,
    io::{Cursor, Write},
    process::{Command, Stdio},
};

use serde_json::{Value, json};
use tempfile::tempdir;
use zip::{ZipWriter, write::SimpleFileOptions};

fn zip_bytes() -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .start_file("folder/member.txt", SimpleFileOptions::default())
        .unwrap();
    writer.write_all(b"protocol evidence").unwrap();
    writer.finish().unwrap().into_inner()
}

fn run_protocol(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-embedded-extraction"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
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
        .map(|line| serde_json::from_str(line).expect("stdout must be JSONL only"))
        .collect()
}

#[test]
fn emits_artifact_and_controlled_derived_file_frames() {
    let temp = tempdir().unwrap();
    let archive = temp.path().join("archive.zip");
    fs::write(&archive, zip_bytes()).unwrap();
    let output = temp.path().join("controlled-output");
    fs::create_dir(&output).unwrap();
    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"postmortem.plugin/v1","run_id":"extract-run",
            "config":{"outputDirectory":output,"maxMemberBytes":1048576}
        }),
        json!({
            "type":"input","input_id":"archive-1","object_id":99,
            "staged_path":archive,"companions":[],
            "metadata":{"source_path":"/evidence/archive.zip"}
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["derived_file"], true);
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["type"], "file.embedded");
    assert_eq!(
        artifact["artifact"]["attributes"]["member_path"],
        "folder/member.txt"
    );
    assert_eq!(
        artifact["artifact"]["provenance"]["source"],
        "/evidence/archive.zip"
    );
    let derived = frames
        .iter()
        .find(|frame| frame["type"] == "derived_file")
        .unwrap();
    assert_eq!(derived["relationship"], "archive_member");
    let derived_path = derived["path"].as_str().unwrap();
    assert!(std::path::Path::new(derived_path).starts_with(&output));
    assert_eq!(fs::read(derived_path).unwrap(), b"protocol evidence");
    let complete = frames.last().unwrap();
    assert_eq!(complete["type"], "complete");
    assert_eq!(complete["stats"]["derived_files"], 1);
}

#[test]
fn metadata_only_mode_does_not_write_or_emit_derived_file() {
    let temp = tempdir().unwrap();
    let archive = temp.path().join("archive.zip");
    fs::write(&archive, zip_bytes()).unwrap();
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"enumerate","config":{}}),
        json!({
            "type":"input","input_id":"archive-2","staged_path":archive,
            "metadata":{"source_path":"/evidence/archive.zip"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(!frames.iter().any(|frame| frame["type"] == "derived_file"));
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["attributes"]["materialized"], false);
    assert!(
        artifact["artifact"]["attributes"]["coordinator_action"]
            .as_str()
            .unwrap()
            .contains("outputDirectory")
    );
}

#[test]
fn cancellation_is_cooperative() {
    let temp = tempdir().unwrap();
    let archive = temp.path().join("archive.zip");
    fs::write(&archive, zip_bytes()).unwrap();
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({
            "type":"input","input_id":"cancelled","staged_path":archive,
            "metadata":{"source_path":"/evidence/archive.zip"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error" && frame["input_id"] == "cancelled" && frame["code"] == "CANCELLED"
    }));
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
}

#[test]
fn manifest_is_bounded_and_declares_only_implemented_output() {
    let manifest: Value = serde_json::from_slice(
        &fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "postmortem.plugin/v1");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["outputs"], json!(["file.embedded"]));
    assert_eq!(manifest["network"], false);
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|selector| selector["caseSensitive"] == false
                && selector["maximumBytes"].as_u64().is_some())
    );
}
