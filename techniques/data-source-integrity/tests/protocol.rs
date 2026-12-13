use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn run_protocol(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-data-source-integrity"))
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
        .map(|line| serde_json::from_str(line).expect("stdout must contain JSONL only"))
        .collect()
}

#[test]
fn verifies_supplied_hashes_and_reports_missing_algorithms() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"integrity-1",
            "config":{
                "expectedHashes":{
                    "md5":{"value":"41cbb8d07cf20159a6a4b29849c91f8e","source":"examiner"},
                    "sha1":{"value":"0000000000000000000000000000000000000000","source":"acquisition log"}
                },
                "progressBytes":4096,
                "checkpointBytes":4096
            }
        }),
        json!({
            "type":"input",
            "input_id":"source-1",
            "object_id":"data-source-1",
            "staged_path":fixture("single.raw"),
            "companions":[],
            "metadata":{"source_path":"/evidence/case.E01","hash_scope":"logical_data_source"}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.first().unwrap()["type"], "ready");
    let results = frames
        .iter()
        .filter(|frame| {
            frame["type"] == "artifact"
                && frame["artifact"]["type"] == "analysis.data_source_integrity"
        })
        .collect::<Vec<_>>();
    assert_eq!(results.len(), 3);
    assert!(results.iter().any(|frame| {
        frame["artifact"]["attributes"]["algorithm"] == "md5"
            && frame["artifact"]["attributes"]["status"] == "pass"
    }));
    assert!(results.iter().any(|frame| {
        frame["artifact"]["attributes"]["algorithm"] == "sha1"
            && frame["artifact"]["attributes"]["status"] == "fail"
            && frame["artifact"]["attributes"]["notable"] == true
    }));
    assert!(results.iter().any(|frame| {
        frame["artifact"]["attributes"]["algorithm"] == "sha256"
            && frame["artifact"]["attributes"]["status"] == "missing_expected"
    }));
    let data = frames
        .iter()
        .find(|frame| {
            frame["type"] == "artifact" && frame["artifact"]["type"] == "data_source.hash"
        })
        .unwrap();
    assert_eq!(
        data["artifact"]["attributes"]["hashes"]["sha256"],
        "13385a55a3e758c2c3d85f0431fa1a2a40ec689a567173000a0a320dccd7db22"
    );
    assert_eq!(
        data["artifact"]["attributes"]["verification_status"],
        "fail"
    );
    assert!(frames.iter().any(|frame| {
        frame["type"] == "complete"
            && frame["input_id"] == "source-1"
            && frame["stats"]["verification_failed"] == 1
    }));
    let encoded = serde_json::to_string(&frames).unwrap();
    assert!(!encoded.contains("data-source-integrity/fixtures"));
}

#[test]
fn orders_split_images_independently_of_companion_order() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"split","config":{}}),
        json!({
            "type":"input",
            "input_id":"split",
            "staged_path":fixture("image.002"),
            "companions":[fixture("image.001")],
            "metadata":{"source_path":"disk.001","segmentSourcePaths":["disk.002","disk.001"]}
        }),
        json!({"type":"finish"}),
    ]);
    let data = frames
        .iter()
        .find(|frame| {
            frame["type"] == "artifact" && frame["artifact"]["type"] == "data_source.hash"
        })
        .unwrap();
    assert_eq!(
        data["artifact"]["attributes"]["segment_ordering"],
        "numeric_suffix"
    );
    assert_eq!(
        data["artifact"]["attributes"]["hashes"]["sha256"],
        "8f175955125ce48e22ebd0e27464ac5a36f6b88004af8a69c49a5fc7a52d9508"
    );
    assert_eq!(
        data["artifact"]["attributes"]["segments"][0]["source"],
        "disk.001"
    );
}

#[test]
fn cancellation_is_typed_and_completes_cleanly() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"cancelled","staged_path":fixture("single.raw"),"metadata":{}}),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error" && frame["input_id"] == "cancelled" && frame["code"] == "CANCELLED"
    }));
    assert!(frames.iter().any(|frame| {
        frame["type"] == "complete"
            && frame["input_id"] == "cancelled"
            && frame["stats"]["cancelled"] == true
    }));
}

#[test]
fn rejects_conflicting_expected_hash_sources() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"conflict",
            "config":{"expectedHashes":{"md5":"41cbb8d07cf20159a6a4b29849c91f8e"}}
        }),
        json!({
            "type":"input",
            "input_id":"conflict",
            "staged_path":fixture("single.raw"),
            "metadata":{"acquisition_hashes":{"md5":"00000000000000000000000000000000"}}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(
        frames
            .iter()
            .any(|frame| { frame["type"] == "error" && frame["code"] == "EXPECTED_HASH_CONFLICT" })
    );
}
