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
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-encryption-detection"))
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
fn detects_bitlocker_without_claiming_decryption() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"bitlocker","config":{}}),
        json!({
            "type":"input",
            "input_id":"volume",
            "object_id":"volume-7",
            "staged_path":fixture("bitlocker-header.bin"),
            "metadata":{"source_path":"/evidence/partition-2.bin","mime_type":"application/octet-stream"}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["type"], "analysis.encryption_detected");
    assert_eq!(
        artifact["artifact"]["attributes"]["detection_type"],
        "bitlocker_volume"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["decryptability_assessed"],
        false
    );
    assert_eq!(
        artifact["artifact"]["provenance"]["byteRanges"][0]["offset"],
        3
    );
    assert_eq!(frames.last().unwrap()["stats"]["detected"], 1);
}

#[test]
fn encrypted_zip_flag_is_structurally_detected() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"zip","config":{}}),
        json!({
            "type":"input",
            "input_id":"zip",
            "staged_path":fixture("encrypted-entry.zip"),
            "metadata":{"source_path":"/evidence/archive.zip"}
        }),
        json!({"type":"finish"}),
    ]);
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(
        artifact["artifact"]["attributes"]["detection_type"],
        "encrypted_zip_archive"
    );
    assert_eq!(artifact["artifact"]["attributes"]["confidence_score"], 99);
}

#[test]
fn high_entropy_file_is_only_suspected_and_sampling_is_bounded() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"entropy",
            "config":{
                "minimumEntropy":7.5,
                "minimumFileSize":1024,
                "fileSizeMultiple512":true,
                "maxSampleBytes":4096,
                "regionBytes":4096,
                "maxRegions":1
            }
        }),
        json!({
            "type":"input",
            "input_id":"random",
            "staged_path":fixture("uniform-high-entropy.bin"),
            "metadata":{"source_path":"/evidence/container.bin","mime_type":"application/octet-stream"}
        }),
        json!({"type":"finish"}),
    ]);
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(
        artifact["artifact"]["type"],
        "analysis.encryption_suspected"
    );
    assert_eq!(artifact["artifact"]["attributes"]["status"], "suspected");
    assert_eq!(artifact["artifact"]["attributes"]["sampled_bytes"], 4096);
    assert_eq!(
        artifact["artifact"]["attributes"]["whole_file_examined"],
        false
    );
    assert!(
        frames
            .iter()
            .any(|frame| frame["type"] == "warning" && frame["code"] == "BOUNDED_ENTROPY_SAMPLE")
    );
    assert_eq!(frames.last().unwrap()["stats"]["suspected"], 1);
}

#[test]
fn pdf_marker_is_detected_but_file_content_is_not_emitted() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"pdf","config":{}}),
        json!({
            "type":"input",
            "input_id":"pdf",
            "staged_path":fixture("encrypted.pdf"),
            "metadata":{"source_path":"/evidence/private.pdf","mime_type":"application/pdf"}
        }),
        json!({"type":"finish"}),
    ]);
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(
        artifact["artifact"]["attributes"]["detection_type"],
        "encrypted_pdf_document"
    );
    let serialized = serde_json::to_string(&frames).unwrap();
    assert!(!serialized.contains("/Filter /Standard"));
}

#[test]
fn cancellation_is_recoverable() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({
            "type":"input",
            "input_id":"cancelled",
            "staged_path":fixture("uniform-high-entropy.bin"),
            "metadata":{"source_path":"/evidence/container.bin"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error" && frame["code"] == "CANCELLED" && frame["recoverable"] == true
    }));
    assert_eq!(frames.last().unwrap()["stats"]["cancelled"], true);
}

#[test]
fn invalid_threshold_fails_before_ready() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"invalid",
            "config":{"minimumEntropy":8.1}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
}
