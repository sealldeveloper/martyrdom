#![cfg(unix)]
mod support;

use std::{
    collections::HashSet,
    io::{Cursor, Write},
    path::Path,
    process::{Command, Output, Stdio},
    thread,
};

use martyrdom_password_vault_inventory::{MAX_OUTPUT_BYTES, protocol::run_protocol};
use serde_json::{Value, json};
use support::{SENTINEL, kdbx};

fn start() -> Value {
    json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"process-regression","config":{"maxInputBytes":17179869184_u64}})
}

fn input(path: &Path, identifier: &str, padding: usize) -> Value {
    let source = format!("/evidence/{}/vault.kdbx", "x".repeat(padding));
    json!({"type":"input","input_id":identifier,"staged_path":path,"metadata":{"source_path":source}})
}

fn encode(frames: &[Value]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for frame in frames {
        serde_json::to_writer(&mut bytes, frame).unwrap();
        bytes.push(b'\n');
    }
    bytes
}

fn execute(frames: &[Value]) -> Output {
    let bytes = encode(frames);
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-password-vault-inventory"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // Drain stdout while writing the long bounded-output regression; an early
    // fatal worker exit may legitimately close stdin with a broken pipe.
    let feeder = thread::spawn(move || {
        let _ = stdin.write_all(&bytes);
    });
    let output = child.wait_with_output().unwrap();
    feeder.join().unwrap();
    output
}

fn decode(bytes: &[u8]) -> Vec<Value> {
    if !bytes.is_empty() {
        assert_eq!(bytes.last(), Some(&b'\n'));
    }
    std::str::from_utf8(bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn real_process_accepts_exact_coordinator_config_for_unmarked_and_prefix_inputs() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("staged");
    assert_eq!(start()["config"], json!({"maxInputBytes":17179869184_u64}));
    for marked in [false, true] {
        let mut bytes = kdbx(0x0004_0001);
        if marked {
            bytes.resize(65536, 0);
        }
        std::fs::write(&path, &bytes).unwrap();
        let mut frame = input(&path, "host-config", 0);
        let logical_size = if marked {
            9_000_000_000_u64
        } else {
            bytes.len() as u64
        };
        if marked {
            frame["metadata"]["size"] = json!(logical_size);
            frame["metadata"]["materialization"] = json!({
                "kind":"prefix","offset":0,"length":65536,"logical_size":logical_size
            });
        }
        let output = execute(&[start(), frame, json!({"type":"finish"})]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let frames = decode(&output.stdout);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0]["type"], "ready");
        assert_eq!(frames[1]["type"], "artifact");
        assert_eq!(
            frames[1]["artifact"]["attributes"]["logical_size"],
            logical_size
        );
        assert_eq!(
            frames[1]["artifact"]["attributes"]["header_state"],
            "FRAMING_VALID"
        );
        assert_eq!(frames[2]["type"], "complete");
        assert_eq!(frames[2]["input_id"], "host-config");
        assert_eq!(frames[2]["stats"]["bytes_read"], bytes.len() as u64);
        assert!(bytes.len() <= 65536);
    }
}

#[test]
fn real_process_lowered_source_cap_rejects_actual_and_original_logical_sizes_fatally() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("prefix");
    let mut bytes = kdbx(0x0004_0001);
    bytes.resize(65536, 0);
    std::fs::write(&path, bytes).unwrap();
    for (cap, metadata) in [
        (1_u64, json!({})),
        (65536, json!({"size":65537})),
        (
            65536,
            json!({"size":65537,"materialization":{"kind":"prefix","offset":0,"length":65536,"logical_size":65537}}),
        ),
        (
            17179869184_u64,
            json!({"materialization":{"kind":"prefix","offset":0,"length":65536,"logical_size":17179869185_u64}}),
        ),
    ] {
        let mut begin = start();
        begin["config"] = json!({"maxInputBytes":cap});
        let mut frame = input(&path, "capped", 0);
        frame["metadata"] = metadata;
        let output = execute(&[begin, frame, json!({"type":"finish"})]);
        assert!(!output.status.success());
        let frames = decode(&output.stdout);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0]["type"], "ready");
        assert_eq!(frames[1]["type"], "error");
        assert_eq!(frames[1]["input_id"], "capped");
        assert_eq!(frames[1]["code"], "INPUT_LIMIT");
        assert_eq!(frames[1]["recoverable"], false);
        assert!(frames[1].get("stats").is_none());
        assert!(
            !frames
                .iter()
                .any(|frame| matches!(frame["type"].as_str(), Some("artifact" | "complete")))
        );
    }
}

#[test]
fn real_process_one_byte_source_cap_still_allows_an_explicit_candidate() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("tiny.kdbx");
    std::fs::write(&path, [0x03]).unwrap();
    let mut begin = start();
    begin["config"] = json!({"maxInputBytes":1});
    let output = execute(&[begin, input(&path, "tiny", 0), json!({"type":"finish"})]);
    assert!(output.status.success());
    let frames = decode(&output.stdout);
    assert_eq!(frames.len(), 3);
    assert_eq!(
        frames[1]["artifact"]["attributes"]["detection_state"],
        "EXTENSION_OR_PATH_CANDIDATE"
    );
    assert_eq!(frames[1]["artifact"]["attributes"]["logical_size"], 1);
    assert_eq!(frames[2]["type"], "complete");
    assert_eq!(frames[2]["stats"]["bytes_read"], 1);
}

#[test]
fn real_process_rejects_invalid_source_caps_and_other_unknown_config_keys() {
    for config in [
        json!({"maxInputBytes":0}),
        json!({"maxInputBytes":-1}),
        json!({"maxInputBytes":1.5}),
        json!({"maxInputBytes":"17179869184"}),
        json!({"maxInputBytes":17179869185_u64}),
        json!({"maxInputBytes":true}),
        json!({"maxInputBytes":17179869184_u64,"unknownKey":true}),
    ] {
        let mut begin = start();
        begin["config"] = config;
        let output = execute(&[begin, json!({"type":"finish"})]);
        assert!(!output.status.success());
        let frames = decode(&output.stdout);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0]["type"], "error");
        assert_eq!(frames[0]["code"], "INVALID_CONFIG");
        assert_eq!(frames[0]["recoverable"], false);
        assert!(frames[0].get("stats").is_none());
    }
}

#[test]
fn real_process_duplicate_input_id_is_fatal_before_second_parse_or_emission() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("staged");
    std::fs::write(&path, kdbx(0x0004_0001)).unwrap();
    let not_opened = temp.path().join("missing-second-input");
    let output = execute(&[
        start(),
        input(&path, "same-input", 0),
        input(&not_opened, "same-input", 0),
        input(&path, "after-duplicate", 0),
        json!({"type":"finish"}),
    ]);
    assert!(!output.status.success());
    let frames = decode(&output.stdout);
    assert_eq!(frames.len(), 4);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[1]["type"], "artifact");
    assert_eq!(frames[1]["input_id"], "same-input");
    assert_eq!(frames[2]["type"], "complete");
    assert_eq!(frames[2]["input_id"], "same-input");
    assert_eq!(frames[3]["type"], "error");
    assert_eq!(frames[3]["input_id"], "same-input");
    assert_eq!(frames[3]["code"], "PROTOCOL_ERROR"); // not IO_ERROR from the missing second path
    assert_eq!(frames[3]["recoverable"], false);
    assert!(frames[3].get("stats").is_none());
    assert_eq!(
        frames
            .iter()
            .filter(|frame| frame["type"] == "artifact")
            .count(),
        1
    );
    assert_eq!(
        frames
            .iter()
            .filter(|frame| frame["type"] == "complete")
            .count(),
        1
    );
    assert!(
        !frames
            .iter()
            .any(|frame| frame["input_id"] == "after-duplicate")
    );
}

#[test]
fn real_process_fatal_marker_and_parse_errors_have_no_failed_input_complete() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("staged");
    std::fs::write(&path, kdbx(0x0004_0001)).unwrap();
    let failures = [
        (
            "PROTOCOL_ERROR",
            json!({"materialization":{"kind":"prefix","offset":1,"length":65536,"logical_size":9_000_000_000_u64}}),
        ),
        ("INVALID_METADATA", json!({"size":0})),
    ];
    for (code, metadata) in failures {
        let mut bad = input(&path, "failed", 0);
        bad["metadata"] = metadata;
        let output = execute(&[
            start(),
            input(&path, "earlier", 0),
            bad,
            input(&path, "not-admitted-after-failure", 0),
            json!({"type":"finish"}),
        ]);
        assert!(!output.status.success());
        let frames = decode(&output.stdout);
        assert_eq!(frames.len(), 4);
        assert_eq!(frames[2]["type"], "complete");
        assert_eq!(frames[2]["input_id"], "earlier");
        assert_eq!(frames[3]["type"], "error");
        assert_eq!(frames[3]["code"], code);
        assert_eq!(frames[3]["input_id"], "failed");
        assert_eq!(frames[3]["recoverable"], false);
        assert!(frames[3].get("stats").is_none());
        assert!(
            !frames
                .iter()
                .any(|frame| frame["type"] == "complete" && frame["input_id"] != "earlier")
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains(SENTINEL));
    }
}

#[test]
fn real_process_cancel_is_nonzero_and_never_emits_a_success_completion() {
    let output = execute(&[start(), json!({"type":"cancel"}), json!({"type":"finish"})]);
    assert!(!output.status.success());
    let frames = decode(&output.stdout);
    let error = frames.last().unwrap();
    assert_eq!(error["type"], "error");
    assert_eq!(error["code"], "CANCELLED");
    assert_eq!(error["recoverable"], false);
    assert!(error.get("stats").is_none());
    assert!(!frames.iter().any(|frame| frame["type"] == "complete"));
}

fn sample(path: &Path, padding: usize) -> Vec<u8> {
    let mut output = Vec::new();
    run_protocol(
        Cursor::new(encode(&[
            start(),
            input(path, "row-00000000", padding),
            json!({"type":"finish"}),
        ])),
        &mut output,
    )
    .unwrap();
    output
}

#[test]
fn real_process_output_exhaustion_after_artifact_cannot_be_success_even_without_error_budget() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("staged");
    std::fs::write(&path, kdbx(0x0004_0001)).unwrap();
    let fixed_locator_bytes = "/evidence//vault.kdbx".len();
    let max_padding = 4096 - fixed_locator_bytes;
    let small = sample(&path, 0);
    let large = sample(&path, max_padding);
    let small_lengths = small
        .split_inclusive(|byte| *byte == b'\n')
        .map(<[u8]>::len)
        .collect::<Vec<_>>();
    let large_lengths = large
        .split_inclusive(|byte| *byte == b'\n')
        .map(<[u8]>::len)
        .collect::<Vec<_>>();
    assert_eq!(small_lengths.len(), 3);
    assert_eq!(large_lengths.len(), 3);
    let ready = small_lengths[0];
    let artifact = small_lengths[1];
    let row_min = small_lengths[1] + small_lengths[2];
    let row_max = large_lengths[1] + large_lengths[2];
    // Each ASCII locator padding byte occurs twice (attributes/provenance).
    assert_eq!(row_max, row_min + 2 * max_padding);
    let available = MAX_OUTPUT_BYTES as usize - ready - artifact;
    let full_rows = (available - 2 * row_min) / row_max;
    let adjustable = available - full_rows * row_max - 2 * row_min;
    let total_padding = adjustable / 2;
    let first_padding = total_padding.min(max_padding);
    let second_padding = total_padding - first_padding;
    assert!(second_padding <= max_padding);
    let earlier_count = full_rows + 2;
    assert!(earlier_count < 10_000);
    let mut frames = vec![start()];
    for index in 0..full_rows {
        frames.push(input(&path, &format!("row-{index:08}"), max_padding));
    }
    frames.push(input(&path, &format!("row-{full_rows:08}"), first_padding));
    frames.push(input(
        &path,
        &format!("row-{:08}", full_rows + 1),
        second_padding,
    ));
    let failed_id = "row-99999999"; // same identifier length as the sample
    frames.push(input(&path, failed_id, 0));
    frames.push(json!({"type":"finish"}));
    let mut input_ids = HashSet::new();
    for frame in frames.iter().filter(|frame| frame["type"] == "input") {
        assert!(
            input_ids.insert(frame["input_id"].as_str().unwrap().to_owned()),
            "budget regression must not fail early on a duplicate ID"
        );
    }
    assert_eq!(input_ids.len(), earlier_count + 1);

    let output = execute(&frames);
    assert!(!output.status.success());
    // The final tentative artifact fits, but leaves at most one byte: neither
    // its complete nor a fatal error JSON frame can fit. Exit must stay nonzero.
    assert_eq!(
        output.stdout.len(),
        MAX_OUTPUT_BYTES as usize - adjustable % 2
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("output byte limit reached"));
    let frames = decode(&output.stdout);
    let completes = frames
        .iter()
        .filter(|frame| frame["type"] == "complete")
        .collect::<Vec<_>>();
    assert_eq!(completes.len(), earlier_count);
    assert!(!completes.iter().any(|frame| frame["input_id"] == failed_id));
    let last = frames.last().unwrap();
    assert_eq!(last["type"], "artifact");
    assert_eq!(last["input_id"], failed_id);
    assert_eq!(
        frames
            .iter()
            .filter(|frame| frame["type"] == "artifact")
            .count(),
        earlier_count + 1
    );
    assert!(!frames.iter().any(|frame| frame["type"] == "error"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains(SENTINEL));
}
