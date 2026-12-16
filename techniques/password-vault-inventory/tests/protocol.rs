#![cfg(unix)]
mod support;

use martyrdom_password_vault_inventory::{
    MAX_FRAME_BYTES, PluginError,
    protocol::{run_protocol, run_protocol_with_limit},
};
use serde_json::{Value, json};
use std::io::Cursor;
use support::{SENTINEL, kdbx};

fn attempt(frames: Vec<Value>) -> (Result<(), PluginError>, Vec<Value>) {
    let stream = frames
        .into_iter()
        .map(|frame| format!("{frame}\n"))
        .collect::<String>();
    let mut output = Vec::new();
    let result = run_protocol(Cursor::new(stream.into_bytes()), &mut output);
    let frames = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (result, frames)
}

fn run(frames: Vec<Value>) -> Vec<Value> {
    let (result, output) = attempt(frames);
    result.unwrap();
    output
}

fn start() -> Value {
    json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"synthetic","config":{"maxInputBytes":17179869184_u64}})
}

fn assert_fatal_without_complete(frames: &[Value], code: &str) {
    let last = frames.last().unwrap();
    assert_eq!(last["type"], "error");
    assert_eq!(last["code"], code);
    assert_eq!(last["recoverable"], false);
    assert!(last.get("stats").is_none());
    assert!(!frames.iter().any(|frame| frame["type"] == "complete"));
}

#[test]
fn shared_wrapper_emits_ready_artifact_and_per_successful_input_complete() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("renamed.txt");
    let bytes = kdbx(0x0004_0001);
    std::fs::write(&path, &bytes).unwrap();
    let frames = run(vec![
        start(),
        json!({
            "type":"input","input_id":"fixture","staged_path":path,
            "metadata":{"source_path":"/evidence/renamed.txt","size":9000000000_u64,"password":"PRIVATE_METADATA_SENTINEL"}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[1]["type"], "artifact");
    assert_eq!(frames[1]["input_id"], "fixture");
    assert_eq!(
        frames[1]["artifact"]["attributes"]["header_state"],
        "FRAMING_VALID"
    );
    assert_eq!(
        frames[1]["artifact"]["attributes"]["logical_size"],
        9000000000_u64
    );
    assert_eq!(
        frames[1]["artifact"]["attributes"]["entry_count_known"],
        false
    );
    assert!(
        frames[1]["artifact"]["attributes"]
            .get("entry_count")
            .is_none()
    );
    assert_eq!(frames[2]["type"], "complete");
    assert_eq!(frames[2]["stats"]["bytes_read"], bytes.len() as u64);
    let text = serde_json::to_string(&frames).unwrap();
    assert!(!text.contains(SENTINEL));
    assert!(!text.contains("PRIVATE_METADATA_SENTINEL"));
}

#[test]
fn prefix_marker_failure_preserves_only_already_completed_earlier_inputs() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("prefix");
    let mut bytes = kdbx(0x0004_0001);
    bytes.resize(65536, 0);
    std::fs::write(&path, bytes).unwrap();
    let (result, frames) = attempt(vec![
        start(),
        json!({
            "type":"input","input_id":"marked","staged_path":path,
            "metadata":{"source_path":"/evidence/vault.kdbx","size":9_000_000_000_u64,
                "materialization":{"kind":"prefix","offset":0,"length":65536,"logical_size":9_000_000_000_u64}}
        }),
        json!({
            "type":"input","input_id":"bad-marker","staged_path":path,
            "metadata":{"materialization":{"kind":"prefix","offset":1,"length":65536,"logical_size":9_000_000_000_u64}}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(matches!(result, Err(PluginError::Protocol)));
    assert_eq!(frames.len(), 4);
    assert_eq!(
        frames[1]["artifact"]["attributes"]["logical_size"],
        9_000_000_000_u64
    );
    assert_eq!(frames[1]["artifact"]["attributes"]["staged_size"], 65536);
    assert_eq!(
        frames[1]["artifact"]["attributes"]["header_state"],
        "FRAMING_VALID"
    );
    assert_eq!(frames[2]["type"], "complete");
    assert_eq!(frames[2]["input_id"], "marked");
    assert_eq!(frames[3]["type"], "error");
    assert_eq!(frames[3]["input_id"], "bad-marker");
    assert_eq!(frames[3]["recoverable"], false);
    assert!(frames[3].get("stats").is_none());
    assert!(
        !frames
            .iter()
            .any(|frame| frame["type"] == "complete" && frame["input_id"] == "bad-marker")
    );
}

#[test]
fn zero_input_start_finish_has_no_fabricated_artifacts_or_completions() {
    let frames = run(vec![start(), json!({"type":"finish"})]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "ready");
}

#[test]
fn cancellation_is_fatal_without_synthetic_success_or_zero_failure_stats() {
    let (result, frames) = attempt(vec![
        json!({"type":"cancel"}),
        start(),
        json!({
            "type":"input","input_id":"cancelled","staged_path":"/synthetic-does-not-exist/vault.kdbx"
        }),
        json!({"type":"finish"}),
    ]);
    assert!(matches!(result, Err(PluginError::Cancelled)));
    assert_fatal_without_complete(&frames, "CANCELLED");
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
}

#[test]
fn invalid_frames_and_parse_errors_are_fatal_and_never_echo_untrusted_data() {
    let (result, frames) = attempt(vec![
        json!({"type":"SECRET_UNKNOWN_COMMAND_SENTINEL","blob":"PRIVATE_BLOB_SENTINEL"}),
        start(),
        json!({"type":"finish"}),
    ]);
    assert!(matches!(result, Err(PluginError::Protocol)));
    assert_fatal_without_complete(&frames, "PROTOCOL_ERROR");
    let text = serde_json::to_string(&frames).unwrap();
    for secret in ["SECRET_UNKNOWN_COMMAND_SENTINEL", "PRIVATE_BLOB_SENTINEL"] {
        assert!(!text.contains(secret));
    }

    let (result, frames) = attempt(vec![
        start(),
        json!({
            "type":"input","input_id":"missing","staged_path":"/PRIVATE_PATH_SENTINEL/missing.kdbx"
        }),
        json!({"type":"finish"}),
    ]);
    assert!(matches!(result, Err(PluginError::Io(_))));
    assert_fatal_without_complete(&frames, "IO_ERROR");
    assert!(
        !serde_json::to_string(&frames)
            .unwrap()
            .contains("PRIVATE_PATH_SENTINEL")
    );
}

#[test]
fn command_ordering_unknown_config_and_duplicate_start_fail_closed() {
    let cases = [
        vec![
            json!({"type":"input","input_id":"early","staged_path":"unused"}),
            start(),
        ],
        vec![start(), start()],
        vec![
            json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"extractPasswords":true}}),
        ],
    ];
    for frames in cases {
        let (result, frames) = attempt(frames);
        assert!(result.is_err());
        assert_eq!(frames.last().unwrap()["recoverable"], false);
        assert!(
            !frames
                .iter()
                .any(|frame| matches!(frame["type"].as_str(), Some("artifact" | "complete")))
        );
    }
}

#[test]
fn input_frames_and_total_output_have_real_fatal_limits() {
    let mut output = Vec::new();
    let result = run_protocol_with_limit(
        Cursor::new(format!("{}\n", start()).into_bytes()),
        &mut output,
        1,
    );
    assert!(matches!(result, Err(PluginError::OutputLimit)));
    assert!(output.is_empty()); // even the fatal diagnostic cannot fit

    let oversized = vec![b'x'; MAX_FRAME_BYTES + 1];
    let mut output = Vec::new();
    let result = run_protocol(Cursor::new(oversized), &mut output);
    assert!(matches!(result, Err(PluginError::Protocol)));
    let frame: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(frame["code"], "PROTOCOL_ERROR");
    assert_eq!(frame["recoverable"], false);
    assert!(frame.get("stats").is_none());
    assert!(output.len() < 256);
}

#[test]
fn output_failure_uses_remaining_diagnostic_budget_but_never_completes_failed_input() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("vault.kdbx");
    std::fs::write(&path, kdbx(0x0004_0001)).unwrap();
    let frames = [
        start(),
        json!({"type":"input","input_id":"bounded","staged_path":path}),
        json!({"type":"finish"}),
    ];
    let stream = frames
        .into_iter()
        .map(|frame| format!("{frame}\n"))
        .collect::<String>();
    let mut output = Vec::new();
    let result = run_protocol_with_limit(Cursor::new(stream.into_bytes()), &mut output, 512);
    assert!(matches!(result, Err(PluginError::OutputLimit)));
    let frames = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0]["type"], "ready");
    assert_fatal_without_complete(&frames, "OUTPUT_LIMIT");
    assert_eq!(frames[1]["input_id"], "bounded");
}

#[test]
fn local_schemas_are_json_and_forbid_extra_public_fields() {
    let artifact: Value = serde_json::from_str(include_str!(
        "../schemas/security.password_store.schema.json"
    ))
    .unwrap();
    let config: Value =
        serde_json::from_str(include_str!("../schemas/config.schema.json")).unwrap();
    assert_eq!(artifact["additionalProperties"], false);
    assert_eq!(
        artifact["properties"]["attributes"]["additionalProperties"],
        false
    );
    assert_eq!(
        artifact["properties"]["provenance"]["additionalProperties"],
        false
    );
    assert_eq!(
        artifact["properties"]["attributes"]["properties"]["entry_count_known"]["const"],
        false
    );
    assert_eq!(config["additionalProperties"], false);
    assert_eq!(config["properties"]["maxInputBytes"]["minimum"], 1);
    assert_eq!(
        config["properties"]["maxInputBytes"]["maximum"],
        17179869184_u64
    );
}
