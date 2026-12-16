#![cfg(target_os = "linux")]
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    process::{Command, ExitStatus, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

struct Run {
    status: ExitStatus,
    frames: Vec<Value>,
    lengths: Vec<usize>,
    stderr: String,
}
fn run(bytes: Vec<u8>, allow_broken_pipe: bool) -> Run {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-android-analyzer"))
        .env("RUST_BACKTRACE", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let writer = thread::spawn(move || {
        let result = stdin.write_all(&bytes);
        drop(stdin);
        result
    });
    let (tx, rx) = mpsc::sync_channel(1);
    let collector = thread::spawn(move || {
        let mut out = Vec::new();
        let read = stdout.take(2 * 1024 * 1024 + 1).read_to_end(&mut out);
        if read.is_err() || out.len() > 2 * 1024 * 1024 {
            let _ = child.kill();
        }
        let status = child.wait();
        let mut diagnostic = Vec::new();
        let diagnostic_read = stderr.take(4097).read_to_end(&mut diagnostic);
        let _ = tx.send((read, status, out, diagnostic_read, diagnostic));
    });
    let result = rx.recv_timeout(Duration::from_secs(15));
    if result.is_err() {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
        let _ = writer.join();
        let _ = collector.join();
        panic!("bounded protocol test exceeded deadline");
    }
    let (read, status, out, diagnostic_read, diagnostic) = result.unwrap();
    let written = writer.join().unwrap();
    collector.join().unwrap();
    if !allow_broken_pipe {
        written.unwrap();
    }
    read.unwrap();
    diagnostic_read.unwrap();
    assert!(out.len() <= 2 * 1024 * 1024 && diagnostic.len() <= 4096);
    let text = String::from_utf8(out).unwrap();
    let lengths = text.lines().map(|s| s.len() + 1).collect();
    let frames = text
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    Run {
        status: status.unwrap(),
        frames,
        lengths,
        stderr: String::from_utf8(diagnostic).unwrap(),
    }
}
/// Mirrors the relevant host behavior WITHOUT consulting stats.partial: fatal
/// error frames or nonzero child exit must reject already streamed subsets.
fn host_would_accept(result: &Run, input_ids: &[&str]) -> bool {
    result.status.success()
        && !result
            .frames
            .iter()
            .any(|v| v["type"] == "error" && v["recoverable"] != true)
        && input_ids.iter().all(|id| {
            result
                .frames
                .iter()
                .any(|v| v["type"] == "complete" && v["input_id"] == *id)
        })
}
fn assert_fatal(result: &Run, id: &str, code: &str, artifacts: usize) {
    assert!(!result.status.success());
    assert!(!host_would_accept(result, &[id]));
    assert_eq!(
        result
            .frames
            .iter()
            .filter(|v| v["type"] == "artifact")
            .count(),
        artifacts
    );
    assert!(
        !result
            .frames
            .iter()
            .any(|v| v["type"] == "complete" && v["input_id"] == id)
    );
    assert!(
        result
            .frames
            .iter()
            .any(|v| v["type"] == "error" && v["code"] == code && v["recoverable"] == false)
    );
}
fn encode(commands: Vec<Value>) -> Vec<u8> {
    let mut out = vec![];
    for c in commands {
        out.extend_from_slice(c.to_string().as_bytes());
        out.push(b'\n');
    }
    out
}
fn name(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&[255, 255]);
    out.extend_from_slice(&(s.len() as u16).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}
fn tag(out: &mut Vec<u8>, s: &str, end: bool) {
    out.push(if end { 0x33 } else { 0x32 });
    name(out, s);
}
fn string(out: &mut Vec<u8>, key: &str, value: &str) {
    out.push(0x2f);
    name(out, key);
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value.as_bytes());
}
fn policy(two: bool) -> Vec<u8> {
    let mut b = b"ABX\0\x10".to_vec();
    for t in ["notification-policy", "zen", "allow"] {
        tag(&mut b, t, false);
    }
    b.push(0xcf);
    name(&mut b, "calls");
    tag(&mut b, "allow", true);
    if two {
        tag(&mut b, "disallow", false);
        b.push(0x6f);
        name(&mut b, "visualEffects");
        b.extend_from_slice(&1i32.to_be_bytes());
        tag(&mut b, "disallow", true);
    }
    tag(&mut b, "zen", true);
    tag(&mut b, "notification-policy", true);
    b.push(0x11);
    b
}
fn packages() -> Vec<u8> {
    let mut b = b"ABX\0\x10".to_vec();
    tag(&mut b, "packages", false);
    for p in ["com.example.first", "com.example.second"] {
        tag(&mut b, "package", false);
        string(&mut b, "name", p);
        tag(&mut b, "package", true);
    }
    tag(&mut b, "packages", true);
    b.push(0x11);
    b
}
fn source(b: &[u8], file: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join(file);
    std::fs::write(&p, b).unwrap();
    (d, p)
}
fn start(config: Value) -> Value {
    json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bounded","config":config})
}
fn input(path: &std::path::Path, id: &str) -> Value {
    json!({"type":"input","input_id":id,"staged_path":path,"metadata":{"source_path":format!("data/system/{}",path.file_name().unwrap().to_str().unwrap())}})
}
fn one(path: &std::path::Path, config: Value) -> Run {
    run(
        encode(vec![
            start(config),
            input(path, "case"),
            json!({"type":"finish"}),
        ]),
        true,
    )
}
fn eager(path: &std::path::Path) -> Vec<Value> {
    let mut out = vec![start(json!({"maxInputBytes":8388608}))];
    for n in 0..96 {
        out.push(input(path, &format!("input-{n}")));
    }
    out
}

#[test]
fn corrupt_selected_sqlite_remains_host_fatal_after_protocol_extraction() {
    let (_d, p) = source(b"synthetic invalid sqlite bytes", "accounts.db");
    let result = one(&p, json!({}));
    assert_fatal(&result, "case", "CORRUPT_DATABASE", 0);
}
#[test]
fn extracted_core_protocol_preserves_exact_ready_frame_without_dispatch_identity() {
    let result = run(
        encode(vec![start(json!({})), json!({"type":"finish"})]),
        false,
    );
    assert!(result.status.success());
    assert_eq!(
        result.frames,
        vec![json!({"type":"ready","plugin_version":"0.1.0"})]
    );
    assert!(result.stderr.is_empty());
}
#[test]
fn eager_96_inputs_and_finish_complete_with_bounded_backpressure() {
    let (_d, p) = source(&policy(false), "notification_policy.xml");
    let mut c = eager(&p);
    c.push(json!({"type":"finish"}));
    let result = run(encode(c), false);
    assert!(result.status.success());
    assert!(!result.frames.iter().any(|v| v["type"] == "error"));
    assert_eq!(
        result
            .frames
            .iter()
            .filter(|v| v["type"] == "artifact")
            .count(),
        96
    );
    let complete: Vec<_> = result
        .frames
        .iter()
        .filter(|v| v["type"] == "complete")
        .collect();
    assert_eq!(complete.len(), 96);
    for (n, c) in complete.iter().enumerate() {
        assert_eq!(c["input_id"], format!("input-{n}"));
        assert_eq!(c["stats"]["artifacts"], 1);
    }
}
#[test]
fn queued_cancel_is_fatal_and_never_fakes_pending_completions() {
    let (_d, p) = source(&policy(false), "notification_policy.xml");
    let mut c = eager(&p);
    c.push(json!({"type":"cancel"}));
    c.push(input(&p, "after-cancel"));
    c.push(json!({"type":"finish"}));
    let result = run(encode(c), true);
    assert!(!result.status.success());
    assert!(!host_would_accept(&result, &["after-cancel"]));
    assert!(
        !result
            .frames
            .iter()
            .any(|v| v["input_id"] == "after-cancel")
    );
    assert!(
        result
            .frames
            .iter()
            .any(|v| v["code"] == "CANCELLED" && v["recoverable"] == false)
    );
}
#[test]
fn oversized_and_invalid_frames_fail_nonzero_with_fixed_bounded_diagnostics() {
    let mut bytes = b"{\"type\":\"PRIVATE_PROTOCOL_SENTINEL\",\"x\":\"".to_vec();
    bytes.extend(vec![b'x'; 70000]);
    let result = run(bytes, true);
    assert_fatal(&result, "none", "PROTOCOL_ERROR", 0);
    assert!(
        !serde_json::to_string(&result.frames)
            .unwrap()
            .contains("PRIVATE_PROTOCOL_SENTINEL")
    );
    assert!(!result.stderr.contains("PRIVATE_PROTOCOL_SENTINEL"));
    let result = run(
        b"{\"type\":\"PRIVATE_PROTOCOL_SENTINEL\"}\n{\"type\":\"finish\"}\n".to_vec(),
        true,
    );
    assert_fatal(&result, "none", "PROTOCOL_ERROR", 0);
    assert!(!result.stderr.contains("PRIVATE_PROTOCOL_SENTINEL"));
}
#[test]
fn host_rejects_policy_resource_precheck_without_empty_success() {
    let (_d, p) = source(&policy(true), "notification_policy.xml");
    let result = one(&p, json!({"maxArtifacts":1}));
    assert_fatal(&result, "case", "ARTIFACT_LIMIT", 0);
}
#[test]
fn host_rejects_package_partial_emit_limit_without_success_complete() {
    let (_d, p) = source(&packages(), "packages.xml");
    let result = one(&p, json!({"maxArtifacts":1}));
    assert_fatal(&result, "case", "ARTIFACT_LIMIT", 1);
}
#[test]
fn malformed_abx_depth_and_data_are_host_fatal_not_recoverable_warnings() {
    let mut depth = b"ABX\0\x10".to_vec();
    tag(&mut depth, "notification-policy", false);
    for _ in 0..32 {
        tag(&mut depth, "x", false);
    }
    for bytes in [depth, b"ABX\0\x10\x32\0\x7f".to_vec()] {
        let (_d, p) = source(&bytes, "notification_policy.xml");
        let result = one(&p, json!({}));
        assert_fatal(&result, "case", "MALFORMED_ABX", 0);
    }
}
#[test]
fn output_limit_after_emission_is_nonzero_even_if_fatal_error_frame_cannot_fit() {
    let (_d, p) = source(&packages(), "packages.xml");
    let baseline = one(&p, json!({}));
    assert!(host_would_accept(&baseline, &["case"]));
    let indices: Vec<_> = baseline
        .frames
        .iter()
        .enumerate()
        .filter(|(_, v)| v["type"] == "artifact")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(indices.len(), 2);
    let prefix: usize = baseline.lengths[..=indices[0]].iter().sum();
    let tiny = one(&p, json!({"maxOutputBytes":prefix+8}));
    assert!(!tiny.status.success());
    assert!(!host_would_accept(&tiny, &["case"]));
    assert_eq!(
        tiny.frames
            .iter()
            .filter(|v| v["type"] == "artifact")
            .count(),
        1
    );
    assert!(!tiny.frames.iter().any(|v| v["type"] == "complete"));
    assert!(!tiny.frames.iter().any(|v| v["type"] == "error"));
    assert!(tiny.stderr.contains("OUTPUT_LIMIT"));
    let slack = baseline.lengths[indices[1]] - 1;
    let result = one(&p, json!({"maxOutputBytes":prefix+slack}));
    assert_fatal(&result, "case", "OUTPUT_LIMIT", 1);
    // Even when all artifacts fit, a completion that cannot fit is a fatal
    // run, not an implicit completion inferred from a plausible artifact set.
    let all_artifacts: usize = baseline.lengths[..=indices[1]].iter().sum();
    let complete = baseline
        .frames
        .iter()
        .position(|v| v["type"] == "complete")
        .unwrap();
    let result = one(
        &p,
        json!({"maxOutputBytes":all_artifacts+baseline.lengths[complete]-1}),
    );
    assert_fatal(&result, "case", "OUTPUT_LIMIT", 2);
}
#[test]
fn malformed_or_unsupported_directory_child_cannot_be_warning_success() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("packages.list"),
        b"com.example 10123 0 /data/user/0/com.example default\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("packages.xml"), b"ABX\0\x10\x32\0\x7f").unwrap();
    let result = one(dir.path(), json!({}));
    assert_fatal(&result, "case", "MALFORMED_ABX", 1);
    assert!(
        !result
            .frames
            .iter()
            .any(|v| v["code"] == "CHILD_INPUT_FAILED")
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("notification_policy.xml"),
        b"<notification-policy/>",
    )
    .unwrap();
    let result = one(dir.path(), json!({}));
    assert_fatal(&result, "case", "UNSUPPORTED_INPUT", 0);
}
#[test]
fn host_model_really_ignores_partial_stats_and_explicit_warnings_remain_nonfatal() {
    let (_d, p) = source(
        b"ABX\0\x10\x32\xff\xff\0\x08packages\x33\0\0\x11",
        "packages.xml",
    );
    let result = one(&p, json!({}));
    assert!(result.status.success());
    assert!(
        result
            .frames
            .iter()
            .any(|v| v["type"] == "warning" && v["code"] == "PARTIAL_SCHEMA")
    );
    assert!(host_would_accept(&result, &["case"]));
    let mut synthetic = Run {
        status: result.status,
        frames: vec![json!({"type":"complete","input_id":"case","stats":{"partial":true}})],
        lengths: vec![],
        stderr: String::new(),
    };
    assert!(host_would_accept(&synthetic, &["case"]));
    synthetic
        .frames
        .push(json!({"type":"error","recoverable":false}));
    assert!(!host_would_accept(&synthetic, &["case"]));
}
