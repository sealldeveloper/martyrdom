//! Shared transport tests imported by both thin dispatch crates. All fixtures
//! are synthetic; no network, evidence acquisition or original-file reads.
#![cfg(target_os = "linux")]
use crate::{BINARY, MODE};
use martyrdom_android_analyzer::{
    AndroidDispatch, CollectingSink, InputMessage, ParseConfig, parse_input,
};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::{Arc, atomic::AtomicBool, mpsc},
    thread,
    time::Duration,
};
#[path = "dispatch_fixtures.rs"]
mod fixtures;
struct Run {
    status: ExitStatus,
    frames: Vec<Value>,
    lengths: Vec<usize>,
    stderr: String,
}
fn run(bytes: Vec<u8>) -> Run {
    let mut child = Command::new(BINARY)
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
        let written = stdin.write_all(&bytes);
        drop(stdin);
        written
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
        panic!("dispatch test deadline exceeded");
    }
    let (read, status, out, diagnostic_read, diagnostic) = result.unwrap();
    let _ = writer.join().unwrap();
    collector.join().unwrap();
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
fn encode(commands: Vec<Value>) -> Vec<u8> {
    let mut out = vec![];
    for c in commands {
        out.extend_from_slice(c.to_string().as_bytes());
        out.push(b'\n');
    }
    out
}
fn start(config: Value) -> Value {
    json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"01SYNTHETICAPISHAPEDRUN","config":config})
}
fn basename() -> &'static str {
    if MODE == AndroidDispatch::Packages {
        "packages.xml"
    } else {
        "notification_policy.xml"
    }
}
fn output_type() -> &'static str {
    if MODE == AndroidDispatch::Packages {
        "software.package"
    } else {
        "mobile.notification_policy"
    }
}
fn fixture() -> Vec<u8> {
    if MODE == AndroidDispatch::Packages {
        fixtures::packages()
    } else {
        fixtures::policy(true)
    }
}
fn source() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("01SYNTHETICUUID.bin");
    std::fs::write(&p, fixture()).unwrap();
    (d, p)
}
fn input(p: &Path, id: &str) -> Value {
    json!({"type":"input","input_id":id,"object_id":"01SYNTHETICFILEID","staged_path":p,"companions":[],"metadata":{"basename":basename(),"source_path":format!("synthetic/data/system/{}",basename())}})
}
fn one(p: &Path, config: Value) -> Run {
    run(encode(vec![
        start(config),
        input(p, "api-input"),
        json!({"type":"finish"}),
    ]))
}
/// Mirrors host promotion checks (ready version, declared outputs, fatality,
/// nonzero exit and per-input completion), deliberately ignores partial stats.
fn host_accepts(r: &Run, ids: &[&str]) -> bool {
    let ready = r.frames.first();
    r.status.success()
        && ready.is_some_and(|f| {
            f["type"] == "ready"
                && f["plugin_version"] == "0.1.0"
                && f["plugin_id"] == MODE.technique_id()
        })
        && !r
            .frames
            .iter()
            .any(|f| f["type"] == "error" && f["recoverable"] != true)
        && r.frames
            .iter()
            .filter(|f| f["type"] == "artifact")
            .all(|f| f["artifact"]["type"] == output_type())
        && ids.iter().all(|id| {
            r.frames
                .iter()
                .any(|f| f["type"] == "complete" && f["input_id"] == *id)
        })
}
fn fatal(r: &Run, id: &str, code: &str) {
    assert!(!r.status.success());
    assert!(!host_accepts(r, &[id]));
    assert!(
        !r.frames
            .iter()
            .any(|f| f["type"] == "complete" && f["input_id"] == id)
    );
    assert!(
        r.frames
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == code && f["recoverable"] == false)
    );
}

#[test]
fn api_shaped_uuid_inputs_complete_with_exact_dispatch_handshake_and_only_declared_outputs() {
    let (_d, p) = source();
    let result = one(&p, json!({"maxInputBytes":MODE.maximum_input_bytes()}));
    assert!(host_accepts(&result, &["api-input"]));
    assert_eq!(
        result
            .frames
            .iter()
            .filter(|f| f["type"] == "artifact")
            .count(),
        2
    );
    for f in result.frames.iter().filter(|f| f["type"] == "artifact") {
        assert_eq!(
            f["artifact"]["provenance"]["parser"],
            "org.martyrdom.android.core"
        );
        assert_eq!(
            f["artifact"]["attributes"]["source_object_id"],
            "01SYNTHETICFILEID"
        );
    }
}
#[test]
fn delegated_artifact_bytes_match_the_existing_core_library_exactly() {
    let (_d, p) = source();
    let frame = input(&p, "api-input");
    let parsed: InputMessage = serde_json::from_value(frame).unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &parsed,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let result = one(&p, json!({}));
    assert!(host_accepts(&result, &["api-input"]));
    let artifacts: Vec<_> = result
        .frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .map(|f| f["artifact"].clone())
        .collect();
    assert_eq!(
        serde_json::to_vec(&artifacts).unwrap(),
        serde_json::to_vec(&serde_json::to_value(&sink.artifacts).unwrap()).unwrap()
    );
}
#[test]
fn eager_96_small_inputs_and_finish_complete_under_bounded_backpressure() {
    let (_d, p) = source();
    let mut commands = vec![start(json!({"maxInputBytes":MODE.maximum_input_bytes()}))];
    let ids: Vec<_> = (0..96).map(|n| format!("api-input-{n}")).collect();
    for id in &ids {
        commands.push(input(&p, id));
    }
    commands.push(json!({"type":"finish"}));
    let result = run(encode(commands));
    assert!(host_accepts(
        &result,
        &ids.iter().map(String::as_str).collect::<Vec<_>>()
    ));
    assert_eq!(
        result
            .frames
            .iter()
            .filter(|f| f["type"] == "complete")
            .count(),
        96
    );
}
#[test]
fn cross_mode_sqlite_and_malformed_basenames_fail_before_backend_reads() {
    let (_d, p) = source();
    for name in [
        "accounts.db",
        "logs.db",
        "library.db",
        "browser.db",
        "/data/system/packages.xml",
        "packages.xml\0",
        "",
    ] {
        let mut command = input(&p, "wrong");
        command["metadata"]["basename"] = json!(name);
        let result = run(encode(vec![
            start(json!({})),
            command,
            json!({"type":"finish"}),
        ]));
        fatal(&result, "wrong", "UNSUPPORTED_INPUT");
        assert!(!result.frames.iter().any(|f| f["type"] == "artifact"));
    }
    let mut command = input(&p, "wrong");
    command["metadata"]["basename"] = json!(if MODE == AndroidDispatch::Packages {
        "notification_policy.xml"
    } else {
        "packages.xml"
    });
    fatal(
        &run(encode(vec![
            start(json!({})),
            command,
            json!({"type":"finish"}),
        ])),
        "wrong",
        "UNSUPPORTED_INPUT",
    );
}
#[test]
fn nonstring_metadata_basename_does_not_silently_fallback() {
    let (_d, p) = source();
    for name in [json!(null), json!(1), json!([])] {
        let mut command = input(&p, "wrong");
        command["metadata"]["basename"] = name;
        fatal(
            &run(encode(vec![
                start(json!({})),
                command,
                json!({"type":"finish"}),
            ])),
            "wrong",
            "UNSUPPORTED_INPUT",
        );
    }
}
#[test]
fn directory_and_companion_inputs_are_explicitly_fatal() {
    let (d, p) = source();
    fatal(&one(d.path(), json!({})), "api-input", "UNSUPPORTED_INPUT");
    let mut command = input(&p, "companion");
    command["companions"] = json!([d.path().join("absent-wal")]);
    fatal(
        &run(encode(vec![
            start(json!({})),
            command,
            json!({"type":"finish"}),
        ])),
        "companion",
        "UNSUPPORTED_INPUT",
    );
}
#[test]
fn symlink_inputs_fail_closed() {
    let (d, p) = source();
    let link = d.path().join("symlink");
    std::os::unix::fs::symlink(p, &link).unwrap();
    fatal(&one(&link, json!({})), "api-input", "UNSUPPORTED_INPUT");
}
#[test]
fn source_size_cap_is_not_raised_by_a_large_start_config() {
    let (_d, p) = source();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&p)
        .unwrap()
        .set_len(MODE.maximum_input_bytes() + 1)
        .unwrap();
    fatal(
        &one(&p, json!({"maxInputBytes":4294967296u64})),
        "api-input",
        "INPUT_TOO_LARGE",
    );
}
#[test]
fn lower_start_input_limit_has_exact_size_boundary() {
    let (_d, p) = source();
    let n = fixture().len();
    assert!(host_accepts(
        &one(&p, json!({"maxInputBytes":n})),
        &["api-input"]
    ));
    fatal(
        &one(&p, json!({"maxInputBytes":n-1})),
        "api-input",
        "INPUT_TOO_LARGE",
    );
}
#[test]
fn selected_malformed_abx_and_excess_depth_are_nonrecoverable_without_success_complete() {
    let (_d, p) = source();
    let mut depth = b"ABX\0\x10".to_vec();
    fixtures::tag(
        &mut depth,
        if MODE == AndroidDispatch::Packages {
            "packages"
        } else {
            "notification-policy"
        },
        false,
    );
    for _ in 0..65 {
        fixtures::tag(&mut depth, "nested", false);
    }
    for bytes in [b"ABX\0\x10\x32\0\x7f".to_vec(), depth] {
        std::fs::write(&p, bytes).unwrap();
        fatal(&one(&p, json!({})), "api-input", "MALFORMED_ABX");
    }
}
#[test]
fn artifact_resource_limit_rejects_subsets_even_if_the_host_ignores_partial_stats() {
    let (_d, p) = source();
    let result = one(&p, json!({"maxArtifacts":1}));
    fatal(&result, "api-input", "ARTIFACT_LIMIT");
    let count = result
        .frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .count();
    assert_eq!(
        count,
        if MODE == AndroidDispatch::Packages {
            1
        } else {
            0
        }
    );
}
#[test]
fn cancellation_is_sticky_and_never_invents_completion_for_pending_inputs() {
    let (_d, p) = source();
    let mut c = vec![start(json!({}))];
    for n in 0..96 {
        c.push(input(&p, &format!("queued-{n}")));
    }
    c.push(json!({"type":"cancel"}));
    c.push(input(&p, "after-cancel"));
    c.push(json!({"type":"finish"}));
    let result = run(encode(c));
    assert!(!result.status.success());
    assert!(
        !result
            .frames
            .iter()
            .any(|f| f["input_id"] == "after-cancel")
    );
    assert!(
        result
            .frames
            .iter()
            .any(|f| f["code"] == "CANCELLED" && f["recoverable"] == false)
    );
}
#[test]
fn output_exhaustion_stays_nonzero_even_if_no_fatal_frame_fits() {
    let (_d, p) = source();
    let baseline = one(&p, json!({}));
    assert!(host_accepts(&baseline, &["api-input"]));
    let first = baseline
        .frames
        .iter()
        .position(|f| f["type"] == "artifact")
        .unwrap();
    let prefix: usize = baseline.lengths[..=first].iter().sum();
    let result = one(&p, json!({"maxOutputBytes":prefix+1}));
    assert!(!result.status.success());
    assert!(!host_accepts(&result, &["api-input"]));
    assert_eq!(
        result
            .frames
            .iter()
            .filter(|f| f["type"] == "artifact")
            .count(),
        1
    );
    assert!(!result.frames.iter().any(|f| f["type"] == "complete"));
    assert!(result.stderr.contains("OUTPUT_LIMIT"));
}
#[test]
fn invalid_lifecycle_and_oversized_frames_have_fixed_fatal_diagnostics() {
    let (_d, p) = source();
    fatal(
        &run(encode(vec![input(&p, "before-start")])),
        "before-start",
        "PROTOCOL_ERROR",
    );
    let r = run(encode(vec![
        start(json!({})),
        start(json!({})),
        json!({"type":"finish"}),
    ]));
    assert!(!r.status.success());
    assert!(r.frames.iter().any(|f| f["code"] == "PROTOCOL_ERROR"));
    let mut bytes = b"{\"type\":\"PRIVATE_INVALID_FRAME_SENTINEL\",\"x\":\"".to_vec();
    bytes.extend(vec![b'x'; 70000]);
    let r = run(bytes);
    assert!(!r.status.success());
    assert!(
        !serde_json::to_string(&r.frames)
            .unwrap()
            .contains("PRIVATE_INVALID_FRAME_SENTINEL")
    );
    assert!(!r.stderr.contains("PRIVATE_INVALID_FRAME_SENTINEL"));
}
#[test]
fn synthetic_source_access_time_is_not_modified() {
    use std::os::unix::fs::MetadataExt;
    let (_d, p) = source();
    let f = std::fs::File::open(&p).unwrap();
    let t = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    f.set_times(std::fs::FileTimes::new().set_accessed(t))
        .unwrap();
    let before = f.metadata().unwrap();
    assert!(host_accepts(&one(&p, json!({})), &["api-input"]));
    let after = f.metadata().unwrap();
    assert_eq!(
        (before.atime(), before.atime_nsec()),
        (after.atime(), after.atime_nsec())
    );
}
// A small selector-contract model, not an API integration test. Mirrors the
// inspected host's basename/path/depth/size predicates for these exact manifests.
fn selector_matches(s: &Value, path: &str, relative: &str, size: u64) -> bool {
    let path = path.replace('\\', "/").to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or_default();
    let depth = relative
        .replace('\\', "/")
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .count();
    size <= s["maximumBytes"].as_u64().unwrap()
        && s["basename"].as_str().unwrap().eq_ignore_ascii_case(name)
        && (s["sourceRootOnly"] != true
            || depth <= s["sourceRootMaxDepth"].as_u64().unwrap() as usize)
        && s.get("pathContains")
            .and_then(Value::as_str)
            .is_none_or(|part| path.contains(&part.to_ascii_lowercase()))
        && s.get("pathContainsAny")
            .and_then(Value::as_array)
            .is_none_or(|parts| {
                parts
                    .iter()
                    .any(|part| path.contains(&part.as_str().unwrap().to_ascii_lowercase()))
            })
}
#[test]
fn selectors_accept_normalized_supported_paths_and_root_depth_but_not_near_names_or_oversize() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(root.join("technique.json")).unwrap()).unwrap();
    let selectors = manifest["selectors"].as_array().unwrap();
    let matches = |path: &str, relative: &str, size: u64| {
        selectors
            .iter()
            .any(|s| selector_matches(s, path, relative, size))
    };
    let name = basename();
    assert!(matches(
        &format!("C:\\data\\system\\{}", name.to_ascii_uppercase()),
        &format!("data/system/{name}"),
        MODE.maximum_input_bytes()
    ));
    let relative16 = format!("{}{name}", "nested/".repeat(15));
    let relative17 = format!("{}{name}", "nested/".repeat(16));
    assert!(matches(
        &format!("/synthetic/unconstrained/{name}"),
        &relative16,
        1
    ));
    assert!(!matches(
        &format!("/synthetic/unconstrained/{name}"),
        &relative17,
        1
    ));
    for bad in [
        format!("{name}.backup"),
        format!("prefix-{name}"),
        "accounts.db".to_owned(),
        "arbitrary.xml".to_owned(),
    ] {
        assert!(!matches(&format!("C:/data/system/{bad}"), &bad, 1));
    }
    assert!(!matches(
        &format!("C:/data/system/{name}"),
        name,
        MODE.maximum_input_bytes() + 1
    ));
}
#[test]
fn manifest_is_file_only_exact_id_type_and_bounded_selectors() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(root.join("technique.json")).unwrap()).unwrap();
    assert_eq!(manifest["id"], MODE.technique_id());
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["outputs"], json!([output_type()]));
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["limits"]["maxOutputMb"], 256);
    let selectors = manifest["selectors"].as_array().unwrap();
    assert_eq!(
        selectors.len(),
        if MODE == AndroidDispatch::Packages {
            4
        } else {
            2
        }
    );
    for s in selectors {
        assert_eq!(s["caseSensitive"], false);
        assert_eq!(s["maximumBytes"], MODE.maximum_input_bytes());
        assert!(s.get("basename").and_then(Value::as_str).is_some());
        assert!(s.get("extension").is_none());
        if s["sourceRootOnly"] == true {
            assert_eq!(s["sourceRootMaxDepth"], 16);
        } else {
            assert!(s.get("pathContains").is_some() || s.get("pathContainsAny").is_some());
        }
    }
    let reference: Value =
        serde_json::from_slice(&std::fs::read(root.join("schemas/output.v1.json")).unwrap())
            .unwrap();
    let reference = reference["$ref"].as_str().unwrap();
    assert!(root.join("schemas").join(reference).is_file());
}
