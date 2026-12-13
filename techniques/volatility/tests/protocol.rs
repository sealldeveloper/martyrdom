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
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-volatility"))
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

fn all_plugins() -> Value {
    json!([
        "windows.pstree.PsTree",
        "windows.netscan.NetScan",
        "windows.dlllist.DllList",
        "windows.handles.Handles",
        "windows.registry.printkey.PrintKey",
        "timeliner.Timeliner"
    ])
}

#[test]
fn deterministic_backend_normalizes_supported_memory_families() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"volatility-test",
            "config":{
                "backend":"fake",
                "allowTestBackend":true,
                "plugins":all_plugins(),
                "tempDirectory":std::env::temp_dir()
            }
        }),
        json!({
            "type":"input",
            "input_id":"memory-1",
            "object_id":99,
            "staged_path":fixture("fake-volatility.jsonl"),
            "companions":[],
            "metadata":{"source_path":"/evidence/capture.vmem"}
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capability"]["backend"], "fake");
    assert_eq!(frames[0]["capability"]["available"], true);
    assert_eq!(frames[0]["capability"]["offline_enforced"], true);
    let artifacts = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 9);
    for expected in [
        "memory.process",
        "memory.network",
        "memory.module",
        "memory.handle",
        "memory.registry",
        "timeline.event",
    ] {
        assert!(
            artifacts
                .iter()
                .any(|frame| frame["artifact"]["type"] == expected),
            "missing {expected}"
        );
    }
    for frame in &artifacts {
        assert_eq!(frame["artifact"]["category"], "data");
        assert_eq!(frame["artifact"]["sensitivity"], "private");
        assert_eq!(
            frame["artifact"]["provenance"]["source_path"],
            "/evidence/capture.vmem"
        );
        assert_eq!(frame["artifact"]["provenance"]["source_object_id"], 99);
        assert_eq!(frame["artifact"]["attributes"]["test_only"], true);
        assert_eq!(
            frame["artifact"]["provenance"]["volatility_row_sha256"]
                .as_str()
                .unwrap()
                .len(),
            64
        );
    }
    let child = artifacts
        .iter()
        .find(|frame| frame["artifact"]["attributes"]["pid"] == 100)
        .unwrap();
    assert_eq!(child["artifact"]["provenance"]["tree_depth"], 1);
    assert_eq!(child["artifact"]["provenance"]["tree_path"], "0");
    let complete = frames
        .iter()
        .find(|frame| frame["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["artifacts"], 9);
    assert_eq!(complete["stats"]["plugins_requested"], 6);
    assert_eq!(complete["stats"]["plugins_succeeded"], 6);
    assert_eq!(complete["stats"]["plugins_failed"], 0);
}

#[cfg(unix)]
#[test]
fn external_backend_probes_and_forces_offline_isolated_jsonl() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("capture.vmem");
    std::fs::write(&image, b"controlled memory image fixture").unwrap();
    let volatility = directory.path().join("fake-vol");
    std::fs::write(
        &volatility,
        r##"#!/bin/sh
if [ "$1" = "-h" ]; then
  echo "Volatility 3 Framework 2.29.0"
  echo "--offline --cache-path --renderer -r --file -f --output-dir -o --symbol-dirs -s --parallelism jsonl windows.pslist.PsList"
  exit 0
fi
case " $* " in *" --offline "*) ;; *) echo "missing offline" >&2; exit 20;; esac
case " $* " in *" -r jsonl "*) ;; *) echo "missing jsonl" >&2; exit 21;; esac
case " $* " in *" --cache-path "*) ;; *) echo "missing cache" >&2; exit 22;; esac
case " $* " in *" -f "*) ;; *) echo "missing input" >&2; exit 23;; esac
case " $* " in *" -o "*) ;; *) echo "missing output directory" >&2; exit 24;; esac
case " $* " in *" windows.pslist.PsList "*) ;; *) echo "wrong plugin" >&2; exit 25;; esac
printf '%s\n' '{"PID":321,"PPID":4,"ImageFileName":"external.exe","CreateTime":"2024-01-02T03:04:05+00:00","__children":[]}'
"##,
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&volatility).unwrap().permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(&volatility, permissions).unwrap();

    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"volatility-external",
            "config":{
                "backend":"external",
                "volatilityPath":volatility,
                "plugins":["windows.pslist.PsList"],
                "tempDirectory":directory.path(),
                "timeoutSeconds":10,
                "maxDiskBytes":1048576,
                "maxPluginOutputBytes":524288
            }
        }),
        json!({
            "type":"input",
            "input_id":"external-memory",
            "staged_path":image,
            "metadata":{"source_path":"/evidence/capture.vmem"}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capability"]["backend"], "external");
    assert_eq!(
        frames[0]["capability"]["volatility_version"],
        "Volatility 3 Framework 2.29.0"
    );
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["attributes"]["pid"], 321);
    assert_eq!(artifact["artifact"]["attributes"]["backend"], "external");
    assert_eq!(
        artifact["artifact"]["provenance"]["volatility_plugin"],
        "windows.pslist.PsList"
    );
}

#[test]
fn absent_explicit_dependency_fails_closed() {
    let missing = std::env::temp_dir().join("postmortem-definitely-missing-volatility");
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"volatility-missing",
            "config":{
                "backend":"external",
                "volatilityPath":missing,
                "plugins":["windows.pslist.PsList"]
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "DEPENDENCY_UNAVAILABLE");
    assert_eq!(frames[0]["recoverable"], false);
}

#[test]
fn cancellation_is_observed_before_test_analysis() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"volatility-cancel",
            "config":{
                "backend":"fake",
                "allowTestBackend":true,
                "plugins":["windows.pslist.PsList"],
                "tempDirectory":std::env::temp_dir()
            }
        }),
        json!({"type":"cancel"}),
        json!({
            "type":"input",
            "input_id":"cancelled",
            "staged_path":fixture("fake-volatility.jsonl"),
            "metadata":{}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error" && frame["input_id"] == "cancelled" && frame["code"] == "CANCELLED"
    }));
}

#[test]
fn manifest_is_memory_data_source_only_and_does_not_claim_bundled_volatility() {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "postmortem.plugin/v1");
    assert_eq!(manifest["id"], "org.postmortem.volatility");
    assert_eq!(manifest["mode"], "data-source");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["executable"], json!(["postmortem-volatility"]));
    assert_eq!(
        manifest["outputs"],
        json!([
            "memory.process",
            "memory.network",
            "memory.module",
            "memory.handle",
            "memory.registry",
            "timeline.event"
        ])
    );
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|selector| selector["caseSensitive"] == false)
    );
}
