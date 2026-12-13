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
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-plaso"))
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
fn deterministic_backend_normalizes_and_filters_events() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"plaso-test",
            "config":{
                "backend":"fake",
                "allowTestBackend":true,
                "tempDirectory":std::env::temp_dir()
            }
        }),
        json!({
            "type":"input",
            "input_id":"disk-1",
            "object_id":99,
            "staged_path":fixture("fake-events.jsonl"),
            "companions":[],
            "metadata":{"source_path":"/evidence/case-disk.E01"}
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capability"]["backend"], "fake");
    assert_eq!(frames[0]["capability"]["available"], true);
    let artifacts = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 2);
    for frame in &artifacts {
        assert_eq!(frame["artifact"]["type"], "timeline.event");
        assert_eq!(frame["artifact"]["category"], "data");
        assert_eq!(frame["artifact"]["sensitivity"], "private");
        assert_eq!(
            frame["artifact"]["provenance"]["source_path"],
            "/evidence/case-disk.E01"
        );
        assert_eq!(frame["artifact"]["attributes"]["test_only"], true);
    }
    assert_eq!(
        artifacts[0]["artifact"]["timestamp"],
        "2023-11-14T22:13:20.123456Z"
    );
    assert_eq!(
        artifacts[1]["artifact"]["timestamp"],
        "2024-01-01T17:04:05.000000Z"
    );
    assert!(
        frames
            .iter()
            .any(|frame| { frame["type"] == "warning" && frame["code"] == "INVALID_PLASO_EVENT" })
    );
    let complete = frames
        .iter()
        .find(|frame| frame["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["artifacts"], 2);
    assert_eq!(complete["stats"]["skipped"], 2);
    assert_eq!(complete["stats"]["backend"], "fake");
}

#[cfg(unix)]
#[test]
fn external_backend_probes_invokes_and_exports_without_a_shell() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("image.E01");
    std::fs::write(&image, b"staged image fixture").unwrap();
    let log2timeline = directory.path().join("fake-log2timeline");
    let psort = directory.path().join("fake-psort");
    std::fs::write(
        &log2timeline,
        r##"#!/bin/sh
if [ "$1" = "--version" ]; then echo "plaso test-2026"; exit 0; fi
if [ "$1" = "--help" ]; then echo "--vss-stores --partitions --hashers --parsers --workers --timezone --file-filter --storage-file"; exit 0; fi
case " $* " in *" --vss-stores all "*) ;; *) echo "missing vss" >&2; exit 20;; esac
case " $* " in *" --partitions all "*) ;; *) echo "missing partitions" >&2; exit 21;; esac
case " $* " in *" --parsers "*"!chrome_cache"*) ;; *) echo "missing parser exclusion" >&2; exit 22;; esac
storage=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--storage-file" ]; then shift; storage="$1"; fi
  shift
done
[ -n "$storage" ] || exit 23
printf 'fake storage' > "$storage"
"##,
    )
    .unwrap();
    std::fs::write(
        &psort,
        r##"#!/bin/sh
if [ "$1" = "--help" ]; then echo "-o json_line -w --output-time-zone"; exit 0; fi
output=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-w" ]; then shift; output="$1"; fi
  shift
done
[ -n "$output" ] || exit 30
printf '%s\n' '{"timestamp":1700000000123456,"source_short":"EVT","data_type":"windows:evtx:record","message":"external fake event","pathspec":{"location":"/Windows/test.evtx"}}' > "$output"
"##,
    )
    .unwrap();
    for script in [&log2timeline, &psort] {
        let mut permissions = std::fs::metadata(script).unwrap().permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(script, permissions).unwrap();
    }

    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"plaso-external-test",
            "config":{
                "backend":"external",
                "log2timelinePath":log2timeline,
                "psortPath":psort,
                "tempDirectory":directory.path(),
                "timeoutSeconds":10,
                "maxDiskBytes":1048576,
                "maxExportBytes":524288
            }
        }),
        json!({
            "type":"input",
            "input_id":"external-disk",
            "staged_path":image,
            "metadata":{"source_path":"/evidence/image.E01"}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capability"]["backend"], "external");
    assert_eq!(frames[0]["capability"]["plaso_version"], "plaso test-2026");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["attributes"]["backend"], "external");
    assert_eq!(
        artifact["artifact"]["attributes"]["message"],
        "external fake event"
    );
    assert_eq!(
        artifact["artifact"]["provenance"]["event_source_path"],
        "/Windows/test.evtx"
    );
}

#[test]
fn absent_explicit_dependency_fails_closed() {
    let missing = std::env::temp_dir().join("postmortem-definitely-missing-log2timeline");
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"plaso-missing",
            "config":{
                "backend":"external",
                "log2timelinePath":missing,
                "psortPath":missing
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
fn cancellation_is_observed_before_test_collection() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"plaso-cancel",
            "config":{
                "backend":"fake",
                "allowTestBackend":true,
                "tempDirectory":std::env::temp_dir()
            }
        }),
        json!({"type":"cancel"}),
        json!({
            "type":"input",
            "input_id":"cancelled",
            "staged_path":fixture("fake-events.jsonl"),
            "metadata":{}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error" && frame["input_id"] == "cancelled" && frame["code"] == "CANCELLED"
    }));
}

#[test]
fn manifest_is_disk_image_only_and_does_not_claim_bundled_plaso() {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "postmortem.plugin/v1");
    assert_eq!(manifest["mode"], "data-source");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], json!(["timeline.event"]));
    assert_eq!(manifest["executable"], json!(["postmortem-plaso"]));
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|selector| selector["caseSensitive"] == false)
    );
}
