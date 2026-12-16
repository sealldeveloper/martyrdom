use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

#[test]
fn protocol_emits_metadata_only_artifacts_without_derived_files() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-windows-thumbcache");
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/synthetic-v21.db");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for frame in [
            json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
            json!({
                "type":"input","input_id":"one","object_id":"object-1",
                "staged_path":fixture,
                "metadata":{"source_path":"/Users/Examiner/AppData/Local/Microsoft/Windows/Explorer/thumbcache_256.db"}
            }),
            json!({"type":"finish"}),
        ] {
            writeln!(stdin, "{}", serde_json::to_string(&frame).unwrap()).unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let frames: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["derived_file"], false);
    assert!(!frames.iter().any(|frame| frame["type"] == "derived_file"));
    let artifacts = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 3);
    assert_eq!(
        artifacts[0]["artifact"]["type"],
        "media.thumbnail_cache_entry"
    );
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["semantic_type"],
        "os.thumbnail_cache"
    );
    let complete = frames
        .iter()
        .find(|frame| frame["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["artifacts"], 3);
    assert_eq!(complete["stats"]["valid_rasters"], 2);
}

#[test]
fn rejects_invalid_config_and_malformed_input_without_crashing() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-windows-thumbcache");
    let directory = tempfile::tempdir().unwrap();
    let malformed = directory.path().join("thumbcache_96.db");
    std::fs::write(&malformed, b"CMMM\x15\0\0\0").unwrap();
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for frame in [
            json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad","config":{"maxEntries":0}}),
            json!({"type":"input","input_id":"before-start","staged_path":malformed}),
            json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"good","config":{}}),
            json!({"type":"input","input_id":"malformed","staged_path":malformed}),
            json!({"type":"finish"}),
        ] {
            writeln!(stdin, "{}", serde_json::to_string(&frame).unwrap()).unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let frames: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(frames.iter().any(|frame| frame["code"] == "INVALID_CONFIG"));
    assert!(
        frames
            .iter()
            .any(|frame| frame["input_id"] == "before-start" && frame["code"] == "PROTOCOL_ERROR")
    );
    assert!(
        frames.iter().any(
            |frame| frame["input_id"] == "malformed" && frame["code"] == "MALFORMED_THUMBCACHE"
        )
    );
}

#[test]
fn manifest_has_stable_taxonomy_and_path_aware_selector() {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.windows.thumbcache");
    assert_eq!(
        manifest["executable"],
        json!(["martyrdom-windows-thumbcache"])
    );
    assert!(
        manifest["outputs"]
            .as_array()
            .unwrap()
            .contains(&json!("media.thumbnail_cache_entry"))
    );
    assert!(
        manifest["outputs"]
            .as_array()
            .unwrap()
            .contains(&json!("os.thumbnail_cache"))
    );
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|selector| {
                selector["basenamePrefix"] == "thumbcache_"
                    && selector["extension"] == "db"
                    && selector["pathContains"] == "/AppData/Local/Microsoft/Windows/Explorer/"
            })
    );
}
