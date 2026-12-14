use serde_json::{Value, json};
use std::{
    fs,
    io::{Seek, SeekFrom, Write},
    path::Path,
    process::{Command, Stdio},
};

fn run(path: &Path, metadata: Value, cancel: bool) -> Vec<Value> {
    let mut worker = Command::new(env!("CARGO_BIN_EXE_martyrdom-memory-map"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = worker.stdin.take().unwrap();
    writeln!(
        stdin,
        r#"{{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test"}}"#
    )
    .unwrap();
    if cancel {
        writeln!(stdin, r#"{{"type":"cancel"}}"#).unwrap();
    }
    writeln!(
        stdin,
        "{}",
        json!({"type":"input","input_id":"i","staged_path":path,"metadata":metadata})
    )
    .unwrap();
    writeln!(stdin, r#"{{"type":"finish"}}"#).unwrap();
    drop(stdin);
    let result = worker.wait_with_output().unwrap();
    assert!(result.status.success() && result.stderr.is_empty());
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(!stdout.contains("fixture_marker"));
    let frames: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capability"]["backend"], "memflow");
    assert_eq!(frames[2]["type"], "complete");
    frames
}

#[test]
fn metadata_only_including_partial_last_page() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("fixture_marker.RAW");
    let mut data = vec![0; 8193];
    data[4096..4110].copy_from_slice(b"fixture_marker");
    fs::write(&file, &data).unwrap();
    let frames = run(
        &file,
        json!({"source_kind":"memory-dump", "size":8193}),
        false,
    );
    assert_eq!(frames[1]["artifact"]["type"], "memory.map");
    assert_eq!(
        frames[1]["artifact"]["attributes"],
        json!({
            "backend":"memflow", "layout":"flat-file", "size_bytes":8193, "page_size":4096,
            "total_pages":3, "sampled_pages":3, "zero_pages":2, "nonzero_pages":1, "sample_map":"010"
        })
    );
    assert_eq!(frames[2]["stats"]["artifacts"], 1);
    assert_eq!(fs::read(&file).unwrap(), data);
}

#[test]
fn bounded_sampling_includes_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.mem");
    let mut file = fs::File::create(&path).unwrap();
    file.write_all(&[1]).unwrap();
    file.seek(SeekFrom::Start(4096 * 2046)).unwrap();
    file.write_all(&[1]).unwrap();
    drop(file);
    let frames = run(&path, json!({}), false);
    assert_eq!(
        frames[1]["artifact"]["attributes"]["sample_map"],
        format!("1{}1", "0".repeat(1022))
    );
}

#[test]
fn invalid_inputs_and_cancel_emit_no_artifacts() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.bin");
    fs::write(&file, []).unwrap();
    assert_eq!(run(&file, json!({}), false)[1]["code"], "INPUT_ERROR");
    fs::write(&file, [1]).unwrap();
    assert_eq!(
        run(&file, json!({}), false)[1]["artifact"]["attributes"]["sample_map"],
        "1"
    );
    assert_eq!(run(&file, json!({}), true)[1]["code"], "CANCELLED");
    assert_eq!(
        run(&file, json!({"source_kind":"directory"}), false)[1]["code"],
        "INPUT_ERROR"
    );
    assert_eq!(
        run(&file, json!({"size":42}), false)[1]["code"],
        "INPUT_ERROR"
    );
    let folder = dir.path().join("folder.raw");
    fs::create_dir(&folder).unwrap();
    assert_eq!(run(&folder, json!({}), false)[1]["code"], "INPUT_ERROR");
    #[cfg(unix)]
    {
        let link = dir.path().join("link.raw");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(run(&link, json!({}), false)[1]["code"], "INPUT_ERROR");
    }
    let unsupported = file.with_extension("dmp");
    fs::rename(file, &unsupported).unwrap();
    assert_eq!(
        run(&unsupported, json!({}), false)[1]["code"],
        "INPUT_ERROR"
    );
}
