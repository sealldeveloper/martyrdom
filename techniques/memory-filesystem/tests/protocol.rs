use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn run(inputs: &[(&str, &str)]) -> Vec<Value> {
    let temp = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-memory-filesystem"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"fixture"})
    )
    .unwrap();
    for (i, (path, body)) in inputs.iter().enumerate() {
        let file = temp.path().join(format!("staged-{i}"));
        std::fs::write(&file, body).unwrap();
        writeln!(stdin,"{}",json!({"type":"input","input_id":i.to_string(),"staged_path":file,"metadata":{"source_path":path,"extra":"DO_NOT_EMIT"}})).unwrap();
    }
    writeln!(stdin, "{}", json!({"type":"finish"})).unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("DO_NOT_EMIT") && !text.contains("staged-"));
    let frames: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(
        frames.iter().filter(|f| f["type"] == "complete").count(),
        inputs.len()
    );
    frames
}

#[test]
fn snapshot_fields() {
    let inputs = [
        ("pid/42/name.txt", "demo.exe"),
        ("pid/42/pid.txt", "42"),
        ("pid/42/ppid.txt", "0"),
        ("sys/version.txt", "10.0.19045"),
        ("proc/1/status", "Name:\tinit\nPid:\t1\nPPid:\t0\n"),
        ("sys/module/foo/coresize", "4096\n"),
        ("proc/sys/kernel/osrelease", "6.8.0\n"),
        ("proc/modules", "foo 4096\nother\n"),
    ];
    let frames = run(&inputs);
    let rows: Vec<_> = frames.iter().filter_map(|f| f.get("artifact")).collect();
    assert_eq!(rows.len(), 9);
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row["type"], "memory.filesystem_entry");
        assert_eq!(row["sensitivity"], "private");
        assert_eq!(row["provenance"]["source_path"], inputs[i.min(7)].0);
        assert_eq!(
            row["attributes"]["filesystem"],
            if i < 4 { "memprocfs" } else { "linux" }
        );
    }
    assert_eq!(rows[0]["attributes"]["process_name"], "demo.exe");
    assert_eq!(rows[1]["attributes"]["pid"], 42);
    assert_eq!(rows[2]["attributes"]["ppid"], 0);
    assert_eq!(rows[3]["attributes"]["os_version"], "10.0.19045");
    assert_eq!(rows[4]["attributes"]["process_name"], "init");
    assert_eq!(rows[5]["attributes"]["code_size"], 4096);
    assert_eq!(rows[6]["attributes"]["kernel_release"], "6.8.0");
    assert_eq!(rows[7]["attributes"]["code_size"], 4096);
    assert!(rows[8]["attributes"].get("code_size").is_none());
}

#[test]
fn ignores_unrelated_paths() {
    for frame in run(&[
        ("/proc/modules", "DO_NOT_EMIT"),
        ("pid/../name.txt", "DO_NOT_EMIT"),
        ("dir/sys/version.txt", "1.2.3"),
        ("sys/module/../coresize", "4"),
        ("pid/01/pid.txt", "1"),
        ("pid/42/cmdline.txt", "DO_NOT_EMIT"),
    ]) {
        assert!(matches!(frame["type"].as_str(), Some("ready" | "complete")));
    }
}

#[test]
fn rejects_entire_malformed_inputs() {
    let inputs = [
        ("pid/1/pid.txt", "2"),
        ("pid/1/ppid.txt", "4294967296"),
        ("pid/1/name.txt", "a\nDO_NOT_EMIT"),
        ("sys/version.txt", "1.2.3+suffix"),
        ("proc/2/status", "Name:\tinit\nPid:\t1\nPPid:\t0\n"),
        (
            "proc/1/status",
            "Name:\tinit\nPid:\t1\nPPid:\t0\nDO_NOT_EMIT",
        ),
        ("proc/modules", "foo 4096\nother 2 DO_NOT_EMIT"),
        ("proc/modules", &"foo\n".repeat(4001)),
        ("sys/module/foo/coresize", "-1"),
    ];
    let frames = run(&inputs);
    assert_eq!(
        frames
            .iter()
            .filter(|f| f["type"] == "error" && f["recoverable"] == true)
            .count(),
        inputs.len()
    );
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));
}
