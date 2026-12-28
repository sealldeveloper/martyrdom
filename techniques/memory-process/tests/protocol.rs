use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};

#[test]
fn emits_process_dump_artifacts_over_plugin_protocol() {
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("dwm.exe.dmp");
    let mut data = vec![0u8; 4096 * 4];
    data[0x04..0x08].copy_from_slice(&0x0fa0_0000u32.to_le_bytes());
    let root: Vec<u16> = "C:\\Windows\0".encode_utf16().collect();
    for (idx, u) in root.iter().enumerate() {
        data[0x30 + idx * 2..0x30 + idx * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    data[0x260..0x264].copy_from_slice(&26100u32.to_le_bytes());
    data[0x264..0x268].copy_from_slice(&3u32.to_le_bytes());
    data[0x26c..0x270].copy_from_slice(&10u32.to_le_bytes());
    data[0x270..0x274].copy_from_slice(&0u32.to_le_bytes());
    std::fs::write(&dump, &data).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-memory-process"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r1"})
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"type":"input","input_id":"i1","staged_path":dump,"metadata":{"source_kind":"memory-dump"}})
    )
    .unwrap();
    writeln!(stdin, "{}", json!({"type":"finish"})).unwrap();
    drop(stdin);

    let reader = BufReader::new(child.stdout.take().unwrap());
    let frames: Vec<Value> = reader
        .lines()
        .map(|l| serde_json::from_str(&l.unwrap()).unwrap())
        .collect();
    assert!(child.wait().unwrap().success());
    assert_eq!(frames[0]["type"], "ready");
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "artifact" && f["artifact"]["type"] == "memory.process")
    );
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "complete" && f["stats"]["artifacts"].as_u64().unwrap_or(0) >= 1)
    );
}
