use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn record() -> Vec<u8> {
    let mut b = vec![0; 1024];
    b[..4].copy_from_slice(b"FILE");
    for (p, v) in [
        (4, 48u16),
        (6, 3),
        (16, 9),
        (18, 1),
        (20, 56),
        (22, 3),
        (24, 624),
        (28, 1024),
        (44, 42),
        (48, 0xabcd),
        (510, 0xabcd),
        (1022, 0xabcd),
    ] {
        b[p..p + 2].copy_from_slice(&v.to_le_bytes());
    }
    // Place the first name's last code unit across the protected trailer.
    for (p, kind, len, value) in [
        (56, 16, 72u16, 48),
        (128, 128, 288, 264),
        (416, 48, 96, 72),
        (512, 48, 104, 74),
    ] {
        b[p] = kind;
        b[p + 4..p + 6].copy_from_slice(&len.to_le_bytes());
        b[p + 16..p + 18].copy_from_slice(&u16::to_le_bytes(value));
        b[p + 20] = 24;
    }
    b[152..160].copy_from_slice(b"SKIPTHIS");
    b[88..96].copy_from_slice(&133485408000000000u64.to_le_bytes());
    for (p, name) in [(440, "abc"), (536, "test")] {
        b[p] = 5;
        b[p + 6] = 2;
        b[p + 64] = name.len() as u8;
        b[p + 65] = 1;
        b[p + 8..p + 16].copy_from_slice(&133485408001234567u64.to_le_bytes());
        for (i, v) in name.bytes().enumerate() {
            b[p + 66 + 2 * i] = v;
        }
    }
    b[50] = b'c';
    b[510] = 0xcd;
    b[616..620].fill(255);
    b
}
fn run(data: &[u8], config: Value) -> Vec<Value> {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    f.write_all(data).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-mft"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for msg in [
        json!({"type":"start","run_id":"test","protocol":"martyrdom.plugin/v1","config":config}),
        json!({"type":"input","input_id":"i","object_id":17,"staged_path":f.path(),"metadata":{"sourcePath":"/$MFT"}}),
        json!({"type":"finish"}),
    ] {
        writeln!(stdin, "{msg}").unwrap();
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("SKIPTHIS"));
    text.lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect()
}
#[test]
fn metadata_only() {
    let frames = run(&record(), json!({}));
    assert_eq!(frames[0]["type"], "ready");
    let a = &frames[1]["artifact"];
    assert_eq!(a["type"], "fs.mft_record");
    assert_eq!(a["timestamp"], "2024-01-01T00:00:00.000000000Z");
    assert_eq!(a["provenance"]["sourceObjectId"], 17);
    let x = &a["attributes"];
    assert_eq!(x["fileReference"]["recordNumber"], 42);
    assert_eq!(x["isDirectory"], true);
    let n = &x["fileNames"];
    assert_eq!(n[0]["filename"], "abc");
    assert_eq!(n[1]["filename"], "test");
    assert_eq!(n[0]["parentFileReference"]["sequenceNumber"], 2);
    assert_eq!(
        n[0]["timestamps"]["created"]["utc"],
        "2024-01-01T00:00:00.123456700Z"
    );
    assert_eq!(frames[2]["stats"]["artifacts"], 1);
}
#[test]
fn skip_corrupt_slots() {
    let mut torn = record();
    torn[1022] = 0;
    let mut broken = record();
    broken[60] = 0;
    let f = run(&[torn, broken, record(), vec![0; 9]].concat(), json!({}));
    assert_eq!(f[3]["artifact"]["provenance"]["byteOffset"], 2048);
    assert_eq!(f[5]["stats"]["malformedRecords"], 3);
    assert_eq!(f[5]["stats"]["partial"], true);
}
#[test]
fn limits() {
    for (config, reason) in [
        (json!({"maxRecords":1}), "record_limit"),
        (json!({"maxOutputBytes":1024}), "output_limit"),
    ] {
        let frames = run(&record().repeat(2), config);
        assert_eq!(frames.last().unwrap()["stats"]["partialReason"], reason);
    }
    assert_eq!(
        run(&record(), json!({"maxInputBytes":512}))[1]["code"],
        "INPUT_TOO_LARGE"
    );
}
