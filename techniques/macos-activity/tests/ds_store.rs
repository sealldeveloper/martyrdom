use postmortem_macos_activity::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn words(data: &mut [u8], offset: usize, values: &[u32]) {
    for (dst, n) in data[offset..].chunks_exact_mut(4).zip(values) {
        dst.copy_from_slice(&n.to_be_bytes());
    }
}
fn text(s: &str) -> Vec<u8> {
    let mut out = (s.encode_utf16().count() as u32).to_be_bytes().to_vec();
    out.extend(s.encode_utf16().flat_map(u16::to_be_bytes));
    out
}
fn record(name: &str, tags: &[u8; 8], payload: &[u8]) -> Vec<u8> {
    [text(name).as_slice(), tags, payload].concat()
}
const ROOT: usize = 4100;
const LEFT: usize = 8196;
const RIGHT: usize = 12292;
fn fixture() -> Vec<u8> {
    let mut data = vec![0; RIGHT + 4096];
    words(
        &mut data,
        0,
        &[1, u32::from_be_bytes(*b"Bud1"), 2048, 2048, 2048],
    );
    words(
        &mut data,
        2052,
        &[5, 0, 2048 | 11, 32 | 5, 4096 | 12, 8192 | 12, 12288 | 12],
    );
    words(&mut data, 3084, &[1]);
    data[3088..3093].copy_from_slice(b"\x04DSDB");
    words(&mut data, 3093, &[1]);
    words(&mut data, 36, &[2, 1, 8, 3, 4096]);
    words(&mut data, ROOT, &[4, 1, 3]);
    let middle = record("M📁", b"cmmtustr", &text("café"));
    data[ROOT + 12..ROOT + 12 + middle.len()].copy_from_slice(&middle);
    let left = [
        record("a", b"BKGDblob", b"\0\0\0\x03xyz"),
        record("b", b"ICVObool", &[1]),
        record("c", b"vstltype", b"icnv"),
    ]
    .concat();
    words(&mut data, LEFT, &[0, 3]);
    data[LEFT + 8..LEFT + 8 + left.len()].copy_from_slice(&left);
    let right = [
        record("n", b"fwswlong", &42u32.to_be_bytes()),
        record("o", b"icv4shor", &12u32.to_be_bytes()),
        record("p", b"logScomp", &u64::MAX.to_be_bytes()),
        record("q", b"modDdutc", &123u64.to_be_bytes()),
        record("slack", b"ICVObool", &[1]),
    ]
    .concat();
    words(&mut data, RIGHT, &[0, 4]);
    data[RIGHT + 8..RIGHT + 8 + right.len()].copy_from_slice(&right);
    data
}
fn parse(data: &[u8], config: ParseConfig) -> Result<CollectingSink, PluginError> {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), data).unwrap();
    let input:InputMessage = serde_json::from_value(json!({"input_id":"test","object_id":77,"staged_path":file.path(),"metadata":{"source_path":"/folder/.DS_Store"}})).unwrap();
    let mut sink = CollectingSink::default();
    parse_input(&input, config, Default::default(), &mut sink)?;
    Ok(sink)
}
#[test]
fn traverses_only_reachable_records_and_preserves_ranges() {
    let sink = parse(&fixture(), Default::default()).unwrap();
    assert!(sink.warnings.is_empty());
    let a = sink.artifacts;
    assert_eq!(
        a.iter()
            .map(|x| x.attributes["display_value"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "3 bytes",
            "true",
            "icnv",
            "café",
            "42",
            "12",
            "18446744073709551615",
            "123"
        ]
    );
    assert!(
        a.iter()
            .all(|x| x.timestamp.is_none() && x.artifact_type == "os.ds_store_entry")
    );
    let mid = &a[3];
    assert_eq!(
        json!(mid.attributes),
        json!({"filename":"M📁","record_code":"cmmt","record_type":"ustr","display_value":"café","offset":4112})
    );
    assert_eq!(mid.provenance.byte_offset, Some(4112));
    assert_eq!(mid.provenance.byte_length, Some(30));
    assert_eq!(mid.provenance.source, "/folder/.DS_Store");
    assert_eq!(mid.provenance.source_object_id, Some(json!(77)));
}
#[test]
fn rejects_invalid_headers_cycles_pointers_and_lengths() {
    for (at, value) in [
        (4, 0),
        (16, 128),
        (2052, u32::MAX),
        (3089, 0),
        (ROOT + 8, 2),
        (ROOT + 8, 9),
        (LEFT + 4, u32::MAX),
        (LEFT + 18, 0),
        (LEFT + 22, 4096),
    ] {
        let mut data = fixture();
        words(&mut data, at, &[value]);
        assert!(
            matches!(
                parse(&data, Default::default()),
                Err(PluginError::Malformed(_))
            ),
            "at {at}"
        );
    }
    assert!(matches!(
        parse(&fixture()[..RIGHT + 10], Default::default()),
        Err(PluginError::Malformed(_))
    ));
}
#[test]
fn respects_worker_limits() {
    for (config, code) in [
        (json!({"maxRecords":2}), "RECORD_LIMIT"),
        (json!({"maxArtifacts":3}), "ARTIFACT_LIMIT"),
        (json!({"maxInputBytes":100}), "INPUT_TOO_LARGE"),
    ] {
        assert_eq!(
            parse(&fixture(), ParseConfig::from_json(&config).unwrap())
                .err()
                .unwrap()
                .code(),
            code
        );
    }
    let mut data = fixture();
    words(&mut data, LEFT + 8, &[u32::MAX]);
    assert!(matches!(
        parse(&data, Default::default()),
        Err(PluginError::TextLimit(_))
    ));
}
#[test]
fn protocol_routes_renamed_staged_file() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), fixture()).unwrap();
    let mut worker = Command::new(env!("CARGO_BIN_EXE_postmortem-macos-activity"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    for msg in [
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"test"}),
        json!({"type":"input","input_id":"ds","object_id":13,"staged_path":file.path(),"metadata":{"basename":".ds_store","sourcePath":"/folder/.DS_Store"}}),
        json!({"type":"finish"}),
    ] {
        writeln!(worker.stdin.as_mut().unwrap(), "{msg}").unwrap();
    }
    let out = worker.wait_with_output().unwrap();
    assert!(out.status.success());
    let frames: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(frames[1]["artifact"]["type"], "os.ds_store_entry");
    assert_eq!(frames[1]["artifact"]["provenance"]["sourceObjectId"], 13);
    assert_eq!(frames[1]["artifact"]["provenance"]["byteOffset"], LEFT + 8);
    assert_eq!(frames.last().unwrap()["stats"]["records_seen"], 8);
}
