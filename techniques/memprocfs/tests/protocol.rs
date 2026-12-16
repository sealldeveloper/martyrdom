use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

const NAME: &str = "martyrdom-memprocfs.json";

fn example() -> Value {
    json!({
        "format":"martyrdom.memprocfs/v1", "system":{"version":"10.0.19042"}, "partial":true,
        "processes":[{"pid":4,"ppid":0,"process_name":"System","wow64":false,"create_time":"2025-10-01T17:30:01Z"}],
        "modules":[{"module_name":"one.dll","pid":4,"size":8192}],
        "services":[{"service_name":"test","state":"running","pid":4,"display_name":"Test service"},
                    {"service_name":"two","state":"stopped"}]
    })
}

fn run(commands: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-memprocfs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for command in commands {
        writeln!(stdin, "{command}").unwrap();
    }
    drop(stdin);
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success() && result.stderr.is_empty());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(!text.contains("DO_NOT_EXPORT"));
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn parse(path: &Path, source: &str) -> Vec<Value> {
    run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"a"}),
        json!({"type":"input","input_id":"b","staged_path":path,"metadata":{
            "size":path.metadata().unwrap().len(), "source_path":source, "other":"DO_NOT_EXPORT"}}),
        json!({"type":"finish"}),
    ])
}

fn rejected(path: &Path, source: &str) {
    let frames = parse(path, source);
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[1]["code"], "INPUT_ERROR");
    assert_eq!(frames[1]["recoverable"], true);
    assert_eq!(frames[2]["stats"]["artifacts"], 0);
}

#[test]
fn private_typed_rows_match_manifest_and_leave_input_unchanged() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(
        manifest["selectors"],
        json!([{"basename":NAME,"caseSensitive":true,"maximumBytes":8388608}])
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(NAME);
    let bytes = example().to_string();
    fs::write(&path, &bytes).unwrap();
    let frames = parse(&path, &format!("DO_NOT_EXPORT/{NAME}"));
    assert_eq!(fs::read_to_string(&path).unwrap(), bytes);
    assert_eq!(frames.len(), 7);
    assert_eq!(frames[0]["type"], "ready");
    for (i, frame) in frames[1..6].iter().enumerate() {
        assert_eq!(frame["type"], "artifact");
        assert_eq!(frame["input_id"], "b");
        let row = &frame["artifact"];
        assert_eq!(row["type"], manifest["outputs"][i.min(3)]);
        assert_eq!(row["attributes"]["backend"], "memprocfs");
        assert_eq!(row["sensitivity"], "private");
    }
    assert_eq!(
        frames[1]["artifact"]["attributes"],
        json!({"backend":"memprocfs","format":"MemProcFS",
        "system_version":"10.0.19042","process_count":1,"module_count":1,"service_count":2,"partial":true})
    );
    assert_eq!(frames[2]["artifact"]["timestamp"], "2025-10-01T17:30:01Z");
    assert_eq!(frames[2]["artifact"]["attributes"]["wow64"], false);
    assert_eq!(frames[3]["artifact"]["attributes"]["size"], 8192);
    assert!(frames[5]["artifact"]["attributes"].get("pid").is_none());
    assert_eq!(frames[6]["type"], "complete");
    assert_eq!(frames[6]["stats"]["artifacts"], 5);
}

#[test]
fn invalid_inventory_never_emits_partial_rows_or_untrusted_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(NAME);
    let mut extra = example();
    extra["services"][1]["other"] = json!("DO_NOT_EXPORT");
    fs::write(&path, extra.to_string()).unwrap();
    rejected(&path, NAME);
    for (key, invalid) in [
        ("/format", json!("v2")),
        ("/system/version", json!("DO_NOT_EXPORT")),
        ("/processes/0/create_time", json!("2025-02-30T00:00:00Z")),
        ("/processes/0/pid", json!(-1)),
        ("/modules/0/size", json!(0)),
        ("/modules/0/module_name", json!("../DO_NOT_EXPORT")),
        ("/services/0/state", json!("DO_NOT_EXPORT")),
        ("/services/0/display_name", json!("line\nbreak")),
        (
            "/processes",
            Value::Array(vec![example()["processes"][0].clone(); 4097]),
        ),
    ] {
        let mut doc = example();
        *doc.pointer_mut(key).unwrap() = invalid;
        fs::write(&path, doc.to_string()).unwrap();
        rejected(&path, NAME);
    }
}

#[test]
fn basename_regular_file_and_size_are_enforced_independently() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(NAME);
    let other = dir.path().join("other.json");
    fs::write(&other, example().to_string()).unwrap();
    rejected(&other, NAME);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&other, &path).unwrap();
        rejected(&path, NAME);
        fs::remove_file(&path).unwrap();
    }
    let mut data = example().to_string().into_bytes();
    data.resize(8 * 1024 * 1024, b' ');
    fs::write(&path, &data).unwrap();
    rejected(&path, "other.json");
    assert_eq!(parse(&path, NAME)[6]["stats"]["artifacts"], 5);
    data.push(b' ');
    fs::write(&path, data).unwrap();
    rejected(&path, NAME);
}

#[test]
fn incompatible_protocol_and_pre_cancelled_input() {
    let invalid = run(&[json!({"type":"start","protocol":"DO_NOT_EXPORT","run_id":"a"})]);
    assert_eq!(invalid[0]["code"], "PROTOCOL_ERROR");
    let frames = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"a"}),
        json!({"type":"cancel"}),
        json!({"type":"input","staged_path":NAME,"input_id":"b"}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[1]["stats"]["cancelled"], true);
}
