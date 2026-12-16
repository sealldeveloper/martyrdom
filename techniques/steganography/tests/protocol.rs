use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

fn run(commands: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-steganography"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for command in commands {
        writeln!(stdin, "{command}").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("SYNTHETIC_PRIVATE_BYTES"));
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn oversized_file_is_skipped_then_indicators_retain_source_not_payload() {
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("large.txt");
    fs::File::create(&big)
        .unwrap()
        .set_len(64 * 1024 * 1024 + 1)
        .unwrap();
    let path = dir.path().join("staged.png");
    image::RgbImage::new(16, 16).save(&path).unwrap();
    let offset = path.metadata().unwrap().len();
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(b"PK\x03\x04SYNTHETIC_PRIVATE_BYTES")
        .unwrap();
    file.write_all(&[42; 1024]).unwrap();
    drop(file);
    let frames = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test"}),
        json!({"type":"input","input_id":"large","staged_path":big}),
        json!({"type":"input","input_id":"small","object_id":23,"staged_path":path,"metadata":{"source_path":"original.png"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[1]["code"], "INPUT_SKIPPED");
    assert_eq!(frames[2]["type"], "complete");
    assert_eq!(frames[2]["stats"]["artifacts"], 0);
    let done = frames.last().unwrap();
    let indicators = &frames[3..frames.len() - 1];
    assert_eq!(done["type"], "complete");
    assert_eq!(done["stats"]["artifacts"], indicators.len());
    assert!(
        indicators
            .iter()
            .any(|f| f["artifact"]["attributes"]["offset"] == offset)
    );
    for frame in indicators {
        assert_eq!(frame["input_id"], "small");
        let artifact = &frame["artifact"];
        assert_eq!(artifact["type"], "stego.indicator");
        assert_eq!(artifact["sensitivity"], "private");
        assert_eq!(artifact["provenance"]["source"], "original.png");
        assert_eq!(artifact["provenance"]["sourceObjectId"], 23);
        let attrs = &artifact["attributes"];
        assert_eq!(attrs.as_object().unwrap().len(), 5);
        assert_eq!(attrs["status"], "unresolved");
        for key in ["method", "reason", "confidence"] {
            assert!(!attrs[key].as_str().unwrap().is_empty());
        }
    }
}

#[test]
fn rejects_unknown_protocol() {
    let frames = run(&[json!({"type":"start","protocol":"unknown"})]);
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[0]["recoverable"], false);
}
