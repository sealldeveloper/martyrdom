use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
};

use martyrdom_windows_screensketch::{
    CollectingSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParserConfig, PluginError,
    parse_input,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn make_input(id: &str, staged_path: PathBuf, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path,
        companions: Vec::new(),
        metadata,
    }
}

fn push_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // placeholder CRC
}

fn build_png(
    width: u32,
    height: u32,
    bit_depth: u8,
    color_type: u8,
    time_bytes: Option<[u8; 7]>,
    texts: &[(&str, &str)],
) -> Vec<u8> {
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(bit_depth);
    ihdr.push(color_type);
    ihdr.extend_from_slice(&[0, 0, 0]);
    push_png_chunk(&mut out, b"IHDR", &ihdr);

    if let Some(t) = time_bytes {
        push_png_chunk(&mut out, b"tIME", &t);
    }
    for &(k, v) in texts {
        let mut data = Vec::new();
        data.extend_from_slice(k.as_bytes());
        data.push(0);
        data.extend_from_slice(v.as_bytes());
        push_png_chunk(&mut out, b"tEXt", &data);
    }
    push_png_chunk(&mut out, b"IDAT", &[0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]);
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

fn build_jpeg(marker: u8, width: u16, height: u16, with_exif: bool) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8]; // SOI
    if with_exif {
        let exif_data = b"Exif\0\0MM\0*";
        let seg_len = (exif_data.len() + 2) as u16;
        out.extend_from_slice(&[0xFF, 0xE1]);
        out.extend_from_slice(&seg_len.to_be_bytes());
        out.extend_from_slice(exif_data);
    }
    // SOF0 / SOF2 segment
    let mut sof = Vec::new();
    sof.push(8); // precision
    sof.extend_from_slice(&height.to_be_bytes());
    sof.extend_from_slice(&width.to_be_bytes());
    sof.push(3); // components
    sof.extend_from_slice(&[1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    let seg_len = (sof.len() + 2) as u16;
    out.extend_from_slice(&[0xFF, marker]);
    out.extend_from_slice(&seg_len.to_be_bytes());
    out.extend_from_slice(&sof);
    // SOS + EOI
    out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x02, 0xFF, 0xD9]);
    out
}

#[test]
fn parses_png_temp_snip_with_ihdr_time_text_and_sha256() {
    let dir = TempDir::new().unwrap();
    let png_path = dir.path().join("snip.png");
    let raw = build_png(
        1920,
        1080,
        8,
        6, // RGBA
        Some([0x07, 0xE8, 5, 12, 14, 23, 5]), // 2024-05-12T14:23:05Z
        &[
            ("Software", "Microsoft Snipping Tool"),
            ("Source", "https://portal.corp.local/admin"),
        ],
    );
    let expected_sha = hex::encode(Sha256::digest(&raw));
    std::fs::write(&png_path, &raw).unwrap();

    let source = r"C:\Users\Alice\AppData\Local\Packages\Microsoft.ScreenSketch_8wekyb3d8bbwe\TempState\{ABC-123}.png";
    let input = make_input("png-1", png_path, source);
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();

    let stats = parse_input(&input, &ParserConfig::default(), &cancelled, &mut sink).unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.warnings, 0);
    assert!(!stats.truncated);

    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "windows.screenshot_artifact");
    assert_eq!(art.category, "data");
    assert_eq!(art.sensitivity, "private");
    assert_eq!(art.timestamp.as_deref(), Some("2024-05-12T14:23:05Z"));
    assert_eq!(art.attributes["capture_kind"], "unsaved_temp_snip");
    assert_eq!(art.attributes["format"], "png");
    assert_eq!(art.attributes["width"], 1920);
    assert_eq!(art.attributes["height"], 1080);
    assert_eq!(art.attributes["bit_depth"], 8);
    assert_eq!(art.attributes["color_type"], 6);
    assert_eq!(art.attributes["color_type_name"], "rgba");
    assert_eq!(art.attributes["sha256"], expected_sha);
    assert_eq!(
        art.attributes["text_metadata"]["Software"],
        "Microsoft Snipping Tool"
    );
    assert_eq!(
        art.attributes["text_metadata"]["Source"],
        "https://portal.corp.local/admin"
    );
    assert_eq!(art.attributes["user_profile"], "Alice");
    assert_eq!(art.provenance.parser, PLUGIN_ID);
    assert_eq!(art.provenance.parser_version, PLUGIN_VERSION);
    assert_eq!(art.provenance.sha256, expected_sha);
}

#[test]
fn parses_jpeg_sof0_and_sof2_saved_screenshots() {
    let dir = TempDir::new().unwrap();
    let jpg_path = dir.path().join("Screenshot_2024.jpg");
    let raw = build_jpeg(0xC2, 2560, 1440, true); // SOF2 progressive
    std::fs::write(&jpg_path, &raw).unwrap();

    let source = "/Users/Bob/Pictures/Screenshots/Screenshot_2024.jpg";
    let input = make_input("jpg-1", jpg_path, source);
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();

    let stats = parse_input(&input, &ParserConfig::default(), &cancelled, &mut sink).unwrap();
    assert_eq!(stats.artifacts, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.attributes["capture_kind"], "saved_screenshot");
    assert_eq!(art.attributes["format"], "jpeg");
    assert_eq!(art.attributes["width"], 2560);
    assert_eq!(art.attributes["height"], 1440);
    assert_eq!(art.attributes["sof_marker"], "SOF2");
    assert_eq!(art.attributes["exif_present"], true);
    assert_eq!(art.attributes["user_profile"], "Bob");
}

#[test]
fn parses_screensketch_json_session_metadata() {
    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("session.json");
    let payload = json!({
        "sessionId": "snip-991",
        "createdAt": "2024-06-01T09:15:30Z",
        "modifiedAt": "2024-06-01T09:16:00Z",
        "captureRegion": { "x": 100, "y": 200, "width": 800, "height": 600 },
        "annotations": [
            { "type": "highlighter", "color": "#FFFF00", "text": "Account ID" },
            { "type": "pen", "color": "#FF0000" }
        ]
    });
    std::fs::write(&json_path, serde_json::to_vec_pretty(&payload).unwrap()).unwrap();

    let source = r"C:\Users\Carol\AppData\Local\Packages\Microsoft.ScreenSketch_8wekyb3d8bbwe\LocalState\session.json";
    let input = make_input("json-1", json_path, source);
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();

    let stats = parse_input(&input, &ParserConfig::default(), &cancelled, &mut sink).unwrap();
    assert_eq!(stats.artifacts, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.attributes["capture_kind"], "local_state_snip");
    assert_eq!(art.attributes["format"], "screensketch_json");
    assert_eq!(art.timestamp.as_deref(), Some("2024-06-01T09:15:30Z"));
    assert_eq!(art.attributes["annotation_count"], 2);
    assert_eq!(art.attributes["annotations"][0]["kind"], "highlighter");
    assert_eq!(art.attributes["annotations"][0]["text"], "Account ID");
    assert_eq!(art.attributes["capture_regions"][0]["width"], 800.0);
    assert_eq!(art.attributes["capture_regions"][0]["height"], 600.0);
}

#[test]
fn rejects_corrupt_images_and_invalid_json() {
    let dir = TempDir::new().unwrap();
    let bad_png = dir.path().join("broken.png");
    std::fs::write(&bad_png, b"not a png").unwrap();
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &make_input("bad-1", bad_png, "/Pictures/Screenshots/broken.png"),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));

    let bad_jpg = dir.path().join("nosof.jpg");
    std::fs::write(&bad_jpg, &[0xFF, 0xD8, 0xFF, 0xD9]).unwrap();
    let err2 = parse_input(
        &make_input("bad-2", bad_jpg, "/Pictures/Screenshots/nosof.jpg"),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err2, PluginError::Malformed(_)));
}

#[test]
fn jsonl_stdio_protocol_roundtrip() {
    let dir = TempDir::new().unwrap();
    let png_path = dir.path().join("shot.png");
    std::fs::write(&png_path, build_png(640, 480, 8, 2, None, &[])).unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-windows-screensketch");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        let frames = [
            json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r1"}),
            json!({
                "type": "input",
                "input_id": "in-png",
                "staged_path": png_path,
                "metadata": {"source_path": "/Users/Alice/Pictures/Screenshots/shot.png"}
            }),
            json!({"type": "finish"}),
        ];
        for frame in frames {
            writeln!(stdin, "{frame}").unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let responses: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    assert_eq!(responses[0]["type"], "ready");
    assert_eq!(responses[1]["type"], "artifact");
    assert_eq!(
        responses[1]["artifact"]["type"],
        "windows.screenshot_artifact"
    );
    assert_eq!(responses[1]["artifact"]["attributes"]["width"], 640);
    assert_eq!(responses[1]["artifact"]["attributes"]["height"], 480);
    assert_eq!(
        responses[1]["artifact"]["attributes"]["capture_kind"],
        "saved_screenshot"
    );
}
