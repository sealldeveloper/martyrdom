use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
};

use martyrdom_windows_notepad_tabstate::{
    CollectingSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParserConfig, PluginError,
    parse_input,
    tabstate::{MAX_CONTENT_TEXT_BYTES, encode_uleb128},
    time::{FILETIME_TICKS_PER_SECOND, FILETIME_UNIX_OFFSET_SECONDS},
};
use serde_json::{Map, Value, json};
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

fn push_utf16le(text: &str, out: &mut Vec<u8>) {
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
}

fn make_filetime(unix_seconds: i64, subsec_100ns: u32) -> u64 {
    ((i128::from(unix_seconds) + FILETIME_UNIX_OFFSET_SECONDS) * FILETIME_TICKS_PER_SECOND
        + i128::from(subsec_100ns)) as u64
}

fn build_saved_tabstate(
    file_path: &str,
    saved_size: u64,
    encoding: u8,
    line_ending: u8,
    filetime: u64,
    sha256_bytes: [u8; 32],
    cursor_start: u64,
    cursor_end: u64,
    config_len: usize,
    content: &str,
    chunks: &[(u64, u64, &str)],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"NP");
    out.push(0x00); // sequence
    out.push(0x01); // saved file
    let path_units = file_path.encode_utf16().count() as u64;
    encode_uleb128(path_units, &mut out);
    push_utf16le(file_path, &mut out);
    encode_uleb128(saved_size, &mut out);
    out.push(encoding);
    out.push(line_ending);
    encode_uleb128(filetime, &mut out);
    out.extend_from_slice(&sha256_bytes);
    out.extend_from_slice(&[0x00, 0x01]); // delimiter
    encode_uleb128(cursor_start, &mut out);
    encode_uleb128(cursor_end, &mut out);
    out.extend(std::iter::repeat_n(0x00, config_len));
    let content_units = content.encode_utf16().count() as u64;
    encode_uleb128(content_units, &mut out);
    push_utf16le(content, &mut out);
    out.push(if chunks.is_empty() { 0x00 } else { 0x01 });
    out.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // CRC32
    for &(pos, del, add_text) in chunks {
        encode_uleb128(pos, &mut out);
        encode_uleb128(del, &mut out);
        let add_units = add_text.encode_utf16().count() as u64;
        encode_uleb128(add_units, &mut out);
        push_utf16le(add_text, &mut out);
        out.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]); // chunk CRC32
    }
    out
}

fn build_unsaved_tabstate(
    cursor_start: u64,
    cursor_end: u64,
    config_len: usize,
    content: &str,
    chunks: &[(u64, u64, &str)],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"NP");
    out.push(0x00); // sequence
    out.push(0x00); // unsaved tab
    out.push(0x01); // delimiter
    encode_uleb128(cursor_start, &mut out);
    encode_uleb128(cursor_end, &mut out);
    out.extend(std::iter::repeat_n(0x00, config_len));
    let content_units = content.encode_utf16().count() as u64;
    encode_uleb128(content_units, &mut out);
    push_utf16le(content, &mut out);
    out.push(if chunks.is_empty() { 0x00 } else { 0x01 });
    out.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]); // CRC32
    for &(pos, del, add_text) in chunks {
        encode_uleb128(pos, &mut out);
        encode_uleb128(del, &mut out);
        let add_units = add_text.encode_utf16().count() as u64;
        encode_uleb128(add_units, &mut out);
        push_utf16le(add_text, &mut out);
        out.extend_from_slice(&[0x55, 0x66, 0x77, 0x88]); // chunk CRC32
    }
    out
}

#[test]
fn parses_saved_tabstate_with_full_metadata_and_unsaved_chunks() {
    let dir = TempDir::new().unwrap();
    let bin_path = dir
        .path()
        .join("11111111-2222-3333-4444-555555555555.bin");
    let filetime = make_filetime(1_715_523_785, 0); // 2024-05-12T14:23:05Z
    let sha = [0xABu8; 32];
    let saved_path = r"C:\Users\Alice\Documents\incident-notes.txt";
    let body = "Host: 10.20.30.40\r\nAccount: corp\\admin\r\n";
    let raw = build_saved_tabstate(
        saved_path,
        4096,
        5, // UTF-8
        1, // CRLF
        filetime,
        sha,
        12,
        24,
        4,
        body,
        &[(40, 0, "Added after save")],
    );
    std::fs::write(&bin_path, raw).unwrap();

    let source = r"C:\Users\Alice\AppData\Local\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\TabState\11111111-2222-3333-4444-555555555555.bin";
    let input = make_input("tab-saved-1", bin_path, source);
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();

    let stats = parse_input(&input, &ParserConfig::default(), &cancelled, &mut sink).unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.records_extracted, 1);
    assert_eq!(stats.warnings, 0);
    assert!(!stats.truncated);
    assert_eq!(sink.artifacts.len(), 1);

    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "windows.notepad_tab");
    assert_eq!(art.category, "data");
    assert_eq!(art.sensitivity, "private");
    assert_eq!(art.timestamp.as_deref(), Some("2024-05-12T14:23:05Z"));
    assert_eq!(
        art.attributes["tab_guid"],
        "11111111-2222-3333-4444-555555555555"
    );
    assert_eq!(art.attributes["state_kind"], "primary");
    assert_eq!(art.attributes["is_saved_file"], true);
    assert_eq!(art.attributes["file_path"], saved_path);
    assert_eq!(art.attributes["encoding"], "UTF-8");
    assert_eq!(art.attributes["line_ending"], "CRLF");
    assert_eq!(art.attributes["saved_file_size"], 4096);
    assert_eq!(art.attributes["saved_sha256"], "ab".repeat(32));
    assert_eq!(art.attributes["cursor_start"], 12);
    assert_eq!(art.attributes["cursor_end"], 24);
    assert_eq!(art.attributes["content_text"], body);
    assert_eq!(art.attributes["content_length"], body.encode_utf16().count());
    assert_eq!(art.attributes["unsaved_chunk_count"], 1);
    assert_eq!(
        art.attributes["unsaved_chunks"][0]["added_text"],
        "Added after save"
    );
    assert_eq!(art.attributes["user_profile"], "Alice");
    assert_eq!(art.provenance.parser, PLUGIN_ID);
    assert_eq!(art.provenance.parser_version, PLUGIN_VERSION);
    assert_eq!(art.provenance.sha256.len(), 64);
}

#[test]
fn parses_unsaved_tabstate_and_saved_copy_variants() {
    let dir = TempDir::new().unwrap();
    // Test 24H2 5-byte config variant with .0.bin saved copy suffix
    let copy_path = dir
        .path()
        .join("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.0.bin");
    let text = "Unsaved scratchpad: https://internal.example.local/secret";
    let raw = build_unsaved_tabstate(5, 19, 5, text, &[(57, 2, "s!")]);
    std::fs::write(&copy_path, raw).unwrap();

    let source = "/Users/Bob/AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.0.bin";
    let input = make_input("tab-unsaved-1", copy_path, source);
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();

    let stats = parse_input(&input, &ParserConfig::default(), &cancelled, &mut sink).unwrap();
    assert_eq!(stats.artifacts, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.sensitivity, "private");
    assert_eq!(art.timestamp, None);
    assert_eq!(art.attributes["is_saved_file"], false);
    assert_eq!(art.attributes["state_kind"], "saved_copy");
    assert_eq!(art.attributes["copy_index"], 0);
    assert_eq!(
        art.attributes["tab_guid"],
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    );
    assert_eq!(art.attributes["content_text"], text);
    assert_eq!(art.attributes["unsaved_chunks"][0]["deletion_count"], 2);
    assert_eq!(art.attributes["unsaved_chunks"][0]["added_text"], "s!");
    assert_eq!(art.attributes["user_profile"], "Bob");
}

#[test]
fn empty_unsaved_tab_has_normal_sensitivity_and_bounds_large_content() {
    let dir = TempDir::new().unwrap();
    let empty_path = dir.path().join("empty.bin");
    let raw_empty = build_unsaved_tabstate(0, 0, 4, "", &[]);
    std::fs::write(&empty_path, raw_empty).unwrap();

    let input = make_input("tab-empty", empty_path, "TabState/empty.bin");
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    parse_input(&input, &ParserConfig::default(), &cancelled, &mut sink).unwrap();
    assert_eq!(sink.artifacts[0].sensitivity, "normal");
    assert_eq!(sink.artifacts[0].attributes["content_text"], "");
    assert_eq!(sink.artifacts[0].attributes["content_length"], 0);

    // Large content (> 64 KiB) is bounded cleanly
    let large_text = "A".repeat(MAX_CONTENT_TEXT_BYTES + 2048);
    let large_path = dir.path().join("large.bin");
    let raw_large = build_unsaved_tabstate(0, 0, 4, &large_text, &[]);
    std::fs::write(&large_path, raw_large).unwrap();
    let input_large = make_input("tab-large", large_path, "TabState/large.bin");
    let mut sink_large = CollectingSink::default();
    let stats = parse_input(
        &input_large,
        &ParserConfig::default(),
        &cancelled,
        &mut sink_large,
    )
    .unwrap();
    assert!(stats.truncated);
    let text_val = sink_large.artifacts[0].attributes["content_text"]
        .as_str()
        .unwrap();
    assert_eq!(text_val.len(), MAX_CONTENT_TEXT_BYTES);
    assert_eq!(
        sink_large.artifacts[0].attributes["content_length"],
        large_text.len()
    );
    assert_eq!(sink_large.artifacts[0].attributes["content_truncated"], true);
}

#[test]
fn rejects_non_np_magic_and_windowstate_sequence() {
    let dir = TempDir::new().unwrap();
    let bad_magic = dir.path().join("notnp.bin");
    std::fs::write(&bad_magic, b"ZZ\x00\x00hello").unwrap();

    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &make_input("bad-1", bad_magic, "TabState/notnp.bin"),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));

    let window_state = dir.path().join("window.bin");
    std::fs::write(&window_state, b"NP\x04\x01\x00\x00\x00\x00").unwrap();
    let err2 = parse_input(
        &make_input("bad-2", window_state, "WindowState/window.bin"),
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
    let tab_path = dir
        .path()
        .join("12345678-1234-1234-1234-1234567890ab.1.bin");
    let raw = build_unsaved_tabstate(0, 5, 4, "hello notepad", &[]);
    std::fs::write(&tab_path, raw).unwrap();

    let bad_path = dir.path().join("bad.bin");
    std::fs::write(&bad_path, b"NOT_NP").unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-windows-notepad-tabstate");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        let frames = [
            json!({"type": "start", "protocol": "martyrdom.plugin/v99", "run_id": "r0"}),
            json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r1"}),
            json!({
                "type": "input",
                "input_id": "in-1",
                "staged_path": tab_path,
                "metadata": {"source_path": "C:\\Users\\Alice\\AppData\\Local\\Packages\\Microsoft.WindowsNotepad_8wekyb3d8bbwe\\LocalState\\TabState\\12345678-1234-1234-1234-1234567890ab.1.bin"}
            }),
            json!({
                "type": "input",
                "input_id": "in-bad",
                "staged_path": bad_path,
                "metadata": {"source_path": "TabState/bad.bin"}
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

    let stdout_str = String::from_utf8(output.stdout).unwrap();
    let responses: Vec<Value> = stdout_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    assert_eq!(responses[0]["type"], "error");
    assert_eq!(responses[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(responses[1]["type"], "ready");
    assert_eq!(responses[1]["plugin_version"], PLUGIN_VERSION);

    let artifacts: Vec<&Value> = responses
        .iter()
        .filter(|v| v["type"] == "artifact")
        .collect();
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0]["artifact"]["type"], "windows.notepad_tab");
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["content_text"],
        "hello notepad"
    );
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["state_kind"],
        "saved_copy"
    );
    assert!(responses.iter().any(|v| {
        v["type"] == "error"
            && v["input_id"] == "in-bad"
            && v["code"] == "MALFORMED_INPUT"
            && v["recoverable"] == true
    }));
}
