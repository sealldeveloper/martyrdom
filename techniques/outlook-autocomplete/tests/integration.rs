use std::{
    fs,
    io::{Cursor, Write},
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_outlook_autocomplete::{
    ARTIFACT_TYPE_AUTOCOMPLETE_ENTRY, CollectingSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION,
    ParseConfig, PluginError, parse_input,
    parser::{
        AUTOCOMPLETE_MAGIC, PR_ADDRTYPE, PR_DISPLAY_NAME, PR_EMAIL_ADDRESS, PR_ENTRYID,
        PR_LAST_MODIFICATION_TIME, PR_NICK_NAME_DROPDOWN_DISPLAY_NAME, PR_NICK_NAME_SEND_RICH_INFO,
        PR_NICK_NAME_WEIGHT, PR_SEARCH_KEY, PR_SMTP_ADDRESS, PT_BINARY, PT_BOOLEAN, PT_I8, PT_LONG,
        PT_MV_BINARY, PT_MV_STRING8, PT_MV_UNICODE, PT_STRING8, PT_SYSTIME, PT_UNICODE,
    },
    protocol::run_protocol,
    time::{FILETIME_UNIX_OFFSET_SECONDS, TICKS_PER_SECOND},
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

/// Helper builder for synthetic Outlook NK2 / `Stream_Autocomplete_*.dat` files.
struct AutocompleteBuilder {
    buf: Vec<u8>,
}

impl AutocompleteBuilder {
    fn new(metadata1: u32, metadata2: u32, row_count: u32) -> Self {
        let mut buf = Vec::new();
        buf.extend_from_slice(&AUTOCOMPLETE_MAGIC.to_le_bytes());
        buf.extend_from_slice(&metadata1.to_le_bytes());
        buf.extend_from_slice(&metadata2.to_le_bytes());
        buf.extend_from_slice(&row_count.to_le_bytes());
        Self { buf }
    }

    fn start_row(&mut self, prop_count: u32) {
        self.buf.extend_from_slice(&prop_count.to_le_bytes());
    }

    fn push_entry_header(&mut self, prop_type: u16, prop_id: u16, value_union: [u8; 8]) {
        self.buf.extend_from_slice(&prop_type.to_le_bytes());
        self.buf.extend_from_slice(&prop_id.to_le_bytes());
        self.buf.extend_from_slice(&0u32.to_le_bytes()); // reserved
        self.buf.extend_from_slice(&value_union);
    }

    fn prop_unicode(&mut self, prop_id: u16, text: &str) {
        self.push_entry_header(PT_UNICODE, prop_id, [0u8; 8]);
        let mut encoded = Vec::with_capacity((text.len() + 1) * 2);
        for unit in text.encode_utf16() {
            encoded.extend_from_slice(&unit.to_le_bytes());
        }
        encoded.extend_from_slice(&0u16.to_le_bytes()); // NUL terminator
        self.buf.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        self.buf.extend_from_slice(&encoded);
    }

    fn prop_string8(&mut self, prop_id: u16, raw_bytes: &[u8]) {
        self.push_entry_header(PT_STRING8, prop_id, [0u8; 8]);
        let mut encoded = raw_bytes.to_vec();
        encoded.push(0); // NUL terminator
        self.buf.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        self.buf.extend_from_slice(&encoded);
    }

    fn prop_long(&mut self, prop_id: u16, value: u32) {
        let mut union = [0u8; 8];
        union[0..4].copy_from_slice(&value.to_le_bytes());
        self.push_entry_header(PT_LONG, prop_id, union);
    }

    fn prop_boolean(&mut self, prop_id: u16, value: bool) {
        let mut union = [0u8; 8];
        union[0..2].copy_from_slice(&u16::from(value).to_le_bytes());
        self.push_entry_header(PT_BOOLEAN, prop_id, union);
    }

    fn prop_i8(&mut self, prop_id: u16, value: i64) {
        self.push_entry_header(PT_I8, prop_id, value.to_le_bytes());
    }

    fn prop_systime(&mut self, prop_id: u16, filetime: u64) {
        self.push_entry_header(PT_SYSTIME, prop_id, filetime.to_le_bytes());
    }

    fn prop_binary(&mut self, prop_id: u16, data: &[u8]) {
        self.push_entry_header(PT_BINARY, prop_id, [0u8; 8]);
        self.buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        self.buf.extend_from_slice(data);
    }

    fn prop_mv_unicode(&mut self, prop_id: u16, items: &[&str]) {
        self.push_entry_header(PT_MV_UNICODE, prop_id, [0u8; 8]);
        self.buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
        for item in items {
            let mut encoded = Vec::with_capacity((item.len() + 1) * 2);
            for unit in item.encode_utf16() {
                encoded.extend_from_slice(&unit.to_le_bytes());
            }
            encoded.extend_from_slice(&0u16.to_le_bytes());
            self.buf.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
            self.buf.extend_from_slice(&encoded);
        }
    }

    fn prop_mv_string8(&mut self, prop_id: u16, items: &[&[u8]]) {
        self.push_entry_header(PT_MV_STRING8, prop_id, [0u8; 8]);
        self.buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
        for item in items {
            let mut encoded = item.to_vec();
            encoded.push(0);
            self.buf.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
            self.buf.extend_from_slice(&encoded);
        }
    }

    fn prop_mv_binary(&mut self, prop_id: u16, items: &[&[u8]]) {
        self.push_entry_header(PT_MV_BINARY, prop_id, [0u8; 8]);
        self.buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
        for item in items {
            self.buf.extend_from_slice(&(item.len() as u32).to_le_bytes());
            self.buf.extend_from_slice(item);
        }
    }

    /// Standard 12-byte footer: `extra_info_len = 0` + 8-byte `last_modified` FILETIME.
    fn push_footer_with_trailing_filetime(&mut self, extra_info: &[u8], last_modified: u64) {
        self.buf
            .extend_from_slice(&(extra_info.len() as u32).to_le_bytes());
        self.buf.extend_from_slice(extra_info);
        self.buf.extend_from_slice(&last_modified.to_le_bytes());
    }

    /// Alternate 12-byte/16-byte footer: `extra_info` itself begins with the 8-byte FILETIME.
    fn push_footer_with_embedded_filetime(&mut self, last_modified: u64, unknown_tail: u32) {
        self.buf.extend_from_slice(&12u32.to_le_bytes());
        self.buf.extend_from_slice(&last_modified.to_le_bytes());
        self.buf.extend_from_slice(&unknown_tail.to_le_bytes());
    }

    fn finish(self) -> Vec<u8> {
        self.buf
    }
}

fn filetime_from_unix(unix_secs: i64, subsec_100ns: u32) -> u64 {
    ((i128::from(unix_secs) + FILETIME_UNIX_OFFSET_SECONDS) * TICKS_PER_SECOND
        + i128::from(subsec_100ns)) as u64
}

fn make_input(path: &std::path::Path, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), Value::String(source_path.into()));
    InputMessage {
        input_id: "input-001".into(),
        object_id: Some(json!(42)),
        staged_path: path.to_path_buf(),
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn parses_stream_autocomplete_v12_with_all_mapi_types_and_footer() {
    let temp = TempDir::new().expect("tempdir");
    let file_path = temp
        .path()
        .join("Stream_Autocomplete_0_9876543210ABCDEF9876543210ABCDEF.dat");

    // 2024-05-10T14:30:00Z
    let row0_ts = filetime_from_unix(1_715_351_400, 0);
    // 2024-06-01T08:15:45.25Z
    let footer_ts = filetime_from_unix(1_717_229_745, 2_500_000);

    let mut builder = AutocompleteBuilder::new(0x0000_000C, 0x0000_0001, 2);

    // Row 0: Rich SMTP recipient with PT_UNICODE, PT_LONG, PT_BOOLEAN, PT_I8, PT_BINARY, PT_SYSTIME, PT_MV_UNICODE
    builder.start_row(13);
    builder.prop_unicode(PR_DISPLAY_NAME, "Alice Investigator");
    builder.prop_unicode(PR_ADDRTYPE, "SMTP");
    builder.prop_unicode(PR_EMAIL_ADDRESS, "alice@example.org");
    builder.prop_unicode(PR_SMTP_ADDRESS, "alice@example.org");
    builder.prop_unicode(
        PR_NICK_NAME_DROPDOWN_DISPLAY_NAME,
        "Alice Investigator <alice@example.org>",
    );
    builder.prop_long(PR_NICK_NAME_WEIGHT, 125_000);
    builder.prop_boolean(PR_NICK_NAME_SEND_RICH_INFO, true);
    builder.prop_i8(0x6005, 987_654_321_012);
    builder.prop_binary(PR_SEARCH_KEY, b"SMTP:ALICE@EXAMPLE.ORG\0");
    builder.prop_binary(PR_ENTRYID, &[0x00, 0x00, 0x00, 0x00, 0x81, 0x2B, 0x1F, 0xA4]);
    builder.prop_systime(PR_LAST_MODIFICATION_TIME, row0_ts);
    builder.prop_mv_unicode(0x8001, &["alias1@example.org", "alias2@example.org"]);
    builder.prop_mv_binary(0x8002, &[&[0xAA, 0xBB], &[0xCC]]);

    // Row 1: Exchange EX recipient without row timestamp (falls back to footer FILETIME) + PT_MV_STRING8
    builder.start_row(6);
    builder.prop_unicode(PR_DISPLAY_NAME, "Bob Exchange");
    builder.prop_unicode(PR_ADDRTYPE, "EX");
    builder.prop_unicode(
        PR_EMAIL_ADDRESS,
        "/o=Corp/ou=Exchange Administrative Group/cn=Recipients/cn=bob",
    );
    builder.prop_unicode(PR_SMTP_ADDRESS, "bob@corp.example.com");
    builder.prop_long(PR_NICK_NAME_WEIGHT, 42_000);
    builder.prop_mv_string8(0x8003, &[b"tag-alpha", b"tag-beta"]);

    builder.push_footer_with_trailing_filetime(&[], footer_ts);
    let data = builder.finish();
    fs::write(&file_path, &data).expect("write dat");

    let expected_sha256 = hex::encode(Sha256::digest(&data));
    let input = make_input(
        &file_path,
        r"C:\Users\analyst\AppData\Local\Microsoft\Outlook\RoamCache\Stream_Autocomplete_0_9876543210ABCDEF9876543210ABCDEF.dat",
    );

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("parse_input succeeds");

    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.rows_parsed, 2);
    assert_eq!(stats.warnings, 0);
    assert_eq!(stats.format_version, 12);
    assert_eq!(stats.bytes_read, data.len() as u64);
    assert_eq!(sink.artifacts.len(), 2);

    // Check Row 0
    let a0 = &sink.artifacts[0];
    assert_eq!(a0.artifact_type, ARTIFACT_TYPE_AUTOCOMPLETE_ENTRY);
    assert_eq!(a0.category, "communications");
    assert_eq!(a0.sensitivity, "private");
    assert_eq!(a0.timestamp.as_deref(), Some("2024-05-10T14:30:00Z"));
    assert_eq!(a0.attributes["row_index"], json!(0));
    assert_eq!(a0.attributes["display_name"], json!("Alice Investigator"));
    assert_eq!(a0.attributes["address_type"], json!("SMTP"));
    assert_eq!(a0.attributes["email_address"], json!("alice@example.org"));
    assert_eq!(a0.attributes["smtp_address"], json!("alice@example.org"));
    assert_eq!(
        a0.attributes["dropdown_name"],
        json!("Alice Investigator <alice@example.org>")
    );
    assert_eq!(a0.attributes["weight"], json!(125_000));
    assert_eq!(a0.attributes["send_rich_info"], json!(true));
    assert_eq!(a0.attributes["format_version"], json!(12));
    assert_eq!(
        a0.attributes["search_key_text"],
        json!("SMTP:ALICE@EXAMPLE.ORG")
    );
    assert_eq!(a0.attributes["entry_id_hex"], json!("00000000812b1fa4"));
    assert_eq!(
        a0.attributes["last_modification_time"],
        json!("2024-05-10T14:30:00Z")
    );
    assert_eq!(
        a0.attributes["footer_last_modified"],
        json!("2024-06-01T08:15:45.25Z")
    );
    assert_eq!(
        a0.attributes["timestamp_source"],
        json!("row_last_modification_time")
    );
    assert_eq!(
        a0.attributes["multi_value_properties"]["0x8001"],
        json!(["alias1@example.org", "alias2@example.org"])
    );
    assert_eq!(
        a0.attributes["multi_value_properties"]["0x8002"],
        json!(["aabb", "cc"])
    );
    assert_eq!(a0.provenance.parser, PLUGIN_ID);
    assert_eq!(a0.provenance.parser_version, PLUGIN_VERSION);
    assert_eq!(a0.provenance.format, "outlook_stream_autocomplete");
    assert_eq!(a0.provenance.locator, "row:0");
    assert_eq!(a0.provenance.sha256, expected_sha256);
    assert_eq!(a0.provenance.byte_offset, Some(16));
    assert!(a0.provenance.byte_length.unwrap() > 0);
    assert_eq!(a0.provenance.source_object_id, Some(json!(42)));

    // Check Row 1
    let a1 = &sink.artifacts[1];
    assert_eq!(a1.timestamp.as_deref(), Some("2024-06-01T08:15:45.25Z"));
    assert_eq!(
        a1.attributes["timestamp_source"],
        json!("footer_last_modified")
    );
    assert_eq!(a1.attributes["row_index"], json!(1));
    assert_eq!(a1.attributes["address_type"], json!("EX"));
    assert_eq!(a1.attributes["smtp_address"], json!("bob@corp.example.com"));
    assert_eq!(a1.attributes["weight"], json!(42_000));
    assert_eq!(
        a1.attributes["multi_value_properties"]["0x8003"],
        json!(["tag-alpha", "tag-beta"])
    );
    assert_eq!(a1.provenance.locator, "row:1");
}

#[test]
fn parses_legacy_nk2_v10_with_string8_cp1252_and_embedded_footer_filetime() {
    let temp = TempDir::new().expect("tempdir");
    let file_path = temp.path().join("Outlook.NK2");

    // 2012-03-15T10:00:00Z
    let footer_ts = filetime_from_unix(1_331_805_600, 0);

    let mut builder = AutocompleteBuilder::new(0x0000_000A, 0x0000_0000, 1);
    builder.start_row(5);
    // Windows-1252 bytes: "Ren\xE9 \x80" -> "René €"
    builder.prop_string8(PR_DISPLAY_NAME, b"Ren\xE9 \x80");
    builder.prop_string8(PR_ADDRTYPE, b"SMTP");
    builder.prop_string8(PR_EMAIL_ADDRESS, b"rene@legacy.example");
    builder.prop_string8(PR_NICK_NAME_DROPDOWN_DISPLAY_NAME, b"Ren\xE9");
    builder.prop_long(PR_NICK_NAME_WEIGHT, 7_500);
    builder.push_footer_with_embedded_filetime(footer_ts, 0x0000_0001);

    let data = builder.finish();
    fs::write(&file_path, &data).expect("write nk2");

    let input = make_input(
        &file_path,
        r"C:\Users\legacy\AppData\Roaming\Microsoft\Outlook\Outlook.NK2",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("parse nk2");

    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.format_version, 10);
    assert_eq!(stats.warnings, 0);
    let art = &sink.artifacts[0];
    assert_eq!(art.provenance.format, "outlook_nk2");
    assert_eq!(art.attributes["display_name"], json!("René €"));
    assert_eq!(art.attributes["email_address"], json!("rene@legacy.example"));
    assert_eq!(art.attributes["dropdown_name"], json!("René"));
    assert_eq!(art.attributes["weight"], json!(7_500));
    assert_eq!(art.attributes["format_version"], json!(10));
    assert_eq!(art.timestamp.as_deref(), Some("2012-03-15T10:00:00Z"));
}

#[test]
fn rejects_bad_magic_truncated_rows_and_excessive_counts() {
    let temp = TempDir::new().expect("tempdir");

    // 1. Bad magic
    let bad_magic = temp.path().join("bad.nk2");
    let mut bytes = vec![0xEF, 0xBE, 0xAD, 0xDE];
    bytes.extend_from_slice(&[0u8; 16]);
    fs::write(&bad_magic, &bytes).unwrap();
    let err = parse_input(
        &make_input(&bad_magic, "bad.nk2"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));
    assert_eq!(err.code(), "MALFORMED_EVIDENCE");

    // 2. Truncated row (declares 1 row with 2 properties, truncated mid-string)
    let truncated = temp.path().join("Stream_Autocomplete_0_trunc.dat");
    let mut builder = AutocompleteBuilder::new(0x0C, 0x01, 1);
    builder.start_row(2);
    builder.prop_unicode(PR_DISPLAY_NAME, "Partial User");
    let mut raw = builder.finish();
    raw.truncate(raw.len() - 6); // chop off tail of UTF-16 string and missing 2nd property
    fs::write(&truncated, &raw).unwrap();
    let err = parse_input(
        &make_input(&truncated, "Stream_Autocomplete_0_trunc.dat"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));

    // 3. Excessive row_count (> 50_000)
    let excessive_rows = temp.path().join("excessive_rows.nk2");
    let raw = AutocompleteBuilder::new(0x0C, 0x01, 50_001).finish();
    fs::write(&excessive_rows, &raw).unwrap();
    let err = parse_input(
        &make_input(&excessive_rows, "excessive_rows.nk2"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));
    assert!(err.to_string().contains("50001"));

    // 4. Excessive prop_count (> 1_024)
    let excessive_props = temp.path().join("excessive_props.nk2");
    let mut builder = AutocompleteBuilder::new(0x0C, 0x01, 1);
    builder.start_row(1_025);
    fs::write(&excessive_props, builder.finish()).unwrap();
    let err = parse_input(
        &make_input(&excessive_props, "excessive_props.nk2"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));
    assert!(err.to_string().contains("1025"));
}

#[test]
fn truncated_footer_emits_warning_without_dropping_valid_rows() {
    let temp = TempDir::new().expect("tempdir");
    let path = temp.path().join("Stream_Autocomplete_0_warn.dat");
    let mut builder = AutocompleteBuilder::new(0x0C, 0x01, 1);
    builder.start_row(1);
    builder.prop_unicode(PR_EMAIL_ADDRESS, "kept@example.com");
    let mut data = builder.finish();
    // Append a footer claiming extra_info_len = 500 when only 2 bytes follow.
    data.extend_from_slice(&500u32.to_le_bytes());
    data.extend_from_slice(&[0x01, 0x02]);
    fs::write(&path, &data).unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input(&path, "Stream_Autocomplete_0_warn.dat"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("valid rows preserved despite truncated footer");

    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.warnings, 1);
    assert_eq!(
        sink.warnings[0].code,
        "OUTLOOK_AUTOCOMPLETE_TRUNCATED_FOOTER"
    );
    assert_eq!(
        sink.artifacts[0].attributes["email_address"],
        json!("kept@example.com")
    );
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_and_directories() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().expect("tempdir");
    let target = temp.path().join("real.nk2");
    let mut builder = AutocompleteBuilder::new(0x0A, 0x01, 0);
    builder.push_footer_with_trailing_filetime(&[], filetime_from_unix(1_700_000_000, 0));
    fs::write(&target, builder.finish()).unwrap();

    let link = temp.path().join("link.nk2");
    symlink(&target, &link).expect("create symlink");

    let err = parse_input(
        &make_input(&link, "link.nk2"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::UnsupportedInput(_)));
    assert_eq!(err.code(), "UNSUPPORTED_INPUT");

    let dir_err = parse_input(
        &make_input(temp.path(), "dir"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(dir_err, PluginError::UnsupportedInput(_)));
}

#[test]
fn respects_cancellation_flag() {
    let temp = TempDir::new().expect("tempdir");
    let path = temp.path().join("cancel.nk2");
    let mut builder = AutocompleteBuilder::new(0x0C, 0x01, 1);
    builder.start_row(1);
    builder.prop_unicode(PR_DISPLAY_NAME, "Never Emitted");
    fs::write(&path, builder.finish()).unwrap();

    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &make_input(&path, "cancel.nk2"),
        ParseConfig::default(),
        cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert_eq!(err.code(), "CANCELLED");
    assert!(sink.artifacts.is_empty());
}

#[test]
fn jsonl_protocol_handles_start_input_errors_cancellation_and_finish() {
    let temp = TempDir::new().expect("tempdir");
    let valid_path = temp.path().join("Stream_Autocomplete_0_proto.dat");
    let mut builder = AutocompleteBuilder::new(0x0C, 0x01, 1);
    builder.start_row(3);
    builder.prop_unicode(PR_DISPLAY_NAME, "Carol Protocol");
    builder.prop_unicode(PR_EMAIL_ADDRESS, "carol@protocol.test");
    builder.prop_long(PR_NICK_NAME_WEIGHT, 99);
    fs::write(&valid_path, builder.finish()).unwrap();

    let bad_path = temp.path().join("corrupt.nk2");
    fs::write(&bad_path, b"NOT_NK2_HEADER_AT_ALL").unwrap();

    // Session 1: input before start -> protocol error, then valid start, valid input, corrupt input, finish.
    let script = format!(
        "{}\n{}\n{}\n{}\n{}\n",
        json!({"type": "input", "input_id": "pre-start", "staged_path": valid_path}),
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "run-1", "config": {}}),
        json!({
            "type": "input",
            "input_id": "in-valid",
            "object_id": 7,
            "staged_path": valid_path,
            "metadata": {"source_path": "C:/Users/u/AppData/Local/Microsoft/Outlook/RoamCache/Stream_Autocomplete_0_proto.dat"}
        }),
        json!({"type": "input", "input_id": "in-bad", "staged_path": bad_path}),
        json!({"type": "finish"}),
    );

    let mut out = Vec::new();
    run_protocol(Cursor::new(script.into_bytes()), &mut out).expect("protocol run succeeds");
    let frames: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSONL frame"))
        .collect();

    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[0]["input_id"], "pre-start");

    assert_eq!(frames[1]["type"], "ready");
    assert_eq!(frames[1]["plugin_version"], PLUGIN_VERSION);

    let artifact_frame = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "in-valid")
        .expect("artifact emitted");
    assert_eq!(
        artifact_frame["artifact"]["type"],
        ARTIFACT_TYPE_AUTOCOMPLETE_ENTRY
    );
    assert_eq!(
        artifact_frame["artifact"]["attributes"]["email_address"],
        "carol@protocol.test"
    );

    let valid_complete = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "in-valid")
        .expect("valid complete frame");
    assert_eq!(valid_complete["stats"]["artifacts"], 1);

    let bad_error = frames
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "in-bad")
        .expect("bad error frame");
    assert_eq!(bad_error["code"], "MALFORMED_EVIDENCE");
    assert_eq!(bad_error["recoverable"], true);

    let bad_complete = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "in-bad")
        .expect("bad complete frame");
    assert_eq!(bad_complete["stats"]["cancelled"], false);

    // Session 2: Cancel command before input yields CANCELLED.
    let cancel_script = format!(
        "{}\n{}\n{}\n{}\n",
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "run-cancel", "config": {}}),
        json!({"type": "cancel"}),
        json!({"type": "input", "input_id": "in-cancelled", "staged_path": valid_path}),
        json!({"type": "finish"}),
    );
    let mut cancel_out = Vec::new();
    run_protocol(Cursor::new(cancel_script.into_bytes()), &mut cancel_out)
        .expect("cancel protocol run");
    let cancel_frames: Vec<Value> = String::from_utf8(cancel_out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let cancel_err = cancel_frames
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "in-cancelled")
        .expect("cancelled error frame");
    assert_eq!(cancel_err["code"], "CANCELLED");
    let cancel_complete = cancel_frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "in-cancelled")
        .expect("cancelled complete frame");
    assert_eq!(cancel_complete["stats"]["cancelled"], true);
}

#[test]
fn compiled_binary_executes_jsonl_protocol_over_stdio() {
    let temp = TempDir::new().expect("tempdir");
    let path = temp.path().join("Stream_Autocomplete_0_bin.dat");
    let mut builder = AutocompleteBuilder::new(0x0C, 0x01, 1);
    builder.start_row(2);
    builder.prop_unicode(PR_DISPLAY_NAME, "Binary Test");
    builder.prop_unicode(PR_SMTP_ADDRESS, "bin@example.net");
    fs::write(&path, builder.finish()).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-outlook-autocomplete"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        writeln!(
            stdin,
            "{}",
            json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "bin-run", "config": {}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"type": "input", "input_id": "bin-in-1", "staged_path": path})
        )
        .unwrap();
        writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    }

    let output = child.wait_with_output().expect("wait child");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let frames: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSONL output"))
        .collect();
    assert_eq!(frames[0]["type"], "ready");
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "artifact" && f["artifact"]["attributes"]["smtp_address"] == "bin@example.net")
    );
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "complete" && f["input_id"] == "bin-in-1" && f["stats"]["artifacts"] == 1)
    );
}

#[test]
fn rejects_oversized_input_and_invalid_protocol_or_config() {
    let temp = TempDir::new().expect("tempdir");
    let path = temp.path().join("big.nk2");
    let mut builder = AutocompleteBuilder::new(0x0C, 0x01, 1);
    builder.start_row(1);
    builder.prop_unicode(PR_DISPLAY_NAME, "Oversized test recipient");
    fs::write(&path, builder.finish()).unwrap();

    let cfg = ParseConfig {
        max_input_bytes: 32,
        ..ParseConfig::default()
    };
    let err = parse_input(
        &make_input(&path, "big.nk2"),
        cfg,
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::InputTooLarge { .. }));
    assert_eq!(err.code(), "INPUT_TOO_LARGE");

    // Unsupported protocol + unknown config key
    let script = format!(
        "{}\n{}\n{}\n",
        json!({"type": "start", "protocol": "martyrdom.plugin/v99", "run_id": "r1", "config": {}}),
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r2", "config": {"bogus": 1}}),
        json!({"type": "finish"}),
    );
    let mut out = Vec::new();
    run_protocol(Cursor::new(script.into_bytes()), &mut out).expect("protocol completes");
    let frames: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[1]["type"], "error");
    assert_eq!(frames[1]["code"], "INVALID_CONFIG");
}
