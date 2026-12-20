#![cfg(unix)]
//! Synthetic Dropbox info.json fixtures model Dropbox's public documented JSON
//! format; these fixtures are not a captured account or forensic disk image.
use std::io::Cursor;
use martyrdom_dropbox_profile::protocol::run_protocol;
use serde_json::{Value, json};

fn inspect_with_config(content: &[u8], source: &str, companions: Vec<String>, config: Value) -> (Result<(), String>, Vec<Value>) {
    let temp = tempfile::tempdir().unwrap();
    let staged = temp.path().join("staged-opaque");
    std::fs::write(&staged, content).unwrap();
    let commands = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"fixture","config":config}),
        json!({"type":"input","input_id":"synthetic","staged_path":staged,"companions":companions,
            "metadata":{"source_path":source,"size":content.len()}}), json!({"type":"finish"})];
    let stream = commands.iter().map(|value| format!("{value}\n")).collect::<String>();
    let mut result = Vec::new();
    let outcome = run_protocol(Cursor::new(stream.into_bytes()), &mut result).map_err(|e| e.code().to_owned());
    (outcome, String::from_utf8(result).unwrap().lines().map(|line| serde_json::from_str(line).unwrap()).collect())
}

fn inspect(content: &[u8], source: &str, companions: Vec<String>) -> (Result<(), String>, Vec<Value>) {
    inspect_with_config(content, source, companions, json!({}))
}

#[test]
fn official_illustrative_personal_business_shapes_emit_bounded_private_sync_roots() {
    let source = "Users/test/AppData/Local/Dropbox/info.json";
    let document = br#"{"personal":{"path":"/Users/test/Dropbox (Personal)","host":123456789,"is_team":false,"subscription_type":"Basic","token":"NEVER_COPY_PRIVATE_SECRET"},"business":{"path":"/Users/test/Dropbox (Business)","host":987654321,"is_team":true,"subscription_type":"Business"}}"#;
    let (status, frames) = inspect(document, source, vec![]);
    status.unwrap();
    assert_eq!(frames.iter().map(|f| f["type"].as_str().unwrap()).collect::<Vec<_>>(), ["ready","artifact","artifact","complete"]);
    assert_eq!(frames[1]["artifact"]["type"], "cloud.dropbox_sync_root");
    assert_eq!(frames[1]["artifact"]["attributes"]["account_type"], "personal");
    assert_eq!(frames[1]["artifact"]["attributes"]["local_sync_path"], "/Users/test/Dropbox (Personal)");
    assert!(frames[1]["artifact"]["attributes"].get("host_id").is_none());
    assert!(!serde_json::to_string(&frames).unwrap().contains("123456789"));
    assert_eq!(frames[1]["artifact"]["attributes"]["synced_contents_assessed"], false);
    assert_eq!(frames[2]["artifact"]["provenance"]["recordPath"], "/business");
    assert_eq!(frames[3]["stats"]["artifacts"], 2);
    assert_eq!(frames[3]["stats"]["bytes_read"], document.len());
    let serialized = serde_json::to_string(&frames).unwrap();
    assert!(!serialized.contains("NEVER_COPY_PRIVATE_SECRET"));
    assert!(!serialized.contains("token"));
}

#[test]
fn accepts_only_exact_native_windows_mac_and_linux_profile_paths() {
    let doc = br#"{"personal":{"path":"C:\\Users\\test\\Dropbox"}}"#;
    for native in ["C:\\Users\\test\\AppData\\Roaming\\Dropbox\\info.json",
        "/Users/test/AppData/Local/Dropbox/info.json",
        "Users/test/AppData/Local/Dropbox/info.json",
        "/Users/test/.dropbox/info.json", "Users/test/.dropbox/info.json",
        "/home/test/.dropbox/info.json", "home/test/.dropbox/info.json"] {
        let (status, frames) = inspect(doc, native, vec![]);
        status.unwrap();
        assert!(frames.iter().any(|f| f["type"] == "artifact"), "{native}: {frames:?}");
    }
    for invalid in ["/tmp/Dropbox/info.json", "/Users/test/AppData/Local/Dropbox/instance1/info.json",
        "/Users/test/AppData/Local/Dropbox/../Dropbox/info.json", "/Users/test/.dropbox/Info.json",
        "/Users/test/.dropbox/info.json/other", "Users/test/.dropbox/info.json/", "\\\\server\\Users\\test\\Dropbox\\info.json"] {
        let (status, frames) = inspect(doc, invalid, vec![]);
        status.unwrap();
        assert_eq!(frames[1]["code"], "UNSUPPORTED_DROPBOX_SOURCE", "{invalid}");
        assert_eq!(frames[2]["stats"]["artifacts"], 0);
    }
}

#[test]
fn duplicate_nested_keys_malformed_and_unknown_schema_cannot_emit_partial_results() {
    for (doc, expected) in [
        (r#"{"personal":{"path":"/good","path":"/secret"}}"#, "DUPLICATE_DROPBOX_KEY"),
        (r#"{"personal":{"path":"/good"},"unknown":{"secret":1,"secret":2}}"#, "DUPLICATE_DROPBOX_KEY"),
        (r#"{"personal":{"path":"/good"},"personal":{"path":"/secret"}}"#, "DUPLICATE_DROPBOX_KEY"),
        (r#"{"personal":{"path":"/good"},"business":{"path":"/bad/../path"}}"#, "UNKNOWN_DROPBOX_SCHEMA"),
        (r#"{"personal":{"path":"/good"},"business":{"path":"relative"}}"#, "UNKNOWN_DROPBOX_SCHEMA"),
        (r#"{"personal":{"path":"/good"},"business":{"path":"/secret\npath"}}"#, "UNKNOWN_DROPBOX_SCHEMA"),
        (r#"{"personal":{"path":"/good","host":1.25}}"#, "UNKNOWN_DROPBOX_SCHEMA"),
        (r#"{"unrecognized":{"path":"/good"}}"#, "UNKNOWN_DROPBOX_SCHEMA"),
        (r#"{"personal":{"path":"/good"}"#, "MALFORMED_DROPBOX_INFO"),
    ] {
        let (status, frames) = inspect(doc.as_bytes(), "home/test/.dropbox/info.json", vec![]);
        status.unwrap();
        assert_eq!(frames[1]["code"], expected, "{doc}");
        assert_eq!(frames[2]["stats"]["artifacts"], 0);
        assert!(!serde_json::to_string(&frames).unwrap().contains("secret"));
    }
}

#[test]
fn rejects_companions_and_oversized_file_fatally_without_completion() {
    let (status, frames) = inspect(br#"{"personal":{"path":"/home/test/Dropbox"}}"#,
        "home/test/.dropbox/info.json", vec!["/private/companion".into()]);
    assert_eq!(status.unwrap_err(), "UNSUPPORTED_INPUT");
    assert_eq!(frames.last().unwrap()["code"], "UNSUPPORTED_INPUT");
    assert!(!frames.iter().any(|frame| frame["type"] == "complete"));
    let (status, frames) = inspect_with_config(
        &vec![b'x';65537],
        "home/test/.dropbox/info.json",
        vec![],
        json!({"maxInputBytes": 65536}),
    );
    assert_eq!(status.unwrap_err(), "INPUT_LIMIT");
    assert_eq!(frames.last().unwrap()["code"], "INPUT_LIMIT");
}

#[test]
fn protocol_never_renders_untrusted_metadata_or_paths_in_errors() {
    let commands = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"synthetic","config":{"extractTokens":true}}),
        json!({"type":"input","input_id":"x","staged_path":"/PRIVATE_PATH_SENTINEL"})];
    let stream = commands.iter().map(|frame| format!("{frame}\n")).collect::<String>();
    let mut output = Vec::new();
    assert!(run_protocol(Cursor::new(stream.into_bytes()), &mut output).is_err());
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("INVALID_CONFIG"));
    assert!(!text.contains("PRIVATE_PATH_SENTINEL"));
    assert!(!text.contains("extractTokens"));
}
