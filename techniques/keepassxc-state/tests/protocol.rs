use std::{fs, io::Cursor};
use serde_json::{Value, json};

#[cfg(unix)]
#[test]
fn jsonl_emits_only_allowlisted_sensitive_locator_and_no_keyfile_values() {
    let staged = tempfile::NamedTempFile::new().unwrap();
    fs::write(staged.path(), b"[General]\nLastActiveDatabase=/home/example/Vault.kdbx\nLastKeyFiles=NEVER_EXPORT_TEST_SECRET\nLastDatabases=@Variant(ANOTHER_SECRET)\n").unwrap();
    let command = format!("{}\n{}\n{}\n",
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
        json!({"type":"input","input_id":"item-1","staged_path":staged.path(),"metadata":{"source_path":"home/example/.local/state/keepassxc/keepassxc.ini"}}),
        json!({"type":"finish"}));
    let mut output = Vec::new();
    martyrdom_keepassxc_state::protocol::run_protocol(Cursor::new(command.into_bytes()), &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    let records: Vec<Value> = text.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    assert_eq!(records[0]["type"], "ready");
    assert_eq!(records[1]["type"], "warning");
    assert_eq!(records[1]["code"], "UNSUPPORTED_QSTRINGLIST");
    assert_eq!(records[2]["type"], "artifact");
    assert_eq!(records[2]["artifact"]["type"], "security.keepassxc_recent_vault");
    assert_eq!(records[2]["artifact"]["sensitivity"], "sensitive");
    assert_eq!(records[2]["artifact"]["attributes"]["vault_existence_assessed"], false);
    assert_eq!(records[3]["type"], "complete");
    assert_eq!(records[3]["stats"]["artifacts"], 1);
    assert!(!text.contains("NEVER_EXPORT_TEST_SECRET") && !text.contains("ANOTHER_SECRET"));
}

#[cfg(unix)]
#[test]
fn unsupported_source_fails_closed_without_echoing_payload() {
    let staged = tempfile::NamedTempFile::new().unwrap();
    fs::write(staged.path(), b"[General]\nLastActiveDatabase=/home/example/PRIVATE_VAULT_PATH.kdbx\n").unwrap();
    let command = format!("{}\n{}\n{}\n",
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
        json!({"type":"input","input_id":"item-1","staged_path":staged.path(),"metadata":{"source_path":"tmp/other/keepassxc.ini"}}),
        json!({"type":"finish"}));
    let mut output = Vec::new();
    assert!(martyrdom_keepassxc_state::protocol::run_protocol(Cursor::new(command.into_bytes()), &mut output).is_err());
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("UNSUPPORTED_INPUT"));
    assert!(!text.contains("PRIVATE_VAULT_PATH") && !text.contains("tmp/other") && !text.contains("\"type\":\"artifact\""));
}
