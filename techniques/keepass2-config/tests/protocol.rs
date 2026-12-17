use std::{fs, io::Cursor};
use serde_json::{Value, json};

#[cfg(unix)]
#[test]
fn jsonl_emits_only_sensitive_local_mru_reference() {
    let staged = tempfile::NamedTempFile::new().unwrap();
    fs::write(staged.path(), b"<Configuration><Application><MostRecentlyUsed><Items><ConnectionInfo><Path>C:/Users/Alice/private.kdbx</Path><UserName>CANARY_USERNAME</UserName><Password>CANARY_PASSWORD</Password></ConnectionInfo></Items></MostRecentlyUsed></Application><Defaults><KeySources><Association><DatabasePath>CANARY_KEYFILE</DatabasePath></Association></KeySources></Defaults></Configuration>").unwrap();
    let commands = format!("{}\n{}\n{}\n",
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
        json!({"type":"input","input_id":"item-1","staged_path":staged.path(),"metadata":{"source_path":"Users/Alice/AppData/Roaming/KeePass/KeePass.config.xml"}}),
        json!({"type":"finish"}));
    let mut output = Vec::new();
    martyrdom_keepass2_config::protocol::run_protocol(Cursor::new(commands.into_bytes()), &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    let records: Vec<Value> = text.lines().map(|line| serde_json::from_str(line).expect("JSONL only")).collect();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0]["type"], "ready");
    assert_eq!(records[1]["type"], "artifact");
    assert_eq!(records[1]["artifact"]["type"], "security.keepass2_recent_vault");
    assert_eq!(records[1]["artifact"]["sensitivity"], "sensitive");
    assert_eq!(records[1]["artifact"]["attributes"]["vault_existence_assessed"], false);
    assert_eq!(records[1]["artifact"]["attributes"]["vault_opened"], false);
    assert_eq!(records[2]["type"], "complete");
    assert_eq!(records[2]["stats"]["artifacts"], 1);
    for canary in ["CANARY_USERNAME", "CANARY_PASSWORD", "CANARY_KEYFILE"] { assert!(!text.contains(canary)); }
}

#[cfg(unix)]
#[test]
fn wrong_source_errors_without_payload_or_completion() {
    let staged = tempfile::NamedTempFile::new().unwrap();
    fs::write(staged.path(), b"<Configuration><Application><MostRecentlyUsed><Items><ConnectionInfo><Path>C:/CANARY_VAULT.kdbx</Path></ConnectionInfo></Items></MostRecentlyUsed></Application></Configuration>").unwrap();
    let commands = format!("{}\n{}\n{}\n",
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
        json!({"type":"input","input_id":"item-1","staged_path":staged.path(),"metadata":{"source_path":"Program Files/KeePass Password Safe 2/KeePass.config.xml"}}),
        json!({"type":"finish"}));
    let mut output = Vec::new();
    assert!(martyrdom_keepass2_config::protocol::run_protocol(Cursor::new(commands.into_bytes()), &mut output).is_err());
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("UNSUPPORTED_INPUT"));
    assert!(!text.contains("CANARY_VAULT") && !text.contains("Program Files") && !text.contains("\"type\":\"artifact\"") && !text.contains("\"type\":\"complete\""));
}

#[test]
fn cancellation_and_output_caps_fail_closed() {
    let mut output = Vec::new();
    let commands = format!("{}\n{}\n{}\n",
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
        json!({"type":"cancel"}), json!({"type":"finish"}));
    assert!(martyrdom_keepass2_config::protocol::run_protocol(Cursor::new(commands.into_bytes()), &mut output).is_err());
    assert!(!String::from_utf8(output).unwrap().contains("\"type\":\"complete\""));
    let commands = format!("{}\n{}\n", json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}), json!({"type":"finish"}));
    let mut output = Vec::new();
    assert!(martyrdom_keepass2_config::protocol::run_protocol_with_limit(Cursor::new(commands.into_bytes()), &mut output, 1).is_err());
    assert!(output.is_empty());
}
