use std::{sync::{Arc, atomic::AtomicBool}, fs};
use martyrdom_cloud_sync::{CollectingSink, InputMessage, ParseConfig, PluginError, parse_input};
use serde_json::{Map, Value};
use tempfile::tempdir;

fn input(path: std::path::PathBuf, source: &str) -> InputMessage {
    let mut metadata = Map::new(); metadata.insert("source_path".into(), Value::String(source.into()));
    InputMessage { input_id: "one".into(), object_id: None, staged_path: path, companions: vec![], metadata }
}
fn parse(input: &InputMessage, config: ParseConfig) -> Result<CollectingSink, PluginError> {
    let mut sink = CollectingSink::default();
    parse_input(input, config, Arc::new(AtomicBool::new(false)), &mut sink)?; Ok(sink)
}
#[test]
fn two_accounts_keep_only_allowlisted_metadata_and_precise_provenance() {
    let dir = tempdir().unwrap(); let file = dir.path().join("info.json");
    fs::write(&file, r#"{"personal":{"path":"/Users/alice/Dropbox","host":123,"subscription_type":"Basic","is_team":false,"email":"SECRET@example.org","token":"NEVER_EMIT"},"business":{"path":"/Users/alice/Work","host":"456","is_team":true,"subscription_type":"SECRET_TIER","nested":{"access_token":"NEVER_EMIT"}},"other":{"password":"NEVER_EMIT"}}"#).unwrap();
    let sink = parse(&input(file.clone(), "/Users/alice/.dropbox/info.json"), ParseConfig::default()).unwrap();
    assert_eq!(sink.artifacts.len(), 2);
    assert_eq!(parse(&input(file, "/root/.dropbox/info.json"), ParseConfig::default()).unwrap().artifacts.len(), 2);
    assert_eq!(sink.artifacts[0].provenance.json_pointer, "/personal");
    assert_eq!(sink.artifacts[1].provenance.json_pointer, "/business");
    assert_eq!(sink.artifacts[0].attributes["host_id"], "123");
    assert_eq!(sink.artifacts[0].attributes["sync_activity_claim"], false);
    assert!(sink.artifacts[0].timestamp.is_none());
    let output = serde_json::to_string(&sink.artifacts).unwrap();
    for secret in ["SECRET@example.org", "NEVER_EMIT", "SECRET_TIER", "access_token"] { assert!(!output.contains(secret)); }
}
#[test]
fn windows_path_and_invalid_paths_fail_closed() {
    let dir = tempdir().unwrap(); let file = dir.path().join("info.json");
    fs::write(&file, r#"{"personal":{"path":"C:\\Users\\Alice\\Dropbox","host":"a bad host","email":"leak@example.org"}}"#).unwrap();
    let sink = parse(&input(file.clone(), r"C:\Users\Alice\AppData\Roaming\Dropbox\info.json"), ParseConfig::default()).unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["root_path"], r"C:\Users\Alice\Dropbox");
    assert_eq!(parse(&input(file.clone(), r"C:\Users\Alice\AppData\Local\Dropbox\info.json"), ParseConfig::default()).unwrap().artifacts.len(), 1);
    assert!(sink.artifacts[0].attributes.get("host_id").is_none());
    for path in ["/Users/alice/Downloads/info.json", "/Users/alice/.dropbox/../info.json", "/Users/alice/Dropbox/info.json", "/Users/alice/.dropbox/other.json", "/tmp/.dropbox/info.json", "/tmp/alice/.dropbox/info.json", "relative/Users/alice/.dropbox/info.json", "/other/Users/alice/.dropbox/info.json", "D:/other/Users/Alice/AppData/Local/Dropbox/info.json", "C:/Users/Alice/AppData/Local/Dropbox/child/info.json"] {
        assert!(matches!(parse(&input(file.clone(), path), ParseConfig::default()), Err(PluginError::UnsupportedInput(_))), "{path}");
    }
}
#[test]
fn malformed_and_oversized_inputs_reject_without_leak() {
    let dir = tempdir().unwrap(); let file = dir.path().join("info.json");
    fs::write(&file, b"{NEVER_EMIT").unwrap();
    let source = "/Users/alice/.dropbox/info.json";
    let err = parse(&input(file.clone(), source), ParseConfig::default()).unwrap_err();
    assert_eq!(err.code(), "MALFORMED_INPUT"); assert!(!err.to_string().contains("NEVER_EMIT"));
    fs::write(&file, vec![b'x'; 1025]).unwrap();
    assert!(matches!(parse(&input(file.clone(), source), ParseConfig { max_input_bytes: 1024, ..ParseConfig::default() }), Err(PluginError::InputTooLarge { .. })));
    fs::write(&file, vec![b'x'; 1024 * 1024 + 1]).unwrap();
    assert!(matches!(parse(&input(file, source), ParseConfig::default()), Err(PluginError::InputTooLarge { limit: 1048576, .. })));
}
#[test]
fn legacy_host_db_recovers_only_second_line_root() {
    let dir = tempdir().unwrap(); let file = dir.path().join("host.db");
    fs::write(&file, b"0123456789abcdef0123456789abcdef01234567\r\nQzpcVXNlcnNcY2xvdWRcRHJvcGJveA==\r\n").unwrap();
    for source in ["/Users/alice/.dropbox/host.db", "/home/alice/.dropbox/host.db", r"C:\Users\alice\AppData\Local\Dropbox\host.db"] {
        let sink = parse(&input(file.clone(), source), ParseConfig::default()).unwrap();
        assert_eq!(sink.artifacts.len(), 1);
        let artifact = &sink.artifacts[0];
        assert_eq!(artifact.attributes["root_path"], r"C:\Users\cloud\Dropbox");
        assert_eq!(artifact.attributes["source_line"], 2);
        assert_eq!(artifact.attributes["sync_activity_claim"], false);
        assert_eq!(artifact.provenance.format, "dropbox-legacy-host-db");
        assert!(artifact.provenance.json_pointer.is_empty());
        assert!(artifact.timestamp.is_none());
        let output = serde_json::to_string(artifact).unwrap();
        assert!(!output.contains("0123456789abcdef"));
        assert!(!output.contains("QzpcVXNl"));
        assert!(!output.contains("account_kind"));
        assert!(!output.contains("host_id"));
    }
}
#[test]
fn legacy_host_db_rejects_malformed_and_unrecognized_paths() {
    let dir = tempdir().unwrap(); let file = dir.path().join("host.db");
    let id = "0123456789abcdef0123456789abcdef01234567";
    let source = "/Users/alice/.dropbox/host.db";
    for value in [
        format!("{id}\nQzpcVXNlcnNcY2xvdWRcRHJvcGJveA==\nSECRET"),
        format!("{id}\ncmVsYXRpdmUvc2VjcmV0\n"),
        format!("{id}\nQzpcVXNlcnNcY2xvdWRcRHJvcGJveA=\n"),
        format!("{id}\nQzpcVXNlcnNcY2xvdWRcRHJvcGJveA==SECRET\n"),
        format!("{id}\n/x==\n"),
        "bad\nL3NvbWUvcm9vdA==\n".into(),
    ] {
        fs::write(&file, &value).unwrap();
        let err = parse(&input(file.clone(), source), ParseConfig::default()).unwrap_err();
        assert_eq!(err.code(), "MALFORMED_INPUT");
        assert!(!err.to_string().contains("SECRET"));
    }
    fs::write(&file, format!("{id}\nL3NvbWUvcm9vdA==\n")).unwrap();
    for other in ["/Users/alice/Downloads/host.db", "/tmp/.dropbox/host.db", "/Users/alice/.dropbox/host.dbx", "/Users/alice/.dropbox/../host.db", "C:/Users/alice/AppData/Local/Dropbox/instance1/host.db"] {
        assert!(matches!(parse(&input(file.clone(), other), ParseConfig::default()), Err(PluginError::UnsupportedInput(_))), "{other}");
    }
    fs::write(&file, vec![b'A'; 8193]).unwrap();
    assert!(matches!(parse(&input(file, source), ParseConfig::default()), Err(PluginError::InputTooLarge { limit: 8192, .. })));
}
#[cfg(unix)]
#[test]
fn staged_symlink_is_rejected_even_with_valid_source_path() {
    use std::os::unix::fs::symlink;
    let dir = tempdir().unwrap();
    let real = dir.path().join("real");
    fs::write(&real, b"0123456789abcdef0123456789abcdef01234567\nL3NvbWUvcm9vdA==\n").unwrap();
    let link = dir.path().join("host.db");
    symlink(&real, &link).unwrap();
    assert!(matches!(parse(&input(link, "/Users/alice/.dropbox/host.db"), ParseConfig::default()), Err(PluginError::UnsupportedInput(_))));
}
#[test]
fn missing_roots_warn_without_disclosing_values_and_cancel_prevents_read() {
    let dir = tempdir().unwrap(); let file = dir.path().join("info.json");
    fs::write(&file, r#"{"personal":{"path":"relative/SECRET"},"business":{"path":"/ok","token":"secret"}}"#).unwrap();
    let data = input(file, "/Users/alice/.dropbox/info.json");
    let sink = parse(&data, ParseConfig::default()).unwrap();
    assert_eq!(sink.artifacts.len(), 1); assert_eq!(sink.warnings.len(), 1);
    assert!(!serde_json::to_string(&sink.warnings).unwrap().contains("SECRET"));
    let mut sink = CollectingSink::default();
    assert!(matches!(parse_input(&data, ParseConfig::default(), Arc::new(AtomicBool::new(true)), &mut sink), Err(PluginError::Cancelled)));
}
