use martyrdom_rclone_config::{Input, Error, Observation, parse, protocol};
use serde_json::{Value, json};
use std::{fs, sync::atomic::AtomicBool};

fn fixture(data: &[u8], source: &str) -> (tempfile::TempDir, Input) {
    let dir = tempfile::tempdir().unwrap();
    let staged_path = dir.path().join("input");
    fs::write(&staged_path, data).unwrap();
    let metadata = json!({"source_path":source,"basename":"rclone.conf","size":data.len()}).as_object().unwrap().clone();
    (dir, Input { input_id:"opaque-1".into(), object_id:None, companions:vec![], staged_path, metadata })
}
fn source() -> &'static str { "Users/researcher/AppData/Roaming/rclone/rclone.conf" }
fn frames(input: &Input) -> String {
    let mut commands = String::from("{\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"run-1\",\"config\":{}}\n");
    commands.push_str(&format!("{}\n", json!({"type":"input", "input_id":input.input_id,"staged_path":input.staged_path,
        "metadata":input.metadata,"companions":input.companions})));
    commands.push_str("{\"type\":\"finish\"}\n");
    let mut out = Vec::new();
    protocol::run_protocol(std::io::Cursor::new(commands.into_bytes()), &mut out).unwrap();
    String::from_utf8(out).unwrap()
}
#[test]
fn complete_config_only_emits_static_backend_and_ordinal() {
    let secret = "PRIVATE-PASSWORD-1293486";
    let config = format!("; rclone\r\n[secret-remote-path]\r\ntype = local\r\npassword = {secret}\r\nurl = https://private.example:8443/file\r\n[another-remote]\r\ntype : mega\r\napi_token = {secret}\r\n");
    let (_dir, input) = fixture(config.as_bytes(), source());
    let output = frames(&input);
    let rows: Vec<Value> = output.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let artifacts: Vec<_> = rows.iter().filter(|r| r["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 2);
    assert_eq!(artifacts[0]["artifact"]["attributes"]["backend_type"], "local");
    assert_eq!(artifacts[1]["artifact"]["attributes"]["backend_type"], "mega");
    assert_eq!(artifacts[1]["artifact"]["provenance"]["section_ordinal"], 2);
    assert_eq!(artifacts[0]["artifact"]["sensitivity"], "private");
    assert_eq!(rows.last().unwrap()["stats"]["artifacts"], 2);
    for forbidden in [secret, "secret-remote", "another-remote", "private.example", "Users/researcher", "password", "api_token", "url"] {
        assert!(!output.contains(forbidden), "leaked sensitive token: {forbidden}");
    }
}
#[test]
fn unknown_backend_skips_without_echoing_remote_or_type() {
    let (_dir, input) = fixture(b"[private-host]\ntype = malicious_unknown_type\n[allowed]\ntype=s3\n", source());
    let out = frames(&input);
    assert!(!out.contains("malicious_unknown_type"));
    assert!(!out.contains("private-host"));
    let rows: Vec<Value> = out.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    assert_eq!(rows.iter().filter(|row| row["type"] == "artifact").count(), 1);
    assert_eq!(rows.iter().find(|row| row["type"] == "artifact").unwrap()["artifact"]["provenance"]["section_ordinal"], 2);
    assert_eq!(rows.last().unwrap()["stats"]["warnings"], 1);
}
#[test]
fn malformed_tail_is_atomic_not_partial_success() {
    let (_dir, input) = fixture(b"[ok]\ntype=dropbox\n[bad]\ntype=box\nTYPE=local\n", source());
    let error = parse(&input, &AtomicBool::new(false)).err().unwrap();
    assert!(matches!(error, Error::Malformed));
    let mut commands = String::from("{\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"run-1\"}\n");
    commands.push_str(&format!("{}\n", json!({"type":"input","input_id":"opaque-1","staged_path":input.staged_path,"metadata":input.metadata})));
    let mut output = Vec::new();
    assert!(protocol::run_protocol(std::io::Cursor::new(commands.into_bytes()), &mut output).is_err());
    let out = String::from_utf8(output).unwrap();
    assert!(out.contains("MALFORMED_EVIDENCE"));
    assert!(!out.contains("\"type\":\"artifact\""));
    assert!(!out.contains("dropbox"));
}
#[test]
fn nested_source_companion_symlink_size_and_encrypted_are_rejected() {
    for name in ["Users/a/AppData/Roaming/rclone/nested/rclone.conf", "Users/a/AppData/Roaming/rclone/rclone.conf:ads",
        "Windows/System32/config/systemprofile/AppData/Roaming/rclone/rclone.conf"] {
        let (_dir, mut input) = fixture(b"[x]\ntype=local\n", name);
        input.staged_path = std::path::PathBuf::from("/nonexistent/rclone-secret");
        let (stats, observations) = parse(&input, &AtomicBool::new(false)).unwrap();
        assert_eq!((stats.artifacts, stats.bytes_read, stats.warnings), (0, 0, 1));
        assert!(matches!(observations[0], Observation::Warning("UNSUPPORTED_RCLONE_SOURCE", _)));
    }
    let (_dir, mut input) = fixture(b"[x]\ntype=local\n", source());
    input.companions.push(input.staged_path.clone());
    assert!(matches!(parse(&input, &AtomicBool::new(false)), Err(Error::Unsupported)));
    input.companions.clear();
    input.metadata.insert("size".into(), json!(1));
    assert!(matches!(parse(&input, &AtomicBool::new(false)), Err(Error::Metadata)));
    let (_dir, input) = fixture(b"#head\nRCLONE_ENCRYPT_V0: secret\n", source());
    assert!(matches!(parse(&input, &AtomicBool::new(false)), Err(Error::Unsupported)));
    #[cfg(unix)] {
        let (dir, mut input) = fixture(b"[x]\ntype=local\n", source());
        let link = dir.path().join("symlink");
        std::os::unix::fs::symlink(&input.staged_path, &link).unwrap();
        input.staged_path = link;
        assert!(matches!(parse(&input, &AtomicBool::new(false)), Err(Error::Unsupported)));
    }
}
#[test]
fn bounds_duplicates_and_protocol_metadata_are_fail_closed() {
    let (_dir, input) = fixture(&vec![b'x'; 1024 * 1024 + 1], source());
    assert!(matches!(parse(&input, &AtomicBool::new(false)), Err(Error::InputLimit)));
    for malformed in [b"[one]\ntype=local\n[ONE]\ntype=s3".as_slice(), b"[x]\ntype=local\ntype=s3", b"[x]\ntype=local\n invalid continuation",
        b"[x]\ntype=local\rmalformed", b"[x]\ntype=local\n\0", b"[x]\ntype=local\n[unclosed", b"\xff\xfe"] {
        let (_dir, input) = fixture(malformed, source());
        assert!(parse(&input, &AtomicBool::new(false)).is_err());
    }
    let start = b"{\"type\":\"start\",\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"run-1\"}\n";
    let mut out = Vec::new();
    assert!(protocol::run_protocol(std::io::Cursor::new(start.to_vec()), &mut out).is_err());
    assert!(!String::from_utf8(out).unwrap().contains("\"type\":\"artifact\""));
}
#[test]
fn backend_registry_type_is_allowlisted_not_variable() {
    let (_dir, input) = fixture(b"[x]\ntype=webdav\n[y]\ntype=drive\n[z]\ntype=onedrive\n[w]\ntype=box\n", source());
    let (stats, observations) = parse(&input, &AtomicBool::new(false)).unwrap();
    assert_eq!(stats.artifacts, 4);
    assert_eq!(observations.len(), 4);
    assert!(matches!(observations[0], Observation::Artifact(_)));
}
