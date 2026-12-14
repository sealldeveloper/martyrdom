use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};
fn run(messages: &[Value]) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-macos-keychain"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for message in messages {
            serde_json::to_writer(&mut *stdin, message).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}
#[test]
fn protocol_start_and_finish() {
    let lines = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{}}),
        json!({"type":"finish"}),
    ]);
    let v: Value = serde_json::from_str(lines.lines().next().unwrap()).unwrap();
    assert_eq!(v["type"], "ready");
    assert_eq!(v["plugin_version"], env!("CARGO_PKG_VERSION"));
}
#[test]
fn invalid_master_key_and_password_are_never_reflected() {
    let sentinel = "do-not-reflect-keychain-password";
    let invalid = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"keychainMasterKeyHex":sentinel}}),
        json!({"type":"finish"}),
    ]);
    assert!(invalid.contains("INVALID_CONFIG"));
    assert!(!invalid.contains(sentinel));
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("login.keychain-db");
    fs::write(&path, b"kych malformed synthetic fixture").unwrap();
    let output = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"keychainPassword":sentinel}}),
        json!({"type":"input","input_id":"i","staged_path":path,"metadata":{"source_path":"/Users/a/Library/Keychains/login.keychain-db"}}),
        json!({"type":"finish"}),
    ]);
    assert!(output.contains("MALFORMED_EVIDENCE"));
    assert!(!output.contains(sentinel));
}
#[test]
fn duplicate_unlock_forms_fail_without_reflection() {
    let password = "another-secret-sentinel";
    let master = "11".repeat(24);
    let output = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"keychainPassword":password,"keychainMasterKeyHex":master}}),
        json!({"type":"finish"}),
    ]);
    assert!(output.contains("INVALID_CONFIG"));
    assert!(!output.contains(password));
    assert!(!output.contains(&master));
}
