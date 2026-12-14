use serde_json::{Value, json};
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}
fn run(messages: &[Value]) -> (bool, Vec<Value>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-keepass-recovery"))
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
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (output.status.success(), frames, stdout)
}
fn start(password: &str) -> Value {
    json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"password":password,"maxEntries":100}})
}

#[test]
fn recovers_authenticated_kdbx3_and_marks_secret_fields() {
    let (ok, frames, _) = run(&[
        start("demopass"),
        json!({"type":"input","input_id":"i","staged_path":fixture("kdbx3-password.kdbx"),"metadata":{"source_path":"/evidence/vault.kdbx"}}),
        json!({"type":"finish"}),
    ]);
    assert!(ok);
    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["type"], "password.vault_entry");
    assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        artifact["artifact"]["attributes"]["database_version"],
        "3.1"
    );
    assert_eq!(artifact["artifact"]["attributes"]["password"], "Password");
    assert_eq!(
        artifact["artifact"]["attributes"]["secret_fields"],
        json!(["title", "username", "password", "url", "notes"])
    );
    assert_eq!(frames.last().unwrap()["stats"]["entries"], 6);
}

#[test]
fn recovers_kdbx4_argon2id_and_password_keyfile() {
    let (ok, frames, _) = run(&[
        start("demopass"),
        json!({"type":"input","input_id":"a","staged_path":fixture("kdbx4-password.kdbx")}),
        json!({"type":"finish"}),
    ]);
    assert!(ok);
    assert_eq!(frames.last().unwrap()["stats"]["entries"], 2);
    assert!(
        frames
            .iter()
            .any(|f| f["artifact"]["attributes"]["database_version"] == "4.0")
    );
    let (ok, frames, _) = run(&[
        start("demopass"),
        json!({"type":"input","input_id":"b","staged_path":fixture("kdbx4-password-keyfile.kdbx"),"companions":[fixture("kdbx4-password-keyfile.keyx")]}),
        json!({"type":"finish"}),
    ]);
    assert!(ok);
    assert_eq!(frames.last().unwrap()["stats"]["entries"], 1);
    assert_eq!(
        frames.iter().find(|f| f["type"] == "artifact").unwrap()["artifact"]["attributes"]["password"],
        "secret"
    );
}

#[test]
fn accepts_bounded_coordinator_batch_identifiers() {
    let run_id = format!("{}:batch-000000", "A".repeat(26));
    let input_id = format!("{run_id}:9999");
    let (ok, frames, _) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":run_id,"config":{"password":"demopass"}}),
        json!({"type":"input","input_id":input_id,"staged_path":fixture("kdbx3-password.kdbx")}),
        json!({"type":"finish"}),
    ]);
    assert!(ok, "{frames:?}");
    assert!(frames.iter().any(|frame| frame["type"] == "complete"));
}

#[test]
fn wrong_password_fails_closed_without_reflection() {
    let sentinel = "wrong-do-not-reflect";
    let (ok, frames, stdout) = run(&[
        start(sentinel),
        json!({"type":"input","input_id":"i","staged_path":fixture("kdbx4-password.kdbx")}),
        json!({"type":"finish"}),
    ]);
    assert!(!ok);
    assert!(frames.iter().any(|f| f["code"] == "AUTHENTICATION_FAILED"));
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));
    assert!(!stdout.contains(sentinel));
}

#[test]
fn credentials_limits_and_cancellation_are_enforced() {
    let (ok, frames, _) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{}}),
        json!({"type":"input","input_id":"i","staged_path":fixture("kdbx4-password.kdbx")}),
        json!({"type":"finish"}),
    ]);
    assert!(!ok);
    assert!(frames.iter().any(|f| f["code"] == "MISSING_CREDENTIAL"));
    let (ok, frames, _) = run(&[
        start("demopass"),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"i","staged_path":fixture("kdbx4-password.kdbx")}),
    ]);
    assert!(!ok);
    assert!(frames.iter().any(|f| f["code"] == "CANCELLED"));
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));
}
