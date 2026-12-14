use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}
fn run(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-registry-backups"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for m in messages {
            serde_json::to_writer(&mut *stdin, m).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn rejects_non_hive_magic_and_truncated_regf() {
    let magic = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"magic","config":{}}),
        json!({"type":"input","input_id":"bad","staged_path":fixture("not-a-hive.bin"),"metadata":{"sourcePath":"/backup/random.bak"}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        magic
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == "MALFORMED_EVIDENCE")
    );
    let short = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"short","config":{}}),
        json!({"type":"input","input_id":"short","staged_path":fixture("truncated-regf.bin"),"metadata":{"sourcePath":"/backup/sam.bak"}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        short
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == "MALFORMED_EVIDENCE")
    );
}

#[test]
fn rejects_secret_export_configuration_and_supports_cancellation() {
    let config = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"secret","config":{"emitHashes":true}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(config[0]["code"], "INVALID_CONFIG");
    let cancel = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"cancelled","staged_path":fixture("truncated-regf.bin"),"metadata":{}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        cancel
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == "CANCELLED" && f["recoverable"] == true)
    );
}

#[cfg(unix)]
#[test]
fn refuses_symbolic_links() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let link = dir.path().join("sam.bak");
    symlink(fixture("truncated-regf.bin"), &link).unwrap();
    let frames = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"link","config":{}}),
        json!({"type":"input","input_id":"link","staged_path":link,"metadata":{}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == "UNSUPPORTED_INPUT")
    );
}
