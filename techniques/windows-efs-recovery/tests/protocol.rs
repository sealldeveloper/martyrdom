use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
use tempfile::tempdir;

#[test]
fn protocol_rejects_bad_private_key_without_reflecting_it() {
    let temp = tempdir().unwrap();
    let secret = "EXAMINER_PRIVATE_KEY_MUST_NOT_LEAK";
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-efs-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"privateKeyPkcs8Pem":secret,"outputDirectory":temp.path()}});
    writeln!(child.stdin.as_mut().unwrap(), "{start}").unwrap();
    writeln!(
        child.stdin.as_mut().unwrap(),
        "{}",
        json!({"type":"finish"})
    )
    .unwrap();
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!all.contains(secret));
    let frames: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "ready");
}

#[test]
fn protocol_rejects_bad_pfx_and_encrypted_pem_passwords_without_reflecting_them() {
    let temp = tempdir().unwrap();
    let pfx_secret = "PFX_PASSWORD_MUST_NOT_LEAK";
    let pem_secret = "PEM_PASSWORD_MUST_NOT_LEAK";
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-efs-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start_mixed = json!({
        "type": "start",
        "protocol": "martyrdom.plugin/v1",
        "run_id": "r1",
        "config": {
            "pfxPassword": pfx_secret,
            "privateKeyPassword": pem_secret,
            "outputDirectory": temp.path()
        }
    });
    let start_pfx = json!({
        "type": "start",
        "protocol": "martyrdom.plugin/v1",
        "run_id": "r2",
        "config": {
            "pfxPassword": pfx_secret,
            "outputDirectory": temp.path()
        }
    });
    writeln!(child.stdin.as_mut().unwrap(), "{start_mixed}").unwrap();
    writeln!(child.stdin.as_mut().unwrap(), "{start_pfx}").unwrap();
    writeln!(
        child.stdin.as_mut().unwrap(),
        "{}",
        json!({"type":"finish"})
    )
    .unwrap();
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!all.contains(pfx_secret));
    assert!(!all.contains(pem_secret));
    let frames: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert_eq!(frames[1]["type"], "ready");
}

#[test]
fn manifest_is_offline_bounded_file_mode() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["id"], "org.martyrdom.windows.efs-recovery");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["limits"]["memoryMb"], 128);
}
