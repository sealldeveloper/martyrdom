mod common;
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
fn run(frames: Vec<Value>) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-ntfs-resident-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for frame in frames {
        writeln!(stdin, "{frame}").unwrap();
    }
    drop(stdin);
    child.wait_with_output().unwrap()
}
#[test]
fn emits_verified_derived_claim_with_record_provenance_not_plaintext() {
    let temp = tempfile::tempdir().unwrap();
    let mft = temp.path().join("$MFT");
    std::fs::write(&mft, common::mft()).unwrap();
    let out = temp.path().join("output");
    std::fs::create_dir(&out).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let result = run(vec![
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{"outputDirectory":out,"maxInputBytes":4294967296u64}}),
        json!({"type":"input","input_id":"one","staged_path":mft,"metadata":{"source_path":"C/$MFT"}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let frames: Vec<Value> = String::from_utf8(result.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let artifact = &frames.iter().find(|f| f["type"] == "artifact").unwrap()["artifact"];
    assert_eq!(artifact["attributes"]["decrypted"], false);
    assert!(!artifact.to_string().contains("XXXXXXXX"));
    let claim = frames.iter().find(|f| f["type"] == "derived_file").unwrap();
    assert_eq!(claim["relationship"], "recovered_resident_file");
    assert_eq!(
        std::fs::read(claim["path"].as_str().unwrap()).unwrap(),
        common::payload()
    );
    assert_eq!(claim["source_offset"], 10240);
    assert_eq!(claim["source_length"], 1024);
    assert_eq!(frames.last().unwrap()["stats"]["derived_files"], 1);
}
#[test]
fn output_root_is_mandatory_and_unknown_config_is_rejected() {
    let result = run(vec![
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{"unknown":true}}),
        json!({"type":"finish"}),
    ]);
    assert!(result.status.success());
    assert!(
        String::from_utf8(result.stdout)
            .unwrap()
            .contains("INVALID_CONFIG")
    );
}
#[test]
fn manifest_schema_contract_is_consistent() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/file.resident_recovery.v1.json")).unwrap();
    assert_eq!(manifest["id"], "org.martyrdom.ntfs.resident-recovery");
    assert_eq!(manifest["network"], false);
    assert_eq!(
        manifest["outputs"][0],
        schema["properties"]["type"]["const"]
    );
}
