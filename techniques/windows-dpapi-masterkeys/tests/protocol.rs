use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};
use tempfile::tempdir;

const GUID: &str = "00000000-0000-0000-0000-000000000001";
const PREKEY: &str = "e71d3b00909db78ad315f60171cf4f0873ecb9fe";
const SUBFIELD: &str = concat!(
    "02000000101112131415161718191a1b1c1d1e1f401f00000e80000010660000",
    "e535f5d67c74acd0e01dce54953eecdc108b273d9d954384b12f43db6881bb2c8b",
    "f30daad5918a1ec2500b3a0da318a1588a142bb519b0da192dd36d157051956c2d",
    "b69686050882d6726bd28bcde9c28636d911daea6149fd0a43d9d5adc196c2e5de",
    "8ef2650334560606f17fbaf058534b4a47121a0b0c72ee438bdeef9d0850fe9c24",
    "cf51074aba83cc114a669635"
);
fn masterkey() -> Vec<u8> {
    let sub = hex::decode(SUBFIELD).unwrap();
    let mut file = vec![0u8; 128];
    file[0..4].copy_from_slice(&2u32.to_le_bytes());
    let utf = GUID
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    file[12..12 + utf.len()].copy_from_slice(&utf);
    file[96..104].copy_from_slice(&(sub.len() as u64).to_le_bytes());
    file.extend(sub);
    file
}
fn run(messages: &[Value]) -> (Vec<Value>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-dpapi-masterkeys"))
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
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSONL only"))
        .collect();
    (frames, stdout)
}

#[test]
fn authenticated_recovery_is_restricted_and_never_emits_key_material() {
    let temp = tempdir().unwrap();
    let file = temp.path().join("staged");
    fs::write(&file, masterkey()).unwrap();
    let (frames, stdout) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY,"dpapiSystemMachineKeyHex":PREKEY}}),
        json!({"type":"input","input_id":"i","staged_path":file,"metadata":{"source_path":format!("/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/{GUID}")}}),
        json!({"type":"finish"}),
    ]);
    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["type"], "os.dpapi_masterkey");
    assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
    assert_eq!(artifact["artifact"]["attributes"]["state"], "recovered");
    assert_eq!(
        artifact["artifact"]["attributes"]["unlock_methods"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(!stdout.contains(PREKEY));
    assert!(!stdout.contains(&"aa".repeat(64)));
}

#[test]
fn preferred_is_recoverably_skipped() {
    let (frames, _) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY}}),
        json!({"type":"input","input_id":"p","staged_path":"/not/read","metadata":{"source_path":"/Users/a/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/Preferred"}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "warning" && f["code"] == "UNSUPPORTED_DPAPI_MEMBER")
    );
    assert_eq!(frames.last().unwrap()["stats"]["skipped"], 1);
}

#[test]
fn invalid_secret_and_wrong_secret_are_not_reflected() {
    let sentinel = "do-not-reflect-this";
    let (bad, stdout) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":sentinel}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(bad[0]["code"], "INVALID_CONFIG");
    assert!(!stdout.contains(sentinel));
    let temp = tempdir().unwrap();
    let file = temp.path().join("staged");
    fs::write(&file, masterkey()).unwrap();
    let wrong = "11".repeat(20);
    let (locked, stdout) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":wrong}}),
        json!({"type":"input","input_id":"i","staged_path":file,"metadata":{"source_path":format!("/Users/a/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/{GUID}")}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        locked
            .iter()
            .any(|f| f["code"] == "DPAPI_LOCKED" && f["recoverable"] == true)
    );
    assert!(!stdout.contains(&wrong));
    let (no_secret, _) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{}}),
        json!({"type":"input","input_id":"i","staged_path":file,"metadata":{"source_path":format!("/Windows/System32/Microsoft/Protect/S-1-5-18/User/{GUID}")}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(no_secret[0]["type"], "ready");
    assert!(
        no_secret
            .iter()
            .any(|f| f["code"] == "DPAPI_LOCKED" && f["recoverable"] == true)
    );
}

#[test]
fn guid_mismatch_and_cancellation_fail_closed() {
    let temp = tempdir().unwrap();
    let file = temp.path().join("staged");
    fs::write(&file, masterkey()).unwrap();
    let other = "10000000-0000-0000-0000-000000000001";
    let (mismatch, _) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY}}),
        json!({"type":"input","input_id":"i","staged_path":file,"metadata":{"source_path":format!("/Microsoft/Protect/S-1-5-21-1/{other}")}}),
        json!({"type":"finish"}),
    ]);
    assert!(mismatch.iter().any(|f| f["code"] == "GUID_MISMATCH"));
    let file = temp.path().join("staged2");
    fs::write(&file, masterkey()).unwrap();
    let (cancel, _) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY}}),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"i","staged_path":file,"metadata":{"source_path":format!("/Microsoft/Protect/S-1-5-21-1/{GUID}")}}),
        json!({"type":"finish"}),
    ]);
    assert!(cancel.iter().any(|f| f["code"] == "CANCELLED"));
    assert!(!cancel.iter().any(|f| f["type"] == "artifact"));
}

#[test]
fn manifest_is_bounded_offline_file_mode() {
    let manifest: Value = serde_json::from_slice(
        &fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["outputs"], json!(["os.dpapi_masterkey"]));
    assert_eq!(manifest["network"], false);
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["maximumBytes"].as_u64().unwrap() <= 1024 * 1024)
    );
}
