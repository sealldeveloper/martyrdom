//! Optional black-box worker check using a public, locally downloaded Marsha DB.
//! This GitHub subset omits its original INI and source directory; metadata here
//! is explicitly a reconstructed protocol-test context, not E01 provenance.
use std::{fs, io::Write, process::{Command, Stdio}};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[test]
fn published_marsha_database_exports_through_worker_protocol() {
    let (Ok(path), Ok(passphrase)) = (
        std::env::var("MARTYRDOM_ZOOM_TEST_DB"),
        std::env::var("MARTYRDOM_ZOOM_TEST_PASSPHRASE"),
    ) else { return };
    let bytes = fs::read(&path).expect("read examiner-supplied external Zoom fixture");
    assert_eq!(bytes.len(), 87_040);
    assert_eq!(hex::encode(Sha256::digest(&bytes)),
        "3ba5d6503ed65dc100f9f858c54b67d3eb814299cec0a05d323d0b7092049bde");
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("zoomus.enc.db");
    fs::write(&db, &bytes).unwrap();
    let output = root.path().join("output");
    fs::create_dir(&output).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-zoom-native-db"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let frames = [
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"public-zoom-test",
            "config":{"zoomDecrypt":true,"zoomFormatProfile":"crewcrow-legacy-4000-1024",
                "zoomPassphrase":passphrase,"outputDirectory":output}}),
        json!({"type":"input","input_id":"marsha-public-subset","staged_path":db,
            "metadata":{"source_path":"Users/Examined/AppData/Roaming/Zoom/data/zoomus.enc.db",
                "companion_source_paths":{}}}),
        json!({"type":"finish"}),
    ];
    for frame in frames {
        writeln!(child.stdin.as_mut().unwrap(), "{frame}").unwrap();
    }
    drop(child.stdin.take());
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "worker failed without emitting a valid protocol");
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(!text.contains(&passphrase));
    assert!(!String::from_utf8_lossy(&result.stderr).contains(&passphrase));
    let frames: Vec<Value> = text.lines().map(|line|serde_json::from_str(line).unwrap()).collect();
    assert_eq!(frames.len(),4);
    assert_eq!(frames[0]["type"],"ready");
    assert_eq!(frames[1]["type"],"artifact");
    assert_eq!(frames[1]["artifact"]["sensitivity"],"restricted");
    assert_eq!(frames[1]["artifact"]["attributes"]["sqlcipher_compatibility"],4);
    assert_eq!(frames[2]["type"],"derived_file");
    assert_eq!(frames[2]["relationship"],"decrypted_copy");
    assert_eq!(frames[3]["type"],"complete");
    let plaintext = frames[2]["path"].as_str().unwrap();
    assert!(std::path::Path::new(plaintext).starts_with(&output));
    assert!(fs::read(plaintext).unwrap().starts_with(b"SQLite format 3\0"));
}
