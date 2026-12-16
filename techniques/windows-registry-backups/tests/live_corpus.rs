//! Optional read-only validation against the DownUnderCTF "SAM I Am" corpus.
use serde_json::{Value, json};
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

#[test]
fn sam_i_am_backup_pair_is_characterized_without_secret_export() {
    let root = std::env::var_os("MARTYRDOM_WINDOWS_REGISTRY_BACKUP_CORPUS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/home/n/Documents/CTFs/24-DownUnderCTF/samiam/samiam"));
    let sam = root.join("sam.bak");
    let system = root.join("system.bak");
    if !sam.is_file() || !system.is_file() {
        eprintln!("skipping: SAM I Am corpus is unavailable");
        return;
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-registry-backups"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let messages = [
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"samiam","config":{}}),
        json!({"type":"input","input_id":"sam","object_id":"corpus:sam","staged_path":sam,"metadata":{"sourcePath":"/samiam/sam.bak","sourceId":"samiam"}}),
        json!({"type":"input","input_id":"system","object_id":"corpus:system","staged_path":system,"metadata":{"sourcePath":"/samiam/system.bak","sourceId":"samiam"}}),
        json!({"type":"finish"}),
    ];
    {
        let stdin = child.stdin.as_mut().unwrap();
        for m in messages {
            serde_json::to_writer(&mut *stdin, &m).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let frames = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect::<Vec<_>>();
    assert!(!frames.iter().any(|f| f["type"] == "error"), "{frames:?}");
    let arts = frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .map(|f| &f["artifact"])
        .collect::<Vec<_>>();
    let hives = arts
        .iter()
        .filter(|a| a["type"] == "os.registry_hive_backup")
        .collect::<Vec<_>>();
    assert_eq!(hives.len(), 2);
    assert!(hives.iter().any(|a| a["attributes"]["role"] == "SAM"));
    assert!(hives.iter().any(|a| a["attributes"]["role"] == "SYSTEM"));
    let users = arts
        .iter()
        .filter(|a| a["type"] == "os.offline_account")
        .map(|a| a["attributes"]["username"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(users, vec!["Administrator", "Guest"]);
    let material = arts
        .iter()
        .find(|a| a["type"] == "security.password_hash_material")
        .unwrap();
    assert_eq!(material["attributes"]["account_records"], "2");
    assert_eq!(material["attributes"]["encrypted_nt_hash_records"], "2");
    assert_eq!(
        material["attributes"]["same_context_system_hive_present"],
        true
    );
    assert_eq!(
        material["attributes"]["same_context_boot_key_material_complete"],
        true
    );
    assert_eq!(material["attributes"]["hashes_emitted"], false);
    let boot = arts
        .iter()
        .find(|a| a["type"] == "security.boot_key_material")
        .unwrap();
    assert_eq!(boot["attributes"]["boot_key_material_complete"], true);
    assert_eq!(boot["attributes"]["same_context_sam_hive_present"], true);
    assert_eq!(boot["attributes"]["boot_key_derived"], false);
    assert_eq!(boot["attributes"]["boot_key_emitted"], false);
    let serialized = serde_json::to_string(&arts).unwrap().to_ascii_lowercase();
    assert!(!serialized.contains("aad3b435b51404ee"));
    assert!(!serialized.contains("31d6cfe0d16ae931"));
    assert!(!serialized.contains("boot_key_value"));
    assert!(!serialized.contains("nt_hash_value"));
}
