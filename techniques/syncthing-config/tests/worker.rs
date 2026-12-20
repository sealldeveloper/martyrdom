use std::{fs, io::Cursor, path::Path, sync::atomic::AtomicBool};
use martyrdom_syncthing_config::{Input, parse, protocol};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

const SOURCE: &str = "C:/Users/Alice/AppData/Local/Syncthing/config.xml";
fn input(path: &Path, bytes: &[u8], source: &str) -> Input {
    let file = path.join("staged.bin");
    fs::write(&file, bytes).unwrap();
    Input { input_id: "i1".into(), staged_path: file, object_id: None, companions: vec![],
        metadata: serde_json::from_value(json!({"source_path": source, "basename":"config.xml", "size": bytes.len()})).unwrap() }
}
fn run(bytes: &[u8], source: &str) -> (String, bool) {
    let dir = tempdir().unwrap();
    let i = input(dir.path(), bytes, source);
    let commands = format!("{}\n{}\n{{\"type\":\"finish\"}}\n",
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r1","config":{}}),
        json!({"type":"input","input_id":i.input_id,"staged_path":i.staged_path,"metadata":i.metadata}));
    let mut output = Vec::new();
    let ok = protocol::run_protocol(Cursor::new(commands), &mut output).is_ok();
    (String::from_utf8(output).unwrap(), ok)
}
#[test]
fn folder_only_no_secret_frames() {
    let xml = br#"<?xml version="1.0"?><configuration version="37">
    <folder id="team" label="My Team" path="C:\Users\Alice\Sync" type="receiveonly" token="SECRET_ATTRIBUTE_SENTINEL">
       <device id="SECRET_DEVICE_SENTINEL"><encryptionPassword>SECRET_ENCRYPTION_SENTINEL</encryptionPassword></device>
       <versioning><param key="SECRET_PARAM_SENTINEL">SECRET_PARAM_VALUE_SENTINEL</param></versioning>
    </folder><gui><apikey>SECRET_API_SENTINEL</apikey><user>SECRET_USER_SENTINEL</user><password>SECRET_PASSWORD_SENTINEL</password></gui>
    <device id="SECRET_GLOBAL_DEVICE_SENTINEL"><address>SECRET_ADDRESS_SENTINEL</address></device>
    <defaults><folder id="SECRET_DEFAULT_SENTINEL" path="SECRET_DEFAULT_PATH_SENTINEL" type="sendonly" /></defaults>
    </configuration>"#;
    let (text, ok) = run(xml, SOURCE);
    assert!(ok, "protocol must accept a valid document");
    assert!(!text.contains("SECRET_"), "no secret may appear in any JSONL frame");
    let frames: Vec<Value> = text.lines().map(|s| serde_json::from_str(s).unwrap()).collect();
    assert_eq!(frames.iter().map(|v| v["type"].as_str().unwrap()).collect::<Vec<_>>(), ["ready", "artifact", "complete"]);
    let artifact = &frames[1]["artifact"];
    assert_eq!(artifact["type"], "cloud.syncthing_configured_folder");
    assert_eq!(artifact["sensitivity"], "sensitive");
    assert_eq!(artifact["attributes"]["folder_id"], "team");
    assert_eq!(artifact["attributes"]["label"], "My Team");
    assert_eq!(artifact["attributes"]["folder_path"], "C:\\Users\\Alice\\Sync");
    assert_eq!(artifact["attributes"]["folder_type"], "receiveonly");
    assert_eq!(artifact["attributes"]["assessment"], "configuration_only_not_proof_of_sync");
    assert_eq!(artifact["provenance"]["source"], SOURCE);
    assert_eq!(artifact["provenance"]["record_index"], 1);
    assert!(artifact["attributes"].get("peer_count").is_none());
    assert_eq!(frames[2]["stats"]["artifacts"], 1);
}
#[test]
fn empty_and_historical_mode_do_not_infer_activity_or_type() {
    let (empty, ok) = run(b"<configuration version=\"37\"><defaults><folder id=\"default\" path=\"~\"/></defaults></configuration>", SOURCE);
    assert!(ok && empty.contains("NO_SUPPORTED_FOLDERS") && !empty.contains("\"type\":\"artifact\""));
    let (legacy, ok) = run(b"<configuration version=\"10\"><folder id=\"default\" path=\"~/Sync\" ro=\"true\"/></configuration>", SOURCE);
    assert!(ok && legacy.contains("LEGACY_MODE_UNSUPPORTED"));
    assert!(legacy.contains("\"folder_id\":\"default\"") && !legacy.contains("\"folder_type\""));
}
#[test]
fn non_config_locations_and_companions_are_rejected_without_reading() {
    let doc = b"<configuration version=\"37\"><folder id=\"one\" path=\"~\"/></configuration>";
    for path in [
        "C:/Users/Alice/AppData/Local/Syncthing/key.pem", "C:/Users/Alice/AppData/Local/Syncthing/cert.pem",
        "C:/Users/Alice/AppData/Local/Syncthing/https-key.pem",
        "C:/Users/Alice/AppData/Local/Syncthing/subdir/config.xml",
        "C:/Users/Alice/AppData/Roaming/Syncthing/config.xml",
        "C:/Users/Alice/../Bob/AppData/Local/Syncthing/config.xml",
        "//server/Users/Alice/AppData/Local/Syncthing/config.xml",
        "C:/Users//AppData/Local/Syncthing/config.xml",
        "Users/Alice/AppData/Local/Syncthing/config.xml/extra",
        "D:/Users/Alice/AppData/Local/Syncthing/config.xml",
    ] {
        let (text, ok) = run(doc, path);
        assert!(!ok && text.contains("UNSUPPORTED_INPUT") && !text.contains("\"type\":\"artifact\""), "unsafe location must fail");
    }
    let dir = tempdir().unwrap();
    let mut i = input(dir.path(), doc, SOURCE);
    i.companions.push(dir.path().join("key.pem"));
    assert!(parse(&i, &AtomicBool::new(false)).is_err());
    i.companions.clear();
    i.metadata.insert("materialization".into(), json!({"kind":"prefix","length":doc.len()}));
    assert!(parse(&i, &AtomicBool::new(false)).is_err());
}
#[test]
fn malicious_and_ambiguous_xml_never_emits_partial_results() {
    let prefix = "<configuration version=\"37\"><folder id=\"ok\" path=\"~/ok\"/>";
    let deep = format!("<configuration version=\"37\">{}{}", "<x>".repeat(33), "</x>".repeat(33)) + "</configuration>";
    let overflow = format!("<configuration version=\"37\"><folder id=\"ok\" path=\"~/ok\"/>{}</configuration>", "<x/>".repeat(50_001));
    let folders = format!("<configuration version=\"37\">{}</configuration>", "<folder id=\"f\" path=\"~\"/>".repeat(129));
    for invalid in [
        format!("{prefix}<gui><apikey>SECRET_PARTIAL_SENTINEL</apikey></gui>"),
        format!("<!DOCTYPE configuration [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>{prefix}&x;</configuration>"),
        format!("{prefix}<gui><apikey>&external;</apikey></gui></configuration>"),
        format!("{prefix}<gui><apikey>SECRET_NESTED_SENTINEL</apikey></gui></folder></configuration>"),
        format!("{prefix}<folder id=\"x\" id=\"y\" path=\"~\"/></configuration>"),
        "<configuration version=\"38\"><folder id=\"x\" path=\"~\"/></configuration>".into(),
        "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><configuration version=\"37\"/>".into(),
        deep, folders, "<configuration version=\"37\"><folder path=\"~\"/></configuration>".into(),
    ] {
        let (text, ok) = run(invalid.as_bytes(), SOURCE);
        assert!(!ok && !text.contains("\"type\":\"artifact\"") && !text.contains("SECRET_"), "invalid input must be atomic and private");
    }
    let (text, ok) = run(overflow.as_bytes(), SOURCE);
    assert!(ok && text.contains("\"folder_id\":\"ok\""), "many benign XML events should succeed without arbitrary event cap");
}
#[test]
fn physical_limits_metadata_and_symlink_fail_closed() {
    let dir = tempdir().unwrap();
    let mut i = input(dir.path(), &vec![b'x'; 1_048_577], SOURCE);
    assert!(parse(&i, &AtomicBool::new(false)).is_err());
    fs::write(&i.staged_path, b"<configuration version=\"37\"/>").unwrap();
    assert!(parse(&i, &AtomicBool::new(false)).is_err()); // declared size mismatch
    i.metadata.insert("size".into(), json!(27));
    assert!(parse(&i, &AtomicBool::new(false)).is_err());
    #[cfg(unix)] {
        use std::os::unix::fs::symlink;
        let link = dir.path().join("linked.xml");
        symlink(&i.staged_path, &link).unwrap();
        i.staged_path = link;
        assert!(parse(&i, &AtomicBool::new(false)).is_err());
    }
}
#[test]
fn jsonl_validation_and_output_cap() {
    let dir = tempdir().unwrap();
    let i = input(dir.path(), b"<configuration version=\"37\"/>", SOURCE);
    let frames = format!("{}\n{}\n", json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r1","config":{"maxInputBytes":8}}),
        json!({"type":"input","input_id":"i1","staged_path":i.staged_path,"metadata":i.metadata}));
    let mut out = Vec::new();
    assert!(protocol::run_protocol(Cursor::new(frames), &mut out).is_err());
    assert!(String::from_utf8(out).unwrap().contains("INPUT_LIMIT"));
    let mut out = Vec::new();
    let frames = concat!("{\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"r1\"}\n",
        "{\"type\":\"input\",\"input_id\":\"i1\",\"staged_path\":\"/tmp/staged\",\"metadata\":{\"source_path\":\"x\",\"source_path\":\"y\"}}\n");
    assert!(protocol::run_protocol(Cursor::new(frames), &mut out).is_err());
    assert!(String::from_utf8(out).unwrap().contains("PROTOCOL_ERROR"));
    let mut out = Vec::new();
    assert!(protocol::run_protocol_with_limit(Cursor::new("{\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"r1\"}\n"), &mut out, 1).is_err());
    assert!(out.is_empty());
}
#[test]
fn opt_in_first_party_fixture_hash_pinned_and_never_echoed() {
    let Ok(path) = std::env::var("MARTYRDOM_SYNCTHING_XML_FIXTURE") else { return; };
    let bytes = fs::read(path).unwrap();
    assert_eq!(bytes.len(), 2523, "fixture length mismatch");
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)), "5a32362feec2af10428b87ab0309810e2b49dff2e0547f44dd701d48e793b05d", "fixture digest mismatch");
    let (out, ok) = run(&bytes, SOURCE);
    assert!(ok, "fixture must parse");
    let frames: Vec<Value> = out.lines().map(|s| serde_json::from_str(s).unwrap()).collect();
    assert_eq!(frames.iter().filter(|v| v["type"] == "artifact").count(), 1);
    assert_eq!(frames.iter().find(|v| v["type"] == "artifact").unwrap()["artifact"]["attributes"]["folder_id"], "default");
    let xml = std::str::from_utf8(&bytes).unwrap();
    let secret = xml.split("<apikey>").nth(1).unwrap().split("</apikey>").next().unwrap();
    assert!(!out.contains(secret), "first-party fixture private value must never appear in JSONL");
}
#[cfg(windows)]
#[test]
fn windows_regular_stage_and_remote_rejection() {
    let dir = tempdir().unwrap();
    let i = input(dir.path(), b"<configuration version=\"37\"/>", SOURCE);
    assert!(parse(&i, &AtomicBool::new(false)).is_ok());
    let mut i = i;
    i.staged_path = std::path::PathBuf::from(r"\\server\share\config.xml");
    assert!(parse(&i, &AtomicBool::new(false)).is_err());
}
