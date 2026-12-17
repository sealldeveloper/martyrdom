use std::{fs, io::Cursor, sync::atomic::AtomicBool};
use serde_json::{Value, json};
use tempfile::tempdir;
use martyrdom_teams_desktop_config::{Input, parse, protocol};

const SOURCE: &str = "Users/TestUser/AppData/Roaming/Microsoft/Teams/desktop-config.json";
fn input(dir: &std::path::Path, content: &str, source: &str) -> Input {
    let file = dir.join("staged.bin");
    fs::write(&file, content).unwrap();
    Input { input_id: "i1".into(), staged_path: file, object_id: None, companions: vec![],
        metadata: serde_json::from_value(json!({"source_path":source,"basename":"desktop-config.json","size":content.len()})).unwrap() }
}
fn run(file: &str, source: &str) -> (String, bool) {
    let dir = tempdir().unwrap();
    let input = input(dir.path(), file, source);
    let frames = format!("{}\n{}\n{{\"type\":\"finish\"}}\n",
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r1","config":{}}),
        json!({"type":"input","input_id":input.input_id,"staged_path":input.staged_path,"metadata":input.metadata}));
    let mut output = Vec::new();
    let ok = protocol::run_protocol(Cursor::new(frames.into_bytes()), &mut output).is_ok();
    (String::from_utf8(output).unwrap(), ok)
}
#[test]
fn sample_shape_allowlists_only_validated_benign_preferences() {
    // Controlled synthetic example based on James Rankin's published classic
    // Teams structure, not a claim of an acquired live user-profile fixture.
    let doc = r#"{"userUpn":"REDACT_ME@example.invalid","userTid":"TENANT_SECRET_123","machineId":"MACHINE_SECRET_123","token":"TOKEN_SECRET_123","userAccounts":{"password":"NESTED_SECRET_123"},"appPreferenceSettings":{"openAsHidden":false,"runningOnClose":true,"disableGpu":true,"registerAsIMProvider":false,"enableMediaLoggingPreferenceKey":true,"authToken":"NESTED_TOKEN_456"},"currentWebLanguage":"en-GB","lastKnownElectronVersion":"8.5.1"}"#;
    let (text, ok) = run(doc, SOURCE);
    assert!(ok, "{text}");
    assert!(!text.contains("SECRET") && !text.contains("REDACT_ME") && !text.contains("TOKEN"));
    let frames: Vec<Value> = text.lines().map(|s| serde_json::from_str(s).unwrap()).collect();
    assert_eq!(frames.iter().map(|v| v["type"].as_str().unwrap()).collect::<Vec<_>>(), ["ready","artifact","complete"]);
    let artifact = &frames[1]["artifact"];
    assert_eq!(artifact["type"], "app.teams_desktop_config");
    assert_eq!(artifact["attributes"]["assessment"], "settings_on_disk_not_proof_of_execution");
    assert_eq!(artifact["attributes"]["preferences"]["disable_gpu"], true);
    assert_eq!(artifact["attributes"]["current_web_language"], "en-GB");
    assert_eq!(artifact["attributes"]["last_known_electron_version"], "8.5.1");
    assert_eq!(artifact["provenance"]["source"], SOURCE);
    assert_eq!(frames[2]["stats"]["artifacts"], 1);
}
#[test]
fn prestaged_settings_are_never_labelled_as_usage() {
    let (text, ok) = run(r#"{"appPreferenceSettings":{"disableGpu":true},"theme":"default"}"#, "C:\\Users\\Default\\AppData\\Roaming\\Microsoft\\Teams\\desktop-config.json");
    assert!(ok, "{text}");
    assert!(text.contains("settings_on_disk_not_proof_of_execution"));
    assert!(!text.contains("installed") && !text.contains("last_login"));
}
#[test]
fn unsupported_shape_warns_not_fabricated_config() {
    let (text, ok) = run(r#"{"userUpn":"SECRET","theme":"default"}"#, SOURCE);
    assert!(ok);
    assert!(text.contains("UNSUPPORTED_SCHEMA"));
    assert!(!text.contains("SECRET") && !text.contains("\"type\":\"artifact\""));
}
#[test]
fn duplicate_keys_even_inside_ignored_identity_are_fatal_and_never_echoed() {
    for doc in [r#"{"currentWebLanguage":"en-GB","currentWebLanguage":"fr-FR"}"#,
        r#"{"userAccounts":{"token":"SECRET_1","token":"SECRET_2"},"appPreferenceSettings":{"disableGpu":true}}"#,
        r#"{"appPreferenceSettings":{"runningOnClose":true,"runningOnClose":false}}"#] {
        let (text, ok) = run(doc, SOURCE);
        assert!(!ok && text.contains("MALFORMED_EVIDENCE"), "{text}");
        assert!(!text.contains("SECRET") && !text.contains("\"type\":\"artifact\""));
    }
}
#[test]
fn invalid_location_and_malformed_types_are_fatal() {
    for source in ["tmp/staged.bin", "Users/X/AppData/Local/Microsoft/Teams/desktop-config.json", "Users/X/AppData/Roaming/Microsoft/Teams/messages.json", "Users/X/../Y/AppData/Roaming/Microsoft/Teams/desktop-config.json", "Users/X/AppData/Roaming/Microsoft/Teams/desktop-config.json/extra", "Users//AppData/Roaming/Microsoft/Teams/desktop-config.json"] {
        let (text, ok) = run(r#"{"appPreferenceSettings":{"disableGpu":true}}"#, source);
        assert!(!ok && text.contains("UNSUPPORTED_INPUT"), "{source} {text}");
    }
    for doc in [r#"{"appPreferenceSettings":{"disableGpu":"true"}}"#,
        r#"{"appPreferenceSettings":[]}"#, r#"{"currentWebLanguage":false}"#, "{", "[]"] {
        let (text, ok) = run(doc, SOURCE);
        assert!(!ok && text.contains("MALFORMED_EVIDENCE"), "{doc} {text}");
    }
}
#[test]
fn oversized_and_symlink_staged_inputs_fail_closed() {
    let dir = tempdir().unwrap();
    let large = " ".repeat(65_537);
    let input = input(dir.path(), &large, SOURCE);
    assert!(parse(&input, &AtomicBool::new(false)).is_err());
    #[cfg(unix)] {
        use std::os::unix::fs::symlink;
        symlink(&input.staged_path, dir.path().join("alias")).unwrap();
        let alias = Input { staged_path: dir.path().join("alias"), metadata: serde_json::from_value(json!({"source_path": SOURCE})).unwrap(), ..input };
        assert!(parse(&alias, &AtomicBool::new(false)).is_err());
    }
}
#[test]
fn coordinator_selector_limit_is_enforced() {
    let dir = tempdir().unwrap();
    let input = input(dir.path(), r#"{"appPreferenceSettings":{"disableGpu":true}}"#, SOURCE);
    let frames = format!("{}\n{}\n", json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r1","config":{"maxInputBytes":8}}),
        json!({"type":"input","input_id":"i1","staged_path":input.staged_path,"metadata":input.metadata}));
    let mut out = Vec::new();
    assert!(protocol::run_protocol(Cursor::new(frames), &mut out).is_err());
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("INPUT_LIMIT") && !text.contains("\"type\":\"artifact\""));
}
#[test]
fn duplicate_protocol_metadata_source_is_not_accepted() {
    let frames = concat!("{\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"r1\"}\n",
        "{\"type\":\"input\",\"input_id\":\"i1\",\"staged_path\":\"/tmp/x\",\"metadata\":{\"source_path\":\"x\",\"source_path\":\"Users/u/AppData/Roaming/Microsoft/Teams/desktop-config.json\"}}\n");
    let mut out = Vec::new();
    assert!(protocol::run_protocol(Cursor::new(frames), &mut out).is_err());
    assert!(String::from_utf8(out).unwrap().contains("PROTOCOL_ERROR"));
}
#[test]
fn cancelled_input_does_not_emit_artifacts() {
    let dir = tempdir().unwrap();
    let input = input(dir.path(), r#"{"appPreferenceSettings":{"disableGpu":true}}"#, SOURCE);
    let cancelled = AtomicBool::new(true);
    assert!(parse(&input, &cancelled).is_err());
}
#[cfg(windows)]
#[test]
fn windows_regular_stage_is_accepted_and_reparse_stage_is_rejected() {
    let dir = tempdir().unwrap();
    let doc = r#"{"appPreferenceSettings":{"runningOnClose":true}}"#;
    let input = input(dir.path(), doc, SOURCE);
    assert_eq!(parse(&input, &AtomicBool::new(false)).unwrap().0.artifacts, 1);
    let remote = Input {
        input_id: "remote".into(), staged_path: std::path::PathBuf::from(r"\\server\share\remote.json"),
        object_id: None, companions: Vec::new(), metadata: input.metadata.clone(),
    };
    assert!(parse(&remote, &AtomicBool::new(false)).is_err());
    let alias = dir.path().join("alias.json");
    if std::os::windows::fs::symlink_file(&input.staged_path, &alias).is_ok() {
        let linked = Input { staged_path: alias, ..input };
        assert!(parse(&linked, &AtomicBool::new(false)).is_err());
    }
}

#[test]
fn no_partial_output_when_ceiling_too_small() {
    let dir = tempdir().unwrap();
    let input = input(dir.path(), r#"{"appPreferenceSettings":{"disableGpu":true}}"#, SOURCE);
    let frames = format!("{}\n{}\n",json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r1"}),json!({"type":"input","input_id":"i1","staged_path":input.staged_path,"metadata":input.metadata}));
    let mut out = Vec::new();
    assert!(protocol::run_protocol_with_limit(Cursor::new(frames), &mut out, 1).is_err());
    assert!(out.is_empty());
}
