use std::{
    fs,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_windows_group_policy::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, json};
use tempfile::tempdir;

fn parse_fixture(name: &str, source: &str) -> CollectingSink {
    let input = InputMessage {
        input_id: name.into(),
        object_id: Some(json!(format!("object-{name}"))),
        staged_path: Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(name),
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!(source))]),
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    sink
}

#[test]
fn parses_policy_metadata_and_versions() {
    let sink = parse_fixture(
        "GPT.INI",
        "rebels/Policies/{B6EF39A3-E84F-4C1D-A032-00F042BE99B5}/GPT.INI",
    );
    assert_eq!(sink.artifacts.len(), 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "os.group_policy_policy");
    assert_eq!(artifact.attributes["version"], 65_543);
    assert_eq!(artifact.attributes["machine_version"], 7);
    assert_eq!(artifact.attributes["user_version"], 1);
    assert_eq!(
        artifact.attributes["policy_guid"],
        "{B6EF39A3-E84F-4C1D-A032-00F042BE99B5}"
    );
}

#[test]
fn parses_security_template_and_emits_cautious_findings() {
    let sink = parse_fixture(
        "GptTmpl.inf",
        "rebels/Policies/{EFF21FC3-F476-4AE0-9DDC-07BE32C98CE4}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf",
    );
    assert!(
        sink.artifacts
            .iter()
            .any(|a| a.artifact_type == "os.group_policy_security_setting"
                && a.attributes["name"] == "ClearTextPassword")
    );
    let rules: Vec<_> = sink
        .artifacts
        .iter()
        .filter(|a| a.artifact_type == "security.finding")
        .map(|a| a.attributes["rule_id"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"GPO_CLEAR_TEXT_PASSWORD"));
    assert!(rules.contains(&"GPO_WEAK_MINIMUM_PASSWORD_LENGTH"));
    assert!(rules.contains(&"GPO_SMB_SIGNING_NOT_REQUIRED"));
}

#[test]
fn decrypts_valid_gpp_cpassword_only_in_secret_artifact() {
    let sink = parse_fixture(
        "Groups.xml",
        "rebels/Policies/{B6EF39A3-E84F-4C1D-A032-00F042BE99B5}/Machine/Preferences/Groups/Groups.xml",
    );
    let preference = sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "os.group_policy_preference_account")
        .unwrap();
    assert_eq!(preference.sensitivity, "secret");
    assert_eq!(preference.attributes["recovered_password"], "Password123!");
    assert_eq!(preference.attributes["cpassword_valid"], true);
    let finding = sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "security.finding")
        .unwrap();
    assert_eq!(finding.attributes["rule_id"], "GPP_RECOVERABLE_CPASSWORD");
    assert!(
        !serde_json::to_string(finding)
            .unwrap()
            .contains("Password123!")
    );
}

#[test]
fn parses_script_configuration_and_file_metadata() {
    let sink = parse_fixture(
        "Scripts.ini",
        "rebels/Policies/{11111111-1111-1111-1111-111111111111}/Machine/Scripts/Scripts.ini",
    );
    assert_eq!(
        sink.artifacts
            .iter()
            .filter(|a| a.artifact_type == "os.group_policy_script")
            .count(),
        2
    );
    assert!(
        sink.artifacts
            .iter()
            .any(|a| a.artifact_type == "security.finding"
                && a.attributes["rule_id"] == "GPO_REMOTE_SCRIPT")
    );
    let script = parse_fixture(
        "bootstrap.ps1",
        "rebels/Policies/{11111111-1111-1111-1111-111111111111}/Machine/Scripts/Startup/bootstrap.ps1",
    );
    assert_eq!(script.artifacts[0].artifact_type, "os.group_policy_script");
    assert_eq!(
        script.artifacts[0].attributes["sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
}

#[test]
fn parses_registry_pol_binary_and_detects_defender_disable() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("Registry.pol");
    let mut bytes = b"PReg".to_vec();
    bytes.extend_from_slice(&1u32.to_le_bytes());
    add_registry_record(
        &mut bytes,
        "Software\\Policies\\Microsoft\\Windows Defender",
        "DisableAntiSpyware",
        4,
        &1u32.to_le_bytes(),
    );
    add_registry_record(
        &mut bytes,
        "Software\\Policies\\Microsoft\\Windows\\PowerShell",
        "ExecutionPolicy",
        1,
        &utf16z("Unrestricted"),
    );
    fs::write(&path, bytes).unwrap();
    let input = InputMessage {
        input_id: "registry".into(),
        object_id: None,
        staged_path: path,
        companions: vec![],
        metadata: Map::from_iter([(
            "source_path".into(),
            json!("rebels/Policies/{3EF191ED-9090-44C9-B436-C2766F6F0156}/Machine/Registry.pol"),
        )]),
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(
        sink.artifacts
            .iter()
            .filter(|a| a.artifact_type == "os.group_policy_registry_setting")
            .count(),
        2
    );
    let rules: Vec<_> = sink
        .artifacts
        .iter()
        .filter(|a| a.artifact_type == "security.finding")
        .map(|a| a.attributes["rule_id"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"GPO_DEFENDER_DISABLED"));
    assert!(rules.contains(&"GPO_POWERSHELL_EXECUTION_POLICY_WEAK"));
}

fn utf16z(value: &str) -> Vec<u8> {
    value
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn add_registry_record(out: &mut Vec<u8>, key: &str, name: &str, kind: u32, data: &[u8]) {
    out.extend_from_slice(&(b'[' as u16).to_le_bytes());
    out.extend_from_slice(&utf16z(key));
    out.extend_from_slice(&(b';' as u16).to_le_bytes());
    out.extend_from_slice(&utf16z(name));
    out.extend_from_slice(&(b';' as u16).to_le_bytes());
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(b';' as u16).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(b';' as u16).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&(b']' as u16).to_le_bytes());
}

#[cfg(unix)]
#[test]
fn rejects_symlink_input() {
    use std::os::unix::fs::symlink;
    let dir = tempdir().unwrap();
    let target = dir.path().join("GPT.INI");
    let link = dir.path().join("linked-GPT.INI");
    fs::write(&target, "[General]\nVersion=1\n").unwrap();
    symlink(&target, &link).unwrap();
    let input = InputMessage {
        input_id: "link".into(),
        object_id: None,
        staged_path: link,
        companions: vec![],
        metadata: Map::from_iter([(
            "source_path".into(),
            json!("x/Policies/{11111111-1111-1111-1111-111111111111}/GPT.INI"),
        )]),
    };
    let error = parse_input(
        &input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::UnsupportedInput(_)));
}

#[test]
fn cancellation_fails_closed() {
    let input = InputMessage {
        input_id: "cancel".into(),
        object_id: None,
        staged_path: Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/GPT.INI"),
        companions: vec![],
        metadata: Map::new(),
    };
    let cancelled = Arc::new(AtomicBool::new(true));
    let error = parse_input(
        &input,
        &ParseConfig::default(),
        cancelled,
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));
}
