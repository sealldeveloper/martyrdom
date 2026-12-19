use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
use tempfile::tempdir;

fn run_plugin(frames: &[Value]) -> (Vec<Value>, String, i32) {
    let bin = env!("CARGO_BIN_EXE_martyrdom-enterprise-vpn-rmm-recovery");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        for frame in frames {
            let line = serde_json::to_string(frame).unwrap();
            writeln!(stdin, "{line}").unwrap();
        }
    }

    let output = child.wait_with_output().expect("wait plugin");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let parsed: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid JSONL frame"))
        .collect();
    (parsed, stderr, output.status.code().unwrap_or(-1))
}

#[test]
fn subprocess_protocol_end_to_end() {
    let dir = tempdir().unwrap();

    // 1. TeamViewer Connections_incoming.txt
    let tv_path = dir.path().join("Connections_incoming.txt");
    std::fs::write(
        &tv_path,
        "123456789\tCORP-ADMIN\t12-04-2025 14:22:05\t12-04-2025 14:30:00\tCORP\\alice\tRemoteControl\t{11111111-2222-3333-4444-555555555555}\n",
    )
    .unwrap();

    // 2. AnyDesk service.conf
    let ad_path = dir.path().join("service.conf");
    std::fs::write(
        &ad_path,
        "ad.anynet.id=777888999\nad.security.pwd_hash=aabbccddeeff001122334455\nad.security.acl=111222333\n",
    )
    .unwrap();

    // 3. Cisco AnyConnect preferences.xml
    let ac_path = dir.path().join("preferences.xml");
    std::fs::write(
        &ac_path,
        "<AnyConnectPreferences><DefaultUser>jdoe</DefaultUser><DefaultHostAddress>vpn.example.org</DefaultHostAddress></AnyConnectPreferences>",
    )
    .unwrap();

    // 4. GlobalProtect PanGPS.log with SAML/cookie token preserved verbatim
    let gp_path = dir.path().join("PanGPS.log");
    std::fs::write(
        &gp_path,
        "P100-T200 04/12/2025 14:22:05:123 Info ( 1): Connecting to portal=gp.example.org user=jdoe SAMLResponse=TOPSECRET_SAML_DO_NOT_LEAK\n",
    )
    .unwrap();

    // 5. Cyberduck .duck plist
    let duck_path = dir.path().join("backup.duck");
    std::fs::write(
        &duck_path,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Protocol</key><string>sftp</string><key>Hostname</key><string>files.example.org</string><key>Port</key><string>22</string><key>Username</key><string>ops</string></dict></plist>"#,
    )
    .unwrap();

    let frames = vec![
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-1",
            "config": { "maxInputBytes": 16777216, "maxRecords": 1000 }
        }),
        json!({
            "type": "input",
            "input_id": "in-tv",
            "staged_path": tv_path,
            "metadata": { "source_path": "C:/Program Files/TeamViewer/Connections_incoming.txt" }
        }),
        json!({
            "type": "input",
            "input_id": "in-ad",
            "staged_path": ad_path,
            "metadata": { "source_path": "C:/ProgramData/AnyDesk/service.conf" }
        }),
        json!({
            "type": "input",
            "input_id": "in-ac",
            "staged_path": ac_path,
            "metadata": { "source_path": "C:/ProgramData/Cisco/preferences.xml" }
        }),
        json!({
            "type": "input",
            "input_id": "in-gp",
            "staged_path": gp_path,
            "metadata": { "source_path": "C:/Program Files/Palo Alto Networks/GlobalProtect/PanGPS.log" }
        }),
        json!({
            "type": "input",
            "input_id": "in-duck",
            "staged_path": duck_path,
            "metadata": { "source_path": "C:/Users/alice/AppData/Roaming/Cyberduck/Bookmarks/backup.duck" }
        }),
        json!({ "type": "finish" }),
    ];

    let (out, stderr, code) = run_plugin(&frames);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");

    assert_eq!(out[0]["type"], "ready");
    assert_eq!(out[0]["capabilities"]["teamviewer_aes_registry_recovery"], true);
    assert_eq!(out[0]["capabilities"]["forticlient_enc_recovery"], true);

    let artifacts: Vec<&Value> = out.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 5);

    let types: Vec<&str> = artifacts
        .iter()
        .map(|a| a["artifact"]["type"].as_str().unwrap())
        .collect();
    assert!(types.contains(&"remote.rmm_event"));
    assert!(types.contains(&"remote.saved_session"));
    assert!(types.contains(&"network.vpn_config"));
    assert!(types.contains(&"network.vpn_event"));

    let serialized_all = serde_json::to_string(&out).unwrap();
    assert!(serialized_all.contains("TOPSECRET_SAML_DO_NOT_LEAK"));
    assert!(serialized_all.contains("aabbccddeeff001122334455"));
    assert!(!serialized_all.contains("[REDACTED"));

    let completes: Vec<&Value> = out.iter().filter(|f| f["type"] == "complete").collect();
    assert_eq!(completes.len(), 5);
}

#[test]
fn subprocess_rejects_unknown_config_and_handles_cancel() {
    let dir = tempdir().unwrap();
    let tv_path = dir.path().join("Connections_incoming.txt");
    std::fs::write(&tv_path, "123456789\tADMIN\t12-04-2025 14:22:05\t12-04-2025 14:30:00\tuser\tRemoteControl\t{1}\n").unwrap();

    // Unknown config key must fail with INVALID_CONFIG and never echo secret value.
    let (out, _, code) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-bad",
            "config": { "bogusKey": "secret_probe_99" }
        }),
        json!({ "type": "finish" }),
    ]);
    assert_eq!(code, 0);
    assert_eq!(out[0]["type"], "error");
    assert_eq!(out[0]["code"], "INVALID_CONFIG");
    assert!(!serde_json::to_string(&out).unwrap().contains("secret_probe_99"));

    // Cancel before input must yield CANCELLED error + complete(cancelled: true).
    let (out2, _, code2) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-cancel",
            "config": {}
        }),
        json!({ "type": "cancel" }),
        json!({
            "type": "input",
            "input_id": "in-cancelled",
            "staged_path": tv_path,
            "metadata": { "source_path": "TeamViewer/Connections_incoming.txt" }
        }),
        json!({ "type": "finish" }),
    ]);
    assert_eq!(code2, 0);
    assert!(out2.iter().any(|f| f["type"] == "error" && f["code"] == "CANCELLED"));
    assert!(
        out2.iter()
            .any(|f| f["type"] == "complete" && f["stats"]["cancelled"] == true)
    );
}
