//! Optional read-only release validation against the prepared Windows corpus.
//! The test is skipped when the corpus is not mounted.

use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

#[test]
fn prepared_jimmy_corpus_matches_known_accounts_and_profiles() {
    let Ok(root) = std::env::var("MARTYRDOM_WINDOWS_REGISTRY_CORPUS") else {
        eprintln!("skipping: explicit registry corpus not configured; no hive read");
        return;
    };
    let root = Path::new(&root);
    if !root.join("SAM").is_file()
        || !root.join("SOFTWARE").is_file()
        || !root.join("SYSTEM").is_file()
    {
        eprintln!("skipping: prepared corpus is not mounted");
        return;
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-accounts"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let messages = [
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"corpus","config":{}}),
        json!({"type":"input","input_id":"sam","object_id":"tsk:9104","staged_path":root.join("SAM"),"metadata":{"basename":"SAM","source_path":"/Windows/System32/config/SAM"}}),
        json!({"type":"input","input_id":"software","staged_path":root.join("SOFTWARE"),"metadata":{"basename":"SOFTWARE","source_path":"/Windows/System32/config/SOFTWARE"}}),
        json!({"type":"input","input_id":"system","staged_path":root.join("SYSTEM"),"metadata":{"basename":"SYSTEM","source_path":"/Windows/System32/config/SYSTEM"}}),
        json!({"type":"finish"}),
    ];
    {
        let stdin = child.stdin.as_mut().unwrap();
        for message in messages {
            serde_json::to_writer(&mut *stdin, &message).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let frames = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert!(
        !frames.iter().any(|f| f["type"] == "error"),
        "protocol errors: {frames:?}"
    );
    let artifacts = frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .map(|f| &f["artifact"])
        .collect::<Vec<_>>();
    let users = artifacts
        .iter()
        .filter(|a| a["type"] == "os.account" && a["attributes"]["account_type"] == "user")
        .map(|a| {
            (
                a["attributes"]["username"].as_str().unwrap().to_owned(),
                a["attributes"]["rid"].as_str().unwrap().to_owned(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        users,
        BTreeMap::from([
            ("Administrator".into(), "500".into()),
            ("BillyBob".into(), "1001".into()),
            ("Guest".into(), "501".into()),
            ("HomeGroupUser$".into(), "1002".into()),
            ("Jimmy Wilson".into(), "1004".into()),
            ("Sgt. Joe T. Nameless".into(), "1003".into())
        ])
    );
    let host = artifacts
        .iter()
        .find(|a| a["type"] == "os.host_identity")
        .unwrap();
    assert_eq!(
        host["attributes"]["machine_sid"],
        "S-1-5-21-1171287513-3642516788-2358256967"
    );
    assert_eq!(host["attributes"]["name"], "IACIS-HDD-2014");
    let profiles = artifacts
        .iter()
        .filter(|a| a["type"] == "os.user_profile")
        .map(|a| {
            (
                a["attributes"]["sid"].as_str().unwrap().to_owned(),
                a["attributes"]["path"].as_str().unwrap().to_owned(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        profiles
            .get("S-1-5-21-1171287513-3642516788-2358256967-1001")
            .map(String::as_str),
        Some("C:/Users/BillyBob")
    );
    assert_eq!(
        profiles
            .get("S-1-5-21-1171287513-3642516788-2358256967-1003")
            .map(String::as_str),
        Some("C:/Users/Sgt. Joe T. Nameless")
    );
    assert_eq!(
        profiles
            .get("S-1-5-21-1171287513-3642516788-2358256967-1004")
            .map(String::as_str),
        Some("C:/Users/Jimmy Wilson")
    );
    let serialized = serde_json::to_string(&artifacts)
        .unwrap()
        .to_ascii_lowercase();
    for artifact in &artifacts {
        let attrs = artifact["attributes"].as_object().unwrap();
        for key in [
            "password_hash",
            "nt_hash",
            "ntlm_hash",
            "lm_hash",
            "security_answer",
            "security_answers",
            "raw_reset_data",
            "supplementalcredentials",
        ] {
            assert!(!attrs.contains_key(key));
        }
        if attrs.get("account_type").and_then(Value::as_str) == Some("user") {
            assert_eq!(attrs["credential_processing_state"], "NOT_EXTRACTED");
            assert_eq!(attrs["password_hashes_emitted"], false);
            assert_eq!(attrs["security_answers_emitted"], false);
        }
    }
    assert!(!serialized.contains("security_answer\":"));
    assert!(!serialized.contains("supplementalcredentials"));
}
