use serde_json::{Value,json};
use std::{fs,io::Write,process::{Command,Stdio},time::{SystemTime,UNIX_EPOCH}};

const WIN: &str = r"C:\Users\Examiner\AppData\Roaming\Slack\storage\root-state.json";
const MSIX: &str = r"C:\Users\Examiner\AppData\Local\Packages\com.tinyspeck.slackdesktop_8yrtsj140pw4g\LocalCache\Roaming\Slack\storage\root-state.json";
const MAC: &str = "/Users/examiner/Library/Application Support/Slack/storage/root-state.json";
const LINUX: &str = "/home/examiner/.config/Slack/storage/root-state.json";
const VALID: &str = r#"{"workspaces":{"T054JFC9S2Z":{"name":"Example Workspace","url":"https://example-workspace.slack.com/","domain":"example-workspace","id":"T054JFC9S2Z","xoxp":"secret_marker","downloads":["secret_marker"]}},"token":"secret_marker"}"#;

fn run(label: &str, source: Option<&str>, data: &[u8], config: Value) -> (Vec<Value>, bool, String) {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir=std::env::temp_dir().join(format!("slack-profile-test-{}-{nanos}-{label}",std::process::id()));
    fs::create_dir(&dir).unwrap();
    let staged = dir.join("root-state.json"); fs::write(&staged,data).unwrap();
    let mut child=Command::new(env!("CARGO_BIN_EXE_martyrdom-slack-artifacts"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut input=child.stdin.take().unwrap();
    writeln!(input,"{}",json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"slack-profile-test","config":config})).unwrap();
    let mut metadata=json!({});
    if let Some(source) = source { metadata["source_path"]=json!(source); }
    writeln!(input,"{}",json!({"type":"input","input_id":"profile-1","staged_path":staged,"metadata":metadata})).unwrap();
    drop(input);
    let output=child.wait_with_output().unwrap(); fs::remove_dir_all(dir).unwrap();
    let text=String::from_utf8(output.stdout).unwrap();
    let stderr=String::from_utf8(output.stderr).unwrap();
    assert!(!text.contains("secret_marker"),"worker leaked non-allowlisted profile data");
    assert!(!stderr.contains("secret_marker"),"worker leaked profile data to stderr");
    (text.lines().map(|line|serde_json::from_str(line).unwrap()).collect(),output.status.success(),stderr)
}

#[test]
fn profile_workspace_id_is_correlated_and_noncredential() {
    for (i,source) in [WIN,MSIX,MAC,LINUX].iter().enumerate() {
        let (frames,success,stderr)=run(&format!("positive-{i}"),Some(source),VALID.as_bytes(),json!({}));
        assert!(success,"{stderr}");
        assert_eq!(frames.len(),3);
        assert_eq!(frames[0]["type"],"ready");
        assert_eq!(frames[1]["type"],"artifact");
        let artifact=&frames[1]["artifact"];
        assert_eq!(artifact["type"],"app.slack_workspace");
        assert_eq!(artifact["category"],"applications");
        assert_eq!(artifact["sensitivity"],"private");
        assert_eq!(artifact["attributes"],json!({"id":"T054JFC9S2Z","name":"Example Workspace","domain":"example-workspace"}));
        assert_eq!(artifact["provenance"]["source_file"],*source);
        assert_eq!(artifact["provenance"]["workspace_key"],"T054JFC9S2Z");
        assert_eq!(artifact["provenance"]["format"],"slack_root_state_workspaces");
        assert_eq!(frames[2]["type"],"complete");
        assert_eq!(frames[2]["stats"]["artifacts"],1);
        assert_eq!(frames[2]["stats"]["records_seen"],1);
    }
}

#[test]
fn optional_public_ctf_profile_fixture() {
    // Locally acquired public CTF evidence, never checked into this repository.
    let Ok(path) = std::env::var("MARTYRDOM_SLACK_TEST_ROOT_STATE") else { return; };
    let bytes=fs::read(&path).expect("read public CTF fixture");
    assert_eq!(bytes.len(),4830);
    let hash=Command::new("sha256sum").arg(&path).output().expect("sha256sum required when fixture test is enabled");
    assert!(hash.status.success(),"cannot hash fixture");
    let text=String::from_utf8(hash.stdout).unwrap();
    assert_eq!(text.split_whitespace().next().unwrap(),"49083730ea17e60eb6dced1d3757e05609e395bc68d85cd17dc299a99e6bdc49");
    let data:Value=serde_json::from_slice(&bytes).unwrap();
    let workspaces=data["workspaces"].as_object().unwrap();
    assert_eq!(workspaces.len(),1);
    let (id,entry)=workspaces.iter().next().unwrap();
    let expected=json!({"id":id,"name":entry["name"],"domain":entry["domain"]});
    let (frames,success,stderr)=run("public-fixture",Some("Users/GIC2024/AppData/Roaming/Slack/storage/root-state.json"),&bytes,json!({}));
    assert!(success,"{stderr}");
    assert_eq!(frames.len(),3);
    let artifact=&frames[1]["artifact"];
    assert_eq!(artifact["type"],"app.slack_workspace");
    assert_eq!(artifact["sensitivity"],"private");
    assert_eq!(artifact["attributes"],expected);
    assert_eq!(artifact["provenance"]["workspace_key"],json!(id));
    assert_eq!(frames[2]["stats"]["artifacts"],1);
}

#[test]
fn no_identity_from_partial_or_unknown_profile() {
    for (i,data) in [r#"{"appTeams":{"T054JFC9S2Z":{"name":"not enough"}},"token":"secret_marker"}"#,
        r#"{"workspaces":{"T054JFC9S2Z":{}},"token":"secret_marker"}"#,
        r#"{"workspaces":{"T054JFC9S2Z":{"name":"Example Workspace","domain":"example-workspace"}},"token":"secret_marker"}"#,
        r#"{"workspaces":{},"token":"secret_marker"}"#,
        r#"{"workspaces":{"T054JFC9S2Z":{"name":"Example Workspace","url":"https://example-workspace.slack.com/","domain":"example-workspace","id":"T054JFC9S2Z"},"T054JFC9S2Y":{}},"token":"secret_marker"}"#].iter().enumerate() {
        let (frames,success,_) = run(&format!("unsupported-{i}"),Some(WIN),data.as_bytes(),json!({}));
        assert!(success);
        assert_eq!(frames.len(),3);
        assert_eq!(frames[1]["type"],"warning");
        assert_eq!(frames[1]["code"],"UNSUPPORTED_PROFILE_STATE");
        assert_eq!(frames[2]["stats"]["artifacts"],0);
    }
}

#[test]
fn identity_mismatch_spoof_url_and_invalid_paths_fail_closed() {
    let bad = [
        ("mismatch",Some(WIN),r#"{"workspaces":{"T054JFC9S2Z":{"name":"Name","domain":"foo","id":"TDIFFERENT"}}}"#,"MALFORMED_EVIDENCE"),
        ("url",Some(WIN),r#"{"workspaces":{"T054JFC9S2Z":{"name":"Name","domain":"foo","url":"https://foo.slack.com.evil.tld/","id":"T054JFC9S2Z"}}}"#,"MALFORMED_EVIDENCE"),
        ("non-slack",Some("/home/examiner/.config/Other/storage/root-state.json"),VALID,"UNSAFE_INPUT"),
        ("fake-users-prefix",Some("/tmp/Users/examiner/AppData/Roaming/Slack/storage/root-state.json"),VALID,"UNSAFE_INPUT"),
        ("path-traversal",Some("/home/examiner/.config/Slack/storage/../root-state.json"),VALID,"UNSAFE_INPUT"),
        ("staged-only",None,VALID,"UNSAFE_INPUT"),
        ("malformed-json",Some(WIN),"{secret_marker","MALFORMED_EVIDENCE"),
    ];
    for (label,source,data,code) in bad {
        let (frames,success,_)=run(label,source,data.as_bytes(),json!({}));
        assert!(!success,"{label}");
        assert_eq!(frames[0]["type"],"ready");
        assert_eq!(frames.last().unwrap()["code"],code,"{label}");
        assert_eq!(frames.iter().filter(|frame|frame["type"]=="complete").count(),0);
        assert_eq!(frames.iter().filter(|frame|frame["type"]=="artifact").count(),0);
    }
}

#[test]
fn strict_file_and_record_budgets() {
    let oversize=vec![b' ';1024*1024+1];
    let (frames,success,_) = run("oversize",Some(WIN),&oversize,json!({}));
    assert!(!success); assert_eq!(frames.last().unwrap()["code"],"LIMIT_EXCEEDED");
    let (frames,success,_) = run("limit",Some(WIN),VALID.as_bytes(),json!({"maxRecords":1,"maxInputBytes":128}));
    assert!(!success); assert_eq!(frames.last().unwrap()["code"],"LIMIT_EXCEEDED");
    let mut records=serde_json::Map::new();
    for i in 0..129 {
        let id=format!("T{i:04}");
        records.insert(id.clone(),json!({"id":id,"name":"Example","domain":"example"}));
    }
    let data=serde_json::to_vec(&json!({"workspaces":records})).unwrap();
    let (frames,success,_) = run("records",Some(WIN),&data,json!({}));
    assert!(!success); assert_eq!(frames.last().unwrap()["code"],"LIMIT_EXCEEDED");
}

#[test]
fn manifest_selects_only_the_profile_file_with_bounded_size() {
    let manifest:Value=serde_json::from_slice(&fs::read(concat!(env!("CARGO_MANIFEST_DIR"),"/technique.json")).unwrap()).unwrap();
    let selector=manifest["selectors"].as_array().unwrap().iter()
        .find(|s|s["basename"]=="root-state.json").unwrap();
    assert_eq!(selector["pathSuffix"],"/Slack/storage/root-state.json");
    assert_eq!(selector["maximumBytes"],1024*1024);
    assert!(selector["pathContainsAny"].as_array().unwrap().len()>=4);
    assert!(manifest["outputs"].as_array().unwrap().contains(&json!("app.slack_workspace")));
}
