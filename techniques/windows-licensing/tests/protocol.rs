use serde_json::{Value, json};
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};
fn run(config: Value, path: PathBuf) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-licensing"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for frame in [
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":config}),
        json!({"type":"input","input_id":"one","staged_path":path,"metadata":{"source_path":"evidence/SOFTWARE"}}),
        json!({"type":"finish"}),
    ] {
        writeln!(stdin, "{frame}").unwrap();
    }
    drop(stdin);
    child.wait_with_output().unwrap()
}
#[test]
fn coordinator_configuration_emits_private_installation_and_secret_key_artifact() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/SOFTWARE.synthetic");
    let result = run(json!({"maxInputBytes":536870912}), path);
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
    let text = String::from_utf8(result.stdout).unwrap();
    let frames: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames.iter().filter(|f| f["type"] == "artifact").count(), 3);
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 3);
    assert!(!text.contains(env!("CARGO_MANIFEST_DIR")));
}
#[test]
fn unknown_configuration_is_rejected() {
    let result = run(json!({"exportAllSecrets":true}), PathBuf::from("missing"));
    assert!(result.status.success());
    assert!(
        String::from_utf8(result.stdout)
            .unwrap()
            .contains("INVALID_CONFIG")
    );
}
#[test]
fn manifest_and_schemas_match() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["network"], false);
    for output in manifest["outputs"].as_array().unwrap() {
        let schema: Value = serde_json::from_slice(
            &std::fs::read(
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("schemas")
                    .join(format!("{}.v1.json", output.as_str().unwrap())),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(output, &schema["properties"]["type"]["const"]);
    }
}
