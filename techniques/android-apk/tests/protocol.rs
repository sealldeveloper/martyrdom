use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
#[test]
fn enforces_start_before_input() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-android-apk");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"type":"input","input_id":"x","staged_path":"/nonexistent.apk"})
    )
    .unwrap();
    writeln!(stdin, "{}", json!({"type":"finish"})).unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let frames = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
}
