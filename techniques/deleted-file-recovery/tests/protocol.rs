use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::Value;

#[test]
fn protocol_advertises_fail_closed_coordinator_boundary() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-deleted-file-recovery");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "{{\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"run-1\",\"config\":{{}}}}").unwrap();
    writeln!(
        stdin,
        "{{\"type\":\"input\",\"input_id\":\"source-1\",\"staged_path\":\"/not/opened/image.img\"}}"
    )
    .unwrap();
    writeln!(stdin, "{{\"type\":\"finish\"}}").unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let frames = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(
        frames[0]["capabilities"]["coordinator_materialization_required"],
        true
    );
    assert_eq!(frames[0]["capabilities"]["direct_evidence_access"], false);
    assert_eq!(frames[1]["type"], "error");
    assert_eq!(frames[1]["code"], "COORDINATOR_MATERIALIZATION_REQUIRED");
    assert_eq!(frames[1]["recoverable"], false);
    assert_eq!(frames[2]["type"], "complete");
    assert_eq!(frames[2]["stats"]["derived_files"], 0);
}
