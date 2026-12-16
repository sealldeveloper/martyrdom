use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};

use martyrdom_tsk_worker::{PROTOCOL_VERSION, WorkerFrame};

#[test]
fn stdout_contains_only_json_protocol_frames() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-tsk-worker");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "type": "hello",
            "request_id": "hello-1",
            "protocol": PROTOCOL_VERSION,
            "coordinator_version": "test"
        })
    )
    .unwrap();
    drop(stdin);

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str::<WorkerFrame>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(frames.len(), 2);
    assert!(matches!(frames[0], WorkerFrame::Ready { .. }));
    assert!(matches!(frames[1], WorkerFrame::Complete { .. }));
}

#[test]
fn bitlocker_unavailable_frames_never_reflect_the_recovery_password() {
    const PASSWORD: &str = "000000-000000-000000-000000-000000-000000-000000-000000";
    let binary = env!("CARGO_BIN_EXE_martyrdom-tsk-worker");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "type": "unlock_bitlocker",
            "request_id": "unlock-disabled",
            "handle": "native:volume-1",
            "volume_object_id": "volume:0:0:4096",
            "recovery_password": PASSWORD
        })
    )
    .unwrap();
    drop(stdin);

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stdout.contains(PASSWORD));
    assert!(!stderr.contains(PASSWORD));
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str::<WorkerFrame>(line).unwrap())
        .collect::<Vec<_>>();
    assert!(
        matches!(frames.first(), Some(WorkerFrame::Error { code, .. }) if code == "NATIVE_TSK_UNAVAILABLE")
    );
    assert!(matches!(frames.last(), Some(WorkerFrame::Complete { .. })));
}

#[test]
fn protocol_mismatch_is_a_framed_error() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-tsk-worker");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "type": "hello",
            "request_id": "hello-bad",
            "protocol": "martyrdom.tsk-worker/v999"
        })
    )
    .unwrap();
    drop(stdin);

    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let error: WorkerFrame = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    let complete: WorkerFrame = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    assert!(matches!(error, WorkerFrame::Error { code, .. } if code == "PROTOCOL_MISMATCH"));
    assert!(matches!(complete, WorkerFrame::Complete { .. }));
    assert!(child.wait().unwrap().success());
}
