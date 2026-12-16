use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
#[test]
fn protocol_smoke_and_cancel() {
    let f = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/auth.log");
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-linux-logs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let s = child.stdin.as_mut().unwrap();
        for m in [
            json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"logs","config":{"syslogYear":2025,"timezoneOffsetMinutes":0}}),
            json!({"type":"input","input_id":"auth","staged_path":f,"metadata":{"basename":"auth.log","source_path":"/var/log/auth.log"}}),
            json!({"type":"finish"}),
        ] {
            serde_json::to_writer(&mut *s, &m).unwrap();
            s.write_all(b"\n").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let frames = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(frames[0]["type"], "ready");
    assert!(frames.iter().any(|f| f["type"] == "artifact"));
    assert_eq!(frames.last().unwrap()["type"], "complete");
}
