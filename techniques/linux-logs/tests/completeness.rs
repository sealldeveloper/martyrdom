use martyrdom_linux_logs::{CollectingSink, InputMessage, LinuxLogsRun, ParseConfig, PluginError};
use serde_json::{Map, Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};

#[test]
fn resource_limits_are_fatal_instead_of_successful_partial_results() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("syslog");
    std::fs::write(
        &path,
        "Jan 20 00:00:00 host app: first\nJan 20 00:00:01 host app: final\n",
    )
    .unwrap();
    for config in [
        ParseConfig {
            max_records: 1,
            ..ParseConfig::default()
        },
        ParseConfig {
            max_artifacts: 1,
            ..ParseConfig::default()
        },
    ] {
        let mut run = LinuxLogsRun::new(config, Arc::new(AtomicBool::new(false)));
        run.ingest(InputMessage {
            input_id: "log".into(),
            object_id: Some(json!(123)),
            staged_path: path.clone(),
            companions: vec![],
            metadata: Map::from_iter([("source_path".into(), json!("/var/log/syslog"))]),
        })
        .unwrap();
        let mut sink = CollectingSink::default();
        let error = run.finish(&mut sink).unwrap_err();
        assert!(matches!(
            error,
            PluginError::RecordLimit(1) | PluginError::ArtifactLimit(1)
        ));
        assert!(!error.recoverable());
        assert_eq!(sink.artifacts.len(), 1);
        assert!(sink.warnings.is_empty());
    }
    let mut line_limited = LinuxLogsRun::new(
        ParseConfig {
            max_text_bytes: 16,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    line_limited
        .ingest(InputMessage {
            input_id: "line".into(),
            object_id: None,
            staged_path: path,
            companions: vec![],
            metadata: Map::new(),
        })
        .unwrap();
    let error = line_limited
        .finish(&mut CollectingSink::default())
        .unwrap_err();
    assert!(matches!(error, PluginError::TextTooLarge { .. }));
    assert!(!error.recoverable());
    assert!(!PluginError::Cancelled.recoverable());
    assert!(!PluginError::OutputLimit(1).recoverable());
    assert!(
        !PluginError::InputTooLarge {
            actual: 2,
            limit: 1
        }
        .recoverable()
    );
    assert!(
        !PluginError::TotalInputTooLarge {
            actual: 2,
            limit: 1
        }
        .recoverable()
    );
}

#[test]
fn protocol_resource_failure_does_not_emit_a_successful_complete_frame() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("syslog");
    std::fs::write(
        &path,
        "Jan 20 00:00:00 host app: first\nJan 20 00:00:01 host app: final\n",
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-linux-logs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        for frame in [
            json!({"type":"start", "protocol":"martyrdom.plugin/v1", "run_id":"bounded", "config":{"maxRecords":1}}),
            json!({"type":"input", "input_id":"log", "staged_path":path, "metadata":{"source_path":"/var/log/syslog"}}),
            json!({"type":"finish"}),
        ] {
            serde_json::to_writer(&mut stdin, &frame).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let frames: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(frames.iter().any(|frame| frame["type"] == "error"
        && frame["code"] == "RECORD_LIMIT"
        && frame["recoverable"] == false));
    assert!(!frames.iter().any(|frame| frame["type"] == "complete"));
}
