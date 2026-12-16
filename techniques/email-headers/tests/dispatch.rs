use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

fn protocol(commands: Vec<Value>) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-email-headers"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let writer = thread::spawn(move || {
        for command in commands {
            writeln!(stdin, "{command}")?;
            stdin.flush()?;
        }
        Ok::<_, std::io::Error>(())
    });
    let (sender, receiver) = mpsc::sync_channel(1);
    let collector = thread::spawn(move || {
        let mut bytes = vec![];
        let read = stdout.take(2 * 1024 * 1024 + 1).read_to_end(&mut bytes);
        if read.is_err() || bytes.len() > 2 * 1024 * 1024 {
            let _ = child.kill();
        }
        let status = child.wait();
        let _ = sender.send((read, status, bytes));
    });
    let result = receiver.recv_timeout(Duration::from_secs(15));
    if result.is_err() {
        #[cfg(target_os = "linux")]
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
        let _ = writer.join();
        let _ = collector.join();
        panic!("header protocol exceeded deadline");
    }
    let (read, status, bytes) = result.unwrap();
    writer.join().unwrap().unwrap();
    collector.join().unwrap();
    read.unwrap();
    assert!(status.unwrap().success());
    assert!(bytes.len() <= 2 * 1024 * 1024);
    String::from_utf8(bytes)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect()
}
fn start(config: Value) -> Value {
    json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"01J00000000000000000000000:batch-000000","config":config})
}
fn input(path: &std::path::Path, id: &str) -> Value {
    json!({"type":"input","input_id":id,"object_id":"01J00000000000000000000001","staged_path":path,"companions":[],"metadata":{"source_path":"mail/original.eml"}})
}
#[test]
fn app_shaped_max_input_bytes_dispatches_sparse_large_file_as_headers_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("large.eml");
    let prefix =
        b"From: a@example.invalid\r\nSubject: opt-in\r\nAuthorization: RAW_AUTH_SENTINEL\r\n\r\n";
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(prefix).unwrap();
    file.write_all(b"BODY_MUST_NOT_EMIT").unwrap();
    file.set_len(150_364_310).unwrap();
    drop(file);
    let frames = protocol(vec![
        start(json!({"maxInputBytes":268435456u64})),
        input(&path, "01J00000000000000000000000:batch-000000:0"),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    assert!(!frames.iter().any(|v| v["type"] == "error"));
    let artifact = &frames.iter().find(|v| v["type"] == "artifact").unwrap()["artifact"];
    assert_eq!(artifact["type"], "email.message_headers");
    assert_eq!(artifact["attributes"]["source_size_bytes"], 150_364_310);
    assert_eq!(artifact["attributes"]["read_prefix_bytes"], prefix.len());
    assert_eq!(artifact["provenance"]["byteLength"], prefix.len());
    let stats = &frames.last().unwrap()["stats"];
    assert_eq!(stats["header_records"], 1);
    assert_eq!(stats["messages"], 0);
    assert_eq!(stats["attachments"], 0);
    let output = serde_json::to_string(&frames).unwrap();
    for value in ["RAW_AUTH_SENTINEL", "BODY_MUST_NOT_EMIT", "message_sha256"] {
        assert!(!output.contains(value));
    }
}
#[test]
fn eager_96_inputs_keep_bounded_backpressure_and_every_completion() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("small.eml");
    std::fs::write(&path, b"Subject: bounded\n\nBODY").unwrap();
    let mut commands = vec![start(json!({"maxInputBytes":268435456u64}))];
    for n in 0..96 {
        commands.push(input(&path, &format!("input-{n}")));
    }
    commands.push(json!({"type":"finish"}));
    let frames = protocol(commands);
    assert_eq!(
        frames.iter().filter(|v| v["type"] == "artifact").count(),
        96
    );
    assert!(!frames.iter().any(|v| v["type"] == "error"));
    let complete: Vec<_> = frames.iter().filter(|v| v["type"] == "complete").collect();
    assert_eq!(complete.len(), 96);
    for (n, c) in complete.iter().enumerate() {
        assert_eq!(c["input_id"], format!("input-{n}"));
        assert_eq!(c["stats"]["messages"], 0);
    }
}
#[test]
fn invalid_config_cancel_and_reduced_output_fail_explicitly() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("small.eml");
    std::fs::write(&path, b"Subject: bounded\n\nBODY").unwrap();
    let frames = protocol(vec![
        start(json!({"headerOnly":false})),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert!(!frames.iter().any(|v| v["type"] == "artifact"));
    let frames = protocol(vec![
        start(json!({})),
        json!({"type":"cancel"}),
        input(&path, "cancelled"),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|v| v["code"] == "CANCELLED"));
    assert_eq!(frames.last().unwrap()["stats"]["partial"], true);
    let frames = protocol(vec![
        start(json!({"maxOutputBytes":1})),
        input(&path, "limited"),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|v| v["code"] == "OUTPUT_LIMIT"));
    assert_eq!(frames.last().unwrap()["stats"]["partial"], true);
    assert_eq!(frames.last().unwrap()["stats"]["header_records"], 0);
}
#[test]
fn separate_opt_in_manifest_and_normal_selector_contract() {
    let header: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    let normal: Value =
        serde_json::from_str(include_str!("../../email-parser/technique.json")).unwrap();
    assert_eq!(header["id"], "org.martyrdom.email.headers");
    assert_eq!(header["selectors"][0]["maximumBytes"], 268435456u64);
    assert_eq!(header["outputs"], json!(["email.message_headers"]));
    assert_eq!(header["limits"]["maxOutputMb"], 16);
    assert_eq!(normal["selectors"][0]["maximumBytes"], 134217728u64);
    assert!(
        !normal["outputs"]
            .as_array()
            .unwrap()
            .contains(&json!("email.message_headers"))
    );
}
