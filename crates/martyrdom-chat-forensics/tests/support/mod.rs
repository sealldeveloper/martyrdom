#![allow(dead_code)]
use serde_json::{Value, json};
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

pub fn core() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_martyrdom-chat-forensics"))
}
pub fn temporary() -> tempfile::TempDir {
    // Resolve only the synthetic test temp root, never an evidence/input path.
    let root = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    tempfile::Builder::new()
        .prefix("martyrdom-chat-synthetic-")
        .tempdir_in(root)
        .unwrap()
}
pub fn wrapper(service: &str) -> PathBuf {
    let dir = std::env::var_os("MARTYRDOM_CHAT_BIN_DIR").expect("Build all five wrappers and set MARTYRDOM_CHAT_BIN_DIR to their shared binary directory; see README acceptance commands");
    PathBuf::from(dir).join(format!(
        "martyrdom-{service}-artifacts{}",
        std::env::consts::EXE_SUFFIX
    ))
}
pub fn start(config: Value) -> Value {
    json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"synthetic-run","config":config})
}
pub fn input(path: &Path, source: &str) -> Value {
    json!({"type":"input","input_id":"synthetic-input","staged_path":path,"object_id":7,"metadata":{"source_path":source}})
}
pub fn execute(binary: &Path, service: Option<&str>, frames: &[Value]) -> (Output, Vec<Value>) {
    let mut command = Command::new(binary);
    if let Some(s) = service {
        command.arg(s);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn actual protocol process");
    let mut writer = child.stdin.take().unwrap();
    let bytes: Vec<u8> = frames
        .iter()
        .flat_map(|f| {
            let mut line = serde_json::to_vec(f).unwrap();
            line.push(b'\n');
            line
        })
        .collect();
    let feeding = std::thread::spawn(move || {
        let _ = writer.write_all(&bytes);
    });
    let output = child.wait_with_output().expect("wait for protocol process");
    feeding.join().unwrap();
    let values = std::str::from_utf8(&output.stdout)
        .expect("UTF-8 protocol stdout")
        .lines()
        .map(|s| serde_json::from_str(s).expect("NDJSON only"))
        .collect();
    (output, values)
}
pub fn run(service: &str, name: &str, bytes: &[u8], config: Value) -> (Output, Vec<Value>) {
    let dir = temporary();
    let path = dir.path().join(name.rsplit('/').next().unwrap());
    std::fs::write(&path, bytes).unwrap();
    execute(
        &core(),
        Some(service),
        &[start(config), input(&path, name), json!({"type":"finish"})],
    )
}
pub fn artifacts(values: &[Value], kind: &str) -> Vec<Value> {
    values
        .iter()
        .filter(|f| f["type"] == "artifact" && f["artifact"]["type"] == kind)
        .map(|f| f["artifact"].clone())
        .collect()
}
pub fn complete(values: &[Value]) -> usize {
    values.iter().filter(|f| f["type"] == "complete").count()
}
pub fn success(output: &Output, frames: &[Value]) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(complete(frames), 1);
    assert!(!frames.iter().any(|f| f["type"] == "error"));
}
pub fn fatal(output: &Output, frames: &[Value]) {
    assert!(!output.status.success());
    assert_eq!(complete(frames), 0);
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "error" && f["recoverable"] == false)
    );
}
pub fn no_secret(frames: &[Value]) {
    let text = serde_json::to_string(frames).unwrap();
    for sentinel in [
        "FAKE_AUTH_SENTINEL",
        "FAKE_HASH_SENTINEL",
        "FAKE_KEY_SENTINEL",
        "FAKE_TOKEN_SENTINEL",
        "FAKE_PASSWORD_SENTINEL",
    ] {
        assert!(
            !text.contains(sentinel),
            "leaked forbidden synthetic sentinel"
        );
    }
}
pub fn signal_fixture(path: &Path) {
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute_batch("CREATE TABLE messages(id TEXT,conversationId TEXT,sent_at INTEGER,received_at INTEGER,type TEXT,body TEXT,json TEXT); CREATE TABLE conversations(id TEXT,json TEXT,name TEXT,type TEXT);").unwrap();
    let conversation=json!({"e164":"+15550001111","profileName":"Synthetic person","auth":"FAKE_AUTH_SENTINEL","key":"FAKE_KEY_SENTINEL"}).to_string();
    db.execute(
        "INSERT INTO conversations VALUES (?1,?2,?3,?4)",
        rusqlite::params!["conv-01", conversation, "Synthetic person", "private"],
    )
    .unwrap();
    let message=json!({"sourceServiceId":"synthetic-sender","quote":{"id":"older-id"},"attachments":[{"path":"attachments/fake.txt","fileName":"fake.txt","contentType":"text/plain","key":"FAKE_KEY_SENTINEL","digest":"FAKE_HASH_SENTINEL"}],"token":"FAKE_TOKEN_SENTINEL","password":"FAKE_PASSWORD_SENTINEL"}).to_string();
    db.execute(
        "INSERT INTO messages VALUES (?1,?2,?3,?4,?5,?6,?7)",
        rusqlite::params![
            "msg-9007199254740993",
            "conv-01",
            1700000000123i64,
            1700000000456i64,
            "incoming",
            "Synthetic local message",
            message
        ],
    )
    .unwrap();
}
