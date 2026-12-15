use std::{io::Write, process::{Command,Stdio}};
use rusqlite::Connection;
use serde_json::{Value,json};

fn worker(frames:&str) -> (bool,String,String) {
    let mut child=Command::new(env!("CARGO_BIN_EXE_martyrdom-skype-classic"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(frames.as_bytes()).unwrap();
    let out=child.wait_with_output().unwrap();
    (out.status.success(),String::from_utf8(out.stdout).unwrap(),String::from_utf8(out.stderr).unwrap())
}
#[test]
fn native_jsonl_and_no_error_echo() {
    let dir=tempfile::tempdir().unwrap(); let path=dir.path().join("staged");
    let db=Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE Messages(id INTEGER PRIMARY KEY,timestamp INTEGER,author TEXT,from_dispname TEXT,chatname TEXT,body_xml TEXT); CREATE TABLE Chats(id); CREATE TABLE Conversations(id); INSERT INTO Messages VALUES(1,1375219588,'sender','display','c','safe text');").unwrap();drop(db);
    let frames=format!("{}\n{}\n{}\n", json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
        json!({"type":"input","input_id":"one","staged_path":path,"metadata":{"source_path":"C:/Users/R/AppData/Roaming/Skype/p/main.db"}}), json!({"type":"finish"}));
    let (success,stdout,stderr)=worker(&frames);
    assert!(success,"worker failed: {stderr}");
    let output:Vec<Value>=stdout.lines().map(|line|serde_json::from_str(line).unwrap()).collect();
    assert_eq!(output[0]["type"],"ready");
    assert_eq!(output.last().unwrap()["type"],"complete");
    assert_eq!(output.last().unwrap()["stats"]["messages"],1);
    assert!(output.iter().any(|frame|frame["type"]=="warning" && frame["code"]=="SNAPSHOT_ONLY"));
    let (success,stdout,stderr)=worker("{\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"r\"}\n{\"type\":\"input\",\"input_id\":\"x\",\"staged_path\":\"password=private\",\"metadata\":{\"source_path\":\"bad\"}}\n");
    assert!(!success);
    assert!(!stdout.contains("password=private") && !stderr.contains("password=private"));
    assert!(stdout.lines().any(|line| serde_json::from_str::<Value>(line).unwrap()["type"]=="error"));
}
