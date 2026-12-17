use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
fn run(source: &str, bytes: &[u8]) -> Vec<Value> {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(bytes).unwrap();
    let (ok, frames) = run_path(source, file.path(), json!({}));
    assert!(ok, "{frames:?}");
    assert_eq!(frames.last().unwrap()["type"], "complete");
    frames
        .iter()
        .filter_map(|f| f.get("artifact").cloned())
        .collect()
}
fn run_path(source: &str, path: &std::path::Path, config: Value) -> (bool, Vec<Value>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-signal-artifacts"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for frame in [
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":config}),
        json!({"type":"input","input_id":"i","staged_path":path,"metadata":{"source_path":source}}),
        json!({"type":"finish"}),
    ] {
        writeln!(stdin, "{frame}").unwrap();
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("CANARY"));
    let frames = text
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    (out.status.success(), frames)
}
#[test]
fn events() {
    for (path, app) in [
        ("/CANARY/Zoom/logs/zoom.log", "zoom"),
        ("/Facebook Messenger/logs/main.log", "messenger"),
        ("/Signal/logs/log.log", "signal"),
        (r"C:\Slack\logs\browser.log", "slack"),
        ("/discord/logs/MAIN.LOG", "discord"),
        ("/Electron/logs/main.log", "electron"),
    ] {
        let a = run(path, include_bytes!("fixtures/events.txt"));
        assert_eq!(a.len(), 3);
        assert_eq!(a[0]["type"], "app.log_event");
        assert_eq!(a[0]["timestamp"], "2025-01-02T01:04:05+00:00");
        assert_eq!(a[0]["attributes"]["app"], app);
        assert_eq!(a[0]["attributes"]["event"], "load_started");
        assert_eq!(a[1]["attributes"]["event"], "load_finished");
        assert_eq!(a[1]["attributes"]["level"], "info");
        assert_eq!(a[2]["attributes"]["line_number"], 5);
        assert_eq!(a[2]["attributes"]["event"], "load_failed");
        assert!(a[2].get("timestamp").is_none());
    }
}
#[test]
fn catalog_only() {
    let file = tempfile::NamedTempFile::new().unwrap();
    rusqlite::Connection::open(file.path())
        .unwrap()
        .execute_batch(include_str!("fixtures/schema.sql"))
        .unwrap();
    let bytes = std::fs::read(file.path()).unwrap();
    for path in [
        "/Messenger/messenger.db",
        "/Signal/signal.db",
        "/Library/Application Support/zoom.us/data/in_progress_infos.db",
        "/Library/Application Support/zoom.us/data/zoomus.zmdb.default.noenc.rlock.db",
    ] {
        let a = run(path, &bytes);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0]["type"], "app.sqlite_store");
        let f = &a[0]["attributes"];
        assert_eq!(f["state"], "readable");
        assert_eq!(f["user_version"], 42);
        assert_eq!(f["table_count"], 1);
        assert_eq!(f["index_count"], 1);
        assert_eq!(f["view_count"], 1);
    }
}
#[test]
fn opaque_and_legacy() {
    let a = run(
        "/Library/Application Support/zoom.us/data/CANARY/x.encks.db",
        b"CANARY",
    );
    assert_eq!(a[0]["attributes"]["state"], "opaque");
    assert!(a[0]["attributes"].get("table_count").is_none());
    assert_eq!(
        run("/Slack/slack.db", b"SQLite format 3\0")[0]["attributes"]["state"],
        "invalid_header"
    );
    assert_eq!(
        run("/Signal/sql/db.sqlite", b"opaque")[0]["type"],
        "chat.store"
    );
}
#[test]
fn excluded() {
    for path in [
        "/Library/Application Support/zoom.us/data/x/._x.encks.db",
        "/other/x.encks.db",
        "/other/logs/main.log",
        "/Signal/logs/._log.log",
        "/Slack/logs/sub/main.log",
        "/Discord/Cookies",
    ] {
        assert!(run(path, b"app ready").is_empty());
    }
}
#[test]
fn selectors() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    for s in &manifest["selectors"].as_array().unwrap()[..3] {
        assert_eq!(s["maximumBytes"], 8589934592u64);
    }
    assert_eq!(manifest["version"], "0.2.0");
    assert_eq!(manifest["selectors"][3]["basename"], "config.json");
    assert_eq!(manifest["selectors"][3]["maximumBytes"], 65536);
    assert!(manifest["outputs"].as_array().unwrap().contains(&json!("app.signal_profile")));
    for s in &manifest["selectors"].as_array().unwrap()[4..] {
        assert!(s.get("pathContains").is_some() || s.get("pathContainsAny").is_some());
        assert!(s.get("basename").is_some() || s["pathSuffix"] == ".encks.db");
        assert_eq!(s["maximumBytes"], 33554432);
    }
}

#[test]
fn large_path_database_and_current_aliases_are_streamed() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let db = rusqlite::Connection::open(file.path()).unwrap();
    db.execute_batch("CREATE TABLE conversations(id TEXT PRIMARY KEY,json TEXT,name TEXT,type TEXT);CREATE TABLE messages(id TEXT PRIMARY KEY,conversation_id TEXT,sentAt INTEGER,receivedAt INTEGER,messageType TEXT,body TEXT,json TEXT);INSERT INTO conversations VALUES('c','{}','Current','private');INSERT INTO messages VALUES('m','c',1,2,'incoming','hello','{}');").unwrap();
    drop(db);
    std::fs::OpenOptions::new()
        .write(true)
        .open(file.path())
        .unwrap()
        .set_len(40 * 1024 * 1024)
        .unwrap();
    let (ok, frames) = run_path("/Signal/sql/db.sqlite", file.path(), json!({}));
    assert!(ok, "{frames:?}");
    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["bytes_read"], 40 * 1024 * 1024u64);
    assert!(
        frames
            .iter()
            .any(|f| f["artifact"]["type"] == "chat.message")
    );
}

#[test]
fn views_cannot_substitute_for_signal_tables() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let db = rusqlite::Connection::open(file.path()).unwrap();
    db.execute_batch("CREATE TABLE backing(id TEXT,conversationId TEXT,sent_at INTEGER,received_at INTEGER,type TEXT,body TEXT,json TEXT);CREATE VIEW messages AS SELECT * FROM backing;CREATE TABLE conversations(id TEXT,json TEXT);").unwrap();
    drop(db);
    let (ok, frames) = run_path("/Signal/sql/db.sqlite", file.path(), json!({}));
    assert!(ok, "{frames:?}");
    let store = frames
        .iter()
        .find_map(|f| f.get("artifact"))
        .filter(|a| a["type"] == "chat.store")
        .unwrap();
    assert_eq!(store["attributes"]["state"], "unsupported");
    assert!(
        !frames
            .iter()
            .any(|f| f["artifact"]["type"] == "chat.message")
    );
}

#[test]
fn record_and_input_bounds_fail_closed() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let db = rusqlite::Connection::open(file.path()).unwrap();
    db.execute_batch("CREATE TABLE conversations(id TEXT,json TEXT);CREATE TABLE messages(id TEXT,conversationId TEXT,sent_at INTEGER,received_at INTEGER,type TEXT,body TEXT,json TEXT);INSERT INTO conversations VALUES('a','{}'),('b','{}');").unwrap();
    drop(db);
    let (ok, frames) = run_path(
        "/Signal/sql/db.sqlite",
        file.path(),
        json!({"maxRecords":1}),
    );
    assert!(!ok);
    assert!(frames.iter().any(|f| f["code"] == "LIMIT_EXCEEDED"));
    let size = std::fs::metadata(file.path()).unwrap().len();
    let (ok, frames) = run_path(
        "/Signal/sql/db.sqlite",
        file.path(),
        json!({"maxInputBytes":size-1,"maxTotalInputBytes":size-1}),
    );
    assert!(!ok);
    assert!(frames.iter().any(|f| f["code"] == "LIMIT_EXCEEDED"));
}

// Synthetic fixtures only. A source path is attribution, not an authenticated
// Signal app profile; secret values must never reach stdout, stderr or artifacts.
fn profile_request(path:Option<&str>,legacy_alias:bool,bytes:&[u8],companions:bool)->(bool,Vec<Value>,String){
 let mut file=tempfile::NamedTempFile::new().unwrap();file.write_all(bytes).unwrap();
 let mut metadata=json!({});
 if let Some(path)=path { metadata[if legacy_alias{"sourcePath"}else{"source_path"}]=json!(path); }
 let mut child=Command::new(env!("CARGO_BIN_EXE_martyrdom-signal-artifacts")).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
 let mut stdin=child.stdin.take().unwrap();
 for frame in [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test"}),json!({"type":"input","input_id":"i","staged_path":file.path(),"metadata":metadata,"companions":if companions{vec!["/tmp/secret"]}else{vec![]}}),json!({"type":"finish"})] {writeln!(stdin,"{frame}").unwrap();}drop(stdin);
 let out=child.wait_with_output().unwrap();
 let text=String::from_utf8(out.stdout).unwrap();let stderr=String::from_utf8(out.stderr).unwrap();
 assert!(!text.contains("SECRET_CANARY") && !stderr.contains("SECRET_CANARY"));
 (out.status.success(),text.lines().map(|s|serde_json::from_str(s).unwrap()).collect(),stderr)
}
fn profile_artifacts(frames:&[Value])->Vec<&Value>{frames.iter().filter(|f|f["type"]=="artifact").map(|f|&f["artifact"]).collect()}
fn profile_warning(frames:&[Value],code:&str)->bool{frames.iter().any(|f|f["type"]=="warning" && f["code"]==code)}
#[test]fn profile_presence_no_secret_output(){
 let profiles=["/home/test/.config/Signal/config.json","home/test/.config/Signal/config.json","C:\\Users\\test\\AppData\\Roaming\\Signal\\config.json","/Users/test/AppData/Roaming/Signal/config.json","Users/test/AppData/Roaming/Signal/config.json","/Users/test/Library/Application Support/Signal/config.json","Users/test/Library/Application Support/Signal/config.json"];
 for path in profiles {
  for (input,expected) in [(r#"{"key":"SECRET_CANARY"}"#,"key_field_present"),(r#"{"encryptedKey":"SECRET_CANARY","arbitrary":{"token":"SECRET_CANARY"}}"#,"encrypted_key_field_present"),(r#"{"key":"SECRET_CANARY","encryptedKey":"SECRET_CANARY"}"#,"both_fields_present"),(r#"{"key":null,"other":"SECRET_CANARY"}"#,"key_field_present")] {
   let (success,frames,stderr)=profile_request(Some(path),false,input.as_bytes(),false);
   assert!(success,"{frames:?} {stderr}");assert!(stderr.is_empty());
   let artifacts=profile_artifacts(&frames);assert_eq!(artifacts.len(),1,"{frames:?}");
   let a=artifacts[0];assert_eq!(a["type"],"app.signal_profile");assert_eq!(a["sensitivity"],"private");
   assert_eq!(a["attributes"]["state"],"field_presence_only");
   assert_eq!(a["attributes"]["database_key_field_presence"],expected);
   assert_eq!(a["attributes"]["key_material_assessed"],false);
   assert_eq!(a["provenance"]["locator"],"$config");assert_eq!(a["provenance"]["parserVersion"],"0.2.0");
  }
 }
}
#[test]fn profile_unknown_malformed_and_ambiguous(){
 let path="/home/test/.config/Signal/config.json";
 for (bytes,warning) in [(r#"{"other":"SECRET_CANARY"}"#,"NO_SIGNAL_KEY_FIELD"),(r#"{"nested":{"key":"SECRET_CANARY"}}"#,"NO_SIGNAL_KEY_FIELD"),(r#"{"key":"SECRET_CANARY","key":"SECRET_CANARY"}"#,"AMBIGUOUS_SIGNAL_CONFIG"),(r#"{"foo":1,"foo":2,"key":"SECRET_CANARY"}"#,"AMBIGUOUS_SIGNAL_CONFIG"),(r#"{"key":"SECRET_CANARY"#,"MALFORMED_SIGNAL_CONFIG"),(r#"["key","SECRET_CANARY"]"#,"MALFORMED_SIGNAL_CONFIG")] {
   let (success,frames,_) = profile_request(Some(path),false,bytes.as_bytes(),false);
   assert!(success,"{frames:?}");assert!(profile_artifacts(&frames).is_empty());assert!(profile_warning(&frames,warning),"{frames:?}");
 }
}
#[test]fn profile_rejects_non_native_source_and_companions(){
 let secret=br#"{"key":"SECRET_CANARY"}"#;
 for path in ["/tmp/home/test/.config/Signal/config.json","tmp/home/test/.config/Signal/config.json","image/Users/test/AppData/Roaming/Signal/config.json","image/home/test/.config/Signal/config.json","Users/../AppData/Roaming/Signal/config.json","C:Users/test/AppData/Roaming/Signal/config.json","/home/test/.config/Signal/sub/config.json","/home/test/.config\\Signal/config.json","/home/../test/.config/Signal/config.json","//server/Users/test/AppData/Roaming/Signal/config.json","C:\\Users\\test\\AppData\\Roaming\\Signal\\sub\\config.json","/home/test/.config/Signal/._config.json","C:/home/test/.config/Signal/config.json"] {
   let (success,frames,_) = profile_request(Some(path),false,secret,false);
   assert!(success,"{path} {frames:?}");assert!(profile_artifacts(&frames).is_empty(),"{path}");
 }
 let (_,frames,_)=profile_request(Some("/home/test/.config/Signal/config.json"),true,secret,false);
 assert!(profile_artifacts(&frames).is_empty());
 let (_,frames,_)=profile_request(None,false,secret,false);
 assert!(profile_artifacts(&frames).is_empty());
 let (success,frames,_)=profile_request(Some("/home/test/.config/Signal/config.json"),false,secret,true);
 assert!(!success);assert_eq!(frames.last().unwrap()["code"],"UNSAFE_INPUT");assert!(profile_artifacts(&frames).is_empty());
}
#[test]fn profile_rejects_oversized_input(){
 let mut oversized=br#"{"key":"SECRET_CANARY","other":""#.to_vec();oversized.extend(vec![b'x';65536]);oversized.extend_from_slice(br#""}"#);
 let (success,frames,_)=profile_request(Some("/home/test/.config/Signal/config.json"),false,&oversized,false);
 assert!(!success);assert_eq!(frames.last().unwrap()["code"],"LIMIT_EXCEEDED");assert!(profile_artifacts(&frames).is_empty());
}
#[cfg(unix)]
#[test]fn profile_rejects_symlink_staging(){
 use std::os::unix::fs::symlink;
 let dir=tempfile::tempdir().unwrap();let target=dir.path().join("original");std::fs::write(&target,br#"{"key":"SECRET_CANARY"}"#).unwrap();
 let link=dir.path().join("config.json");symlink(&target,&link).unwrap();
 let mut child=Command::new(env!("CARGO_BIN_EXE_martyrdom-signal-artifacts")).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
 let mut stdin=child.stdin.take().unwrap();
 for frame in [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test"}),json!({"type":"input","input_id":"i","staged_path":link,"metadata":{"source_path":"/home/test/.config/Signal/config.json"}}),json!({"type":"finish"})]{writeln!(stdin,"{frame}").unwrap();}drop(stdin);
 let out=child.wait_with_output().unwrap();let text=String::from_utf8(out.stdout).unwrap();assert!(!out.status.success());assert!(!text.contains("SECRET_CANARY"));assert!(text.contains("UNSAFE_INPUT"));assert!(!text.contains("app.signal_profile"));
}
