use martyrdom_windows_iis::*;
use serde_json::{Value, json};
use std::{
    io::Write,
    path::PathBuf,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
static SERIAL: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new(data: &[u8]) -> Self {
        let p = std::env::temp_dir().join(format!(
            "martyrdom-iis-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&p, data).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
fn input(p: PathBuf) -> Input {
    Input {
        input_id: "test".into(),
        staged_path: p,
        object_id: Some(json!(42)),
        metadata: Default::default(),
        companions: vec![],
    }
}
fn collect(p: PathBuf, c: Config) -> (Result<Stats>, Vec<Value>) {
    let mut out = vec![];
    let s = parse(&input(p), c, &AtomicBool::new(false), |v| {
        out.push(v);
        Ok(())
    });
    (s, out)
}
fn fixture(s: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(format!("{s}.txt"))
}
#[test]
fn changing_fields_verbatim_context_and_utc() {
    let (s, a) = collect(fixture("changing.log"), Config::default());
    let s = s.unwrap();
    assert_eq!(s.artifacts, 4);
    assert_eq!(s.records_seen, 5);
    assert_eq!(s.malformed_records, 1);
    assert_eq!(s.field_directives, 3);
    assert_eq!(a[0]["timestamp"], "2026-01-02T03:04:05Z");
    assert_eq!(a[0]["attributes"]["status"], 200);
    assert_eq!(a[0]["attributes"]["cookie_present"], true);
    assert_eq!(a[0]["attributes"]["cookie"]["value"], "DO_NOT_EMIT");
    assert_eq!(a[0]["attributes"]["cookie"]["reason"], "preserved");
    assert_eq!(a[0]["attributes"]["authorization_present"], false);
    assert!(a[0]["attributes"]["authorization"]["value"].is_null());
    assert_eq!(a[0]["attributes"]["authorization"]["reason"], "missing");
    assert_eq!(a[0]["attributes"]["unknown_column_count"], 1);
    assert_eq!(a[0]["attributes"]["uri_path"]["value"], "/private-token");
    assert_eq!(a[0]["attributes"]["uri_path"]["redacted_segments"], 0);
    assert_eq!(a[0]["attributes"]["account"]["value"], "password_DO_NOT_EMIT");
    assert_eq!(a[0]["attributes"]["query"]["value"], "password=DO_NOT_EMIT");
    assert_eq!(a[0]["attributes"]["user_agent"]["value"], "DO_NOT_EMIT");
    assert_eq!(a[0]["attributes"]["referer"]["value"], "DO_NOT_EMIT");
    assert!(a[1]["timestamp"].is_null());
    assert_eq!(a[1]["attributes"]["date_raw"], "2026-02-30");
    assert_eq!(a[1]["attributes"]["status"], 404);
    assert!(a[2]["attributes"]["status"].is_null());
    assert_eq!(a[3]["attributes"]["status"], 500);
    let text = serde_json::to_string(&a).unwrap();
    assert!(!text.contains("custom-secret"));
    assert_eq!(a[0]["sensitivity"], "sensitive");
}
#[test]
fn verbatim_forensic_fields_including_cookie_and_auth_preserved_unknown_omitted() {
    let t = Temp::new(
        b"#Fields: date time cs-method cs-uri-stem cs-uri-query cs-host cs-username cs(User-Agent) cs(Referer) cs(Cookie) cs(Authorization) x-custom\n2026-01-02 03:04:05 GET /oauth/token/0123456789abcdef0123456789abcdef/caf\xc3\xa9?a=1#b;c\\d@e password=KEEP_QUERY&returnUrl=%2Fhome auth.example.test:443 LAB\\token_analyst Mozilla/5.0+CustomScanner/2.1+Chrome/120.0.1 https://ref.example.test/login?next=/admin COOKIE_SENTINEL AUTH_HEADER_SENTINEL CUSTOM_SENTINEL\n",
    );
    let (s, a) = collect(t.0.clone(), Config::default());
    assert_eq!(s.unwrap().artifacts, 1);
    let a = &a[0]["attributes"];
    assert_eq!(
        a["uri_path"]["value"],
        "/oauth/token/0123456789abcdef0123456789abcdef/caf\u{e9}?a=1#b;c\\d@e"
    );
    assert_eq!(a["uri_path"]["redacted_segments"], 0);
    assert_eq!(a["uri_path"]["reason"], "preserved");
    assert_eq!(a["host"]["value"], "auth.example.test:443");
    assert_eq!(a["account"]["value"], "LAB\\token_analyst");
    assert_eq!(a["query"]["value"], "password=KEEP_QUERY&returnUrl=%2Fhome");
    assert_eq!(a["query"]["values_omitted"], false);
    assert_eq!(a["query"]["names"], json!(["password", "returnUrl"]));
    assert_eq!(
        a["user_agent"]["value"],
        "Mozilla/5.0+CustomScanner/2.1+Chrome/120.0.1"
    );
    assert_eq!(a["user_agent"]["products"].as_array().unwrap().len(), 3);
    assert_eq!(
        a["referer"]["value"],
        "https://ref.example.test/login?next=/admin"
    );
    assert_eq!(a["cookie"]["value"], "COOKIE_SENTINEL");
    assert_eq!(a["cookie"]["reason"], "preserved");
    assert_eq!(a["cookie_present"], true);
    assert_eq!(a["authorization"]["value"], "AUTH_HEADER_SENTINEL");
    assert_eq!(a["authorization"]["reason"], "preserved");
    assert_eq!(a["authorization_present"], true);
    assert_eq!(a["unknown_column_count"], 1);
    let serialized = a.to_string();
    assert!(!serialized.contains("CUSTOM_SENTINEL"));
}
#[test]
fn exact_crlf_bom_and_final_line_provenance() {
    let bytes=b"\xef\xbb\xbf#Fields: date time sc-status\r\n2026-01-02 03:04:05 201\r\n2026-01-03 03:04:06 202";
    let t = Temp::new(bytes);
    let (_, a) = collect(t.0.clone(), Config::default());
    assert_eq!(a.len(), 2);
    let offset = bytes.iter().position(|v| *v == b'\n').unwrap() + 1;
    assert_eq!(a[0]["provenance"]["byteOffset"], offset);
    assert_eq!(a[0]["provenance"]["byteLength"], 25);
    assert_eq!(a[0]["provenance"]["lineNumber"], 2);
    assert_eq!(a[0]["attributes"]["fields_byte_offset"], 0);
    assert_eq!(a[0]["attributes"]["fields_line"], 1);
    assert_eq!(a[1]["provenance"]["byteOffset"], offset + 25);
    assert_eq!(a[1]["provenance"]["byteLength"], 23);
}
#[test]
fn negative_no_fields_and_arity() {
    let (s, a) = collect(fixture("not-w3c.log"), Config::default());
    assert!(a.is_empty());
    assert_eq!(s.unwrap().malformed_records, 2);
}
#[test]
fn independent_file_state() {
    let (_, a) = collect(fixture("changing.log"), Config::default());
    assert_eq!(a.len(), 4);
    let t = Temp::new(b"2026-01-02 03:04:05 200\n");
    assert!(collect(t.0.clone(), Config::default()).1.is_empty());
}
#[test]
fn duplicate_invalid_header_utf8() {
    for data in [b"#Fields: date DATE\n".as_slice(), b"#Fields:\n", b"\xff\n"] {
        let t = Temp::new(data);
        assert!(collect(t.0.clone(), Config::default()).0.is_err());
    }
}
#[test]
fn all_limits_and_config_validation() {
    let p = fixture("changing.log");
    for (key, n, expected) in [
        ("maxInputBytes", 1, "INPUT_TOO_LARGE"),
        ("maxRecordBytes", 8, "RECORD_LIMIT"),
        ("maxTextBytes", 2, "TEXT_LIMIT"),
        ("maxRecords", 1, "RECORDS_LIMIT"),
        ("maxOutputBytes", 1, "OUTPUT_LIMIT"),
    ] {
        let c = Config::from_json(&json!({key:n})).unwrap();
        assert_eq!(collect(p.clone(), c).0.unwrap_err(), expected);
    }
    for value in [
        json!({"unknown":1}),
        json!({"maxInputBytes":0}),
        json!({"maxRecords":100001}),
        json!({"maxInputBytes":-1}),
        json!({"maxTextBytes":"4"}),
        json!([]),
    ] {
        assert!(Config::from_json(&value).is_err());
    }
    let mut r = std::io::Cursor::new(vec![b'a'; 100000]);
    assert_eq!(
        bounded_line(&mut r, 32, &AtomicBool::new(false)).unwrap_err(),
        "RECORD_LIMIT"
    );
}
#[test]
fn exact_config_boundaries_and_metadata_limits() {
    let p = fixture("changing.log");
    let size = std::fs::metadata(&p).unwrap().len();
    let c = Config::from_json(&json!({"maxInputBytes":size,"maxRecords":5})).unwrap();
    let (s, a) = collect(p.clone(), c);
    assert_eq!(s.unwrap().bytes_scanned, size);
    let total: u64 = a
        .iter()
        .map(|v| serde_json::to_vec(v).unwrap().len() as u64)
        .sum();
    let c = Config::from_json(&json!({"maxOutputBytes":total})).unwrap();
    assert_eq!(collect(p.clone(), c).0.unwrap().artifacts, 4);
    let c = Config::from_json(&json!({"maxInputBytes":size-1})).unwrap();
    assert_eq!(collect(p.clone(), c).0.unwrap_err(), "INPUT_TOO_LARGE");
    let mut i = input(p);
    i.companions.push(PathBuf::from("not-opened"));
    assert_eq!(
        parse(&i, Config::default(), &AtomicBool::new(false), |_| Ok(())).unwrap_err(),
        "UNSUPPORTED_COMPANIONS"
    );
    i.companions.clear();
    i.object_id = Some(json!({"cookie":"not-emitted"}));
    assert_eq!(
        parse(&i, Config::default(), &AtomicBool::new(false), |_| Ok(())).unwrap_err(),
        "TEXT_LIMIT"
    );
}
#[test]
fn cancellation_before_and_during_parse() {
    let flag = AtomicBool::new(true);
    assert_eq!(
        parse(
            &input(fixture("changing.log")),
            Config::default(),
            &flag,
            |_| Ok(())
        )
        .unwrap_err(),
        "CANCELLED"
    );
    flag.store(false, Ordering::Relaxed);
    let mut emitted = 0;
    let r = parse(
        &input(fixture("changing.log")),
        Config::default(),
        &flag,
        |_| {
            emitted += 1;
            flag.store(true, Ordering::Relaxed);
            Ok(())
        },
    );
    assert_eq!(r.unwrap_err(), "CANCELLED");
    assert_eq!(emitted, 1);
}
#[cfg(target_os = "linux")]
#[test]
fn safe_open_no_symlink_nonregular_and_no_atime() {
    use std::os::unix::fs::symlink;
    let t = Temp::new(b"#Fields: date\n2026-01-02\n");
    let link = Temp::new(b"");
    std::fs::remove_file(&link.0).unwrap();
    symlink(&t.0, &link.0).unwrap();
    assert_eq!(open_evidence(&link.0).unwrap_err(), "SAFE_OPEN_FAILED");
    let d = std::env::temp_dir().join(format!("iis-dir-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let l = std::env::temp_dir().join(format!("iis-dirlink-{}", std::process::id()));
    symlink(&d, &l).unwrap();
    assert_eq!(
        open_evidence(&l.join("anything")).unwrap_err(),
        "SAFE_OPEN_FAILED"
    );
    std::fs::remove_file(l).unwrap();
    std::fs::remove_dir(d).unwrap();
    let fifo = Temp::new(b"");
    std::fs::remove_file(&fifo.0).unwrap();
    let fifo_c = std::ffi::CString::new(fifo.0.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    assert!(open_evidence(&fifo.0).is_err());
    assert!(open_evidence(std::path::Path::new("/dev/null")).is_err());
    assert_eq!(
        open_evidence(std::path::Path::new("../bad")).unwrap_err(),
        "UNSAFE_PATH"
    );
    let f = std::fs::OpenOptions::new().write(true).open(&t.0).unwrap();
    f.set_times(
        std::fs::FileTimes::new()
            .set_accessed(std::time::UNIX_EPOCH + std::time::Duration::from_secs(12345)),
    )
    .unwrap();
    let before = f.metadata().unwrap().accessed().unwrap();
    collect(t.0.clone(), Config::default()).0.unwrap();
    assert_eq!(f.metadata().unwrap().accessed().unwrap(), before);
}
fn protocol(commands: Value) -> Vec<Value> {
    use std::process::{Command, Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-iis"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut w = child.stdin.take().unwrap();
        for c in commands.as_array().unwrap() {
            writeln!(w, "{}", c).unwrap();
        }
    }
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success());
    String::from_utf8(o.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect()
}
#[test]
fn protocol_positive_and_negative() {
    let out = protocol(
        json!([{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test"},{"type":"input","input_id":"i","staged_path":fixture("changing.log")},{"type":"finish"}]),
    );
    assert_eq!(out[0]["type"], "ready");
    assert_eq!(out.iter().filter(|v| v["type"] == "artifact").count(), 4);
    assert_eq!(out.last().unwrap()["stats"]["artifacts"], 4);
    let out = protocol(
        json!([{"type":"start","protocol":"wrong","run_id":"test"},{"type":"input","input_id":"i","staged_path":fixture("changing.log")} ]),
    );
    assert_eq!(out[0]["code"], "PROTOCOL_ERROR");
    assert!(!out.iter().any(|v| v["type"] == "artifact"));
}
// Coordinator-style eager stdin, concurrent stdout consumption, a 2-MiB
// capture ceiling and a 15-second failure deadline. Linux is the supported
// safe-open runtime; kill only our still-owned child if the deadline expires.
#[cfg(target_os = "linux")]
fn eager_protocol(commands: Vec<Value>) -> Vec<Value> {
    use std::{
        io::Read,
        process::{Command, Stdio},
        sync::mpsc,
        thread,
        time::Duration,
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-iis"))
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
        let mut bytes = Vec::new();
        let read = stdout.take(2 * 1024 * 1024 + 1).read_to_end(&mut bytes);
        if read.is_err() || bytes.len() > 2 * 1024 * 1024 {
            let _ = child.kill();
        }
        let status = child.wait();
        let _ = sender.send((read, status, bytes));
    });
    let result = receiver.recv_timeout(Duration::from_secs(15));
    if result.is_err() {
        // SAFETY: this PID belongs to the child whose wait is still pending.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
        let _ = writer.join();
        let _ = collector.join();
        panic!("eager protocol child exceeded 15-second deadline");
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
#[cfg(target_os = "linux")]
fn eager_inputs(path: &std::path::Path, count: usize) -> Vec<Value> {
    let mut commands =
        vec![json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"eager-test"})];
    for n in 0..count {
        commands.push(json!({"type":"input","input_id":format!("input-{n}"),"staged_path":path}));
    }
    commands
}
#[cfg(target_os = "linux")]
#[test]
fn eager_96_inputs_and_finish_all_complete() {
    let file = Temp::new(
        b"#Fields: date time cs-method cs-uri-stem\n2026-01-02 03:04:05 GET /safe.aspx\n",
    );
    let mut commands = eager_inputs(&file.0, 96);
    commands.push(json!({"type":"finish"}));
    let frames = eager_protocol(commands);
    assert_eq!(frames[0]["type"], "ready");
    assert!(!frames.iter().any(|v| v["type"] == "error"));
    assert_eq!(
        frames.iter().filter(|v| v["type"] == "artifact").count(),
        96
    );
    let completed: Vec<_> = frames.iter().filter(|v| v["type"] == "complete").collect();
    assert_eq!(completed.len(), 96);
    for (n, frame) in completed.iter().enumerate() {
        assert_eq!(frame["input_id"], format!("input-{n}"));
        assert_eq!(frame["stats"]["artifacts"], 1);
    }
}
#[cfg(target_os = "linux")]
#[test]
fn eager_cancel_after_pipeline_is_sticky_when_observed() {
    let file = Temp::new(b"#Fields: date time\n2026-01-02 03:04:05\n");
    let mut commands = eager_inputs(&file.0, 96);
    commands.push(json!({"type":"cancel"}));
    commands.push(json!({"type":"input","input_id":"after-cancel","staged_path":file.0}));
    commands.push(json!({"type":"finish"}));
    let frames = eager_protocol(commands);
    assert_eq!(
        frames.iter().filter(|v| v["type"] == "complete").count(),
        97
    );
    let complete = frames
        .iter()
        .find(|v| v["type"] == "complete" && v["input_id"] == "after-cancel")
        .unwrap();
    assert_eq!(complete["stats"]["cancelled"], true);
    assert_eq!(complete["stats"]["artifacts"], 0);
    assert!(
        frames
            .iter()
            .any(|v| v["input_id"] == "after-cancel" && v["code"] == "CANCELLED")
    );
}
#[cfg(target_os = "linux")]
#[test]
fn eager_backpressure_diagnostics_never_echo_input() {
    let commands = (0..2000)
        .map(|_| json!({"type":"bogus","secret":"SYNTHETIC_SECRET"}))
        .collect();
    let frames = eager_protocol(commands);
    assert_eq!(frames.len(), 2000);
    assert!(frames.iter().all(|v| v["code"] == "PROTOCOL_ERROR"));
    assert!(
        !serde_json::to_string(&frames)
            .unwrap()
            .contains("SYNTHETIC_SECRET")
    );
}
#[test]
fn protocol_display_summaries_preserve_verbatim_paths() {
    let frames = protocol(
        json!([{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"display"},{"type":"input","input_id":"display","staged_path":fixture("display.log")},{"type":"finish"}]),
    );
    assert!(!frames.iter().any(|v| v["type"] == "error"));
    let artifacts: Vec<_> = frames
        .iter()
        .filter(|v| v["type"] == "artifact")
        .map(|v| &v["artifact"])
        .collect();
    assert_eq!(artifacts.len(), 4);
    let expected = [
        "GET 200 /admin/login.aspx",
        "[method unavailable] [status unavailable] /token/RAW_AUTH_SENTINEL",
        "GET 404 /bad%2FRAW_AUTH_SENTINEL",
        "[method unavailable] [status unavailable] [path omitted]",
    ];
    for (artifact, expected) in artifacts.iter().zip(expected) {
        let a = &artifact["attributes"];
        assert_eq!(a["title"], expected);
        assert_eq!(a["value"], expected);
        assert_eq!(a["uri_path"]["redacted_segments"], 0);
        assert!(!a["title"].as_str().unwrap().contains("analyst"));
        assert!(!a["value"].as_str().unwrap().contains("example.test"));
        assert!(artifact["provenance"]["byteLength"].as_u64().unwrap() > 0);
    }
    assert_eq!(artifacts[0]["attributes"]["account"]["value"], "analyst");
    assert_eq!(
        artifacts[0]["attributes"]["query"]["value"],
        "password=RAW_AUTH_SENTINEL"
    );
    assert_eq!(
        artifacts[0]["attributes"]["query"]["names"],
        json!(["password"])
    );
    assert_eq!(
        artifacts[0]["attributes"]["uri_path"]["value"],
        "/admin/login.aspx"
    );
    assert_eq!(
        artifacts[0]["attributes"]["cookie"]["value"],
        "RAW_AUTH_SENTINEL"
    );
    assert_eq!(
        artifacts[0]["attributes"]["authorization"]["value"],
        "RAW_AUTH_SENTINEL"
    );
    assert_eq!(
        artifacts[1]["attributes"]["uri_path"]["value"],
        "/token/RAW_AUTH_SENTINEL"
    );
    assert_eq!(
        artifacts[2]["attributes"]["uri_path"]["value"],
        "/bad%2FRAW_AUTH_SENTINEL"
    );
}
#[test]
fn summary_bounds_utf8_truncation_and_oversize_path_limit() {
    let path = "/safe".repeat(300);
    let data = format!("#Fields: cs-method sc-status cs-uri-stem\nGET 200 {path}\n");
    let t = Temp::new(data.as_bytes());
    let (stats, a) = collect(t.0.clone(), Config::default());
    assert_eq!(stats.unwrap().artifacts, 1);
    let expected = format!("GET 200 {path}")[..512].to_owned();
    assert_eq!(a[0]["attributes"]["title"], expected);
    assert_eq!(a[0]["attributes"]["value"], expected);
    assert_eq!(a[0]["attributes"]["uri_path"]["value"], path);
    assert_eq!(a[0]["attributes"]["uri_path"]["redacted_segments"], 0);

    let utf8_path = format!("/{}", "é".repeat(300));
    let data = format!("#Fields: cs-method sc-status cs-uri-stem\nGET 200 {utf8_path}\n");
    let t = Temp::new(data.as_bytes());
    let (stats, a) = collect(t.0.clone(), Config::default());
    assert_eq!(stats.unwrap().artifacts, 1);
    assert!(a[0]["attributes"]["title"].as_str().unwrap().len() <= 512);
    assert_eq!(a[0]["attributes"]["uri_path"]["value"], utf8_path);

    let key_path = "/key".repeat(500);
    let data = format!("#Fields: cs-method sc-status cs-uri-stem\nGET 200 {key_path}\n");
    let t = Temp::new(data.as_bytes());
    let (stats, a) = collect(t.0.clone(), Config::default());
    assert_eq!(stats.unwrap().artifacts, 1);
    assert_eq!(a[0]["attributes"]["uri_path"]["value"], key_path);
    assert_eq!(a[0]["attributes"]["uri_path"]["redacted_segments"], 0);

    let oversize_path = "/key".repeat(513);
    let data = format!("#Fields: cs-method sc-status cs-uri-stem\nGET 200 {oversize_path}\n");
    let t = Temp::new(data.as_bytes());
    let (stats, a) = collect(t.0.clone(), Config::default());
    assert_eq!(stats.unwrap().artifacts, 1);
    assert!(a[0]["attributes"]["uri_path"]["value"].is_null());
    assert_eq!(a[0]["attributes"]["uri_path"]["reason"], "oversize");
    assert_eq!(a[0]["attributes"]["title"], "GET 200 [path omitted]");
}
#[test]
fn declared_output_budget_config_and_manifest_agree() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/config.schema.json")).unwrap();
    assert_eq!(MAX_OUTPUT, 256 * 1024 * 1024);
    assert_eq!(
        manifest["limits"]["maxOutputMb"].as_u64().unwrap() * 1024 * 1024,
        MAX_OUTPUT
    );
    assert_eq!(Config::default().output, MAX_OUTPUT - 65536);
    assert_eq!(
        schema["properties"]["maxOutputBytes"]["maximum"],
        MAX_OUTPUT - 65536
    );
    assert_eq!(
        schema["properties"]["maxOutputBytes"]["default"],
        MAX_OUTPUT - 65536
    );
    assert!(Config::from_json(&json!({"maxOutputBytes":MAX_OUTPUT-65536+1})).is_err());
    assert_eq!(
        Config::from_json(&json!({"maxOutputBytes":1}))
            .unwrap()
            .output,
        1
    );
}
#[test]
fn reduced_output_budget_fails_every_pipelined_input_explicitly() {
    let frames = protocol(
        json!([{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"low-output","config":{"maxOutputBytes":1}},{"type":"input","input_id":"low-1","staged_path":fixture("display.log")},{"type":"input","input_id":"low-2","staged_path":fixture("display.log")},{"type":"finish"}]),
    );
    assert!(!frames.iter().any(|v| v["type"] == "artifact"));
    assert_eq!(
        frames
            .iter()
            .filter(|v| v["code"] == "OUTPUT_LIMIT")
            .count(),
        2
    );
    let completed: Vec<_> = frames.iter().filter(|v| v["type"] == "complete").collect();
    assert_eq!(completed.len(), 2);
    for frame in completed {
        assert_eq!(frame["stats"]["partial"], true);
        assert_eq!(frame["stats"]["partialReason"], "OUTPUT_LIMIT");
        assert_eq!(frame["stats"]["artifacts"], 0);
    }
}
#[test]
fn protocol_output_limit_reports_partial() {
    let out = protocol(
        json!([{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{"maxOutputBytes":1}},{"type":"input","input_id":"i","staged_path":fixture("changing.log")} ]),
    );
    assert!(out.iter().any(|v| v["code"] == "OUTPUT_LIMIT"));
    assert_eq!(out.last().unwrap()["stats"]["partial"], true);
    assert_eq!(out.last().unwrap()["stats"]["artifacts"], 0);
}
#[test]
fn protocol_cancel_and_oversized_frame() {
    let out = protocol(
        json!([{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test"},{"type":"cancel"},{"type":"input","input_id":"i","staged_path":fixture("changing.log")} ]),
    );
    assert!(out.iter().any(|v| v["code"] == "CANCELLED"));
    use std::process::{Command, Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-iis"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(&vec![b' '; 70000]);
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success());
    assert!(
        String::from_utf8(o.stdout)
            .unwrap()
            .contains("RECORD_LIMIT")
    );
}
