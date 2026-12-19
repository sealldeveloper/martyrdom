use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
};

use martyrdom_windows_pca_wer::{
    Artifact, ArtifactSink, CollectingSink, InputMessage, MAX_INPUT_BYTES, MAX_RECORDS_CAP,
    PLUGIN_ID, PLUGIN_VERSION, ParserConfig, PluginError, parse_input,
    time::{FILETIME_TICKS_PER_SECOND, FILETIME_UNIX_OFFSET_SECONDS},
    wer::MAX_LOADED_MODULES,
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

fn make_input(id: &str, staged_path: PathBuf, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path,
        companions: Vec::new(),
        metadata,
    }
}

fn encode_utf16le(text: &str, with_bom: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if with_bom {
        out.extend_from_slice(&[0xFF, 0xFE]);
    }
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn make_filetime(unix_seconds: i64, subsec_100ns: u32) -> u64 {
    ((i128::from(unix_seconds) + FILETIME_UNIX_OFFSET_SECONDS) * FILETIME_TICKS_PER_SECOND
        + i128::from(subsec_100ns)) as u64
}

#[test]
fn parses_pca_app_launch_dic_utf8_and_utf16le() {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("PcaAppLaunchDic.txt");
    let content = concat!(
        "C:\\Windows\\System32\\cmd.exe|2024-05-12 14:23:05.123\r\n",
        "\r\n",
        "corrupted line without pipe\r\n",
        "C:\\Users\\Alice\\Downloads\\payload.exe|2024-05-12 15:45:10.987\r\n"
    );
    std::fs::write(&file_path, content).unwrap();

    let source = r"C:\Windows\appcompat\pca\PcaAppLaunchDic.txt";
    let input = make_input("pca-dic-1", file_path, source);
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();

    let stats = parse_input(&input, &ParserConfig::default(), &cancelled, &mut sink).unwrap();
    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.records_extracted, 2);
    assert_eq!(stats.warnings, 1);
    assert!(!stats.truncated);
    assert!(!stats.cancelled);
    assert_eq!(sink.artifacts.len(), 2);

    let a0 = &sink.artifacts[0];
    assert_eq!(a0.artifact_type, "os.program_execution");
    assert_eq!(a0.category, "execution");
    assert_eq!(a0.sensitivity, "private");
    assert_eq!(a0.timestamp.as_deref(), Some("2024-05-12T14:23:05.123Z"));
    assert_eq!(a0.attributes["source_artifact"], "pca_app_launch_dic");
    assert_eq!(
        a0.attributes["executable_path"],
        r"C:\Windows\System32\cmd.exe"
    );
    assert_eq!(a0.attributes["executable_name"], "cmd.exe");
    assert_eq!(a0.attributes["line_number"], 1);
    assert_eq!(a0.attributes["encoding"], "utf-8");
    assert_eq!(a0.provenance.parser, PLUGIN_ID);
    assert_eq!(a0.provenance.parser_version, PLUGIN_VERSION);
    assert_eq!(a0.provenance.source, source);
    assert_eq!(a0.provenance.input_id, "pca-dic-1");
    assert_eq!(a0.provenance.line_start, Some(1));
    assert_eq!(a0.provenance.line_end, Some(1));
    assert_eq!(a0.provenance.sha256.len(), 64);

    let a1 = &sink.artifacts[1];
    assert_eq!(a1.timestamp.as_deref(), Some("2024-05-12T15:45:10.987Z"));
    assert_eq!(a1.attributes["executable_name"], "payload.exe");
    assert_eq!(a1.attributes["line_number"], 4);

    // Also verify UTF-16LE BOM variant.
    let utf16_path = dir.path().join("PcaAppLaunchDic_u16.txt");
    let utf16_bytes = encode_utf16le(
        "C:\\Program Files\\Tool\\tool.exe|2024-06-01 08:00:00.000\r\n",
        true,
    );
    std::fs::write(&utf16_path, utf16_bytes).unwrap();
    let input2 = make_input("pca-dic-2", utf16_path, source);
    let mut sink2 = CollectingSink::default();
    let stats2 = parse_input(&input2, &ParserConfig::default(), &cancelled, &mut sink2).unwrap();
    assert_eq!(stats2.artifacts, 1);
    assert_eq!(sink2.artifacts[0].attributes["encoding"], "utf-16le-bom");
    assert_eq!(sink2.artifacts[0].attributes["executable_name"], "tool.exe");
}

#[test]
fn parses_utf16le_pca_general_db0_with_all_eight_fields() {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("PcaGeneralDb0.txt");
    let text = concat!(
        "2024-05-12 14:23:05.123|2|C:\\Users\\Alice\\Downloads\\installer.exe|Example Setup|Example Corp|2.4.1.0|0000da39a3ee5e6b4b0d3255bfef95601890afd80709|Installer failed\r\n",
        "2024-05-12 14:30:11.005|2|C:\\Temp\\suspicious.exe||||0000abcdef012345|Abnormal process exit\r\n"
    );
    // Real Windows 11 PcaGeneralDb0.txt is BOM-less UTF-16LE.
    std::fs::write(&file_path, encode_utf16le(text, false)).unwrap();

    let source = r"C:\Windows\appcompat\pca\PcaGeneralDb0.txt";
    let input = make_input("pca-db-1", file_path, source);
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();

    let stats = parse_input(&input, &ParserConfig::default(), &cancelled, &mut sink).unwrap();
    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.records_extracted, 2);
    assert_eq!(stats.warnings, 0);
    assert!(!stats.truncated);

    let r0 = &sink.artifacts[0];
    assert_eq!(r0.artifact_type, "os.program_execution");
    assert_eq!(r0.category, "execution");
    assert_eq!(r0.sensitivity, "private");
    assert_eq!(r0.timestamp.as_deref(), Some("2024-05-12T14:23:05.123Z"));
    assert_eq!(r0.attributes["source_artifact"], "pca_general_db");
    assert_eq!(
        r0.attributes["executable_path"],
        r"C:\Users\Alice\Downloads\installer.exe"
    );
    assert_eq!(r0.attributes["executable_name"], "installer.exe");
    assert_eq!(r0.attributes["product_name"], "Example Setup");
    assert_eq!(r0.attributes["vendor"], "Example Corp");
    assert_eq!(r0.attributes["file_version"], "2.4.1.0");
    assert_eq!(
        r0.attributes["program_id"],
        "0000da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    assert_eq!(r0.attributes["exit_message"], "Installer failed");
    assert_eq!(r0.attributes["record_type"], "2");
    assert_eq!(r0.attributes["line_number"], 1);
    assert_eq!(r0.attributes["encoding"], "utf-16le");
    assert_eq!(r0.provenance.line_start, Some(1));
    assert_eq!(r0.provenance.line_end, Some(1));

    let r1 = &sink.artifacts[1];
    assert_eq!(r1.timestamp.as_deref(), Some("2024-05-12T14:30:11.005Z"));
    assert_eq!(r1.attributes["executable_name"], "suspicious.exe");
    assert!(r1.attributes.get("product_name").is_none());
    assert!(r1.attributes.get("vendor").is_none());
    assert!(r1.attributes.get("file_version").is_none());
    assert_eq!(r1.attributes["program_id"], "0000abcdef012345");
    assert_eq!(r1.attributes["exit_message"], "Abnormal process exit");
    assert_eq!(r1.attributes["line_number"], 2);
}

#[test]
fn parses_utf16le_bom_report_wer_appcrash_and_bounds_loaded_modules() {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("Report.wer");

    // 2024-05-12T14:23:05.123456700Z -> Unix 1_715_523_785 + 1_234_567 ticks
    let event_time = make_filetime(1_715_523_785, 1_234_567);

    let mut wer_text = format!(
        concat!(
            "Version=1\r\n",
            "EventType=APPCRASH\r\n",
            "EventTime={event_time}\r\n",
            "ReportType=2\r\n",
            "Consent=1\r\n",
            "ReportIdentifier=a1b2c3d4-e5f6-4789-abcd-0123456789ef\r\n",
            "AppName=crasher.exe\r\n",
            "NsAppName=crasher.exe\r\n",
            "AppPath=C:\\Users\\Alice\\Desktop\\crasher.exe\r\n",
            "OriginalFilename=CRASHER.EXE\r\n",
            "TargetAppId=W:0006abc123!0000def456!crasher.exe\r\n",
            "TargetAppVer=2024//05//10:12:00:00!0!crasher.exe\r\n",
            "FriendlyEventName=Stopped working\r\n",
            "Sig[0].Name=Application Name\r\n",
            "Sig[0].Value=crasher.exe\r\n",
            "Sig[1].Name=Application Version\r\n",
            "Sig[1].Value=1.0.0.0\r\n",
            "Sig[3].Name=Fault Module Name\r\n",
            "Sig[3].Value=ntdll.dll\r\n",
            "Sig[6].Name=Exception Code\r\n",
            "Sig[6].Value=c0000005\r\n",
            "Sig[7].Name=Exception Offset\r\n",
            "Sig[7].Value=00000000000a1234\r\n",
        ),
        event_time = event_time
    );
    // Add 300 loaded modules to verify strict <= 256 bounding while preserving total count.
    for i in 0..300 {
        wer_text.push_str(&format!(
            "LoadedModule[{i}]=C:\\Windows\\System32\\mod{i:03}.dll\r\n"
        ));
    }

    std::fs::write(&file_path, encode_utf16le(&wer_text, true)).unwrap();

    let source = r"C:\Users\Alice\AppData\Local\Microsoft\Windows\WER\ReportArchive\AppCrash_crasher.exe_1234\Report.wer";
    let input = make_input("wer-1", file_path, source);
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();

    let stats = parse_input(&input, &ParserConfig::default(), &cancelled, &mut sink).unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.warnings, 0);
    assert!(stats.truncated);
    assert_eq!(sink.artifacts.len(), 1);

    let a = &sink.artifacts[0];
    assert_eq!(a.artifact_type, "windows.wer_report");
    assert_eq!(a.category, "execution");
    assert_eq!(a.sensitivity, "private");
    assert_eq!(
        a.timestamp.as_deref(),
        Some("2024-05-12T14:23:05.123456700Z")
    );
    assert_eq!(a.attributes["event_type"], "APPCRASH");
    assert_eq!(
        a.attributes["report_id"],
        "a1b2c3d4-e5f6-4789-abcd-0123456789ef"
    );
    assert_eq!(a.attributes["app_name"], "crasher.exe");
    assert_eq!(a.attributes["ns_app_name"], "crasher.exe");
    assert_eq!(
        a.attributes["app_path"],
        r"C:\Users\Alice\Desktop\crasher.exe"
    );
    assert_eq!(a.attributes["original_filename"], "CRASHER.EXE");
    assert_eq!(
        a.attributes["target_app_id"],
        "W:0006abc123!0000def456!crasher.exe"
    );
    assert_eq!(
        a.attributes["target_app_ver"],
        "2024//05//10:12:00:00!0!crasher.exe"
    );
    assert_eq!(a.attributes["friendly_event_name"], "Stopped working");
    assert_eq!(a.attributes["fault_module"], "ntdll.dll");
    assert_eq!(a.attributes["exception_code"], "c0000005");
    assert_eq!(a.attributes["exception_offset"], "00000000000a1234");
    assert_eq!(a.attributes["signatures"].as_array().unwrap().len(), 5);
    assert_eq!(a.attributes["loaded_module_count"], 300);
    assert_eq!(
        a.attributes["loaded_modules"].as_array().unwrap().len(),
        MAX_LOADED_MODULES
    );
    assert_eq!(
        a.attributes["loaded_modules"][0],
        r"C:\Windows\System32\mod000.dll"
    );
    assert_eq!(
        a.attributes["loaded_modules"][255],
        r"C:\Windows\System32\mod255.dll"
    );
    assert_eq!(a.attributes["loaded_modules_truncated"], true);
    assert_eq!(a.attributes["encoding"], "utf-16le-bom");
    assert_eq!(a.attributes["user_profile"], "Alice");
    assert_eq!(a.provenance.parser, PLUGIN_ID);
    assert_eq!(a.provenance.parser_version, PLUGIN_VERSION);
    assert_eq!(a.provenance.source, source);
    assert_eq!(a.provenance.line_start, Some(1));
}

#[test]
fn parses_utf8_wer_bex64_and_invalid_event_time_warns() {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("crash.wer");
    let content = concat!(
        "Version=1\n",
        "EventType=BEX64\n",
        "EventTime=not-a-filetime\n",
        "ReportIdentifier=00000000-1111-2222-3333-444444444444\n",
        "NsAppName=svchost.exe\n",
        "Sig[3].Name=Fault Module Name\n",
        "Sig[3].Value=StackHash_2264\n",
        "Sig[6].Name=Exception Code\n",
        "Sig[6].Value=c0000409\n"
    );
    std::fs::write(&file_path, content).unwrap();

    let source = r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue\crash.wer";
    let input = make_input("wer-bex64", file_path, source);
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();

    let stats = parse_input(&input, &ParserConfig::default(), &cancelled, &mut sink).unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.warnings, 1);
    let a = &sink.artifacts[0];
    assert_eq!(a.timestamp, None);
    assert_eq!(a.attributes["event_type"], "BEX64");
    assert_eq!(a.attributes["app_name"], "svchost.exe");
    assert_eq!(a.attributes["fault_module"], "StackHash_2264");
    assert_eq!(a.attributes["exception_code"], "c0000409");
}

#[test]
fn handles_malformed_inputs_and_config_validation() {
    let dir = TempDir::new().unwrap();
    let cancelled = AtomicBool::new(false);

    // 1. Completely invalid PCA AppLaunchDic
    let bad_dic = dir.path().join("PcaAppLaunchDic.txt");
    std::fs::write(&bad_dic, "not a valid pca line\nanother bad line\n").unwrap();
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &make_input("bad-1", bad_dic, r"C:\Windows\appcompat\pca\PcaAppLaunchDic.txt"),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));

    // 2. Garbage WER file with no recognized keys
    let bad_wer = dir.path().join("Report.wer");
    std::fs::write(&bad_wer, "totally random text without key values\n").unwrap();
    let err = parse_input(
        &make_input("bad-2", bad_wer, r"C:\ProgramData\WER\Report.wer"),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));

    // 3. UTF-16BE BOM rejected
    let utf16be = dir.path().join("be.wer");
    std::fs::write(&utf16be, [0xFE, 0xFF, 0x00, b'V', 0x00, b'=']).unwrap();
    let err = parse_input(
        &make_input("bad-3", utf16be, r"C:\ProgramData\WER\Report.wer"),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));

    // 4. Path traversal in source_path rejected
    let good_file = dir.path().join("good.txt");
    std::fs::write(&good_file, "C:\\a.exe|2024-05-12 10:00:00.000\n").unwrap();
    let err = parse_input(
        &make_input("bad-4", good_file, "../escape/PcaAppLaunchDic.txt"),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::InvalidContext));

    // 5. Config bounds & unknown keys
    assert!(ParserConfig::from_json(&json!({"unknown": 1})).is_err());
    assert!(ParserConfig::from_json(&json!({"maxInputBytes": 0})).is_err());
    assert!(ParserConfig::from_json(&json!({"maxInputBytes": MAX_INPUT_BYTES + 1})).is_err());
    assert!(ParserConfig::from_json(&json!({"maxRecords": 0})).is_err());
    assert!(ParserConfig::from_json(&json!({"maxRecords": MAX_RECORDS_CAP + 1})).is_err());
    let valid_cfg =
        ParserConfig::from_json(&json!({"maxInputBytes": 4096, "maxRecords": 50})).unwrap();
    assert_eq!(valid_cfg.max_input_bytes, 4096);
    assert_eq!(valid_cfg.max_records, 50);
}

#[test]
fn enforces_bounded_input_size_and_max_records() {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("PcaAppLaunchDic.txt");
    let mut content = String::new();
    for i in 0..10 {
        content.push_str(&format!(
            "C:\\Tools\\app{i}.exe|2024-05-12 10:00:{i:02}.000\r\n"
        ));
    }
    std::fs::write(&file_path, &content).unwrap();

    let source = r"C:\Windows\appcompat\pca\PcaAppLaunchDic.txt";
    let cancelled = AtomicBool::new(false);

    // Bounded read limit
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &make_input("bound-1", file_path.clone(), source),
        &ParserConfig {
            max_input_bytes: 32,
            max_records: 100,
        },
        &cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::InputLimit));

    // Record cap truncation
    let mut sink2 = CollectingSink::default();
    let stats = parse_input(
        &make_input("bound-2", file_path, source),
        &ParserConfig {
            max_input_bytes: MAX_INPUT_BYTES,
            max_records: 3,
        },
        &cancelled,
        &mut sink2,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 3);
    assert!(stats.truncated);
    assert_eq!(sink2.artifacts.len(), 3);
}

#[cfg(unix)]
#[test]
fn rejects_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let target = dir.path().join("real.txt");
    let link = dir.path().join("PcaAppLaunchDic.txt");
    std::fs::write(&target, "C:\\app.exe|2024-05-12 10:00:00.000\n").unwrap();
    symlink(&target, &link).unwrap();

    let input = make_input(
        "sym-1",
        link,
        r"C:\Windows\appcompat\pca\PcaAppLaunchDic.txt",
    );
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let err = parse_input(&input, &ParserConfig::default(), &cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::InputLimit));
}

#[test]
fn respects_cooperative_cancellation() {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("PcaAppLaunchDic.txt");
    std::fs::write(
        &file_path,
        concat!(
            "C:\\a.exe|2024-05-12 10:00:00.000\n",
            "C:\\b.exe|2024-05-12 10:01:00.000\n"
        ),
    )
    .unwrap();

    let source = r"C:\Windows\appcompat\pca\PcaAppLaunchDic.txt";

    // Pre-cancelled
    let pre_cancelled = AtomicBool::new(true);
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &make_input("cancel-1", file_path.clone(), source),
        &ParserConfig::default(),
        &pre_cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());

    // Cancel after first artifact
    struct CancelAfterFirst<'a> {
        flag: &'a AtomicBool,
        count: usize,
    }
    impl ArtifactSink for CancelAfterFirst<'_> {
        fn artifact(&mut self, _artifact: Artifact) -> Result<(), PluginError> {
            self.count += 1;
            self.flag.store(true, Ordering::Relaxed);
            Ok(())
        }
        fn progress(
            &mut self,
            _completed: u64,
            _total: Option<u64>,
            _message: &str,
        ) -> Result<(), PluginError> {
            Ok(())
        }
    }

    let mid_cancelled = AtomicBool::new(false);
    let mut mid_sink = CancelAfterFirst {
        flag: &mid_cancelled,
        count: 0,
    };
    let err = parse_input(
        &make_input("cancel-2", file_path, source),
        &ParserConfig::default(),
        &mid_cancelled,
        &mut mid_sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert_eq!(mid_sink.count, 1);
}

#[test]
fn jsonl_stdio_protocol_end_to_end() {
    let dir = TempDir::new().unwrap();

    let dic_path = dir.path().join("PcaAppLaunchDic.txt");
    std::fs::write(
        &dic_path,
        "C:\\Windows\\System32\\whoami.exe|2024-05-12 14:23:05.123\r\n",
    )
    .unwrap();

    let db_path = dir.path().join("PcaGeneralDb0.txt");
    std::fs::write(
        &db_path,
        encode_utf16le(
            "2024-05-12 14:24:00.000|2|C:\\Temp\\setup.exe|Demo|DemoInc|1.0|00001234|Installer failed\r\n",
            false,
        ),
    )
    .unwrap();

    let wer_path = dir.path().join("Report.wer");
    let ft = make_filetime(1_715_523_785, 0);
    std::fs::write(
        &wer_path,
        encode_utf16le(
            &format!(
                "Version=1\r\nEventType=APPCRASH\r\nEventTime={ft}\r\nReportIdentifier=11111111-2222-3333-4444-555555555555\r\nAppName=demo.exe\r\nSig[3].Name=Fault Module Name\r\nSig[3].Value=kernelbase.dll\r\nLoadedModule[0]=C:\\Temp\\demo.exe\r\n"
            ),
            true,
        ),
    )
    .unwrap();

    let bad_path = dir.path().join("broken.wer");
    std::fs::write(&bad_path, "garbage without fields\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-windows-pca-wer");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        let frames = [
            json!({"type": "start", "protocol": "martyrdom.plugin/v999", "run_id": "r0"}),
            json!({"type": "input", "input_id": "pre-start", "staged_path": dic_path}),
            json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r1", "config": {"maxRecords": 1000}}),
            json!({
                "type": "input",
                "input_id": "in-dic",
                "staged_path": dic_path,
                "metadata": {"source_path": "C:\\Windows\\appcompat\\pca\\PcaAppLaunchDic.txt"}
            }),
            json!({
                "type": "input",
                "input_id": "in-db",
                "staged_path": db_path,
                "metadata": {"source_path": "C:\\Windows\\appcompat\\pca\\PcaGeneralDb0.txt"}
            }),
            json!({
                "type": "input",
                "input_id": "in-wer",
                "staged_path": wer_path,
                "metadata": {"source_path": "C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\AppCrash\\Report.wer"}
            }),
            json!({
                "type": "input",
                "input_id": "in-bad",
                "staged_path": bad_path,
                "metadata": {"source_path": "C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\AppCrash\\broken.wer"}
            }),
            json!({"type": "finish"}),
        ];
        for frame in frames {
            writeln!(stdin, "{frame}").unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = String::from_utf8(output.stdout).unwrap();
    let responses: Vec<Value> = stdout_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    // 1. Bad protocol -> PROTOCOL_ERROR
    assert_eq!(responses[0]["type"], "error");
    assert_eq!(responses[0]["code"], "PROTOCOL_ERROR");

    // 2. Input before valid start -> INVALID_CONFIG
    assert_eq!(responses[1]["type"], "error");
    assert_eq!(responses[1]["code"], "INVALID_CONFIG");
    assert_eq!(responses[1]["input_id"], "pre-start");

    // 3. Valid start -> ready
    assert_eq!(responses[2]["type"], "ready");
    assert_eq!(responses[2]["plugin_version"], PLUGIN_VERSION);
    assert_eq!(responses[2]["capabilities"]["pca_app_launch_dic"], true);
    assert_eq!(responses[2]["capabilities"]["pca_general_db"], true);
    assert_eq!(responses[2]["capabilities"]["wer_report"], true);

    // Collect emitted artifacts by input_id
    let artifacts: Vec<&Value> = responses
        .iter()
        .filter(|v| v["type"] == "artifact")
        .collect();
    assert_eq!(artifacts.len(), 3);

    assert_eq!(artifacts[0]["input_id"], "in-dic");
    assert_eq!(artifacts[0]["artifact"]["type"], "os.program_execution");
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["source_artifact"],
        "pca_app_launch_dic"
    );

    assert_eq!(artifacts[1]["input_id"], "in-db");
    assert_eq!(artifacts[1]["artifact"]["type"], "os.program_execution");
    assert_eq!(
        artifacts[1]["artifact"]["attributes"]["source_artifact"],
        "pca_general_db"
    );
    assert_eq!(
        artifacts[1]["artifact"]["attributes"]["exit_message"],
        "Installer failed"
    );

    assert_eq!(artifacts[2]["input_id"], "in-wer");
    assert_eq!(artifacts[2]["artifact"]["type"], "windows.wer_report");
    assert_eq!(
        artifacts[2]["artifact"]["timestamp"],
        "2024-05-12T14:23:05Z"
    );
    assert_eq!(
        artifacts[2]["artifact"]["attributes"]["fault_module"],
        "kernelbase.dll"
    );

    // Malformed input emits recoverable error + complete
    assert!(responses.iter().any(|v| {
        v["type"] == "error"
            && v["input_id"] == "in-bad"
            && v["code"] == "MALFORMED_INPUT"
            && v["recoverable"] == true
    }));
}

#[test]
fn jsonl_stdio_protocol_cancel_command() {
    let dir = TempDir::new().unwrap();
    let dic_path = dir.path().join("PcaAppLaunchDic.txt");
    std::fs::write(
        &dic_path,
        "C:\\Windows\\System32\\whoami.exe|2024-05-12 14:23:05.123\r\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-windows-pca-wer");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        let frames = [
            json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r-cancel"}),
            json!({"type": "cancel"}),
            json!({
                "type": "input",
                "input_id": "in-cancelled",
                "staged_path": dic_path,
                "metadata": {"source_path": "C:\\Windows\\appcompat\\pca\\PcaAppLaunchDic.txt"}
            }),
            json!({"type": "finish"}),
        ];
        for frame in frames {
            writeln!(stdin, "{frame}").unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());

    let stdout_str = String::from_utf8(output.stdout).unwrap();
    let responses: Vec<Value> = stdout_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    assert_eq!(responses[0]["type"], "ready");
    assert!(responses.iter().any(|v| {
        v["type"] == "error" && v["input_id"] == "in-cancelled" && v["code"] == "CANCELLED"
    }));
    assert!(responses.iter().any(|v| {
        v["type"] == "complete"
            && v["input_id"] == "in-cancelled"
            && v["stats"]["cancelled"] == true
    }));
}
