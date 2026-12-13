use postmortem_macos_activity::{
    Artifact, CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use std::sync::{Arc, atomic::AtomicBool};

fn run(
    source: &str,
    data: &[u8],
    sql: Option<&str>,
    config: ParseConfig,
) -> Result<Vec<Artifact>, PluginError> {
    let dir = tempfile::tempdir()?;
    let staged_path = dir.path().join("staged");
    if let Some(sql) = sql {
        rusqlite::Connection::open(&staged_path)?.execute_batch(sql)?;
    } else {
        std::fs::write(&staged_path, data)?;
    }
    let input = InputMessage {
        input_id: "fixture".into(),
        staged_path,
        companions: vec![],
        object_id: None,
        metadata: [("source_path".into(), source.into())]
            .into_iter()
            .collect(),
    };
    let mut sink = CollectingSink::default();
    parse_input(&input, config, Arc::new(AtomicBool::new(false)), &mut sink)?;
    assert!(!serde_json::to_string(&sink.artifacts)?.contains("SECRET"));
    Ok(sink.artifacts)
}

#[test]
fn diagnostic_headers_only() {
    for (name, data) in [
        (
            "/DiagnosticReports/example.ips",
            "{\"bug_type\":\"309\",\"timestamp\":\"2024-01-01 01:00:00.00 +0100\",\"bundleID\":\"org.example\",\"name\":\"SECRET\"}\nSECRET",
        ),
        (
            "/DiagnosticReports/example.crash",
            "Path: SECRET\nIdentifier: org.example\nDate/Time: 2024-01-01 01:00:00 +0100\nException Type: EXC_CRASH (SECRET)\nSECRET",
        ),
    ] {
        let rows = run(name, data.as_bytes(), None, ParseConfig::default()).unwrap();
        assert_eq!(rows[0].artifact_type, "os.mac_log");
        assert_eq!(rows[0].timestamp.as_deref(), Some("2024-01-01T00:00:00Z"));
        assert_eq!(rows[0].attributes["bundle_id"], "org.example");
    }
}

#[test]
fn notifications_omit_payloads_and_require_context() {
    let sql = "CREATE TABLE record(app_id, delivered_date, data, presented); INSERT INTO record VALUES(7, 0, 'SECRET', 'SECRET');";
    let rows = run(
        "/com.apple.notificationcenter/db2/db",
        &[],
        Some(sql),
        ParseConfig::default(),
    )
    .unwrap();
    assert_eq!(rows[0].artifact_type, "os.mac_usage");
    assert_eq!(rows[0].timestamp.as_deref(), Some("2001-01-01T00:00:00Z"));
    assert_eq!(rows[0].attributes["app_id"], 7);
    assert!(matches!(
        run("/other/db", &[], Some(sql), ParseConfig::default()),
        Err(PluginError::UnsupportedInput(_))
    ));
}

#[test]
fn screen_time_limits_across_tables() {
    let sql = "CREATE TABLE ZUSAGEBLOCK(ZSTARTDATE, ZENDDATE); INSERT INTO ZUSAGEBLOCK VALUES(1,2); CREATE TABLE ZUSAGETIMEDITEM(ZTOTALTIMEINSECONDS, ZDOMAIN); INSERT INTO ZUSAGETIMEDITEM VALUES(3,'SECRET');";
    let name = "RMAdminStore-Local.sqlite";
    let rows = run(name, &[], Some(sql), ParseConfig::default()).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].attributes["ZTOTALTIMEINSECONDS"], 3);
    assert!(matches!(
        run(
            name,
            &[],
            Some(sql),
            ParseConfig {
                max_records: 1,
                ..Default::default()
            }
        ),
        Err(PluginError::RecordLimit(1))
    ));
}

#[test]
fn enriches_existing_knowledge_once() {
    let rows = run("knowledgeC.db", &[], Some("CREATE TABLE ZOBJECT(ZSTREAMNAME, ZVALUEDOUBLE, ZVALUEINTEGER); INSERT INTO ZOBJECT VALUES('/display/isBacklit',1.0,1),('/unknown',1.0,'SECRET');"), ParseConfig::default()).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].artifact_type, "os.timeline_activity");
    assert_eq!(rows[0].attributes["value_integer"], 1);
    assert!(!rows[1].attributes.contains_key("value_double"));
}

#[test]
fn trace_chunk_ranges_and_truncation() {
    let mut bytes = Vec::new();
    for tag in [0x1000u32, 0x600d] {
        bytes.extend(tag.to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(16u64.to_le_bytes());
        bytes.extend(b"SECRET0123456789");
    }
    let name = "/diagnostics/test.tracev3";
    let rows = run(name, &bytes, None, ParseConfig::default()).unwrap();
    assert_eq!(rows[1].provenance.byte_offset, Some(32));
    assert!(rows[1].timestamp.is_none());
    bytes.pop();
    assert!(matches!(
        run(name, &bytes, None, ParseConfig::default()),
        Err(PluginError::Malformed(_))
    ));
}
