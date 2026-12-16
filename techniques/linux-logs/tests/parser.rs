use martyrdom_linux_logs::{CollectingSink, InputMessage, LinuxLogsRun, ParseConfig};
use serde_json::{Map, json};
use std::{
    collections::BTreeSet,
    sync::{Arc, atomic::AtomicBool},
};
fn fixture(name: &str, source: &str) -> InputMessage {
    InputMessage {
        input_id: name.into(),
        object_id: Some(json!(format!("obj-{name}"))),
        staged_path: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
        companions: vec![],
        metadata: Map::from_iter([
            ("basename".into(), json!(name)),
            ("source_path".into(), json!(source)),
        ]),
    }
}
#[test]
fn parses_all_supported_families() {
    let mut run = LinuxLogsRun::new(
        ParseConfig {
            syslog_year: Some(2025),
            timezone_offset_minutes: Some(0),
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    for (i, s) in [
        ("auth.log", "/var/log/auth.log"),
        ("syslog", "/var/log/syslog"),
        ("audit.log", "/var/log/audit/audit.log"),
        ("dpkg.log", "/var/log/dpkg.log"),
        ("wtmp", "/var/log/wtmp"),
    ] {
        run.ingest(fixture(i, s)).unwrap()
    }
    let mut sink = CollectingSink::default();
    let stats = run.finish(&mut sink).unwrap();
    let types = sink
        .artifacts
        .iter()
        .map(|(_, a)| a.artifact_type.as_str())
        .collect::<BTreeSet<_>>();
    for t in [
        "analysis.repeated_authentication_failures",
        "os.audit_event",
        "os.authentication_event",
        "os.login_session",
        "os.package_transaction",
        "os.system_log_event",
    ] {
        assert!(types.contains(t), "missing {t}");
    }
    let login = sink
        .artifacts
        .iter()
        .find(|(_, a)| {
            a.artifact_type == "os.login_session" && a.attributes["username"] == "analyst"
        })
        .unwrap();
    assert_eq!(
        login.1.timestamp.as_deref(),
        Some("2025-01-20T22:38:12.123456Z")
    );
    let auth = sink
        .artifacts
        .iter()
        .find(|(_, a)| {
            a.artifact_type == "os.authentication_event" && a.attributes["outcome"] == "success"
        })
        .unwrap();
    assert_eq!(auth.1.attributes["source_address"], "198.51.100.4");
    let audit = sink
        .artifacts
        .iter()
        .filter(|(_, a)| a.artifact_type == "os.audit_event")
        .collect::<Vec<_>>();
    assert!(audit.iter().all(|(_, a)| a.timestamp.is_some()));
    assert_eq!(
        audit[1].1.attributes["fields"]["msg"],
        "audit(1737412693.250:78):"
    );
    assert!(audit[1].1.attributes["fields"].get("msg_2").is_some());
    assert_eq!(login.1.provenance.byte_offset, Some(384));
    assert_eq!(login.1.provenance.byte_length, Some(384));
    assert_eq!(stats["wtmp"].records_seen, 3);
}
#[test]
fn leaves_rfc3164_time_unresolved_without_assumptions() {
    let mut run = LinuxLogsRun::new(ParseConfig::default(), Arc::new(AtomicBool::new(false)));
    run.ingest(fixture("auth.log", "/var/log/auth.log"))
        .unwrap();
    let mut sink = CollectingSink::default();
    run.finish(&mut sink).unwrap();
    let a = &sink
        .artifacts
        .iter()
        .find(|(_, a)| a.artifact_type == "os.authentication_event")
        .unwrap()
        .1;
    assert!(a.timestamp.is_none());
    assert_eq!(a.attributes["timestamp_basis"], "year-or-timezone-unknown");
}
