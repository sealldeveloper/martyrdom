use martyrdom_linux_logs::{Artifact, CollectingSink, InputMessage, LinuxLogsRun, ParseConfig};
use serde_json::{Map, json};
use std::sync::{Arc, atomic::AtomicBool};
fn parse(name: &str, data: &str, offset: Option<i32>) -> Vec<Artifact> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    std::fs::write(&path, data).unwrap();
    let mut run = LinuxLogsRun::new(
        ParseConfig {
            timezone_offset_minutes: offset,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    run.ingest(InputMessage {
        input_id: name.into(),
        object_id: Some(json!("obj")),
        staged_path: path,
        companions: vec![],
        metadata: Map::from_iter([
            ("basename".into(), json!(name)),
            ("source_path".into(), json!(format!("/var/log/{name}"))),
        ]),
    })
    .unwrap();
    let mut sink = CollectingSink::default();
    run.finish(&mut sink).unwrap();
    assert!(sink.warnings.is_empty());
    assert!(!format!("{sink:?}").contains("CANARY"));
    let expected = if name.starts_with("dpkg.log") {
        "os.package_transaction"
    } else {
        "linux.package_activity"
    };
    assert!(
        sink.artifacts
            .iter()
            .all(|(_, a)| a.artifact_type == expected)
    );
    sink.artifacts.into_iter().map(|(_, a)| a).collect()
}
#[test]
fn apt_groups_and_timestamp_provenance() {
    let prefix = "Start-Date: 2025-01-02  10:00:00\nCommandline: CANARY\n";
    let rows = parse(
        "history.log.1",
        &format!(
            "{prefix}Install: lib:amd64 (1, automatic), app (2)\nUpgrade: app (2, 3)\nRemove: lib:amd64 (1)\nEnd-Date: 2025-01-02  10:01:00\nInstall: CANARY (4)\n"
        ),
        Some(60),
    );
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0].attributes["manager"], "apt");
    assert_eq!(rows[0].attributes["version"], "1");
    assert_eq!(rows[0].provenance.byte_offset, Some(prefix.len() as u64));
    assert_ne!(rows[0].provenance.locator, rows[1].provenance.locator);
    assert_eq!(rows[2].timestamp.as_deref(), Some("2025-01-02T09:00:00Z"));
    assert_eq!(
        rows[2].attributes["field_provenance"]["timestamp"]["lineNumber"],
        "1"
    );
    assert_eq!(rows[2].attributes["version"], "3");
    assert_eq!(rows[3].attributes["action"], "remove");
}
#[test]
fn dpkg_extends_existing_rows_once() {
    let rows = parse("dpkg.log.1", include_str!("fixtures/dpkg.log"), Some(0));
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].attributes["version"], "1.2.3-1");
    assert_eq!(rows[1].attributes["action"], "update");
    assert_eq!(rows[1].attributes["action_raw"], "upgrade");
    assert_eq!(rows[1].attributes["version"], "2.36-10");
    assert_eq!(rows[1].attributes["version_before_or_state"], "2.36-9");
}
#[test]
fn package_rows() {
    for (file, line, manager, action, name, version, utc) in [
        (
            "dpkg.log",
            "CANARY\n2025-01-02 10:00:00 remove app:amd64 1.2 <none>",
            "dpkg",
            "remove",
            "app:amd64",
            "1.2",
            None,
        ),
        (
            "pacman.log",
            "[2025-01-02T10:00:00+0200] [PACMAN] Running CANARY\n[2025-01-02T10:00:00+0200] [ALPM] upgraded app (1 -> 2)",
            "pacman",
            "update",
            "app",
            "2",
            Some("2025-01-02T08:00:00Z"),
        ),
        (
            "dnf.rpm.log",
            "2025-01-02T10:00:00+00:00 SUBDEBUG Installed: app-utils-1:2.0-3.fc40.x86_64",
            "dnf",
            "install",
            "app-utils",
            "1:2.0-3.fc40",
            Some("2025-01-02T10:00:00Z"),
        ),
        (
            "apk.log",
            "2025-01-02 10:00:00 (1/2) Upgrading app (1-r0 -> 2-r1)",
            "apk",
            "update",
            "app",
            "2-r1",
            None,
        ),
    ] {
        let rows = parse(file, line, None);
        assert_eq!(rows.len(), 1, "{file}");
        let a = &rows[0];
        assert_eq!(a.timestamp.as_deref(), utc);
        assert_eq!(a.attributes["manager"], manager);
        assert_eq!(a.attributes["action"], action);
        assert_eq!(a.attributes["package"], name);
        assert_eq!(a.attributes["version"], version);
        assert_eq!(a.provenance.source_object_id, Some(json!("obj")));
    }
}
