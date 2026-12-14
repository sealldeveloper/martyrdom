#![cfg(unix)]

use std::{
    os::unix::fs::PermissionsExt,
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_windows_usage::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::Map;

fn fake_adapter(directory: &std::path::Path) -> std::path::PathBuf {
    fixture_adapter(directory, "srum-export.jsonl")
}

fn fixture_adapter(directory: &std::path::Path, name: &str) -> std::path::PathBuf {
    let path = directory.join("fake-libesedb-adapter");
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    let script = format!(
        r#"#!/bin/sh
set -eu
case "$1" in
  probe)
    printf '%s\n' '{{"protocol":"martyrdom.libesedb-adapter/v1","backend":"libesedb","backendVersion":"fixture-1","capabilities":["export-jsonl-v1"],"safeReadOnly":true}}'
    ;;
  export)
    shift
    output=''
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --output) output="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    test -n "$output"
    cp '{}' "$output"
    ;;
  *) exit 64 ;;
esac
"#,
        fixture.display()
    );
    std::fs::write(&path, script).unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(&path, permissions).unwrap();
    path
}

#[test]
fn sum_filters_private_columns_and_enforces_limits() {
    let dir = tempfile::tempdir().unwrap();
    let staged_path = dir.path().join("staged");
    std::fs::write(&staged_path, b"fixture").unwrap();
    let mut input = InputMessage {
        input_id: "sum".into(),
        object_id: None,
        staged_path,
        companions: vec![],
        metadata: Map::new(),
    };
    let config = ParseConfig {
        srum_adapter_path: Some(fixture_adapter(dir.path(), "sum-export.jsonl")),
        ..ParseConfig::default()
    };
    let cancelled = Arc::new(AtomicBool::new(false));
    let mut sink = CollectingSink::default();
    input.metadata.insert(
        "source_path".into(),
        r"C:\Windows\System32\LogFiles\SUM\Current.MDB".into(),
    );
    let stats = parse_input(&input, config.clone(), cancelled.clone(), &mut sink).unwrap();
    assert_eq!((stats.records_seen, stats.artifacts), (4, 2));
    assert_eq!(stats.artifact_types["os.user_access_logging"], 2);
    let first = &sink.artifacts[0];
    assert_eq!(first.attributes["total_accesses"], u64::MAX.to_string());
    assert_eq!(
        first.attributes["timestamps"]["inserted"]["epoch"],
        "windows_filetime"
    );
    assert_eq!(first.timestamp.as_deref(), Some("2024-01-02T00:00:00Z"));
    assert_eq!(sink.artifacts[1].attributes["total_accesses"], "0");
    assert!(sink.artifacts[1].timestamp.is_none());
    assert!(
        !serde_json::to_string(&sink.artifacts)
            .unwrap()
            .contains("PRIVATE")
    );
    input.metadata.insert(
        "source_path".into(),
        "Windows/System32/LogFiles/SUM/archive.mdb".into(),
    );
    let bounded = ParseConfig {
        max_records: 1,
        ..config.clone()
    };
    assert_eq!(
        parse_input(&input, bounded, cancelled.clone(), &mut sink)
            .unwrap_err()
            .code(),
        "RECORD_LIMIT"
    );
    input
        .metadata
        .insert("source_path".into(), "Documents/Current.mdb".into());
    assert_eq!(
        parse_input(&input, config, cancelled, &mut sink)
            .unwrap_err()
            .code(),
        "UNSUPPORTED_INPUT"
    );
}

fn sleeping_adapter(directory: &std::path::Path) -> std::path::PathBuf {
    let path = directory.join("sleeping-libesedb-adapter");
    let script = r#"#!/bin/sh
set -eu
if [ "$1" = probe ]; then
  printf '%s\n' '{"protocol":"martyrdom.libesedb-adapter/v1","backend":"libesedb","backendVersion":"fixture-1","capabilities":["export-jsonl-v1"],"safeReadOnly":true}'
else
  sleep 30
fi
"#;
    std::fs::write(&path, script).unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(&path, permissions).unwrap();
    path
}

#[test]
fn probes_adapter_resolves_ids_and_emits_all_usage_types() {
    let directory = tempfile::tempdir().unwrap();
    let adapter = fake_adapter(directory.path());
    let evidence = directory.path().join("SRUDB.dat");
    std::fs::write(
        &evidence,
        b"fixture ESE bytes are consumed by the fake adapter",
    )
    .unwrap();
    let input = InputMessage {
        input_id: "srum".into(),
        object_id: None,
        staged_path: evidence,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig {
            srum_adapter_path: Some(adapter),
            progress_interval: 1,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 4);
    assert_eq!(stats.artifact_types["os.application_usage"], 2);
    assert_eq!(stats.artifact_types["os.resource_usage"], 1);
    assert_eq!(stats.artifact_types["os.network_usage"], 1);
    let resource = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "os.resource_usage")
        .unwrap();
    assert_eq!(resource.attributes["source_row_id"], "9223372036854775806");
    assert_eq!(
        resource.attributes["foreground_cycle_time"],
        "9007199254740993"
    );
    assert_eq!(
        resource.attributes["application_id"],
        "C:\\Program Files\\Fixture\\fixture.exe"
    );
    assert_eq!(resource.attributes["user_sid"], "S-1-5-21-111-222-333-1001");
    assert_eq!(
        resource.attributes["timestamps"]["recorded"]["raw"],
        "133444736001234567"
    );
    assert_eq!(resource.attributes["execution_inference"], false);
    assert!(resource.timestamp.is_some());

    let network = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "os.network_usage")
        .unwrap();
    assert_eq!(network.attributes["bytes_sent"], "1234567890123456789");
    assert_eq!(network.attributes["bytes_received"], "9876543210");
    assert!(
        sink.artifacts
            .iter()
            .all(|artifact| artifact.category == "data")
    );
}

#[test]
fn cancellation_kills_the_adapter_process_group() {
    let directory = tempfile::tempdir().unwrap();
    let evidence = directory.path().join("SRUDB.dat");
    std::fs::write(&evidence, b"ESE").unwrap();
    let input = InputMessage {
        input_id: "cancel".into(),
        object_id: None,
        staged_path: evidence,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let cancelled = Arc::new(AtomicBool::new(false));
    let worker_cancelled = cancelled.clone();
    let config = ParseConfig {
        srum_adapter_path: Some(sleeping_adapter(directory.path())),
        adapter_timeout_seconds: 10,
        ..ParseConfig::default()
    };
    let started = std::time::Instant::now();
    let worker = std::thread::spawn(move || {
        parse_input(
            &input,
            config,
            worker_cancelled,
            &mut CollectingSink::default(),
        )
    });
    std::thread::sleep(std::time::Duration::from_millis(150));
    cancelled.store(true, std::sync::atomic::Ordering::Relaxed);
    let error = worker.join().unwrap().unwrap_err();
    assert_eq!(error.code(), "CANCELLED");
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
}

#[test]
fn missing_adapter_fails_closed() {
    let directory = tempfile::tempdir().unwrap();
    let evidence = directory.path().join("SRUDB.dat");
    std::fs::write(&evidence, b"ESE").unwrap();
    let input = InputMessage {
        input_id: "srum".into(),
        object_id: None,
        staged_path: evidence,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let error = parse_input(
        &input,
        ParseConfig {
            srum_adapter_path: Some(directory.path().join("does-not-exist")),
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "ESE_BACKEND_UNAVAILABLE");
}
