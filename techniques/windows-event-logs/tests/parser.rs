use std::sync::{
    Arc,
    atomic::AtomicBool,
};

use postmortem_windows_event_logs::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, PluginError, Warning, parse_input,
};
use serde_json::{Map, Value, json};

#[derive(Default)]
struct Sink {
    artifacts: Vec<Artifact>,
    warnings: Vec<Warning>,
}

impl ArtifactSink for Sink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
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

fn input(path: std::path::PathBuf) -> InputMessage {
    InputMessage {
        input_id: "test".into(),
        object_id: None,
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::new(),
    }
}

#[test]
fn zero_byte_evtx_is_an_honest_skip() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/empty.evtx");
    let mut sink = Sink::default();
    let stats = parse_input(
        &input(path),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 0);
    assert_eq!(stats.warnings, 1);
    assert_eq!(sink.warnings[0].code, "EMPTY_EVTX");
}

#[test]
fn explicitly_unallocated_input_is_skipped_before_access() {
    let mut input = input("/does/not/exist.evtx".into());
    input.metadata.insert("allocated".into(), json!(false));
    let mut sink = Sink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 0);
    assert_eq!(sink.warnings[0].code, "SKIPPED_UNALLOCATED");
}

#[test]
fn explicitly_non_regular_input_is_skipped_before_access() {
    let mut input = input("/does/not/exist.evtx".into());
    input
        .metadata
        .insert("fileType".into(), Value::String("directory".into()));
    let mut sink = Sink::default();
    parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.warnings[0].code, "SKIPPED_NON_REGULAR");
}

#[test]
fn invalid_nonempty_evtx_fails_recoverably() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("bad.evtx");
    std::fs::write(&path, b"not an EVTX file").unwrap();
    let mut sink = Sink::default();
    let error = parse_input(
        &input(path),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(error.code(), "MALFORMED_EVTX");
    assert!(error.recoverable());
}

#[test]
fn configured_input_limit_is_enforced() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("large.evtx");
    std::fs::write(&path, [0u8; 16]).unwrap();
    let mut sink = Sink::default();
    let config = ParseConfig {
        max_input_bytes: 8,
        ..ParseConfig::default()
    };
    let error = parse_input(
        &input(path),
        config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(error.code(), "INPUT_TOO_LARGE");
}
