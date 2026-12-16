use martyrdom_android_appops::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, PluginError, Warning, parse_input,
};
use serde_json::Map;
use std::{
    os::unix::fs::symlink,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
#[derive(Default)]
struct Sink;
impl ArtifactSink for Sink {
    fn artifact(&mut self, _: Artifact) -> Result<(), PluginError> {
        Ok(())
    }
    fn warning(&mut self, _: Warning) -> Result<(), PluginError> {
        Ok(())
    }
    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}
fn input(path: std::path::PathBuf) -> InputMessage {
    InputMessage {
        input_id: "x".into(),
        object_id: None,
        staged_path: path,
        companions: vec![],
        metadata: Map::new(),
    }
}
#[test]
fn rejects_symlinks() {
    let d = std::env::temp_dir().join(format!("appops-link-{}", std::process::id()));
    let _ = std::fs::remove_file(&d);
    symlink(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/appops_accesses.xml"),
        &d,
    )
    .unwrap();
    let e = parse_input(
        &input(d.clone()),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut Sink,
    )
    .unwrap_err();
    assert!(matches!(e, PluginError::UnsupportedInput(_)));
    let _ = std::fs::remove_file(d);
}
#[test]
fn honors_preexisting_cancellation() {
    let c = Arc::new(AtomicBool::new(false));
    c.store(true, Ordering::Relaxed);
    let e = parse_input(
        &input(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/appops_accesses.xml"),
        ),
        ParseConfig::default(),
        c,
        &mut Sink,
    )
    .unwrap_err();
    assert!(matches!(e, PluginError::Cancelled));
}
#[test]
fn enforces_input_and_artifact_limits() {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/appops_accesses.xml");
    let e = parse_input(
        &input(p.clone()),
        ParseConfig {
            max_input_bytes: 4,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut Sink,
    )
    .unwrap_err();
    assert!(matches!(e, PluginError::InputTooLarge { .. }));
    let e = parse_input(
        &input(p),
        ParseConfig {
            max_artifacts: 1,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut Sink,
    )
    .unwrap_err();
    assert!(matches!(e, PluginError::ArtifactLimit(1)));
}
