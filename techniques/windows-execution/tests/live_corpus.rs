use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_windows_execution::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, json};

fn corpus_root() -> PathBuf {
    std::env::var_os("MARTYRDOM_WINDOWS_REGISTRY_CORPUS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/jimmy-registry-readonly"))
}

fn input(path: &Path, basename: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("basename".into(), json!(basename));
    metadata.insert(
        "source_path".into(),
        json!(format!("C:/Windows/System32/config/{basename}")),
    );
    InputMessage {
        input_id: basename.to_ascii_lowercase(),
        object_id: None,
        staged_path: path.to_owned(),
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn optional_read_only_corpus_preserves_execution_boundary() {
    let root = corpus_root();
    let system = root.join("SYSTEM");
    if !system.is_file() {
        eprintln!(
            "skipping: no read-only Windows registry corpus at {}",
            root.display()
        );
        return;
    }
    let mut config = ParseConfig::default();
    config.max_artifacts = 10_000;
    let mut sink = CollectingSink::default();
    parse_input(
        &input(&system, "SYSTEM"),
        config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert!(
        sink.artifacts
            .iter()
            .any(|artifact| artifact.artifact_type == "os.service")
    );
    for artifact in sink
        .artifacts
        .iter()
        .filter(|artifact| artifact.artifact_type == "os.program_presence")
    {
        assert_eq!(artifact.attributes["semantic_type"], "os.program_presence");
        assert_eq!(artifact.attributes["execution_claim"], false);
        assert_eq!(artifact.attributes["confidence"], "context_only");
    }
}
