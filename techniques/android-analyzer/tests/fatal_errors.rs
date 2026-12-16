use martyrdom_android_analyzer::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, PluginError, Warning, parse_input,
};
use serde_json::{Map, Value};
use std::{
    io,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

#[test]
fn every_plugin_error_is_nonrecoverable_including_abx_bounds_io_and_json() {
    let errors = vec![
        PluginError::Cancelled,
        PluginError::UnsupportedInput("unsupported".into()),
        PluginError::InputTooLarge {
            actual: 2,
            limit: 1,
        },
        PluginError::DirectoryFileLimit(1),
        PluginError::ArtifactLimit(1),
        PluginError::OutputLimit(1),
        PluginError::Protocol("protocol".into()),
        PluginError::CorruptDatabase("corrupt".into()),
        PluginError::MalformedXml("malformed".into()),
        PluginError::MalformedAbx("selected data bound exceeded".into()),
        PluginError::MalformedCache("malformed".into()),
        PluginError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "sink failure")),
        PluginError::Sqlite(rusqlite::Error::InvalidQuery),
        PluginError::Json(serde_json::from_str::<Value>("{").unwrap_err()),
    ];
    for error in errors {
        assert!(!error.recoverable(), "{} was recoverable", error.code());
    }
}
struct FailSink {
    warnings: usize,
}
impl ArtifactSink for FailSink {
    fn artifact(&mut self, _: Artifact) -> Result<(), PluginError> {
        Err(PluginError::Io(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "PRIVATE_SINK_SENTINEL",
        )))
    }
    fn warning(&mut self, _: Warning) -> Result<(), PluginError> {
        self.warnings += 1;
        Ok(())
    }
}
fn input(path: &Path) -> InputMessage {
    InputMessage {
        input_id: "sink-test".into(),
        object_id: None,
        staged_path: path.into(),
        companions: vec![],
        metadata: Map::new(),
    }
}
#[test]
fn source_and_sink_errors_propagate_through_directory_not_warning_success() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("packages.list");
    std::fs::write(
        &file,
        b"com.example 10123 0 /data/user/0/com.example default\n",
    )
    .unwrap();
    for path in [file.as_path(), dir.path()] {
        let mut sink = FailSink { warnings: 0 };
        let error = parse_input(
            &input(path),
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap_err();
        assert_eq!(error.code(), "IO_ERROR");
        assert!(!error.recoverable());
        assert_eq!(sink.warnings, 0);
    }
    let mut sink = FailSink { warnings: 0 };
    let error = parse_input(
        &input(&dir.path().join("missing.xml")),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(error.code(), "IO_ERROR");
    assert!(!error.recoverable());
}
