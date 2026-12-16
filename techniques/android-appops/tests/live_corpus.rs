use martyrdom_android_appops::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, PluginError, Warning, parse_input,
};
use serde_json::Map;
use std::sync::{Arc, atomic::AtomicBool};
#[derive(Default)]
struct Sink {
    a: Vec<Artifact>,
}
impl ArtifactSink for Sink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.a.push(a);
        Ok(())
    }
    fn warning(&mut self, _: Warning) -> Result<(), PluginError> {
        Ok(())
    }
    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}
#[test]
#[ignore = "requires the local 25-Kashi corpus"]
fn parses_kashi_appops_and_idle_files() {
    let base = std::path::PathBuf::from(std::env::var("HOME").unwrap())
        .join("Documents/CTFs/25-Kashi/donotredeem/data/system");
    let paths = [
        base.join("appops_accesses.xml"),
        base.join("appops/history/900000.xml"),
        base.join("appops/history/9900000.xml"),
        base.join("users/0/app_idle_stats.xml"),
    ];
    let mut counts = std::collections::BTreeMap::new();
    for path in paths {
        assert!(path.is_file(), "{}", path.display());
        let mut sink = Sink::default();
        let input = InputMessage {
            input_id: "live".into(),
            object_id: None,
            staged_path: path.clone(),
            companions: vec![],
            metadata: Map::new(),
        };
        parse_input(
            &input,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        counts.insert(
            path.file_name().unwrap().to_string_lossy().into_owned(),
            sink.a.len(),
        );
    }
    assert!(counts["appops_accesses.xml"] > 100);
    assert!(counts["900000.xml"] > 500);
    assert!(counts["9900000.xml"] > 250);
    assert_eq!(counts["app_idle_stats.xml"], 247);
    eprintln!("live counts: {counts:?}");
}
