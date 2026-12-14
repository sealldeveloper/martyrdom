use martyrdom_android_appops::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, PluginError, Warning, parse_input,
};
use serde_json::{Map, json};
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
fn run(name: &str, source: &str) -> Sink {
    let mut s = Sink::default();
    let input = InputMessage {
        input_id: name.into(),
        object_id: None,
        staged_path: std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!(source))]),
    };
    parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut s,
    )
    .unwrap();
    s
}
#[test]
fn parses_access_and_rejection_without_overclaiming() {
    let s = run("appops_accesses.xml", "/data/system/appops_accesses.xml");
    assert_eq!(s.a.len(), 2);
    assert_eq!(s.a[0].artifact_type, "mobile.permission_access");
    assert_eq!(s.a[0].attributes["op_code"], 26);
    assert_eq!(s.a[0].attributes["op_name"], "camera");
    assert_eq!(s.a[0].attributes["outcome"], "accessed");
    assert_eq!(s.a[1].attributes["outcome"], "rejected");
    assert!(s.a[0].attributes.get("permission_granted").is_none());
}
#[test]
fn parses_relative_history_as_summary_without_timestamp() {
    let s = run("900000.xml", "/data/system/appops/history/900000.xml");
    assert_eq!(s.a.len(), 1);
    let a = &s.a[0];
    assert_eq!(a.artifact_type, "mobile.permission_usage_summary");
    assert_eq!(a.attributes["access_count"], 3);
    assert_eq!(a.attributes["time_basis"], "relative_interval_offsets");
    assert!(a.timestamp.is_none());
}
#[test]
fn parses_idle_state_without_turning_elapsed_time_into_wall_clock() {
    let s = run(
        "app_idle_stats.xml",
        "/data/system/users/0/app_idle_stats.xml",
    );
    assert_eq!(s.a.len(), 1);
    let a = &s.a[0];
    assert_eq!(a.artifact_type, "mobile.application_idle_state");
    assert_eq!(a.attributes["app_limit_bucket_name"], "active");
    assert_eq!(a.attributes["expiry_times"].as_array().unwrap().len(), 1);
    assert!(a.timestamp.is_none());
}
