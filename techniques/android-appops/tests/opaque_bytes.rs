//! Synthetic-only opaque value regressions. No original corpus reads.
use martyrdom_android_appops::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, PluginError, Warning, parse_input,
};
use serde_json::{Map, json};
use std::{
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

struct Document(Vec<u8>);
impl Document {
    fn new() -> Self {
        Self(b"ABX\0\x10".to_vec())
    }
    fn utf(&mut self, text: &str) {
        self.0.extend_from_slice(&(text.len() as u16).to_be_bytes());
        self.0.extend_from_slice(text.as_bytes());
    }
    fn intern(&mut self, text: &str) {
        self.0.extend_from_slice(&[255, 255]);
        self.utf(text);
    }
    fn start(&mut self, name: &str) {
        self.0.push(0x32);
        self.intern(name);
    }
    fn end(&mut self, name: &str) {
        self.0.push(0x33);
        self.intern(name);
    }
    fn string(&mut self, name: &str, value: &str) {
        self.0.push(0x2f);
        self.intern(name);
        self.utf(value);
    }
    fn integer(&mut self, name: &str, value: i32) {
        self.0.push(0x6f);
        self.intern(name);
        self.0.extend_from_slice(&value.to_be_bytes());
    }
    fn long(&mut self, name: &str, value: i64) {
        self.0.push(0x8f);
        self.intern(name);
        self.0.extend_from_slice(&value.to_be_bytes());
    }
    fn opaque(&mut self, kind: u8, name: &str, body: &[u8]) {
        self.0.push(kind | 15);
        self.intern(name);
        self.0.extend_from_slice(&(body.len() as u16).to_be_bytes());
        self.0.extend_from_slice(body);
    }
}
#[derive(Default)]
struct Sink(Vec<Artifact>);
impl ArtifactSink for Sink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.0.push(a);
        Ok(())
    }
    fn warning(&mut self, _: Warning) -> Result<(), PluginError> {
        Ok(())
    }
    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}
struct SyntheticDirectory(PathBuf);
impl SyntheticDirectory {
    fn new() -> Self {
        let suffix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "martyrdom-appops-opaque-{}-{suffix}",
            std::process::id()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for SyntheticDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn unknown_opaque_bodies_are_excluded_and_following_access_metadata_survives() {
    let temp = SyntheticDirectory::new();
    let path = temp.0.join("appops_accesses.xml");
    for kind in [0x40, 0x50] {
        for length in [0usize, 24, 65535] {
            let sentinel = b"PRIVATE_OPAQUE_SENTINEL";
            let body = (0..length)
                .map(|i| sentinel[i % sentinel.len()])
                .collect::<Vec<_>>();
            let mut doc = Document::new();
            doc.start("app-ops");
            doc.integer("v", 1);
            doc.start("pkg");
            doc.string("n", "com.example.synthetic");
            doc.start("uid");
            doc.integer("n", 10123);
            doc.start("op");
            doc.integer("n", 26);
            doc.start("st");
            doc.long("n", 1);
            doc.opaque(kind, "unknown_opaque", &body);
            // A typed known value following the byte body must remain aligned.
            doc.long("t", 1700000000000);
            doc.integer("d", 25);
            for name in ["st", "op", "uid", "pkg", "app-ops"] {
                doc.end(name);
            }
            doc.0.push(0x11);
            std::fs::write(&path, &doc.0).unwrap();
            let input = InputMessage {
                input_id: "opaque-synthetic".into(),
                object_id: None,
                staged_path: path.clone(),
                companions: vec![],
                metadata: Map::from_iter([(
                    "source_path".into(),
                    json!("data/system/appops_accesses.xml"),
                )]),
            };
            let mut sink = Sink::default();
            let stats = parse_input(
                &input,
                ParseConfig::default(),
                Arc::new(AtomicBool::new(false)),
                &mut sink,
            )
            .unwrap();
            assert_eq!(stats.artifacts, 1);
            assert_eq!(sink.0.len(), 1);
            let artifact = &sink.0[0];
            assert_eq!(artifact.attributes["duration_millis"], 25);
            assert_eq!(
                artifact.attributes["event_time_unix_millis"],
                1700000000000i64
            );
            assert_eq!(
                artifact.attributes["raw_state_attributes"]["unknown_opaque"],
                json!(format!("[opaque bytes omitted: {length} bytes]"))
            );
            assert_eq!(
                artifact.attributes["raw_state_attributes"]["t"],
                "1700000000000"
            );
            let encoded = serde_json::to_string(artifact).unwrap();
            assert!(!encoded.contains("PRIVATE_OPAQUE_SENTINEL"));
            let hex_sentinel = sentinel
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            assert!(!encoded.contains(&hex_sentinel));
        }
    }
}
