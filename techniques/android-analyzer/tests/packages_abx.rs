use martyrdom_android_analyzer::{
    Artifact, ArtifactSink, CollectingSink, InputMessage, ParseConfig, PluginError, Warning,
    parse_input,
};
use serde_json::{Map, json};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

struct Abx(Vec<u8>);
impl Abx {
    fn new() -> Self {
        Self(b"ABX\0\x10".to_vec())
    }
    fn intern(&mut self, s: &str) {
        self.0.extend_from_slice(&[255, 255]);
        self.text(s);
    }
    fn text(&mut self, s: &str) {
        self.0.extend_from_slice(&(s.len() as u16).to_be_bytes());
        self.0.extend_from_slice(s.as_bytes());
    }
    fn start(&mut self, s: &str) {
        self.0.push(0x32);
        self.intern(s);
    }
    fn end(&mut self, s: &str) {
        self.0.push(0x33);
        self.intern(s);
    }
    fn string(&mut self, k: &str, v: &str) {
        self.0.push(0x2f);
        self.intern(k);
        self.text(v);
    }
    fn int(&mut self, k: &str, v: i32) {
        self.0.push(0x6f);
        self.intern(k);
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn long(&mut self, k: &str, v: i64) {
        self.0.push(0x8f);
        self.intern(k);
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn bytes(&mut self, k: &str, v: &[u8]) {
        self.0.push(0x4f);
        self.intern(k);
        self.0.extend_from_slice(&(v.len() as u16).to_be_bytes());
        self.0.extend_from_slice(v);
    }
    fn boolean(&mut self, k: &str, v: bool) {
        self.0.push(if v { 0xcf } else { 0xdf });
        self.intern(k);
    }
    fn finish(mut self) -> Vec<u8> {
        self.0.push(0x11);
        self.0
    }
}
fn package_document() -> Vec<u8> {
    let mut b = Abx::new();
    b.start("packages");
    b.start("package");
    b.string("name", "com.example.app");
    b.string("codePath", "/data/app/example");
    b.int("version", 42);
    b.long("ft", 1700000000000);
    b.long("ut", 1700000001000);
    b.int("userId", 10123);
    b.string("installer", "com.android.vending");
    b.string("unknownCredential", "PRIVATE_UNKNOWN_SENTINEL");
    b.bytes("unknownBinary", b"PRIVATE_BINARY_SENTINEL");
    b.start("sigs");
    b.start("cert");
    b.string("key", "PRIVATE_CERT_SENTINEL");
    b.end("cert");
    b.end("sigs");
    b.end("package");
    b.end("packages");
    b.finish()
}
fn input(path: &Path) -> InputMessage {
    InputMessage {
        input_id: "abx".into(),
        object_id: Some(42.into()),
        staged_path: path.into(),
        companions: vec![],
        metadata: Map::from_iter([
            ("source_path".into(), json!("data/system/packages.xml")),
            ("basename".into(), json!("packages.xml")),
        ]),
    }
}
fn parse(
    bytes: &[u8],
    config: ParseConfig,
    cancel: Arc<AtomicBool>,
) -> (
    Result<martyrdom_android_analyzer::ParseStats, PluginError>,
    CollectingSink,
) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("packages.xml");
    std::fs::write(&path, bytes).unwrap();
    let mut sink = CollectingSink::default();
    let result = parse_input(&input(&path), config, cancel, &mut sink);
    (result, sink)
}
fn normal(bytes: &[u8]) -> CollectingSink {
    let (result, sink) = parse(
        bytes,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
    );
    result.unwrap();
    sink
}

#[test]
fn abx_and_existing_text_xml_have_identical_package_attributes() {
    let bytes = package_document();
    let binary = normal(&bytes);
    let xml = normal(include_bytes!("fixtures/packages.xml"));
    assert_eq!(binary.artifacts.len(), 1);
    assert_eq!(binary.artifacts[0].attributes, xml.artifacts[0].attributes);
    assert_eq!(binary.artifacts[0].timestamp, xml.artifacts[0].timestamp);
    let a = &binary.artifacts[0];
    assert_eq!(a.provenance.format.as_deref(), Some("android_abx_v0"));
    assert_eq!(a.provenance.source, "data/system/packages.xml");
    assert_eq!(a.provenance.rowid, Some(json!(1)));
    assert_eq!(
        a.provenance.json_pointer.as_deref(),
        Some("/packages/package[1]")
    );
    assert_eq!(
        a.provenance.source_sha256,
        Some(format!("{:x}", Sha256::digest(&bytes)))
    );
    let offset = a.provenance.byte_offset.unwrap() as usize;
    let length = a.provenance.byte_length.unwrap() as usize;
    assert_eq!(bytes[offset], 0x32);
    assert!(offset + length < bytes.len());
    assert_eq!(&bytes[offset + length - 7..offset + length], b"package");
    let output = serde_json::to_string(&binary.artifacts).unwrap();
    assert!(!output.contains("PRIVATE_UNKNOWN_SENTINEL"));
    assert!(!output.contains("PRIVATE_CERT_SENTINEL"));
    assert!(!output.contains("PRIVATE_BINARY_SENTINEL"));
    assert!(!output.contains("unknownCredential"));
    assert!(xml.artifacts[0].provenance.format.is_none());
}
#[test]
fn bool_integer_hex_and_interned_values_keep_semantics() {
    let mut b = Abx::new();
    b.start("packages");
    b.start("package");
    b.0.push(0x3f);
    b.intern("name");
    b.intern("com.example.typed");
    b.boolean("enabled", true);
    b.int("flags", 0x42);
    b.0.push(0x7f);
    b.intern("version");
    b.0.extend_from_slice(&42i32.to_be_bytes());
    b.0.push(0x9f);
    b.intern("it");
    b.0.extend_from_slice(&1700000000000i64.to_be_bytes());
    b.end("package");
    b.end("packages");
    let sink = normal(&b.finish());
    let attrs = &sink.artifacts[0].attributes;
    assert_eq!(attrs["enabled"], true);
    assert_eq!(attrs["public_flags"], 66);
    assert_eq!(attrs["version_code"], 42);
    assert_eq!(attrs["first_install_time_raw"], 1700000000000i64);
}
#[test]
fn malformed_abx_never_emits_partial_artifacts_or_raw_error_values() {
    let good = package_document();
    let mut cases = vec![
        good[..good.len() - 1].to_vec(),
        b"ABX\x01".to_vec(),
        b"ABX\0\x10\x32\x00\x7f".to_vec(),
    ];
    let mut trailing = good.clone();
    trailing.push(0);
    cases.push(trailing);
    let mut duplicate = Abx::new();
    duplicate.start("packages");
    duplicate.start("package");
    duplicate.string("name", "SECRET_ERROR_SENTINEL");
    duplicate.string("name", "duplicate");
    duplicate.end("package");
    duplicate.end("packages");
    cases.push(duplicate.finish());
    let mut wrong_type = Abx::new();
    wrong_type.start("packages");
    wrong_type.start("package");
    wrong_type.int("name", 1);
    wrong_type.end("package");
    wrong_type.end("packages");
    cases.push(wrong_type.finish());
    let mut mismatch = Abx::new();
    mismatch.start("packages");
    mismatch.end("SECRET_ERROR_SENTINEL");
    cases.push(mismatch.finish());
    let mut late = Abx::new();
    late.start("packages");
    late.start("x");
    late.end("x");
    late.string("late", "secret");
    late.end("packages");
    cases.push(late.finish());
    for bytes in cases {
        let (result, sink) = parse(
            &bytes,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
        );
        let error = result.unwrap_err();
        assert_eq!(error.code(), "MALFORMED_ABX");
        assert!(!error.to_string().contains("SECRET_ERROR_SENTINEL"));
        assert!(sink.artifacts.is_empty());
    }
}
#[test]
fn depth_attributes_selected_strings_and_input_bytes_are_bounded() {
    let mut depth = Abx::new();
    depth.start("packages");
    for _ in 0..64 {
        depth.start("x");
    }
    let mut attrs = Abx::new();
    attrs.start("packages");
    for i in 0..257 {
        attrs.string(&format!("x{i}"), "v");
    }
    let mut string = Abx::new();
    string.start("packages");
    string.start("package");
    string.string("name", &"x".repeat(8193));
    for bytes in [depth.0, attrs.0, string.0] {
        let (result, sink) = parse(
            &bytes,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
        );
        assert_eq!(result.unwrap_err().code(), "MALFORMED_ABX");
        assert!(sink.artifacts.is_empty());
    }
    let config = ParseConfig {
        max_input_bytes: 4,
        ..ParseConfig::default()
    };
    let (result, _) = parse(
        &package_document(),
        config,
        Arc::new(AtomicBool::new(false)),
    );
    assert_eq!(result.unwrap_err().code(), "INPUT_TOO_LARGE");
}
#[test]
fn cancellation_and_artifact_limit_are_enforced() {
    let (result, sink) = parse(
        &package_document(),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(true)),
    );
    assert_eq!(result.unwrap_err().code(), "CANCELLED");
    assert!(sink.artifacts.is_empty());
    let config = ParseConfig {
        max_artifacts: 0,
        ..ParseConfig::default()
    };
    let (result, sink) = parse(
        &package_document(),
        config,
        Arc::new(AtomicBool::new(false)),
    );
    assert_eq!(result.unwrap_err().code(), "ARTIFACT_LIMIT");
    assert!(sink.artifacts.is_empty());
}
struct CancellingSink {
    cancel: Arc<AtomicBool>,
    count: usize,
}
impl ArtifactSink for CancellingSink {
    fn artifact(&mut self, _: Artifact) -> Result<(), PluginError> {
        self.count += 1;
        self.cancel.store(true, Ordering::Relaxed);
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
fn cancellation_between_package_emissions_stops_further_output() {
    let mut b = Abx::new();
    b.start("packages");
    for _ in 0..2 {
        b.start("package");
        b.string("name", "com.example.app");
        b.end("package");
    }
    b.end("packages");
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("packages.xml");
    std::fs::write(&path, b.finish()).unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let mut sink = CancellingSink {
        cancel: cancel.clone(),
        count: 0,
    };
    let error = parse_input(&input(&path), ParseConfig::default(), cancel, &mut sink).unwrap_err();
    assert_eq!(error.code(), "CANCELLED");
    assert_eq!(sink.count, 1);
}
#[test]
fn shared_wire_preserves_pre_refactor_golden_artifact_byte_for_byte_shape() {
    let mut b = Abx::new();
    b.start("packages");
    b.start("package");
    for (k, v) in [
        ("name", "com.example.app"),
        ("codePath", "/data/app/example"),
        ("version", "42"),
        ("ft", "18bcfe56800"),
        ("ut", "18bcfe56be8"),
        ("userId", "10123"),
        ("installer", "com.android.vending"),
        ("privateUnknown", "PRIVATE_UNKNOWN_SENTINEL"),
    ] {
        b.string(k, v);
    }
    b.0.push(0x5f);
    b.intern("privateBytes");
    let body = b"PRIVATE_BINARY_SENTINEL";
    b.0.extend_from_slice(&(body.len() as u16).to_be_bytes());
    b.0.extend_from_slice(body);
    b.start("sigs");
    b.string("key", "PRIVATE_KEY_SENTINEL");
    b.end("sigs");
    b.end("package");
    b.end("packages");
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("packages.xml");
    std::fs::write(&path, b.finish()).unwrap();
    let mut i = input(&path);
    i.object_id = None;
    let mut sink = CollectingSink::default();
    parse_input(
        &i,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/packages-abx-legacy-golden.json")).unwrap();
    assert_eq!(serde_json::to_value(&sink.artifacts[0]).unwrap(), expected);
}
#[test]
#[ignore = "explicit private real-corpus validation; no evidence contents logged"]
fn readonly_packages_corpus() {
    use std::{fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt};
    let path = std::env::var_os("MARTYRDOM_PACKAGES_CORPUS").expect("set corpus path");
    let path = Path::new(&path);
    let before = std::fs::metadata(path).unwrap();
    let mut bytes = Vec::new();
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOATIME | libc::O_NOFOLLOW)
        .open(path)
        .unwrap()
        .take(128 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.starts_with(b"ABX\0"));
    // Reproduce the old text-XML loop against in-memory no-atime evidence.
    let mut reader = quick_xml::Reader::from_reader(bytes.as_slice());
    reader.config_mut().trim_text(true);
    let (mut baseline_count, mut baseline_error) = (0, false);
    for _ in 0..1_000_000 {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(e)) | Ok(quick_xml::events::Event::Empty(e))
                if e.name().as_ref() == b"package" =>
            {
                baseline_count += 1
            }
            Ok(quick_xml::events::Event::Eof) => break,
            Err(_) => {
                baseline_error = true;
                break;
            }
            _ => {}
        }
    }
    assert_eq!(baseline_count, 0);
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(path),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert!(stats.artifacts > 0);
    assert!(
        sink.artifacts
            .iter()
            .all(|a| a.provenance.format.as_deref() == Some("android_abx_v0"))
    );
    let after = std::fs::metadata(path).unwrap();
    assert_eq!(before.len(), after.len());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    assert_eq!(before.accessed().unwrap(), after.accessed().unwrap());
    println!(
        "{}",
        json!({"baseline_text_xml_packages":baseline_count,"baseline_text_xml_error":baseline_error,"source_bytes":bytes.len(),"packages":stats.artifacts,"warnings":stats.warnings,"all_abx_provenance":true,"atime_unchanged":true})
    );
}
