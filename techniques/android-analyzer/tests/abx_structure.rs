use martyrdom_android_analyzer::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, json};
use std::{
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

struct Abx(Vec<u8>);
impl Abx {
    fn new() -> Self {
        Self(b"ABX\0\x10".to_vec())
    }
    fn utf(&mut self, s: &str) {
        let mut raw = vec![];
        for u in s.encode_utf16() {
            match u {
                0 => raw.extend_from_slice(&[0xc0, 0x80]),
                1..=0x7f => raw.push(u as u8),
                0x80..=0x7ff => {
                    raw.extend_from_slice(&[0xc0 | ((u >> 6) as u8), 0x80 | ((u & 63) as u8)])
                }
                _ => raw.extend_from_slice(&[
                    0xe0 | ((u >> 12) as u8),
                    0x80 | (((u >> 6) & 63) as u8),
                    0x80 | ((u & 63) as u8),
                ]),
            }
        }
        self.0.extend_from_slice(&(raw.len() as u16).to_be_bytes());
        self.0.extend_from_slice(&raw);
    }
    fn intern(&mut self, s: &str) {
        self.0.extend_from_slice(&[255, 255]);
        self.utf(s);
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
        self.utf(v);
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
fn input(path: &Path, file: &str) -> InputMessage {
    InputMessage {
        input_id: "structure".into(),
        object_id: None,
        staged_path: path.into(),
        companions: vec![],
        metadata: Map::from_iter([
            ("basename".into(), json!(file)),
            ("source_path".into(), json!(format!("data/system/{file}"))),
        ]),
    }
}
fn parse(
    bytes: &[u8],
    file: &str,
) -> (
    Result<martyrdom_android_analyzer::ParseStats, martyrdom_android_analyzer::PluginError>,
    CollectingSink,
) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join(file);
    std::fs::write(&p, bytes).unwrap();
    let mut sink = CollectingSink::default();
    let result = parse_input(
        &input(&p, file),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    );
    (result, sink)
}
fn reject(bytes: &[u8], file: &str) {
    let (result, sink) = parse(bytes, file);
    let error = result.unwrap_err();
    assert_eq!(error.code(), "MALFORMED_ABX");
    assert!(!error.recoverable());
    assert!(sink.artifacts.is_empty());
    assert!(!error.to_string().contains("PRIVATE"));
}

#[cfg(target_os = "linux")]
#[test]
fn raw_tag_path_aliases_never_select_policy_or_package_records() {
    for alias in ["zen/allow", "ranking/package", "ranking/package/channel"] {
        let mut b = Abx::new();
        b.start("notification-policy");
        b.start(alias);
        b.boolean("calls", true);
        b.string("name", "com.example.alias");
        b.string("id", "PRIVATE_CONTACT_ID");
        b.end(alias);
        b.end("notification-policy");
        reject(&b.finish(), "notification_policy.xml");
    }
    let mut b = Abx::new();
    b.start("notification-policy");
    b.start("ranking");
    b.start("package/channel");
    b.string("id", "PRIVATE_CONTACT_ID");
    b.end("package/channel");
    b.end("ranking");
    b.end("notification-policy");
    reject(&b.finish(), "notification_policy.xml");
    let mut b = Abx::new();
    b.start("packages");
    b.start("package");
    b.string("name", "com.example.alias");
    b.start("PRIVATE/child");
    b.end("PRIVATE/child");
    b.end("package");
    b.end("packages");
    reject(&b.finish(), "packages.xml");
}
#[test]
fn empty_nul_separator_and_bad_start_names_reject_before_emission() {
    for name in [
        "",
        "PRIVATE\0name",
        "PRIVATE/name",
        "PRIVATE\\name",
        "1PRIVATE",
    ] {
        let mut b = Abx::new();
        b.start("packages");
        b.start("package");
        b.string("name", "com.example.keep");
        b.start(name);
        b.end(name);
        b.end("package");
        b.end("packages");
        reject(&b.finish(), "packages.xml");
        let mut b = Abx::new();
        b.start("packages");
        b.start("package");
        b.string("name", "com.example.keep");
        b.string(name, "PRIVATE_VALUE");
        b.end("package");
        b.end("packages");
        reject(&b.finish(), "packages.xml");
    }
}
#[test]
fn legal_unicode_namespace_dot_hyphen_names_and_string_text_remain_supported() {
    for name in [
        "ns:aux.v1",
        "a-b",
        "_meta",
        "a\u{301}",
        "Κατάσταση",
        "示例",
        "😀",
    ] {
        let mut b = Abx::new();
        b.start("packages");
        b.start("package");
        b.string("name", "com.example.keep");
        b.start(name);
        b.string("ns:attr.v1", "ignored");
        b.0.push(0x24);
        b.utf(" \t\r\nText 😀");
        b.end(name);
        b.end("package");
        b.end("packages");
        let (s, sink) = parse(&b.finish(), "packages.xml");
        assert_eq!(s.unwrap().artifacts, 1);
        assert_eq!(
            sink.artifacts[0].attributes["package_name"],
            "com.example.keep"
        );
    }
    let mut b = Abx::new();
    b.start("packages");
    b.start("package");
    b.string("name", "com.example.keep");
    b.0.push(0x34);
    b.intern("valid interned TEXT");
    b.end("package");
    b.end("packages");
    assert_eq!(parse(&b.finish(), "packages.xml").0.unwrap().artifacts, 1);
}
#[test]
fn text_rejects_null_numeric_boolean_opaque_and_invalid_utf_xml_chars() {
    for (kind, payload) in [
        (0x14, vec![]),
        (0x64, vec![0; 4]),
        (0x84, vec![0; 8]),
        (0xc4, vec![]),
        (0xa4, vec![0; 4]),
        (0xb4, vec![0; 8]),
        (0x44, vec![0, 1, 0]),
    ] {
        let mut b = Abx::new();
        b.start("packages");
        b.start("package");
        b.string("name", "com.example.keep");
        b.0.push(kind);
        b.0.extend(payload);
        b.end("package");
        b.end("packages");
        reject(&b.finish(), "packages.xml");
    }
    for raw in [
        vec![0xc1, 0x81],
        vec![0xed, 0xa0, 0x80],
        vec![0xc0, 0x80],
        vec![1],
    ] {
        let mut b = Abx::new();
        b.start("packages");
        b.start("package");
        b.string("name", "com.example.keep");
        b.0.push(0x24);
        b.0.extend_from_slice(&(raw.len() as u16).to_be_bytes());
        b.0.extend(raw);
        b.end("package");
        b.end("packages");
        reject(&b.finish(), "packages.xml");
    }
}
