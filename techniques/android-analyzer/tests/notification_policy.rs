#![cfg(target_os = "linux")]
use martyrdom_android_analyzer::{
    Artifact, ArtifactSink, CollectingSink, InputMessage, ParseConfig, PluginError, Warning,
    parse_input,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

struct Abx {
    bytes: Vec<u8>,
    stack: Vec<(String, usize)>,
    spans: Vec<(String, u64, u64)>,
}
impl Abx {
    fn new() -> Self {
        Self {
            bytes: b"ABX\0\x10".to_vec(),
            stack: vec![],
            spans: vec![],
        }
    }
    fn utf(&mut self, s: &str) {
        self.bytes
            .extend_from_slice(&(s.len() as u16).to_be_bytes());
        self.bytes.extend_from_slice(s.as_bytes());
    }
    fn intern(&mut self, s: &str) {
        self.bytes.extend_from_slice(&[255, 255]);
        self.utf(s);
    }
    fn start(&mut self, s: &str) {
        let offset = self.bytes.len();
        self.bytes.push(0x32);
        self.intern(s);
        self.stack.push((s.into(), offset));
    }
    fn end(&mut self) {
        let (name, offset) = self.stack.pop().unwrap();
        self.bytes.push(0x33);
        self.intern(&name);
        self.spans
            .push((name, offset as u64, (self.bytes.len() - offset) as u64));
    }
    fn string(&mut self, k: &str, v: &str) {
        self.bytes.push(0x2f);
        self.intern(k);
        self.utf(v);
    }
    fn int(&mut self, k: &str, v: i32) {
        self.bytes.push(0x6f);
        self.intern(k);
        self.bytes.extend_from_slice(&v.to_be_bytes());
    }
    fn hex(&mut self, k: &str, v: i32) {
        self.bytes.push(0x7f);
        self.intern(k);
        self.bytes.extend_from_slice(&v.to_be_bytes());
    }
    fn long(&mut self, k: &str, v: i64) {
        self.bytes.push(0x8f);
        self.intern(k);
        self.bytes.extend_from_slice(&v.to_be_bytes());
    }
    fn boolean(&mut self, k: &str, v: bool) {
        self.bytes.push(if v { 0xcf } else { 0xdf });
        self.intern(k);
    }
    fn opaque(&mut self, k: &str, v: &[u8]) {
        self.bytes.push(0x5f);
        self.intern(k);
        self.bytes
            .extend_from_slice(&(v.len() as u16).to_be_bytes());
        self.bytes.extend_from_slice(v);
    }
    fn finish(mut self) -> Self {
        assert!(self.stack.is_empty());
        self.bytes.push(0x11);
        self
    }
}
fn document() -> Abx {
    let mut b = Abx::new();
    b.start("notification-policy");
    b.int("version", 1);
    b.start("zen");
    b.int("user", 0);
    b.start("allow");
    b.boolean("calls", true);
    b.boolean("messages", false);
    b.int("callsFrom", 1);
    b.end();
    b.start("disallow");
    b.hex("visualEffects", 42);
    b.end();
    b.start("automatic");
    b.boolean("enabled", true);
    b.long("creationTime", i64::MAX);
    b.int("shoePeek", -1);
    b.string("pkg", "com.example.notify");
    b.string("component", "com.example.notify/.Provider");
    b.string("ruleId", "PRIVATE_RULE_IDENTIFIER");
    for name in ["name", "conditionId", "summary", "line1", "line2"] {
        b.string(name, "PRIVATE_RULE_TEXT");
    }
    b.end();
    b.start("state");
    b.boolean("areChannelsBypassingDnd", false);
    b.end();
    b.end();
    b.start("ranking");
    b.start("package");
    b.string("name", "com.example.notify");
    b.int("uid", 10123);
    b.boolean("show_badge", false);
    b.string("unknownAuthSecret", "PRIVATE_AUTH_VALUE");
    b.start("channel");
    b.string("id", "PRIVATE_CONTACT_CHANNEL_ID");
    b.string("group", "PRIVATE_GROUP_ID");
    b.string("name", "PRIVATE_CONTACT_NAME");
    b.string("desc", "PRIVATE_NOTIFICATION_TEXT");
    b.string("sound", "PRIVATE_SOUND_URI");
    b.opaque("opaqueSecret", b"PRIVATE_BINARY_VALUE");
    b.int("importance", 3);
    b.boolean("vibration_enabled", true);
    b.end();
    b.start("channelGroup");
    b.string("id", "PRIVATE_GROUP_ID");
    b.string("name", "PRIVATE_GROUP_TITLE");
    b.boolean("blocked", true);
    b.hex("locked", 2);
    b.end();
    b.end();
    b.end();
    b.start("allow-secure-notifications-on-lockscreen");
    b.boolean("value", true);
    b.end();
    b.end();
    b.finish()
}
fn input(path: &Path, id: &str) -> InputMessage {
    InputMessage {
        input_id: id.into(),
        object_id: Some(json!(42)),
        staged_path: path.into(),
        companions: vec![],
        metadata: Map::from_iter([
            (
                "source_path".into(),
                json!("data/system/notification_policy.xml"),
            ),
            ("basename".into(), json!("notification_policy.xml")),
        ]),
    }
}
fn parse(
    bytes: &[u8],
    config: ParseConfig,
    id: &str,
) -> (
    Result<martyrdom_android_analyzer::ParseStats, PluginError>,
    CollectingSink,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("notification_policy.xml");
    std::fs::write(&path, bytes).unwrap();
    let mut sink = CollectingSink::default();
    let result = parse_input(
        &input(&path, id),
        config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    );
    (result, sink)
}
fn normal(bytes: &[u8]) -> CollectingSink {
    let (s, out) = parse(bytes, ParseConfig::default(), "policy-input");
    s.unwrap();
    out
}
#[test]
fn typed_settings_useful_identifiers_exact_spans_hashes_and_no_private_text() {
    let d = document();
    let out = normal(&d.bytes);
    assert_eq!(out.artifacts.len(), 8);
    let by_kind: BTreeMap<_, _> = out
        .artifacts
        .iter()
        .map(|a| (a.attributes["record_kind"].as_str().unwrap(), a))
        .collect();
    let allow = &by_kind["global_allow"].attributes;
    assert_eq!(
        allow["settings_raw"]["calls"],
        json!({"wire_type":"boolean","value":true})
    );
    assert!(
        !allow["settings_raw"]
            .as_object()
            .unwrap()
            .contains_key("alarms")
    );
    let rule = &by_kind["automatic_rule"].attributes;
    assert_eq!(
        rule["settings_raw"]["creationTime"],
        json!({"wire_type":"int64","value":i64::MAX.to_string()})
    );
    assert_eq!(rule["settings_raw"]["shoePeek"]["value"], "-1");
    assert_eq!(rule["package_name"], "com.example.notify");
    assert_eq!(rule["component_class"], "com.example.notify/.Provider");
    assert_eq!(
        by_kind["global_disallow"].attributes["settings_raw"]["visualEffects"],
        json!({"wire_type":"int32_hex","value":"42"})
    );
    let channel = &by_kind["channel"].attributes;
    let group = &by_kind["channel_group"].attributes;
    let package = &by_kind["package"].attributes;
    assert_eq!(
        channel["group_id_hash_only_sha256"],
        group["group_id_hash_only_sha256"]
    );
    assert_eq!(
        channel["package_record_key_sha256"],
        package["record_key_sha256"]
    );
    assert_eq!(channel["package_name"], "com.example.notify");
    assert_eq!(channel["package_uid_raw"]["value"], "10123");
    let expected: Vec<_> = d
        .spans
        .iter()
        .filter(|(tag, _, _)| {
            [
                "allow",
                "disallow",
                "automatic",
                "state",
                "package",
                "channel",
                "channelGroup",
                "allow-secure-notifications-on-lockscreen",
            ]
            .contains(&tag.as_str())
        })
        .map(|(_, o, l)| (*o, *l))
        .collect();
    for artifact in &out.artifacts {
        assert_eq!(artifact.artifact_type, "mobile.notification_policy");
        assert_eq!(artifact.sensitivity, "sensitive");
        assert!(artifact.timestamp.is_none());
        assert_eq!(
            artifact.attributes["runtime_effectiveness"],
            "not_established"
        );
        assert_eq!(artifact.attributes["installation_state"], "not_established");
        let p = &artifact.provenance;
        assert_eq!(
            p.source_sha256,
            Some(format!("{:x}", Sha256::digest(&d.bytes)))
        );
        assert_eq!(p.format.as_deref(), Some("android_abx_v0"));
        assert!(expected.contains(&(p.byte_offset.unwrap(), p.byte_length.unwrap())));
    }
    let output = serde_json::to_string(&out.artifacts).unwrap();
    assert!(!output.contains("PRIVATE_"));
    assert!(!output.contains("unknownAuthSecret"));
    assert!(!output.contains("creationTime_utc"));
}
#[test]
fn unsupported_sections_are_not_claimed_as_an_empty_effective_policy() {
    let mut b = Abx::new();
    b.start("notification-policy");
    b.start("enabled_listeners");
    b.string("defaults", "PRIVATE_COMPONENT_LIST");
    b.end();
    b.end();
    let out = normal(&b.finish().bytes);
    assert!(out.artifacts.is_empty());
    assert_eq!(out.warnings.len(), 1);
    assert_eq!(out.warnings[0].code, "PARTIAL_SCHEMA");
    assert!(!out.warnings[0].message.contains("PRIVATE"));
}
#[test]
fn hashes_are_input_scoped_not_cross_source_identities() {
    let d = document();
    let a = normal(&d.bytes);
    let (s, b) = parse(&d.bytes, ParseConfig::default(), "different-source-input");
    s.unwrap();
    for (a, b) in a.artifacts.iter().zip(b.artifacts) {
        assert_ne!(
            a.attributes["record_key_sha256"],
            b.attributes["record_key_sha256"]
        );
        if a.attributes["record_kind"] == "channel" {
            assert_ne!(
                a.attributes["channel_id_hash_only_sha256"],
                b.attributes["channel_id_hash_only_sha256"]
            );
        }
    }
}
#[test]
fn invalid_identifier_text_omitted_but_config_not_discarded_or_mislabelled() {
    let mut b = Abx::new();
    b.start("notification-policy");
    b.start("ranking");
    b.start("package");
    b.string("name", "PRIVATE person@example.test");
    b.int("uid", 12);
    b.end();
    b.end();
    b.end();
    let out = normal(&b.finish().bytes);
    assert_eq!(out.artifacts.len(), 1);
    let a = &out.artifacts[0].attributes;
    assert!(a["package_name"].is_null());
    assert_eq!(
        a["identifier_handling"]["package_name"],
        "invalid_identifier_omitted"
    );
    assert_eq!(a["settings_raw"]["uid"]["value"], "12");
    assert!(
        !serde_json::to_string(&out.artifacts)
            .unwrap()
            .contains("PRIVATE")
    );
}
#[test]
fn malformed_lifecycle_duplicates_late_attributes_types_and_text_xml_fail_closed() {
    let good = document().bytes;
    let mut cases = vec![
        good[..good.len() - 1].to_vec(),
        b"ABX\x01".to_vec(),
        b"ABX\0\x10\x32\0\x7f".to_vec(),
    ];
    let mut trailing = good.clone();
    trailing.push(0x11);
    cases.push(trailing);
    let mut b = Abx::new();
    b.start("notification-policy");
    b.start("zen");
    b.start("allow");
    b.boolean("calls", true);
    b.boolean("calls", false);
    cases.push(b.bytes);
    let mut b = Abx::new();
    b.start("notification-policy");
    b.start("zen");
    b.end();
    b.string("PRIVATE_ATTRIBUTE", "x");
    cases.push(b.bytes);
    let mut b = Abx::new();
    b.start("notification-policy");
    b.start("zen");
    b.start("allow");
    b.string("calls", "true");
    b.end();
    b.end();
    b.end();
    cases.push(b.finish().bytes);
    let mut b = Abx::new();
    b.start("notification-policy");
    b.start("PRIVATE_MISMATCH");
    b.bytes.push(0x33);
    b.intern("PRIVATE_BAD");
    cases.push(b.bytes);
    for bytes in cases {
        let (s, out) = parse(&bytes, ParseConfig::default(), "policy");
        let e = s.unwrap_err();
        assert_eq!(e.code(), "MALFORMED_ABX");
        assert!(!e.to_string().contains("PRIVATE"));
        assert!(out.artifacts.is_empty());
    }
    let (s, out) = parse(b"<notification-policy/>", ParseConfig::default(), "policy");
    assert_eq!(s.unwrap_err().code(), "UNSUPPORTED_INPUT");
    assert!(out.artifacts.is_empty());
}
#[test]
fn byte_depth_attribute_selected_string_and_artifact_bounds() {
    let mut depth = Abx::new();
    depth.start("notification-policy");
    for _ in 0..32 {
        depth.start("x");
    }
    let mut attrs = Abx::new();
    attrs.start("notification-policy");
    for n in 0..257 {
        attrs.int(&format!("x{n}"), n);
    }
    let mut text = Abx::new();
    text.start("notification-policy");
    text.start("ranking");
    text.start("package");
    text.string("name", &"x".repeat(8193));
    for b in [depth.bytes, attrs.bytes, text.bytes] {
        let (s, out) = parse(&b, ParseConfig::default(), "policy");
        assert_eq!(s.unwrap_err().code(), "MALFORMED_ABX");
        assert!(out.artifacts.is_empty());
    }
    let d = document();
    let (s, out) = parse(
        &d.bytes,
        ParseConfig {
            max_input_bytes: 4,
            ..ParseConfig::default()
        },
        "policy",
    );
    assert_eq!(s.unwrap_err().code(), "INPUT_TOO_LARGE");
    assert!(out.artifacts.is_empty());
    let (s, out) = parse(
        &d.bytes,
        ParseConfig {
            max_artifacts: 7,
            ..ParseConfig::default()
        },
        "policy",
    );
    assert_eq!(s.unwrap_err().code(), "ARTIFACT_LIMIT");
    assert!(out.artifacts.is_empty());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("notification_policy.xml");
    let f = std::fs::File::create(&path).unwrap();
    f.set_len(8 * 1024 * 1024 + 1).unwrap();
    let mut out = CollectingSink::default();
    let e = parse_input(
        &input(&path, "large"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut out,
    )
    .unwrap_err();
    assert_eq!(e.code(), "INPUT_TOO_LARGE");
}
struct CancelSink {
    flag: Arc<AtomicBool>,
    count: usize,
}
impl ArtifactSink for CancelSink {
    fn artifact(&mut self, _: Artifact) -> Result<(), PluginError> {
        self.count += 1;
        self.flag.store(true, Ordering::Relaxed);
        Ok(())
    }
    fn warning(&mut self, _: Warning) -> Result<(), PluginError> {
        Ok(())
    }
}
#[test]
fn cancellation_before_read_and_between_observations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("notification_policy.xml");
    std::fs::write(&path, document().bytes).unwrap();
    let flag = Arc::new(AtomicBool::new(true));
    let mut out = CollectingSink::default();
    assert_eq!(
        parse_input(
            &input(&path, "cancel"),
            ParseConfig::default(),
            flag,
            &mut out
        )
        .unwrap_err()
        .code(),
        "CANCELLED"
    );
    assert!(out.artifacts.is_empty());
    let flag = Arc::new(AtomicBool::new(false));
    let mut out = CancelSink {
        flag: flag.clone(),
        count: 0,
    };
    assert_eq!(
        parse_input(
            &input(&path, "cancel"),
            ParseConfig::default(),
            flag,
            &mut out
        )
        .unwrap_err()
        .code(),
        "CANCELLED"
    );
    assert_eq!(out.count, 1);
}
#[cfg(target_os = "linux")]
#[test]
fn no_atime_and_parent_symlinks_fail_closed() {
    use std::{
        os::unix::fs::symlink,
        time::{Duration, UNIX_EPOCH},
    };
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("real");
    std::fs::create_dir(&sub).unwrap();
    let path = sub.join("notification_policy.xml");
    std::fs::write(&path, document().bytes).unwrap();
    let f = std::fs::File::options().write(true).open(&path).unwrap();
    f.set_times(std::fs::FileTimes::new().set_accessed(UNIX_EPOCH + Duration::from_secs(12345)))
        .unwrap();
    let before = f.metadata().unwrap().accessed().unwrap();
    let mut out = CollectingSink::default();
    parse_input(
        &input(&path, "atime"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut out,
    )
    .unwrap();
    assert_eq!(f.metadata().unwrap().accessed().unwrap(), before);
    let parent = dir.path().join("link");
    symlink(&sub, &parent).unwrap();
    let mut out = CollectingSink::default();
    let e = parse_input(
        &input(&parent.join("notification_policy.xml"), "link"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut out,
    )
    .unwrap_err();
    assert_eq!(e.code(), "UNSUPPORTED_INPUT");
    assert!(out.artifacts.is_empty());
}
#[test]
fn manifest_addition_does_not_change_identity_or_existing_package_selectors() {
    let m: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(m["id"], "org.martyrdom.android.core");
    assert!(
        m["outputs"]
            .as_array()
            .unwrap()
            .contains(&json!("mobile.notification_policy"))
    );
    let selectors = m["selectors"].as_array().unwrap();
    assert_eq!(
        selectors
            .iter()
            .filter(|s| s["basename"] == "notification_policy.xml")
            .count(),
        2
    );
    assert!(
        selectors
            .iter()
            .filter(|s| s["basename"] == "notification_policy.xml")
            .all(|s| s["maximumBytes"] == 8388608)
    );
    assert!(
        selectors
            .iter()
            .filter(|s| s["basename"] == "packages.xml")
            .all(|s| s["maximumBytes"] == 134217728)
    );
}
