use postmortem_macos_activity::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::json;
fn put(b: &mut [u8], i: usize, x: usize) {
    b[i..i + 4].copy_from_slice(&(x as u32).to_be_bytes())
}
fn fixture(tags: &[u8]) -> Vec<u8> {
    fixture_with_quarantine(
        tags,
        b"0083;6553f100;Test Agent;12345678-abcd-1234-1234-123456789abc;OMIT",
    )
}
fn fixture_with_quarantine(tags: &[u8], quarantine: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 512];
    put(&mut b, 0, 0x51607);
    put(&mut b, 4, 0x20000);
    b[25] = 2;
    put(&mut b, 26, 9);
    put(&mut b, 30, 50);
    put(&mut b, 34, 414);
    put(&mut b, 38, 2);
    put(&mut b, 42, 464);
    put(&mut b, 46, 48);
    b[50..58].copy_from_slice(b"TEXTttxt");
    b[58] = 0x40;
    b[59] = 6;
    b[84..88].copy_from_slice(b"ATTR");
    put(&mut b, 92, 464);
    put(&mut b, 96, 256);
    b[119] = 3;
    let mut p = 120;
    let mut data = 256;
    for (name, val) in [
        ("com.apple.metadata:_kMDItemUserTags", tags),
        ("com.apple.quarantine", quarantine),
        ("com.apple.provenance", b"OMIT"),
    ] {
        put(&mut b, p, data);
        put(&mut b, p + 4, val.len());
        b[p + 10] = (name.len() + 1) as u8;
        b[p + 11..p + 11 + name.len()].copy_from_slice(name.as_bytes());
        p = (p + 12 + name.len()).next_multiple_of(4);
        b[data..data + val.len()].copy_from_slice(val);
        data += val.len();
    }
    put(&mut b, 100, data - 256);
    for (i, x) in [16, 20, 4, 28].into_iter().enumerate() {
        put(&mut b, 464 + i * 4, x)
    }
    b[480..484].copy_from_slice(b"OMIT");
    b
}
fn run(b: &[u8], config: ParseConfig) -> Result<CollectingSink, PluginError> {
    let f = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(f.path(), b).unwrap();
    let input:InputMessage=serde_json::from_value(json!({"input_id":"a","object_id":123,"staged_path":f.path(),"metadata":{"source_path":"/sample/._Example"}})).unwrap();
    let mut sink = CollectingSink::default();
    parse_input(&input, config, Default::default(), &mut sink)?;
    Ok(sink)
}
#[test]
fn metadata_and_absolute_provenance() {
    let mut plist = vec![];
    plist::to_writer_binary(&mut plist, &vec!["Green\n2", "Work"]).unwrap();
    let s = run(&fixture(&plist), Default::default()).unwrap();
    assert!(s.warnings.is_empty());
    let a = s.artifacts;
    assert_eq!(a.len(), 4);
    assert_eq!(a[0].artifact_type, "os.appledouble");
    let h = &a[0].attributes;
    assert_eq!(h["finder_info"]["creator"], "ttxt");
    assert_eq!(h["finder_info"]["label_color"], 3);
    assert_eq!(h["resource_fork"]["map_offset"], 484);
    assert_eq!(h["target_name"], "Example");
    assert_eq!(a[1].artifact_type, "os.extended_attribute");
    assert_eq!(a[1].provenance.source_object_id, Some(json!(123)));
    assert_eq!(a[1].provenance.byte_offset, Some(256));
    assert_eq!(a[1].provenance.byte_length, Some(plist.len() as u64));
    assert_eq!(
        a[1].attributes["tags"][0],
        json!({"name":"Green","color":2})
    );
    assert_eq!(a[2].timestamp.as_deref(), Some("2023-11-14T22:13:20Z"));
    assert_eq!(a[2].attributes["quarantine"]["agent"], "Test Agent");
    assert_eq!(a[2].attributes["quarantine"]["flags"], 131);
    assert_eq!(a[3].attributes["value_length"], 4);
    assert!(!serde_json::to_string(&a).unwrap().contains("OMIT"));
}
#[test]
fn quarantine_marker_is_specific_and_still_requires_hex_flags() {
    let mut plist = vec![];
    plist::to_writer_binary(&mut plist, &vec!["Work"]).unwrap();
    for prefix in ["q/0083", "x/0083", "q/00zz"] {
        let value = format!("{prefix};6553f100;Test Agent;");
        let b = fixture_with_quarantine(&plist, value.as_bytes());
        let s = run(&b, Default::default()).unwrap();
        let a = &s.artifacts[2];
        if prefix == "q/0083" {
            assert!(s.warnings.is_empty());
            assert_eq!(a.attributes["quarantine"]["flags"], 131);
            assert_eq!(a.timestamp.as_deref(), Some("2023-11-14T22:13:20Z"));
        } else {
            assert_eq!(s.warnings.len(), 1);
            assert_eq!(s.warnings[0].code, "INVALID_XATTR_VALUE");
            assert!(!a.attributes.contains_key("quarantine"));
        }
    }
}
#[test]
fn invalid_values_are_opaque() {
    let s = run(&fixture(b"bplist00OMIT"), Default::default()).unwrap();
    assert_eq!(s.warnings.len(), 1);
    assert!(
        !serde_json::to_string(&s.artifacts)
            .unwrap()
            .contains("OMIT")
    );
}
#[test]
fn invalid_layouts_rejected() {
    for (pos, value) in [
        (0, 1),
        (4, 0),
        (42, 112),
        (34, 31),
        (92, 500),
        (96, 119),
        (120, 257),
        (124, u32::MAX as usize),
        (130, 0),
    ] {
        let mut b = fixture(b"x");
        put(&mut b, pos, value);
        assert!(
            matches!(run(&b, Default::default()), Err(PluginError::Malformed(_))),
            "position {pos}"
        );
    }
}
#[test]
fn limits() {
    let b = fixture(b"x");
    assert!(matches!(
        run(
            &b,
            ParseConfig {
                max_records: 4,
                ..Default::default()
            }
        ),
        Err(PluginError::RecordLimit(4))
    ));
    assert!(matches!(
        run(
            &b,
            ParseConfig {
                max_artifacts: 2,
                ..Default::default()
            }
        ),
        Err(PluginError::ArtifactLimit(2))
    ));
    assert!(matches!(
        run(
            &b,
            ParseConfig {
                max_text_bytes: 32,
                ..Default::default()
            }
        ),
        Err(PluginError::TextLimit(32))
    ));
}
