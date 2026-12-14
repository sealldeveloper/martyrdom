use martyrdom_windows_execution::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::json;

fn cache(paths: &[&str]) -> Vec<u8> {
    let mut raw = vec![0xfe, 0xff, 0xee, 0xff];
    raw.resize(20, 0);
    for path in paths {
        raw.extend((path.encode_utf16().count() as u32).to_le_bytes());
        raw.extend(path.encode_utf16().flat_map(u16::to_le_bytes));
        raw.extend([0, 0]);
    }
    raw
}

fn run(raw: &[u8], cfg: ParseConfig) -> Result<CollectingSink, PluginError> {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), raw).unwrap();
    let input: InputMessage = serde_json::from_value(json!({
        "input_id":"fixture", "object_id":42, "staged_path":file.path(),
        "metadata":{"source_path":r"C:\Windows\AppCompat\Programs\RecentFileCache.BCF"}
    }))
    .unwrap();
    let mut sink = CollectingSink::default();
    parse_input(&input, cfg, Default::default(), &mut sink)?;
    assert_eq!(std::fs::read(file.path()).unwrap(), raw);
    Ok(sink)
}

#[test]
fn cache_preserves_unicode_and_record_ranges_without_time_or_execution() {
    let path = r"C:\🦀.exe";
    let raw = cache(&["a", path]);
    let sink = run(&raw, Default::default()).unwrap();
    assert_eq!(sink.artifacts.len(), 2);
    let row = &sink.artifacts[1];
    assert_eq!(row.artifact_type, "os.program_presence");
    assert_eq!(row.timestamp, None);
    assert_eq!(row.attributes["execution_claim"], false);
    assert_eq!(row.attributes["confidence"], "context_only");
    assert_eq!(row.attributes["path"], path);
    assert_eq!(
        row.attributes["field_provenance"]["path"]["byte_offset"],
        32
    );
    assert_eq!(row.provenance.source_object_id, Some(json!(42)));
    assert_eq!(row.provenance.byte_offset, Some(28));
    assert_eq!(row.provenance.byte_length, Some(raw.len() as u64 - 28));
}

#[test]
fn rejects_bad_header_and_stops_at_first_invalid_record() {
    assert!(matches!(
        run(&[0; 20], Default::default()),
        Err(PluginError::Malformed(_))
    ));
    for tail in [
        vec![0xff; 8],
        vec![1],
        vec![1, 0, 0, 0, 0, 216, 0, 0],
        vec![1, 0, 0, 0, 65, 0, 1, 0],
    ] {
        let mut raw = cache(&["ok"]);
        raw.extend(tail);
        let sink = run(&raw, Default::default()).unwrap();
        assert_eq!((sink.artifacts.len(), sink.warnings.len()), (1, 1));
    }
}

#[test]
fn bounds_records_artifacts_and_text() {
    let raw = cache(&["one", "two"]);
    let cfg = ParseConfig::default();
    assert!(matches!(
        run(
            &raw,
            ParseConfig {
                max_records: 1,
                ..cfg
            }
        ),
        Err(PluginError::RecordLimit(1))
    ));
    assert!(matches!(
        run(
            &raw,
            ParseConfig {
                max_artifacts: 1,
                ..cfg
            }
        ),
        Err(PluginError::ArtifactLimit(1))
    ));
    assert!(
        run(
            &raw,
            ParseConfig {
                max_text_bytes: 4,
                ..cfg
            }
        )
        .unwrap()
        .artifacts
        .is_empty()
    );
}
