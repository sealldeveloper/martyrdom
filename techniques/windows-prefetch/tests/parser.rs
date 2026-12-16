use std::sync::{Arc, atomic::AtomicBool};

use martyrdom_windows_prefetch::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn parse(name: &str) -> Result<CollectingSink, PluginError> {
    let input = InputMessage {
        input_id: name.into(),
        object_id: Some(Value::String(format!("fixture:{name}"))),
        staged_path: fixture(name),
        companions: Vec::new(),
        metadata: Map::from_iter([(
            "source_path".into(),
            Value::String(format!("/Windows/Prefetch/{name}")),
        )]),
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )?;
    Ok(sink)
}

#[test]
fn parses_supported_synthetic_versions() {
    for version in [17, 23, 26, 30, 31] {
        let name = format!("synthetic-v{version}.pf");
        let sink = parse(&name).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(sink.warnings.is_empty(), "{name}: {:?}", sink.warnings);
        assert_eq!(sink.artifacts.len(), 1);
        let artifact = &sink.artifacts[0];
        assert_eq!(artifact.artifact_type, "os.prefetch_execution");
        assert_eq!(artifact.attributes["semantic_type"], "os.program_execution");
        assert_eq!(artifact.attributes["evidence_kind"], "prefetch");
        assert_eq!(artifact.attributes["platform"], "windows");
        assert_eq!(artifact.attributes["run_count"], 7);
        assert!(
            artifact.attributes["program"]
                .as_str()
                .unwrap()
                .ends_with("DEMO.EXE")
        );
        assert_eq!(artifact.attributes["formatVersion"], version);
        assert_eq!(artifact.attributes["executableName"], "DEMO.EXE");
        assert_eq!(artifact.attributes["runCount"], 7);
        assert_eq!(artifact.attributes["prefetchHash"], "1234ABCD");
        assert_eq!(
            artifact.attributes["volumes"][0]["serialNumber"],
            "A1B2C3D4"
        );
        assert_eq!(
            artifact.attributes["volumes"][0]["directoryStrings"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            artifact.attributes["referencedFiles"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(
            artifact.attributes["executablePath"]
                .as_str()
                .unwrap()
                .ends_with("DEMO.EXE")
        );
        assert_eq!(
            artifact.provenance.source,
            format!("/Windows/Prefetch/{name}")
        );
    }
}

#[test]
fn parses_modern_304_byte_metrics_layout() {
    let sink = parse("synthetic-v30-metrics304.pf").expect("304-byte metrics layout must parse");
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["formatVersion"], 30);
    assert_eq!(artifact.attributes["runCount"], 7);
    assert_eq!(
        artifact.attributes["fieldProvenance"]["runCount"]["byteOffset"],
        208
    );
}

#[test]
fn parses_real_mam_xpress_huffman_fixture() {
    let sink = parse("am-delta-v30-mam.pf").expect("MAM fixture must parse");
    assert_eq!(sink.artifacts.len(), 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["formatVersion"], 30);
    assert_eq!(artifact.attributes["executableName"], "AM_DELTA.EXE");
    assert_eq!(artifact.attributes["runCount"], 1);
    assert_eq!(artifact.attributes["compression"]["kind"], "MAM");
    assert_eq!(
        artifact.attributes["compression"]["algorithm"],
        "Xpress-Huffman"
    );
    assert_eq!(
        artifact.attributes["compression"]["declaredDecompressedSize"],
        6948
    );
    assert_eq!(artifact.provenance.byte_length, 1866);
    assert!(
        artifact.attributes["referencedFiles"]
            .as_array()
            .unwrap()
            .len()
            > 10
    );
}

#[test]
fn validates_optional_mam_crc32() {
    let original = std::fs::read(fixture("am-delta-v30-mam.pf")).unwrap();
    let mut wrapped = original[..8].to_vec();
    wrapped[3] = 0x14;
    wrapped.extend_from_slice(&[0, 0, 0, 0]);
    wrapped.extend_from_slice(&original[8..]);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&wrapped[..8]);
    hasher.update(&[0, 0, 0, 0]);
    hasher.update(&wrapped[12..]);
    let checksum = hasher.finalize();
    wrapped[8..12].copy_from_slice(&checksum.to_le_bytes());

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("crc.pf");
    std::fs::write(&path, &wrapped).unwrap();
    let input = InputMessage {
        input_id: "crc".into(),
        object_id: None,
        staged_path: path.clone(),
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("valid MAM CRC must parse");
    assert_eq!(
        sink.artifacts[0].attributes["compression"]["crc32"],
        format!("{checksum:08X}")
    );

    wrapped[8] ^= 1;
    std::fs::write(&path, &wrapped).unwrap();
    let mut bad_sink = CollectingSink::default();
    let error = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut bad_sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::Malformed(_)));
    assert_eq!(bad_sink.warnings[0].code, "MAM_CRC_MISMATCH");
}

#[test]
fn every_truncation_fails_without_panicking() {
    let bytes = std::fs::read(fixture("synthetic-v30.pf")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    for length in 0..bytes.len() {
        let path = dir.path().join("truncated.pf");
        std::fs::write(&path, &bytes[..length]).unwrap();
        let input = InputMessage {
            input_id: "truncated".into(),
            object_id: None,
            staged_path: path,
            companions: Vec::new(),
            metadata: Map::new(),
        };
        let mut sink = CollectingSink::default();
        let result = parse_input(
            &input,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        );
        assert!(
            result.is_err(),
            "truncation at {length} unexpectedly parsed"
        );
    }
}

#[test]
fn rejects_unsupported_mam_algorithm_with_warning() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("unsupported.pf");
    std::fs::write(&path, b"MAM\x03\x54\0\0\0not-xpress-huffman").unwrap();
    let input = InputMessage {
        input_id: "unsupported".into(),
        object_id: None,
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let result = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    );
    assert!(matches!(result, Err(PluginError::UnsupportedFormat(_))));
    assert_eq!(sink.warnings[0].code, "UNSUPPORTED_MAM_COMPRESSION");
}

#[test]
fn honors_cancellation_before_reading() {
    let cancelled = Arc::new(AtomicBool::new(true));
    let input = InputMessage {
        input_id: "cancelled".into(),
        object_id: None,
        staged_path: fixture("synthetic-v17.pf"),
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let result = parse_input(&input, ParseConfig::default(), cancelled, &mut sink);
    assert!(matches!(result, Err(PluginError::Cancelled)));
}
