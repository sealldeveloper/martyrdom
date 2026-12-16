use std::sync::{Arc, atomic::AtomicBool};

use martyrdom_windows_thumbcache::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn parse(
    name: &str,
) -> Result<(martyrdom_windows_thumbcache::ParseStats, CollectingSink), PluginError> {
    let input = InputMessage {
        input_id: name.into(),
        object_id: Some(Value::String(format!("fixture:{name}"))),
        staged_path: fixture(name),
        companions: Vec::new(),
        metadata: Map::from_iter([(
            "source_path".into(),
            Value::String(format!(
                "/Users/Examiner/AppData/Local/Microsoft/Windows/Explorer/{name}"
            )),
        )]),
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )?;
    Ok((stats, sink))
}

#[test]
fn parses_every_supported_database_layout() {
    for version in [20, 21, 26, 28, 30, 31, 32] {
        let name = format!("synthetic-v{version}.db");
        let (stats, sink) = parse(&name).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(stats.artifacts > 0, "{name}");
        assert_eq!(
            sink.artifacts[0].attributes["cache_format_version"],
            version
        );
        assert_eq!(
            sink.artifacts[0].artifact_type,
            "media.thumbnail_cache_entry"
        );
    }
}

#[test]
fn parses_windows_7_entries_with_exact_offsets_and_safe_raster_metadata() {
    let (stats, sink) = parse("synthetic-v21.db").unwrap();
    assert!(sink.warnings.is_empty(), "{:?}", sink.warnings);
    assert_eq!(stats.artifacts, 3);
    assert_eq!(stats.valid_rasters, 2);
    assert_eq!(stats.empty_entries, 1);
    assert_eq!(stats.media_types["image/bmp"], 1);
    assert_eq!(stats.media_types["image/png"], 1);
    assert_eq!(stats.media_types["empty"], 1);

    let bmp = &sink.artifacts[0];
    assert_eq!(bmp.artifact_type, "media.thumbnail_cache_entry");
    assert_eq!(bmp.category, "media");
    assert_eq!(bmp.timestamp, None);
    assert_eq!(bmp.attributes["semantic_type"], "os.thumbnail_cache");
    assert_eq!(bmp.attributes["evidence_kind"], "windows_thumbcache");
    assert_eq!(bmp.attributes["cache_format_version"], 21);
    assert_eq!(bmp.attributes["cache_type"], "thumbcache_256");
    assert_eq!(bmp.attributes["entry_id"], "0123456789ABCDEF");
    assert_eq!(bmp.attributes["identifier"], "0123456789abcdef");
    assert_eq!(bmp.attributes["detected_mime"], "image/bmp");
    assert_eq!(bmp.attributes["raster_valid"], true);
    assert_eq!(bmp.attributes["width"], 2);
    assert_eq!(bmp.attributes["height"], 2);
    assert_eq!(bmp.attributes["profile_name"], "Examiner");
    assert_eq!(bmp.attributes["profile_path"], "/Users/Examiner");
    assert_eq!(bmp.attributes["materialization"], "metadata_only");
    assert_eq!(bmp.attributes["derived_file_emitted"], false);
    assert_eq!(bmp.provenance.byte_offset, 24);
    assert_eq!(bmp.provenance.identifier_byte_offset, 72);
    assert_eq!(bmp.provenance.identifier_byte_length, 32);
    assert_eq!(bmp.provenance.data_byte_offset, 106);
    assert_eq!(bmp.provenance.data_byte_length, 70);

    let png = &sink.artifacts[1];
    assert_eq!(png.attributes["detected_mime"], "image/png");
    assert_eq!(png.attributes["width"], 3);
    assert_eq!(png.attributes["height"], 2);
    assert!(png.attributes["data_sha256"].as_str().unwrap().len() == 64);

    let empty = &sink.artifacts[2];
    assert_eq!(empty.attributes["has_thumbnail"], false);
    assert!(empty.attributes.get("data_sha256").is_none());
    assert!(empty.attributes.get("detected_mime").is_none());

    let serialized = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!serialized.contains("iVBORw0KGgo"));
    assert!(!serialized.contains("Qk0"));
}

#[test]
fn parses_modern_dimensions_and_does_not_promote_opaque_payloads() {
    let (stats, sink) = parse("synthetic-v32.db").unwrap();
    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.valid_rasters, 1);
    let jpeg = &sink.artifacts[0];
    assert_eq!(jpeg.attributes["cache_format"], "Windows 10/11");
    assert_eq!(jpeg.attributes["stored_width"], 7);
    assert_eq!(jpeg.attributes["stored_height"], 5);
    assert_eq!(jpeg.attributes["detected_mime"], "image/jpeg");
    assert_eq!(jpeg.attributes["width"], 7);
    assert_eq!(jpeg.attributes["height"], 5);
    assert_eq!(jpeg.attributes["raster_valid"], true);

    let opaque = &sink.artifacts[1];
    assert!(opaque.attributes.get("detected_mime").is_none());
    assert_eq!(opaque.attributes["raster_valid"], false);
    assert_eq!(
        opaque.attributes["raster_validation"],
        "unrecognized raster signature"
    );
    assert!(opaque.attributes["data_sha256"].as_str().unwrap().len() == 64);
}

#[test]
fn every_truncation_fails_without_panicking() {
    let original = std::fs::read(fixture("synthetic-v21.db")).unwrap();
    let directory = tempfile::tempdir().unwrap();
    for length in 0..original.len() {
        let path = directory.path().join("truncated.db");
        std::fs::write(&path, &original[..length]).unwrap();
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
fn respects_thumbnail_validation_bound_but_still_streams_hash() {
    let input = InputMessage {
        input_id: "bounded".into(),
        object_id: None,
        staged_path: fixture("synthetic-v21.db"),
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let config = ParseConfig {
        max_thumbnail_bytes: 64,
        ..ParseConfig::default()
    };
    let stats = parse_input(&input, config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
    assert_eq!(stats.artifacts, 3);
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "THUMBNAIL_VALIDATION_LIMIT")
    );
    assert!(
        sink.artifacts[0].attributes["data_sha256"]
            .as_str()
            .unwrap()
            .len()
            == 64
    );
    assert_eq!(sink.artifacts[0].attributes["raster_valid"], false);
}

#[test]
fn skips_large_padding_and_omitted_identifiers_without_losing_entry_alignment() {
    let original = std::fs::read(fixture("synthetic-v21.db")).unwrap();
    let extra_padding = 16 * 1024usize; // Beyond the reader's default 8 KiB buffer.
    let mut bytes = original.clone();
    // First v21 entry starts at byte 24: 48-byte header, 32-byte UTF-16 identifier,
    // two padding bytes, then the BMP payload at byte 106.
    bytes.splice(106..106, std::iter::repeat_n(0, extra_padding));
    for at in [16usize, 24 + 4, 24 + 20] {
        let previous = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        bytes[at..at + 4].copy_from_slice(&(previous + extra_padding as u32).to_le_bytes());
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("thumbcache_256.db");
    std::fs::write(&path, bytes).unwrap();
    let input = InputMessage {
        input_id: "padded".into(),
        object_id: None,
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let (expected_stats, expected) = parse("synthetic-v21.db").unwrap();
    for max_identifier_bytes in [ParseConfig::default().max_identifier_bytes, 0] {
        let mut actual = CollectingSink::default();
        let stats = parse_input(
            &input,
            ParseConfig {
                max_identifier_bytes,
                ..ParseConfig::default()
            },
            Arc::new(AtomicBool::new(false)),
            &mut actual,
        )
        .unwrap();
        assert_eq!(stats.artifacts, expected_stats.artifacts);
        assert_eq!(stats.valid_rasters, expected_stats.valid_rasters);
        assert_eq!(
            stats.thumbnail_bytes_hashed,
            expected_stats.thumbnail_bytes_hashed
        );
        assert_eq!(actual.artifacts.len(), expected.artifacts.len());
        for (index, (parsed, baseline)) in
            actual.artifacts.iter().zip(&expected.artifacts).enumerate()
        {
            assert_eq!(
                parsed.attributes.get("entry_id"),
                baseline.attributes.get("entry_id")
            );
            assert_eq!(
                parsed.attributes.get("data_sha256"),
                baseline.attributes.get("data_sha256")
            );
            let shift = if index == 0 { 0 } else { extra_padding as u64 };
            assert_eq!(
                parsed.provenance.byte_offset,
                baseline.provenance.byte_offset + shift
            );
            assert_eq!(
                parsed.provenance.data_byte_offset,
                baseline.provenance.data_byte_offset + extra_padding as u64
            );
        }
        if max_identifier_bytes == 0 {
            assert_eq!(actual.warnings.len(), 3);
            assert!(
                actual
                    .warnings
                    .iter()
                    .all(|warning| warning.code == "IDENTIFIER_LIMIT")
            );
        } else {
            assert!(actual.warnings.is_empty());
        }
    }
}

#[test]
fn index_database_is_explicitly_skipped() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("thumbcache_idx.db");
    let mut bytes = vec![0u8; 24];
    bytes[..4].copy_from_slice(b"IMMM");
    bytes[4..8].copy_from_slice(&21u32.to_le_bytes());
    std::fs::write(&path, bytes).unwrap();
    let input = InputMessage {
        input_id: "idx".into(),
        object_id: None,
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 0);
    assert_eq!(sink.warnings[0].code, "INDEX_DATABASE_SKIPPED");
}

#[test]
fn honors_cancellation_before_reading() {
    let input = InputMessage {
        input_id: "cancelled".into(),
        object_id: None,
        staged_path: fixture("synthetic-v21.db"),
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let result = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    );
    assert!(matches!(result, Err(PluginError::Cancelled)));
}
