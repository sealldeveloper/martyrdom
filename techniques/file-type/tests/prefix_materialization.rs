use std::{
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use martyrdom_file_type::{
    Artifact, ArtifactSink, BUILTIN_DATABASE_NAME, BUILTIN_DATABASE_VERSION, CollectingSink,
    DEFAULT_MAX_READ_BYTES, HARD_MAX_READ_BYTES, InputMessage, PLUGIN_ID, PLUGIN_VERSION,
    ParseConfig, ParseStats, PluginError, Warning, parse_input,
};
use serde_json::{Value, json};
use tempfile::NamedTempFile;

fn config(max_read_bytes: usize) -> ParseConfig {
    ParseConfig::from_json(&json!({
        "maxReadBytes": max_read_bytes,
        "readChunkBytes": 512,
        "progressIntervalBytes": 512
    }))
    .unwrap()
}

fn marker(length: u64, logical_size: u64) -> Value {
    json!({"kind":"prefix", "offset":0, "length":length, "logical_size":logical_size})
}

fn metadata(length: u64, logical_size: u64) -> Value {
    json!({"size":logical_size, "materialization":marker(length, logical_size)})
}

fn staged_input(bytes: &[u8], mut metadata: Value) -> (NamedTempFile, InputMessage) {
    let mut staged = NamedTempFile::new().unwrap();
    staged.write_all(bytes).unwrap();
    staged.flush().unwrap();
    metadata["source_path"] = json!("/source/sample.dat");
    let input = serde_json::from_value(json!({
        "input_id":"prefix-test",
        "staged_path":staged.path(),
        "metadata":metadata
    }))
    .unwrap();
    (staged, input)
}

fn parse_serialized(
    input: &InputMessage,
    config: &ParseConfig,
) -> (String, Value, ParseStats, CollectingSink) {
    let mut sink = CollectingSink::default();
    let stats = parse_input(input, config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    let encoded = serde_json::to_string(&sink.artifacts[0]).unwrap();
    let serialized = serde_json::from_str(&encoded).unwrap();
    (encoded, serialized, stats, sink)
}

fn assert_ranges_within_read(artifact: &Value) {
    let bytes_read = artifact["attributes"]["bytes_examined"].as_u64().unwrap();
    if let Some(ranges) = artifact["provenance"]["byteRanges"].as_array() {
        for range in ranges {
            let end = range["offset"]
                .as_u64()
                .unwrap()
                .checked_add(range["length"].as_u64().unwrap())
                .unwrap();
            assert!(end <= bytes_read, "range {range} exceeds {bytes_read}");
        }
    }
}

fn assert_rejected(bytes: &[u8], metadata: Value, config: &ParseConfig) {
    let (_staged, input) = staged_input(bytes, metadata);
    let mut sink = CollectingSink::default();
    let error =
        parse_input(&input, config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap_err();
    assert!(matches!(error, PluginError::Protocol(_)), "{error}");
    assert_eq!(error.code(), "PROTOCOL_ERROR");
    assert!(!error.recoverable());
    assert!(sink.artifacts.is_empty());
    assert!(sink.warnings.is_empty());
    assert!(sink.progress_messages.is_empty());
}

fn portable_executable() -> Vec<u8> {
    let mut bytes = vec![0; 132];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&128_u32.to_le_bytes());
    bytes[128..132].copy_from_slice(b"PE\0\0");
    bytes
}

#[test]
fn serializes_small_and_large_png_zip_executable_and_text_prefixes() {
    let config = config(512);
    let cases = [
        (b"\x89PNG\r\n\x1a\n".to_vec(), "image/png"),
        (b"PK\x03\x04".to_vec(), "application/zip"),
        (
            b"PK\x03\x04[Content_Types].xml word/document.xml".to_vec(),
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ),
        (
            portable_executable(),
            "application/vnd.microsoft.portable-executable",
        ),
        (b"ordinary text\n".to_vec(), "text/plain"),
    ];
    for (bytes, mime_type) in cases {
        for large in [false, true] {
            let mut bytes = bytes.clone();
            if large {
                let padding = if mime_type == "text/plain" { b'a' } else { 0 };
                bytes.resize(512, padding);
            }
            let staged_size = bytes.len() as u64;
            let logical_size = if large { 4096 } else { staged_size };
            let (_staged, input) = staged_input(&bytes, metadata(staged_size, logical_size));
            let (_, artifact, stats, sink) = parse_serialized(&input, &config);
            let attrs = &artifact["attributes"];
            assert_eq!(attrs["mime_type"], mime_type);
            assert_eq!(attrs["file_size"], logical_size);
            assert_eq!(attrs["declared_size"], logical_size);
            assert_eq!(attrs["staged_size"], staged_size);
            assert_eq!(attrs["bytes_examined"], staged_size);
            assert_eq!(attrs["materialization_kind"], "prefix");
            assert_eq!(attrs["partial_input"], false);
            assert_eq!(attrs["identification_window_complete"], !large);
            assert_eq!(stats.bytes_read, staged_size);
            assert_eq!(stats.artifacts, 1);
            assert_eq!(stats.warnings, 0);
            assert!(sink.warnings.is_empty());
            assert_eq!(sink.progress_messages.len(), 1);
            assert_eq!(sink.progress_messages[0].1, Some(staged_size));
            assert_ranges_within_read(&artifact);
        }
    }
}

#[test]
fn represents_empty_marked_files_without_inventing_missing_source_bytes() {
    let config = config(512);
    let (_staged, input) = staged_input(&[], metadata(0, 0));
    let (_, artifact, stats, sink) = parse_serialized(&input, &config);
    assert_eq!(artifact["attributes"]["method"], "empty");
    assert_eq!(artifact["attributes"]["file_size"], 0);
    assert_eq!(artifact["attributes"]["staged_size"], 0);
    assert_eq!(artifact["attributes"]["bytes_examined"], 0);
    assert_eq!(
        artifact["attributes"]["identification_window_complete"],
        true
    );
    assert_eq!(artifact["attributes"]["partial_input"], false);
    assert!(artifact["provenance"].get("byteRanges").is_none());
    assert_eq!(stats.bytes_read, 0);
    assert!(sink.warnings.is_empty());
    assert_rejected(&[], metadata(0, 1), &config);
}

#[test]
fn default_window_preserves_exact_logical_sizes_above_javascript_integer_precision() {
    let config = ParseConfig::from_json(&json!({})).unwrap();
    assert_eq!(config.max_read_bytes, DEFAULT_MAX_READ_BYTES);
    let mut bytes = vec![0; DEFAULT_MAX_READ_BYTES];
    bytes[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    for logical_size in [9_007_199_254_740_993_u64, u64::MAX] {
        let (_staged, input) = staged_input(
            &bytes,
            metadata(DEFAULT_MAX_READ_BYTES as u64, logical_size),
        );
        let (encoded, artifact, stats, sink) = parse_serialized(&input, &config);
        assert!(encoded.contains(&format!("\"file_size\":{logical_size}")));
        assert!(encoded.contains(&format!("\"declared_size\":{logical_size}")));
        assert_eq!(
            artifact["attributes"]["file_size"].as_u64(),
            Some(logical_size)
        );
        assert_eq!(
            artifact["attributes"]["declared_size"].as_u64(),
            Some(logical_size)
        );
        assert_eq!(
            artifact["attributes"]["staged_size"],
            DEFAULT_MAX_READ_BYTES
        );
        assert_eq!(
            artifact["attributes"]["identification_window_complete"],
            false
        );
        assert_eq!(artifact["attributes"]["partial_input"], false);
        assert_eq!(stats.bytes_read, DEFAULT_MAX_READ_BYTES as u64);
        assert!(sink.warnings.is_empty());
        assert_ranges_within_read(&artifact);
    }
}

#[test]
fn reads_only_the_requested_window_from_a_larger_valid_staged_prefix() {
    let config = config(512);
    let mut bytes = vec![0; 1024];
    bytes[..4].copy_from_slice(b"PK\x03\x04");
    bytes[600..619].copy_from_slice(b"AndroidManifest.xml");
    let (_staged, input) = staged_input(&bytes, metadata(1024, 8192));
    let (_, artifact, stats, _) = parse_serialized(&input, &config);
    assert_eq!(artifact["attributes"]["mime_type"], "application/zip");
    assert_eq!(artifact["attributes"]["file_size"], 8192);
    assert_eq!(artifact["attributes"]["staged_size"], 1024);
    assert_eq!(artifact["attributes"]["bytes_examined"], 512);
    assert_eq!(stats.bytes_read, 512);
    assert_ranges_within_read(&artifact);
}

#[test]
fn never_follows_a_pe_pointer_outside_the_read_prefix() {
    let config = config(512);
    let mut bytes = vec![0; 1024];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&900_u32.to_le_bytes());
    bytes[900..904].copy_from_slice(b"PE\0\0");
    let (_staged, input) = staged_input(&bytes, metadata(1024, u64::MAX));
    let (_, artifact, _, _) = parse_serialized(&input, &config);
    assert_eq!(artifact["attributes"]["mime_type"], "application/x-dosexec");
    assert_ranges_within_read(&artifact);
}

#[test]
fn text_completeness_uses_logical_size_not_staged_size() {
    let config = config(512);
    let mut bytes = b"{\"answer\":42}".to_vec();
    bytes.resize(512, b' ');
    for logical_size in [512, 4096] {
        let (_staged, input) = staged_input(&bytes, metadata(512, logical_size));
        let (_, artifact, _, sink) = parse_serialized(&input, &config);
        assert_eq!(artifact["attributes"]["mime_type"], "application/json");
        assert_eq!(
            artifact["provenance"]["signatureId"],
            if logical_size == 512 {
                "text.json"
            } else {
                "text.json-prefix"
            }
        );
        assert_eq!(artifact["attributes"]["partial_input"], false);
        assert!(sink.warnings.is_empty());
        assert_ranges_within_read(&artifact);
    }
}

#[test]
fn custom_signatures_requiring_a_larger_window_reject_the_default_sized_prefix() {
    let requested = 2 * DEFAULT_MAX_READ_BYTES;
    let offset = DEFAULT_MAX_READ_BYTES + 16;
    let config = ParseConfig::from_json(&json!({
        "maxReadBytes": requested,
        "customSignatures":[{
            "id":"example.late",
            "mimeType":"application/x-late",
            "description":"Late prefix marker",
            "patterns":[{"offset":offset,"ascii":"LATE"}]
        }]
    }))
    .unwrap();
    let logical_size = (3 * DEFAULT_MAX_READ_BYTES) as u64;
    let short_bytes = vec![0; DEFAULT_MAX_READ_BYTES];
    assert_rejected(
        &short_bytes,
        metadata(DEFAULT_MAX_READ_BYTES as u64, logical_size),
        &config,
    );
    let mut bytes = vec![0; requested];
    bytes[offset..offset + 4].copy_from_slice(b"LATE");
    let (_staged, input) = staged_input(&bytes, metadata(requested as u64, logical_size));
    let (_, artifact, stats, _) = parse_serialized(&input, &config);
    assert_eq!(artifact["attributes"]["mime_type"], "application/x-late");
    assert_eq!(artifact["attributes"]["method"], "custom-signature");
    assert_eq!(stats.bytes_read, requested as u64);
    assert_ranges_within_read(&artifact);
}

#[test]
fn validates_the_materialization_ceiling_without_capping_unmarked_file_size() {
    let config = config(512);
    let bytes = vec![0xa5; HARD_MAX_READ_BYTES + 1];
    let (_staged, input) = staged_input(
        &bytes[..HARD_MAX_READ_BYTES],
        metadata(HARD_MAX_READ_BYTES as u64, u64::MAX),
    );
    let (_, artifact, stats, _) = parse_serialized(&input, &config);
    assert_eq!(artifact["attributes"]["staged_size"], HARD_MAX_READ_BYTES);
    assert_eq!(stats.bytes_read, 512);
    assert_rejected(&bytes, metadata(bytes.len() as u64, u64::MAX), &config);

    let (_staged, input) = staged_input(&bytes, json!({"size":bytes.len()}));
    let (_, artifact, stats, _) = parse_serialized(&input, &config);
    assert_eq!(artifact["attributes"]["file_size"], bytes.len());
    assert!(artifact["attributes"].get("materialization_kind").is_none());
    assert!(artifact["attributes"].get("staged_size").is_none());
    assert_eq!(stats.bytes_read, 512);
}

#[test]
fn rejects_missing_unknown_or_mistyped_marker_fields_before_any_output() {
    let config = config(512);
    let bytes = vec![0; 512];
    for bad_marker in [
        json!(null),
        json!(false),
        json!("prefix"),
        json!([]),
        json!(512),
    ] {
        assert_rejected(
            &bytes,
            json!({"size":4096,"materialization":bad_marker}),
            &config,
        );
    }
    for field in ["kind", "offset", "length", "logical_size"] {
        let mut malformed = marker(512, 4096);
        malformed.as_object_mut().unwrap().remove(field);
        assert_rejected(
            &bytes,
            json!({"size":4096,"materialization":malformed}),
            &config,
        );
    }
    let mut extra = marker(512, 4096);
    extra["unexpected"] = json!(0);
    assert_rejected(
        &bytes,
        json!({"size":4096,"materialization":extra}),
        &config,
    );
    for kind in [
        json!("Prefix"),
        json!("full"),
        json!(null),
        json!(0),
        json!(true),
        json!({}),
    ] {
        let mut malformed = marker(512, 4096);
        malformed["kind"] = kind;
        assert_rejected(
            &bytes,
            json!({"size":4096,"materialization":malformed}),
            &config,
        );
    }
    let overflow: Value = serde_json::from_str("18446744073709551616").unwrap();
    for field in ["offset", "length", "logical_size"] {
        for value in [
            json!(null),
            json!(false),
            json!("0"),
            json!("512"),
            json!("4096"),
            json!(-1),
            json!(-0.0),
            json!(0.0),
            json!(0.5),
            json!(512.0),
            json!(4096.0),
            json!([]),
            json!({}),
            overflow.clone(),
        ] {
            let mut malformed = marker(512, 4096);
            malformed[field] = value;
            assert_rejected(
                &bytes,
                json!({"size":4096,"materialization":malformed}),
                &config,
            );
        }
    }
    let mut nonzero_offset = marker(512, 4096);
    nonzero_offset["offset"] = json!(1);
    assert_rejected(
        &bytes,
        json!({"size":4096,"materialization":nonzero_offset}),
        &config,
    );
}

#[test]
fn rejects_mismatched_lengths_logical_sizes_and_underfilled_windows() {
    let config = config(512);
    let bytes = vec![0; 512];
    for length in [0, 511, 513, u64::MAX] {
        assert_rejected(&bytes, metadata(length, 4096), &config);
    }
    assert_rejected(&bytes, metadata(512, 511), &config);
    assert_rejected(&bytes, metadata(512, 4096), &self::config(1024));
    assert_rejected(&bytes[..511], metadata(511, 4096), &config);
    assert_rejected(
        &bytes,
        json!({"size":4097,"materialization":marker(512, 4096)}),
        &config,
    );
}

#[test]
fn preserves_optional_and_legacy_declared_sizes_only_when_unambiguous() {
    let config = config(512);
    let bytes = vec![b'a'; 512];
    let logical_size = u64::MAX;
    for key in ["size", "declared_size", "declaredSize"] {
        let mut meta = json!({"materialization":marker(512, logical_size)});
        meta[key] = json!(logical_size.to_string());
        let (_staged, input) = staged_input(&bytes, meta);
        let (_, artifact, _, _) = parse_serialized(&input, &config);
        assert_eq!(
            artifact["attributes"]["declared_size"].as_u64(),
            Some(logical_size)
        );
        for bad_size in [
            json!(0),
            json!(null),
            json!(false),
            json!(-1),
            json!(512.5),
            json!("invalid"),
            json!("18446744073709551616"),
            serde_json::from_str::<Value>("18446744073709551616").unwrap(),
        ] {
            let mut malformed = metadata(512, logical_size);
            malformed[key] = bad_size;
            assert_rejected(&bytes, malformed, &config);
        }
    }
    let (_staged, input) =
        staged_input(&bytes, json!({"materialization":marker(512, logical_size)}));
    let (_, artifact, _, _) = parse_serialized(&input, &config);
    assert_eq!(
        artifact["attributes"]["file_size"].as_u64(),
        Some(logical_size)
    );
    assert!(artifact["attributes"].get("declared_size").is_none());
}

#[test]
fn preserves_the_unmarked_full_input_serialization_golden() {
    let config = config(512);
    let (_staged, input) = staged_input(b"%PDF-1.7\n", json!({"size":9}));
    let (_, artifact, stats, sink) = parse_serialized(&input, &config);
    assert_eq!(
        artifact,
        json!({
            "type":"file.type",
            "category":"data",
            "attributes":{
                "mime_type":"application/pdf",
                "media_type":"application",
                "media_subtype":"pdf",
                "description":"Portable Document Format",
                "confidence":"certain",
                "confidence_score":100,
                "method":"signature",
                "file_size":9,
                "bytes_examined":9,
                "identification_window_complete":true,
                "partial_input":false,
                "declared_size":9,
                "file_name":"sample.dat",
                "reported_extension":"dat",
                "signature_rule_count":config.signatures.rule_count()
            },
            "provenance":{
                "source":"/source/sample.dat",
                "parser":PLUGIN_ID,
                "parserVersion":PLUGIN_VERSION,
                "signatureDatabase":BUILTIN_DATABASE_NAME,
                "signatureDatabaseVersion":BUILTIN_DATABASE_VERSION,
                "signatureId":"document.pdf",
                "byteRanges":[{"offset":0,"length":5}]
            },
            "sensitivity":"normal"
        })
    );
    assert_eq!(stats.bytes_read, 9);
    assert!(sink.warnings.is_empty());
    assert_eq!(
        sink.progress_messages,
        vec![(9, Some(9), "File type identified".into())]
    );
}

#[test]
fn preserves_unmarked_unexpected_short_input_warning_and_shape() {
    let config = config(512);
    let (_staged, input) = staged_input(b"\x89PNG\r\n\x1a\n", json!({"size":4096}));
    let (_, artifact, stats, sink) = parse_serialized(&input, &config);
    assert_eq!(artifact["attributes"]["mime_type"], "image/png");
    assert_eq!(artifact["attributes"]["file_size"], 8);
    assert_eq!(artifact["attributes"]["declared_size"], 4096);
    assert_eq!(artifact["attributes"]["partial_input"], true);
    assert_eq!(
        artifact["attributes"]["identification_window_complete"],
        true
    );
    assert!(artifact["attributes"].get("materialization_kind").is_none());
    assert!(artifact["attributes"].get("staged_size").is_none());
    assert_eq!(stats.warnings, 1);
    assert_eq!(
        sink.warnings,
        vec![Warning {
            code: "PARTIAL_INPUT".into(),
            message: "staged input contains 8 bytes but coordinator metadata declares 4096 bytes"
                .into(),
        }]
    );
    assert_ranges_within_read(&artifact);
}

#[derive(Clone, Copy)]
enum FailOn {
    Artifact,
    Warning,
    Progress,
}

struct FailingSink {
    fail_on: FailOn,
    artifacts: usize,
}

impl ArtifactSink for FailingSink {
    fn artifact(&mut self, _artifact: Artifact) -> Result<(), PluginError> {
        if matches!(self.fail_on, FailOn::Artifact) {
            return Err(PluginError::OutputLimit(0));
        }
        self.artifacts += 1;
        Ok(())
    }

    fn warning(&mut self, _warning: Warning) -> Result<(), PluginError> {
        if matches!(self.fail_on, FailOn::Warning) {
            return Err(PluginError::OutputLimit(0));
        }
        Ok(())
    }

    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        if matches!(self.fail_on, FailOn::Progress) {
            return Err(PluginError::OutputLimit(0));
        }
        Ok(())
    }
}

#[test]
fn marked_inputs_preserve_cancellation_and_output_errors() {
    let config = config(512);
    let (_staged, input) = staged_input(&[0; 512], metadata(512, 4096));
    let mut sink = CollectingSink::default();
    let error =
        parse_input(&input, &config, Arc::new(AtomicBool::new(true)), &mut sink).unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());
    assert!(sink.warnings.is_empty());
    assert!(sink.progress_messages.is_empty());
    for fail_on in [FailOn::Artifact, FailOn::Progress] {
        let mut sink = FailingSink {
            fail_on,
            artifacts: 0,
        };
        let error =
            parse_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap_err();
        assert!(matches!(error, PluginError::OutputLimit(0)));
        assert_eq!(
            sink.artifacts,
            usize::from(matches!(fail_on, FailOn::Progress))
        );
    }
    let (_staged, unmarked) = staged_input(b"%PDF-", json!({"size":4096}));
    let mut sink = FailingSink {
        fail_on: FailOn::Warning,
        artifacts: 0,
    };
    let error = parse_input(
        &unmarked,
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::OutputLimit(0)));
    assert_eq!(sink.artifacts, 0);
}

struct CancelOnProgress {
    cancelled: Arc<AtomicBool>,
}

impl ArtifactSink for CancelOnProgress {
    fn artifact(&mut self, _: Artifact) -> Result<(), PluginError> {
        panic!("cancelled reads must not emit an artifact");
    }

    fn warning(&mut self, _: Warning) -> Result<(), PluginError> {
        panic!("cancelled reads must not emit a warning");
    }

    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        self.cancelled.store(true, Ordering::Relaxed);
        Ok(())
    }
}

#[test]
fn unmarked_reads_still_check_cancellation_between_chunks() {
    let config = config(1024);
    let (_staged, input) = staged_input(&[0; 1024], json!({}));
    let cancelled = Arc::new(AtomicBool::new(false));
    let mut sink = CancelOnProgress {
        cancelled: cancelled.clone(),
    };
    let error = parse_input(&input, &config, cancelled, &mut sink).unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));
}

#[test]
fn published_marker_schema_matches_the_runtime_contract_bounds() {
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/materialization.schema.json")).unwrap();
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(
        schema["required"],
        json!(["kind", "offset", "length", "logical_size"])
    );
    assert_eq!(schema["properties"]["kind"]["const"], "prefix");
    assert_eq!(schema["properties"]["offset"]["const"], 0);
    assert_eq!(
        schema["properties"]["length"]["maximum"],
        HARD_MAX_READ_BYTES
    );
    assert_eq!(
        schema["properties"]["logical_size"]["maximum"].as_u64(),
        Some(u64::MAX)
    );
}
