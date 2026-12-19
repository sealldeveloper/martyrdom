use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, Value, json};

use crate::{
    detector::{self, DetectedType},
    mapping::{ExtensionCatalog, MappingRule, normalize_extension},
    model::{
        Artifact, ByteRange, CheckType, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig,
        ParseStats, PluginError, Provenance, Warning,
    },
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress.push((completed, total, message.to_owned()));
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct MimeEvidence {
    mime_type: String,
    confidence_score: u8,
    source: String,
    signature_id: Option<String>,
    byte_ranges: Vec<ByteRange>,
    bytes_examined: u64,
    generic_metadata: bool,
}

pub fn analyze_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let staged_metadata = std::fs::metadata(&input.staged_path)?;
    if !staged_metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            input.staged_path.display()
        )));
    }
    let staged_len = staged_metadata.len();
    analyze_with_reader(input, config, &cancelled, sink, |sink| {
        read_prefix(input, staged_len, config, &cancelled, sink)
    })
}

/// Analyzes extension mismatch directly from an already-read in-memory prefix
/// without opening `input.staged_path` on disk.
pub fn analyze_input_bytes(
    input: &InputMessage,
    prefix: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    analyze_with_reader(input, config, cancelled, sink, |_| {
        let len = prefix.len().min(config.max_read_bytes);
        Ok(prefix[..len].to_vec())
    })
}

fn analyze_with_reader<F>(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    mut load_prefix: F,
) -> Result<ParseStats, PluginError>
where
    F: FnMut(&mut dyn ArtifactSink) -> Result<Vec<u8>, PluginError>,
{
    check_cancelled(cancelled)?;
    let mut stats = ParseStats::default();
    if config.skip_known_files && is_known_good(&input.metadata) {
        stats.skipped_known = 1;
        return Ok(stats);
    }
    if config.skip_deleted_files && is_deleted_or_unallocated(&input.metadata) {
        stats.skipped_deleted = 1;
        return Ok(stats);
    }

    let file_name = file_name(input);
    let extensions = extension_candidates(&file_name, &input.metadata);
    if extensions.is_empty() && config.skip_extensionless {
        stats.skipped_extensionless = 1;
        return Ok(stats);
    }

    stats.checked = 1;
    let mut evidence = metadata_evidence(&input.metadata, &config.catalog);
    let generic_only = !evidence.is_empty() && evidence.iter().all(|item| item.generic_metadata);
    let should_detect_locally = config.local_detection
        && (evidence.is_empty() || generic_only || config.verify_metadata_detection);
    let mut local_candidates_found = false;
    if should_detect_locally {
        let bytes = load_prefix(sink)?;
        stats.bytes_read = bytes.len() as u64;
        let detected = detector::detect(&bytes);
        for item in detected.candidates {
            if let Some(mime_type) = config.catalog.canonical_mime(&item.mime_type) {
                local_candidates_found = true;
                evidence.push(local_evidence(item, mime_type, detected.bytes_examined));
            }
        }
    }
    if generic_only && should_detect_locally && !local_candidates_found {
        evidence.retain(|item| !item.generic_metadata);
    }

    let mut evidence = deduplicate_evidence(evidence, &config.catalog);
    if evidence.is_empty() {
        stats.skipped_unsupported_mime = 1;
        return Ok(stats);
    }
    evidence.retain(|item| item.confidence_score >= config.minimum_confidence_score);
    if evidence.is_empty() {
        stats.skipped_low_confidence = 1;
        return Ok(stats);
    }

    if evidence.len() > 1 && !config.analyze_ambiguous {
        stats.skipped_ambiguous = 1;
        return Ok(stats);
    }
    // Filtering preserves the priority order established by deduplicate_evidence.
    let selected = &evidence[0];
    stats.record_type(&selected.mime_type);

    let Some(rule) = config.catalog.rule_for_normalized(&selected.mime_type) else {
        stats.skipped_unsupported_mime = 1;
        return Ok(stats);
    };
    if !in_scope(config.check_type, rule) {
        stats.skipped_scope = 1;
        return Ok(stats);
    }

    if extensions
        .iter()
        .any(|extension| rule.extensions.contains(extension))
    {
        stats.matched = 1;
        return Ok(stats);
    }

    let ambiguous = evidence.len() > 1;
    let artifact = mismatch_artifact(
        input,
        &file_name,
        &extensions,
        &evidence,
        selected,
        rule,
        &config.catalog,
        ambiguous,
    );
    sink.artifact(artifact)?;
    stats.artifacts = 1;
    stats.mismatched = 1;
    Ok(stats)
}

fn read_prefix(
    input: &InputMessage,
    staged_len: u64,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<Vec<u8>, PluginError> {
    let mut file = File::open(&input.staged_path)?;
    let target = (staged_len as usize).min(config.max_read_bytes);
    if target == 0 {
        check_cancelled(cancelled)?;
        return Ok(Vec::new());
    }
    let mut bytes = vec![0_u8; target];
    let mut written = 0usize;
    let mut chunks = 0u64;
    while written < target {
        check_cancelled(cancelled)?;
        let read_length = (target - written).min(config.read_chunk_bytes);
        let read = file.read(&mut bytes[written..written + read_length])?;
        if read == 0 {
            break;
        }
        written += read;
        chunks += 1;
        if written < target || chunks > 1 {
            sink.progress(written as u64, Some(staged_len), "Inspecting file signature")?;
        }
    }
    bytes.truncate(written);
    check_cancelled(cancelled)?;
    Ok(bytes)
}

fn metadata_evidence(
    metadata: &Map<String, Value>,
    catalog: &ExtensionCatalog,
) -> Vec<MimeEvidence> {
    let mut evidence = Vec::new();

    if let Some(artifacts) = metadata.get("artifacts").and_then(Value::as_array) {
        for artifact in artifacts {
            if artifact.get("type").and_then(Value::as_str) != Some("file.type") {
                continue;
            }
            if let Some(attributes) = artifact.get("attributes").and_then(Value::as_object) {
                if let Some(item) =
                    evidence_from_object(attributes, "file.type-artifact", false, catalog)
                {
                    evidence.push(item);
                }
            }
        }
    }
    for key in ["file_type", "fileType"] {
        if let Some(object) = metadata.get(key).and_then(Value::as_object) {
            if let Some(item) = evidence_from_object(object, "file.type-metadata", false, catalog) {
                evidence.push(item);
            }
        }
    }
    for key in ["detected_mime_types", "detectedMimeTypes"] {
        if let Some(values) = metadata.get(key).and_then(Value::as_array) {
            for value in values {
                match value {
                    Value::String(mime_type) => {
                        if let Some(mime_type) = catalog.canonical_mime(mime_type) {
                            evidence.push(MimeEvidence {
                                mime_type,
                                confidence_score: 90,
                                source: "detected-mime-metadata".into(),
                                signature_id: None,
                                byte_ranges: Vec::new(),
                                bytes_examined: 0,
                                generic_metadata: false,
                            });
                        }
                    }
                    Value::Object(object) => {
                        if let Some(item) =
                            evidence_from_object(object, "detected-mime-metadata", false, catalog)
                        {
                            evidence.push(item);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    for key in ["detected_mime_type", "detectedMimeType"] {
        if let Some(mime_type) = metadata.get(key).and_then(Value::as_str) {
            if let Some(mime_type) = catalog.canonical_mime(mime_type) {
                evidence.push(MimeEvidence {
                    mime_type,
                    confidence_score: metadata_confidence(metadata).unwrap_or(90),
                    source: "detected-mime-metadata".into(),
                    signature_id: metadata_signature(metadata),
                    byte_ranges: metadata_ranges(metadata),
                    bytes_examined: metadata_u64(metadata, &["bytes_examined", "bytesExamined"])
                        .unwrap_or(0),
                    generic_metadata: false,
                });
            }
        }
    }
    if evidence.is_empty() {
        for key in ["mime_type", "mimeType"] {
            if let Some(mime_type) = metadata.get(key).and_then(Value::as_str) {
                if let Some(mime_type) = catalog.canonical_mime(mime_type) {
                    evidence.push(MimeEvidence {
                        mime_type,
                        confidence_score: metadata_confidence(metadata).unwrap_or(70),
                        source: "coordinator-mime-metadata".into(),
                        signature_id: metadata_signature(metadata),
                        byte_ranges: metadata_ranges(metadata),
                        bytes_examined: metadata_u64(
                            metadata,
                            &["bytes_examined", "bytesExamined"],
                        )
                        .unwrap_or(0),
                        generic_metadata: true,
                    });
                }
                break;
            }
        }
    }
    evidence
}

fn evidence_from_object(
    object: &Map<String, Value>,
    source: &str,
    generic_metadata: bool,
    catalog: &ExtensionCatalog,
) -> Option<MimeEvidence> {
    let mime_type = metadata_string(object, &["mime_type", "mimeType"])?;
    Some(MimeEvidence {
        mime_type: catalog.canonical_mime(&mime_type)?,
        confidence_score: metadata_confidence(object).unwrap_or(90),
        source: source.into(),
        signature_id: metadata_signature(object),
        byte_ranges: metadata_ranges(object),
        bytes_examined: metadata_u64(object, &["bytes_examined", "bytesExamined"]).unwrap_or(0),
        generic_metadata,
    })
}

fn local_evidence(item: DetectedType, mime_type: String, bytes_examined: u64) -> MimeEvidence {
    MimeEvidence {
        mime_type,
        confidence_score: item.confidence_score,
        source: "local-signature".into(),
        signature_id: Some(item.signature_id),
        byte_ranges: item.byte_ranges,
        bytes_examined,
        generic_metadata: false,
    }
}

fn deduplicate_evidence(
    evidence: Vec<MimeEvidence>,
    catalog: &ExtensionCatalog,
) -> Vec<MimeEvidence> {
    if evidence.len() <= 1 {
        let mut single = evidence;
        if let Some(item) = single.first_mut() {
            let Some(canonical) = catalog.canonical_mime(&item.mime_type) else {
                return Vec::new();
            };
            item.mime_type = canonical;
        }
        return single;
    }
    let mut deduplicated: BTreeMap<String, MimeEvidence> = BTreeMap::new();
    for item in evidence {
        let Some(canonical) = catalog.canonical_mime(&item.mime_type) else {
            continue;
        };
        let replace = deduplicated.get(&canonical).is_none_or(|existing| {
            (item.confidence_score, evidence_source_rank(&item.source))
                > (
                    existing.confidence_score,
                    evidence_source_rank(&existing.source),
                )
        });
        if replace {
            deduplicated.insert(canonical, item);
        }
    }
    // Move each canonical key into its winner instead of cloning it for every candidate.
    let mut evidence: Vec<_> = deduplicated
        .into_iter()
        .map(|(canonical, mut item)| {
            item.mime_type = canonical;
            item
        })
        .collect();
    evidence.sort_by(|left, right| {
        right
            .confidence_score
            .cmp(&left.confidence_score)
            .then_with(|| {
                evidence_source_rank(&right.source).cmp(&evidence_source_rank(&left.source))
            })
            .then_with(|| left.mime_type.cmp(&right.mime_type))
    });
    evidence.truncate(32);
    evidence
}

#[allow(clippy::too_many_arguments)]
fn mismatch_artifact(
    input: &InputMessage,
    file_name: &str,
    extensions: &[String],
    evidence: &[MimeEvidence],
    selected: &MimeEvidence,
    rule: &MappingRule,
    catalog: &ExtensionCatalog,
    ambiguous: bool,
) -> Artifact {
    let actual_extension = extensions.first().cloned();
    let mismatch_kind = if actual_extension.is_some() {
        "unexpected_extension"
    } else {
        "missing_extension"
    };
    let displayed_extension = actual_extension
        .as_ref()
        .map(|extension| format!(".{extension}"))
        .unwrap_or_else(|| "no extension".into());
    let reason = format!(
        "File {file_name:?} has {displayed_extension}, which is not associated with detected MIME type {}",
        selected.mime_type
    );
    let confidence_score = if ambiguous {
        selected.confidence_score.min(50)
    } else {
        selected.confidence_score
    };

    let mut attributes = Map::new();
    let source = source_name(input);
    attributes.insert("source_path".into(), Value::String(source.clone()));
    if let Some(object_id) = &input.object_id {
        attributes.insert("source_object_id".into(), object_id.clone());
    }
    attributes.insert("file_name".into(), Value::String(file_name.to_owned()));
    attributes.insert(
        "extension".into(),
        actual_extension.map_or(Value::Null, Value::String),
    );
    attributes.insert(
        "extension_candidates".into(),
        Value::Array(extensions.iter().cloned().map(Value::String).collect()),
    );
    attributes.insert(
        "detected_mime_type".into(),
        Value::String(selected.mime_type.clone()),
    );
    attributes.insert(
        "detected_mime_types".into(),
        Value::Array(
            evidence
                .iter()
                .map(|item| {
                    json!({
                        "mime_type":item.mime_type,
                        "confidence_score":item.confidence_score,
                        "source":item.source
                    })
                })
                .collect(),
        ),
    );
    attributes.insert("mime_family".into(), Value::String(rule.family.clone()));
    attributes.insert(
        "allowed_extensions".into(),
        Value::Array(rule.extensions.iter().cloned().map(Value::String).collect()),
    );
    attributes.insert("mapping_origin".into(), Value::String(rule.origin.into()));
    attributes.insert("mismatch_kind".into(), Value::String(mismatch_kind.into()));
    attributes.insert("reason".into(), Value::String(reason));
    attributes.insert("score".into(), Value::String("likely_notable".into()));
    attributes.insert("likely_notable".into(), Value::Bool(true));
    attributes.insert("ambiguous_type_evidence".into(), Value::Bool(ambiguous));
    attributes.insert(
        "confidence".into(),
        Value::String(confidence_label(confidence_score).into()),
    );
    attributes.insert("confidence_score".into(), Value::from(confidence_score));

    Artifact {
        artifact_type: "analysis.extension_mismatch".into(),
        category: "analysis".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source,
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            mapping_database: catalog.name().into(),
            mapping_version: catalog.version().into(),
            mime_evidence_source: selected.source.clone(),
            signature_id: selected.signature_id.clone(),
            bytes_examined: selected.bytes_examined,
            byte_ranges: selected.byte_ranges.clone(),
        },
        sensitivity: "internal".into(),
    }
}

fn in_scope(check_type: CheckType, rule: &MappingRule) -> bool {
    match check_type {
        CheckType::All => true,
        CheckType::NoText => rule.family != "text" && !rule.mime_type.starts_with("text/"),
        CheckType::MediaAndExecutable => matches!(
            rule.family.as_str(),
            "image" | "audio" | "video" | "executable"
        ),
    }
}

fn file_name(input: &InputMessage) -> String {
    metadata_string(
        &input.metadata,
        &["basename", "file_name", "fileName", "name"],
    )
    .filter(|name| !name.is_empty())
    .or_else(|| {
        metadata_string(&input.metadata, &["source_path", "sourcePath"])
            .and_then(|path| path.rsplit(['/', '\\']).next().map(ToOwned::to_owned))
    })
    .or_else(|| {
        input
            .staged_path
            .file_name()
            .and_then(|name| name.to_str())
            .map(ToOwned::to_owned)
    })
    .map(|name| sanitize_text(&name, 1024))
    .filter(|name| !name.is_empty())
    .unwrap_or_else(|| "unnamed".into())
}

fn extension_candidates(file_name: &str, metadata: &Map<String, Value>) -> Vec<String> {
    let mut extensions = Vec::new();
    if !file_name.ends_with('.') {
        // Borrow up to three suffixes, shortest first. A lone leading dot is not a suffix.
        for (width, (dot, _)) in file_name.rmatch_indices('.').take(3).enumerate() {
            if dot == 0 && width == 0 {
                break;
            }
            if let Some(candidate) = normalize_extension(&file_name[dot + 1..]) {
                if !extensions.contains(&candidate) {
                    extensions.push(candidate);
                }
            }
        }
    }
    if extensions.is_empty() {
        if let Some(extension) =
            metadata_string(metadata, &["extension", "file_extension", "fileExtension"])
                .and_then(|value| normalize_extension(&value))
        {
            extensions.push(extension);
        }
    }
    extensions
}

fn is_known_good(metadata: &Map<String, Value>) -> bool {
    if metadata
        .get("known")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return true;
    }
    let status_is_known = |status: &str| {
        matches!(
            status.to_ascii_lowercase().as_str(),
            "known" | "known_good" | "known-good" | "nsrl"
        )
    };
    if metadata_string(
        metadata,
        &[
            "known_status",
            "knownStatus",
            "hash_known_status",
            "hashKnownStatus",
        ],
    )
    .is_some_and(|status| status_is_known(&status))
    {
        return true;
    }
    metadata
        .get("artifacts")
        .and_then(Value::as_array)
        .is_some_and(|artifacts| {
            artifacts.iter().any(|artifact| {
                artifact.get("type").and_then(Value::as_str) == Some("file.hash")
                    && artifact
                        .get("attributes")
                        .and_then(Value::as_object)
                        .and_then(|attributes| {
                            metadata_string(attributes, &["known_status", "knownStatus"])
                        })
                        .is_some_and(|status| status_is_known(&status))
            })
        })
}

fn is_deleted_or_unallocated(metadata: &Map<String, Value>) -> bool {
    metadata
        .get("deleted")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || metadata
            .get("unallocated")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || metadata.get("allocated").and_then(Value::as_bool) == Some(false)
}

fn metadata_confidence(metadata: &Map<String, Value>) -> Option<u8> {
    metadata_u64(
        metadata,
        &[
            "confidence_score",
            "confidenceScore",
            "detection_confidence_score",
            "detectionConfidenceScore",
        ],
    )
    .map(|value| {
        u8::try_from(value)
            .ok()
            .filter(|value| *value <= 100)
            .unwrap_or(0)
    })
}

fn metadata_ranges(metadata: &Map<String, Value>) -> Vec<ByteRange> {
    let Some(values) = metadata
        .get("byte_ranges")
        .or_else(|| metadata.get("byteRanges"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    values
        .iter()
        .filter_map(|value| <ByteRange as serde::Deserialize>::deserialize(value).ok())
        .filter(|range| range.length > 0)
        .take(32)
        .collect()
}

fn metadata_string(metadata: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| metadata.get(*key).and_then(Value::as_str))
        .map(|value| sanitize_text(value, 4096))
        .filter(|value| !value.is_empty())
}

fn metadata_signature(metadata: &Map<String, Value>) -> Option<String> {
    metadata_string(metadata, &["signature_id", "signatureId"])
        .map(|value| sanitize_text(&value, 255))
        .filter(|value| !value.is_empty())
}

fn metadata_u64(metadata: &Map<String, Value>, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|key| metadata.get(*key).and_then(Value::as_u64))
}

fn source_name(input: &InputMessage) -> String {
    metadata_string(&input.metadata, &["source_path", "sourcePath"])
        .unwrap_or_else(|| format!("input:{}", sanitize_text(&input.input_id, 512)))
}

fn sanitize_text(value: &str, max_bytes: usize) -> String {
    // Replacing a control character never shortens its UTF-8 encoding.
    // Truncate before trimming, just as in the per-character loop.
    let mut end = value.len().min(max_bytes);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = &value[..end];
    let Some(first) = prefix.find(char::is_control) else {
        return prefix.trim().to_owned();
    };
    let mut output = String::with_capacity(end);
    output.push_str(&prefix[..first]);
    for character in prefix[first..].chars() {
        let replacement = if character.is_control() {
            '�'
        } else {
            character
        };
        if output.len() + replacement.len_utf8() > max_bytes {
            break;
        }
        output.push(replacement);
    }
    let trimmed = output.trim();
    if trimmed.len() == output.len() {
        output
    } else {
        trimmed.to_owned()
    }
}

fn evidence_source_rank(source: &str) -> u8 {
    match source {
        "local-signature" => 4,
        "file.type-artifact" => 3,
        "file.type-metadata" => 3,
        "detected-mime-metadata" => 2,
        _ => 1,
    }
}

fn confidence_label(score: u8) -> &'static str {
    match score {
        98..=100 => "certain",
        90..=97 => "high",
        70..=89 => "medium",
        1..=69 => "low",
        _ => "unknown",
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, atomic::AtomicBool};

    use serde_json::{Map, Value, json};
    use tempfile::NamedTempFile;

    use super::*;

    #[test]
    fn metadata_text_truncates_before_trim_and_control_expansion() {
        assert_eq!(sanitize_text("  abc", 3), "a");
        assert_eq!(sanitize_text("月", 0), "");
        assert_eq!(sanitize_text("a月", 3), "a");
        assert_eq!(sanitize_text("a\nb", 3), "a");
        assert_eq!(sanitize_text("a\nb", 4), "a�");
        assert_eq!(sanitize_text("\u{85}月", 6), "�月");
        assert_eq!(sanitize_text(" a\n ", 6), "a�");
    }

    #[test]
    fn borrowed_ranges_filter_before_limiting_and_preserve_order() {
        let mut ranges = vec![json!(null), json!([0, 0]), json!([-1, 1]), json!([7, 2])];
        ranges.extend((0..40).map(|i| json!({"offset": i, "length": 1, "extra": [true]})));
        let expected: Vec<_> = ranges
            .iter()
            .cloned()
            .filter_map(|v| serde_json::from_value::<ByteRange>(v).ok())
            .filter(|r| r.length > 0)
            .take(32)
            .collect();
        for key in ["byte_ranges", "byteRanges"] {
            let mut metadata = Map::new();
            metadata.insert(key.into(), Value::Array(ranges.clone()));
            assert_eq!(metadata_ranges(&metadata), expected);
        }
        assert_eq!(expected.len(), 32);
        assert_eq!(expected[31].offset, 30);
    }

    fn input(contents: &[u8], name: &str, metadata: Value) -> (NamedTempFile, InputMessage) {
        let file = NamedTempFile::new().unwrap();
        std::fs::write(file.path(), contents).unwrap();
        let mut metadata = metadata.as_object().cloned().unwrap_or_default();
        metadata.insert(
            "source_path".into(),
            Value::String(format!("/evidence/{name}")),
        );
        (
            file,
            InputMessage {
                input_id: "test".into(),
                object_id: Some(Value::String("file-1".into())),
                staged_path: std::path::PathBuf::new(),
                companions: Vec::new(),
                metadata,
            },
        )
    }

    fn run(contents: &[u8], name: &str, metadata: Value) -> (ParseStats, CollectingSink) {
        let (file, mut input) = input(contents, name, metadata);
        input.staged_path = file.path().to_path_buf();
        let config = ParseConfig::from_json(&json!({})).unwrap();
        let mut sink = CollectingSink::default();
        let stats =
            analyze_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
        (stats, sink)
    }

    #[test]
    fn mismatch_source_and_provenance_share_the_normalized_path() {
        let name = format!("a\n{}/invoice.jpg", "山".repeat(1500));
        let (stats, sink) = run(b"%PDF-1.7\n", &name, json!({"basename":"invoice.jpg"}));
        assert_eq!(stats.mismatched, 1);
        let expected = format!("/evidence/a�{}", "山".repeat((4096 - 14) / 3));
        assert_eq!(sink.artifacts[0].attributes["source_path"], expected);
        assert_eq!(sink.artifacts[0].provenance.source, expected);
    }

    #[test]
    fn emits_mismatch_for_pdf_disguised_as_executable() {
        let (stats, sink) = run(
            b"%PDF-1.7\n",
            "invoice.exe",
            json!({"file_type":{"mime_type":"application/pdf","confidence_score":100,"signature_id":"document.pdf"}}),
        );
        assert_eq!(stats.mismatched, 1);
        assert_eq!(sink.artifacts.len(), 1);
        let artifact = &sink.artifacts[0];
        assert_eq!(artifact.artifact_type, "analysis.extension_mismatch");
        assert_eq!(artifact.attributes["extension"], "exe");
        assert_eq!(artifact.attributes["detected_mime_type"], "application/pdf");
        assert_eq!(artifact.attributes["score"], "likely_notable");
    }

    #[test]
    fn matching_extension_emits_no_analysis_result() {
        let (stats, sink) = run(
            b"%PDF-1.7\n",
            "report.PDF",
            json!({"detected_mime_type":"application/pdf"}),
        );
        assert_eq!(stats.matched, 1);
        assert!(sink.artifacts.is_empty());
    }

    #[test]
    fn generic_zip_allows_common_container_extensions() {
        let (stats, sink) = run(
            b"PK\x03\x04generic archive",
            "report.docx",
            json!({"detected_mime_type":"application/zip"}),
        );
        assert_eq!(stats.matched, 1);
        assert!(sink.artifacts.is_empty());
    }

    #[test]
    fn multi_suffix_mapping_prevents_false_positive() {
        let (stats, sink) = run(
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
            "cache.db.keep",
            json!({"detected_mime_type":"application/x-ole-storage"}),
        );
        assert_eq!(stats.matched, 1);
        assert!(sink.artifacts.is_empty());
    }

    #[test]
    fn extensionless_and_known_good_files_are_skipped_by_default() {
        let (extensionless, _) = run(
            b"%PDF-1.7\n",
            "README",
            json!({"detected_mime_type":"application/pdf"}),
        );
        assert_eq!(extensionless.skipped_extensionless, 1);
        let (known, _) = run(
            b"%PDF-1.7\n",
            "invoice.exe",
            json!({"detected_mime_type":"application/pdf","known_status":"known_good"}),
        );
        assert_eq!(known.skipped_known, 1);
    }

    #[test]
    fn extensionless_analysis_can_be_explicitly_enabled() {
        let (file, mut input) = input(
            b"%PDF-1.7\n",
            "README",
            json!({"detected_mime_type":"application/pdf"}),
        );
        input.staged_path = file.path().to_path_buf();
        let config = ParseConfig::from_json(&json!({"skipExtensionless":false})).unwrap();
        let mut sink = CollectingSink::default();
        let stats =
            analyze_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
        assert_eq!(stats.mismatched, 1);
        assert_eq!(sink.artifacts[0].attributes["extension"], Value::Null);
        assert_eq!(
            sink.artifacts[0].attributes["mismatch_kind"],
            "missing_extension"
        );
    }

    #[test]
    fn no_text_scope_suppresses_plain_text_false_positives() {
        let (file, mut input) = input(
            b"plain text",
            "notes.exe",
            json!({"detected_mime_type":"text/plain"}),
        );
        input.staged_path = file.path().to_path_buf();
        let config = ParseConfig::from_json(&json!({"checkType":"no_text"})).unwrap();
        let mut sink = CollectingSink::default();
        let stats =
            analyze_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
        assert_eq!(stats.skipped_scope, 1);
        assert!(sink.artifacts.is_empty());
    }

    #[test]
    fn file_hash_known_status_is_consumed_from_artifact_metadata() {
        let (stats, sink) = run(
            b"%PDF-1.7\n",
            "invoice.exe",
            json!({"artifacts":[
                {"type":"file.hash","attributes":{"known_status":"known"}},
                {"type":"file.type","attributes":{"mime_type":"application/pdf","confidence_score":100}}
            ]}),
        );
        assert_eq!(stats.skipped_known, 1);
        assert!(sink.artifacts.is_empty());
    }

    #[test]
    fn canonical_filename_extension_wins_over_stale_extension_metadata() {
        let (stats, sink) = run(
            b"%PDF-1.7\n",
            "report.pdf",
            json!({"detected_mime_type":"application/pdf","extension":"exe"}),
        );
        assert_eq!(stats.matched, 1);
        assert!(sink.artifacts.is_empty());
    }

    #[test]
    fn ambiguous_polyglot_evidence_is_suppressed_by_default() {
        let (stats, sink) = run(
            b"%PDF-1.7\n",
            "invoice.exe",
            json!({"detected_mime_types":["application/pdf","application/zip"]}),
        );
        assert_eq!(stats.skipped_ambiguous, 1);
        assert!(sink.artifacts.is_empty());
    }

    #[test]
    fn falls_back_to_bounded_local_signature_detection() {
        let (stats, sink) = run(b"%PDF-1.7\n", "invoice.exe", json!({}));
        assert_eq!(stats.bytes_read, 9);
        assert_eq!(stats.mismatched, 1);
        assert_eq!(
            sink.artifacts[0].provenance.mime_evidence_source,
            "local-signature"
        );
        assert_eq!(
            sink.artifacts[0].provenance.signature_id.as_deref(),
            Some("document.pdf")
        );
    }

    #[test]
    fn generic_metadata_is_confirmed_locally_and_conflict_is_ambiguous() {
        let (stats, sink) = run(
            b"%PDF-1.7\n",
            "invoice.exe",
            json!({"mime_type":"image/png"}),
        );
        assert_eq!(stats.skipped_ambiguous, 1);
        assert!(sink.artifacts.is_empty());
    }

    #[test]
    fn unconfirmed_generic_mime_metadata_does_not_create_a_verdict() {
        let (stats, sink) = run(
            b"not a recognizable binary signature",
            "invoice.exe",
            json!({"mime_type":"application/pdf"}),
        );
        assert_eq!(stats.skipped_unsupported_mime, 1);
        assert!(sink.artifacts.is_empty());
    }

    #[test]
    fn deleted_input_is_suppressed() {
        let (stats, sink) = run(
            b"%PDF-1.7\n",
            "invoice.exe",
            json!({"detected_mime_type":"application/pdf","deleted":true}),
        );
        assert_eq!(stats.skipped_deleted, 1);
        assert!(sink.artifacts.is_empty());
    }

    #[test]
    fn metadata_artifact_contract_is_consumed() {
        let (stats, sink) = run(
            b"ignored",
            "invoice.exe",
            json!({"artifacts":[{"type":"file.type","attributes":{"mime_type":"application/pdf","confidence_score":99,"signature_id":"document.pdf"}}]}),
        );
        assert_eq!(stats.mismatched, 1);
        assert_eq!(
            sink.artifacts[0].provenance.mime_evidence_source,
            "file.type-artifact"
        );
    }

    #[test]
    fn single_and_ranked_evidence_preserve_canonical_mime_and_priority() {
        let catalog = ExtensionCatalog::built_in().unwrap();
        let item = |mime: &str, score, source: &str| MimeEvidence {
            mime_type: mime.into(),
            confidence_score: score,
            source: source.into(),
            signature_id: None,
            byte_ranges: Vec::new(),
            bytes_examined: 0,
            generic_metadata: false,
        };
        let alias = || {
            item(
                "Application/X-GZip; charset=binary",
                90,
                "file.type-metadata",
            )
        };
        assert!(deduplicate_evidence(vec![item("invalid", 100, "other")], &catalog).is_empty());
        assert_eq!(
            deduplicate_evidence(vec![alias()], &catalog)[0].mime_type,
            "application/gzip"
        );
        let ranked = deduplicate_evidence(
            vec![
                item("application/gzip", 90, "other"),
                item("image/png", 90, "file.type-metadata"),
                alias(),
                item("application/pdf", 95, "other"),
                item("application/zip", 90, "local-signature"),
            ],
            &catalog,
        );
        assert_eq!(
            ranked
                .iter()
                .map(|e| e.mime_type.as_str())
                .collect::<Vec<_>>(),
            [
                "application/pdf",
                "application/zip",
                "application/gzip",
                "image/png"
            ]
        );
        assert_eq!(ranked[2].source, "file.type-metadata");

        let mut candidates: Vec<_> = (0..40)
            .rev()
            .map(|i| item(&format!("text/example-{i:02}"), 90, "other"))
            .collect();
        candidates.push(item("TEXT/EXAMPLE-39; charset=utf-8", 99, "other"));
        let capped = deduplicate_evidence(candidates, &catalog);
        assert_eq!(capped.len(), 32);
        assert_eq!(capped[0].mime_type, "text/example-39");
        assert_eq!(capped[0].confidence_score, 99);
        assert_eq!(capped[31].mime_type, "text/example-30");
    }

    #[test]
    fn suffixes_preserve_order_deduplication_and_metadata_fallback() {
        let metadata = Map::from_iter([("fileExtension".into(), json!(".TXT"))]);
        for name in [".profile", "plain", "file.jpg.", "a.文"] {
            assert_eq!(extension_candidates(name, &metadata), ["txt"], "{name}");
        }
        for (name, expected) in [
            (".Profile.JSON", vec!["json", "profile.json"]),
            ("山..JPG", vec!["jpg"]),
            ("a.b.c.d.E", vec!["e", "d.e", "c.d.e"]),
        ] {
            assert_eq!(extension_candidates(name, &metadata), expected, "{name}");
        }
    }

    #[test]
    fn extension_candidates_treat_dotfiles_as_extensionless() {
        assert!(extension_candidates(".bashrc", &Map::new()).is_empty());
        assert_eq!(
            extension_candidates("archive.tar.gz", &Map::new()),
            vec!["gz", "tar.gz"]
        );
    }
}
