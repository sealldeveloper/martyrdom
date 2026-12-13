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
        let bytes = read_prefix(input, config, &cancelled, sink)?;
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
    evidence.sort_by(|left, right| {
        right
            .confidence_score
            .cmp(&left.confidence_score)
            .then_with(|| {
                evidence_source_rank(&right.source).cmp(&evidence_source_rank(&left.source))
            })
            .then_with(|| left.mime_type.cmp(&right.mime_type))
    });
    let selected = &evidence[0];
    stats.record_type(&selected.mime_type);

    let Some(rule) = config.catalog.rule_for(&selected.mime_type) else {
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
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<Vec<u8>, PluginError> {
    let mut file = File::open(&input.staged_path)?;
    let declared_total = file.metadata().ok().map(|metadata| metadata.len());
    let mut bytes = Vec::with_capacity(config.max_read_bytes.min(64 * 1024));
    let mut chunk = vec![0_u8; config.read_chunk_bytes];
    while bytes.len() < config.max_read_bytes {
        check_cancelled(cancelled)?;
        let remaining = config.max_read_bytes - bytes.len();
        let read_length = remaining.min(chunk.len());
        let read = file.read(&mut chunk[..read_length])?;
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..read]);
        sink.progress(
            bytes.len() as u64,
            declared_total,
            "Inspecting file signature",
        )?;
    }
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
    let mut deduplicated: BTreeMap<String, MimeEvidence> = BTreeMap::new();
    for mut item in evidence {
        let Some(canonical) = catalog.canonical_mime(&item.mime_type) else {
            continue;
        };
        item.mime_type = canonical.clone();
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
    let mut evidence: Vec<_> = deduplicated.into_values().collect();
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
    attributes.insert("source_path".into(), Value::String(source_name(input)));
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
            source: source_name(input),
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
    let parts: Vec<&str> = file_name.split('.').collect();
    let is_dotfile_without_suffix = file_name.starts_with('.') && parts.len() == 2;
    if parts.len() > 1 && !is_dotfile_without_suffix && !file_name.ends_with('.') {
        for width in 1..=parts.len().saturating_sub(1).min(3) {
            let start = parts.len() - width;
            let candidate = parts[start..].join(".");
            if let Some(candidate) = normalize_extension(&candidate) {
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
        .filter_map(|value| serde_json::from_value::<ByteRange>(value.clone()).ok())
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
    let mut output = String::with_capacity(value.len().min(max_bytes));
    for character in value.chars() {
        if output.len() >= max_bytes {
            break;
        }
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
    output.trim().to_owned()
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
    fn extension_candidates_treat_dotfiles_as_extensionless() {
        assert!(extension_candidates(".bashrc", &Map::new()).is_empty());
        assert_eq!(
            extension_candidates("archive.tar.gz", &Map::new()),
            vec!["gz", "tar.gz"]
        );
    }
}
