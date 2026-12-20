use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use serde_json::{Map, Value, json};

use crate::{
    detectors::{self, Detection, ScanSegments},
    entropy::{self, EntropyAnalysis},
    model::{
        Artifact, ByteRange, DETECTOR_VERSION, InputMessage, PLUGIN_ID, PLUGIN_VERSION,
        ParseConfig, ParseStats, PluginError, Provenance, Warning,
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

pub fn analyze_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let file_metadata = std::fs::metadata(&input.staged_path)?;
    if !file_metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            input.staged_path.display()
        )));
    }

    let mut stats = ParseStats::default();
    if config.skip_known_good && is_known_good(&input.metadata) {
        stats.skipped_known_good = 1;
        return Ok(stats);
    }
    if !config.analyze_slack && is_slack(&input.metadata) {
        stats.skipped_slack = 1;
        return Ok(stats);
    }

    let file_size = file_metadata.len();
    let mut file = File::open(&input.staged_path)?;
    let (prefix, tail, tail_offset) = read_scan_segments(
        &mut file,
        file_size,
        config.specialized_scan_bytes,
        cancelled,
    )?;
    analyze_segments_with_entropy(
        input,
        file_size,
        &prefix,
        &tail,
        tail_offset,
        config,
        cancelled,
        sink,
        |sink| {
            entropy::analyze(&mut file, file_size, config, cancelled, |completed, total| {
                sink.progress(
                    completed,
                    Some(total),
                    "Sampling bounded regions for byte entropy",
                )
            })
        },
    )
}

/// Zero-temp-file in-memory variant of [`analyze_input`] for complete file bytes.
pub fn analyze_input_bytes(
    input: &InputMessage,
    bytes: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let mut stats = ParseStats::default();
    if config.skip_known_good && is_known_good(&input.metadata) {
        stats.skipped_known_good = 1;
        return Ok(stats);
    }
    if !config.analyze_slack && is_slack(&input.metadata) {
        stats.skipped_slack = 1;
        return Ok(stats);
    }

    let file_size = bytes.len() as u64;
    let budget = config.specialized_scan_bytes;
    let prefix_length = bytes.len().min(budget);
    let prefix = &bytes[..prefix_length];
    let (tail, tail_offset) = if file_size <= prefix_length as u64 {
        (&[][..], file_size)
    } else {
        let tail_offset = file_size
            .saturating_sub(budget as u64)
            .max(prefix_length as u64);
        let tail_start = usize::try_from(tail_offset).unwrap_or(bytes.len()).min(bytes.len());
        (&bytes[tail_start..], tail_offset)
    };
    analyze_segments_with_entropy(
        input,
        file_size,
        prefix,
        tail,
        tail_offset,
        config,
        cancelled,
        sink,
        |sink| {
            entropy::analyze_slice(bytes, config, cancelled, |completed, total| {
                sink.progress(
                    completed,
                    Some(total),
                    "Sampling bounded regions for byte entropy",
                )
            })
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn analyze_segments_with_entropy(
    input: &InputMessage,
    file_size: u64,
    prefix: &[u8],
    tail: &[u8],
    tail_offset: u64,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    compute_entropy: impl FnOnce(&mut dyn ArtifactSink) -> Result<EntropyAnalysis, PluginError>,
) -> Result<ParseStats, PluginError> {
    let mut stats = ParseStats::default();
    stats.bytes_read += (prefix.len() + tail.len()) as u64;
    sink.progress(
        stats.bytes_read,
        Some(file_size),
        "Checked encryption signatures and structural markers",
    )?;

    let scan = ScanSegments {
        prefix,
        tail,
        tail_offset,
    };
    let detections = detectors::detect(&scan);
    if !detections.is_empty() {
        for detection in detections {
            let kind = detection.kind;
            sink.artifact(detected_artifact(input, file_size, detection))?;
            stats.finding(kind, true);
        }
        return Ok(stats);
    }

    let extension = source_extension(input);
    let mime_type = source_mime(input);
    let sqlcipher_eligible = matches!(extension.as_deref(), Some("db" | "sqlite" | "sqlite3"))
        && file_size >= 65_536
        && !prefix.starts_with(b"SQLite format 3\0");
    let generic_size_eligible = file_size >= config.minimum_file_size;
    let multiple_eligible = !config.file_size_multiple_512 || file_size % 512 == 0;
    if !sqlcipher_eligible && !generic_size_eligible {
        stats.skipped_too_small = 1;
        return Ok(stats);
    }
    if !sqlcipher_eligible && !multiple_eligible {
        stats.skipped_size_constraint = 1;
        return Ok(stats);
    }

    if config.suppress_known_compressed && detectors::is_known_compressed(prefix) {
        stats.suppressed_compressed = 1;
        return Ok(stats);
    }
    if !sqlcipher_eligible && mime_type.as_deref().is_some_and(is_specific_nonbinary_mime) {
        return Ok(stats);
    }

    let entropy = compute_entropy(sink)?;
    stats.bytes_read += entropy.sampled_bytes;
    stats.sampled_bytes = entropy.sampled_bytes;
    stats.regions_examined = entropy.regions_examined;
    stats.high_entropy_regions = entropy.high_entropy_regions;
    if entropy.sampled_bytes < file_size {
        sink.warning(Warning {
            code: "BOUNDED_ENTROPY_SAMPLE".into(),
            message: format!(
                "Entropy was calculated from {} deterministically distributed bytes of a {} byte file",
                entropy.sampled_bytes, file_size
            ),
        })?;
        stats.warnings += 1;
    }
    check_cancelled(cancelled)?;

    if entropy.entropy >= config.minimum_entropy {
        let (kind, family, confidence, reason) = if sqlcipher_eligible {
            (
                "sqlcipher_candidate",
                "SQLCipher-compatible database",
                72,
                format!(
                    "Database-like file lacks the SQLite plaintext header and sampled entropy {:.6} meets the {:.3} threshold; this is consistent with SQLCipher but is not conclusive",
                    entropy.entropy, config.minimum_entropy
                ),
            )
        } else {
            (
                "high_entropy_file",
                "High-entropy binary/container",
                calibrated_entropy_confidence(entropy.entropy, config.minimum_entropy),
                format!(
                    "Sampled Shannon entropy {:.6} bits/byte meets the configured {:.3} threshold",
                    entropy.entropy, config.minimum_entropy
                ),
            )
        };
        sink.artifact(suspected_artifact(
            input, file_size, kind, family, confidence, reason, &entropy, config,
        ))?;
        stats.finding(kind, false);
    } else if localized_high_entropy(&entropy, config) {
        let reason = format!(
            "{} of {} sampled regions have entropy at or above {:.3}; whole-sample entropy is {:.6}",
            entropy.high_entropy_regions,
            entropy.regions_examined,
            config.minimum_entropy,
            entropy.entropy
        );
        sink.artifact(suspected_artifact(
            input,
            file_size,
            "high_entropy_regions",
            "Localized high-entropy content",
            60,
            reason,
            &entropy,
            config,
        ))?;
        stats.finding("high_entropy_regions", false);
    }

    Ok(stats)
}

fn read_scan_segments(
    file: &mut File,
    file_size: u64,
    budget: usize,
    cancelled: &AtomicBool,
) -> Result<(Vec<u8>, Vec<u8>, u64), PluginError> {
    let prefix_length = usize::try_from(file_size.min(budget as u64)).unwrap_or(budget);
    let mut prefix = vec![0_u8; prefix_length];
    read_exact_bounded(file, &mut prefix, cancelled)?;

    if file_size <= prefix_length as u64 {
        return Ok((prefix, Vec::new(), file_size));
    }
    let tail_offset = file_size
        .saturating_sub(budget as u64)
        .max(prefix_length as u64);
    let tail_length = usize::try_from(file_size - tail_offset).unwrap_or(budget);
    file.seek(SeekFrom::Start(tail_offset))?;
    let mut tail = vec![0_u8; tail_length];
    read_exact_bounded(file, &mut tail, cancelled)?;
    Ok((prefix, tail, tail_offset))
}

fn read_exact_bounded(
    file: &mut File,
    output: &mut Vec<u8>,
    cancelled: &AtomicBool,
) -> Result<(), PluginError> {
    let mut offset = 0_usize;
    while offset < output.len() {
        check_cancelled(cancelled)?;
        let end = (offset + 64 * 1024).min(output.len());
        let read = file.read(&mut output[offset..end])?;
        if read == 0 {
            output.truncate(offset);
            break;
        }
        offset += read;
    }
    Ok(())
}

fn detected_artifact(input: &InputMessage, file_size: u64, finding: Detection) -> Artifact {
    let mut attributes = common_attributes(input, file_size);
    attributes.insert("status".into(), Value::String("detected".into()));
    attributes.insert("detection_type".into(), Value::String(finding.kind.into()));
    attributes.insert(
        "encryption_family".into(),
        Value::String(finding.family.into()),
    );
    attributes.insert("reason".into(), Value::String(finding.reason));
    attributes.insert("confidence_score".into(), json!(finding.confidence));
    attributes.insert("score".into(), Value::String("notable".into()));
    attributes.insert("decryptability_assessed".into(), Value::Bool(false));

    Artifact {
        artifact_type: "analysis.encryption_detected".into(),
        category: "analysis".into(),
        attributes,
        provenance: provenance(input, finding.method, finding.ranges),
        sensitivity: "internal".into(),
    }
}

#[allow(clippy::too_many_arguments)]
fn suspected_artifact(
    input: &InputMessage,
    file_size: u64,
    kind: &str,
    family: &str,
    confidence: u8,
    reason: String,
    entropy: &EntropyAnalysis,
    config: &ParseConfig,
) -> Artifact {
    let mut attributes = common_attributes(input, file_size);
    attributes.insert("status".into(), Value::String("suspected".into()));
    attributes.insert("detection_type".into(), Value::String(kind.into()));
    attributes.insert("encryption_family".into(), Value::String(family.into()));
    attributes.insert("reason".into(), Value::String(reason));
    attributes.insert("confidence_score".into(), json!(confidence));
    attributes.insert("score".into(), Value::String("likely_notable".into()));
    attributes.insert(
        "entropy_algorithm".into(),
        Value::String("shannon_byte".into()),
    );
    attributes.insert("entropy_bits_per_byte".into(), json!(entropy.entropy));
    attributes.insert("minimum_entropy".into(), json!(config.minimum_entropy));
    attributes.insert("sampled_bytes".into(), json!(entropy.sampled_bytes));
    attributes.insert("regions_examined".into(), json!(entropy.regions_examined));
    attributes.insert(
        "high_entropy_regions".into(),
        json!(entropy.high_entropy_regions),
    );
    attributes.insert("reported_regions".into(), json!(entropy.reported_regions));
    attributes.insert(
        "whole_file_examined".into(),
        Value::Bool(entropy.sampled_bytes == file_size),
    );
    attributes.insert("decryptability_assessed".into(), Value::Bool(false));
    attributes.insert(
        "interpretation_caveat".into(),
        Value::String(
            "High entropy can also be caused by compression, packing, random data, or secure erasure; no decryption was attempted".into(),
        ),
    );

    Artifact {
        artifact_type: "analysis.encryption_suspected".into(),
        category: "analysis".into(),
        attributes,
        provenance: provenance(
            input,
            "bounded_shannon_entropy",
            entropy.sampled_ranges.clone(),
        ),
        sensitivity: "internal".into(),
    }
}

fn common_attributes(input: &InputMessage, file_size: u64) -> Map<String, Value> {
    let mut attributes = Map::new();
    attributes.insert("source_path".into(), Value::String(source_name(input)));
    if let Some(object_id) = &input.object_id {
        attributes.insert("source_object_id".into(), object_id.clone());
    }
    attributes.insert("file_size".into(), json!(file_size));
    if let Some(mime_type) = source_mime(input) {
        attributes.insert("mime_type".into(), Value::String(mime_type));
    }
    attributes
}

fn provenance(input: &InputMessage, method: &str, ranges: Vec<ByteRange>) -> Provenance {
    Provenance {
        source: source_name(input),
        source_object_id: input.object_id.clone(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        detector_version: DETECTOR_VERSION.into(),
        method: method.into(),
        bytes_examined: ranges.iter().map(|range| range.length).sum(),
        byte_ranges: ranges,
    }
}

fn source_name(input: &InputMessage) -> String {
    for key in ["source_path", "sourcePath", "path"] {
        if let Some(path) = input.metadata.get(key).and_then(Value::as_str) {
            return path.to_owned();
        }
    }
    input
        .staged_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("staged-input")
        .to_owned()
}

fn source_extension(input: &InputMessage) -> Option<String> {
    Path::new(&source_name(input))
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase())
}

fn source_mime(input: &InputMessage) -> Option<String> {
    for key in [
        "mime_type",
        "mimeType",
        "detected_mime_type",
        "detectedMimeType",
    ] {
        if let Some(value) = input.metadata.get(key).and_then(Value::as_str) {
            return Some(value.to_ascii_lowercase());
        }
    }
    for key in ["file_type", "fileType"] {
        if let Some(object) = input.metadata.get(key).and_then(Value::as_object) {
            for mime_key in ["mime_type", "mimeType"] {
                if let Some(value) = object.get(mime_key).and_then(Value::as_str) {
                    return Some(value.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

fn is_specific_nonbinary_mime(mime: &str) -> bool {
    mime != "application/octet-stream"
        && mime != "application/x-empty"
        && !mime.starts_with("application/x-unknown")
}

fn is_known_good(metadata: &Map<String, Value>) -> bool {
    ["known_good", "knownGood"]
        .iter()
        .any(|key| metadata.get(*key).and_then(Value::as_bool) == Some(true))
        || ["known_status", "knownStatus", "known"]
            .iter()
            .filter_map(|key| metadata.get(*key).and_then(Value::as_str))
            .any(|value| {
                matches!(
                    value.to_ascii_lowercase().as_str(),
                    "known" | "known_good" | "known-good"
                )
            })
}

fn is_slack(metadata: &Map<String, Value>) -> bool {
    ["is_slack", "isSlack"]
        .iter()
        .any(|key| metadata.get(*key).and_then(Value::as_bool) == Some(true))
        || metadata
            .get("file_type")
            .and_then(Value::as_str)
            .is_some_and(|value| value.eq_ignore_ascii_case("slack"))
}

fn calibrated_entropy_confidence(entropy: f64, threshold: f64) -> u8 {
    let margin = (entropy - threshold).max(0.0);
    (65.0 + margin * 30.0).round().clamp(65.0, 85.0) as u8
}

fn localized_high_entropy(entropy: &EntropyAnalysis, config: &ParseConfig) -> bool {
    if entropy.regions_examined < 4 || entropy.high_entropy_regions < 4 {
        return false;
    }
    let ratio = entropy.high_entropy_regions as f64 / entropy.regions_examined as f64;
    ratio >= 0.25 && entropy.entropy >= config.minimum_entropy - 0.35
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
    use super::*;
    use serde_json::json;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn input(path: &Path, source: &str) -> InputMessage {
        InputMessage {
            input_id: "test".into(),
            object_id: Some(json!(42)),
            staged_path: path.to_owned(),
            companions: Vec::new(),
            metadata: Map::from_iter([("source_path".into(), json!(source))]),
        }
    }

    #[test]
    fn high_entropy_database_is_suspected_not_confirmed() {
        let mut fixture = NamedTempFile::new().unwrap();
        let bytes: Vec<u8> = (0..65536)
            .map(|index| pseudo_random(index as u64))
            .collect();
        fixture.write_all(&bytes).unwrap();
        let config = ParseConfig::from_json(&json!({
            "minimumEntropy": 7.0,
            "regionBytes": 4096,
            "maxSampleBytes": 65536
        }))
        .unwrap();
        let mut sink = CollectingSink::default();
        let stats = analyze_input(
            &input(fixture.path(), "/evidence/messages.db"),
            &config,
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.suspected, 1);
        assert_eq!(
            sink.artifacts[0].artifact_type,
            "analysis.encryption_suspected"
        );
        assert_eq!(
            sink.artifacts[0].attributes["detection_type"],
            "sqlcipher_candidate"
        );
        assert_eq!(
            sink.artifacts[0].attributes["decryptability_assessed"],
            false
        );
    }

    #[test]
    fn known_compressed_data_is_not_flagged_by_entropy() {
        let mut fixture = NamedTempFile::new().unwrap();
        let mut header = b"PK\x03\x04".to_vec();
        header.resize(30, 0);
        fixture.write_all(&header).unwrap();
        fixture.write_all(&vec![0xa5; 65506]).unwrap();
        let config = ParseConfig::from_json(&json!({
            "minimumEntropy": 6.0,
            "minimumFileSize": 1024,
            "fileSizeMultiple512": true,
            "regionBytes": 4096,
            "maxSampleBytes": 65536
        }))
        .unwrap();
        let mut sink = CollectingSink::default();
        let stats = analyze_input(
            &input(fixture.path(), "/evidence/plain.zip"),
            &config,
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.suppressed_compressed, 1);
        assert!(sink.artifacts.is_empty());
    }

    #[test]
    fn analyze_input_bytes_matches_analyze_input() {
        let mut fixture = NamedTempFile::new().unwrap();
        let bytes: Vec<u8> = (0..131_072)
            .map(|index| pseudo_random(index as u64))
            .collect();
        fixture.write_all(&bytes).unwrap();
        let config = ParseConfig::from_json(&json!({
            "minimumEntropy": 7.0,
            "regionBytes": 4096,
            "maxSampleBytes": 65536
        }))
        .unwrap();
        let msg = input(fixture.path(), "/evidence/vault.bin");
        let mut file_sink = CollectingSink::default();
        let file_stats =
            analyze_input(&msg, &config, &AtomicBool::new(false), &mut file_sink).unwrap();
        let mut mem_sink = CollectingSink::default();
        let mem_stats =
            analyze_input_bytes(&msg, &bytes, &config, &AtomicBool::new(false), &mut mem_sink)
                .unwrap();
        assert_eq!(
            serde_json::to_value(&file_stats).unwrap(),
            serde_json::to_value(&mem_stats).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&file_sink.artifacts).unwrap(),
            serde_json::to_value(&mem_sink.artifacts).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&file_sink.warnings).unwrap(),
            serde_json::to_value(&mem_sink.warnings).unwrap()
        );
    }

    fn pseudo_random(mut value: u64) -> u8 {
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        (value >> 11) as u8
    }
}
