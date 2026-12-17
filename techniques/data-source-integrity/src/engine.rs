use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
    sync::atomic::{AtomicBool, Ordering},
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    checkpoint::{checkpoint_payload, load_checkpoint, remove_checkpoint, save_checkpoint},
    config::{ExpectedHash, HashAlgorithm, IntegrityConfig, parse_expected_hashes},
    hashers::HasherBundle,
    model::{
        Artifact, InputMessage, PLUGIN_VERSION, ParseStats, PluginError, Provenance, TECHNIQUE_ID,
        Warning, metadata_string, source_name,
    },
    segments::{SegmentSet, resolve_segments, verify_segments_unchanged},
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
    fn checkpoint(
        &mut self,
        _completed: u64,
        _total: u64,
        _checkpoint_id: &str,
        _resumable: bool,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress_messages: Vec<(u64, Option<u64>, String)>,
    pub checkpoints: Vec<(u64, u64, String, bool)>,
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
        self.progress_messages
            .push((completed, total, message.to_owned()));
        Ok(())
    }

    fn checkpoint(
        &mut self,
        completed: u64,
        total: u64,
        checkpoint_id: &str,
        resumable: bool,
    ) -> Result<(), PluginError> {
        self.checkpoints
            .push((completed, total, checkpoint_id.to_owned(), resumable));
        Ok(())
    }
}

struct HashOutcome {
    values: BTreeMap<HashAlgorithm, String>,
    resumed: bool,
}

pub fn analyze_input(
    input: &InputMessage,
    config: &IntegrityConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let segments = resolve_segments(input, config.max_input_bytes)?;
    if let Some(path) = &config.checkpoint_path {
        ensure_checkpoint_is_not_evidence(path, &segments)?;
    }
    let source = source_name(input);
    let hash_scope = hash_scope(input, &segments)?;
    let expected = expected_hashes(input, config)?;

    if segments.ordering == "ewf_suffix" && hash_scope != "logical_data_source" {
        sink.warning(Warning {
            code: "EWF_CONTAINER_HASH_SCOPE".into(),
            message: "EWF segment files are being hashed as concatenated container bytes; embedded acquisition hashes normally describe the logical image stream".into(),
        })?;
    }

    let outcome = hash_segments(&segments, &source, &hash_scope, config, cancelled, sink)?;
    let mut stats = ParseStats {
        bytes_hashed: segments.total_bytes,
        segment_count: segments.segments.len(),
        resumed_from_checkpoint: outcome.resumed,
        ..ParseStats::default()
    };
    let mut statuses = BTreeMap::new();
    for algorithm in &config.algorithms {
        let computed = outcome
            .values
            .get(algorithm)
            .expect("enabled algorithm has a calculated value");
        match expected.get(algorithm) {
            Some(expected) if config.verify_existing => {
                let passed = computed == &expected.value;
                let status = if passed { "pass" } else { "fail" };
                statuses.insert(*algorithm, status);
                if passed {
                    stats.verification_passed += 1;
                } else {
                    stats.verification_failed += 1;
                }
                if !passed || config.emit_pass_results {
                    sink.artifact(integrity_artifact(
                        input,
                        &segments,
                        &hash_scope,
                        *algorithm,
                        computed,
                        Some(expected),
                        status,
                    ))?;
                    stats.record("analysis.data_source_integrity");
                }
            }
            Some(_) => {
                statuses.insert(*algorithm, "not_verified");
                sink.warning(Warning {
                    code: "VERIFICATION_DISABLED".into(),
                    message: format!(
                        "an expected {} hash was supplied, but verifyExisting is disabled",
                        algorithm.display_name()
                    ),
                })?;
                stats.warnings += 1;
            }
            None => {
                statuses.insert(*algorithm, "missing_expected");
                stats.expected_hashes_missing += 1;
                if config.emit_missing_results {
                    sink.artifact(integrity_artifact(
                        input,
                        &segments,
                        &hash_scope,
                        *algorithm,
                        computed,
                        None,
                        "missing_expected",
                    ))?;
                    stats.record("analysis.data_source_integrity");
                }
            }
        }
    }

    sink.artifact(hash_artifact(
        input,
        &segments,
        &hash_scope,
        &outcome.values,
        &expected,
        &statuses,
        outcome.resumed,
        config.calculate_missing,
    ))?;
    stats.record("data_source.hash");

    if let Some(path) = &config.checkpoint_path
        && config.remove_checkpoint_on_success
    {
        remove_checkpoint(path)?;
    }
    Ok(stats)
}

fn hash_segments(
    segments: &SegmentSet,
    source: &str,
    hash_scope: &str,
    config: &IntegrityConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<HashOutcome, PluginError> {
    let resume = if config.resume_from_checkpoint {
        config
            .checkpoint_path
            .as_deref()
            .map(|path| load_checkpoint(path, source, hash_scope, &config.algorithms, segments))
            .transpose()?
            .flatten()
    } else {
        None
    };
    let (mut hashers, mut completed, start_segment, mut start_offset, resumed) =
        if let Some(resume) = resume {
            sink.progress(
                resume.completed_bytes,
                Some(segments.total_bytes),
                "Resuming integrity calculation from a verified private checkpoint",
            )?;
            (
                HasherBundle::deserialize(&config.algorithms, &resume.hashers)?,
                resume.completed_bytes,
                resume.segment_index,
                resume.segment_offset,
                true,
            )
        } else {
            (HasherBundle::new(&config.algorithms), 0, 0, 0, false)
        };
    let mut next_progress = completed.saturating_add(config.progress_bytes);
    let mut next_checkpoint = completed.saturating_add(config.checkpoint_bytes);
    let mut buffer = vec![0_u8; config.read_buffer_bytes];

    for segment_index in start_segment..segments.segments.len() {
        let segment = &segments.segments[segment_index];
        let mut file = File::open(&segment.path)?;
        let offset = if segment_index == start_segment {
            start_offset
        } else {
            0
        };
        if offset > 0 {
            file.seek(SeekFrom::Start(offset))?;
        }
        let mut segment_offset = offset;
        loop {
            if cancelled.load(Ordering::Relaxed) {
                persist_checkpoint(
                    segments,
                    source,
                    hash_scope,
                    config,
                    &hashers,
                    completed,
                    segment_index,
                    segment_offset,
                    sink,
                )?;
                return Err(PluginError::Cancelled);
            }
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hashers.update(&buffer[..read]);
            completed = completed.saturating_add(read as u64);
            segment_offset = segment_offset.saturating_add(read as u64);
            if completed >= next_progress {
                sink.progress(
                    completed,
                    Some(segments.total_bytes),
                    &format!(
                        "Calculating data-source integrity hashes (segment {}/{})",
                        segment_index + 1,
                        segments.segments.len()
                    ),
                )?;
                next_progress = completed.saturating_add(config.progress_bytes);
            }
            if completed >= next_checkpoint && config.checkpoint_path.is_some() {
                persist_checkpoint(
                    segments,
                    source,
                    hash_scope,
                    config,
                    &hashers,
                    completed,
                    segment_index,
                    segment_offset,
                    sink,
                )?;
                next_checkpoint = completed.saturating_add(config.checkpoint_bytes);
            }
        }
        start_offset = 0;
    }
    if completed != segments.total_bytes {
        return Err(PluginError::UnsupportedInput(format!(
            "segment sizes changed while hashing (expected {}, read {completed})",
            segments.total_bytes
        )));
    }
    verify_segments_unchanged(segments)?;
    if config.checkpoint_path.is_some() {
        persist_checkpoint(
            segments,
            source,
            hash_scope,
            config,
            &hashers,
            completed,
            segments.segments.len(),
            0,
            sink,
        )?;
    }
    Ok(HashOutcome {
        values: hashers.finalize(),
        resumed,
    })
}

#[allow(clippy::too_many_arguments)]
fn persist_checkpoint(
    segments: &SegmentSet,
    source: &str,
    hash_scope: &str,
    config: &IntegrityConfig,
    hashers: &HasherBundle,
    completed: u64,
    segment_index: usize,
    segment_offset: u64,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let Some(path) = &config.checkpoint_path else {
        return Ok(());
    };
    let payload = checkpoint_payload(
        source,
        hash_scope,
        &config.algorithms,
        segments,
        completed,
        segment_index,
        segment_offset,
        hashers.serialize(),
    );
    let checkpoint_id = save_checkpoint(path, payload)?;
    sink.checkpoint(completed, segments.total_bytes, &checkpoint_id, true)
}

fn ensure_checkpoint_is_not_evidence(
    checkpoint: &std::path::Path,
    segments: &SegmentSet,
) -> Result<(), PluginError> {
    let checkpoint_metadata = match std::fs::metadata(checkpoint) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let checkpoint_absolute = if checkpoint_metadata.is_some() {
        std::fs::canonicalize(checkpoint)?
    } else {
        let parent = checkpoint
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::canonicalize(parent)?.join(checkpoint.file_name().ok_or_else(|| {
            PluginError::InvalidConfiguration("checkpointPath must identify a file".into())
        })?)
    };
    #[cfg(unix)]
    let checkpoint_identity = checkpoint_metadata.as_ref().map(|metadata| {
        use std::os::unix::fs::MetadataExt;
        (metadata.dev(), metadata.ino())
    });
    for segment in &segments.segments {
        if std::fs::canonicalize(&segment.path)? == checkpoint_absolute {
            return Err(PluginError::InvalidConfiguration(
                "checkpointPath must not refer to an evidence segment".into(),
            ));
        }
        #[cfg(unix)]
        if let Some((checkpoint_dev, checkpoint_ino)) = checkpoint_identity {
            if segment.device == Some(checkpoint_dev) && segment.inode == Some(checkpoint_ino) {
                return Err(PluginError::InvalidConfiguration(
                    "checkpointPath must not be a hard link to evidence".into(),
                ));
            }
        }
    }
    Ok(())
}

fn expected_hashes(
    input: &InputMessage,
    config: &IntegrityConfig,
) -> Result<BTreeMap<HashAlgorithm, ExpectedHash>, PluginError> {
    let mut expected = config.expected_hashes.clone();
    let default_source = metadata_string(
        &input.metadata,
        &["expected_hash_source", "expectedHashSource"],
    )
    .filter(|value| !value.is_empty())
    .unwrap_or_else(|| "data_source_metadata".into());
    for (keys, source) in [
        (
            ["expected_hashes", "expectedHashes"],
            default_source.as_str(),
        ),
        (
            ["acquisition_hashes", "acquisitionHashes"],
            "acquisition_metadata",
        ),
    ] {
        if let Some(value) = keys.iter().find_map(|key| input.metadata.get(*key)) {
            merge_expected(&mut expected, parse_expected_hashes(value, source)?)?;
        }
    }
    let mut direct = Map::new();
    for algorithm in HashAlgorithm::ALL {
        for key in [algorithm.name(), algorithm.display_name()] {
            if let Some(value) = input.metadata.get(key) {
                direct.insert(algorithm.name().into(), value.clone());
                break;
            }
        }
    }
    if !direct.is_empty() {
        merge_expected(
            &mut expected,
            parse_expected_hashes(&Value::Object(direct), &default_source)?,
        )?;
    }
    for algorithm in expected.keys() {
        if !config.algorithms.contains(algorithm) {
            return Err(PluginError::InvalidExpectedHash(format!(
                "input metadata supplied {} but that algorithm is disabled",
                algorithm.display_name()
            )));
        }
    }
    Ok(expected)
}

fn merge_expected(
    existing: &mut BTreeMap<HashAlgorithm, ExpectedHash>,
    additional: BTreeMap<HashAlgorithm, ExpectedHash>,
) -> Result<(), PluginError> {
    for (algorithm, incoming) in additional {
        if let Some(current) = existing.get(&algorithm) {
            if current.value != incoming.value {
                return Err(PluginError::ExpectedHashConflict {
                    algorithm: algorithm.display_name().into(),
                    details: format!(
                        "{} and {} provide different values",
                        current.source, incoming.source
                    ),
                });
            }
        } else {
            existing.insert(algorithm, incoming);
        }
    }
    Ok(())
}

fn hash_scope(input: &InputMessage, segments: &SegmentSet) -> Result<String, PluginError> {
    let explicit = metadata_string(&input.metadata, &["hash_scope", "hashScope"]);
    let scope = explicit.unwrap_or_else(|| {
        if segments.ordering == "ewf_suffix" {
            "container_segments".into()
        } else if segments.segments.len() == 1 {
            "logical_data_source".into()
        } else {
            "concatenated_segments".into()
        }
    });
    match scope.as_str() {
        "logical_data_source" | "concatenated_segments" | "container_segments" => Ok(scope),
        _ => Err(PluginError::UnsupportedInput(format!(
            "unsupported hash scope {scope:?}"
        ))),
    }
}

fn hash_artifact(
    input: &InputMessage,
    segments: &SegmentSet,
    hash_scope: &str,
    values: &BTreeMap<HashAlgorithm, String>,
    expected: &BTreeMap<HashAlgorithm, ExpectedHash>,
    statuses: &BTreeMap<HashAlgorithm, &str>,
    resumed: bool,
    calculate_missing: bool,
) -> Artifact {
    let mut attributes = common_attributes(input, segments, hash_scope);
    attributes.insert(
        "hashes".into(),
        Value::Object(
            values
                .iter()
                .map(|(algorithm, value)| (algorithm.name().into(), Value::String(value.clone())))
                .collect(),
        ),
    );
    attributes.insert(
        "verification_status".into(),
        Value::String(aggregate_status(statuses).into()),
    );
    attributes.insert("resumed_from_checkpoint".into(), Value::Bool(resumed));
    attributes.insert(
        "calculated_missing_hashes".into(),
        Value::Bool(calculate_missing && expected.len() < values.len()),
    );
    attributes.insert(
        "segment_manifest_sha256".into(),
        Value::String(segment_manifest_digest(segments)),
    );
    if segments.segments.len() <= 1024 {
        attributes.insert(
            "segments".into(),
            Value::Array(
                segments
                    .segments
                    .iter()
                    .enumerate()
                    .map(|(index, segment)| {
                        json!({
                            "ordinal":index + 1,
                            "source":segment.source_name,
                            "size":segment.size
                        })
                    })
                    .collect(),
            ),
        );
    } else {
        attributes.insert("segment_list_truncated".into(), Value::Bool(true));
    }
    Artifact {
        artifact_type: "data_source.hash".into(),
        category: "data".into(),
        timestamp: None,
        attributes,
        provenance: provenance(input, segments, hash_scope),
        sensitivity: "internal".into(),
    }
}

fn integrity_artifact(
    input: &InputMessage,
    segments: &SegmentSet,
    hash_scope: &str,
    algorithm: HashAlgorithm,
    computed: &str,
    expected: Option<&ExpectedHash>,
    status: &str,
) -> Artifact {
    let mut attributes = common_attributes(input, segments, hash_scope);
    attributes.insert("algorithm".into(), Value::String(algorithm.name().into()));
    attributes.insert("status".into(), Value::String(status.into()));
    attributes.insert("computed_hash".into(), Value::String(computed.into()));
    attributes.insert("notable".into(), Value::Bool(status == "fail"));
    if let Some(expected) = expected {
        attributes.insert(
            "expected_hash".into(),
            Value::String(expected.value.clone()),
        );
        attributes.insert(
            "expected_hash_source".into(),
            Value::String(expected.source.clone()),
        );
    } else {
        attributes.insert("expected_hash".into(), Value::Null);
        attributes.insert("expected_hash_source".into(), Value::Null);
    }
    Artifact {
        artifact_type: "analysis.data_source_integrity".into(),
        category: "analysis".into(),
        timestamp: None,
        attributes,
        provenance: provenance(input, segments, hash_scope),
        sensitivity: "internal".into(),
    }
}

fn common_attributes(
    input: &InputMessage,
    segments: &SegmentSet,
    hash_scope: &str,
) -> Map<String, Value> {
    let mut attributes = Map::new();
    attributes.insert("source_path".into(), Value::String(source_name(input)));
    if let Some(object_id) = &input.object_id {
        attributes.insert("source_object_id".into(), object_id.clone());
    }
    attributes.insert("size".into(), Value::from(segments.total_bytes));
    attributes.insert(
        "segment_count".into(),
        Value::from(segments.segments.len() as u64),
    );
    attributes.insert(
        "segment_ordering".into(),
        Value::String(segments.ordering.clone()),
    );
    attributes.insert("hash_scope".into(), Value::String(hash_scope.into()));
    attributes
}

fn provenance(input: &InputMessage, segments: &SegmentSet, hash_scope: &str) -> Provenance {
    Provenance {
        source: source_name(input),
        byte_offset: 0,
        byte_length: segments.total_bytes,
        parser: TECHNIQUE_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        segment_count: segments.segments.len(),
        hash_scope: hash_scope.into(),
    }
}

fn aggregate_status(statuses: &BTreeMap<HashAlgorithm, &str>) -> &'static str {
    if statuses.values().any(|status| *status == "fail") {
        "fail"
    } else if statuses.values().all(|status| *status == "pass") {
        "pass"
    } else if statuses
        .values()
        .all(|status| *status == "missing_expected")
    {
        "missing_expected"
    } else {
        "partial"
    }
}

fn segment_manifest_digest(segments: &SegmentSet) -> String {
    let mut hasher = Sha256::new();
    for (index, segment) in segments.segments.iter().enumerate() {
        hasher.update((index as u64).to_le_bytes());
        hasher.update((segment.source_name.len() as u64).to_le_bytes());
        hasher.update(segment.source_name.as_bytes());
        hasher.update(segment.size.to_le_bytes());
    }
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        sync::atomic::{AtomicBool, Ordering},
    };

    use serde_json::{Map, Value, json};
    use sha2::{Digest, Sha256};
    use tempfile::tempdir;

    use crate::{InputMessage, IntegrityConfig};

    use super::{CollectingSink, analyze_input};

    fn input(path: std::path::PathBuf) -> InputMessage {
        let mut metadata = Map::new();
        metadata.insert(
            "source_path".into(),
            Value::String("/evidence/disk.raw".into()),
        );
        InputMessage {
            input_id: "disk".into(),
            object_id: Some(Value::String("source-1".into())),
            staged_path: path,
            companions: Vec::new(),
            metadata,
        }
    }

    #[test]
    fn emits_pass_fail_and_missing_results() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("disk.raw");
        fs::write(&path, b"hello world").unwrap();
        let config = IntegrityConfig::from_json(&json!({
            "expectedHashes":{
                "md5":"5eb63bbbe01eeed093cb22bb8f5acdc3",
                "sha1":"0000000000000000000000000000000000000000"
            }
        }))
        .unwrap();
        let mut sink = CollectingSink::default();
        let stats =
            analyze_input(&input(path), &config, &AtomicBool::new(false), &mut sink).unwrap();
        assert_eq!(stats.verification_passed, 1);
        assert_eq!(stats.verification_failed, 1);
        assert_eq!(stats.expected_hashes_missing, 1);
        assert_eq!(sink.artifacts.len(), 4);
        assert!(sink.artifacts.iter().any(|artifact| {
            artifact.artifact_type == "analysis.data_source_integrity"
                && artifact.attributes["status"] == "pass"
        }));
        assert!(sink.artifacts.iter().any(|artifact| {
            artifact.artifact_type == "analysis.data_source_integrity"
                && artifact.attributes["status"] == "fail"
                && artifact.attributes["notable"] == true
        }));
        assert!(sink.artifacts.iter().any(|artifact| {
            artifact.artifact_type == "analysis.data_source_integrity"
                && artifact.attributes["status"] == "missing_expected"
        }));
    }

    #[test]
    fn hashes_split_images_in_suffix_order() {
        let directory = tempdir().unwrap();
        let first = directory.path().join("disk.001");
        let second = directory.path().join("disk.002");
        let third = directory.path().join("disk.003");
        fs::write(&first, b"hello ").unwrap();
        fs::write(&second, b"forensic ").unwrap();
        fs::write(&third, b"world").unwrap();
        let mut split = input(second);
        split.companions = vec![third, first];
        let config = IntegrityConfig::default();
        let mut sink = CollectingSink::default();
        analyze_input(&split, &config, &AtomicBool::new(false), &mut sink).unwrap();
        let hash = sink
            .artifacts
            .iter()
            .find(|artifact| artifact.artifact_type == "data_source.hash")
            .unwrap();
        assert_eq!(
            hash.attributes["hashes"]["sha256"],
            "9836e30efa1910f25dffa2908852fd823db8a2d557c2320f76ea66d3909b14ce"
        );
        assert_eq!(hash.attributes["segment_ordering"], "numeric_suffix");
    }

    struct CancellingSink<'a> {
        inner: CollectingSink,
        cancelled: &'a AtomicBool,
    }

    impl crate::ArtifactSink for CancellingSink<'_> {
        fn artifact(&mut self, artifact: crate::Artifact) -> Result<(), crate::PluginError> {
            self.inner.artifact(artifact)
        }
        fn warning(&mut self, warning: crate::Warning) -> Result<(), crate::PluginError> {
            self.inner.warning(warning)
        }
        fn checkpoint(
            &mut self,
            completed: u64,
            total: u64,
            checkpoint_id: &str,
            resumable: bool,
        ) -> Result<(), crate::PluginError> {
            self.inner
                .checkpoint(completed, total, checkpoint_id, resumable)?;
            self.cancelled.store(true, Ordering::Relaxed);
            Ok(())
        }
    }

    #[test]
    fn checkpoint_can_never_overwrite_evidence() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("disk.raw");
        fs::write(&path, b"immutable evidence").unwrap();
        let config = IntegrityConfig::from_json(&json!({
            "checkpointPath":path,
            "checkpointBytes":4096,
            "progressBytes":4096
        }))
        .unwrap();
        let mut sink = CollectingSink::default();
        let error = analyze_input(
            &input(path.clone()),
            &config,
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap_err();
        assert_eq!(error.code(), "INVALID_CONFIGURATION");
        assert_eq!(fs::read(path).unwrap(), b"immutable evidence");
    }

    #[test]
    fn checkpoint_resumes_without_rehashing_prefix() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("disk.raw");
        let bytes = (0..131_072_u32)
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        fs::write(&path, &bytes).unwrap();
        let checkpoint = directory.path().join("integrity.checkpoint");
        let config = IntegrityConfig::from_json(&json!({
            "checkpointPath":checkpoint,
            "checkpointBytes":4096,
            "progressBytes":4096,
            "readBufferBytes":4096,
            "removeCheckpointOnSuccess":false
        }))
        .unwrap();
        let cancelled = AtomicBool::new(false);
        let mut first = CancellingSink {
            inner: CollectingSink::default(),
            cancelled: &cancelled,
        };
        let result = analyze_input(&input(path.clone()), &config, &cancelled, &mut first);
        assert!(matches!(result, Err(crate::PluginError::Cancelled)));
        assert!(checkpoint.exists());

        let mut second = CollectingSink::default();
        let stats =
            analyze_input(&input(path), &config, &AtomicBool::new(false), &mut second).unwrap();
        assert!(stats.resumed_from_checkpoint);
        let hash = second
            .artifacts
            .iter()
            .find(|artifact| artifact.artifact_type == "data_source.hash")
            .unwrap();
        assert_eq!(
            hash.attributes["hashes"]["sha256"],
            hex::encode(Sha256::digest(&bytes))
        );
    }
}
