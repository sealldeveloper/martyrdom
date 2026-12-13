use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufReader, Read},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use md5::Md5;
use serde_json::{Map, Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::{
    catalog::{DigestValue, EntryLocator, HashCatalog},
    config::{HashAlgorithm, HashLookupConfig, HashSetKind},
    model::{Artifact, InputMessage, ParseStats, PluginError, Warning, provenance, source_name},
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
    fn artifact_batch(&mut self, artifacts: Vec<Artifact>) -> Result<(), PluginError> {
        for artifact in artifacts {
            self.artifact(artifact)?;
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress_messages: Vec<(u64, Option<u64>, String)>,
    pub batch_sizes: Vec<usize>,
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

    fn artifact_batch(&mut self, artifacts: Vec<Artifact>) -> Result<(), PluginError> {
        self.batch_sizes.push(artifacts.len());
        self.artifacts.extend(artifacts);
        Ok(())
    }
}

#[derive(Debug)]
struct ComputedHashes {
    values: BTreeMap<HashAlgorithm, DigestValue>,
    bytes: u64,
}

#[derive(Debug)]
struct AggregatedHit {
    set_index: usize,
    matches: BTreeMap<HashAlgorithm, MatchedDigest>,
}

#[derive(Debug, Clone)]
struct MatchedDigest {
    hex: String,
    locator: EntryLocator,
    comment: Option<String>,
}

struct LookupOutcome {
    emitted: BTreeMap<usize, AggregatedHit>,
    total_hits: usize,
    known_status: &'static str,
    truncated: bool,
}

pub fn analyze_input(
    input: &InputMessage,
    config: &HashLookupConfig,
    catalog: &HashCatalog,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled.as_ref())?;
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if !metadata.file_type().is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "input {:?} is not a regular file",
            input.input_id
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }

    let computed = hash_file(input, config, cancelled.as_ref(), sink)?;
    let lookup = lookup_hits(&computed, config, catalog);
    let mut artifacts =
        Vec::with_capacity(lookup.emitted.len() + usize::from(config.emit_hash_artifact));
    if config.emit_hash_artifact {
        artifacts.push(hash_artifact(
            input,
            &computed,
            &lookup.emitted,
            lookup.total_hits,
            catalog,
            lookup.known_status,
        ));
    }
    for hit in lookup.emitted.values() {
        artifacts.push(hit_artifact(input, &computed, hit, catalog));
    }

    let artifact_count = artifacts.len();
    for batch in artifacts.chunks(config.artifact_batch_size) {
        check_cancelled(cancelled.as_ref())?;
        sink.artifact_batch(batch.to_vec())?;
    }

    let mut stats = ParseStats {
        artifacts: 0,
        warnings: 0,
        bytes_hashed: computed.bytes,
        hash_set_hits: lookup.total_hits as u64,
        known_status: lookup.known_status.into(),
        records: BTreeMap::new(),
    };
    if config.emit_hash_artifact {
        stats.record("file.hash");
    }
    for _ in &lookup.emitted {
        stats.record("analysis.hash_set_hit");
    }
    debug_assert_eq!(stats.artifacts as usize, artifact_count);

    if lookup.truncated {
        sink.warning(Warning {
            code: "HASH_SET_HIT_LIMIT".into(),
            message: format!(
                "hash-set hits were truncated at the configured limit of {}",
                config.max_hits_per_input
            ),
        })?;
        stats.warnings += 1;
    }
    Ok(stats)
}

fn hash_file(
    input: &InputMessage,
    config: &HashLookupConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ComputedHashes, PluginError> {
    let total = fs::metadata(&input.staged_path)?.len();
    let file = File::open(&input.staged_path)?;
    let mut reader = BufReader::with_capacity(config.read_buffer_bytes, file);
    let mut buffer = vec![0_u8; config.read_buffer_bytes];
    let algorithms = config.algorithms.iter().copied().collect::<BTreeSet<_>>();
    let mut md5 = algorithms.contains(&HashAlgorithm::Md5).then(Md5::new);
    let mut sha1 = algorithms.contains(&HashAlgorithm::Sha1).then(Sha1::new);
    let mut sha256 = algorithms
        .contains(&HashAlgorithm::Sha256)
        .then(Sha256::new);
    let progress_message = format!(
        "Calculating {}",
        algorithms
            .iter()
            .map(|algorithm| match algorithm {
                HashAlgorithm::Md5 => "MD5",
                HashAlgorithm::Sha1 => "SHA-1",
                HashAlgorithm::Sha256 => "SHA-256",
            })
            .collect::<Vec<_>>()
            .join(", ")
    );
    let mut completed = 0_u64;
    let mut next_progress = config.progress_bytes;

    loop {
        check_cancelled(cancelled)?;
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        completed = completed.saturating_add(read as u64);
        if completed > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: completed,
                limit: config.max_input_bytes,
            });
        }
        if let Some(hasher) = &mut md5 {
            hasher.update(&buffer[..read]);
        }
        if let Some(hasher) = &mut sha1 {
            hasher.update(&buffer[..read]);
        }
        if let Some(hasher) = &mut sha256 {
            hasher.update(&buffer[..read]);
        }
        if completed >= next_progress {
            sink.progress(completed, Some(total), &progress_message)?;
            next_progress = completed.saturating_add(config.progress_bytes);
        }
    }

    let mut values = BTreeMap::new();
    if let Some(hasher) = md5 {
        let digest = hasher.finalize();
        values.insert(
            HashAlgorithm::Md5,
            DigestValue::from_bytes(HashAlgorithm::Md5, &digest).expect("MD5 length"),
        );
    }
    if let Some(hasher) = sha1 {
        let digest = hasher.finalize();
        values.insert(
            HashAlgorithm::Sha1,
            DigestValue::from_bytes(HashAlgorithm::Sha1, &digest).expect("SHA-1 length"),
        );
    }
    if let Some(hasher) = sha256 {
        let digest = hasher.finalize();
        values.insert(
            HashAlgorithm::Sha256,
            DigestValue::from_bytes(HashAlgorithm::Sha256, &digest).expect("SHA-256 length"),
        );
    }
    Ok(ComputedHashes {
        values,
        bytes: completed,
    })
}

fn lookup_hits(
    computed: &ComputedHashes,
    config: &HashLookupConfig,
    catalog: &HashCatalog,
) -> LookupOutcome {
    // A run accepts at most 128 sets, so collecting all matching set identities is
    // bounded. We inspect every match before applying the output limit to ensure a
    // truncated result can never hide a notable classification behind known-good
    // sets that happened to sort first.
    let mut all_hits = BTreeMap::<usize, AggregatedHit>::new();
    for digest in computed.values.values() {
        for entry in catalog.matches(digest) {
            all_hits
                .entry(entry.set_index)
                .or_insert_with(|| AggregatedHit {
                    set_index: entry.set_index,
                    matches: BTreeMap::new(),
                })
                .matches
                .entry(digest.algorithm)
                .or_insert_with(|| MatchedDigest {
                    hex: digest.hex(),
                    locator: entry.locator.clone(),
                    comment: entry.comment.clone(),
                });
        }
    }
    let total_hits = all_hits.len();
    let known_status = all_hits
        .values()
        .map(|hit| catalog.set(hit.set_index).kind())
        .max_by_key(|kind| kind.rank())
        .map(HashSetKind::known_status)
        .unwrap_or("unknown");
    let truncated = total_hits > config.max_hits_per_input;
    if truncated {
        let mut ranked = all_hits.into_values().collect::<Vec<_>>();
        ranked.sort_by_key(|hit| {
            (
                std::cmp::Reverse(catalog.set(hit.set_index).kind().rank()),
                hit.set_index,
            )
        });
        ranked.truncate(config.max_hits_per_input);
        all_hits = ranked.into_iter().map(|hit| (hit.set_index, hit)).collect();
    }
    LookupOutcome {
        emitted: all_hits,
        total_hits,
        known_status,
        truncated,
    }
}

fn hash_artifact(
    input: &InputMessage,
    computed: &ComputedHashes,
    hits: &BTreeMap<usize, AggregatedHit>,
    total_hits: usize,
    catalog: &HashCatalog,
    known_status: &str,
) -> Artifact {
    let mut attributes = common_source_attributes(input);
    for (algorithm, digest) in &computed.values {
        attributes.insert(algorithm.name().into(), Value::String(digest.hex()));
    }
    attributes.insert("size".into(), Value::from(computed.bytes));
    attributes.insert("known_status".into(), Value::String(known_status.into()));
    attributes.insert("hash_set_hit_count".into(), Value::from(total_hits as u64));
    attributes.insert(
        "emitted_hash_set_hit_count".into(),
        Value::from(hits.len() as u64),
    );
    attributes.insert(
        "matched_hash_sets".into(),
        Value::Array(
            hits.values()
                .map(|hit| Value::String(catalog.set(hit.set_index).name.clone()))
                .collect(),
        ),
    );
    Artifact {
        artifact_type: "file.hash".into(),
        category: "data".into(),
        timestamp: None,
        attributes,
        provenance: provenance(input, computed.bytes),
        sensitivity: "internal".into(),
    }
}

fn hit_artifact(
    input: &InputMessage,
    computed: &ComputedHashes,
    hit: &AggregatedHit,
    catalog: &HashCatalog,
) -> Artifact {
    let descriptor = catalog.set(hit.set_index);
    let kind = descriptor.kind();
    let mut algorithms = Vec::new();
    let mut entry_references = Vec::new();
    let mut comment = None;
    for (algorithm, matched) in &hit.matches {
        algorithms.push(json!({"algorithm":algorithm.name(), "hash":matched.hex}));
        entry_references.push(Value::String(matched.locator.display()));
        if comment.is_none() {
            comment = matched.comment.clone();
        }
    }
    let primary = hit.matches.iter().next().expect("hit has a matched digest");
    let mut set = Map::new();
    set.insert("id".into(), Value::String(descriptor.id.clone()));
    set.insert("name".into(), Value::String(descriptor.name.clone()));
    set.insert("type".into(), Value::String(descriptor.kind.name().into()));
    set.insert("format".into(), Value::String(descriptor.format.clone()));
    set.insert(
        "content_sha256".into(),
        Value::String(descriptor.content_sha256.clone()),
    );
    set.insert("entry_count".into(), Value::from(descriptor.entry_count));
    if let Some(version) = &descriptor.version {
        set.insert("version".into(), Value::String(version.clone()));
    }
    if let Some(organization) = &descriptor.source_organization {
        set.insert(
            "source_organization".into(),
            Value::String(organization.clone()),
        );
    }
    set.insert("entry_references".into(), Value::Array(entry_references));

    let mut attributes = common_source_attributes(input);
    attributes.insert(
        "known_status".into(),
        Value::String(kind.known_status().into()),
    );
    attributes.insert("notable".into(), Value::Bool(kind == HashSetKind::KnownBad));
    attributes.insert(
        "hash_algorithm".into(),
        Value::String(primary.0.name().into()),
    );
    attributes.insert("hash_value".into(), Value::String(primary.1.hex.clone()));
    attributes.insert("matched_algorithms".into(), Value::Array(algorithms));
    attributes.insert("hash_set".into(), Value::Object(set));
    if let Some(comment) = comment {
        attributes.insert("comment".into(), Value::String(comment));
    }
    let sensitivity = if attributes.contains_key("comment") {
        "private"
    } else {
        "internal"
    };

    Artifact {
        artifact_type: "analysis.hash_set_hit".into(),
        category: "analysis".into(),
        timestamp: None,
        attributes,
        provenance: provenance(input, computed.bytes),
        sensitivity: sensitivity.into(),
    }
}

fn common_source_attributes(input: &InputMessage) -> Map<String, Value> {
    let mut attributes = Map::new();
    attributes.insert("source_path".into(), Value::String(source_name(input)));
    if let Some(object_id) = &input.object_id {
        attributes.insert("source_object_id".into(), object_id.clone());
    }
    attributes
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
    use std::{
        path::PathBuf,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };

    use serde_json::{Map, Value, json};
    use tempfile::tempdir;

    use crate::{HashCatalog, HashLookupConfig, InputMessage};

    use super::{CollectingSink, analyze_input};

    fn input(path: PathBuf) -> InputMessage {
        let mut metadata = Map::new();
        metadata.insert(
            "source_path".into(),
            Value::String("/evidence/Documents/sample.bin".into()),
        );
        InputMessage {
            input_id: "sample".into(),
            object_id: Some(Value::String("file-1".into())),
            staged_path: path,
            companions: Vec::new(),
            metadata,
        }
    }

    #[test]
    fn hashes_all_algorithms_and_gives_notable_precedence() {
        let directory = tempdir().unwrap();
        let evidence = directory.path().join("sample.bin");
        std::fs::write(&evidence, b"hello forensic world\n").unwrap();
        let known = directory.path().join("known.txt");
        std::fs::write(&known, "41cbb8d07cf20159a6a4b29849c91f8e,ordinary\n").unwrap();
        let notable = directory.path().join("notable.csv");
        std::fs::write(
            &notable,
            "SHA-1,MD5,FileName\nbf3fa0fa1562400bded16f116a4159402726516b,41cbb8d07cf20159a6a4b29849c91f8e,SECRET_NAME.exe\n",
        )
        .unwrap();
        let config = HashLookupConfig::from_json(&json!({
            "includeComments":false,
            "artifactBatchSize":2,
            "hashSets":[
                {"path":known,"name":"Known","type":"known_good"},
                {"path":notable,"name":"Notable","type":"known_bad","format":"nsrl"}
            ]
        }))
        .unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let (catalog, _) = HashCatalog::load(&config, cancelled.clone()).unwrap();
        let mut sink = CollectingSink::default();
        let stats =
            analyze_input(&input(evidence), &config, &catalog, cancelled, &mut sink).unwrap();
        assert_eq!(stats.known_status, "notable");
        assert_eq!(stats.hash_set_hits, 2);
        assert_eq!(
            sink.artifacts[0].attributes["md5"],
            "41cbb8d07cf20159a6a4b29849c91f8e"
        );
        assert_eq!(
            sink.artifacts[0].attributes["sha1"],
            "bf3fa0fa1562400bded16f116a4159402726516b"
        );
        assert_eq!(
            sink.artifacts[0].attributes["sha256"],
            "13385a55a3e758c2c3d85f0431fa1a2a40ec689a567173000a0a320dccd7db22"
        );
        assert!(
            !serde_json::to_string(&sink.artifacts)
                .unwrap()
                .contains("SECRET_NAME")
        );
        assert_eq!(sink.batch_sizes, vec![2, 1]);
    }

    #[test]
    fn comments_are_opt_in_bounded_and_mark_hits_private() {
        let directory = tempdir().unwrap();
        let evidence = directory.path().join("sample.bin");
        std::fs::write(&evidence, b"hello forensic world\n").unwrap();
        let set = directory.path().join("set.txt");
        std::fs::write(
            &set,
            "41cbb8d07cf20159a6a4b29849c91f8e,0123456789-sensitive\n",
        )
        .unwrap();
        let config = HashLookupConfig::from_json(&json!({
            "includeComments":true,
            "maxCommentBytes":10,
            "hashSets":[{"path":set,"name":"Reviewed","type":"known_good"}]
        }))
        .unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let (catalog, _) = HashCatalog::load(&config, cancelled.clone()).unwrap();
        let mut sink = CollectingSink::default();
        analyze_input(&input(evidence), &config, &catalog, cancelled, &mut sink).unwrap();
        assert_eq!(sink.artifacts[1].attributes["comment"], "0123456789");
        assert_eq!(sink.artifacts[1].sensitivity, "private");
    }

    #[test]
    fn hit_limit_preserves_notable_status_and_prioritizes_notable_output() {
        let directory = tempdir().unwrap();
        let evidence = directory.path().join("sample.bin");
        std::fs::write(&evidence, b"hello forensic world\n").unwrap();
        let digest = "41cbb8d07cf20159a6a4b29849c91f8e";
        let known_one = directory.path().join("known-one.txt");
        let known_two = directory.path().join("known-two.txt");
        let notable = directory.path().join("notable.txt");
        std::fs::write(&known_one, format!("{digest}\n")).unwrap();
        std::fs::write(&known_two, format!("{digest}\n")).unwrap();
        std::fs::write(&notable, format!("{digest}\n")).unwrap();
        let config = HashLookupConfig::from_json(&json!({
            "maxHitsPerInput":1,
            "hashSets":[
                {"path":known_one,"name":"Known one","type":"known_good"},
                {"path":known_two,"name":"Known two","type":"known_good"},
                {"path":notable,"name":"Notable","type":"known_bad"}
            ]
        }))
        .unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let (catalog, _) = HashCatalog::load(&config, cancelled.clone()).unwrap();
        let mut sink = CollectingSink::default();
        let stats =
            analyze_input(&input(evidence), &config, &catalog, cancelled, &mut sink).unwrap();
        assert_eq!(stats.known_status, "notable");
        assert_eq!(stats.hash_set_hits, 3);
        assert_eq!(sink.artifacts[0].attributes["hash_set_hit_count"], 3);
        assert_eq!(
            sink.artifacts[0].attributes["emitted_hash_set_hit_count"],
            1
        );
        assert_eq!(sink.artifacts[1].attributes["hash_set"]["name"], "Notable");
        assert_eq!(sink.warnings[0].code, "HASH_SET_HIT_LIMIT");
    }

    #[test]
    fn cancellation_and_input_limits_are_enforced() {
        let directory = tempdir().unwrap();
        let evidence = directory.path().join("sample.bin");
        std::fs::write(&evidence, b"0123456789").unwrap();
        let config = HashLookupConfig::from_json(&json!({"maxInputBytes":5})).unwrap();
        let mut sink = CollectingSink::default();
        let result = analyze_input(
            &input(evidence.clone()),
            &config,
            &HashCatalog::empty(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        );
        assert!(matches!(
            result,
            Err(crate::PluginError::InputTooLarge { .. })
        ));

        let cancelled = Arc::new(AtomicBool::new(true));
        assert!(matches!(
            analyze_input(
                &input(evidence),
                &HashLookupConfig::default(),
                &HashCatalog::empty(),
                cancelled,
                &mut sink
            ),
            Err(crate::PluginError::Cancelled)
        ));
    }

    #[test]
    fn cancellation_flag_is_observed() {
        let cancelled = AtomicBool::new(false);
        cancelled.store(true, Ordering::Relaxed);
        assert!(cancelled.load(Ordering::Relaxed));
    }
}
