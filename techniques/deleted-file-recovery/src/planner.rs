use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::{Component, Path},
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::model::{
    AllocationState, Artifact, DeletedRecord, DeletedStream, DerivedFileClaim, EntryKind,
    Provenance, RECOVERY_METHOD, RELATIONSHIP, RecoveryError, RecoveryOutcome, RecoveryPlan,
    SelectionPolicy, SelectionRequest, StreamIdentity, StreamKind, TECHNIQUE_ID, TECHNIQUE_VERSION,
};

pub fn plan_recovery(
    request: &SelectionRequest,
    policy: &SelectionPolicy,
) -> Result<RecoveryPlan, RecoveryError> {
    let policy = policy.clone().bounded();
    validate_record(&request.record, &policy)?;
    let stream = select_stream(&request.record, request.stream.as_ref())?;
    if request.record.logical_size != stream.logical_size {
        return Err(RecoveryError::StreamSizeMismatch {
            record_size: request.record.logical_size,
            stream_size: stream.logical_size,
        });
    }
    if stream.logical_size > policy.max_candidate_bytes {
        return Err(RecoveryError::CandidateTooLarge {
            actual: stream.logical_size,
            limit: policy.max_candidate_bytes,
        });
    }

    let digest = digest_request(request)?;
    let output_relative_path = output_name(&digest, &request.record.name);
    Ok(RecoveryPlan {
        contract: "martyrdom.deleted-file-recovery-plan/v1".into(),
        candidate_digest: digest,
        source_object_id: request.record.source_object_id.clone(),
        filesystem_id: request.record.filesystem_id.clone(),
        filesystem_offset_sectors: request.record.filesystem_offset_sectors,
        metadata_address: request.record.metadata_address,
        metadata_sequence: request.record.metadata_sequence,
        original_path: request.record.logical_path.clone(),
        original_name: request.record.name.clone(),
        stream: stream.identity.clone(),
        expected_size: stream.logical_size,
        output_relative_path,
        relationship: RELATIONSHIP.into(),
        recovery_method: RECOVERY_METHOD.into(),
    })
}

pub fn plan_recovery_batch(
    requests: &[SelectionRequest],
    policy: &SelectionPolicy,
) -> Result<Vec<RecoveryPlan>, RecoveryError> {
    let policy = policy.clone().bounded();
    if requests.len() > policy.max_candidates {
        return Err(RecoveryError::CandidateCountLimit {
            actual: requests.len(),
            limit: policy.max_candidates,
        });
    }
    let mut total = 0_u64;
    let mut seen = BTreeSet::new();
    let mut plans = Vec::with_capacity(requests.len());
    for request in requests {
        let plan = plan_recovery(request, &policy)?;
        if !seen.insert(plan.candidate_digest.clone()) {
            return Err(RecoveryError::DuplicateCandidate);
        }
        total = total
            .checked_add(plan.expected_size)
            .ok_or(RecoveryError::TotalBytesLimit {
                actual: u64::MAX,
                limit: policy.max_total_bytes,
            })?;
        if total > policy.max_total_bytes {
            return Err(RecoveryError::TotalBytesLimit {
                actual: total,
                limit: policy.max_total_bytes,
            });
        }
        plans.push(plan);
    }
    Ok(plans)
}

pub fn verify_materialized_recovery(
    request: &SelectionRequest,
    plan: &RecoveryPlan,
    output_root: &Path,
    output_path: &Path,
    policy: &SelectionPolicy,
) -> Result<RecoveryOutcome, RecoveryError> {
    let expected_plan = plan_recovery(request, policy)?;
    if &expected_plan != plan {
        return Err(RecoveryError::CandidateDigestMismatch);
    }
    validate_output_root(output_root)?;
    let expected_path = output_root.join(&plan.output_relative_path);
    if output_path != expected_path {
        return Err(RecoveryError::UnexpectedOutputPath);
    }
    if Path::new(&plan.output_relative_path)
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(RecoveryError::UnexpectedOutputPath);
    }
    let metadata = fs::symlink_metadata(output_path)?;
    if metadata.file_type().is_symlink() {
        return Err(RecoveryError::UnsafeOutputPath);
    }
    if !metadata.is_file() {
        return Err(RecoveryError::NonRegularOutput);
    }
    if metadata.len() != plan.expected_size {
        return Err(RecoveryError::OutputSizeMismatch {
            actual: metadata.len(),
            expected: plan.expected_size,
        });
    }

    let mut input = File::open(output_path)?;
    let mut hasher = Sha256::new();
    let mut bytes_read = 0_u64;
    let mut buffer = vec![0_u8; 128 * 1024];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        bytes_read =
            bytes_read
                .checked_add(count as u64)
                .ok_or(RecoveryError::OutputSizeMismatch {
                    actual: u64::MAX,
                    expected: plan.expected_size,
                })?;
        if bytes_read > plan.expected_size {
            return Err(RecoveryError::OutputSizeMismatch {
                actual: bytes_read,
                expected: plan.expected_size,
            });
        }
        hasher.update(&buffer[..count]);
    }
    if bytes_read != plan.expected_size {
        return Err(RecoveryError::OutputSizeMismatch {
            actual: bytes_read,
            expected: plan.expected_size,
        });
    }
    let sha256 = hex::encode(hasher.finalize());

    let mut relationship_metadata = BTreeMap::new();
    relationship_metadata.insert("contract".into(), json!(plan.contract));
    relationship_metadata.insert("candidate_digest".into(), json!(plan.candidate_digest));
    relationship_metadata.insert("source_object_id".into(), plan.source_object_id.clone());
    relationship_metadata.insert("filesystem_id".into(), json!(plan.filesystem_id));
    relationship_metadata.insert(
        "filesystem_offset_sectors".into(),
        json!(plan.filesystem_offset_sectors),
    );
    relationship_metadata.insert("metadata_address".into(), json!(plan.metadata_address));
    if let Some(sequence) = plan.metadata_sequence {
        relationship_metadata.insert("metadata_sequence".into(), json!(sequence));
    }
    relationship_metadata.insert("original_path".into(), json!(plan.original_path));
    relationship_metadata.insert("original_name".into(), json!(plan.original_name));
    relationship_metadata.insert("stream".into(), serde_json::to_value(&plan.stream)?);
    relationship_metadata.insert("recovery_method".into(), json!(plan.recovery_method));

    let mut attributes = BTreeMap::new();
    attributes.insert("original_path".into(), json!(plan.original_path));
    attributes.insert("original_name".into(), json!(plan.original_name));
    attributes.insert("metadata_address".into(), json!(plan.metadata_address));
    if let Some(sequence) = plan.metadata_sequence {
        attributes.insert("metadata_sequence".into(), json!(sequence));
    }
    attributes.insert("logical_size".into(), json!(plan.expected_size));
    attributes.insert("recovered_size".into(), json!(bytes_read));
    attributes.insert("sha256".into(), json!(sha256));
    attributes.insert("allocation_status".into(), json!("deleted"));
    attributes.insert("stream".into(), serde_json::to_value(&plan.stream)?);
    attributes.insert("materialized".into(), json!(true));

    let derived_name = output_path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| RecoveryError::InvalidName("output filename is not UTF-8".into()))?
        .to_owned();
    Ok(RecoveryOutcome {
        artifact: Artifact {
            artifact_type: "file.deleted_recovery".into(),
            category: "Filesystem".into(),
            attributes,
            provenance: Provenance {
                source_object_id: plan.source_object_id.clone(),
                filesystem_id: plan.filesystem_id.clone(),
                filesystem_offset_sectors: plan.filesystem_offset_sectors,
                metadata_address: plan.metadata_address,
                metadata_sequence: plan.metadata_sequence,
                original_path: plan.original_path.clone(),
                stream: plan.stream.clone(),
                recovery_method: plan.recovery_method.clone(),
                candidate_digest: plan.candidate_digest.clone(),
                parser: TECHNIQUE_ID.into(),
                parser_version: TECHNIQUE_VERSION.into(),
            },
            sensitivity: "potentially-sensitive".into(),
        },
        derived_file: DerivedFileClaim {
            path: output_path.to_path_buf(),
            relative_path: plan.output_relative_path.clone(),
            name: derived_name,
            relationship: RELATIONSHIP.into(),
            size: bytes_read,
            sha256,
            relationship_metadata,
        },
    })
}

fn validate_record(record: &DeletedRecord, policy: &SelectionPolicy) -> Result<(), RecoveryError> {
    if record.allocation != AllocationState::Deleted {
        return Err(RecoveryError::NotDeleted);
    }
    if record.kind != EntryKind::RegularFile {
        return Err(RecoveryError::UnsafeEntryKind(record.kind));
    }
    validate_label("filesystem_id", &record.filesystem_id)?;
    validate_name(&record.name, policy.max_name_bytes)?;
    validate_logical_path(&record.logical_path, &record.name, policy.max_path_bytes)?;
    if record.streams.len() > crate::model::HARD_MAX_STREAMS {
        return Err(RecoveryError::TooManyStreams(record.streams.len()));
    }
    if record.logical_size > policy.max_candidate_bytes {
        return Err(RecoveryError::CandidateTooLarge {
            actual: record.logical_size,
            limit: policy.max_candidate_bytes,
        });
    }
    for stream in &record.streams {
        if let Some(name) = stream.identity.name.as_deref() {
            validate_label("stream.name", name)?;
        }
    }
    Ok(())
}

fn select_stream<'a>(
    record: &'a DeletedRecord,
    requested: Option<&StreamIdentity>,
) -> Result<&'a DeletedStream, RecoveryError> {
    let mut data_streams = record
        .streams
        .iter()
        .filter(|stream| stream.kind == StreamKind::Data);
    let Some(first) = data_streams.next() else {
        return Err(RecoveryError::NoDataStream);
    };
    if let Some(identity) = requested {
        let mut matched = (&first.identity == identity).then_some(first);
        for stream in data_streams {
            if &stream.identity == identity {
                if matched.is_some() {
                    return Err(RecoveryError::StreamNotUnique);
                }
                matched = Some(stream);
            }
        }
        return matched.ok_or(RecoveryError::StreamNotUnique);
    }
    if data_streams.next().is_some() {
        return Err(RecoveryError::AmbiguousStream);
    }
    Ok(first)
}

fn validate_logical_path(path: &str, name: &str, limit: usize) -> Result<(), RecoveryError> {
    if path.is_empty() || path.len() > limit {
        return Err(RecoveryError::InvalidPath(format!(
            "path byte length must be between 1 and {limit}"
        )));
    }
    if path
        .chars()
        .any(|value| value == '\0' || value.is_control())
    {
        return Err(RecoveryError::InvalidPath(
            "path contains a NUL or control character".into(),
        ));
    }
    let mut last = None;
    for component in path
        .split(['/', '\\'])
        .filter(|component| !component.is_empty())
    {
        if matches!(component, "." | "..") {
            return Err(RecoveryError::InvalidPath(
                "path contains no name or contains dot traversal".into(),
            ));
        }
        last = Some(component);
    }
    if last.is_none() {
        return Err(RecoveryError::InvalidPath(
            "path contains no name or contains dot traversal".into(),
        ));
    }
    if last != Some(name) {
        return Err(RecoveryError::InvalidPath(
            "path basename differs from the catalogued name".into(),
        ));
    }
    Ok(())
}

fn validate_name(name: &str, limit: usize) -> Result<(), RecoveryError> {
    if name.is_empty() || name.len() > limit {
        return Err(RecoveryError::InvalidName(format!(
            "name byte length must be between 1 and {limit}"
        )));
    }
    if name == "."
        || name == ".."
        || name
            .chars()
            .any(|value| matches!(value, '\0' | '/' | '\\') || value.is_control())
    {
        return Err(RecoveryError::InvalidName(
            "name contains traversal, a separator, NUL, or control character".into(),
        ));
    }
    Ok(())
}

fn validate_label(field: &'static str, value: &str) -> Result<(), RecoveryError> {
    if value.is_empty() || value.len() > crate::model::HARD_MAX_LABEL_BYTES {
        return Err(RecoveryError::InvalidField {
            field,
            details: format!(
                "byte length must be between 1 and {}",
                crate::model::HARD_MAX_LABEL_BYTES
            ),
        });
    }
    if value.chars().any(|item| item == '\0' || item.is_control()) {
        return Err(RecoveryError::InvalidField {
            field,
            details: "contains a NUL or control character".into(),
        });
    }
    Ok(())
}

fn digest_request(request: &SelectionRequest) -> Result<String, RecoveryError> {
    let value = serde_json::to_value(request)?;
    let canonical = canonicalize(value);
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&canonical)?)))
}

fn canonicalize(value: Value) -> Value {
    match value {
        Value::Array(values) => Value::Array(values.into_iter().map(canonicalize).collect()),
        Value::Object(values) => {
            let ordered = values
                .into_iter()
                .map(|(key, value)| (key, canonicalize(value)))
                .collect::<BTreeMap<_, _>>();
            Value::Object(ordered.into_iter().collect::<Map<_, _>>())
        }
        other => other,
    }
}

fn output_name(digest: &str, original: &str) -> String {
    let mut safe = String::new();
    for character in original.chars() {
        if safe.len() >= 160 {
            break;
        }
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') {
            safe.push(character);
        } else {
            safe.push('_');
        }
    }
    if safe.is_empty() || matches!(safe.as_str(), "." | "..") {
        safe = "recovered.bin".into();
    }
    format!("{}-{safe}", &digest[..16])
}

fn validate_output_root(root: &Path) -> Result<(), RecoveryError> {
    let metadata = fs::symlink_metadata(root).map_err(|error| {
        RecoveryError::InvalidOutputRoot(format!("cannot inspect {}: {error}", root.display()))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(RecoveryError::InvalidOutputRoot(format!(
            "{} is not a real directory",
            root.display()
        )));
    }
    Ok(())
}
