use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    config::HashAlgorithm,
    hashers::SerializedHashers,
    model::{HARD_MAX_CHECKPOINT_BYTES, PLUGIN_VERSION, PluginError},
    segments::SegmentSet,
};

const CHECKPOINT_FORMAT: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckpointPayload {
    pub format_version: u32,
    pub plugin_version: String,
    pub source: String,
    pub hash_scope: String,
    pub algorithms: Vec<HashAlgorithm>,
    pub segment_count: usize,
    pub segment_identity_sha256: String,
    pub completed_bytes: u64,
    pub segment_index: usize,
    pub segment_offset: u64,
    pub hashers: SerializedHashers,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CheckpointFile {
    payload: CheckpointPayload,
    checksum_sha256: String,
}

#[derive(Debug, Clone)]
pub struct ResumeState {
    pub completed_bytes: u64,
    pub segment_index: usize,
    pub segment_offset: u64,
    pub hashers: SerializedHashers,
}

pub fn save_checkpoint(path: &Path, payload: CheckpointPayload) -> Result<String, PluginError> {
    validate_checkpoint_target(path)?;
    let encoded_payload = serde_json::to_vec(&payload)?;
    let checksum = hex::encode(Sha256::digest(&encoded_payload));
    let checkpoint = CheckpointFile {
        payload,
        checksum_sha256: checksum.clone(),
    };
    let encoded = serde_json::to_vec(&checkpoint)?;
    if encoded.len() as u64 > HARD_MAX_CHECKPOINT_BYTES {
        return Err(PluginError::CheckpointTooLarge);
    }
    let temporary = temporary_path(path);
    if fs::symlink_metadata(&temporary).is_ok() {
        fs::remove_file(&temporary)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    file.write_all(&encoded)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, path)?;
    Ok(checksum)
}

pub fn load_checkpoint(
    path: &Path,
    source: &str,
    hash_scope: &str,
    algorithms: &[HashAlgorithm],
    segments: &SegmentSet,
) -> Result<Option<ResumeState>, PluginError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.file_type().is_file() {
        return Err(PluginError::InvalidCheckpoint(
            "checkpoint path is not a regular file".into(),
        ));
    }
    if metadata.len() > HARD_MAX_CHECKPOINT_BYTES {
        return Err(PluginError::CheckpointTooLarge);
    }
    let mut encoded = Vec::with_capacity(metadata.len() as usize);
    File::open(path)?
        .take(HARD_MAX_CHECKPOINT_BYTES + 1)
        .read_to_end(&mut encoded)?;
    if encoded.len() as u64 > HARD_MAX_CHECKPOINT_BYTES {
        return Err(PluginError::CheckpointTooLarge);
    }
    let checkpoint: CheckpointFile = serde_json::from_slice(&encoded).map_err(|error| {
        PluginError::InvalidCheckpoint(format!("checkpoint JSON is invalid: {error}"))
    })?;
    let encoded_payload = serde_json::to_vec(&checkpoint.payload)?;
    let checksum = hex::encode(Sha256::digest(&encoded_payload));
    if checksum != checkpoint.checksum_sha256 {
        return Err(PluginError::InvalidCheckpoint(
            "checkpoint checksum does not match".into(),
        ));
    }
    validate_payload(
        &checkpoint.payload,
        source,
        hash_scope,
        algorithms,
        segments,
    )?;
    Ok(Some(ResumeState {
        completed_bytes: checkpoint.payload.completed_bytes,
        segment_index: checkpoint.payload.segment_index,
        segment_offset: checkpoint.payload.segment_offset,
        hashers: checkpoint.payload.hashers,
    }))
}

pub fn checkpoint_payload(
    source: &str,
    hash_scope: &str,
    algorithms: &[HashAlgorithm],
    segments: &SegmentSet,
    completed_bytes: u64,
    segment_index: usize,
    segment_offset: u64,
    hashers: SerializedHashers,
) -> CheckpointPayload {
    CheckpointPayload {
        format_version: CHECKPOINT_FORMAT,
        plugin_version: PLUGIN_VERSION.into(),
        source: source.into(),
        hash_scope: hash_scope.into(),
        algorithms: algorithms.to_vec(),
        segment_count: segments.segments.len(),
        segment_identity_sha256: segment_identity_digest(segments),
        completed_bytes,
        segment_index,
        segment_offset,
        hashers,
    }
}

pub fn remove_checkpoint(path: &Path) -> Result<(), PluginError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => fs::remove_file(path).map_err(Into::into),
        Ok(_) => Err(PluginError::InvalidCheckpoint(
            "checkpoint path became a non-file".into(),
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn validate_payload(
    payload: &CheckpointPayload,
    source: &str,
    hash_scope: &str,
    algorithms: &[HashAlgorithm],
    segments: &SegmentSet,
) -> Result<(), PluginError> {
    if payload.format_version != CHECKPOINT_FORMAT {
        return Err(PluginError::InvalidCheckpoint(format!(
            "unsupported checkpoint format {}",
            payload.format_version
        )));
    }
    if payload.plugin_version != PLUGIN_VERSION {
        return Err(PluginError::InvalidCheckpoint(format!(
            "checkpoint was created by plugin version {}",
            payload.plugin_version
        )));
    }
    if payload.source != source || payload.hash_scope != hash_scope {
        return Err(PluginError::InvalidCheckpoint(
            "checkpoint source identity or hash scope changed".into(),
        ));
    }
    if payload.algorithms != algorithms {
        return Err(PluginError::InvalidCheckpoint(
            "checkpoint algorithm selection changed".into(),
        ));
    }
    if payload.segment_count != segments.segments.len()
        || payload.segment_identity_sha256 != segment_identity_digest(segments)
    {
        return Err(PluginError::InvalidCheckpoint(
            "checkpoint segment names, order, sizes, or staged identities changed".into(),
        ));
    }
    if payload.segment_index > segments.segments.len() {
        return Err(PluginError::InvalidCheckpoint(
            "checkpoint segment index is out of bounds".into(),
        ));
    }
    if payload.segment_index == segments.segments.len() {
        if payload.segment_offset != 0 || payload.completed_bytes != segments.total_bytes {
            return Err(PluginError::InvalidCheckpoint(
                "completed checkpoint position is inconsistent".into(),
            ));
        }
    } else {
        let segment = &segments.segments[payload.segment_index];
        if payload.segment_offset > segment.size {
            return Err(PluginError::InvalidCheckpoint(
                "checkpoint segment offset is out of bounds".into(),
            ));
        }
        let preceding = segments.segments[..payload.segment_index]
            .iter()
            .map(|segment| segment.size)
            .sum::<u64>();
        if preceding.saturating_add(payload.segment_offset) != payload.completed_bytes {
            return Err(PluginError::InvalidCheckpoint(
                "checkpoint byte position is inconsistent".into(),
            ));
        }
    }
    Ok(())
}

fn segment_identity_digest(segments: &SegmentSet) -> String {
    let mut hasher = Sha256::new();
    for (index, segment) in segments.segments.iter().enumerate() {
        hasher.update((index as u64).to_le_bytes());
        hasher.update((segment.source_name.len() as u64).to_le_bytes());
        hasher.update(segment.source_name.as_bytes());
        hasher.update(segment.size.to_le_bytes());
        for value in [segment.modified_ns, segment.device, segment.inode] {
            match value {
                Some(value) => {
                    hasher.update([1]);
                    hasher.update(value.to_le_bytes());
                }
                None => hasher.update([0]),
            }
        }
    }
    hex::encode(hasher.finalize())
}

fn validate_checkpoint_target(path: &Path) -> Result<(), PluginError> {
    if path.as_os_str().is_empty() {
        return Err(PluginError::InvalidConfiguration(
            "checkpointPath must not be empty".into(),
        ));
    }
    if let Ok(metadata) = fs::symlink_metadata(path)
        && !metadata.file_type().is_file()
    {
        return Err(PluginError::InvalidCheckpoint(
            "checkpoint target is not a regular file".into(),
        ));
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let parent_metadata = fs::metadata(parent)?;
    if !parent_metadata.is_dir() {
        return Err(PluginError::InvalidConfiguration(
            "checkpoint parent is not a directory".into(),
        ));
    }
    Ok(())
}

fn temporary_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|value| value.to_os_string())
        .unwrap_or_else(|| "integrity.checkpoint".into());
    name.push(format!(".tmp-{}", std::process::id()));
    path.with_file_name(name)
}
