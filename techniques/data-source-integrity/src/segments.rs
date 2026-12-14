use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use serde_json::Value;

use crate::model::{
    HARD_MAX_INPUT_BYTES, HARD_MAX_LABEL_BYTES, HARD_MAX_SEGMENTS, InputMessage, PluginError,
    sanitize_text,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub path: PathBuf,
    pub source_name: String,
    pub size: u64,
    pub modified_ns: Option<u64>,
    pub device: Option<u64>,
    pub inode: Option<u64>,
    pub original_index: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentSet {
    pub segments: Vec<Segment>,
    pub total_bytes: u64,
    pub ordering: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SplitFamily {
    Numeric,
    Ewf(char),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SplitKey {
    stem: String,
    family: SplitFamily,
    sequence: u32,
}

pub fn resolve_segments(
    input: &InputMessage,
    max_input_bytes: u64,
) -> Result<SegmentSet, PluginError> {
    let mut paths = Vec::with_capacity(input.companions.len() + 1);
    paths.push(input.staged_path.clone());
    paths.extend(input.companions.iter().cloned());
    if paths.len() > HARD_MAX_SEGMENTS {
        return Err(PluginError::UnsupportedInput(format!(
            "segment count {} exceeds hard limit {HARD_MAX_SEGMENTS}",
            paths.len()
        )));
    }
    let source_names = source_names(input, &paths)?;
    let mut segments = Vec::with_capacity(paths.len());
    let mut total_bytes = 0_u64;
    for (index, path) in paths.into_iter().enumerate() {
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_file() {
            return Err(PluginError::UnsupportedInput(format!(
                "segment {} is not a regular file",
                index + 1
            )));
        }
        total_bytes =
            total_bytes
                .checked_add(metadata.len())
                .ok_or(PluginError::InputTooLarge {
                    actual: u64::MAX,
                    limit: max_input_bytes,
                })?;
        if total_bytes > max_input_bytes || total_bytes > HARD_MAX_INPUT_BYTES {
            return Err(PluginError::InputTooLarge {
                actual: total_bytes,
                limit: max_input_bytes.min(HARD_MAX_INPUT_BYTES),
            });
        }
        let (device, inode) = file_identity(&metadata);
        segments.push(Segment {
            path,
            source_name: source_names[index].clone(),
            size: metadata.len(),
            modified_ns: modified_ns(&metadata),
            device,
            inode,
            original_index: index,
        });
    }
    if segments.len() == 1 {
        return Ok(SegmentSet {
            segments,
            total_bytes,
            ordering: "single".into(),
        });
    }

    if let Some(order) = explicit_order(&input.metadata, &segments)? {
        let ordered = order
            .into_iter()
            .map(|index| segments[index].clone())
            .collect();
        return Ok(SegmentSet {
            segments: ordered,
            total_bytes,
            ordering: "explicit".into(),
        });
    }

    let mut keyed = Vec::with_capacity(segments.len());
    for segment in &segments {
        let key = split_key(Path::new(&segment.source_name)).ok_or_else(|| {
            PluginError::AmbiguousSegmentOrder(format!(
                "{} has no recognized numeric or EWF split-image suffix; provide metadata.segment_order",
                segment.source_name
            ))
        })?;
        keyed.push((key, segment.clone()));
    }
    let first_stem = keyed[0].0.stem.clone();
    let first_family = keyed[0].0.family.clone();
    if keyed
        .iter()
        .any(|(key, _)| key.stem != first_stem || key.family != first_family)
    {
        return Err(PluginError::AmbiguousSegmentOrder(
            "segments do not share one split-image stem and suffix family".into(),
        ));
    }
    keyed.sort_by_key(|(key, _)| key.sequence);
    let mut previous = 0_u32;
    for (key, _) in &keyed {
        if key.sequence != previous + 1 {
            return Err(PluginError::MissingSegment(format!(
                "expected segment {}, found {}",
                previous + 1,
                key.sequence
            )));
        }
        previous = key.sequence;
    }
    Ok(SegmentSet {
        segments: keyed.into_iter().map(|(_, segment)| segment).collect(),
        total_bytes,
        ordering: match first_family {
            SplitFamily::Numeric => "numeric_suffix",
            SplitFamily::Ewf(_) => "ewf_suffix",
        }
        .into(),
    })
}

pub fn verify_segments_unchanged(segments: &SegmentSet) -> Result<(), PluginError> {
    for segment in &segments.segments {
        let metadata = fs::symlink_metadata(&segment.path)?;
        let (device, inode) = file_identity(&metadata);
        if !metadata.file_type().is_file()
            || metadata.len() != segment.size
            || modified_ns(&metadata) != segment.modified_ns
            || device != segment.device
            || inode != segment.inode
        {
            return Err(PluginError::UnsupportedInput(format!(
                "segment {} changed while integrity hashes were being calculated",
                segment.source_name
            )));
        }
    }
    Ok(())
}

fn modified_ns(metadata: &fs::Metadata) -> Option<u64> {
    let duration = metadata
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    u64::try_from(duration.as_nanos()).ok()
}

#[cfg(unix)]
fn file_identity(metadata: &fs::Metadata) -> (Option<u64>, Option<u64>) {
    use std::os::unix::fs::MetadataExt;
    (Some(metadata.dev()), Some(metadata.ino()))
}

#[cfg(not(unix))]
fn file_identity(_metadata: &fs::Metadata) -> (Option<u64>, Option<u64>) {
    (None, None)
}

fn source_names(input: &InputMessage, paths: &[PathBuf]) -> Result<Vec<String>, PluginError> {
    for key in ["segment_source_paths", "segmentSourcePaths"] {
        if let Some(value) = input.metadata.get(key) {
            let values = value.as_array().ok_or_else(|| {
                PluginError::UnsupportedInput(format!("metadata.{key} must be an array"))
            })?;
            if values.len() != paths.len() {
                return Err(PluginError::UnsupportedInput(format!(
                    "metadata.{key} must contain exactly {} entries",
                    paths.len()
                )));
            }
            return values
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .map(|value| sanitize_text(value, HARD_MAX_LABEL_BYTES))
                        .filter(|value| !value.is_empty())
                        .ok_or_else(|| {
                            PluginError::UnsupportedInput(format!(
                                "metadata.{key} entries must be non-empty strings"
                            ))
                        })
                })
                .collect();
        }
    }
    Ok(paths
        .iter()
        .enumerate()
        .map(|(index, path)| {
            path.file_name()
                .and_then(|value| value.to_str())
                .map(|value| sanitize_text(value, HARD_MAX_LABEL_BYTES))
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| format!("segment-{}", index + 1))
        })
        .collect())
}

fn explicit_order(
    metadata: &serde_json::Map<String, Value>,
    segments: &[Segment],
) -> Result<Option<Vec<usize>>, PluginError> {
    let value = metadata
        .get("segment_order")
        .or_else(|| metadata.get("segmentOrder"));
    let Some(value) = value else {
        return Ok(None);
    };
    let values = value.as_array().ok_or_else(|| {
        PluginError::AmbiguousSegmentOrder("metadata.segment_order must be an array".into())
    })?;
    if values.len() != segments.len() {
        return Err(PluginError::AmbiguousSegmentOrder(format!(
            "metadata.segment_order must contain exactly {} entries",
            segments.len()
        )));
    }
    let mut names = BTreeMap::<String, usize>::new();
    let mut duplicate_names = BTreeSet::new();
    for segment in segments {
        let key = segment.source_name.to_ascii_lowercase();
        if names.insert(key.clone(), segment.original_index).is_some() {
            duplicate_names.insert(key);
        }
    }
    let mut order = Vec::with_capacity(values.len());
    for value in values {
        let index = if let Some(index) = value.as_u64() {
            usize::try_from(index)
                .ok()
                .filter(|index| *index < segments.len())
        } else if let Some(name) = value.as_str() {
            let key = sanitize_text(name, HARD_MAX_LABEL_BYTES).to_ascii_lowercase();
            if duplicate_names.contains(&key) {
                return Err(PluginError::AmbiguousSegmentOrder(format!(
                    "segment name {name:?} is not unique; use numeric indexes"
                )));
            }
            names.get(&key).copied()
        } else {
            None
        }
        .ok_or_else(|| {
            PluginError::AmbiguousSegmentOrder(format!("invalid segment order entry {value}"))
        })?;
        order.push(index);
    }
    let unique = order.iter().copied().collect::<BTreeSet<_>>();
    if unique.len() != segments.len() {
        return Err(PluginError::AmbiguousSegmentOrder(
            "metadata.segment_order contains duplicates or omissions".into(),
        ));
    }
    Ok(Some(order))
}

fn split_key(path: &Path) -> Option<SplitKey> {
    let name = path.file_name()?.to_str()?;
    let dot = name.rfind('.')?;
    let stem = name[..dot].to_ascii_lowercase();
    let extension = &name[dot + 1..];
    if !extension.is_empty() && extension.bytes().all(|byte| byte.is_ascii_digit()) {
        let sequence = extension.parse::<u32>().ok()?;
        if sequence == 0 {
            return None;
        }
        return Some(SplitKey {
            stem,
            family: SplitFamily::Numeric,
            sequence,
        });
    }
    let bytes = extension.as_bytes();
    if bytes.len() != 3 || !matches!(bytes[0].to_ascii_uppercase(), b'E' | b'L') {
        return None;
    }
    let prefix = bytes[0].to_ascii_uppercase() as char;
    let suffix = &bytes[1..];
    let sequence = if suffix.iter().all(u8::is_ascii_digit) {
        let number = std::str::from_utf8(suffix).ok()?.parse::<u32>().ok()?;
        if number == 0 {
            return None;
        }
        number
    } else if suffix.iter().all(u8::is_ascii_alphabetic) {
        let a = suffix[0].to_ascii_uppercase().checked_sub(b'A')? as u32;
        let b = suffix[1].to_ascii_uppercase().checked_sub(b'A')? as u32;
        100 + (a * 26) + b
    } else {
        return None;
    };
    Some(SplitKey {
        stem,
        family: SplitFamily::Ewf(prefix),
        sequence,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::{Map, json};
    use tempfile::tempdir;

    use crate::model::InputMessage;

    use super::resolve_segments;

    #[test]
    fn numeric_segments_are_sorted_and_gaps_rejected() {
        let directory = tempdir().unwrap();
        for suffix in ["001", "002", "003"] {
            fs::write(directory.path().join(format!("disk.{suffix}")), suffix).unwrap();
        }
        let input = InputMessage {
            input_id: "split".into(),
            object_id: None,
            staged_path: directory.path().join("disk.002"),
            companions: vec![
                directory.path().join("disk.003"),
                directory.path().join("disk.001"),
            ],
            metadata: Map::new(),
        };
        let segments = resolve_segments(&input, 1024).unwrap();
        assert_eq!(segments.ordering, "numeric_suffix");
        assert_eq!(segments.segments[0].source_name, "disk.001");

        let mut missing = input;
        missing.companions.remove(1);
        assert_eq!(
            resolve_segments(&missing, 1024).unwrap_err().code(),
            "MISSING_SEGMENT"
        );
    }

    #[test]
    fn evidence_names_order_randomly_staged_split_segments() {
        let directory = tempdir().unwrap();
        let staged_a = directory.path().join("random-a");
        let staged_b = directory.path().join("random-b");
        fs::write(&staged_a, b"b").unwrap();
        fs::write(&staged_b, b"a").unwrap();
        let mut metadata = Map::new();
        metadata.insert(
            "segment_source_paths".into(),
            json!(["/evidence/disk.002", "/evidence/disk.001"]),
        );
        let input = InputMessage {
            input_id: "staged".into(),
            object_id: None,
            staged_path: staged_a,
            companions: vec![staged_b],
            metadata,
        };
        let segments = resolve_segments(&input, 1024).unwrap();
        assert_eq!(segments.ordering, "numeric_suffix");
        assert_eq!(segments.segments[0].source_name, "/evidence/disk.001");
    }

    #[test]
    fn explicit_order_supports_arbitrary_staged_names() {
        let directory = tempdir().unwrap();
        let first = directory.path().join("stage-a");
        let second = directory.path().join("stage-b");
        fs::write(&first, b"a").unwrap();
        fs::write(&second, b"b").unwrap();
        let mut metadata = Map::new();
        metadata.insert("segment_order".into(), json!([1, 0]));
        metadata.insert("segment_source_paths".into(), json!(["second", "first"]));
        let input = InputMessage {
            input_id: "explicit".into(),
            object_id: None,
            staged_path: first,
            companions: vec![second],
            metadata,
        };
        let segments = resolve_segments(&input, 1024).unwrap();
        assert_eq!(segments.ordering, "explicit");
        assert_eq!(segments.segments[0].source_name, "first");
        assert_eq!(segments.segments[1].source_name, "second");
    }
}
