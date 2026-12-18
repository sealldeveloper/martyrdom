use std::{
    fs::File,
    io::{Read, Take},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::Value;

use crate::model::{InputMessage, PluginError};

pub fn check_cancel(cancelled: &Arc<AtomicBool>) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub fn source_path(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| input.staged_path.to_string_lossy().into_owned())
}

pub fn read_bounded(
    input: &InputMessage,
    limit: u64,
    cancelled: &Arc<AtomicBool>,
) -> Result<Vec<u8>, PluginError> {
    check_cancel(cancelled)?;
    let metadata = std::fs::metadata(&input.staged_path)?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged input is not a regular file".into(),
        ));
    }
    if metadata.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit,
        });
    }
    let capacity = usize::try_from(metadata.len()).map_err(|_| PluginError::InputTooLarge {
        actual: metadata.len(),
        limit,
    })?;
    let file = File::open(&input.staged_path)?;
    let mut reader: Take<File> = file.take(limit.saturating_add(1));
    let mut bytes = Vec::with_capacity(capacity);
    let mut chunk = vec![0_u8; 1024 * 1024];
    loop {
        check_cancel(cancelled)?;
        let count = reader.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..count]);
        if bytes.len() as u64 > limit {
            return Err(PluginError::InputTooLarge {
                actual: bytes.len() as u64,
                limit,
            });
        }
    }
    Ok(bytes)
}

pub fn safe_text(value: &str, max_bytes: usize) -> Option<String> {
    let cleaned: String = value
        .chars()
        .filter(|character| !character.is_control() || matches!(character, '\t' | '\n' | '\r'))
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        return None;
    }
    let mut end = cleaned.len().min(max_bytes);
    while !cleaned.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    Some(cleaned[..end].to_owned())
}
