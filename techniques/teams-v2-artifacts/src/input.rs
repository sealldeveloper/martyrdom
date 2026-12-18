use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use serde_json::Value;

use crate::model::{
    HARD_MAX_CURRENT_BYTES, HARD_MAX_LEVELDB_FILES, InputMessage, ParseConfig, PluginError, Warning,
};

#[derive(Debug, Clone)]
pub struct ValidatedInput {
    pub source_path: String,
    pub manifest_name: Option<String>,
    pub members: Vec<PathBuf>,
    pub total_bytes: u64,
    pub warnings: Vec<Warning>,
}

pub fn source_path(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string())
        .replace('\\', "/")
}

pub fn member_source(input: &InputMessage, member: &Path) -> String {
    let source = source_path(input);
    let member_name = member
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("leveldb-member");
    let basename = input
        .staged_path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    if !basename.is_empty() && source.ends_with(basename) {
        let prefix = source.strip_suffix(basename).unwrap_or(&source);
        format!("{prefix}{member_name}")
    } else {
        format!("{}/{}", source.trim_end_matches('/'), member_name)
    }
}

pub fn is_leveldb_data_file(path: &Path) -> bool {
    path.extension()
        .and_then(|value| value.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("ldb")
                || ext.eq_ignore_ascii_case("sst")
                || ext.eq_ignore_ascii_case("log")
        })
}

pub fn validate(input: &InputMessage, config: ParseConfig) -> Result<ValidatedInput, PluginError> {
    let primary_meta = fs::symlink_metadata(&input.staged_path)?;
    if primary_meta.file_type().is_symlink() {
        return Err(PluginError::UnsafeInput(
            "staged primary input must not be a symlink".into(),
        ));
    }
    if !primary_meta.file_type().is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged primary input must be a regular file".into(),
        ));
    }

    let primary_name = input
        .staged_path
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or_else(|| PluginError::UnsafeInput("primary filename is not valid UTF-8".into()))?;
    if !primary_name.eq_ignore_ascii_case("CURRENT") {
        return Err(PluginError::UnsupportedInput(format!(
            "expected LevelDB CURRENT primary file, got {primary_name:?}"
        )));
    }

    let current_limit = HARD_MAX_CURRENT_BYTES.min(config.max_input_bytes);
    if primary_meta.len() > current_limit {
        return Err(PluginError::InputTooLarge {
            actual: primary_meta.len(),
            limit: current_limit,
        });
    }

    let parent = input
        .staged_path
        .parent()
        .ok_or_else(|| PluginError::UnsafeInput("primary has no parent directory".into()))?;

    let mut warnings = Vec::new();
    let current_bytes = fs::read(&input.staged_path)?;
    let manifest_name = match std::str::from_utf8(&current_bytes) {
        Ok(text) => {
            let trimmed = text.trim();
            if trimmed.starts_with("MANIFEST-")
                && trimmed.len() <= 64
                && trimmed.len() > 9
                && trimmed[9..].bytes().all(|b| b.is_ascii_digit())
            {
                Some(trimmed.to_owned())
            } else {
                warnings.push(Warning {
                    code: "MALFORMED_CURRENT".into(),
                    message: "LevelDB CURRENT did not name a standard MANIFEST-N file".into(),
                });
                None
            }
        }
        Err(_) => {
            warnings.push(Warning {
                code: "MALFORMED_CURRENT".into(),
                message: "LevelDB CURRENT was not valid UTF-8".into(),
            });
            None
        }
    };

    let mut total_bytes = primary_meta.len();
    let mut members_by_name = BTreeMap::<String, PathBuf>::new();

    // 1. Validate explicit companions supplied by the coordinator.
    for companion in &input.companions {
        let meta = fs::symlink_metadata(companion)?;
        if meta.file_type().is_symlink() {
            return Err(PluginError::UnsafeInput(
                "companion file must not be a symlink".into(),
            ));
        }
        if !meta.file_type().is_file() {
            return Err(PluginError::UnsafeInput(
                "companion must be a regular file".into(),
            ));
        }
        if companion.parent() != Some(parent) {
            return Err(PluginError::UnsafeInput(
                "companion must reside in the same directory as CURRENT".into(),
            ));
        }
        let name = companion
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(|| {
                PluginError::UnsafeInput("companion filename is not valid UTF-8".into())
            })?;
        let key = name.to_ascii_lowercase();
        if is_leveldb_data_file(companion) {
            register_member(
                &mut members_by_name,
                key,
                companion.clone(),
                meta.len(),
                config,
                &mut total_bytes,
            )?;
        }
    }

    // 2. Discover same-directory .ldb/.sst/.log companions next to CURRENT,
    //    rejecting symlinks and enforcing file-count and total-byte caps.
    let mut dir_scanned = 0usize;
    let mut file_limit_warned = false;
    for entry_result in fs::read_dir(parent)? {
        dir_scanned += 1;
        if dir_scanned > HARD_MAX_LEVELDB_FILES * 4 {
            if !file_limit_warned {
                warnings.push(Warning {
                    code: "FILE_LIMIT".into(),
                    message: format!(
                        "LevelDB directory scan capped after {dir_scanned} directory entries"
                    ),
                });
            }
            break;
        }
        let entry = entry_result?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|v| v.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        let relevant = is_leveldb_data_file(&path)
            || lower.starts_with("manifest-")
            || lower == "current";
        if !relevant {
            continue;
        }
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(PluginError::UnsafeInput(format!(
                "LevelDB directory member {name:?} must not be a symlink"
            )));
        }
        if !meta.file_type().is_file() || !is_leveldb_data_file(&path) {
            continue;
        }
        if members_by_name.contains_key(&lower) {
            continue;
        }
        if members_by_name.len() >= HARD_MAX_LEVELDB_FILES {
            if !file_limit_warned {
                warnings.push(Warning {
                    code: "FILE_LIMIT".into(),
                    message: format!(
                        "LevelDB member set truncated at {HARD_MAX_LEVELDB_FILES} files"
                    ),
                });
                file_limit_warned = true;
            }
            continue;
        }
        register_member(
            &mut members_by_name,
            lower,
            path,
            meta.len(),
            config,
            &mut total_bytes,
        )?;
    }

    let members: Vec<PathBuf> = members_by_name.into_values().collect();
    if members.is_empty() {
        return Err(PluginError::CorruptLevelDb(
            "LevelDB directory contained no .ldb/.sst/.log data members".into(),
        ));
    }

    Ok(ValidatedInput {
        source_path: source_path(input),
        manifest_name,
        members,
        total_bytes,
        warnings,
    })
}

fn register_member(
    members_by_name: &mut BTreeMap<String, PathBuf>,
    key: String,
    path: PathBuf,
    size: u64,
    config: ParseConfig,
    total_bytes: &mut u64,
) -> Result<(), PluginError> {
    if size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: config.max_input_bytes,
        });
    }
    let next_total = total_bytes
        .checked_add(size)
        .ok_or(PluginError::InputSetTooLarge {
            actual: u64::MAX,
            limit: config.max_total_bytes,
        })?;
    if next_total > config.max_total_bytes {
        return Err(PluginError::InputSetTooLarge {
            actual: next_total,
            limit: config.max_total_bytes,
        });
    }
    *total_bytes = next_total;
    members_by_name.insert(key, path);
    Ok(())
}
