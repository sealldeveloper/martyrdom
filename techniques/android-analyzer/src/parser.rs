use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::Value;

use crate::{
    Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Warning,
    accounts::parse_accounts,
    browser::parse_browser,
    communications::{parse_calls, parse_messages},
    contacts::parse_contacts,
    location::{parse_location_cache, parse_location_database},
    packages::{parse_library, parse_packages_list, parse_packages_xml},
    notification_policy::parse_policy,
    wifi::{parse_wifi_xml, parse_wpa_supplicant},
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
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress_messages: Vec<(u64, Option<u64>, String)>,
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
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput(
            "symbolic links are not followed".into(),
        ));
    }
    if metadata.is_dir() {
        return parse_directory(input, config, &cancelled, sink);
    }
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file or directory",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    parse_file(input, config, &cancelled, sink)
}

/// File-only entrypoint for explicit dispatchers. Unlike parse_input this can
/// never route a path to parse_directory, even if a formerly regular path was
/// replaced with a directory after an earlier admission check. Final readers
/// independently reject nonregular/replaced handles with their strict flags.
pub(crate) fn parse_file_only_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput(
            "file-only input must be a regular non-symlink file".into(),
        ));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    parse_file(input, config, &cancelled, sink)
}

fn parse_directory(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut files = Vec::new();
    collect_files(
        &input.staged_path,
        &input.staged_path,
        config,
        cancelled,
        &mut files,
        &mut 0,
    )?;
    files.sort();
    let total = files.len() as u64;
    let base_source = crate::source_name(input);
    let mut aggregate = ParseStats::default();
    for (index, path) in files.into_iter().enumerate() {
        check_cancelled(cancelled)?;
        if aggregate.artifacts >= config.max_artifacts {
            return Err(PluginError::ArtifactLimit(config.max_artifacts));
        }
        let relative = path
            .strip_prefix(&input.staged_path)
            .unwrap_or(&path)
            .to_path_buf();
        let mut child = input.clone();
        child.input_id = format!("{}:{}", input.input_id, index + 1);
        child.staged_path = path;
        child.companions.clear();
        child.metadata.insert(
            "source_path".into(),
            Value::String(join_source(&base_source, &relative)),
        );
        child.metadata.insert(
            "basename".into(),
            Value::String(
                relative
                    .file_name()
                    .and_then(|v| v.to_str())
                    .unwrap_or_default()
                    .to_owned(),
            ),
        );
        let child_config = ParseConfig {
            max_artifacts: config.max_artifacts - aggregate.artifacts,
            ..config
        };
        // A recognized child that fails is a fatal input, not a warning-success
        // directory. Already streamed artifacts remain explicitly incomplete.
        aggregate.merge(parse_file(&child, child_config, cancelled, sink)?);
        sink.progress(
            (index + 1) as u64,
            Some(total),
            "Scanning staged Android directory",
        )?;
    }
    Ok(aggregate)
}

fn collect_files(
    root: &Path,
    directory: &Path,
    config: ParseConfig,
    cancelled: &AtomicBool,
    files: &mut Vec<PathBuf>,
    total_bytes: &mut u64,
) -> Result<(), PluginError> {
    check_cancelled(cancelled)?;
    for entry in fs::read_dir(directory)? {
        check_cancelled(cancelled)?;
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            collect_files(root, &entry.path(), config, cancelled, files, total_bytes)?;
        } else if metadata.is_file()
            && is_supported_name(entry.file_name().to_str().unwrap_or_default())
        {
            *total_bytes =
                total_bytes
                    .checked_add(metadata.len())
                    .ok_or(PluginError::InputTooLarge {
                        actual: u64::MAX,
                        limit: config.max_input_bytes,
                    })?;
            if *total_bytes > config.max_input_bytes {
                return Err(PluginError::InputTooLarge {
                    actual: *total_bytes,
                    limit: config.max_input_bytes,
                });
            }
            files.push(entry.path());
            if files.len() > config.max_directory_files {
                return Err(PluginError::DirectoryFileLimit(config.max_directory_files));
            }
        }
    }
    let _ = root;
    Ok(())
}

fn parse_file(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let name = input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|value| value.to_str())
        })
        .unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    let mut stats = match lower.as_str() {
        "accounts.db" | "accounts_ce.db" | "accounts_de.db" => {
            parse_accounts(input, config, cancelled, sink)?
        }
        "mmssms.db" | "telephony.db" => parse_messages(input, config, cancelled, sink)?,
        "calllog.db" | "call_log.db" | "logs.db" => parse_calls(input, config, cancelled, sink)?,
        "contacts.db" | "contacts2.db" => {
            let mut stats = parse_contacts(input, config, cancelled, sink)?;
            if stats.artifacts < config.max_artifacts {
                let calls = parse_calls(
                    input,
                    ParseConfig {
                        max_artifacts: config.max_artifacts - stats.artifacts,
                        ..config
                    },
                    cancelled,
                    sink,
                )?;
                stats.merge(calls);
            }
            stats
        }
        "wificonfigstore.xml" => parse_wifi_xml(input, config, cancelled, sink)?,
        "wpa_supplicant.conf" => parse_wpa_supplicant(input, config, cancelled, sink)?,
        "packages.xml" => parse_packages_xml(input, config, cancelled, sink)?,
        "notification_policy.xml" => parse_policy(input, config, cancelled, sink)?,
        "packages.list" => parse_packages_list(input, config, cancelled, sink)?,
        "library.db" => parse_library(input, config, cancelled, sink)?,
        "browser.db" | "browser2.db" => parse_browser(input, config, cancelled, sink)?,
        "da_destination_history" | "cachedgeoposition.db" => {
            parse_location_database(input, config, cancelled, sink)?
        }
        "cache.wifi" | "cache.cell" => parse_location_cache(input, config, cancelled, sink)?,
        _ if lower.starts_with("cachedgeoposition") && lower.ends_with(".db") => {
            parse_location_database(input, config, cancelled, sink)?
        }
        _ => return Err(PluginError::UnsupportedInput(name.to_owned())),
    };
    stats.inputs += 1;
    Ok(stats)
}

pub fn is_supported_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "accounts.db"
            | "accounts_ce.db"
            | "accounts_de.db"
            | "mmssms.db"
            | "telephony.db"
            | "calllog.db"
            | "call_log.db"
            | "logs.db"
            | "contacts.db"
            | "contacts2.db"
            | "wificonfigstore.xml"
            | "wpa_supplicant.conf"
            | "packages.xml"
            | "notification_policy.xml"
            | "packages.list"
            | "library.db"
            | "browser.db"
            | "browser2.db"
            | "da_destination_history"
            | "cache.wifi"
            | "cache.cell"
    ) || (lower.starts_with("cachedgeoposition") && lower.ends_with(".db"))
}

fn join_source(base: &str, relative: &Path) -> String {
    let base = base.replace('\\', "/").trim_end_matches('/').to_owned();
    let relative = relative.to_string_lossy().replace('\\', "/");
    if base.is_empty() {
        relative
    } else {
        format!("{base}/{relative}")
    }
}

pub fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub fn emit_artifact(
    mut artifact: Artifact,
    kind: &str,
    input: &InputMessage,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if stats.artifacts >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    crate::extend_context(&mut artifact.attributes, input);
    sink.artifact(artifact)?;
    stats.record(kind);
    if stats.artifacts.is_multiple_of(config.progress_interval) {
        sink.progress(stats.artifacts, None, "Parsing Android artifacts")?;
    }
    Ok(())
}

pub fn emit_warning(
    code: &str,
    message: impl Into<String>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    sink.warning(Warning {
        code: code.to_owned(),
        message: message.into(),
    })?;
    stats.warnings += 1;
    Ok(())
}
