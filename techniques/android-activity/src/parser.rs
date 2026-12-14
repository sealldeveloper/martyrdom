use crate::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Warning};
use crate::{
    calendar::parse_calendar, health::parse_health, media::parse_media,
    package_usage::parse_package_usage,
};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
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
            .push((completed, total, message.into()));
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
    let mut bytes = metadata.len();
    for companion in &input.companions {
        let md = fs::symlink_metadata(companion)?;
        if md.file_type().is_symlink() || !md.is_file() {
            return Err(PluginError::UnsupportedInput(
                "SQLite companion is not a regular non-symlink file".into(),
            ));
        }
        bytes = bytes
            .checked_add(md.len())
            .ok_or(PluginError::InputTooLarge {
                actual: u64::MAX,
                limit: config.max_input_bytes,
            })?;
    }
    if bytes > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: bytes,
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
    let mut total_bytes = 0u64;
    collect_files(
        &input.staged_path,
        config,
        cancelled,
        &mut files,
        &mut total_bytes,
    )?;
    files.sort();
    let total = files.len() as u64;
    let base = crate::source_name(input);
    let mut aggregate = ParseStats::default();
    for (index, path) in files.into_iter().enumerate() {
        check_cancelled(cancelled)?;
        if aggregate.artifacts >= config.max_artifacts {
            return Err(PluginError::ArtifactLimit(config.max_artifacts));
        }
        let rel = path.strip_prefix(&input.staged_path).unwrap_or(&path);
        let mut child = input.clone();
        child.input_id = format!("{}:{}", input.input_id, index + 1);
        child.staged_path = path.clone();
        child.companions = sqlite_companions(&path);
        child
            .metadata
            .insert("source_path".into(), Value::String(join_source(&base, rel)));
        child.metadata.insert(
            "basename".into(),
            Value::String(
                path.file_name()
                    .and_then(|v| v.to_str())
                    .unwrap_or_default()
                    .into(),
            ),
        );
        let child_config = ParseConfig {
            max_artifacts: config.max_artifacts - aggregate.artifacts,
            ..config
        };
        match parse_file(&child, child_config, cancelled, sink) {
            Ok(stats) => aggregate.merge(stats),
            Err(PluginError::UnsupportedInput(_)) => {}
            Err(error) => emit_warning(
                "CHILD_INPUT_FAILED",
                format!("{}: {error}", rel.display()),
                &mut aggregate,
                sink,
            )?,
        }
        sink.progress(
            (index + 1) as u64,
            Some(total),
            "Scanning staged Android activity directory",
        )?;
    }
    Ok(aggregate)
}

fn collect_files(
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
        let md = fs::symlink_metadata(entry.path())?;
        if md.file_type().is_symlink() {
            continue;
        }
        if md.is_dir() {
            collect_files(&entry.path(), config, cancelled, files, total_bytes)?
        } else if md.is_file() && is_supported_path(&entry.path()) {
            *total_bytes = total_bytes
                .checked_add(md.len())
                .ok_or(PluginError::InputTooLarge {
                    actual: u64::MAX,
                    limit: config.max_input_bytes,
                })?;
            for companion in sqlite_companions(&entry.path()) {
                *total_bytes = total_bytes
                    .checked_add(fs::metadata(companion)?.len())
                    .ok_or(PluginError::InputTooLarge {
                        actual: u64::MAX,
                        limit: config.max_input_bytes,
                    })?;
            }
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
        .or_else(|| input.staged_path.file_name().and_then(|v| v.to_str()))
        .unwrap_or_default()
        .to_ascii_lowercase();
    let source = crate::source_name(input)
        .replace('\\', "/")
        .to_ascii_lowercase();
    let mut stats = match name.as_str() {
        "calendar.db"
            if source.contains("providers.calendar") || source.ends_with("/calendar.db") =>
        {
            parse_calendar(input, config, cancelled, sink)?
        }
        "package-usage.list" => parse_package_usage(input, config, cancelled, sink)?,
        "internal.db" | "external.db"
            if source.contains("providers.media") || source.contains("media.module") =>
        {
            parse_media(input, config, cancelled, sink)?
        }
        "healthconnect.db" => parse_health(input, config, cancelled, sink)?,
        _ => return Err(PluginError::UnsupportedInput(name)),
    };
    stats.inputs += 1;
    Ok(stats)
}

fn is_supported_path(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or_default();
    if !is_supported_name(name) {
        return false;
    }
    let lower = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    match name.to_ascii_lowercase().as_str() {
        "internal.db" | "external.db" => {
            lower.contains("providers.media") || lower.contains("media.module")
        }
        "calendar.db" => lower.contains("providers.calendar") || lower.ends_with("/calendar.db"),
        _ => true,
    }
}
pub fn is_supported_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "calendar.db" | "package-usage.list" | "internal.db" | "external.db" | "healthconnect.db"
    )
}
fn sqlite_companions(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let raw = path.as_os_str().to_string_lossy();
    for suffix in ["-wal", "-shm"] {
        let candidate = PathBuf::from(format!("{raw}{suffix}"));
        if candidate.is_file() {
            out.push(candidate)
        }
    }
    out
}
fn join_source(base: &str, relative: &Path) -> String {
    let b = base.replace('\\', "/").trim_end_matches('/').to_owned();
    let r = relative.to_string_lossy().replace('\\', "/");
    if b.is_empty() { r } else { format!("{b}/{r}") }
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
        sink.progress(stats.artifacts, None, "Parsing Android activity")?;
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
        code: code.into(),
        message: message.into(),
    })?;
    stats.warnings += 1;
    Ok(())
}
