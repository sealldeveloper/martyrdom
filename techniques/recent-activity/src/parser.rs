use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::{
    linux::{parse_dpkg_status, parse_os_release, parse_shell_history, parse_xbel},
    macos::parse_macos,
    model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Warning},
    recycle_bin::parse_recycle_index,
    registry::parse_registry_hive,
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
    let metadata = std::fs::metadata(&input.staged_path)?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    let basename = input
        .metadata
        .get("basename")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|value| value.to_str())
        })
        .unwrap_or_default();
    let source = crate::model::source_name(input).replace('\\', "/");
    let lower_name = basename.to_ascii_lowercase();
    let lower_source = source.to_ascii_lowercase();

    let mut stats = if matches!(lower_name.as_str(), "ntuser.dat" | "system" | "software") {
        parse_registry_hive(input, basename, config, &cancelled, sink)?
    } else if lower_name.starts_with("$i") && lower_source.contains("/$recycle.bin/") {
        parse_recycle_index(input, config, &cancelled, sink)?
    } else if lower_name == "recently-used.xbel" {
        parse_xbel(input, config, &cancelled, sink)?
    } else if matches!(
        lower_name.as_str(),
        ".bash_history" | ".zsh_history" | "fish_history"
    ) {
        parse_shell_history(input, &lower_name, config, &cancelled, sink)?
    } else if lower_name == "os-release" {
        parse_os_release(input, config, &cancelled, sink)?
    } else if lower_name == "status" && lower_source.contains("/var/lib/dpkg/") {
        parse_dpkg_status(input, config, &cancelled, sink)?
    } else if matches!(
        lower_name.as_str(),
        "systemversion.plist" | "info.plist" | "com.apple.recentitems.plist"
    ) || lower_name.ends_with(".webloc")
        || lower_name.ends_with(".sfl")
        || lower_name.ends_with(".sfl2")
        || lower_name.ends_with(".sfl3")
    {
        parse_macos(input, basename, config, &cancelled, sink)?
    } else {
        return Err(PluginError::UnsupportedInput(basename.to_owned()));
    };
    stats.bytes_read = metadata.len();
    Ok(stats)
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) fn emit_artifact(
    artifact: Artifact,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if stats.artifacts >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    let artifact_type = artifact.artifact_type.clone();
    sink.artifact(artifact)?;
    stats.record(&artifact_type);
    if stats.artifacts.is_multiple_of(config.progress_interval) {
        sink.progress(stats.artifacts, None, "Parsing recent activity")?;
    }
    Ok(())
}

pub(crate) fn emit_warning(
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
