use std::{
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::{
    model::{
        Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Warning, input_basename,
        source_name,
    },
    registry::parse_registry_hive,
    scheduled_tasks::parse_scheduled_task,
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

    let basename = input_basename(input);
    let lower = basename.to_ascii_lowercase();
    let source = source_name(input).replace('\\', "/").to_ascii_lowercase();
    if source
        .find("windows/system32/tasks/")
        .is_some_and(|position| position == 0 || source.as_bytes().get(position - 1) == Some(&b'/'))
    {
        return parse_scheduled_task(input, config, &cancelled, sink);
    }
    if lower == "recentfilecache.bcf" {
        return crate::recent::parse(input, config, &cancelled, sink);
    }
    if matches!(
        lower.as_str(),
        "amcache.hve" | "system" | "software" | "ntuser.dat"
    ) {
        return parse_registry_hive(input, &lower, config, &cancelled, sink);
    }

    let mut prefix = [0u8; 4096];
    let prefix_length = std::fs::File::open(&input.staged_path)
        .and_then(|mut file| file.read(&mut prefix))
        .unwrap_or(0);
    let looks_like_task = lower.ends_with(".xml")
        || String::from_utf8_lossy(&prefix[..prefix_length]).contains("<Task");
    if looks_like_task {
        return parse_scheduled_task(input, config, &cancelled, sink);
    }

    Err(PluginError::UnsupportedInput(basename))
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
        sink.progress(
            stats.artifacts,
            None,
            "Parsing Windows execution and persistence evidence",
        )?;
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
        code: code.into(),
        message: message.into(),
    })?;
    stats.warnings += 1;
    Ok(())
}
