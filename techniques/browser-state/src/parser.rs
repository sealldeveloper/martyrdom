use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::{
    model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Warning},
    network_state::parse_network_state,
    preferences::parse_preferences,
    transport_security::parse_transport_security,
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
        .or_else(|| input.staged_path.file_name().and_then(|name| name.to_str()))
        .unwrap_or_default();

    if basename.eq_ignore_ascii_case("Preferences")
        || basename.eq_ignore_ascii_case("Secure Preferences")
    {
        parse_preferences(input, basename, config, &cancelled, sink)
    } else if basename.eq_ignore_ascii_case("Network Persistent State") {
        parse_network_state(input, config, &cancelled, sink)
    } else if basename.eq_ignore_ascii_case("TransportSecurity") {
        parse_transport_security(input, config, &cancelled, sink)
    } else {
        Err(PluginError::UnsupportedInput(basename.to_owned()))
    }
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
    record_kind: &str,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if stats.artifacts >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    sink.artifact(artifact)?;
    stats.record(record_kind);
    if stats.artifacts.is_multiple_of(config.progress_interval) {
        sink.progress(stats.artifacts, None, "Parsing Chromium browser state")?;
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
