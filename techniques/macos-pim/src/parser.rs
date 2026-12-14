use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Map, Value};

use crate::{
    model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Warning, provenance},
    sqlite,
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress: Vec<(u64, Option<u64>, String)>,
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
        self.progress.push((completed, total, message.into()));
        Ok(())
    }
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let metadata = std::fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged input is not a regular non-symlink file".into(),
        ));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    let stats = sqlite::parse_store(input, config, cancelled, sink)?;
    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "macOS PIM store parsed",
    )?;
    Ok(stats)
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) fn see_record(config: ParseConfig, stats: &mut ParseStats) -> Result<(), PluginError> {
    stats.records_seen += 1;
    if stats.records_seen > config.max_records {
        Err(PluginError::RecordLimit(config.max_records))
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
    stats.record(&artifact.artifact_type);
    sink.artifact(artifact)
}

pub(crate) fn emit_warning(
    code: &str,
    message: impl Into<String>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    stats.warnings += 1;
    sink.warning(Warning {
        code: code.into(),
        message: message.into(),
    })
}

pub(crate) fn artifact(
    input: &InputMessage,
    artifact_type: &str,
    category: &str,
    timestamp: Option<String>,
    attributes: Map<String, Value>,
    format: &str,
    locator: impl Into<String>,
) -> Artifact {
    Artifact {
        artifact_type: artifact_type.into(),
        category: category.into(),
        timestamp,
        attributes,
        provenance: provenance(input, format, locator),
        sensitivity: "private".into(),
    }
}

pub(crate) fn safe_text(value: &str, max: usize) -> Option<String> {
    let value = value.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if value.is_empty() || value.len() > max || value.chars().any(|c| c == '\0') {
        None
    } else {
        Some(value.to_owned())
    }
}
