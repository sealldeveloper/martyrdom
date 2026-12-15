use std::sync::{Arc, atomic::AtomicBool};

use crate::{
    chromium,
    model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Warning},
    safari, state,
    util::{check_cancel, normalized_source_path},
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

#[derive(Debug, Default)]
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
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancel(&cancelled)?;
    if config.max_artifacts < 1 {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    sink.progress(0, Some(1), "Reading browser extension metadata")?;
    let path = normalized_source_path(input);
    let lower = path.to_ascii_lowercase();
    if lower.ends_with("/preferences") || lower.ends_with("/secure preferences") {
        let (artifacts, warnings) = state::parse(input, config, &cancelled)?;
        let mut stats = ParseStats::default();
        for warning in warnings {
            sink.warning(warning)?;
            stats.warnings += 1;
        }
        for artifact in artifacts {
            check_cancel(&cancelled)?;
            sink.artifact(artifact)?;
            stats.artifacts += 1;
        }
        stats
            .formats
            .insert("chromium_profile_extension_state".into(), stats.artifacts);
        sink.progress(1, Some(1), "Parsed Chromium extension profile state")?;
        return Ok(stats);
    }
    let parsed = if lower.ends_with("/manifest.json") || lower == "manifest.json" {
        chromium::parse(input, config, &cancelled)?
    } else if lower.ends_with("/info.plist") || lower == "info.plist" {
        safari::parse(input, config, &cancelled)?
    } else {
        return Err(PluginError::UnsupportedInput(format!(
            "unsupported extension metadata path {path:?}"
        )));
    };
    check_cancel(&cancelled)?;

    let mut stats = ParseStats::default();
    for warning in parsed.warnings {
        sink.warning(warning)?;
        stats.warnings += 1;
    }
    sink.artifact(parsed.artifact)?;
    stats.artifacts = 1;
    stats.formats.insert(parsed.format.into(), 1);
    sink.progress(1, Some(1), "Parsed browser extension metadata")?;
    Ok(stats)
}
