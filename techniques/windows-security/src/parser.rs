use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::{
    audit, credential,
    model::{
        Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Warning, basename,
        source_name,
    },
    registry,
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

    let staged_len = metadata.len();
    let name = basename(input);
    let path = source_name(input).replace('\\', "/");
    let lower_path = path.to_ascii_lowercase();
    let mut stats = match name.as_str() {
        "system" | "software" | "security" | "ntuser.dat" => {
            registry::parse_registry_hive(input, &name, staged_len, config, &cancelled, sink)?
        }
        _ if audit::is_audit_policy_csv(&name, &lower_path) => {
            audit::parse_audit_policy_csv(input, staged_len, config, &cancelled, sink)?
        }
        _ if credential::is_credential_metadata_path(&lower_path) => {
            credential::parse_credential_metadata_file(input, staged_len, config, &cancelled, sink)?
        }
        _ => return Err(PluginError::UnsupportedInput(path)),
    };
    if stats.artifacts == 0 {
        emit_warning(
            "NO_SUPPORTED_SECURITY_RECORDS",
            "input parsed successfully but contained no supported security configuration records"
                .into(),
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

pub fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub fn emit_artifact(
    artifact: Artifact,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if stats.artifacts >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    let kind = artifact.artifact_type.clone();
    sink.artifact(artifact)?;
    stats.record_artifact(&kind);
    if stats.artifacts.is_multiple_of(config.progress_interval) {
        sink.progress(
            stats.artifacts,
            None,
            "Parsing Windows security configuration",
        )?;
    }
    Ok(())
}

pub fn emit_warning(
    code: &str,
    message: String,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    sink.warning(Warning {
        code: code.into(),
        message,
    })?;
    stats.warnings += 1;
    Ok(())
}
