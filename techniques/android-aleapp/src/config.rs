use std::path::PathBuf;

use serde::Deserialize;
use serde_json::Value;

use crate::PluginError;

pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_INPUT_FILES: u64 = 5_000_000;
pub const HARD_MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_OUTPUT_FILES: u64 = 2_000_000;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TSV_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TIMELINE_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TIMELINE_ROW_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TIMEOUT_SECONDS: u64 = 24 * 60 * 60;
pub const HARD_MAX_MEMORY_MB: u64 = 64 * 1024;
pub const HARD_MAX_FIELD_BYTES: usize = (isize::MAX - 1) as usize;

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum InputType {
    Auto,
    Fs,
    Zip,
    Tar,
    Gz,
}

impl InputType {
    pub const fn as_aleapp(self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::Fs => Some("fs"),
            Self::Zip => Some("zip"),
            Self::Tar => Some("tar"),
            Self::Gz => Some("gz"),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdapterConfig {
    #[serde(default)]
    pub backend_executable: Option<PathBuf>,
    #[serde(default)]
    pub output_directory: Option<PathBuf>,
    #[serde(default = "default_input_type")]
    pub input_type: InputType,
    #[serde(default = "default_max_input_bytes")]
    pub max_input_bytes: u64,
    #[serde(default = "default_max_input_files")]
    pub max_input_files: u64,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: u64,
    #[serde(default = "default_max_output_files")]
    pub max_output_files: u64,
    #[serde(default = "default_max_artifacts")]
    pub max_artifacts: u64,
    #[serde(default = "default_max_tsv_bytes")]
    pub max_tsv_bytes: u64,
    #[serde(default = "default_max_timeline_bytes")]
    pub max_timeline_bytes: u64,
    #[serde(default = "default_max_timeline_row_bytes")]
    pub max_timeline_row_bytes: u64,
    #[serde(default = "default_max_field_bytes")]
    pub max_field_bytes: usize,
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u64,
    #[serde(default = "default_memory_mb")]
    pub backend_memory_mb: u64,
    #[serde(default = "default_poll_millis")]
    pub poll_millis: u64,
    #[serde(default = "default_true")]
    pub emit_timeline: bool,
    #[serde(default = "default_true")]
    pub normalize_generic_tsv: bool,
}

const fn default_input_type() -> InputType {
    InputType::Auto
}
const fn default_max_input_bytes() -> u64 {
    (i64::MAX - 1) as u64}
const fn default_max_input_files() -> u64 {
    1_000_000
}
const fn default_max_output_bytes() -> u64 {
    (i64::MAX - 1) as u64}
const fn default_max_output_files() -> u64 {
    500_000
}
const fn default_max_artifacts() -> u64 {
    (i64::MAX - 1) as u64
}
const fn default_max_tsv_bytes() -> u64 {
    (i64::MAX - 1) as u64}
const fn default_max_timeline_bytes() -> u64 {
    8 * 1024 * 1024 * 1024
}
const fn default_max_timeline_row_bytes() -> u64 {
    8 * 1024 * 1024
}
const fn default_max_field_bytes() -> usize {
    (isize::MAX - 1) as usize}
const fn default_timeout_seconds() -> u64 {
    2 * 60 * 60
}
const fn default_memory_mb() -> u64 {
    4096
}
const fn default_poll_millis() -> u64 {
    100
}
const fn default_true() -> bool {
    true
}

impl Default for AdapterConfig {
    fn default() -> Self {
        Self {
            backend_executable: None,
            output_directory: None,
            input_type: default_input_type(),
            max_input_bytes: default_max_input_bytes(),
            max_input_files: default_max_input_files(),
            max_output_bytes: default_max_output_bytes(),
            max_output_files: default_max_output_files(),
            max_artifacts: default_max_artifacts(),
            max_tsv_bytes: default_max_tsv_bytes(),
            max_timeline_bytes: default_max_timeline_bytes(),
            max_timeline_row_bytes: default_max_timeline_row_bytes(),
            max_field_bytes: default_max_field_bytes(),
            timeout_seconds: default_timeout_seconds(),
            backend_memory_mb: default_memory_mb(),
            poll_millis: default_poll_millis(),
            emit_timeline: true,
            normalize_generic_tsv: true,
        }
    }
}

impl AdapterConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let config = if value.is_null() || value.as_object().is_some_and(|map| map.is_empty()) {
            Self::default()
        } else {
            serde_json::from_value(value.clone())
                .map_err(|error| PluginError::Config(error.to_string()))?
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), PluginError> {
        bounded(
            "maxInputBytes",
            self.max_input_bytes,
            1,
            HARD_MAX_INPUT_BYTES,
        )?;
        bounded(
            "maxInputFiles",
            self.max_input_files,
            1,
            HARD_MAX_INPUT_FILES,
        )?;
        bounded(
            "maxOutputBytes",
            self.max_output_bytes,
            1,
            HARD_MAX_OUTPUT_BYTES,
        )?;
        bounded(
            "maxOutputFiles",
            self.max_output_files,
            1,
            HARD_MAX_OUTPUT_FILES,
        )?;
        bounded("maxArtifacts", self.max_artifacts, 1, HARD_MAX_ARTIFACTS)?;
        bounded("maxTsvBytes", self.max_tsv_bytes, 1, HARD_MAX_TSV_BYTES)?;
        bounded(
            "maxTimelineBytes",
            self.max_timeline_bytes,
            1,
            HARD_MAX_TIMELINE_BYTES,
        )?;
        bounded(
            "maxTimelineRowBytes",
            self.max_timeline_row_bytes,
            1,
            HARD_MAX_TIMELINE_ROW_BYTES,
        )?;
        bounded(
            "maxFieldBytes",
            self.max_field_bytes as u64,
            1,
            HARD_MAX_FIELD_BYTES as u64,
        )?;
        bounded(
            "timeoutSeconds",
            self.timeout_seconds,
            1,
            HARD_MAX_TIMEOUT_SECONDS,
        )?;
        bounded(
            "backendMemoryMb",
            self.backend_memory_mb,
            64,
            HARD_MAX_MEMORY_MB,
        )?;
        bounded("pollMillis", self.poll_millis, 10, 10_000)?;
        for (name, path) in [
            ("backendExecutable", self.backend_executable.as_ref()),
            ("outputDirectory", self.output_directory.as_ref()),
        ] {
            if let Some(path) = path
                && !path.is_absolute()
            {
                return Err(PluginError::Config(format!(
                    "{name} must be an absolute path"
                )));
            }
        }
        Ok(())
    }
}

fn bounded(name: &str, value: u64, minimum: u64, maximum: u64) -> Result<(), PluginError> {
    if !(minimum..=maximum).contains(&value) {
        return Err(PluginError::Config(format!(
            "{name} must be between {minimum} and {maximum}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn rejects_relative_execution_paths_and_unknown_keys() {
        assert!(AdapterConfig::from_json(&json!({"backendExecutable":"aleapp"})).is_err());
        assert!(AdapterConfig::from_json(&json!({"network":true})).is_err());
    }

    #[test]
    fn clamps_nothing_and_rejects_unsafe_limits() {
        assert!(AdapterConfig::from_json(&json!({"timeoutSeconds":0})).is_err());
        assert!(AdapterConfig::from_json(&json!({"maxTimelineRowBytes":0})).is_err());
        assert!(AdapterConfig::from_json(&json!({"maxArtifacts":5})).is_ok());
    }
}
