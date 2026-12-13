use std::{collections::BTreeSet, path::PathBuf, time::Duration};

use serde_json::Value;

use crate::model::{PluginError, RawConfig};

const MAX_FILTER_BYTES: usize = 64 * 1024;
const MAX_EXPRESSION_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    Auto,
    External,
    Fake,
}

#[derive(Debug, Clone)]
pub struct PlasoConfig {
    pub backend: BackendKind,
    pub log2timeline_path: Option<PathBuf>,
    pub psort_path: Option<PathBuf>,
    pub timezone: String,
    pub output_timezone: String,
    pub parser_expression: String,
    pub file_filter_yaml: Option<String>,
    pub workers: u8,
    pub timeout: Duration,
    pub max_input_bytes: u64,
    pub max_disk_bytes: u64,
    pub max_export_bytes: u64,
    pub max_events: u64,
    pub max_event_bytes: usize,
    pub temp_directory: PathBuf,
    pub excluded_event_sources: BTreeSet<String>,
    pub excluded_timestamp_descriptions: BTreeSet<String>,
}

impl PlasoConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let raw: RawConfig = serde_json::from_value(value.clone())?;
        let backend = match raw.backend.as_deref().unwrap_or("auto") {
            "auto" => BackendKind::Auto,
            "external" => BackendKind::External,
            "fake" if raw.allow_test_backend => BackendKind::Fake,
            "fake" => {
                return Err(PluginError::InvalidConfig(
                    "the deterministic fake backend is test-only; allowTestBackend must be true"
                        .into(),
                ));
            }
            other => {
                return Err(PluginError::InvalidConfig(format!(
                    "unsupported backend {other:?}; expected auto, external, or fake"
                )));
            }
        };

        let timezone = validate_token(raw.timezone.as_deref().unwrap_or("UTC"), "timezone", 128)?;
        let output_timezone = validate_token(
            raw.output_timezone.as_deref().unwrap_or("UTC"),
            "outputTimezone",
            128,
        )?;

        let enabled = raw
            .enable_slow_parsers
            .iter()
            .map(|value| value.to_ascii_lowercase())
            .collect::<BTreeSet<_>>();
        if enabled
            .iter()
            .any(|value| value != "winreg" && value != "pe")
        {
            return Err(PluginError::InvalidConfig(
                "enableSlowParsers accepts only winreg and pe".into(),
            ));
        }

        let base = raw.parser_expression.as_deref().unwrap_or("");
        validate_expression(base)?;
        let mut components = base
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        if explicitly_enabled(&components, "chrome_cache") {
            return Err(PluginError::InvalidConfig(
                "chrome_cache is always disabled to avoid duplicate browser events".into(),
            ));
        }
        ensure_excluded(&mut components, "chrome_cache");
        for slow in ["winreg", "pe"] {
            if !enabled.contains(slow) && explicitly_enabled(&components, slow) {
                return Err(PluginError::InvalidConfig(format!(
                    "{slow} requires explicit enableSlowParsers opt-in"
                )));
            }
            if !enabled.contains(slow) {
                ensure_excluded(&mut components, slow);
            }
        }
        let parser_expression = components.join(",");

        let file_filter_yaml = raw.file_filter_yaml;
        if let Some(filter) = &file_filter_yaml {
            if filter.len() > MAX_FILTER_BYTES {
                return Err(PluginError::InvalidConfig(format!(
                    "fileFilterYaml exceeds {MAX_FILTER_BYTES} bytes"
                )));
            }
            if filter.bytes().any(|byte| byte == 0) {
                return Err(PluginError::InvalidConfig(
                    "fileFilterYaml contains a NUL byte".into(),
                ));
            }
        }

        let workers = raw.workers.unwrap_or(2);
        if !(1..=8).contains(&workers) {
            return Err(PluginError::InvalidConfig(
                "workers must be between 1 and 8".into(),
            ));
        }
        let timeout_seconds = raw.timeout_seconds.unwrap_or(14_400);
        if !(1..=86_400).contains(&timeout_seconds) {
            return Err(PluginError::InvalidConfig(
                "timeoutSeconds must be between 1 and 86400".into(),
            ));
        }
        let max_event_bytes = raw.max_event_bytes.unwrap_or(1024 * 1024);
        if !(1024..=16 * 1024 * 1024).contains(&max_event_bytes) {
            return Err(PluginError::InvalidConfig(
                "maxEventBytes must be between 1024 and 16777216".into(),
            ));
        }

        let max_input_bytes = raw
            .max_input_bytes
            .unwrap_or(16 * 1024 * 1024 * 1024 * 1024);
        let max_disk_bytes = raw.max_disk_bytes.unwrap_or(64 * 1024 * 1024 * 1024);
        let max_export_bytes = raw.max_export_bytes.unwrap_or(8 * 1024 * 1024 * 1024);
        let max_events = raw.max_events.unwrap_or(10_000_000);
        for (name, value) in [
            ("maxInputBytes", max_input_bytes),
            ("maxDiskBytes", max_disk_bytes),
            ("maxExportBytes", max_export_bytes),
            ("maxEvents", max_events),
        ] {
            if value == 0 {
                return Err(PluginError::InvalidConfig(format!(
                    "{name} must be greater than zero"
                )));
            }
        }
        if max_export_bytes > max_disk_bytes {
            return Err(PluginError::InvalidConfig(
                "maxExportBytes cannot exceed maxDiskBytes".into(),
            ));
        }

        let temp_directory = raw.temp_directory.unwrap_or_else(std::env::temp_dir);
        let excluded_event_sources = raw
            .excluded_event_sources
            .unwrap_or_else(|| vec!["FILE".into(), "WEBHIST".into(), "UNKNOWN".into()])
            .into_iter()
            .map(|value| value.to_ascii_uppercase())
            .collect();
        let excluded_timestamp_descriptions = raw
            .excluded_timestamp_descriptions
            .unwrap_or_else(|| vec!["PE Import Time".into()])
            .into_iter()
            .map(|value| value.to_ascii_lowercase())
            .collect();

        Ok(Self {
            backend,
            log2timeline_path: raw.log2timeline_path,
            psort_path: raw.psort_path,
            timezone,
            output_timezone,
            parser_expression,
            file_filter_yaml,
            workers,
            timeout: Duration::from_secs(timeout_seconds),
            max_input_bytes,
            max_disk_bytes,
            max_export_bytes,
            max_events,
            max_event_bytes,
            temp_directory,
            excluded_event_sources,
            excluded_timestamp_descriptions,
        })
    }
}

fn validate_token(value: &str, name: &str, maximum: usize) -> Result<String, PluginError> {
    if value.is_empty()
        || value.len() > maximum
        || value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be a non-empty printable value up to {maximum} bytes"
        )));
    }
    Ok(value.to_owned())
}

fn validate_expression(value: &str) -> Result<(), PluginError> {
    if value.len() > MAX_EXPRESSION_BYTES
        || value
            .bytes()
            .any(|byte| byte == 0 || byte == b'\n' || byte == b'\r')
    {
        return Err(PluginError::InvalidConfig(format!(
            "parserExpression must be a single line up to {MAX_EXPRESSION_BYTES} bytes"
        )));
    }
    Ok(())
}

fn explicitly_enabled(components: &[String], parser: &str) -> bool {
    components
        .iter()
        .any(|part| part.eq_ignore_ascii_case(parser))
}

fn ensure_excluded(components: &mut Vec<String>, parser: &str) {
    let negative = components.iter().any(|part| {
        part.strip_prefix('!')
            .is_some_and(|value| value.eq_ignore_ascii_case(parser))
    });
    if !negative {
        components.push(format!("!{parser}"));
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn compatibility_defaults_disable_duplicate_and_slow_parsers() {
        let config = PlasoConfig::from_json(&json!({})).unwrap();
        assert_eq!(config.workers, 2);
        assert!(config.parser_expression.contains("!chrome_cache"));
        assert!(config.parser_expression.contains("!winreg"));
        assert!(config.parser_expression.contains("!pe"));
        assert!(config.excluded_event_sources.contains("FILE"));
        assert!(config.excluded_event_sources.contains("WEBHIST"));
    }

    #[test]
    fn slow_parser_enablement_is_explicit() {
        let config = PlasoConfig::from_json(&json!({
            "parserExpression":"winevtx,winreg",
            "enableSlowParsers":["winreg"]
        }))
        .unwrap();
        assert!(config.parser_expression.starts_with("winevtx"));
        assert!(config.parser_expression.contains("winreg"));
        assert!(!config.parser_expression.contains("!winreg"));
        assert!(config.parser_expression.contains("!pe"));
        assert!(config.parser_expression.contains("!chrome_cache"));
    }

    #[test]
    fn duplicate_and_slow_parsers_cannot_bypass_explicit_policy() {
        assert!(PlasoConfig::from_json(&json!({"parserExpression":"chrome_cache"})).is_err());
        assert!(PlasoConfig::from_json(&json!({"parserExpression":"winreg"})).is_err());
    }

    #[test]
    fn fake_backend_requires_an_explicit_test_gate() {
        let error = PlasoConfig::from_json(&json!({"backend":"fake"})).unwrap_err();
        assert_eq!(error.code(), "INVALID_CONFIG");
    }
}
