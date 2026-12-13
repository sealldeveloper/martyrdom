use std::{collections::BTreeSet, path::PathBuf, time::Duration};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{PluginError, RawConfig, RawPlugin};

const MAX_PLUGIN_NAME_BYTES: usize = 256;
const MAX_ARGUMENT_BYTES: usize = 4096;
const MAX_PLUGINS: usize = 64;
const MAX_SYMBOL_DIRECTORIES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    Auto,
    External,
    Fake,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginCategory {
    Process,
    Network,
    Module,
    Handle,
    Registry,
    Timeline,
}

impl PluginCategory {
    pub fn artifact_type(self) -> &'static str {
        match self {
            Self::Process => "memory.process",
            Self::Network => "memory.network",
            Self::Module => "memory.module",
            Self::Handle => "memory.handle",
            Self::Registry => "memory.registry",
            Self::Timeline => "timeline.event",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginSpec {
    pub name: String,
    pub arguments: Vec<String>,
    pub category: PluginCategory,
}

#[derive(Debug, Clone)]
pub struct VolatilityConfig {
    pub backend: BackendKind,
    pub volatility_path: Option<PathBuf>,
    pub python_path: Option<PathBuf>,
    pub volatility_module: Option<String>,
    pub plugins: Vec<PluginSpec>,
    pub symbol_directories: Vec<PathBuf>,
    pub timeout: Duration,
    pub probe_timeout: Duration,
    pub max_input_bytes: u64,
    pub max_disk_bytes: u64,
    pub max_plugin_output_bytes: u64,
    pub max_rows: u64,
    pub max_row_bytes: usize,
    pub max_tree_depth: usize,
    pub temp_directory: PathBuf,
}

impl VolatilityConfig {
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

        if raw.plugins.is_empty() {
            return Err(PluginError::InvalidConfig(
                "plugins must explicitly select at least one supported Volatility plugin".into(),
            ));
        }
        if raw.plugins.len() > MAX_PLUGINS {
            return Err(PluginError::InvalidConfig(format!(
                "plugins contains more than {MAX_PLUGINS} entries"
            )));
        }
        let mut seen = BTreeSet::new();
        let mut plugins = Vec::with_capacity(raw.plugins.len());
        for raw_plugin in raw.plugins {
            let (name, arguments) = match raw_plugin {
                RawPlugin::Name(name) => (name, Vec::new()),
                RawPlugin::Detailed { name, arguments } => (name, arguments),
            };
            validate_plugin_name(&name)?;
            let category = classify_plugin(&name).ok_or_else(|| {
                PluginError::InvalidConfig(format!(
                    "plugin {name:?} is not in the non-dumping process/network/module/handle/registry/timeline allowlist"
                ))
            })?;
            validate_arguments(&arguments)?;
            let identity = format!("{name}\u{0}{}", arguments.join("\u{0}"));
            if !seen.insert(identity) {
                return Err(PluginError::InvalidConfig(format!(
                    "duplicate plugin invocation for {name:?}"
                )));
            }
            plugins.push(PluginSpec {
                name,
                arguments,
                category,
            });
        }

        if raw.symbol_directories.len() > MAX_SYMBOL_DIRECTORIES {
            return Err(PluginError::InvalidConfig(format!(
                "symbolDirectories contains more than {MAX_SYMBOL_DIRECTORIES} paths"
            )));
        }
        if raw.volatility_module.is_some() && raw.volatility_path.is_some() {
            return Err(PluginError::InvalidConfig(
                "volatilityModule and volatilityPath are mutually exclusive".into(),
            ));
        }
        if raw.volatility_module.is_some() && raw.python_path.is_none() {
            return Err(PluginError::InvalidConfig(
                "volatilityModule requires an explicit pythonPath".into(),
            ));
        }
        if let Some(module) = &raw.volatility_module {
            validate_module_name(module)?;
        }

        let timeout_seconds = bounded_u64(
            raw.timeout_seconds.unwrap_or(21_600),
            1,
            86_400,
            "timeoutSeconds",
        )?;
        let probe_timeout_seconds = bounded_u64(
            raw.probe_timeout_seconds.unwrap_or(15),
            1,
            120,
            "probeTimeoutSeconds",
        )?;
        let max_input_bytes = nonzero(
            raw.max_input_bytes.unwrap_or(8 * 1024 * 1024 * 1024 * 1024),
            "maxInputBytes",
        )?;
        let max_disk_bytes = nonzero(
            raw.max_disk_bytes.unwrap_or(16 * 1024 * 1024 * 1024),
            "maxDiskBytes",
        )?;
        let max_plugin_output_bytes = nonzero(
            raw.max_plugin_output_bytes
                .unwrap_or(2 * 1024 * 1024 * 1024),
            "maxPluginOutputBytes",
        )?;
        if max_plugin_output_bytes > max_disk_bytes {
            return Err(PluginError::InvalidConfig(
                "maxPluginOutputBytes cannot exceed maxDiskBytes".into(),
            ));
        }
        let max_rows = nonzero(raw.max_rows.unwrap_or(5_000_000), "maxRows")?;
        let max_row_bytes = raw.max_row_bytes.unwrap_or(4 * 1024 * 1024);
        if !(1024..=64 * 1024 * 1024).contains(&max_row_bytes) {
            return Err(PluginError::InvalidConfig(
                "maxRowBytes must be between 1024 and 67108864".into(),
            ));
        }
        let max_tree_depth = raw.max_tree_depth.unwrap_or(256);
        if !(1..=4096).contains(&max_tree_depth) {
            return Err(PluginError::InvalidConfig(
                "maxTreeDepth must be between 1 and 4096".into(),
            ));
        }

        Ok(Self {
            backend,
            volatility_path: raw.volatility_path,
            python_path: raw.python_path,
            volatility_module: raw.volatility_module,
            plugins,
            symbol_directories: raw.symbol_directories,
            timeout: Duration::from_secs(timeout_seconds),
            probe_timeout: Duration::from_secs(probe_timeout_seconds),
            max_input_bytes,
            max_disk_bytes,
            max_plugin_output_bytes,
            max_rows,
            max_row_bytes,
            max_tree_depth,
            temp_directory: raw.temp_directory.unwrap_or_else(std::env::temp_dir),
        })
    }
}

pub fn classify_plugin(name: &str) -> Option<PluginCategory> {
    let lower = name.to_ascii_lowercase();
    if lower == "timeliner.timeliner" || lower.ends_with(".timeliner") {
        Some(PluginCategory::Timeline)
    } else if [
        "windows.registry.hivelist.hivelist",
        "windows.registry.hivescan.hivescan",
        "windows.registry.printkey.printkey",
        "windows.registry.userassist.userassist",
    ]
    .contains(&lower.as_str())
    {
        Some(PluginCategory::Registry)
    } else if [".pslist.", ".pstree.", ".psscan."]
        .iter()
        .any(|marker| lower.contains(marker))
    {
        Some(PluginCategory::Process)
    } else if [".netscan.", ".netstat.", ".sockstat."]
        .iter()
        .any(|marker| lower.contains(marker))
    {
        Some(PluginCategory::Network)
    } else if [".dlllist.", ".modules.", ".modscan.", ".lsmod."]
        .iter()
        .any(|marker| lower.contains(marker))
    {
        Some(PluginCategory::Module)
    } else if [".handles.", ".lsof."]
        .iter()
        .any(|marker| lower.contains(marker))
    {
        Some(PluginCategory::Handle)
    } else {
        None
    }
}

fn validate_plugin_name(name: &str) -> Result<(), PluginError> {
    if name.is_empty()
        || name.len() > MAX_PLUGIN_NAME_BYTES
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || !name.contains('.')
    {
        return Err(PluginError::InvalidConfig(format!(
            "invalid Volatility plugin name {name:?}"
        )));
    }
    Ok(())
}

fn validate_module_name(name: &str) -> Result<(), PluginError> {
    if name.is_empty()
        || name.len() > 256
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_')
    {
        return Err(PluginError::InvalidConfig(
            "volatilityModule must be a dotted Python module name".into(),
        ));
    }
    Ok(())
}

fn validate_arguments(arguments: &[String]) -> Result<(), PluginError> {
    if arguments.len() > 64 {
        return Err(PluginError::InvalidConfig(
            "one plugin invocation contains more than 64 arguments".into(),
        ));
    }
    let reserved = [
        "-c",
        "--config",
        "-p",
        "--plugin-dirs",
        "-s",
        "--symbol-dirs",
        "-l",
        "--log",
        "-o",
        "--output-dir",
        "-r",
        "--renderer",
        "-f",
        "--file",
        "--single-location",
        "--single-swap-locations",
        "--save-config",
        "--write-config",
        "--clear-cache",
        "--cache-path",
        "--offline",
        "--dump",
    ];
    for argument in arguments {
        if argument.is_empty()
            || argument.len() > MAX_ARGUMENT_BYTES
            || argument
                .bytes()
                .any(|byte| byte == 0 || byte == b'\n' || byte == b'\r')
        {
            return Err(PluginError::InvalidConfig(
                "plugin arguments must be non-empty single-line values up to 4096 bytes".into(),
            ));
        }
        let option = argument.split('=').next().unwrap_or(argument);
        if reserved
            .iter()
            .any(|item| option.eq_ignore_ascii_case(item))
        {
            return Err(PluginError::InvalidConfig(format!(
                "plugin argument {argument:?} attempts to override a worker-controlled option"
            )));
        }
    }
    Ok(())
}

fn nonzero(value: u64, name: &str) -> Result<u64, PluginError> {
    if value == 0 {
        Err(PluginError::InvalidConfig(format!(
            "{name} must be greater than zero"
        )))
    } else {
        Ok(value)
    }
}

fn bounded_u64(value: u64, minimum: u64, maximum: u64, name: &str) -> Result<u64, PluginError> {
    if !(minimum..=maximum).contains(&value) {
        Err(PluginError::InvalidConfig(format!(
            "{name} must be between {minimum} and {maximum}"
        )))
    } else {
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn requires_explicit_supported_plugins() {
        assert!(VolatilityConfig::from_json(&json!({})).is_err());
        let config = VolatilityConfig::from_json(&json!({
            "plugins":[
                "windows.pslist.PsList",
                {"name":"windows.registry.printkey.PrintKey","arguments":["--key","Software"]}
            ]
        }))
        .unwrap();
        assert_eq!(config.plugins.len(), 2);
        assert_eq!(config.plugins[0].category, PluginCategory::Process);
        assert_eq!(config.plugins[1].category, PluginCategory::Registry);
    }

    #[test]
    fn rejects_dumping_and_worker_override_arguments() {
        for argument in ["--dump", "--offline", "-o", "--plugin-dirs=/tmp/evil"] {
            assert!(
                VolatilityConfig::from_json(&json!({
                    "plugins":[{"name":"windows.pslist.PsList","arguments":[argument]}]
                }))
                .is_err()
            );
        }
    }

    #[test]
    fn fake_backend_requires_gate() {
        assert!(
            VolatilityConfig::from_json(&json!({
                "backend":"fake",
                "plugins":["windows.pslist.PsList"]
            }))
            .is_err()
        );
    }

    #[test]
    fn only_requested_analysis_families_are_allowed() {
        assert!(classify_plugin("windows.netscan.NetScan").is_some());
        assert!(classify_plugin("windows.dumpfiles.DumpFiles").is_none());
        assert!(classify_plugin("windows.malfind.Malfind").is_none());
    }
}
