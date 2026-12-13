//! Bounded, offline adapter for an external Volatility 3 installation.
//!
//! The Volatility framework and symbols are not bundled by this crate. The
//! worker invokes only explicitly selected non-dumping plugins, forces offline
//! mode, isolates Volatility's configuration/cache, and normalizes JSONL rows.

mod backend;
mod config;
mod model;
mod normalize;

use std::{fs, path::PathBuf, sync::atomic::AtomicBool, time::Instant};

pub use backend::{Backend, probe_backend};
pub use config::{BackendKind, PluginCategory, PluginSpec, VolatilityConfig};
pub use model::{Artifact, Capability, InputMessage, ParseStats, PluginError, Warning};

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
        self.progress.push((completed, total, message.to_owned()));
        Ok(())
    }
}

pub fn analyze_input(
    input: &InputMessage,
    config: &VolatilityConfig,
    backend: &Backend,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if !metadata.file_type().is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular memory-image file",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }

    let temp_root = canonical_directory(&config.temp_directory, "tempDirectory")?;
    let mut runtime_config = config.clone();
    runtime_config.symbol_directories = config
        .symbol_directories
        .iter()
        .map(|path| canonical_directory(path, "symbolDirectories entry"))
        .collect::<Result<Vec<_>, _>>()?;
    let work = tempfile::Builder::new()
        .prefix("postmortem-volatility-")
        .tempdir_in(&temp_root)?;
    let deadline = Instant::now() + config.timeout;
    let backend_name = match backend {
        Backend::External(_) => "external",
        Backend::Fake => "fake",
        Backend::Unavailable(_) => "unavailable",
    };
    let mut stats = ParseStats {
        plugins_requested: config.plugins.len() as u64,
        backend: backend_name.into(),
        ..ParseStats::default()
    };
    let mut total_rows = 0_u64;

    for (index, plugin) in runtime_config.plugins.iter().enumerate() {
        check_cancelled(cancelled)?;
        sink.progress(
            index as u64,
            Some(runtime_config.plugins.len() as u64),
            &format!("Running Volatility plugin {}", plugin.name),
        )?;
        let export = backend::run_plugin(
            backend,
            &runtime_config,
            input,
            plugin,
            index,
            work.path(),
            deadline,
            cancelled,
        );
        let (path, version) = match export {
            Ok(export) => export,
            Err(PluginError::ExternalProcess(message)) => {
                stats.plugins_failed += 1;
                stats.warnings += 1;
                sink.warning(Warning {
                    code: "VOLATILITY_PLUGIN_FAILED".into(),
                    message,
                })?;
                continue;
            }
            Err(error) => return Err(error),
        };
        let plugin_stats = normalize::stream_export(
            &path,
            input,
            &runtime_config,
            plugin,
            &version,
            backend_name,
            deadline,
            cancelled,
            &mut total_rows,
            sink,
        )?;
        stats.artifacts += plugin_stats.artifacts;
        stats.warnings += plugin_stats.warnings;
        stats.skipped += plugin_stats.skipped;
        stats.plugins_succeeded += 1;
        sink.progress(
            (index + 1) as u64,
            Some(runtime_config.plugins.len() as u64),
            &format!("Completed Volatility plugin {}", plugin.name),
        )?;
    }
    Ok(stats)
}

fn canonical_directory(path: &std::path::Path, label: &str) -> Result<PathBuf, PluginError> {
    let canonical = fs::canonicalize(path).map_err(|error| {
        PluginError::InvalidConfig(format!(
            "{label} {} is unavailable: {error}",
            path.display()
        ))
    })?;
    let metadata = fs::symlink_metadata(&canonical)?;
    if !metadata.file_type().is_dir() {
        return Err(PluginError::InvalidConfig(format!(
            "{label} {} is not a directory",
            canonical.display()
        )));
    }
    Ok(canonical)
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
