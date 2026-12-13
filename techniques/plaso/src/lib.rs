//! Bounded, read-only adapter for external Plaso timeline collection.
//!
//! Plaso is not bundled by this crate. A real run requires compatible
//! `log2timeline` and `psort` executables configured explicitly, packaged beside
//! the worker, or available on `PATH`. The deterministic fake backend exists
//! only for protocol and normalization tests and requires an explicit gate.

mod backend;
mod config;
mod model;
mod normalize;

use std::{fs, sync::atomic::AtomicBool, time::Instant};

pub use backend::{Backend, probe_backend};
pub use config::{BackendKind, PlasoConfig};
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
    config: &PlasoConfig,
    backend: &Backend,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(PluginError::Cancelled);
    }
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if !metadata.file_type().is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular disk-image file",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    let temp_root = fs::canonicalize(&config.temp_directory).map_err(|error| {
        PluginError::InvalidConfig(format!(
            "tempDirectory {} is unavailable: {error}",
            config.temp_directory.display()
        ))
    })?;
    if !temp_root.is_dir() {
        return Err(PluginError::InvalidConfig(format!(
            "tempDirectory {} is not a directory",
            temp_root.display()
        )));
    }
    let work = tempfile::Builder::new()
        .prefix("postmortem-plaso-")
        .tempdir_in(&temp_root)?;
    let deadline = Instant::now() + config.timeout;
    sink.progress(0, None, "Collecting Plaso events")?;
    let (export, version) =
        backend::generate_export(backend, config, input, work.path(), deadline, cancelled)?;
    sink.progress(0, None, "Normalizing Plaso events")?;
    let backend_name = match backend {
        Backend::External(_) => "external",
        Backend::Fake => "fake",
        Backend::Unavailable(_) => "unavailable",
    };
    normalize::stream_export(
        &export,
        input,
        config,
        &version,
        backend_name,
        cancelled,
        sink,
    )
}
