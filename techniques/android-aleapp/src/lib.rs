mod backend;
mod config;
mod model;
mod normalize;

use std::{fs, sync::atomic::AtomicBool};

pub use backend::{BackendInfo, BackendRun, Inventory, inspect_input, probe_backend, run_backend};
pub use config::{AdapterConfig, InputType};
pub use model::{
    Artifact, DerivedFile, InputMessage, PLUGIN_VERSION, PluginError, Provenance, RunStats, Warning,
};
pub use normalize::{ArtifactSink, normalize_report};

pub fn analyze_input(
    input: &InputMessage,
    config: &AdapterConfig,
    backend: &BackendInfo,
    run_id: &str,
    cancelled: &AtomicBool,
    sink: &mut impl ArtifactSink,
) -> Result<RunStats, PluginError> {
    let (input_type, inventory) = inspect_input(input, config)?;
    sink.progress(
        inventory.bytes,
        Some(config.max_input_bytes),
        "Validated staged Android acquisition",
    )?;
    let run = run_backend(
        input,
        input_type,
        config,
        backend,
        run_id,
        cancelled,
        |completed, total, message| sink.progress(completed, total, message),
    )?;
    match normalize_report(input, backend, &run, config, cancelled, sink) {
        Ok(stats) => Ok(stats),
        Err(error) => {
            let _ = fs::remove_dir_all(&run.output_root);
            Err(error)
        }
    }
}
