mod activities;
mod model;
mod srum;
mod time;

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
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
    if cancelled.load(Ordering::Relaxed) {
        return Err(PluginError::Cancelled);
    }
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
    let mut stats = ParseStats {
        bytes_read: metadata.len(),
        ..ParseStats::default()
    };
    let basename = model::input_basename(input);
    if basename.eq_ignore_ascii_case("ActivitiesCache.db") {
        activities::parse(input, &config, cancelled, sink, &mut stats)?;
    } else if basename.eq_ignore_ascii_case("SRUDB.dat") || is_sum(input, &basename) {
        srum::parse(input, &config, cancelled, sink, &mut stats)?;
    } else {
        return Err(PluginError::UnsupportedInput(format!(
            "expected ActivitiesCache.db, SRUDB.dat or a SUM .mdb, got {basename:?}"
        )));
    }
    Ok(stats)
}

fn is_sum(input: &InputMessage, basename: &str) -> bool {
    let source = model::source_name(input)
        .replace('\\', "/")
        .to_ascii_lowercase();
    basename.to_ascii_lowercase().ends_with(".mdb")
        && source
            .rsplit_once('/')
            .is_some_and(|(dir, _)| format!("/{dir}").ends_with("/windows/system32/logfiles/sum"))
}
