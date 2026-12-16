mod appledouble;
mod ds_store;
mod filesystem;
mod model;
mod plist_state;
mod sqlite;
mod usage;
mod web_storage;

use model::input_basename;
pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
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
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(a);
        Ok(())
    }
    fn warning(&mut self, w: Warning) -> Result<(), PluginError> {
        self.warnings.push(w);
        Ok(())
    }
    fn progress(&mut self, c: u64, t: Option<u64>, m: &str) -> Result<(), PluginError> {
        self.progress.push((c, t, m.into()));
        Ok(())
    }
}
/// Stream Finder artifacts from a complete in-memory file without staging or opening it.
/// `name` is a basename used for format selection and provenance. Like `parse_input`,
/// this emits restricted metadata; callers must filter it before display.
pub fn parse_finder_bytes(
    name: &str,
    bytes: &[u8],
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let sidecar = name.starts_with("._") && name.len() > 2;
    if name.len() > 1024
        || name.contains(['/', '\\', '\0'])
        || !(sidecar || name.eq_ignore_ascii_case(".DS_Store"))
    {
        return Err(PluginError::UnsupportedInput(
            "expected Finder basename".into(),
        ));
    }
    let input = InputMessage {
        input_id: name.into(),
        staged_path: name.into(),
        object_id: None,
        companions: vec![],
        metadata: Default::default(),
    };
    if sidecar {
        appledouble::parse_bytes(&input, bytes, config, cancelled, sink)
    } else {
        ds_store::parse_bytes(&input, bytes, config, cancelled, sink)
    }
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let meta = std::fs::symlink_metadata(&input.staged_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged input is not a regular non-symlink file".into(),
        ));
    }
    if meta.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: meta.len(),
            limit: config.max_input_bytes,
        });
    }
    let name = input_basename(input).to_ascii_lowercase();
    let stats = if name.starts_with("._") {
        appledouble::parse(input, config, &cancelled, sink)?
    } else if name == ".ds_store" {
        ds_store::parse(input, config, &cancelled, sink)?
    } else if matches!(name.as_str(), "observations.db" | "httpstorages.sqlite") {
        web_storage::parse(input, config, &cancelled, sink)?
    } else if usage::matches(input) {
        usage::parse(input, config, &cancelled, sink)?
    } else if name == "index.sqlite"
        || model::source_name(input)
            .to_ascii_lowercase()
            .contains(".fseventsd/")
    {
        filesystem::parse(input, config, &cancelled, sink)?
    } else if name == "windows.plist" {
        plist_state::parse(input, config, cancelled, sink)?
    } else if name.ends_with("quarantineeventsv2") {
        sqlite::parse(input, sqlite::Kind::Quarantine, config, cancelled, sink)?
    } else if name == "tcc.db" {
        sqlite::parse(input, sqlite::Kind::Tcc, config, cancelled, sink)?
    } else if name == "knowledgec.db" {
        sqlite::parse(input, sqlite::Kind::Knowledge, config, cancelled, sink)?
    } else {
        return Err(PluginError::UnsupportedInput(format!(
            "unsupported macOS activity input {name:?}"
        )));
    };
    sink.progress(
        meta.len(),
        Some(meta.len()),
        "macOS activity evidence parsed",
    )?;
    Ok(stats)
}
pub(crate) fn check_cancelled(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
pub(crate) fn emit(
    a: Artifact,
    c: ParseConfig,
    s: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if s.artifacts >= c.max_artifacts {
        return Err(PluginError::ArtifactLimit(c.max_artifacts));
    }
    s.record(&a.artifact_type);
    sink.artifact(a)
}
pub(crate) fn warning(
    code: &str,
    msg: impl Into<String>,
    s: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    s.warnings += 1;
    sink.warning(Warning {
        code: code.into(),
        message: msg.into(),
    })
}
