mod legacy;
mod model;
mod sqlite;
pub use legacy::RecoveryConfig;
pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
use std::{
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

pub trait ArtifactSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, w: Warning) -> Result<(), PluginError>;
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

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    parse_input_with_recovery(input, config, RecoveryConfig::default(), cancelled, sink)
}

pub fn parse_input_with_recovery(
    input: &InputMessage,
    config: ParseConfig,
    recovery: RecoveryConfig<'_>,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let m = std::fs::symlink_metadata(&input.staged_path)?;
    if m.file_type().is_symlink() || !m.is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged input is not a regular non-symlink file".into(),
        ));
    }
    if m.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: m.len(),
            limit: config.max_input_bytes,
        });
    }
    let mut header = [0u8; 16];
    let mut file = std::fs::File::open(&input.staged_path)?;
    let read = file.read(&mut header)?;
    let stats = if read >= 4 && &header[..4] == b"kych" {
        legacy::parse(input, config, recovery, &cancelled, sink)?
    } else if read == 16 && &header == b"SQLite format 3\0" {
        sqlite::parse(input, config, cancelled.clone(), sink)?
    } else {
        return Err(PluginError::Malformed(
            "input is neither a legacy kych keychain nor a modern SQLite keychain".into(),
        ));
    };
    sink.progress(
        m.len(),
        Some(m.len()),
        if &header[..4] == b"kych" {
            "legacy macOS keychain analysed"
        } else {
            "modern macOS keychain metadata inventoried"
        },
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
