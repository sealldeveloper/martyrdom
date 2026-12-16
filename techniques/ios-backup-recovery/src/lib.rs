//! Isolated encrypted iTunes/Finder backup recovery worker.

mod model;
mod recovery;
mod safety;

pub use model::{
    Artifact, DerivedFile, InputMessage, PLUGIN_ID, PLUGIN_VERSION, PluginError, Provenance,
    RecoveryConfig, RecoveryStats, Warning,
};
pub use recovery::{ArtifactSink, CollectingSink, recover_input};
