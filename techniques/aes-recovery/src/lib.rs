//! Analyst-configured, bounded AES-CBC file recovery for Postmortem.
//!
//! Key and IV material is accepted only in the worker start configuration and
//! is never copied into artifacts, warnings, progress, or error frames.
//! Decrypted bytes are written only below a coordinator-created output root.

mod model;
mod recovery;
mod safety;

pub use model::{
    Artifact, DerivedFile, InputMessage, PLUGIN_ID, PLUGIN_VERSION, PluginError, Provenance,
    RecoveryConfig, RecoveryStats, Warning,
};
pub use recovery::{ArtifactSink, CollectingSink, recover_input};
