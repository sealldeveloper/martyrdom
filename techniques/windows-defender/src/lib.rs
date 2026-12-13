//! Read-only, bounded Microsoft Defender text-log extraction.
//!
//! This technique recognizes only path-validated `MPLog-*.log` and
//! `MPDetection-*.log` files. Defender EVTX remains owned by the Windows event
//! log technique, and opaque CacheManager/quarantine stores are never guessed
//! or decrypted.

mod model;
mod parser;

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
