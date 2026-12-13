//! Read-only, bounded Windows Zone.Identifier / Mark-of-the-Web extraction.
//!
//! The parser accepts coordinator-staged NTFS alternate data streams and
//! explicit sidecar representations. It emits secret-safe URL summaries and
//! never resolves or fetches a URL.

mod model;
mod parser;

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
