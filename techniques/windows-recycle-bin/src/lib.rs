//! Read-only, bounded parser for Windows Recycle Bin `$I` metadata records.
//!
//! Versions 1 and 2 are supported. Matching `$R` companions are correlated by
//! name within the current protocol input only; payload bytes are never opened
//! or claimed as recovered content.

mod model;
mod parser;
mod time;

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
