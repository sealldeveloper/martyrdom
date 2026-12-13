//! Read-only parser for high-confidence Chromium profile state.
//!
//! The library consumes only coordinator-staged files and emits normalized,
//! secret-safe state records. The binary implements `postmortem.plugin/v1`
//! JSONL over standard input and output.

mod chromium_time;
mod model;
mod network_state;
mod parser;
mod preferences;
mod transport_security;

pub use model::{
    Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
