//! Bounded, metadata-only firmware layout characterization for Postmortem.
//!
//! This technique scans a coordinator-staged regular file within explicit byte,
//! match, artifact, and output limits. It reports validated firmware/container
//! structures and exact evidence offsets; it never extracts or executes content.

mod analyzer;
mod model;

pub use analyzer::{ArtifactSink, CollectingSink, parse_input};
pub use model::{
    Artifact, ByteRange, DEFAULT_MAX_ARTIFACTS, DEFAULT_MAX_INPUT_BYTES,
    DEFAULT_MAX_MATCHES_PER_FORMAT, DEFAULT_MAX_SCAN_BYTES, HARD_MAX_ARTIFACTS,
    HARD_MAX_INPUT_BYTES, HARD_MAX_MATCHES_PER_FORMAT, HARD_MAX_SCAN_BYTES, InputMessage,
    PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError, Provenance, Warning,
};
