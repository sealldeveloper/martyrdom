//! Read-only, bounded encryption detection for Martyrdom.
//!
//! Structural signatures and format markers produce `detected` results. Shannon
//! entropy produces only `suspected` results because compression, packing,
//! random data, and secure erasure can be indistinguishable from ciphertext.

mod analyzer;
mod detectors;
mod entropy;
mod model;

pub use analyzer::{ArtifactSink, CollectingSink, analyze_input, analyze_input_bytes};
pub use model::{
    Artifact, ByteRange, DETECTOR_VERSION, EntropyRegion, InputMessage, PLUGIN_ID, PLUGIN_VERSION,
    ParseConfig, ParseStats, PluginError, Provenance, Warning,
};
