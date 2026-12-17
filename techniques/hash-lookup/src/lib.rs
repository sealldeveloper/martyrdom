//! Streaming, read-only hash calculation and hash-set lookup for Martyrdom.
//!
//! The technique calculates MD5, SHA-1 and SHA-256 without loading evidence
//! files into memory. Configured hash sets are normalized into a bounded,
//! sorted catalog at `start`, then reused for every staged input in the run.

mod catalog;
mod config;
mod engine;
mod model;

pub use catalog::{HashCatalog, HashCatalogSummary};
pub use config::{HashAlgorithm, HashLookupConfig, HashSetFormat, HashSetKind, HashSetSpec};
pub use engine::{ArtifactSink, CollectingSink, analyze_input, analyze_input_with_buffer};
pub use model::{Artifact, InputMessage, ParseStats, PluginError, Provenance, Warning};
