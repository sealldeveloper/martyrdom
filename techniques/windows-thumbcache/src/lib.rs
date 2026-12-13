//! Conservative, bounded Windows Explorer thumbnail-cache extraction.
//!
//! The parser streams cache records, emits metadata only, hashes cached payloads,
//! and structurally validates recognized BMP, PNG, and JPEG raster containers.
//! Thumbnail bytes are never serialized or written to arbitrary paths.

mod model;
mod parser;
mod raster;

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
