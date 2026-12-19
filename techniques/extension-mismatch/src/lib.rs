//! Read-only filename extension mismatch analysis for Martyrdom.
//!
//! The technique consumes coordinator file metadata and high-confidence content
//! type evidence. When no trusted detected MIME type is supplied it can inspect
//! a bounded prefix locally. It never uses the filename to choose a MIME type.

mod analyzer;
mod detector;
mod mapping;
mod model;

pub use analyzer::{ArtifactSink, CollectingSink, analyze_input, analyze_input_bytes};
pub use mapping::{ExtensionCatalog, MAPPING_DATABASE_NAME, MAPPING_DATABASE_VERSION};
pub use model::{
    Artifact, ByteRange, CheckType, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig,
    ParseStats, PluginError, Provenance, Warning,
};
