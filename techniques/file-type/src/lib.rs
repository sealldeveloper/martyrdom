//! Bounded file-signature and MIME identification for Martyrdom.
//!
//! The technique identifies coordinator-staged regular files from content,
//! never from their extension. Its versioned built-in signature database is a
//! standalone JSON resource, and a coordinator may add bounded custom
//! offset-based byte or ASCII signatures in the `start.config` frame.

mod database;
mod detector;
mod model;
mod parser;

pub use database::{
    BUILTIN_DATABASE_NAME, BUILTIN_DATABASE_VERSION, MAX_CUSTOM_SIGNATURES, SignatureCatalog,
};
pub use detector::{Detection, detect_type};
pub use model::{
    Artifact, ByteRange, DEFAULT_MAX_READ_BYTES, HARD_MAX_READ_BYTES, InputMessage, PLUGIN_ID,
    PLUGIN_VERSION, ParseConfig, ParseStats, PluginError, Provenance, Warning,
};
pub use parser::{
    ArtifactSink, CollectingSink, parse_input, parse_input_bytes, parse_input_with_buffer,
};
