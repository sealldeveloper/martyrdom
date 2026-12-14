//! Bounded, read-only parser for the modern SQLite-backed Windows Search index.
//!
//! Only a conservative allowlist of item identity, path, type, size, and time
//! properties is decoded. Indexed body text and other private content are never
//! emitted. The database and recognized WAL/SHM companions are copied to an
//! isolated directory before SQLite opens the copy in query-only mode.

mod model;
mod parser;
mod sqlite;

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
