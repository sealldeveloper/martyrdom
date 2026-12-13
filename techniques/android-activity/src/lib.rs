//! Read-only, bounded parser for Android system activity databases and indexes.
//!
//! Inputs are copied into an isolated temporary directory before SQLite is
//! opened query-only. WAL/SHM companions are copied beside the database when
//! supplied by the coordinator. No media payloads or SQLite BLOBs are emitted.

mod calendar;
mod health;
mod media;
mod model;
mod package_usage;
mod parser;
mod sqlite;
mod time;

pub use model::{
    Artifact, HARD_MAX_ARTIFACTS, HARD_MAX_DIRECTORY_FILES, HARD_MAX_INPUT_BYTES,
    HARD_MAX_TEXT_BYTES, InputMessage, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning, base_context, extend_context, metadata_string, provenance, source_name,
};
pub use parser::{ArtifactSink, CollectingSink, is_supported_name, parse_input};
