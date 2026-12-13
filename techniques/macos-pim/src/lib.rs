//! Bounded, read-only macOS Contacts and Calendar parsing for Postmortem.
//!
//! The parser recognizes Core Data SQLite stores by structure, copies the
//! database and supplied WAL/SHM companions to an isolated temporary directory,
//! and opens only that copy in SQLite query-only mode. It emits contact and
//! calendar records but never contact images, opaque blobs, account passwords,
//! authentication tokens, or other credential material.

mod model;
mod parser;
mod sqlite;

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
