//! Read-only, bounded browser Web Storage parser for Martyrdom.
//!
//! The worker accepts coordinator-staged SQLite stores and explicitly staged
//! Chromium Local/Session Storage LevelDB directories or members. It never opens
//! profile databases for writing, never decrypts data, and never emits opaque
//! blob bytes. IndexedDB/V8/blob stores are deliberately outside this package.

mod context;
mod decode;
mod leveldb;
pub use leveldb::{LevelDbContainer, LevelDbResult, RawEntry, parse_history};
mod model;
mod parser;
mod sqlite;

pub use model::{
    Artifact, InputMessage, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError, Provenance,
    Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
