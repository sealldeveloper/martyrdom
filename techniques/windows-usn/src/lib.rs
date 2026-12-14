//! Read-only, bounded NTFS Update Sequence Number (USN) journal extraction.
//!
//! The parser accepts staged `$Extend/$UsnJrnl:$J` streams and emits one
//! `fs.usn_record` artifact for each validated USN_RECORD_V2 or USN_RECORD_V3
//! record. It intentionally does not resolve file references into paths.

mod model;
mod parser;
mod time;

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
