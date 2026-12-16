//! Read-only, bounded Android APK metadata and binary-manifest parser.
//!
//! This crate reads only coordinator-staged APK files. It never installs or
//! executes an application, invokes Android tooling, extracts entries to disk,
//! follows archive paths, or accesses the network.

mod axml;
mod model;
mod parser;
mod signing;

pub use model::{
    Artifact, InputMessage, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError, Provenance,
    Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
