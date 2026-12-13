//! Safe, streaming GPX 1.0/1.1 analysis for Postmortem.
//!
//! The parser converts GPX waypoints, routes, and tracks into the same three
//! logical result groups documented by Autopsy's GPX Analyzer (GPS Bookmark,
//! GPS Route, and GPS Track). Every valid point also produces a normalized
//! `geo.location` artifact for map and timeline consumers.

mod model;
mod parser;
mod time;

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
