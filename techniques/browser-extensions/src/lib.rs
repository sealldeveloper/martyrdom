//! Read-only browser extension metadata parser for Martyrdom.
//!
//! The worker accepts only coordinator-staged files. It recognizes canonical
//! Chromium `Extensions/<id>/<version>/manifest.json` records and Safari
//! extension `Info.plist` bundles, then emits one normalized `web.extension`
//! artifact per supported input.

mod chromium;
mod model;
mod parser;
mod safari;
mod state;
mod util;

pub use model::{
    Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
