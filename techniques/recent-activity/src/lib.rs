//! Cross-platform recent activity extraction for Postmortem.
//!
//! This technique covers operating-system and installed-program evidence that
//! Autopsy groups under Recent Activity. Browser evidence is deliberately left
//! to Postmortem's dedicated Chromium, Firefox, Safari, cache, storage,
//! extension, and browser-state techniques.

mod linux;
mod macos;
mod model;
mod parser;
mod recycle_bin;
mod registry;
mod time;

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
