//! Bounded, secret-safe macOS system forensic parsing for Postmortem.
//!
//! The crate parses selected macOS system identity, account, application,
//! launch/startup, network, mount, shell-history, and recent-item evidence. It
//! never decrypts credentials, emits password hashes, or guesses opaque Apple
//! bookmark/background-item payloads.

mod application_trace;
mod developer;
mod mac_library;
mod dock;
mod model;
mod parser;
mod plist_parser;
mod sqlite_parser;
mod text_parser;

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
