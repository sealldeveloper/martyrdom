//! First-party, read-only Chromium artifact parser for Martyrdom.
//!
//! The library is storage-neutral: it opens only coordinator-staged evidence and
//! streams normalized artifacts through [`ArtifactSink`]. The binary implements
//! `martyrdom.plugin/v1` JSONL over standard I/O.

mod bookmarks;
mod chromium_time;
mod cookies;
mod decrypt;
mod dpapi;
mod favicons;
mod history;
mod linux_keyring;
mod logins;
mod model;
mod parser;
mod preferences;
mod sessions;
mod site_data;
mod sqlite;
mod timestamp;
mod web_data;
mod webview;

pub use chromium_time::chromium_time_to_rfc3339;
pub use decrypt::{ChromiumDecryptConfig, ChromiumPlatform};
pub use dpapi::ChromiumDpapiConfig;
pub use linux_keyring::ChromiumLinuxKeyringConfig;
pub use model::{
    Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input, parse_input_with_decryption};
