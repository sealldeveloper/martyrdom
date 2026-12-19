//! Read-only Windows device, volume, Wi-Fi, interface, and network-share evidence parsing.
//!
//! WLAN `sharedKey` fields (`keyType`, `protected`, `keyMaterial`) are emitted
//! verbatim within configured text bounds without decrypting DPAPI blobs. Registry key
//! last-write times are scoped as metadata and are not promoted to physical
//! attachment times without a source that explicitly records that meaning.

mod model;
mod parser;
mod registry;
mod setupapi;
mod time;
mod wlan;

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, DeviceRun};
