//! Read-only Windows security-configuration parser.
//!
//! Supported evidence is deliberately constrained to security-product,
//! firewall, audit/UAC, BitLocker/EFS policy/configuration, and
//! credential-protection metadata. Credential, key, recovery, vault, DPAPI,
//! and LSA secret bytes are never emitted. Security findings are opt-in and
//! are derived only from explicit disable values.

mod audit;
mod credential;
mod model;
mod parser;
mod registry;
mod time;

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
