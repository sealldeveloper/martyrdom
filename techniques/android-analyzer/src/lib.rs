//! Read-only, bounded parser for high-value Android core artifacts.
//!
//! The crate parses only coordinator-staged files or directories. It does not
//! acquire devices, decrypt credentials, follow symlinks, execute applications,
//! or access the network. The binary speaks `postmortem.plugin/v1` JSONL.

mod abx;
mod accounts;
mod browser;
mod communications;
mod contacts;
mod dispatch;
mod location;
mod model;
mod notification_policy;
mod packages;
mod packages_abx;
mod parser;
mod protocol;
mod sqlite;
mod time;
mod wifi;

pub use model::{
    Artifact, HARD_MAX_ARTIFACTS, HARD_MAX_DIRECTORY_FILES, HARD_MAX_INPUT_BYTES,
    HARD_MAX_TEXT_BYTES, InputMessage, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning, base_context, extend_context, metadata_string, provenance, source_name,
};
pub use parser::{ArtifactSink, CollectingSink, is_supported_name, parse_input};
pub use dispatch::{AndroidDispatch, parse_dispatch_input};
pub use protocol::{run_core_protocol, run_packages_protocol, run_notification_policy_protocol};
