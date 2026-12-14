//! Opt-in, read-only Electron chat credential recovery.
//!
//! The worker opens only coordinator-staged evidence, never accesses a live
//! keychain or the network, and emits no ordinary messages or chat stores.

mod decrypt;
mod dpapi;
mod input;
mod leveldb;
mod linux_keyring;
mod model;
mod parser;
mod signal;
mod sqlite;

pub use model::{
    Artifact, ArtifactSink, CollectingSink, DerivedFile, ElectronPlatform, InputMessage,
    PLUGIN_VERSION, ParseConfig, ParseStats, PluginError, RunSecrets, Warning,
};
pub use parser::parse_input;

pub mod model_limits {
    pub use crate::model::{
        HARD_MAX_ARTIFACTS, HARD_MAX_INPUT_BYTES, HARD_MAX_RECORDS, HARD_MAX_SECRET_BYTES,
        HARD_MAX_TOTAL_BYTES,
    };
}
