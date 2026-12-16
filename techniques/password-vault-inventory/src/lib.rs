//! Read-only password-store inventory. No credential recovery or decryption.
//! Public output is metadata-only; sensitive header payloads remain opaque.
mod classifier;
mod model;
mod parser;
pub mod protocol;
mod reader;

pub use classifier::{Detection, KDB_MAGIC, KDBX_MAGIC, classify};
pub use model::{
    Artifact, Attributes, CandidateBasis, DetectionState, EncryptionAssessment, Family,
    HeaderReason, HeaderState, InputMessage, MAX_FRAME_BYTES, MAX_OUTPUT_BYTES, MAX_PHYSICAL_BYTES,
    MAX_PREFIX_BYTES, PLUGIN_ID, PLUGIN_VERSION, PROTOCOL, ParseConfig, ParseStats, PluginError,
    Provenance, StoreFormat,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
