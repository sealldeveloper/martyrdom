//! Bounded, read-only EML and MBOX forensic email parser.
//!
//! The production worker parses RFC 5322/MIME EML and mboxrd inputs and emits
//! normalized message, attachment-metadata, and relationship artifacts. PST,
//! OST, and MSG signatures are recognized through an explicit adapter seam;
//! the default worker never pretends to decode unsupported proprietary stores.

mod adapter;
mod headers;
mod headers_protocol;
mod model;
mod native;
mod parser;

pub use adapter::{CompoundMailAdapter, NoCompoundMailAdapter};
pub use headers::{
    HEADER_PLUGIN_ID, HEADER_PROTOCOL_OUTPUT_BYTES, HeaderArtifact, HeaderConfig, HeaderError,
    HeaderStats, parse_headers_input,
};
pub use headers_protocol::run_headers_protocol;
pub use model::{
    Artifact, CompoundFormat, InputMessage, ParseConfig, ParseStats, PluginError, Provenance,
    Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input, parse_input_with_adapter};
