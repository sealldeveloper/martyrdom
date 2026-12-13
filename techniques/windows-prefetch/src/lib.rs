//! Production, read-only Windows Prefetch extraction for Postmortem.
//!
//! The parser supports SCCA format versions 17, 23, 26, 30, and 31 and
//! cross-platform MAM/Xpress-Huffman decompression. All offsets, counts, sizes,
//! and decompressed output are bounded before use.

mod model;
mod parser;
mod time;

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
