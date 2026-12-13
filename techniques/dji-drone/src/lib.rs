//! Read-only DJI drone forensic analyzer for Postmortem.
//!
//! The worker supports CRC-validated DJI DAT V1/V3 `0x0830` GPS records and
//! curated DJI XMP/EXIF metadata in JPEG, TIFF, and DNG media. Unknown or
//! encrypted DAT record definitions fail closed instead of being guessed.

mod dat;
mod media;
mod model;
mod parser;
mod util;

pub use dat::dji_crc;
pub use model::{
    Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
