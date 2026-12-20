//! Bounded, read-only image metadata analysis for Martyrdom.
//!
//! The worker identifies common image containers by signature, extracts a
//! curated set of EXIF, XMP, and IPTC-IIM fields, and emits normalized media
//! metadata plus a dedicated geolocation artifact when valid coordinates are
//! present. It never decodes pixels or emits embedded thumbnails/metadata
//! blobs.

mod exif_metadata;
mod format;
mod iptc;
mod metadata;
mod model;
mod parser;
mod time;
mod xmp;

pub use model::{
    Artifact, InputMessage, MetadataBlock, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats,
    PluginError, Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input, parse_input_bytes};
