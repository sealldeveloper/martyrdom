//! Offline, bounded Windows RDP persistent bitmap cache decoder.
//!
//! Supports classic `.bmc` caches (`bcache22.bmc`, `bcache24.bmc`) with raw and
//! MS-RDPBCGR Interleaved RLE tiles, as well as modern RDP8 persistent caches
//! (`Cache0000.bin`..`Cache*.bin` with `RDP8bmp\0` header). Decoded tiles can
//! be materialized as verified PNG `derived_file` outputs inside a controlled
//! `outputDirectory`, or emitted in metadata-only mode when `outputDirectory`
//! is omitted.

mod decoder;
mod model;
mod rle;

pub use decoder::{CollectingSink, TileSink, decode_input};
pub use model::{
    Artifact, CacheFormat, DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_TILES, DecodeConfig, DecodeStats,
    DerivedFile, HARD_MAX_INPUT_BYTES, HARD_MAX_TILES, InputMessage, MAX_TILE_DIMENSION,
    PLUGIN_ID, PLUGIN_VERSION, PixelFormat, PluginError, Provenance, Warning,
};
pub use rle::{decode_interleaved_rle, raw_to_rgba8888};
