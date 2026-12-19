#![forbid(unsafe_code)]

//! Opt-in, bounded offline macOS Unified Logs (`.tracev3`) binary forensic parser for Martyrdom.

pub mod lz4;
pub mod model;
pub mod time;
pub mod tracev3;
pub mod uuidtext;

use std::sync::atomic::AtomicBool;

use sha2::{Digest, Sha256};

pub use crate::{
    lz4::{
        BV4_END_MAGIC, BV4_RAW_MAGIC, BV41_MAGIC, Lz4Error, decompress_chunkset,
        decompress_lz4_block, encode_bv41_chunkset, encode_lz4_block,
    },
    model::{
        Artifact, ArtifactSink, CollectingSink, DEFAULT_MAX_DECOMPRESSED_CHUNK_BYTES,
        DEFAULT_MAX_EVENTS, HARD_MAX_COMPANION_BYTES, HARD_MAX_DECOMPRESSED_CHUNK_BYTES,
        HARD_MAX_EVENTS, HARD_MAX_INPUT_BYTES, HARD_MAX_MESSAGE_BYTES, HARD_MAX_OUTPUT_BYTES,
        InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError, Provenance,
        Warning, format_uuid_bytes, read_regular_file_bounded, truncate_utf8,
    },
    time::{
        HeaderClock, MachTimebase, TIMESYNC_BOOT_SIG, TIMESYNC_SYNC_SIG, TimesyncBoot,
        TimesyncPoint, TimesyncStore, unix_nanos_to_rfc3339,
    },
    tracev3::{
        CHUNK_CATALOG, CHUNK_CHUNKDATA, CHUNK_CHUNKSET, CHUNK_FIREHOSE, CHUNK_HEADER,
        CHUNK_OVERSIZE, CHUNK_SIMPLEDUMP, CHUNK_STATEDUMP, Catalog, CatalogProcessInfo,
        HEADER_SUBCHUNK_CONTINUOUS_TIME, HEADER_SUBCHUNK_GENERATION, HEADER_SUBCHUNK_SYSTEM_INFO,
        HEADER_SUBCHUNK_TIMEZONE, ParseContext, TraceHeader, parse_catalog_chunk,
        parse_header_chunk, parse_tracev3_stream,
    },
    uuidtext::{
        ItemValue, TracepointItem, UUIDTEXT_SIGNATURE, UuidTextFile, UuidTextStore,
        format_os_log_message,
    },
};

use crate::model::{check_cancelled, resolve_source_path};

/// Parses a staged `.tracev3` input file (and any valid optional `timesync` /
/// `uuidtext` companions) and emits `macos.unified_log` artifacts to `sink`.
pub fn parse_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let source_path = resolve_source_path(input)?;
    let bytes = read_regular_file_bounded(&input.staged_path, config.max_input_bytes)?;
    check_cancelled(cancelled)?;

    let sha256 = hex::encode(Sha256::digest(&bytes));
    let mut initial_warnings = Vec::new();
    let timesync =
        TimesyncStore::load_for_input(&input.staged_path, &input.companions, &mut initial_warnings);
    check_cancelled(cancelled)?;

    let mut uuidtext = UuidTextStore::new(&input.staged_path, &input.companions);

    let mut ctx = ParseContext {
        source_path: &source_path,
        input_id: &input.input_id,
        sha256: &sha256,
        config,
        cancelled,
        timesync: &timesync,
        uuidtext: &mut uuidtext,
    };

    parse_tracev3_stream(&bytes, &mut ctx, sink, initial_warnings)
}

/// Parses raw `.tracev3` bytes directly in memory without companion filesystem discovery.
pub fn parse_tracev3_bytes(
    bytes: &[u8],
    source_path: &str,
    input_id: &str,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    if bytes.len() as u64 > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: bytes.len() as u64,
            limit: config.max_input_bytes,
        });
    }
    let sha256 = hex::encode(Sha256::digest(bytes));
    let timesync = TimesyncStore::default();
    let mut uuidtext = UuidTextStore::default();
    let mut ctx = ParseContext {
        source_path,
        input_id,
        sha256: &sha256,
        config,
        cancelled,
        timesync: &timesync,
        uuidtext: &mut uuidtext,
    };
    parse_tracev3_stream(bytes, &mut ctx, sink, Vec::new())
}
