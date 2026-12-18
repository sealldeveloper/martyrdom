#![forbid(unsafe_code)]

pub mod lz4;
pub mod model;
pub mod parser;
pub mod time;
pub mod varint;

pub use lz4::{
    BV41_MAGIC, BV4_END_MAGIC, Lz4Error, compress_apple_bv41, compress_lz4_block,
    decompress_apple_bv41, decompress_lz4_block,
};
pub use model::{
    Artifact, BLOCK_HEADER_SIZE, DEFAULT_MAX_DECOMPRESSED_BLOCK_BYTES,
    DEFAULT_MAX_EXTRA_PROPERTIES, DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_RECORDS,
    HARD_MAX_DECOMPRESSED_BLOCK_BYTES, HARD_MAX_EXTRA_PROPERTIES, HARD_MAX_INPUT_BYTES,
    HARD_MAX_RECORDS, HEADER_SIZE, InputMessage, MAX_ARRAY_ITEMS, MAX_PATH_DEPTH,
    MAX_PROTOCOL_OUTPUT_BYTES, MAX_STRING_BYTES, PLUGIN_ID, PLUGIN_VERSION, ParseStats,
    PluginError, Provenance, SpotlightConfig, Warning, truncate_utf8,
};
pub use parser::{
    BLOCK_TYPE_CATEGORY_TABLE, BLOCK_TYPE_INDEX_TABLE, BLOCK_TYPE_METADATA,
    BLOCK_TYPE_PROPERTY_TABLE, BLOCK_TYPE_STRING_TABLE, COMPRESSION_LZ4, COMPRESSION_LZFSE,
    COMPRESSION_LZVN, COMPRESSION_NONE, COMPRESSION_ZLIB, CollectingSink, PROP_FLAG_MULTIVALUE,
    PROP_TYPE_BINARY, PROP_TYPE_BOOL, PROP_TYPE_BOOL_OR_NULL, PROP_TYPE_CATEGORY_REF,
    PROP_TYPE_DATE, PROP_TYPE_F32, PROP_TYPE_F64, PROP_TYPE_INT_02, PROP_TYPE_INT_06,
    PROP_TYPE_INT_07, PROP_TYPE_STRING, PROP_TYPE_STRING_REF, RECORD_FLAG_DELETED, SPOTLIGHT_MAGIC,
    SpotlightSink, parse_input,
};
pub use time::{
    MAC_ABSOLUTE_TO_UNIX_EPOCH_SECS, mac_absolute_f64_to_rfc3339,
    spotlight_varint_time_to_rfc3339,
};
pub use varint::{VarintError, read_spotlight_varint, write_spotlight_varint};
