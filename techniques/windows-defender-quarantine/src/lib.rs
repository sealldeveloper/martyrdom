#![forbid(unsafe_code)]

pub mod model;
pub mod parser;
pub mod rc4;

pub use model::{
    Artifact, DEFAULT_MAX_DERIVED_BYTES, DEFAULT_MAX_ENTRIES_RECORDS, DEFAULT_MAX_INPUT_BYTES,
    DerivedFile, HARD_MAX_DERIVED_BYTES, HARD_MAX_ENTRIES_INPUT_BYTES, HARD_MAX_ENTRIES_RECORDS,
    HARD_MAX_INPUT_BYTES, InputMessage, MAX_PROTOCOL_OUTPUT_BYTES, PLUGIN_ID, PLUGIN_VERSION,
    ParseStats, PluginError, Provenance, QuarantineConfig, RecordKind, Warning,
    validate_output_directory,
};
pub use parser::{CollectingSink, QuarantineSink, filetime_to_rfc3339, format_mixed_endian_guid, parse_input};
pub use rc4::{MSE_KEY, Rc4, apply_defender_rc4};
