#![forbid(unsafe_code)]

pub mod content;
pub mod model;
pub mod parser;
pub mod time;
pub mod url_analysis;

pub use crate::{
    content::{ContentCompanionInfo, sniff_content_magic},
    model::{
        Artifact, ArtifactSink, CollectingSink, HARD_MAX_COMPANION_BYTES, HARD_MAX_INPUT_BYTES,
        HARD_MAX_OUTPUT_BYTES, HEADER_BYTES, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig,
        ParseStats, PluginError, Provenance, Warning,
    },
    parser::{ParsedMetadata, parse_input, parse_metadata_bytes},
    time::{filetime_to_rfc3339, is_plausible_modification_filetime},
    url_analysis::{
        ParsedUrl, SuspiciousAssessment, classify_suspicious_url, compute_url_md5,
        extract_filename_md5, extract_user_profile, parse_url,
    },
};
