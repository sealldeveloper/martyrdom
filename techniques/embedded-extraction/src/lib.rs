//! Bounded embedded-file extraction for Postmortem.
//!
//! The worker implements ZIP, common OOXML package payloads, TAR and GZIP in
//! process. It recognizes RAR and 7z and reports that a sandboxed adapter is
//! required rather than invoking an ambient executable. Extracted members are
//! flattened into a coordinator-provided output directory with unique names;
//! original hierarchy is retained only as provenance.

mod adapters;
mod model;
mod parser;
mod safety;

pub use adapters::{AdapterPlan, ContainerFormat, adapter_plan};
pub use model::{
    Artifact, DerivedFile, InputMessage, ParseConfig, ParseStats, PluginError, Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, detect_format, detect_format_bytes, parse_input};
