//! Bounded PhotoRec executable adapter for Postmortem.
//!
//! This crate intentionally does not link PhotoRec internals. PhotoRec is a
//! GPL-2.0-or-later executable without a stable public library API; the adapter
//! uses its documented non-interactive `/cmd` boundary. Inputs must be staged,
//! contiguous ranges explicitly classified as unallocated. Recovered files are
//! written only below a coordinator-created output directory and are emitted as
//! controlled derived-file frames with DFXML byte-run provenance when PhotoRec
//! provides it.

mod carver;
mod config;
mod dfxml;
mod model;

pub use carver::{
    ArtifactSink, BackendInfo, Capability, CollectingSink, capability, carve_input, probe_backend,
};
pub use config::{CarverConfig, FileTypeFilter, FileTypeFilterMode};
pub use dfxml::{ReportEntry, ReportRun, discover_reports, parse_report};
pub use model::{
    Artifact, ByteRun, CarveStats, DerivedFile, InputMessage, PluginError, Provenance, Warning,
};
