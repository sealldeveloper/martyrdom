//! Streaming, read-only data-source integrity calculation for Postmortem.
//!
//! The worker hashes a single logical source or an explicitly ordered set of
//! split-image segments, verifies examiner/acquisition hashes, and emits
//! resumable private checkpoints without loading evidence into memory.

mod checkpoint;
mod config;
mod engine;
mod hashers;
mod model;
mod segments;

pub use config::{ExpectedHash, HashAlgorithm, IntegrityConfig};
pub use engine::{ArtifactSink, CollectingSink, analyze_input};
pub use model::{Artifact, InputMessage, ParseStats, PluginError, Provenance, Warning};
pub use segments::{Segment, SegmentSet, resolve_segments};
