//! Bounded, read-only in-line keyword-search ingest for Postmortem.
//!
//! The worker mirrors the defensible core of Autopsy Keyword Search: named
//! lists containing exact, substring, and safe regular-expression entries;
//! bounded text extraction with binary string fallback; and keyword-hit
//! artifacts with plain-text snippets and explicit offsets. It does not build
//! or mutate the case-wide full-text index.

mod config;
mod engine;
mod extract;
mod model;
mod search;

pub use config::{
    KeywordExpressionSpec, KeywordListSpec, KeywordSearchConfig, MatchType, SearchField,
};
pub use engine::{ArtifactSink, CollectingSink, analyze_input};
pub use model::{Artifact, InputMessage, ParseStats, PluginError, Provenance, Warning};
