//! Declarative, versioned interesting-file rule evaluation for Postmortem.
//!
//! Rule conditions within a rule are combined with AND. Inclusive rules within
//! a set are combined with OR, then any matching exclusion suppresses the set.
//! This mirrors the documented Autopsy 4.23 Interesting Files Identifier rule
//! semantics while extending conditions to hash and prior artifact metadata.

mod engine;
mod model;
mod rules;

pub use engine::{ArtifactSink, CollectingSink, analyze_input};
pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, RULE_SCHEMA, Warning,
};
