//! Read-only virtual-machine discovery and relationship analysis for Postmortem.
//!
//! The technique recognizes VMware, VirtualBox, Hyper-V, and QEMU/libvirt
//! configuration and disk formats. It never mounts or executes a guest. It
//! emits normalized configuration, disk, relationship, and derived-data-source
//! candidate records for coordinator-controlled follow-up.

mod formats;
mod model;
mod parser;

pub use model::{
    Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
