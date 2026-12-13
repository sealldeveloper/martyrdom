//! Compatibility surface for the native coordinator and legacy HTTP adapter.
//!
//! Shared case, source, query and result types are owned by the transport-free
//! `postmortem-core` crate. Preserve this re-export so existing HTTP handlers,
//! native callers and integrations use the *same concrete types*. Only DTOs
//! specific to the legacy HTTP health and local filesystem browser remain here.

use serde::{Deserialize, Serialize};

pub use postmortem_core::models::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
    pub version: String,
    pub analytics: String,
    #[serde(default)]
    pub capabilities: HealthCapabilities,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BrowseQuery {
    pub path: Option<String>,
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowseEntry {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size: Option<u64>,
    pub modified_at: Option<String>,
    pub image_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowseResponse {
    pub current_path: String,
    pub parent_path: Option<String>,
    pub entries: Vec<BrowseEntry>,
    pub truncated: bool,
}
