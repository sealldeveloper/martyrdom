//! Provider-neutral, bounded object detection for Postmortem.
//!
//! The crate decodes supported image formats locally, applies a bounded
//! aspect-preserving resize, and passes RGB batches to an explicitly selected
//! provider. No model is bundled or downloaded. The production command-provider
//! contract verifies both the model and provider executable SHA-256 before use.

mod engine;
mod image_input;
mod model;
mod provider;

pub use engine::{DetectionEngine, InputOutcome, OutcomeError};
pub use model::{
    Artifact, BoundingBox, Detection, Dimensions, InputMessage, ModelSpec, PLUGIN_ID,
    PLUGIN_VERSION, PROVIDER_PROTOCOL, ParseConfig, ParseStats, PluginError, PreparedImage,
    Provenance, ProviderConfig, ProviderImageResult, ProviderMetadata, VerifiedModel, Warning,
};
pub use provider::{DetectionProvider, build_runtime, sha256_file};
