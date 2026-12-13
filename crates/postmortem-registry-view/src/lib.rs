//! Safe, storage-neutral Windows Registry hive browsing for Postmortem.
//!
//! The crate deliberately separates evidence ownership ([`RegistryEvidenceProvider`]),
//! hive materialization ([`BinaryRegistryStore`]), and bounded presentation
//! ([`RegistryViewerService`]). Evidence is read-only, deleted-cell recovery is
//! disabled, cursors are authenticated and query-scoped, and secret-bearing hive
//! values are restricted before their content is decoded into a response model.

mod binary;
mod cancellation;
mod cursor;
mod error;
mod fixture;
mod model;
mod provider;
mod security;
mod service;
mod store;
mod validation;

pub use binary::BinaryRegistryStore;
pub use cancellation::CancellationToken;
pub use error::{ProviderError, RegistryError, Result};
pub use fixture::{MemoryFixtureStore, SanitizedHiveFixture, SanitizedKeyFixture};
pub use model::*;
pub use provider::{EvidenceBlob, HiveEvidence, MemoryEvidenceProvider, RegistryEvidenceProvider};
pub use security::{DefaultExposurePolicy, ExposureDecision, RegistryExposurePolicy};
pub use service::RegistryViewerService;
pub use store::{IndexedRegistryHive, RegistryHiveStore};
