use crate::{
    CancellationToken, EvidenceIdentity, HiveLocator, ProviderError, RegistryError, Result,
};
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

#[derive(Debug, Clone)]
pub struct EvidenceBlob {
    pub identity: EvidenceIdentity,
    pub bytes: Arc<[u8]>,
}

impl EvidenceBlob {
    pub fn new(identity: EvidenceIdentity, bytes: impl Into<Arc<[u8]>>) -> Result<Self> {
        let bytes = bytes.into();
        if identity.byte_length.0 != bytes.len() as u64 {
            return Err(RegistryError::InvalidRequest("evidence.byteLength"));
        }
        Ok(Self { identity, bytes })
    }
}

#[derive(Debug, Clone)]
pub struct HiveEvidence {
    pub primary: EvidenceBlob,
    pub log1: Option<EvidenceBlob>,
    pub log2: Option<EvidenceBlob>,
}

impl HiveEvidence {
    pub fn companions(&self) -> impl Iterator<Item = &EvidenceBlob> {
        self.log1.iter().chain(self.log2.iter())
    }
}

/// Case/source/file authorization belongs in this boundary. Implementations
/// must return `None` rather than falling back to a same-named file from another
/// source and must never open the evidence path supplied by a browser client.
pub trait RegistryEvidenceProvider: Send + Sync {
    fn load_hive(
        &self,
        locator: &HiveLocator,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Option<HiveEvidence>, ProviderError>;
}

impl<P> RegistryEvidenceProvider for Arc<P>
where
    P: RegistryEvidenceProvider + ?Sized,
{
    fn load_hive(
        &self,
        locator: &HiveLocator,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Option<HiveEvidence>, ProviderError> {
        (**self).load_hive(locator, cancellation)
    }
}

/// Deterministic provider used by binary fixtures and adapters that already
/// own bounded evidence bytes. It still enforces the full locator tuple.
#[derive(Debug, Default)]
pub struct MemoryEvidenceProvider {
    evidence: RwLock<HashMap<HiveLocator, HiveEvidence>>,
}

impl MemoryEvidenceProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, evidence: HiveEvidence) -> Result<()> {
        let locator = evidence.primary.identity.locator.clone();
        if evidence.companions().any(|companion| {
            companion.identity.locator.case_id != locator.case_id
                || companion.identity.locator.data_source_id != locator.data_source_id
        }) {
            return Err(RegistryError::InvalidRequest("transactionLog.locator"));
        }
        self.evidence
            .write()
            .map_err(|_| RegistryError::Provider {
                code: "memory-provider-poisoned".into(),
            })?
            .insert(locator, evidence);
        Ok(())
    }
}

impl RegistryEvidenceProvider for MemoryEvidenceProvider {
    fn load_hive(
        &self,
        locator: &HiveLocator,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Option<HiveEvidence>, ProviderError> {
        if cancellation.is_cancelled() {
            return Err(ProviderError::new("cancelled"));
        }
        self.evidence
            .read()
            .map_err(|_| ProviderError::new("memory-provider-poisoned"))
            .map(|evidence| evidence.get(locator).cloned())
    }
}
