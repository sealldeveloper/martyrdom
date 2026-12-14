use crate::{
    CancellationToken, HiveLocator, HiveMetadata, RegistryError, RegistryKeySummary,
    RegistryLimits, RegistryValue, Result,
};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Debug, Clone)]
pub(crate) struct IndexedKey {
    pub summary: RegistryKeySummary,
    pub child_paths: Vec<String>,
    pub values: Vec<RegistryValue>,
}

/// A safe materialized view. It contains only bounded, presentation-ready
/// values; raw hive bytes and restricted value contents are not retained.
#[derive(Debug, Clone)]
pub struct IndexedRegistryHive {
    pub metadata: HiveMetadata,
    root_path: String,
    keys: BTreeMap<String, IndexedKey>,
}

impl IndexedRegistryHive {
    pub(crate) fn new(
        metadata: HiveMetadata,
        root_path: String,
        keys: BTreeMap<String, IndexedKey>,
    ) -> Result<Self> {
        let root_key = normalize_lookup_path(&root_path);
        if !keys.contains_key(&root_key) {
            return Err(RegistryError::InvalidFixture("missing root key"));
        }
        Ok(Self {
            metadata,
            root_path,
            keys,
        })
    }

    pub fn root(&self) -> &RegistryKeySummary {
        &self
            .keys
            .get(&normalize_lookup_path(&self.root_path))
            .expect("root validated at construction")
            .summary
    }

    pub fn snapshot_token(&self) -> &str {
        &self.metadata.snapshot_token
    }

    pub(crate) fn resolve_key(&self, path: &str) -> Option<&IndexedKey> {
        let path = if path.is_empty() {
            &self.root_path
        } else {
            path
        };
        self.keys.get(&normalize_lookup_path(path))
    }

    pub(crate) fn child_keys(&self, path: &str) -> Option<Vec<&RegistryKeySummary>> {
        let key = self.resolve_key(path)?;
        Some(
            key.child_paths
                .iter()
                .filter_map(|path| self.keys.get(&normalize_lookup_path(path)))
                .map(|key| &key.summary)
                .collect(),
        )
    }

    pub(crate) fn values(&self, path: &str) -> Option<&[RegistryValue]> {
        self.resolve_key(path).map(|key| key.values.as_slice())
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &IndexedKey> {
        self.keys.values()
    }
}

pub(crate) fn normalize_lookup_path(path: &str) -> String {
    path.trim_matches(['\\', '/'])
        .replace('/', "\\")
        .to_ascii_lowercase()
}

/// Storage-neutral opening boundary. Implementations may parse evidence bytes,
/// read a materialized database projection, or supply a sanitized fixture.
pub trait RegistryHiveStore: Send + Sync {
    fn open_hive(
        &self,
        locator: &HiveLocator,
        limits: &RegistryLimits,
        cancellation: &CancellationToken,
    ) -> Result<Option<Arc<IndexedRegistryHive>>>;
}
