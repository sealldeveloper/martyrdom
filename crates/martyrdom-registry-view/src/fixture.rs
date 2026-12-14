use crate::{
    CancellationToken, HiveKind, HiveLocator, HiveMetadata, IndexedRegistryHive, RegistryError,
    RegistryHiveStore, RegistryKeySummary, RegistryLimits, RegistryValue, RegistryValueData,
    Result,
    store::{IndexedKey, normalize_lookup_path},
    validation::{validate_evidence_identity, validate_limits, validate_locator},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, RwLock},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizedHiveFixture {
    pub metadata: HiveMetadata,
    pub root_path: String,
    pub keys: Vec<SanitizedKeyFixture>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizedKeyFixture {
    pub summary: RegistryKeySummary,
    pub values: Vec<RegistryValue>,
}

#[derive(Debug, Default)]
pub struct MemoryFixtureStore {
    hives: RwLock<HashMap<HiveLocator, Arc<IndexedRegistryHive>>>,
}

impl MemoryFixtureStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, fixture: SanitizedHiveFixture) -> Result<()> {
        let locator = fixture.metadata.identity.locator.clone();
        let hive = Arc::new(index_fixture(fixture)?);
        self.hives
            .write()
            .map_err(|_| RegistryError::Provider {
                code: "memory-fixture-poisoned".into(),
            })?
            .insert(locator, hive);
        Ok(())
    }

    pub fn insert_json(&self, bytes: &[u8]) -> Result<()> {
        let fixture = serde_json::from_slice(bytes)
            .map_err(|_| RegistryError::InvalidFixture("invalid JSON"))?;
        self.insert(fixture)
    }
}

impl RegistryHiveStore for MemoryFixtureStore {
    fn open_hive(
        &self,
        locator: &HiveLocator,
        limits: &RegistryLimits,
        cancellation: &CancellationToken,
    ) -> Result<Option<Arc<IndexedRegistryHive>>> {
        validate_locator(locator)?;
        validate_limits(limits)?;
        cancellation.check()?;
        let hive = self
            .hives
            .read()
            .map_err(|_| RegistryError::Provider {
                code: "memory-fixture-poisoned".into(),
            })?
            .get(locator)
            .cloned();
        if let Some(hive) = &hive {
            validate_fixture_limits(hive, limits)?;
        }
        Ok(hive)
    }
}

fn index_fixture(fixture: SanitizedHiveFixture) -> Result<IndexedRegistryHive> {
    if fixture.metadata.schema_version != crate::REGISTRY_SCHEMA_VERSION {
        return Err(RegistryError::InvalidFixture("unsupported schema"));
    }
    if fixture.metadata.deleted_recovery_enabled {
        return Err(RegistryError::InvalidFixture(
            "deleted recovery must remain disabled",
        ));
    }
    validate_locator(&fixture.metadata.identity.locator)?;
    validate_evidence_identity(&fixture.metadata.identity)?;
    if fixture.root_path.trim().is_empty() || fixture.keys.is_empty() {
        return Err(RegistryError::InvalidFixture("missing root"));
    }

    let mut keys = BTreeMap::new();
    for fixture_key in fixture.keys {
        let path = fixture_key.summary.path.clone();
        if path.trim().is_empty()
            || fixture_key.summary.provenance.key_path != path
            || fixture_key.summary.provenance.evidence.locator != fixture.metadata.identity.locator
        {
            return Err(RegistryError::InvalidFixture("invalid key provenance"));
        }
        if matches!(
            fixture.metadata.hive_kind,
            HiveKind::Sam | HiveKind::Security
        ) && fixture_key
            .values
            .iter()
            .any(|value| !matches!(value.data, RegistryValueData::Restricted { .. }))
        {
            return Err(RegistryError::InvalidFixture(
                "protected hive contains exposed value data",
            ));
        }
        if fixture_key.values.iter().any(|value| {
            value.provenance.key_path != path
                || value.provenance.evidence.locator != fixture.metadata.identity.locator
        }) {
            return Err(RegistryError::InvalidFixture("invalid value provenance"));
        }
        let lookup = normalize_lookup_path(&path);
        if keys
            .insert(
                lookup,
                IndexedKey {
                    summary: fixture_key.summary,
                    child_paths: Vec::new(),
                    values: fixture_key.values,
                },
            )
            .is_some()
        {
            return Err(RegistryError::InvalidFixture("duplicate key"));
        }
    }

    if !keys.contains_key(&normalize_lookup_path(&fixture.root_path)) {
        return Err(RegistryError::InvalidFixture("root key not found"));
    }
    let paths = keys
        .values()
        .map(|key| key.summary.path.clone())
        .collect::<Vec<_>>();
    for path in paths {
        if path.eq_ignore_ascii_case(&fixture.root_path) {
            continue;
        }
        let Some((parent, _)) = path.rsplit_once('\\') else {
            return Err(RegistryError::InvalidFixture("orphan key"));
        };
        let parent = keys
            .get_mut(&normalize_lookup_path(parent))
            .ok_or(RegistryError::InvalidFixture("orphan key"))?;
        parent.child_paths.push(path);
    }
    for key in keys.values_mut() {
        key.child_paths
            .sort_by_key(|path| path.to_ascii_lowercase());
        key.values
            .sort_by_key(|value| value.display_name.to_ascii_lowercase());
        if key.summary.subkey_count.0 != key.child_paths.len() as u64
            || key.summary.value_count.0 != key.values.len() as u64
        {
            return Err(RegistryError::InvalidFixture("count mismatch"));
        }
    }
    IndexedRegistryHive::new(fixture.metadata, fixture.root_path, keys)
}

fn validate_fixture_limits(hive: &IndexedRegistryHive, limits: &RegistryLimits) -> Result<()> {
    let mut key_count = 0u64;
    let mut value_count = 0u64;
    for key in hive.keys() {
        key_count += 1;
        value_count = value_count
            .checked_add(key.values.len() as u64)
            .ok_or(RegistryError::ResourceLimit("maxValues"))?;
        if key.summary.depth > limits.max_depth {
            return Err(RegistryError::ResourceLimit("maxDepth"));
        }
        if key.values.len() as u64 > limits.max_values_per_key.0 {
            return Err(RegistryError::ResourceLimit("maxValuesPerKey"));
        }
    }
    if key_count > limits.max_keys.0 {
        return Err(RegistryError::ResourceLimit("maxKeys"));
    }
    if value_count > limits.max_values.0 {
        return Err(RegistryError::ResourceLimit("maxValues"));
    }
    Ok(())
}
