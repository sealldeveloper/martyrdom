use std::collections::BTreeMap;

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use digest::{
    Digest,
    common::hazmat::{SerializableState, SerializedState},
};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::Sha256;

use crate::{config::HashAlgorithm, model::PluginError};

#[derive(Clone)]
pub struct HasherBundle {
    md5: Option<Md5>,
    sha1: Option<Sha1>,
    sha256: Option<Sha256>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SerializedHashers {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl HasherBundle {
    pub fn new(algorithms: &[HashAlgorithm]) -> Self {
        Self {
            md5: algorithms.contains(&HashAlgorithm::Md5).then(Md5::new),
            sha1: algorithms.contains(&HashAlgorithm::Sha1).then(Sha1::new),
            sha256: algorithms
                .contains(&HashAlgorithm::Sha256)
                .then(Sha256::new),
        }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        if let Some(hasher) = &mut self.md5 {
            hasher.update(bytes);
        }
        if let Some(hasher) = &mut self.sha1 {
            hasher.update(bytes);
        }
        if let Some(hasher) = &mut self.sha256 {
            hasher.update(bytes);
        }
    }

    pub fn finalize(self) -> BTreeMap<HashAlgorithm, String> {
        let mut values = BTreeMap::new();
        if let Some(hasher) = self.md5 {
            values.insert(HashAlgorithm::Md5, hex::encode(hasher.finalize()));
        }
        if let Some(hasher) = self.sha1 {
            values.insert(HashAlgorithm::Sha1, hex::encode(hasher.finalize()));
        }
        if let Some(hasher) = self.sha256 {
            values.insert(HashAlgorithm::Sha256, hex::encode(hasher.finalize()));
        }
        values
    }

    pub fn serialize(&self) -> SerializedHashers {
        SerializedHashers {
            md5: self.md5.as_ref().map(serialize_hasher),
            sha1: self.sha1.as_ref().map(serialize_hasher),
            sha256: self.sha256.as_ref().map(serialize_hasher),
        }
    }

    pub fn deserialize(
        algorithms: &[HashAlgorithm],
        states: &SerializedHashers,
    ) -> Result<Self, PluginError> {
        Ok(Self {
            md5: restore_optional::<Md5>(algorithms, HashAlgorithm::Md5, states.md5.as_deref())?,
            sha1: restore_optional::<Sha1>(
                algorithms,
                HashAlgorithm::Sha1,
                states.sha1.as_deref(),
            )?,
            sha256: restore_optional::<Sha256>(
                algorithms,
                HashAlgorithm::Sha256,
                states.sha256.as_deref(),
            )?,
        })
    }
}

fn serialize_hasher<T: SerializableState>(hasher: &T) -> String {
    STANDARD_NO_PAD.encode(hasher.serialize())
}

fn restore_optional<T>(
    algorithms: &[HashAlgorithm],
    algorithm: HashAlgorithm,
    encoded: Option<&str>,
) -> Result<Option<T>, PluginError>
where
    T: SerializableState,
{
    if !algorithms.contains(&algorithm) {
        if encoded.is_some() {
            return Err(PluginError::InvalidCheckpoint(format!(
                "checkpoint contains disabled {} state",
                algorithm.display_name()
            )));
        }
        return Ok(None);
    }
    let encoded = encoded.ok_or_else(|| {
        PluginError::InvalidCheckpoint(format!(
            "checkpoint is missing {} state",
            algorithm.display_name()
        ))
    })?;
    let bytes = STANDARD_NO_PAD.decode(encoded).map_err(|_| {
        PluginError::InvalidCheckpoint(format!(
            "checkpoint contains invalid {} state encoding",
            algorithm.display_name()
        ))
    })?;
    let mut serialized = SerializedState::<T>::default();
    if bytes.len() != serialized.len() {
        return Err(PluginError::InvalidCheckpoint(format!(
            "checkpoint {} state has the wrong length",
            algorithm.display_name()
        )));
    }
    serialized.copy_from_slice(&bytes);
    T::deserialize(&serialized).map(Some).map_err(|_| {
        PluginError::InvalidCheckpoint(format!(
            "checkpoint {} state cannot be restored",
            algorithm.display_name()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::HasherBundle;
    use crate::config::HashAlgorithm;

    #[test]
    fn serialized_states_resume_all_algorithms() {
        let algorithms = HashAlgorithm::ALL;
        let mut first = HasherBundle::new(&algorithms);
        first.update(b"hello ");
        let states = first.serialize();
        let mut resumed = HasherBundle::deserialize(&algorithms, &states).unwrap();
        resumed.update(b"world");
        let values = resumed.finalize();
        assert_eq!(
            values[&HashAlgorithm::Md5],
            "5eb63bbbe01eeed093cb22bb8f5acdc3"
        );
        assert_eq!(
            values[&HashAlgorithm::Sha1],
            "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed"
        );
        assert_eq!(
            values[&HashAlgorithm::Sha256],
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }
}
