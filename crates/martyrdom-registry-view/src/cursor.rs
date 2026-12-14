use crate::{OpaqueCursor, RegistryError, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

const CURSOR_VERSION: u8 = 1;
const MAC_BYTES: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CursorPayload {
    version: u8,
    scope: String,
    snapshot: String,
    start: u64,
    limit: u16,
}

#[derive(Clone)]
pub(crate) struct CursorSigner {
    key: [u8; 32],
}

impl CursorSigner {
    pub fn new(key: [u8; 32]) -> Result<Self> {
        if key.iter().all(|byte| *byte == 0) {
            return Err(RegistryError::InvalidRequest("cursorKey"));
        }
        Ok(Self { key })
    }

    pub fn scope(parts: &[&str]) -> String {
        let mut hasher = blake3::Hasher::new();
        for part in parts {
            hasher.update(&(part.len() as u64).to_le_bytes());
            hasher.update(part.as_bytes());
        }
        hasher.finalize().to_hex().to_string()
    }

    pub fn encode(
        &self,
        scope: &str,
        snapshot: &str,
        start: usize,
        limit: u16,
    ) -> Result<OpaqueCursor> {
        let payload = CursorPayload {
            version: CURSOR_VERSION,
            scope: scope.to_owned(),
            snapshot: snapshot.to_owned(),
            start: u64::try_from(start).map_err(|_| RegistryError::InvalidCursor)?,
            limit,
        };
        let bytes = serde_json::to_vec(&payload).map_err(|_| RegistryError::InvalidCursor)?;
        let mac = blake3::keyed_hash(&self.key, &bytes);
        let value = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(bytes),
            URL_SAFE_NO_PAD.encode(&mac.as_bytes()[..MAC_BYTES])
        );
        Ok(OpaqueCursor::from_validated(value))
    }

    pub fn decode(
        &self,
        cursor: &OpaqueCursor,
        expected_scope: &str,
        expected_snapshot: &str,
        expected_limit: u16,
    ) -> Result<usize> {
        let (payload, signature) = cursor
            .expose()
            .split_once('.')
            .ok_or(RegistryError::InvalidCursor)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| RegistryError::InvalidCursor)?;
        let supplied = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| RegistryError::InvalidCursor)?;
        if supplied.len() != MAC_BYTES {
            return Err(RegistryError::InvalidCursor);
        }
        let expected = blake3::keyed_hash(&self.key, &bytes);
        if !constant_time_equal(&supplied, &expected.as_bytes()[..MAC_BYTES]) {
            return Err(RegistryError::InvalidCursor);
        }
        let decoded: CursorPayload =
            serde_json::from_slice(&bytes).map_err(|_| RegistryError::InvalidCursor)?;
        if decoded.version != CURSOR_VERSION
            || decoded.scope != expected_scope
            || decoded.snapshot != expected_snapshot
            || decoded.limit != expected_limit
        {
            return Err(RegistryError::InvalidCursor);
        }
        usize::try_from(decoded.start).map_err(|_| RegistryError::InvalidCursor)
    }
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}
