use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

use crate::{CorrelationError, RepositoryKey, Result};

#[derive(Debug, Serialize, Deserialize)]
struct CursorEnvelope {
    version: u8,
    scope: String,
    last_id: i64,
    mac: String,
}

pub(crate) fn encode_cursor(key: &RepositoryKey, scope: &str, last_id: i64) -> Result<String> {
    let mac = mac(key, scope, last_id);
    let envelope = CursorEnvelope {
        version: 1,
        scope: scope.to_owned(),
        last_id,
        mac: URL_SAFE_NO_PAD.encode(&mac.as_bytes()[..16]),
    };
    Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&envelope)?))
}

pub(crate) fn decode_cursor(
    key: &RepositoryKey,
    expected_scope: &str,
    value: Option<&str>,
) -> Result<i64> {
    let Some(value) = value else { return Ok(0) };
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| CorrelationError::InvalidCursor)?;
    let envelope: CursorEnvelope =
        serde_json::from_slice(&bytes).map_err(|_| CorrelationError::InvalidCursor)?;
    if envelope.version != 1 || envelope.scope != expected_scope || envelope.last_id < 0 {
        return Err(CorrelationError::InvalidCursor);
    }
    let expected =
        URL_SAFE_NO_PAD.encode(&mac(key, expected_scope, envelope.last_id).as_bytes()[..16]);
    if !constant_time_equal(expected.as_bytes(), envelope.mac.as_bytes()) {
        return Err(CorrelationError::InvalidCursor);
    }
    Ok(envelope.last_id)
}

fn mac(key: &RepositoryKey, scope: &str, last_id: i64) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new_keyed(key.bytes());
    hasher.update(b"postmortem-correlation-cursor-v1\0");
    hasher.update(scope.as_bytes());
    hasher.update(&last_id.to_be_bytes());
    hasher.finalize()
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_is_bound_to_scope_and_key() {
        let key = RepositoryKey::new([7; 32]);
        let encoded = encode_cursor(&key, "occurrences:1", 42).unwrap();
        assert_eq!(
            decode_cursor(&key, "occurrences:1", Some(&encoded)).unwrap(),
            42
        );
        assert!(decode_cursor(&key, "occurrences:2", Some(&encoded)).is_err());
        assert!(
            decode_cursor(
                &RepositoryKey::new([8; 32]),
                "occurrences:1",
                Some(&encoded)
            )
            .is_err()
        );
    }
}
