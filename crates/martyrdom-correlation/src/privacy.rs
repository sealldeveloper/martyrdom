use std::{collections::BTreeMap, fmt};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::PropertyType;

/// Whether a canonical value is stored beside its keyed lookup digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueStorage {
    /// Store only a keyed digest and a lossy display hint.
    DigestOnly,
    /// Store canonical plaintext. This should be explicitly justified for PII.
    CanonicalPlaintext,
}

/// Repository retention rules. These are enforced before SQLite sees a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyPolicy {
    pub value_storage: BTreeMap<PropertyType, ValueStorage>,
    pub retain_case_labels: bool,
    pub retain_data_source_labels: bool,
    pub retain_path_hints: bool,
    pub retain_context: bool,
    pub allow_comments: bool,
}

impl Default for PrivacyPolicy {
    fn default() -> Self {
        use PropertyType::{
            Account, Domain, Email, FileMd5, FilePath, FileSha1, FileSha256, Phone,
        };
        let value_storage = [
            (FileMd5, ValueStorage::CanonicalPlaintext),
            (FileSha1, ValueStorage::CanonicalPlaintext),
            (FileSha256, ValueStorage::CanonicalPlaintext),
            (Domain, ValueStorage::CanonicalPlaintext),
            (FilePath, ValueStorage::DigestOnly),
            (Email, ValueStorage::DigestOnly),
            (Phone, ValueStorage::DigestOnly),
            (Account, ValueStorage::DigestOnly),
        ]
        .into_iter()
        .collect();
        Self {
            value_storage,
            retain_case_labels: false,
            retain_data_source_labels: false,
            retain_path_hints: false,
            retain_context: false,
            allow_comments: false,
        }
    }
}

impl PrivacyPolicy {
    #[must_use]
    pub fn storage_for(&self, property_type: PropertyType) -> Option<ValueStorage> {
        self.value_storage.get(&property_type).copied()
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RepositoryKey([u8; 32]);

impl RepositoryKey {
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub(crate) const fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for RepositoryKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RepositoryKey([REDACTED])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailLocalPartPolicy {
    /// Standards-safe default: preserve local-part case.
    Preserve,
    /// Operational opt-in for providers/corpora known to ignore local-part case.
    AsciiLowercase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalizationPolicy {
    pub email_local_part: EmailLocalPartPolicy,
    /// Calling-code digits used for national phone numbers, e.g. `"61"`.
    pub default_phone_calling_code: Option<String>,
    /// National trunk prefix removed before adding the calling code.
    pub phone_trunk_prefix: Option<String>,
}

impl Default for CanonicalizationPolicy {
    fn default() -> Self {
        Self {
            email_local_part: EmailLocalPartPolicy::Preserve,
            default_phone_calling_code: None,
            phone_trunk_prefix: Some("0".to_owned()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RepositoryConfig {
    pub key: RepositoryKey,
    pub privacy: PrivacyPolicy,
    pub canonicalization: CanonicalizationPolicy,
    pub busy_timeout_ms: u64,
}

impl RepositoryConfig {
    #[must_use]
    pub fn new(key: RepositoryKey) -> Self {
        Self {
            key,
            privacy: PrivacyPolicy::default(),
            canonicalization: CanonicalizationPolicy::default(),
            busy_timeout_ms: 5_000,
        }
    }
}
