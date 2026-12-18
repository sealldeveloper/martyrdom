use std::{collections::BTreeSet, fmt, path::PathBuf, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use serde_json::Value;

use crate::model::{
    HARD_MAX_COMMENT_BYTES, HARD_MAX_HASH_ENTRIES, HARD_MAX_HASH_SET_BYTES, HARD_MAX_HASH_SETS,
    HARD_MAX_HITS_PER_INPUT, HARD_MAX_INPUT_BYTES, HARD_MAX_TOTAL_HASH_SET_BYTES, PluginError,
    sanitize_text,
};

const DEFAULT_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const DEFAULT_MAX_HASH_SET_BYTES: u64 = (i64::MAX - 1) as u64;
const DEFAULT_MAX_TOTAL_HASH_SET_BYTES: u64 = (i64::MAX - 1) as u64;
const DEFAULT_MAX_HASH_ENTRIES: usize = 2_000_000;
const DEFAULT_MAX_HITS: usize = 4_096;
const DEFAULT_PROGRESS_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_READ_BUFFER_BYTES: usize = 1024 * 1024;
const DEFAULT_ARTIFACT_BATCH_SIZE: usize = 128;
const DEFAULT_MAX_COMMENT_BYTES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
}

impl HashAlgorithm {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    pub const fn byte_len(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    pub fn from_hex_len(length: usize) -> Option<Self> {
        match length {
            32 => Some(Self::Md5),
            40 => Some(Self::Sha1),
            64 => Some(Self::Sha256),
            _ => None,
        }
    }
}

impl FromStr for HashAlgorithm {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value
            .trim()
            .to_ascii_lowercase()
            .replace(['-', '_'], "")
            .as_str()
        {
            "md5" => Ok(Self::Md5),
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            _ => Err(format!("unsupported hash algorithm {value:?}")),
        }
    }
}

impl Serialize for HashAlgorithm {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for HashAlgorithm {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashSetKind {
    KnownGood,
    KnownBad,
    NoChange,
}

impl HashSetKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::KnownGood => "known_good",
            Self::KnownBad => "known_bad",
            Self::NoChange => "no_change",
        }
    }

    pub const fn known_status(self) -> &'static str {
        match self {
            Self::KnownGood => "known",
            Self::KnownBad => "notable",
            Self::NoChange => "no_change",
        }
    }

    pub const fn rank(self) -> u8 {
        match self {
            Self::KnownBad => 3,
            Self::NoChange => 2,
            Self::KnownGood => 1,
        }
    }
}

impl FromStr for HashSetKind {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value
            .trim()
            .to_ascii_lowercase()
            .replace(['-', ' '], "_")
            .as_str()
        {
            "known_good" | "known" | "good" => Ok(Self::KnownGood),
            "known_bad" | "notable" | "bad" => Ok(Self::KnownBad),
            "no_change" | "nochange" | "informational" => Ok(Self::NoChange),
            _ => Err(format!("unsupported hash-set type {value:?}")),
        }
    }
}

impl Serialize for HashSetKind {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for HashSetKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashSetFormat {
    Auto,
    Text,
    GenericCsv,
    Nsrl,
    HashKeeper,
    Kdb,
    TskIndex,
    Encase,
}

impl HashSetFormat {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Text => "text",
            Self::GenericCsv => "csv",
            Self::Nsrl => "nsrl",
            Self::HashKeeper => "hashkeeper",
            Self::Kdb => "kdb",
            Self::TskIndex => "tsk_idx",
            Self::Encase => "encase",
        }
    }
}

impl FromStr for HashSetFormat {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value
            .trim()
            .to_ascii_lowercase()
            .replace(['-', ' '], "_")
            .as_str()
        {
            "auto" => Ok(Self::Auto),
            "text" | "txt" | "md5sum" | "sha1sum" | "sha256sum" | "md5deep" => Ok(Self::Text),
            "csv" | "generic_csv" => Ok(Self::GenericCsv),
            "nsrl" => Ok(Self::Nsrl),
            "hashkeeper" | "hsh" | "hk" => Ok(Self::HashKeeper),
            "kdb" | "autopsy" | "sqlite" => Ok(Self::Kdb),
            "tsk_idx" | "idx" | "index" | "hfind" => Ok(Self::TskIndex),
            "encase" | "hash" => Ok(Self::Encase),
            _ => Err(format!("unsupported hash-set format {value:?}")),
        }
    }
}

impl Serialize for HashSetFormat {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for HashSetFormat {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(de::Error::custom)
    }
}

fn default_true() -> bool {
    true
}

fn default_format() -> HashSetFormat {
    HashSetFormat::Auto
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HashSetSpec {
    pub path: PathBuf,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: HashSetKind,
    #[serde(default = "default_format")]
    pub format: HashSetFormat,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub include_comments: Option<bool>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub source_organization: Option<String>,
}

fn default_algorithms() -> Vec<HashAlgorithm> {
    vec![
        HashAlgorithm::Md5,
        HashAlgorithm::Sha1,
        HashAlgorithm::Sha256,
    ]
}
fn default_max_input_bytes() -> u64 {
    DEFAULT_MAX_INPUT_BYTES
}

fn deserialize_max_input_bytes<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<u64>::deserialize(deserializer)?.unwrap_or(DEFAULT_MAX_INPUT_BYTES))
}
fn default_max_hash_set_bytes() -> u64 {
    DEFAULT_MAX_HASH_SET_BYTES
}
fn default_max_total_hash_set_bytes() -> u64 {
    DEFAULT_MAX_TOTAL_HASH_SET_BYTES
}
fn default_max_hash_entries() -> usize {
    DEFAULT_MAX_HASH_ENTRIES
}
fn default_max_hits() -> usize {
    DEFAULT_MAX_HITS
}
fn default_progress_bytes() -> u64 {
    DEFAULT_PROGRESS_BYTES
}
fn default_read_buffer_bytes() -> usize {
    DEFAULT_READ_BUFFER_BYTES
}
fn default_batch_size() -> usize {
    DEFAULT_ARTIFACT_BATCH_SIZE
}
fn default_max_comment_bytes() -> usize {
    DEFAULT_MAX_COMMENT_BYTES
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HashLookupConfig {
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<HashAlgorithm>,
    #[serde(default)]
    pub hash_sets: Vec<HashSetSpec>,
    #[serde(
        default = "default_max_input_bytes",
        deserialize_with = "deserialize_max_input_bytes"
    )]
    pub max_input_bytes: u64,
    #[serde(default = "default_max_hash_set_bytes")]
    pub max_hash_set_bytes: u64,
    #[serde(default = "default_max_total_hash_set_bytes")]
    pub max_total_hash_set_bytes: u64,
    #[serde(default = "default_max_hash_entries")]
    pub max_hash_entries: usize,
    #[serde(default = "default_max_hits")]
    pub max_hits_per_input: usize,
    #[serde(default = "default_progress_bytes")]
    pub progress_bytes: u64,
    #[serde(default = "default_read_buffer_bytes")]
    pub read_buffer_bytes: usize,
    #[serde(default = "default_batch_size")]
    pub artifact_batch_size: usize,
    #[serde(default = "default_max_comment_bytes")]
    pub max_comment_bytes: usize,
    #[serde(default)]
    pub include_comments: bool,
    #[serde(default = "default_true")]
    pub emit_hash_artifact: bool,
    #[serde(skip)]
    pub(crate) has_md5: bool,
    #[serde(skip)]
    pub(crate) has_sha1: bool,
    #[serde(skip)]
    pub(crate) has_sha256: bool,
    #[serde(skip)]
    pub(crate) progress_message: String,
}

impl Default for HashLookupConfig {
    fn default() -> Self {
        Self::from_json(&Value::Object(Default::default())).expect("default config")
    }
}

impl HashLookupConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config: Self = serde_json::from_value(value.clone()).map_err(|error| {
            PluginError::InvalidConfiguration(format!("configuration JSON is invalid: {error}"))
        })?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&mut self) -> Result<(), PluginError> {
        let algorithms = self.algorithms.iter().copied().collect::<BTreeSet<_>>();
        if algorithms.is_empty() {
            return Err(PluginError::InvalidConfiguration(
                "algorithms must contain at least one of md5, sha1 or sha256".into(),
            ));
        }
        self.algorithms = algorithms.into_iter().collect();
        self.has_md5 = self.algorithms.contains(&HashAlgorithm::Md5);
        self.has_sha1 = self.algorithms.contains(&HashAlgorithm::Sha1);
        self.has_sha256 = self.algorithms.contains(&HashAlgorithm::Sha256);
        self.progress_message = format!(
            "Calculating {}",
            self.algorithms
                .iter()
                .map(|algorithm| match algorithm {
                    HashAlgorithm::Md5 => "MD5",
                    HashAlgorithm::Sha1 => "SHA-1",
                    HashAlgorithm::Sha256 => "SHA-256",
                })
                .collect::<Vec<_>>()
                .join(", ")
        );

        if self.hash_sets.len() > HARD_MAX_HASH_SETS {
            return Err(PluginError::InvalidConfiguration(format!(
                "at most {HARD_MAX_HASH_SETS} hash sets may be configured"
            )));
        }
        self.hash_sets.retain(|set| set.enabled);
        if self.max_input_bytes == 0 || self.max_input_bytes > HARD_MAX_INPUT_BYTES {
            return Err(range_error("maxInputBytes", 1, HARD_MAX_INPUT_BYTES));
        }
        if self.max_hash_set_bytes == 0 || self.max_hash_set_bytes > HARD_MAX_HASH_SET_BYTES {
            return Err(range_error("maxHashSetBytes", 1, HARD_MAX_HASH_SET_BYTES));
        }
        if self.max_total_hash_set_bytes == 0
            || self.max_total_hash_set_bytes > HARD_MAX_TOTAL_HASH_SET_BYTES
        {
            return Err(range_error(
                "maxTotalHashSetBytes",
                1,
                HARD_MAX_TOTAL_HASH_SET_BYTES,
            ));
        }
        if self.max_hash_entries == 0 || self.max_hash_entries > HARD_MAX_HASH_ENTRIES {
            return Err(range_error("maxHashEntries", 1, HARD_MAX_HASH_ENTRIES));
        }
        if self.max_hits_per_input == 0 || self.max_hits_per_input > HARD_MAX_HITS_PER_INPUT {
            return Err(range_error("maxHitsPerInput", 1, HARD_MAX_HITS_PER_INPUT));
        }
        if !(64 * 1024..=8 * 1024 * 1024).contains(&self.read_buffer_bytes) {
            return Err(range_error("readBufferBytes", 64 * 1024, 8 * 1024 * 1024));
        }
        if self.progress_bytes == 0 {
            return Err(PluginError::InvalidConfiguration(
                "progressBytes must be greater than zero".into(),
            ));
        }
        if !(1..=4_096).contains(&self.artifact_batch_size) {
            return Err(range_error("artifactBatchSize", 1, 4_096));
        }
        if self.max_comment_bytes == 0 || self.max_comment_bytes > HARD_MAX_COMMENT_BYTES {
            return Err(range_error("maxCommentBytes", 1, HARD_MAX_COMMENT_BYTES));
        }

        for spec in &mut self.hash_sets {
            spec.name = validate_label("hash-set name", &spec.name, 160)?;
            if let Some(version) = &mut spec.version {
                *version = validate_label("hash-set version", version, 128)?;
            }
            if let Some(organization) = &mut spec.source_organization {
                *organization = validate_label("source organization", organization, 160)?;
            }
        }
        Ok(())
    }
}

fn validate_label(label: &str, value: &str, max_bytes: usize) -> Result<String, PluginError> {
    if value.chars().any(char::is_control) {
        return Err(PluginError::InvalidConfiguration(format!(
            "{label} contains control characters"
        )));
    }
    let sanitized = sanitize_text(value, max_bytes);
    if sanitized.is_empty() {
        return Err(PluginError::InvalidConfiguration(format!(
            "{label} must not be empty"
        )));
    }
    if sanitized != value.trim() {
        return Err(PluginError::InvalidConfiguration(format!(
            "{label} contains control characters or exceeds {max_bytes} bytes"
        )));
    }
    Ok(sanitized)
}

fn range_error(name: &str, minimum: impl fmt::Display, maximum: impl fmt::Display) -> PluginError {
    PluginError::InvalidConfiguration(format!("{name} must be between {minimum} and {maximum}"))
}

#[cfg(test)]
mod tests {
    use super::{HashAlgorithm, HashLookupConfig, HashSetKind};
    use serde_json::json;

    #[test]
    fn accepts_autopsy_status_aliases_and_deduplicates_algorithms() {
        let config = HashLookupConfig::from_json(&json!({
            "algorithms":["sha-256", "md5", "md5"],
            "hashSets":[{"path":"set.txt", "name":"NSRL", "type":"known"}, {"path":"bad.txt", "name":"Notable", "type":"notable"}]
        }))
        .unwrap();
        assert_eq!(
            config.algorithms,
            vec![HashAlgorithm::Md5, HashAlgorithm::Sha256]
        );
        assert_eq!(config.hash_sets[0].kind, HashSetKind::KnownGood);
        assert_eq!(config.hash_sets[1].kind, HashSetKind::KnownBad);
    }

    #[test]
    fn rejects_unbounded_or_unknown_configuration() {
        assert!(HashLookupConfig::from_json(&json!({"algorithms":[]})).is_err());
        assert!(HashLookupConfig::from_json(&json!({"unexpected":true})).is_err());
        assert!(HashLookupConfig::from_json(&json!({"readBufferBytes":1})).is_err());
        assert!(
            HashLookupConfig::from_json(
                &json!({"hashSets":[{"path":"x","name":"bad\nname","type":"known"}]})
            )
            .is_err()
        );
    }

    #[test]
    fn treats_coordinator_null_input_limit_as_default() {
        let config = HashLookupConfig::from_json(&json!({"maxInputBytes":null})).unwrap();
        assert_eq!(config.max_input_bytes, super::DEFAULT_MAX_INPUT_BYTES);
    }
}
