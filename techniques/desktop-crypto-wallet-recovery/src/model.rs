//! Shared data model for desktop crypto wallet recovery outcomes.

use serde::Serialize;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

/// Recovery outcome from a single desktop wallet parser.
///
/// Intentionally does NOT implement `Debug` or `Display` to prevent accidental
/// reflection of decrypted secret material in logs or panic output.
pub struct WalletRecoveryOutcome {
    pub wallet_app: &'static str,
    pub decryption_status: &'static str,
    pub operation: &'static str,
    pub wallet_id: Option<String>,
    pub addresses: Vec<String>,
    pub xpubs: Vec<String>,
    pub seed_phrase: Option<Zeroizing<String>>,
    pub private_key: Option<Zeroizing<String>>,
    pub master_key_hex: Option<Zeroizing<String>>,
    pub entropy_hex: Option<Zeroizing<String>>,
    pub encrypted_key_count: u64,
    pub kdf_summary: Option<String>,
    pub extra_metadata: Map<String, Value>,
    pub warnings: Vec<Warning>,
    pub records_seen: u64,
}

impl WalletRecoveryOutcome {
    pub fn has_recovered_secret(&self) -> bool {
        self.seed_phrase.is_some()
            || self.private_key.is_some()
            || self.master_key_hex.is_some()
            || self.entropy_hex.is_some()
    }
}

/// Deduplicate and bound string lists in deterministic order.
pub fn push_unique_bounded(target: &mut Vec<String>, candidate: String, max_items: usize) {
    if target.len() >= max_items {
        return;
    }
    if !candidate.is_empty() && !target.iter().any(|existing| existing == &candidate) {
        target.push(candidate);
    }
}

/// Decode hex string with optional `0x` / `0X` prefix.
pub fn decode_hex_optional_prefix(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.is_empty() || stripped.len() % 2 != 0 {
        return None;
    }
    hex::decode(stripped).ok()
}
