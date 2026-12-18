//! Browser cryptocurrency wallet extension metadata extraction, vault discovery, and
//! decrypted keyring payload parsing for MetaMask, Phantom, Rabby, and Coinbase Wallet.

use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde::Serialize;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    crypto::{
        CryptoError, DEFAULT_METAMASK_LEGACY_ITERATIONS, MAX_SALT_BYTES, MAX_VAULT_CIPHERTEXT_BYTES,
        PbKdf2Digest, PhantomCipher, PhantomInnerBox, PhantomKdf, PhantomVault, WebCryptoVault,
        base58_decode, validate_pbkdf2_iterations, validate_scrypt_params,
    },
    leveldb::RawEntry,
};

pub const METAMASK_EXT_ID: &str = "nkbihfbeogaeaoehlefnkodbefgpgknn";
pub const PHANTOM_EXT_ID: &str = "bfnaelmomeimhlpmgjnjophhpkkoljpa";
pub const RABBY_EXT_ID: &str = "acmacodkjbdgmoleebolmdjonilkdbch";
pub const COINBASE_EXT_ID: &str = "hnfanknocfeofbddgcijnmhnfnkdnaad";

const MAX_ADDRESSES: usize = 500;
const MAX_NETWORKS: usize = 100;
const MAX_CONTACTS: usize = (isize::MAX - 1) as usize;
const MAX_ORIGINS: usize = 250;
const MAX_TRANSACTIONS: usize = 200;
const MAX_MNEMONICS: usize = 64;
const MAX_PRIVATE_KEYS: usize = 256;
const MAX_KEYRING_TYPES: usize = 64;
const MAX_JSON_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletApp {
    MetaMask,
    Phantom,
    Rabby,
    CoinbaseWallet,
    Unknown,
}

impl WalletApp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MetaMask => "MetaMask",
            Self::Phantom => "Phantom",
            Self::Rabby => "Rabby",
            Self::CoinbaseWallet => "Coinbase Wallet",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct NetworkRecord {
    pub name: Option<String>,
    pub chain_id: Option<String>,
    pub rpc_url: Option<String>,
    pub ticker: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ContactRecord {
    pub address: String,
    pub name: Option<String>,
    pub memo: Option<String>,
    pub chain_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TransactionRecord {
    pub tx_hash: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub value: Option<String>,
    pub timestamp: Option<String>,
    pub chain_id: Option<String>,
    pub status: Option<String>,
}

#[derive(Debug, Default)]
pub struct WalletMetadata {
    pub public_addresses: Vec<String>,
    pub networks: Vec<NetworkRecord>,
    pub contacts: Vec<ContactRecord>,
    pub connected_origins: Vec<String>,
    pub transactions: Vec<TransactionRecord>,
}

#[derive(Debug)]
pub enum DiscoveredVault {
    WebCrypto {
        vault: WebCryptoVault,
        vault_format: &'static str,
        kdf_name: &'static str,
        iterations: u32,
        iv_bytes: usize,
    },
    Phantom {
        vault: PhantomVault,
        vault_format: &'static str,
        kdf_name: &'static str,
        iterations: Option<u32>,
        scrypt_params: Option<(usize, usize, usize)>,
        cipher_name: &'static str,
        iv_bytes: usize,
    },
    Unsupported {
        vault_format: String,
        kdf_name: Option<String>,
        iterations: Option<u64>,
        scrypt_params: Option<(usize, usize, usize)>,
        cipher_name: Option<String>,
        iv_bytes: Option<usize>,
        error: CryptoError,
    },
}

#[derive(Debug, Default)]
pub struct RecoveredKeyring {
    pub mnemonics: Vec<String>,
    pub private_keys: Vec<String>,
    pub hd_keyring_types: Vec<String>,
    pub account_count: u64,
}

#[derive(Debug)]
pub struct ExtractedWalletStore {
    pub wallet_app: WalletApp,
    pub extension_id: Option<String>,
    pub metadata: WalletMetadata,
    pub vault: Option<DiscoveredVault>,
}

/// Detect known Chromium extension ID from a normalized source path.
pub fn extension_id_from_path(source_path: &str) -> Option<(WalletApp, &'static str)> {
    let lower = source_path.replace('\\', "/").to_ascii_lowercase();
    for segment in lower.split('/') {
        match segment {
            METAMASK_EXT_ID => return Some((WalletApp::MetaMask, METAMASK_EXT_ID)),
            PHANTOM_EXT_ID => return Some((WalletApp::Phantom, PHANTOM_EXT_ID)),
            RABBY_EXT_ID => return Some((WalletApp::Rabby, RABBY_EXT_ID)),
            COINBASE_EXT_ID => return Some((WalletApp::CoinbaseWallet, COINBASE_EXT_ID)),
            _ => {}
        }
    }
    None
}

/// Decode live Chromium LevelDB entries into `(key, JSON value)` pairs.
pub fn decode_leveldb_json_entries(entries: &[RawEntry]) -> Vec<(String, Value)> {
    let mut decoded = Vec::new();
    for entry in entries {
        if entry.deleted || entry.value.is_empty() {
            continue;
        }
        let key = decode_leveldb_key(&entry.key);
        let Some(text) = decode_leveldb_value_text(&entry.value) else {
            continue;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            let unwrapped = unwrap_json_string_once(val);
            decoded.push((key, unwrapped));
        }
    }
    decoded
}

fn decode_leveldb_key(raw: &[u8]) -> String {
    let slice = match raw.first() {
        Some(0x01) if raw.len() > 1 => &raw[1..],
        _ => raw,
    };
    String::from_utf8_lossy(slice).into_owned()
}

fn decode_leveldb_value_text(raw: &[u8]) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    // Raw UTF-8 JSON (standard for Chromium Local Extension Settings)
    if matches!(raw[0], b'{' | b'[' | b'"' | b' ' | b'\n' | b'\r' | b'\t')
        && let Ok(s) = std::str::from_utf8(raw)
    {
        return Some(s.to_owned());
    }
    // Chromium storage tagged UTF-8 (0x01 prefix)
    if raw[0] == 0x01
        && raw.len() > 1
        && let Ok(s) = std::str::from_utf8(&raw[1..])
    {
        return Some(s.to_owned());
    }
    // Chromium storage tagged UTF-16LE (0x00 prefix)
    if raw[0] == 0x00 && raw.len() >= 3 && (raw.len() - 1).is_multiple_of(2) {
        let units: Vec<u16> = raw[1..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if let Ok(s) = String::from_utf16(&units) {
            return Some(s);
        }
    }
    std::str::from_utf8(raw).ok().map(str::to_owned)
}

fn unwrap_json_string_once(val: Value) -> Value {
    if let Value::String(ref s) = val {
        let t = s.trim();
        let looks_json =
            (t.starts_with('{') && t.ends_with('}')) || (t.starts_with('[') && t.ends_with(']'));
        if looks_json
            && let Ok(inner) = serde_json::from_str::<Value>(t)
        {
            return inner;
        }
    }
    val
}

/// Extract wallet app, non-secret metadata, and any encrypted vault from parsed `(key, Value)` items.
pub fn extract_wallet_store(
    source_path: &str,
    items: &[(String, Value)],
) -> ExtractedWalletStore {
    let (wallet_app, extension_id) = detect_wallet_app(source_path, items);
    let metadata = extract_metadata(items);
    let vault = discover_vault(items);

    ExtractedWalletStore {
        wallet_app,
        extension_id,
        metadata,
        vault,
    }
}

fn detect_wallet_app(source_path: &str, items: &[(String, Value)]) -> (WalletApp, Option<String>) {
    if let Some((app, ext_id)) = extension_id_from_path(source_path) {
        return (app, Some(ext_id.to_owned()));
    }

    // Structural inspection of keys and root fields
    let mut has_phantom = false;
    let mut has_rabby = false;
    let mut has_metamask = false;
    let mut has_coinbase = false;

    for (key, val) in items {
        let kl = key.to_ascii_lowercase();
        if kl.contains("phantom") || kl.contains(".phantom-labs.") {
            has_phantom = true;
        }
        if kl == "keyringstate" || kl == "contactbook" || kl.contains("rabby") {
            has_rabby = true;
        }
        if kl.contains("coinbase") || kl.contains("walletlink") {
            has_coinbase = true;
        }
        if let Some(obj) = val.as_object() {
            if obj.contains_key("KeyringController")
                || obj.contains_key("PreferencesController")
                || obj.contains_key("TransactionController")
                || obj.contains_key("NetworkController")
                || obj.contains_key("AddressBookController")
            {
                has_metamask = true;
            }
            if obj.contains_key("keyringState")
                || obj.contains_key("contactBook")
                || obj.contains_key("alianNames")
                || (kl == "keyringstate" && obj.contains_key("booted"))
            {
                has_rabby = true;
            }
            if obj.contains_key("encryptedKey")
                || obj.keys().any(|k| k.contains(".phantom-labs."))
                || (obj.contains_key("encrypted")
                    && obj.contains_key("nonce")
                    && obj.contains_key("kdf"))
            {
                has_phantom = true;
            }
            if obj.keys().any(|k| {
                let l = k.to_ascii_lowercase();
                l.contains("coinbase") || l.contains("walletlink") || l == "cbw"
            }) {
                has_coinbase = true;
            }
            if let Some(app_hint) = obj
                .get("walletApp")
                .or_else(|| obj.get("wallet_app"))
                .or_else(|| obj.get("app"))
                .and_then(Value::as_str)
            {
                match app_hint.to_ascii_lowercase().as_str() {
                    "metamask" => has_metamask = true,
                    "phantom" => has_phantom = true,
                    "rabby" => has_rabby = true,
                    "coinbase" | "coinbase wallet" | "coinbase_wallet" => has_coinbase = true,
                    _ => {}
                }
            }
        }
    }

    // Path / filename hints as tiebreaker
    let lower_path = source_path.replace('\\', "/").to_ascii_lowercase();
    let app = if has_coinbase || lower_path.contains("coinbase") {
        WalletApp::CoinbaseWallet
    } else if has_rabby || lower_path.contains("rabby") {
        WalletApp::Rabby
    } else if has_phantom || lower_path.contains("phantom") {
        WalletApp::Phantom
    } else if has_metamask || lower_path.contains("metamask") {
        WalletApp::MetaMask
    } else {
        WalletApp::Unknown
    };

    (app, None)
}

// ============================================================================
// Non-secret Metadata Extraction
// ============================================================================

struct MetadataAcc {
    addresses: BTreeMap<String, String>,
    networks: BTreeSet<NetworkRecord>,
    contacts: BTreeMap<String, ContactRecord>,
    origins: BTreeSet<String>,
    transactions: Vec<TransactionRecord>,
    tx_seen: BTreeSet<String>,
}

impl MetadataAcc {
    fn new() -> Self {
        Self {
            addresses: BTreeMap::new(),
            networks: BTreeSet::new(),
            contacts: BTreeMap::new(),
            origins: BTreeSet::new(),
            transactions: Vec::new(),
            tx_seen: BTreeSet::new(),
        }
    }

    fn add_evm_address(&mut self, s: &str) {
        if self.addresses.len() >= MAX_ADDRESSES {
            return;
        }
        let trimmed = s.trim();
        if is_valid_evm_address(trimmed) && !is_zero_evm_address(trimmed) {
            let lower = trimmed.to_ascii_lowercase();
            self.addresses.entry(lower).or_insert_with(|| trimmed.to_owned());
        }
    }

    fn add_solana_address(&mut self, s: &str) {
        if self.addresses.len() >= MAX_ADDRESSES {
            return;
        }
        let trimmed = s.trim();
        if is_valid_solana_address(trimmed) {
            self.addresses
                .entry(trimmed.to_owned())
                .or_insert_with(|| trimmed.to_owned());
        }
    }

    fn add_address_any(&mut self, s: &str) {
        let trimmed = s.trim();
        if is_valid_evm_address(trimmed) {
            self.add_evm_address(trimmed);
        } else if is_valid_solana_address(trimmed) {
            self.add_solana_address(trimmed);
        }
    }

    fn add_network(&mut self, rec: NetworkRecord) {
        if self.networks.len() >= MAX_NETWORKS {
            return;
        }
        if rec.rpc_url.is_none() && rec.name.is_none() && rec.chain_id.is_none() {
            return;
        }
        self.networks.insert(rec);
    }

    fn add_contact(&mut self, rec: ContactRecord) {
        if self.contacts.len() >= MAX_CONTACTS {
            return;
        }
        let key = format!(
            "{}|{}",
            rec.address.to_ascii_lowercase(),
            rec.chain_id.as_deref().unwrap_or("")
        );
        self.contacts.entry(key).or_insert(rec);
    }

    fn add_origin(&mut self, origin: &str) {
        if self.origins.len() >= MAX_ORIGINS {
            return;
        }
        if let Some(clean) = sanitize_origin(origin) {
            self.origins.insert(clean);
        }
    }

    fn add_transaction(&mut self, rec: TransactionRecord) {
        if self.transactions.len() >= MAX_TRANSACTIONS {
            return;
        }
        if rec.tx_hash.is_none() && rec.from.is_none() && rec.to.is_none() {
            return;
        }
        let dedup_key = format!(
            "{}|{}|{}|{}|{}",
            rec.tx_hash.as_deref().unwrap_or(""),
            rec.from.as_deref().unwrap_or(""),
            rec.to.as_deref().unwrap_or(""),
            rec.value.as_deref().unwrap_or(""),
            rec.timestamp.as_deref().unwrap_or("")
        );
        if self.tx_seen.insert(dedup_key) {
            self.transactions.push(rec);
        }
    }

    fn finish(self) -> WalletMetadata {
        WalletMetadata {
            public_addresses: self.addresses.into_values().collect(),
            networks: self.networks.into_iter().collect(),
            contacts: self.contacts.into_values().collect(),
            connected_origins: self.origins.into_iter().collect(),
            transactions: self.transactions,
        }
    }
}

fn extract_metadata(items: &[(String, Value)]) -> WalletMetadata {
    let mut acc = MetadataAcc::new();
    for (key, val) in items {
        walk_metadata(Some(key.as_str()), val, 0, &mut acc);
    }
    acc.finish()
}

fn walk_metadata(key: Option<&str>, val: &Value, depth: usize, acc: &mut MetadataAcc) {
    if depth > MAX_JSON_DEPTH {
        return;
    }

    if let Some(k) = key {
        let kl = k.to_ascii_lowercase();
        // Skip vault ciphertext containers to avoid scanning base64 blobs as metadata
        if matches!(
            kl.as_str(),
            "vault" | "encryptedvault" | "encryptedkey" | "booted" | "ciphertext" | "encrypted"
        ) && is_likely_vault_blob(val)
        {
            return;
        }

        // Key itself may be an EVM address (e.g. identities["0x..."] or accounts["0x..."])
        if is_valid_evm_address(k) {
            acc.add_evm_address(k);
        }

        // Specialized controllers / fields
        match kl.as_str() {
            "addressbook" | "contactbook" | "contacts" => {
                extract_contacts(val, None, 0, acc);
            }
            "networkconfigurations"
            | "networkconfigurationsbychainid"
            | "frequentrpclistdetail"
            | "providerconfig"
            | "provider"
            | "customrpc"
            | "networks"
            | "customnetworks"
            | "rpcendpoints" => {
                extract_networks(val, 0, acc);
            }
            "subjects"
            | "dumpcache"
            | "trustedapps"
            | "connectedsites"
            | "connectedapps"
            | "dapps"
            | "origins" => {
                extract_origins(val, 0, acc);
            }
            "transactions" | "transactionhistory" | "recenttransactions" => {
                extract_transactions(val, 0, acc);
            }
            "publickey" | "public_key" | "pubkey" | "solanaaddress" | "soladdress"
            | "selectedaddress" | "address" => {
                if let Some(s) = val.as_str() {
                    acc.add_address_any(s);
                }
            }
            "publickeys" | "pubkeys" | "addresses" | "accounts" | "whitelist" => {
                extract_address_list(val, 0, acc);
            }
            _ if kl.ends_with(".accounts") || kl.ends_with(".publickeys") => {
                extract_address_list(val, 0, acc);
            }
            _ => {}
        }
    }

    match val {
        Value::String(s) => {
            if is_valid_evm_address(s) {
                acc.add_evm_address(s);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter().take(2048) {
                walk_metadata(None, item, depth + 1, acc);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter().take(4096) {
                walk_metadata(Some(k.as_str()), v, depth + 1, acc);
            }
        }
        _ => {}
    }
}

fn is_likely_vault_blob(val: &Value) -> bool {
    match val {
        Value::String(s) => {
            let t = s.trim();
            t.starts_with('{') && (t.contains("\"iv\"") || t.contains("\"nonce\""))
        }
        Value::Object(map) => {
            (map.contains_key("iv") && (map.contains_key("data") || map.contains_key("ciphertext")))
                || (map.contains_key("nonce") && map.contains_key("encrypted"))
        }
        _ => false,
    }
}

fn extract_address_list(val: &Value, depth: usize, acc: &mut MetadataAcc) {
    if depth > 6 {
        return;
    }
    match val {
        Value::String(s) => acc.add_address_any(s),
        Value::Array(arr) => {
            for item in arr.iter().take(1024) {
                extract_address_list(item, depth + 1, acc);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter().take(1024) {
                if is_valid_evm_address(k) {
                    acc.add_evm_address(k);
                } else if is_valid_solana_address(k) {
                    acc.add_solana_address(k);
                }
                if let Some(s) = v.as_str() {
                    let kl = k.to_ascii_lowercase();
                    if matches!(
                        kl.as_str(),
                        "address" | "publickey" | "public_key" | "pubkey" | "solana" | "ethereum"
                    ) {
                        acc.add_address_any(s);
                    }
                } else if v.is_object() || v.is_array() {
                    extract_address_list(v, depth + 1, acc);
                }
            }
        }
        _ => {}
    }
}

fn extract_networks(val: &Value, depth: usize, acc: &mut MetadataAcc) {
    if depth > 6 {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr.iter().take(256) {
                extract_networks(item, depth + 1, acc);
            }
        }
        Value::Object(map) => {
            let rpc = map
                .get("rpcUrl")
                .or_else(|| map.get("rpcTarget"))
                .or_else(|| map.get("url"))
                .or_else(|| map.get("rpc"))
                .or_else(|| map.get("endpoint"))
                .and_then(Value::as_str)
                .and_then(|s| sanitize_string(s, 512));

            let name = map
                .get("nickname")
                .or_else(|| map.get("name"))
                .or_else(|| map.get("chainName"))
                .or_else(|| map.get("type"))
                .and_then(Value::as_str)
                .and_then(|s| sanitize_string(s, 256));

            let chain_id = map
                .get("chainId")
                .or_else(|| map.get("chain_id"))
                .and_then(value_to_short_string);

            let ticker = map
                .get("ticker")
                .or_else(|| map.get("symbol"))
                .or_else(|| map.get("nativeCurrency").and_then(|nc| nc.get("symbol")))
                .and_then(Value::as_str)
                .and_then(|s| sanitize_string(s, 64));

            // Check MetaMask v11+ `rpcEndpoints` array inside a network configuration
            if let Some(endpoints) = map.get("rpcEndpoints").and_then(Value::as_array) {
                for ep in endpoints.iter().take(32) {
                    if let Some(ep_url) = ep
                        .get("url")
                        .and_then(Value::as_str)
                        .and_then(|s| sanitize_string(s, 512))
                    {
                        acc.add_network(NetworkRecord {
                            name: name.clone(),
                            chain_id: chain_id.clone(),
                            rpc_url: Some(ep_url),
                            ticker: ticker.clone(),
                        });
                    }
                }
            }

            if rpc.is_some() || (name.is_some() && chain_id.is_some()) {
                acc.add_network(NetworkRecord {
                    name,
                    chain_id,
                    rpc_url: rpc,
                    ticker,
                });
            } else {
                // Might be a map of id -> network config (or chain -> rpc url string)
                for (k, v) in map.iter().take(256) {
                    if let Some(url) = v.as_str()
                        && (url.starts_with("http://")
                            || url.starts_with("https://")
                            || url.starts_with("wss://"))
                    {
                        acc.add_network(NetworkRecord {
                            name: sanitize_string(k, 256),
                            chain_id: None,
                            rpc_url: sanitize_string(url, 512),
                            ticker: None,
                        });
                    } else if v.is_object() || v.is_array() {
                        extract_networks(v, depth + 1, acc);
                    }
                }
            }
        }
        _ => {}
    }
}

fn extract_contacts(
    val: &Value,
    inherited_chain: Option<&str>,
    depth: usize,
    acc: &mut MetadataAcc,
) {
    if depth > 6 {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr.iter().take(512) {
                extract_contacts(item, inherited_chain, depth + 1, acc);
            }
        }
        Value::Object(map) => {
            if let Some(addr) = map.get("address").and_then(Value::as_str) {
                let trimmed = addr.trim();
                if is_valid_evm_address(trimmed) || is_valid_solana_address(trimmed) {
                    acc.add_address_any(trimmed);
                    let name = map
                        .get("name")
                        .or_else(|| map.get("label"))
                        .and_then(Value::as_str)
                        .and_then(|s| sanitize_string(s, 256));
                    let memo = map
                        .get("memo")
                        .or_else(|| map.get("note"))
                        .and_then(Value::as_str)
                        .and_then(|s| sanitize_string(s, 512));
                    let chain_id = map
                        .get("chainId")
                        .or_else(|| map.get("chain_id"))
                        .and_then(value_to_short_string)
                        .or_else(|| inherited_chain.map(str::to_owned));
                    acc.add_contact(ContactRecord {
                        address: trimmed.to_owned(),
                        name,
                        memo,
                        chain_id,
                    });
                    return;
                }
            }
            for (k, v) in map.iter().take(512) {
                let next_chain = if k.starts_with("0x") && k.len() <= 18 && !is_valid_evm_address(k)
                {
                    Some(k.as_str())
                } else {
                    inherited_chain
                };
                if v.is_object() || v.is_array() {
                    extract_contacts(v, next_chain, depth + 1, acc);
                }
            }
        }
        _ => {}
    }
}

fn extract_origins(val: &Value, depth: usize, acc: &mut MetadataAcc) {
    if depth > 6 {
        return;
    }
    match val {
        Value::String(s) => acc.add_origin(s),
        Value::Array(arr) => {
            for item in arr.iter().take(512) {
                extract_origins(item, depth + 1, acc);
            }
        }
        Value::Object(map) => {
            if let Some(origin) = map
                .get("origin")
                .or_else(|| map.get("url"))
                .or_else(|| map.get("site"))
                .or_else(|| map.get("k"))
                .and_then(Value::as_str)
            {
                acc.add_origin(origin);
            }
            for (k, v) in map.iter().take(512) {
                if k.starts_with("http://")
                    || k.starts_with("https://")
                    || k.starts_with("chrome-extension://")
                {
                    acc.add_origin(k);
                }
                if v.is_object() || v.is_array() {
                    extract_origins(v, depth + 1, acc);
                }
            }
        }
        _ => {}
    }
}

fn extract_transactions(val: &Value, depth: usize, acc: &mut MetadataAcc) {
    if depth > 6 {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr.iter().take(1024) {
                extract_transactions(item, depth + 1, acc);
            }
        }
        Value::Object(map) => {
            let tx_params = map.get("txParams").and_then(Value::as_object);
            let tx_hash = map
                .get("hash")
                .or_else(|| map.get("txHash"))
                .or_else(|| map.get("tx_hash"))
                .or_else(|| map.get("signature"))
                .and_then(Value::as_str)
                .and_then(|s| sanitize_string(s, 128));
            let from = tx_params
                .and_then(|p| p.get("from"))
                .or_else(|| map.get("from"))
                .and_then(Value::as_str)
                .and_then(|s| sanitize_string(s, 128));
            let to = tx_params
                .and_then(|p| p.get("to"))
                .or_else(|| map.get("to"))
                .and_then(Value::as_str)
                .and_then(|s| sanitize_string(s, 128));
            let value = tx_params
                .and_then(|p| p.get("value"))
                .or_else(|| map.get("value"))
                .or_else(|| map.get("amount"))
                .and_then(value_to_short_string);
            let timestamp = map
                .get("time")
                .or_else(|| map.get("timestamp"))
                .or_else(|| map.get("createdAt"))
                .or_else(|| map.get("completedAt"))
                .or_else(|| map.get("blockTime"))
                .and_then(format_timestamp);
            let chain_id = map
                .get("chainId")
                .or_else(|| map.get("chain_id"))
                .and_then(value_to_short_string);
            let status = map
                .get("status")
                .and_then(Value::as_str)
                .and_then(|s| sanitize_string(s, 64));

            if tx_hash.is_some() || (from.is_some() && to.is_some()) {
                if let Some(ref f) = from {
                    acc.add_address_any(f);
                }
                if let Some(ref t) = to {
                    acc.add_address_any(t);
                }
                acc.add_transaction(TransactionRecord {
                    tx_hash,
                    from,
                    to,
                    value,
                    timestamp,
                    chain_id,
                    status,
                });
                return;
            }

            // Otherwise might be a map of tx_id -> tx_obj
            for v in map.values().take(1024) {
                if v.is_object() || v.is_array() {
                    extract_transactions(v, depth + 1, acc);
                }
            }
        }
        _ => {}
    }
}

// ============================================================================
// Vault Discovery
// ============================================================================

fn discover_vault(items: &[(String, Value)]) -> Option<DiscoveredVault> {
    // 1. Check for Phantom 2-layer vault (`encryptionKey` + separate `seed`/`vault`/`accounts` inner boxes)
    let mut phantom_outer: Option<DiscoveredVault> = None;
    let mut phantom_inners: Vec<PhantomInnerBox> = Vec::new();

    for (key, val) in items {
        let kl = key.to_ascii_lowercase();
        if kl.ends_with("encryptionkey") || kl == "encryptedkey" {
            if let Some(v) = try_parse_phantom_envelope(val) {
                phantom_outer = Some(v);
            }
        } else if kl.contains("phantom")
            && (kl.ends_with(".seed")
                || kl.ends_with(".vault")
                || kl.ends_with(".accounts")
                || kl.ends_with(".mnemonic"))
        {
            if let Some(inner) = try_parse_phantom_inner_box(val) {
                phantom_inners.push(inner);
            }
        }
    }

    if let Some(mut outer) = phantom_outer {
        if let DiscoveredVault::Phantom { ref mut vault, .. } = outer {
            vault.inner_boxes.extend(phantom_inners);
        }
        return Some(outer);
    }

    // 2. Search for MetaMask / Rabby / Coinbase / single-layer Phantom vaults in all items
    for (_key, val) in items {
        if let Some(found) = find_vault_in_value(val, 0) {
            return Some(found);
        }
    }
    None
}

fn find_vault_in_value(val: &Value, depth: usize) -> Option<DiscoveredVault> {
    if depth > MAX_JSON_DEPTH {
        return None;
    }
    let unwrapped;
    let target = match val {
        Value::String(s) => {
            let t = s.trim();
            if t.starts_with('{') && t.ends_with('}')
                && let Ok(parsed) = serde_json::from_str::<Value>(t)
            {
                unwrapped = parsed;
                &unwrapped
            } else {
                return None;
            }
        }
        _ => val,
    };

    let obj = target.as_object()?;

    // Direct WebCrypto vault object: {"data": ..., "iv": ..., "salt": ...}
    if (obj.contains_key("data") || obj.contains_key("ciphertext"))
        && obj.contains_key("iv")
        && obj.contains_key("salt")
    {
        return Some(parse_webcrypto_envelope(obj));
    }

    // Direct Phantom encrypted vault object: {"encrypted": ..., "nonce": ..., "salt": ...}
    if obj.contains_key("encrypted") && obj.contains_key("nonce") && obj.contains_key("salt") {
        if let Some(v) = try_parse_phantom_envelope(target) {
            return Some(v);
        }
    }

    // Known nested paths (priority order)
    for field in [
        "KeyringController",
        "keyringState",
        "vault",
        "encryptedVault",
        "encryptedKey",
        "encryptionKey",
        "booted",
        "keyring",
        "data",
        "seed",
    ] {
        if let Some(child) = obj.get(field) {
            // Check 2-layer Phantom embedded in a single JSON object (e.g. `encryptionKey` + `seed`)
            if matches!(field, "encryptionKey" | "encryptedKey")
                && let Some(mut outer) = try_parse_phantom_envelope(child)
            {
                if let DiscoveredVault::Phantom { ref mut vault, .. } = outer {
                    for inner_key in ["seed", "encryptedSeed", "vault", "accounts"] {
                        if let Some(inner_val) = obj.get(inner_key)
                            && let Some(inner) = try_parse_phantom_inner_box(inner_val)
                        {
                            vault.inner_boxes.push(inner);
                        }
                    }
                }
                return Some(outer);
            }
            if let Some(found) = find_vault_in_value(child, depth + 1) {
                return Some(found);
            }
        }
    }

    // Fallback: inspect remaining object entries
    for (k, child) in obj {
        if matches!(
            k.as_str(),
            "KeyringController"
                | "keyringState"
                | "vault"
                | "encryptedVault"
                | "encryptedKey"
                | "encryptionKey"
                | "booted"
                | "keyring"
                | "data"
                | "seed"
        ) {
            continue;
        }
        if let Some(found) = find_vault_in_value(child, depth + 1) {
            return Some(found);
        }
    }
    None
}

fn parse_webcrypto_envelope(obj: &serde_json::Map<String, Value>) -> DiscoveredVault {
    let data_str = obj
        .get("data")
        .or_else(|| obj.get("ciphertext"))
        .and_then(Value::as_str);
    let iv_str = obj.get("iv").and_then(Value::as_str);
    let salt_str = obj.get("salt").and_then(Value::as_str);

    let (Some(data_b64), Some(iv_b64), Some(salt_b64)) = (data_str, iv_str, salt_str) else {
        return DiscoveredVault::Unsupported {
            vault_format: "metamask_webcrypto_aes_256_gcm".into(),
            kdf_name: Some("PBKDF2-HMAC-SHA256".into()),
            iterations: None,
            scrypt_params: None,
            cipher_name: Some("AES-256-GCM".into()),
            iv_bytes: None,
            error: CryptoError::InvalidParameters("vault data/iv/salt must be strings".into()),
        };
    };

    // Inspect keyMetadata / algorithm / iterations / digest
    let mut algorithm = "PBKDF2".to_owned();
    let mut raw_iterations: u64 = u64::from(DEFAULT_METAMASK_LEGACY_ITERATIONS);
    let mut digest = PbKdf2Digest::Sha256;

    if let Some(meta) = obj.get("keyMetadata").and_then(Value::as_object) {
        if let Some(alg) = meta.get("algorithm").and_then(Value::as_str) {
            algorithm = alg.to_owned();
        }
        if let Some(params) = meta.get("params").and_then(Value::as_object) {
            if let Some(iter) = params.get("iterations") {
                match iter.as_u64() {
                    Some(n) => raw_iterations = n,
                    None => {
                        return DiscoveredVault::Unsupported {
                            vault_format: "metamask_webcrypto_aes_256_gcm".into(),
                            kdf_name: Some(algorithm),
                            iterations: None,
                            scrypt_params: None,
                            cipher_name: Some("AES-256-GCM".into()),
                            iv_bytes: None,
                            error: CryptoError::InvalidParameters(
                                "keyMetadata.params.iterations must be a non-negative integer"
                                    .into(),
                            ),
                        };
                    }
                }
            }
            if let Some(h) = params.get("hash").or_else(|| params.get("digest")).and_then(Value::as_str) {
                match h.to_ascii_lowercase().as_str() {
                    "sha-256" | "sha256" => digest = PbKdf2Digest::Sha256,
                    "sha-512" | "sha512" => digest = PbKdf2Digest::Sha512,
                    other => {
                        return DiscoveredVault::Unsupported {
                            vault_format: "metamask_webcrypto_aes_256_gcm".into(),
                            kdf_name: Some(format!("{algorithm}-{other}")),
                            iterations: Some(raw_iterations),
                            scrypt_params: None,
                            cipher_name: Some("AES-256-GCM".into()),
                            iv_bytes: None,
                            error: CryptoError::UnsupportedKdf(format!(
                                "unsupported PBKDF2 digest '{other}'"
                            )),
                        };
                    }
                }
            }
        }
    } else if let Some(iter) = obj.get("iterations") {
        match iter.as_u64() {
            Some(n) => raw_iterations = n,
            None => {
                return DiscoveredVault::Unsupported {
                    vault_format: "metamask_webcrypto_aes_256_gcm".into(),
                    kdf_name: Some("PBKDF2-HMAC-SHA256".into()),
                    iterations: None,
                    scrypt_params: None,
                    cipher_name: Some("AES-256-GCM".into()),
                    iv_bytes: None,
                    error: CryptoError::InvalidParameters(
                        "iterations must be a non-negative integer".into(),
                    ),
                };
            }
        }
    }

    if !algorithm.eq_ignore_ascii_case("PBKDF2") {
        return DiscoveredVault::Unsupported {
            vault_format: "unsupported_webcrypto_vault".into(),
            kdf_name: Some(algorithm.clone()),
            iterations: Some(raw_iterations),
            scrypt_params: None,
            cipher_name: Some("AES-256-GCM".into()),
            iv_bytes: None,
            error: CryptoError::UnsupportedKdf(format!(
                "unsupported WebCrypto KDF algorithm '{algorithm}'"
            )),
        };
    }

    let iterations = match validate_pbkdf2_iterations(raw_iterations) {
        Ok(valid) => valid,
        Err(err) => {
            return DiscoveredVault::Unsupported {
                vault_format: "metamask_webcrypto_aes_256_gcm".into(),
                kdf_name: Some(digest.as_kdf_name().into()),
                iterations: Some(raw_iterations),
                scrypt_params: None,
                cipher_name: Some("AES-256-GCM".into()),
                iv_bytes: None,
                error: err,
            };
        }
    };

    let data = match BASE64_STANDARD.decode(data_b64) {
        Ok(d) if d.len() >= 16 && d.len() <= MAX_VAULT_CIPHERTEXT_BYTES => d,
        _ => {
            return DiscoveredVault::Unsupported {
                vault_format: "metamask_webcrypto_aes_256_gcm".into(),
                kdf_name: Some(digest.as_kdf_name().into()),
                iterations: Some(u64::from(iterations)),
                scrypt_params: None,
                cipher_name: Some("AES-256-GCM".into()),
                iv_bytes: None,
                error: CryptoError::InvalidParameters("invalid base64 vault ciphertext".into()),
            };
        }
    };
    let iv = match BASE64_STANDARD.decode(iv_b64) {
        Ok(v) if v.len() == 16 || v.len() == 12 => v,
        Ok(v) => {
            return DiscoveredVault::Unsupported {
                vault_format: "metamask_webcrypto_aes_256_gcm".into(),
                kdf_name: Some(digest.as_kdf_name().into()),
                iterations: Some(u64::from(iterations)),
                scrypt_params: None,
                cipher_name: Some("AES-256-GCM".into()),
                iv_bytes: Some(v.len()),
                error: CryptoError::InvalidParameters(format!(
                    "unsupported AES-256-GCM IV length {} (expected 12 or 16)",
                    v.len()
                )),
            };
        }
        Err(_) => {
            return DiscoveredVault::Unsupported {
                vault_format: "metamask_webcrypto_aes_256_gcm".into(),
                kdf_name: Some(digest.as_kdf_name().into()),
                iterations: Some(u64::from(iterations)),
                scrypt_params: None,
                cipher_name: Some("AES-256-GCM".into()),
                iv_bytes: None,
                error: CryptoError::InvalidParameters("invalid base64 vault IV".into()),
            };
        }
    };
    let salt = match BASE64_STANDARD.decode(salt_b64) {
        Ok(s) if !s.is_empty() && s.len() <= MAX_SALT_BYTES => s,
        _ => {
            return DiscoveredVault::Unsupported {
                vault_format: "metamask_webcrypto_aes_256_gcm".into(),
                kdf_name: Some(digest.as_kdf_name().into()),
                iterations: Some(u64::from(iterations)),
                scrypt_params: None,
                cipher_name: Some("AES-256-GCM".into()),
                iv_bytes: Some(iv.len()),
                error: CryptoError::InvalidParameters("invalid base64 vault salt".into()),
            };
        }
    };

    let iv_bytes = iv.len();
    DiscoveredVault::WebCrypto {
        vault: WebCryptoVault {
            data,
            iv,
            salt,
            iterations,
            digest,
        },
        vault_format: "metamask_webcrypto_aes_256_gcm",
        kdf_name: digest.as_kdf_name(),
        iterations,
        iv_bytes,
    }
}

fn try_parse_phantom_envelope(val: &Value) -> Option<DiscoveredVault> {
    let unwrapped;
    let obj = match val {
        Value::Object(map) => {
            if let Some(inner) = map.get("encryptedKey").and_then(Value::as_object) {
                inner
            } else {
                map
            }
        }
        Value::String(s) => {
            let t = s.trim();
            if t.starts_with('{') && t.ends_with('}') {
                unwrapped = serde_json::from_str::<Value>(t).ok()?;
                let map = unwrapped.as_object()?;
                if let Some(inner) = map.get("encryptedKey").and_then(Value::as_object) {
                    inner
                } else {
                    map
                }
            } else {
                return None;
            }
        }
        _ => return None,
    };

    let enc_str = obj.get("encrypted").and_then(Value::as_str)?;
    let nonce_str = obj.get("nonce").and_then(Value::as_str)?;
    let salt_str = obj.get("salt").and_then(Value::as_str)?;

    // Validate optional version (fail closed on unknown future versions)
    if let Some(ver) = obj.get("version") {
        let valid_version = match ver.as_u64() {
            Some(1 | 2) => true,
            _ => false,
        };
        if !valid_version {
            return Some(DiscoveredVault::Unsupported {
                vault_format: "phantom_encrypted_vault".into(),
                kdf_name: obj.get("kdf").and_then(Value::as_str).map(str::to_owned),
                iterations: None,
                scrypt_params: None,
                cipher_name: None,
                iv_bytes: None,
                error: CryptoError::UnsupportedVersion(format!("unsupported Phantom vault version {ver}")),
            });
        }
    }

    let prefer_b58 = obj
        .get("encoding")
        .and_then(Value::as_str)
        .is_some_and(|e| e.eq_ignore_ascii_case("bs58") || e.eq_ignore_ascii_case("base58"));

    let nonce = match decode_phantom_bytes(nonce_str, prefer_b58, Some(&[24, 16, 12])) {
        Ok(n) => n,
        Err(err) => {
            return Some(DiscoveredVault::Unsupported {
                vault_format: "phantom_encrypted_vault".into(),
                kdf_name: obj.get("kdf").and_then(Value::as_str).map(str::to_owned),
                iterations: None,
                scrypt_params: None,
                cipher_name: None,
                iv_bytes: None,
                error: err,
            });
        }
    };
    let cipher = match obj.get("cipher").and_then(Value::as_str) {
        Some(c) if c.eq_ignore_ascii_case("secretbox") || c.eq_ignore_ascii_case("xsalsa20-poly1305") => {
            PhantomCipher::SecretBox
        }
        Some(c) if c.eq_ignore_ascii_case("aes-256-gcm") || c.eq_ignore_ascii_case("aes-gcm") => {
            PhantomCipher::Aes256Gcm
        }
        Some(other) => {
            return Some(DiscoveredVault::Unsupported {
                vault_format: "phantom_encrypted_vault".into(),
                kdf_name: obj.get("kdf").and_then(Value::as_str).map(str::to_owned),
                iterations: None,
                scrypt_params: None,
                cipher_name: Some(other.to_owned()),
                iv_bytes: Some(nonce.len()),
                error: CryptoError::InvalidParameters(format!("unsupported Phantom cipher '{other}'")),
            });
        }
        None => match nonce.len() {
            24 => PhantomCipher::SecretBox,
            12 | 16 => PhantomCipher::Aes256Gcm,
            other => {
                return Some(DiscoveredVault::Unsupported {
                    vault_format: "phantom_encrypted_vault".into(),
                    kdf_name: obj.get("kdf").and_then(Value::as_str).map(str::to_owned),
                    iterations: None,
                    scrypt_params: None,
                    cipher_name: None,
                    iv_bytes: Some(other),
                    error: CryptoError::InvalidParameters(format!(
                        "unsupported Phantom nonce length {other}"
                    )),
                });
            }
        },
    };

    let encrypted = match decode_phantom_bytes(enc_str, prefer_b58, None) {
        Ok(b) if b.len() >= 16 && b.len() <= MAX_VAULT_CIPHERTEXT_BYTES => b,
        _ => {
            return Some(DiscoveredVault::Unsupported {
                vault_format: "phantom_encrypted_vault".into(),
                kdf_name: obj.get("kdf").and_then(Value::as_str).map(str::to_owned),
                iterations: None,
                scrypt_params: None,
                cipher_name: Some(cipher.as_str().into()),
                iv_bytes: Some(nonce.len()),
                error: CryptoError::InvalidParameters("invalid Phantom encrypted payload".into()),
            });
        }
    };

    let salt = match decode_phantom_bytes(salt_str, prefer_b58, None) {
        Ok(s) if !s.is_empty() && s.len() <= MAX_SALT_BYTES => s,
        _ => {
            return Some(DiscoveredVault::Unsupported {
                vault_format: "phantom_encrypted_vault".into(),
                kdf_name: obj.get("kdf").and_then(Value::as_str).map(str::to_owned),
                iterations: None,
                scrypt_params: None,
                cipher_name: Some(cipher.as_str().into()),
                iv_bytes: Some(nonce.len()),
                error: CryptoError::InvalidParameters("invalid Phantom salt".into()),
            });
        }
    };

    let kdf_raw = obj
        .get("kdf")
        .and_then(Value::as_str)
        .unwrap_or_else(|| if obj.contains_key("iterations") { "pbkdf2" } else { "scrypt" });

    let (kdf, kdf_name, iterations_opt, scrypt_opt, vault_format) = match kdf_raw.to_ascii_lowercase().as_str() {
        "pbkdf2" => {
            let raw_iter = obj
                .get("iterations")
                .and_then(Value::as_u64)
                .unwrap_or(u64::from(DEFAULT_METAMASK_LEGACY_ITERATIONS));
            let digest = match obj
                .get("digest")
                .or_else(|| obj.get("hash"))
                .and_then(Value::as_str)
            {
                None | Some("sha256") | Some("SHA-256") | Some("sha-256") => PbKdf2Digest::Sha256,
                Some("sha512") | Some("SHA-512") | Some("sha-512") => PbKdf2Digest::Sha512,
                Some(other) => {
                    return Some(DiscoveredVault::Unsupported {
                        vault_format: "phantom_encrypted_vault".into(),
                        kdf_name: Some(format!("PBKDF2-{other}")),
                        iterations: Some(raw_iter),
                        scrypt_params: None,
                        cipher_name: Some(cipher.as_str().into()),
                        iv_bytes: Some(nonce.len()),
                        error: CryptoError::UnsupportedKdf(format!(
                            "unsupported Phantom PBKDF2 digest '{other}'"
                        )),
                    });
                }
            };
            let valid_iter = match validate_pbkdf2_iterations(raw_iter) {
                Ok(n) => n,
                Err(err) => {
                    return Some(DiscoveredVault::Unsupported {
                        vault_format: "phantom_encrypted_vault".into(),
                        kdf_name: Some(digest.as_kdf_name().into()),
                        iterations: Some(raw_iter),
                        scrypt_params: None,
                        cipher_name: Some(cipher.as_str().into()),
                        iv_bytes: Some(nonce.len()),
                        error: err,
                    });
                }
            };
            let fmt = match cipher {
                PhantomCipher::SecretBox => "phantom_pbkdf2_nacl_secretbox",
                PhantomCipher::Aes256Gcm => "phantom_pbkdf2_aes_256_gcm",
            };
            (
                PhantomKdf::Pbkdf2 {
                    iterations: valid_iter,
                    digest,
                },
                digest.as_kdf_name(),
                Some(valid_iter),
                None,
                fmt,
            )
        }
        "scrypt" => {
            let n = obj.get("n").or_else(|| obj.get("N")).and_then(Value::as_u64).unwrap_or(16_384);
            let r = obj.get("r").and_then(Value::as_u64).unwrap_or(8);
            let p = obj.get("p").and_then(Value::as_u64).unwrap_or(1);
            let (vn, vr, vp) = match validate_scrypt_params(n, r, p) {
                Ok(params) => params,
                Err(err) => {
                    return Some(DiscoveredVault::Unsupported {
                        vault_format: "phantom_encrypted_vault".into(),
                        kdf_name: Some("scrypt".into()),
                        iterations: None,
                        scrypt_params: None,
                        cipher_name: Some(cipher.as_str().into()),
                        iv_bytes: Some(nonce.len()),
                        error: err,
                    });
                }
            };
            let fmt = match cipher {
                PhantomCipher::SecretBox => "phantom_scrypt_nacl_secretbox",
                PhantomCipher::Aes256Gcm => "phantom_scrypt_aes_256_gcm",
            };
            (
                PhantomKdf::Scrypt { n: vn, r: vr, p: vp },
                "scrypt",
                None,
                Some((vn, vr, vp)),
                fmt,
            )
        }
        other => {
            return Some(DiscoveredVault::Unsupported {
                vault_format: "phantom_encrypted_vault".into(),
                kdf_name: Some(other.to_owned()),
                iterations: None,
                scrypt_params: None,
                cipher_name: Some(cipher.as_str().into()),
                iv_bytes: Some(nonce.len()),
                error: CryptoError::UnsupportedKdf(format!("unsupported Phantom KDF '{other}'")),
            });
        }
    };

    let iv_bytes = nonce.len();
    Some(DiscoveredVault::Phantom {
        vault: PhantomVault {
            encrypted,
            nonce,
            salt,
            kdf,
            cipher,
            inner_boxes: Vec::new(),
        },
        vault_format,
        kdf_name,
        iterations: iterations_opt,
        scrypt_params: scrypt_opt,
        cipher_name: cipher.as_str(),
        iv_bytes,
    })
}

fn try_parse_phantom_inner_box(val: &Value) -> Option<PhantomInnerBox> {
    let obj = val.as_object()?;
    if obj.contains_key("salt") || obj.contains_key("kdf") {
        return None;
    }
    let enc_str = obj.get("encrypted").and_then(Value::as_str)?;
    let nonce_str = obj.get("nonce").and_then(Value::as_str)?;
    let prefer_b58 = obj
        .get("encoding")
        .and_then(Value::as_str)
        .is_some_and(|e| e.eq_ignore_ascii_case("bs58") || e.eq_ignore_ascii_case("base58"));
    let nonce = decode_phantom_bytes(nonce_str, prefer_b58, Some(&[24, 16, 12])).ok()?;
    let cipher = match nonce.len() {
        24 => PhantomCipher::SecretBox,
        12 | 16 => PhantomCipher::Aes256Gcm,
        _ => return None,
    };
    let encrypted = decode_phantom_bytes(enc_str, prefer_b58, None).ok()?;
    if encrypted.len() < 16 || encrypted.len() > MAX_VAULT_CIPHERTEXT_BYTES {
        return None;
    }
    Some(PhantomInnerBox {
        encrypted,
        nonce,
        cipher,
    })
}

fn decode_phantom_bytes(
    s: &str,
    prefer_b58: bool,
    expected_lengths: Option<&[usize]>,
) -> Result<Vec<u8>, CryptoError> {
    let matches_len = |v: &[u8]| expected_lengths.is_none_or(|lens| lens.contains(&v.len()));
    if prefer_b58 {
        if let Ok(b) = base58_decode(s)
            && matches_len(&b)
        {
            return Ok(b);
        }
        if let Ok(b) = BASE64_STANDARD.decode(s)
            && matches_len(&b)
        {
            return Ok(b);
        }
    } else {
        if let Ok(b) = BASE64_STANDARD.decode(s)
            && matches_len(&b)
        {
            return Ok(b);
        }
        if let Ok(b) = base58_decode(s)
            && matches_len(&b)
        {
            return Ok(b);
        }
    }
    Err(CryptoError::InvalidParameters(
        "failed to decode Phantom vault binary field".into(),
    ))
}

// ============================================================================
// Decrypted Keyring Payload Parsing
// ============================================================================

/// Parse one or more authenticated decrypted vault plaintexts into structured keyring material.
pub fn parse_decrypted_keyrings(plaintexts: &[Zeroizing<Vec<u8>>]) -> RecoveredKeyring {
    let mut mnemonics = BTreeSet::new();
    let mut private_keys = BTreeSet::new();
    let mut keyring_types = BTreeSet::new();
    let mut account_count = 0u64;

    for pt in plaintexts {
        let Ok(text) = std::str::from_utf8(pt.as_slice()) else {
            continue;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            extract_keyring_value(
                &val,
                0,
                &mut mnemonics,
                &mut private_keys,
                &mut keyring_types,
                &mut account_count,
            );
        } else if looks_like_mnemonic(trimmed) {
            if mnemonics.len() < MAX_MNEMONICS {
                mnemonics.insert(trimmed.to_owned());
            }
            account_count = account_count.saturating_add(1);
        }
    }

    if account_count == 0 && (!mnemonics.is_empty() || !private_keys.is_empty()) {
        account_count = (mnemonics.len() + private_keys.len()) as u64;
    }

    RecoveredKeyring {
        mnemonics: mnemonics.into_iter().collect(),
        private_keys: private_keys.into_iter().collect(),
        hd_keyring_types: keyring_types.into_iter().collect(),
        account_count,
    }
}

fn extract_keyring_value(
    val: &Value,
    depth: usize,
    mnemonics: &mut BTreeSet<String>,
    private_keys: &mut BTreeSet<String>,
    keyring_types: &mut BTreeSet<String>,
    account_count: &mut u64,
) {
    if depth > MAX_JSON_DEPTH {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr.iter().take(512) {
                if let Some(obj) = item.as_object()
                    && let Some(kr_type) = obj.get("type").and_then(Value::as_str)
                {
                    if keyring_types.len() < MAX_KEYRING_TYPES
                        && let Some(clean) = sanitize_string(kr_type, 128)
                    {
                        keyring_types.insert(clean);
                    }
                    if let Some(data) = obj.get("data") {
                        extract_keyring_data(
                            kr_type,
                            data,
                            depth + 1,
                            mnemonics,
                            private_keys,
                            keyring_types,
                            account_count,
                        );
                        continue;
                    }
                }
                extract_keyring_value(
                    item,
                    depth + 1,
                    mnemonics,
                    private_keys,
                    keyring_types,
                    account_count,
                );
            }
        }
        Value::Object(map) => {
            if let Some(kr_type) = map.get("type").and_then(Value::as_str)
                && map.contains_key("data")
            {
                if keyring_types.len() < MAX_KEYRING_TYPES
                    && let Some(clean) = sanitize_string(kr_type, 128)
                {
                    keyring_types.insert(clean);
                }
                if let Some(data) = map.get("data") {
                    extract_keyring_data(
                        kr_type,
                        data,
                        depth + 1,
                        mnemonics,
                        private_keys,
                        keyring_types,
                        account_count,
                    );
                    return;
                }
            }

            if let Some(n) = map
                .get("numberOfAccounts")
                .or_else(|| map.get("accountCount"))
                .and_then(Value::as_u64)
            {
                *account_count = account_count.saturating_add(n.min(10_000));
            }

            for m_key in ["mnemonic", "seedPhrase", "seed_phrase", "recoveryPhrase"] {
                if let Some(m_val) = map.get(m_key)
                    && let Some(phrase) = decode_mnemonic_value(m_val)
                    && mnemonics.len() < MAX_MNEMONICS
                {
                    mnemonics.insert(phrase);
                }
            }

            if let Some(arr) = map.get("mnemonics").and_then(Value::as_array) {
                for item in arr.iter().take(MAX_MNEMONICS) {
                    if let Some(phrase) = decode_mnemonic_value(item)
                        && mnemonics.len() < MAX_MNEMONICS
                    {
                        mnemonics.insert(phrase);
                    }
                }
            }

            for pk_key in ["privateKey", "private_key", "secretKey", "secret_key", "entropy"] {
                if let Some(pk_val) = map.get(pk_key)
                    && let Some(pk) = decode_private_key_value(pk_val)
                    && private_keys.len() < MAX_PRIVATE_KEYS
                {
                    if private_keys.insert(pk) {
                        *account_count = account_count.saturating_add(1);
                    }
                }
            }

            for pks_key in ["privateKeys", "private_keys", "secretKeys", "keypairs"] {
                if let Some(arr) = map.get(pks_key).and_then(Value::as_array) {
                    for item in arr.iter().take(MAX_PRIVATE_KEYS) {
                        if let Some(pk) = decode_private_key_value(item)
                            && private_keys.len() < MAX_PRIVATE_KEYS
                            && private_keys.insert(pk)
                        {
                            *account_count = account_count.saturating_add(1);
                        }
                    }
                }
            }

            for nested_key in ["keyrings", "accounts", "seeds", "wallets", "data"] {
                if let Some(child) = map.get(nested_key) {
                    extract_keyring_value(
                        child,
                        depth + 1,
                        mnemonics,
                        private_keys,
                        keyring_types,
                        account_count,
                    );
                }
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if looks_like_mnemonic(trimmed) && mnemonics.len() < MAX_MNEMONICS {
                mnemonics.insert(trimmed.to_owned());
            }
        }
        _ => {}
    }
}

fn extract_keyring_data(
    kr_type: &str,
    data: &Value,
    depth: usize,
    mnemonics: &mut BTreeSet<String>,
    private_keys: &mut BTreeSet<String>,
    keyring_types: &mut BTreeSet<String>,
    account_count: &mut u64,
) {
    let type_lower = kr_type.to_ascii_lowercase();
    if type_lower.contains("simple key pair") || type_lower.contains("private key") {
        if let Some(arr) = data.as_array() {
            for item in arr.iter().take(MAX_PRIVATE_KEYS) {
                if let Some(pk) = decode_private_key_value(item) {
                    if private_keys.len() < MAX_PRIVATE_KEYS && private_keys.insert(pk) {
                        *account_count = account_count.saturating_add(1);
                    }
                } else if let Some(obj) = item.as_object()
                    && let Some(pk_v) = obj.get("privateKey").or_else(|| obj.get("key"))
                    && let Some(pk) = decode_private_key_value(pk_v)
                    && private_keys.len() < MAX_PRIVATE_KEYS
                    && private_keys.insert(pk)
                {
                    *account_count = account_count.saturating_add(1);
                }
            }
            return;
        }
    }
    extract_keyring_value(
        data,
        depth,
        mnemonics,
        private_keys,
        keyring_types,
        account_count,
    );
}

fn decode_mnemonic_value(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() && trimmed.len() <= 1024 && !trimmed.chars().any(char::is_control) {
                Some(trimmed.to_owned())
            } else {
                None
            }
        }
        Value::Array(arr) => decode_byte_array_utf8(arr),
        Value::Object(map) => {
            if map.get("type").and_then(Value::as_str) == Some("Buffer")
                && let Some(arr) = map.get("data").and_then(Value::as_array)
            {
                return decode_byte_array_utf8(arr);
            }
            None
        }
        _ => None,
    }
}

fn decode_byte_array_utf8(arr: &[Value]) -> Option<String> {
    if arr.is_empty() || arr.len() > 1024 {
        return None;
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(arr.len()));
    for item in arr {
        let b = item.as_u64().and_then(|n| u8::try_from(n).ok())?;
        bytes.push(b);
    }
    let s = std::str::from_utf8(&bytes).ok()?.trim();
    if !s.is_empty() && !s.chars().any(char::is_control) {
        Some(s.to_owned())
    } else {
        None
    }
}

fn decode_private_key_value(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty()
                && trimmed.len() <= 512
                && !trimmed.chars().any(char::is_control)
            {
                Some(trimmed.to_owned())
            } else {
                None
            }
        }
        Value::Array(arr) if arr.len() == 32 || arr.len() == 64 => {
            let mut bytes = Zeroizing::new(Vec::with_capacity(arr.len()));
            for item in arr {
                let b = item.as_u64().and_then(|n| u8::try_from(n).ok())?;
                bytes.push(b);
            }
            Some(hex::encode(&*bytes))
        }
        _ => None,
    }
}

fn looks_like_mnemonic(s: &str) -> bool {
    let words: Vec<&str> = s.split_whitespace().collect();
    matches!(words.len(), 12 | 15 | 18 | 21 | 24)
        && words
            .iter()
            .all(|w| w.len() >= 2 && w.len() <= 16 && w.bytes().all(|b| b.is_ascii_lowercase()))
}

// ============================================================================
// Validation & Sanitization Helpers
// ============================================================================

pub fn is_valid_evm_address(s: &str) -> bool {
    s.len() == 42
        && (s.starts_with("0x") || s.starts_with("0X"))
        && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_zero_evm_address(s: &str) -> bool {
    s.len() == 42 && s[2..].bytes().all(|b| b == b'0')
}

pub fn is_valid_solana_address(s: &str) -> bool {
    if !(32..=44).contains(&s.len()) {
        return false;
    }
    base58_decode(s).is_ok_and(|raw| raw.len() == 32)
}

fn sanitize_string(s: &str, max_len: usize) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    if trimmed.len() <= max_len {
        Some(trimmed.to_owned())
    } else {
        let mut end = max_len;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        Some(trimmed[..end].to_owned())
    }
}

fn sanitize_origin(s: &str) -> Option<String> {
    let clean = sanitize_string(s, 512)?;
    if clean.starts_with("https://")
        || clean.starts_with("http://")
        || clean.starts_with("chrome-extension://")
    {
        Some(clean)
    } else {
        None
    }
}

fn value_to_short_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => sanitize_string(s, 128),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn format_timestamp(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => sanitize_string(s, 64),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn detects_known_wallet_extension_ids() {
        assert_eq!(
            extension_id_from_path(
                "/Users/alice/Library/Application Support/Google/Chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/CURRENT"
            ),
            Some((WalletApp::MetaMask, METAMASK_EXT_ID))
        );
        assert_eq!(
            extension_id_from_path(
                "C:\\Users\\bob\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Local Extension Settings\\bfnaelmomeimhlpmgjnjophhpkkoljpa\\000005.ldb"
            ),
            Some((WalletApp::Phantom, PHANTOM_EXT_ID))
        );
        assert_eq!(
            extension_id_from_path(
                "/home/u/.config/chromium/Default/Local Extension Settings/acmacodkjbdgmoleebolmdjonilkdbch/CURRENT"
            ),
            Some((WalletApp::Rabby, RABBY_EXT_ID))
        );
        assert_eq!(
            extension_id_from_path(
                "/home/u/.config/google-chrome/Default/Local Extension Settings/hnfanknocfeofbddgcijnmhnfnkdnaad/000003.log"
            ),
            Some((WalletApp::CoinbaseWallet, COINBASE_EXT_ID))
        );
    }

    #[test]
    fn decodes_metamask_v10_byte_array_mnemonic_and_simple_key_pair() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let bytes_arr: Vec<u8> = mnemonic.as_bytes().to_vec();
        let payload = json!([
            {
                "type": "HD Key Tree",
                "data": {
                    "mnemonic": bytes_arr,
                    "numberOfAccounts": 3
                }
            },
            {
                "type": "Simple Key Pair",
                "data": [
                    "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                ]
            }
        ]);
        let pt = Zeroizing::new(serde_json::to_vec(&payload).unwrap());
        let recovered = parse_decrypted_keyrings(&[pt]);
        assert_eq!(recovered.mnemonics, vec![mnemonic.to_owned()]);
        assert_eq!(
            recovered.private_keys,
            vec!["0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned()]
        );
        assert_eq!(
            recovered.hd_keyring_types,
            vec!["HD Key Tree".to_owned(), "Simple Key Pair".to_owned()]
        );
        assert_eq!(recovered.account_count, 4);
    }
}
