//! Opt-in offline live desktop chat cache forensics parser for Martyrdom.
//!
//! Supports:
//! - **Slack Desktop**: `storage/root-state.json` and IndexedDB / Local Storage LevelDB (`CURRENT` + `.ldb`/`.sst`/`.log`).
//! - **Discord Desktop**: `Local Storage/leveldb` (`CURRENT` + `.ldb`/`.sst`/`.log`), `sentry/scope_v3.json`,
//!   `settings.json`, and Chromium HTTP Cache (`Cache_Data/index`, `data_*`, `f_*`, including gzip-decompressed
//!   Discord API responses and Snowflake UTC timestamp recovery).
//! - **Element / Matrix Desktop**: `config.json` and IndexedDB / Local Storage LevelDB (`CURRENT` + `.ldb`/`.sst`/`.log`).

pub mod chromium_cache;
pub mod discord;
pub mod element;
pub mod leveldb;
pub mod redact;
pub mod slack;
pub mod time;

use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    leveldb::{LevelDbEntry, collect_leveldb_members, decode_local_storage_key, parse_leveldb_members},
    redact::{sanitize_body, sanitize_short},
};

pub const PLUGIN_ID: &str = "org.martyrdom.chat.live-caches";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL: &str = "martyrdom.plugin/v1";

pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_LEVELDB_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 50_000;
pub const HARD_MAX_RECORDS: usize = 200_000;
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 16 * 1024;
pub const HARD_MAX_MESSAGE_BYTES: usize = 16 * 1024;
pub const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_SHORT_FIELD_BYTES: usize = 1_024;
const MAX_TOKEN_FIELD_BYTES: usize = 4_096;

#[derive(Debug, Clone, Deserialize)]
pub struct InputMessage {
    pub input_id: String,
    #[serde(default)]
    pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub sensitivity: String,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_url: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub messages: u64,
    pub accounts: u64,
    pub channels: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError>;
    fn progress(&mut self, completed: u64, total: Option<u64>, message: &str)
    -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(a);
        Ok(())
    }

    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ParseConfig {
    pub max_file_bytes: u64,
    pub max_leveldb_total_bytes: u64,
    pub max_records: usize,
    pub max_message_bytes: usize,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_FILE_BYTES,
            max_leveldb_total_bytes: MAX_LEVELDB_TOTAL_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
        }
    }
}

impl ParseConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "maxFileBytes",
            "maxLevelDbTotalBytes",
            "maxRecords",
            "maxMessageBytes",
        ];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }
        let max_file_bytes = o.get("maxFileBytes").map_or(Ok(MAX_FILE_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_FILE_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;
        let max_leveldb_total_bytes = o.get("maxLevelDbTotalBytes").map_or(
            Ok(MAX_LEVELDB_TOTAL_BYTES),
            |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= MAX_LEVELDB_TOTAL_BYTES)
                    .ok_or(PluginError::InvalidConfig)
            },
        )?;
        let max_records = o.get("maxRecords").map_or(Ok(DEFAULT_MAX_RECORDS), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= HARD_MAX_RECORDS as u64)
                .map(|n| n as usize)
                .ok_or(PluginError::InvalidConfig)
        })?;
        let max_message_bytes =
            o.get("maxMessageBytes")
                .map_or(Ok(DEFAULT_MAX_MESSAGE_BYTES), |val| {
                    val.as_u64()
                        .filter(|n| *n > 0 && *n <= HARD_MAX_MESSAGE_BYTES as u64)
                        .map(|n| n as usize)
                        .ok_or(PluginError::InvalidConfig)
                })?;
        Ok(Self {
            max_file_bytes,
            max_leveldb_total_bytes,
            max_records,
            max_message_bytes,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid live chat cache configuration")]
    InvalidConfig,
    #[error("invalid input metadata or companion context")]
    InvalidContext,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds its bounded size limit")]
    InputLimit,
    #[error("record count exceeds bounded limit ({0})")]
    RecordLimit(usize),
    #[error("chat cache input is malformed or unsupported")]
    Malformed,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON failure: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::Malformed => "MALFORMED_INPUT",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::InvalidConfig | Self::OutputLimit(_) | Self::Json(_)
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatApp {
    Slack,
    Discord,
    Element,
}

impl ChatApp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Slack => "Slack",
            Self::Discord => "Discord",
            Self::Element => "Element",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExtractedMessage {
    pub app: ChatApp,
    pub message_id: Option<String>,
    pub channel_id: Option<String>,
    pub channel_name: Option<String>,
    pub workspace_or_guild: Option<String>,
    pub sender_id: Option<String>,
    pub sender_name: Option<String>,
    pub body: String,
    pub timestamp: Option<String>,
    pub thread_id: Option<String>,
    pub attachment_names: Vec<String>,
    pub is_draft: bool,
    pub is_deleted: bool,
    pub msgtype: Option<String>,
    pub timestamp_source: Option<String>,
    pub storage_format: &'static str,
    pub member: Option<String>,
    pub cache_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ExtractedAccount {
    pub app: ChatApp,
    pub account_id: Option<String>,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub workspace_or_homeserver: Option<String>,
    pub device_id: Option<String>,
    pub has_auth_token: bool,
    pub auth_token: Option<String>,
    pub refresh_token: Option<String>,
    pub auth_cookie: Option<String>,
    pub crypto_pickle_key: Option<String>,
    pub additional_auth_tokens: Vec<String>,
    pub timestamp: Option<String>,
    pub os_metadata: Option<Value>,
    pub build_metadata: Option<Value>,
    pub storage_format: &'static str,
    pub member: Option<String>,
    pub cache_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ExtractedChannel {
    pub app: ChatApp,
    pub channel_id: Option<String>,
    pub channel_name: Option<String>,
    pub workspace_or_guild: Option<String>,
    pub channel_type: Option<String>,
    pub topic: Option<String>,
    pub member_count: Option<u64>,
    pub timestamp: Option<String>,
    pub storage_format: &'static str,
    pub member: Option<String>,
    pub cache_url: Option<String>,
}

#[derive(Debug, Default)]
pub struct ParsedOutput {
    pub messages: Vec<ExtractedMessage>,
    pub accounts: Vec<ExtractedAccount>,
    pub channels: Vec<ExtractedChannel>,
    pub warnings: u64,
}

impl ParsedOutput {
    pub fn total_records(&self) -> usize {
        self.messages.len() + self.accounts.len() + self.channels.len()
    }

    pub fn push_message(
        &mut self,
        msg: ExtractedMessage,
        max_records: usize,
    ) -> Result<(), PluginError> {
        if self.total_records() >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }
        self.messages.push(msg);
        Ok(())
    }

    pub fn push_account(
        &mut self,
        acct: ExtractedAccount,
        max_records: usize,
    ) -> Result<(), PluginError> {
        if self.total_records() >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }
        self.accounts.push(acct);
        Ok(())
    }

    pub fn push_channel(
        &mut self,
        chan: ExtractedChannel,
        max_records: usize,
    ) -> Result<(), PluginError> {
        if self.total_records() >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }
        self.channels.push(chan);
        Ok(())
    }

    pub fn merge(&mut self, other: ParsedOutput, max_records: usize) -> Result<(), PluginError> {
        self.warnings = self.warnings.saturating_add(other.warnings);
        for m in other.messages {
            self.push_message(m, max_records)?;
        }
        for a in other.accounts {
            self.push_account(a, max_records)?;
        }
        for c in other.channels {
            self.push_channel(c, max_records)?;
        }
        Ok(())
    }
}

pub(crate) fn check(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

/// Validate a staged file is a non-symlink regular file within `max_bytes`, and read its bytes + SHA-256.
pub fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<(Vec<u8>, String), PluginError> {
    check(cancelled)?;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() > max_bytes {
        return Err(PluginError::InputLimit);
    }
    let mut file = File::open(path)?;
    let mut buf = Vec::with_capacity(meta.len().min(4 * 1024 * 1024) as usize);
    let mut hasher = Sha256::new();
    let mut chunk = [0_u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        check(cancelled)?;
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if total > max_bytes {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&chunk[..n]);
        buf.extend_from_slice(&chunk[..n]);
    }
    let sha = hex::encode(hasher.finalize());
    Ok((buf, sha))
}

/// Validate a staged file is a non-symlink regular file within `max_bytes` and compute its SHA-256.
pub fn validate_and_hash_file(
    path: &Path,
    max_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<(u64, String), PluginError> {
    check(cancelled)?;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() > max_bytes {
        return Err(PluginError::InputLimit);
    }
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut chunk = [0_u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        check(cancelled)?;
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if total > max_bytes {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&chunk[..n]);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Main entry point for parsing a staged Martyrdom file input.
pub fn parse_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;

    let source_path = resolve_source_path(input);
    let source_lower = source_path.to_ascii_lowercase().replace('\\', "/");
    let basename = resolve_basename(input);
    let basename_lower = basename.to_ascii_lowercase();

    let mut stats = ParseStats::default();

    let (parsed, sha256, operation) = if basename_lower == "current" {
        let (cur_bytes, sha) = validate_and_hash_file(&input.staged_path, config.max_file_bytes, &cancelled)?;
        let (members, _) = collect_leveldb_members(input, config, &cancelled)?;
        let scan = parse_leveldb_members(&members, config.max_file_bytes, &cancelled)?;
        stats.bytes_read = cur_bytes.saturating_add(scan.bytes_read);
        let mut out = ParsedOutput {
            warnings: scan.warnings,
            ..Default::default()
        };
        let app_hint = detect_leveldb_apps(&source_lower, &scan.entries);
        if app_hint.slack {
            let sub = slack::parse_slack_leveldb(&scan.entries, config, &cancelled)?;
            out.merge(sub, config.max_records)?;
        }
        if app_hint.discord {
            let sub = discord::parse_discord_leveldb(&scan.entries, config, &cancelled)?;
            out.merge(sub, config.max_records)?;
        }
        if app_hint.element {
            let sub = element::parse_element_leveldb(&scan.entries, config, &cancelled)?;
            out.merge(sub, config.max_records)?;
        }
        (out, sha, "offline live chat LevelDB cache forensics")
    } else if basename_lower == "root-state.json" {
        let (bytes, sha) = read_regular_file_bounded(&input.staged_path, config.max_file_bytes, &cancelled)?;
        stats.bytes_read = bytes.len() as u64;
        let out = slack::parse_root_state_json(&bytes, config, &cancelled)?;
        (out, sha, "offline Slack root-state.json workspace forensics")
    } else if basename_lower == "scope_v3.json" {
        let (bytes, sha) = read_regular_file_bounded(&input.staged_path, config.max_file_bytes, &cancelled)?;
        stats.bytes_read = bytes.len() as u64;
        let out = discord::parse_sentry_scope_json(&bytes, config, &cancelled)?;
        (out, sha, "offline Discord Sentry scope_v3.json account forensics")
    } else if basename_lower == "settings.json" {
        let (bytes, sha) = read_regular_file_bounded(&input.staged_path, config.max_file_bytes, &cancelled)?;
        stats.bytes_read = bytes.len() as u64;
        let out = discord::parse_settings_json(&bytes, config, &cancelled)?;
        (out, sha, "offline Discord settings.json profile forensics")
    } else if basename_lower == "config.json" {
        let (bytes, sha) = read_regular_file_bounded(&input.staged_path, config.max_file_bytes, &cancelled)?;
        stats.bytes_read = bytes.len() as u64;
        let out = element::parse_config_json(&bytes, config, &cancelled)?;
        (out, sha, "offline Element/Matrix config.json homeserver forensics")
    } else if basename_lower == "index"
        || basename_lower.starts_with("data_")
        || basename_lower.starts_with("f_")
    {
        let (out, bytes_read, sha) =
            chromium_cache::parse_discord_cache_input(input, &basename_lower, config, &cancelled)?;
        stats.bytes_read = bytes_read;
        (out, sha, "offline Discord Chromium HTTP cache forensics")
    } else {
        return Err(PluginError::UnsupportedInput);
    };

    stats.warnings = parsed.warnings;
    let total_emit = parsed.total_records() as u64;

    for acct in parsed.accounts {
        check(&cancelled)?;
        let artifact = build_account_artifact(acct, &source_path, &input.input_id, operation, &sha256);
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        stats.accounts += 1;
    }

    for chan in parsed.channels {
        check(&cancelled)?;
        let artifact = build_channel_artifact(chan, &source_path, &input.input_id, operation, &sha256);
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        stats.channels += 1;
    }

    for msg in parsed.messages {
        check(&cancelled)?;
        let artifact = build_message_artifact(
            msg,
            config.max_message_bytes,
            &source_path,
            &input.input_id,
            operation,
            &sha256,
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        stats.messages += 1;
    }

    sink.progress(
        stats.artifacts,
        Some(total_emit),
        "Completed live desktop chat cache extraction",
    )?;
    Ok(stats)
}

#[derive(Default)]
struct LevelDbAppHints {
    slack: bool,
    discord: bool,
    element: bool,
}

fn detect_leveldb_apps(source_lower: &str, entries: &[LevelDbEntry]) -> LevelDbAppHints {
    let mut hints = LevelDbAppHints::default();

    if source_lower.contains("/slack/") || source_lower.contains("slack.com") {
        hints.slack = true;
    }
    if source_lower.contains("/discord/") || source_lower.contains("discord.com") {
        hints.discord = true;
    }
    if source_lower.contains("/element/")
        || source_lower.contains("/riot/")
        || source_lower.contains("element.io")
        || source_lower.contains("vector_vector")
    {
        hints.element = true;
    }

    // Always also sniff content so unlabeled/sourceRootOnly LevelDBs work reliably.
    for entry in entries {
        let (origin, key) = decode_local_storage_key(&entry.key);
        let origin_lower = origin.to_ascii_lowercase();
        let key_lower = key.to_ascii_lowercase();

        if origin_lower.contains("slack.com")
            || key_lower == "localconfig_v2"
            || key_lower.contains("slack")
        {
            hints.slack = true;
        }
        if origin_lower.contains("discord.com")
            || origin_lower.contains("discordapp.com")
            || matches!(
                key_lower.as_str(),
                "selectedchannelstore"
                    | "userstore"
                    | "guildstore"
                    | "draftstore"
                    | "multiaccountstore"
                    | "user_id_cache"
                    | "email_cache"
                    | "tokens"
            )
        {
            hints.discord = true;
        }
        if origin_lower.contains("vector://")
            || origin_lower.contains("element.io")
            || key_lower.starts_with("mx_")
        {
            hints.element = true;
        }

        // Fast substring sniff on UTF-8 value slices for IndexedDB entries without origin prefixes.
        if let Ok(text) = std::str::from_utf8(&entry.value) {
            if text.contains("\"m.room.message\"")
                || text.contains("\"m.room.member\"")
                || text.contains("\"origin_server_ts\"")
                || text.contains("\"mx_user_id\"")
            {
                hints.element = true;
            }
            if text.contains("\"client_msg_id\"")
                || text.contains("\"thread_ts\"")
                || text.contains("\"is_channel\"")
                || text.contains("\"team_id\"")
            {
                hints.slack = true;
            }
            if text.contains("\"channel_id\"")
                || text.contains("\"guild_id\"")
                || text.contains("\"selectedChannelId\"")
                || text.contains("\"global_name\"")
            {
                hints.discord = true;
            }
        }
    }

    // If still ambiguous (e.g. binary V8 IndexedDB with no clear origin), run all three extractors safely.
    if !hints.slack && !hints.discord && !hints.element {
        hints.slack = true;
        hints.discord = true;
        hints.element = true;
    }

    hints
}

fn resolve_source_path(input: &InputMessage) -> String {
    for key in ["source_path", "original_path", "path"] {
        if let Some(s) = input.metadata.get(key).and_then(Value::as_str) {
            if !s.is_empty() {
                return s.to_owned();
            }
        }
    }
    input.staged_path.to_string_lossy().into_owned()
}

fn resolve_basename(input: &InputMessage) -> String {
    if let Some(s) = input.metadata.get("basename").and_then(Value::as_str) {
        if !s.is_empty() {
            return s.to_owned();
        }
    }
    input
        .staged_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned()
}

fn opt_sanitized(s: Option<String>, max_bytes: usize) -> Value {
    match s {
        Some(v) => {
            let clean = sanitize_short(&v, max_bytes);
            if clean.is_empty() {
                Value::Null
            } else {
                Value::String(clean)
            }
        }
        None => Value::Null,
    }
}

fn build_message_artifact(
    msg: ExtractedMessage,
    max_message_bytes: usize,
    source: &str,
    input_id: &str,
    operation: &str,
    sha256: &str,
) -> Artifact {
    let body = sanitize_body(&msg.body, max_message_bytes);
    let ts_clean = msg
        .timestamp
        .map(|t| sanitize_short(&t, 64))
        .filter(|t| !t.is_empty());

    let attachments: Vec<Value> = msg
        .attachment_names
        .into_iter()
        .take(64)
        .map(|n| sanitize_short(&n, 256))
        .filter(|n| !n.is_empty())
        .map(Value::String)
        .collect();

    let mut attrs = Map::new();
    attrs.insert("app".into(), Value::String(msg.app.as_str().into()));
    attrs.insert("message_id".into(), opt_sanitized(msg.message_id, 256));
    attrs.insert("channel_id".into(), opt_sanitized(msg.channel_id, 256));
    attrs.insert(
        "channel_name".into(),
        opt_sanitized(msg.channel_name, MAX_SHORT_FIELD_BYTES),
    );
    attrs.insert(
        "workspace_or_guild".into(),
        opt_sanitized(msg.workspace_or_guild, MAX_SHORT_FIELD_BYTES),
    );
    attrs.insert("sender_id".into(), opt_sanitized(msg.sender_id, 256));
    attrs.insert(
        "sender_name".into(),
        opt_sanitized(msg.sender_name, MAX_SHORT_FIELD_BYTES),
    );
    attrs.insert("body".into(), Value::String(body));
    attrs.insert(
        "timestamp".into(),
        ts_clean.clone().map_or(Value::Null, Value::String),
    );
    attrs.insert("thread_id".into(), opt_sanitized(msg.thread_id, 256));
    attrs.insert("attachment_names".into(), Value::Array(attachments));
    attrs.insert("is_draft".into(), Value::Bool(msg.is_draft));
    attrs.insert("is_deleted".into(), Value::Bool(msg.is_deleted));
    attrs.insert(
        "storage_format".into(),
        Value::String(msg.storage_format.into()),
    );
    if let Some(mt) = msg.msgtype {
        attrs.insert("msgtype".into(), Value::String(sanitize_short(&mt, 128)));
    }
    if let Some(ts_src) = msg.timestamp_source {
        attrs.insert(
            "timestamp_source".into(),
            Value::String(sanitize_short(&ts_src, 64)),
        );
    }

    Artifact {
        artifact_type: "chat.message".into(),
        category: "communications".into(),
        timestamp: ts_clean,
        sensitivity: "private".into(),
        attributes: attrs,
        provenance: Provenance {
            source: sanitize_short(source, 2048),
            input_id: input_id.to_owned(),
            operation: operation.to_owned(),
            parser: PLUGIN_ID.to_owned(),
            parser_version: PLUGIN_VERSION.to_owned(),
            sha256: sha256.to_owned(),
            member: msg.member.map(|m| sanitize_short(&m, 256)),
            cache_url: msg.cache_url.map(|u| sanitize_short(&u, 1024)),
        },
    }
}

fn build_account_artifact(
    acct: ExtractedAccount,
    source: &str,
    input_id: &str,
    operation: &str,
    sha256: &str,
) -> Artifact {
    let ts_clean = acct
        .timestamp
        .map(|t| sanitize_short(&t, 64))
        .filter(|t| !t.is_empty());

    let mut attrs = Map::new();
    attrs.insert("app".into(), Value::String(acct.app.as_str().into()));
    attrs.insert("account_id".into(), opt_sanitized(acct.account_id, 256));
    attrs.insert("username".into(), opt_sanitized(acct.username, 256));
    attrs.insert(
        "display_name".into(),
        opt_sanitized(acct.display_name, MAX_SHORT_FIELD_BYTES),
    );
    attrs.insert("email".into(), opt_sanitized(acct.email, 320));
    attrs.insert(
        "workspace_or_homeserver".into(),
        opt_sanitized(acct.workspace_or_homeserver, MAX_SHORT_FIELD_BYTES),
    );
    attrs.insert("device_id".into(), opt_sanitized(acct.device_id, 256));
    attrs.insert("has_auth_token".into(), Value::Bool(acct.has_auth_token));
    if let Some(tok) = acct.auth_token {
        let clean = sanitize_short(&tok, MAX_TOKEN_FIELD_BYTES);
        if !clean.is_empty() {
            attrs.insert("auth_token".into(), Value::String(clean));
        }
    }
    if let Some(tok) = acct.refresh_token {
        let clean = sanitize_short(&tok, MAX_TOKEN_FIELD_BYTES);
        if !clean.is_empty() {
            attrs.insert("refresh_token".into(), Value::String(clean));
        }
    }
    if let Some(cookie) = acct.auth_cookie {
        let clean = sanitize_short(&cookie, MAX_TOKEN_FIELD_BYTES);
        if !clean.is_empty() {
            attrs.insert("auth_cookie".into(), Value::String(clean));
        }
    }
    if let Some(key) = acct.crypto_pickle_key {
        let clean = sanitize_short(&key, MAX_TOKEN_FIELD_BYTES);
        if !clean.is_empty() {
            attrs.insert("crypto_pickle_key".into(), Value::String(clean));
        }
    }
    if !acct.additional_auth_tokens.is_empty() {
        let extras: Vec<Value> = acct
            .additional_auth_tokens
            .into_iter()
            .take(16)
            .map(|t| sanitize_short(&t, MAX_TOKEN_FIELD_BYTES))
            .filter(|t| !t.is_empty())
            .map(Value::String)
            .collect();
        if !extras.is_empty() {
            attrs.insert("additional_auth_tokens".into(), Value::Array(extras));
        }
    }
    attrs.insert(
        "timestamp".into(),
        ts_clean.clone().map_or(Value::Null, Value::String),
    );
    attrs.insert(
        "storage_format".into(),
        Value::String(acct.storage_format.into()),
    );
    if let Some(os) = acct.os_metadata {
        attrs.insert("os_metadata".into(), sanitize_json_value(os));
    }
    if let Some(build) = acct.build_metadata {
        attrs.insert("build_metadata".into(), sanitize_json_value(build));
    }

    Artifact {
        artifact_type: "chat.account".into(),
        category: "communications".into(),
        timestamp: ts_clean,
        sensitivity: "private".into(),
        attributes: attrs,
        provenance: Provenance {
            source: sanitize_short(source, 2048),
            input_id: input_id.to_owned(),
            operation: operation.to_owned(),
            parser: PLUGIN_ID.to_owned(),
            parser_version: PLUGIN_VERSION.to_owned(),
            sha256: sha256.to_owned(),
            member: acct.member.map(|m| sanitize_short(&m, 256)),
            cache_url: acct.cache_url.map(|u| sanitize_short(&u, 1024)),
        },
    }
}

fn build_channel_artifact(
    chan: ExtractedChannel,
    source: &str,
    input_id: &str,
    operation: &str,
    sha256: &str,
) -> Artifact {
    let ts_clean = chan
        .timestamp
        .map(|t| sanitize_short(&t, 64))
        .filter(|t| !t.is_empty());

    let mut attrs = Map::new();
    attrs.insert("app".into(), Value::String(chan.app.as_str().into()));
    attrs.insert("channel_id".into(), opt_sanitized(chan.channel_id, 256));
    attrs.insert(
        "channel_name".into(),
        opt_sanitized(chan.channel_name, MAX_SHORT_FIELD_BYTES),
    );
    attrs.insert(
        "workspace_or_guild".into(),
        opt_sanitized(chan.workspace_or_guild, MAX_SHORT_FIELD_BYTES),
    );
    attrs.insert("channel_type".into(), opt_sanitized(chan.channel_type, 128));
    attrs.insert(
        "topic".into(),
        opt_sanitized(chan.topic, MAX_SHORT_FIELD_BYTES),
    );
    attrs.insert(
        "member_count".into(),
        chan.member_count.map_or(Value::Null, |n| json!(n)),
    );
    attrs.insert(
        "timestamp".into(),
        ts_clean.clone().map_or(Value::Null, Value::String),
    );
    attrs.insert(
        "storage_format".into(),
        Value::String(chan.storage_format.into()),
    );

    Artifact {
        artifact_type: "chat.channel".into(),
        category: "communications".into(),
        timestamp: ts_clean,
        sensitivity: "private".into(),
        attributes: attrs,
        provenance: Provenance {
            source: sanitize_short(source, 2048),
            input_id: input_id.to_owned(),
            operation: operation.to_owned(),
            parser: PLUGIN_ID.to_owned(),
            parser_version: PLUGIN_VERSION.to_owned(),
            sha256: sha256.to_owned(),
            member: chan.member.map(|m| sanitize_short(&m, 256)),
            cache_url: chan.cache_url.map(|u| sanitize_short(&u, 1024)),
        },
    }
}

fn sanitize_json_value(v: Value) -> Value {
    match v {
        Value::String(s) => Value::String(sanitize_short(&s, MAX_TOKEN_FIELD_BYTES)),
        Value::Array(items) => Value::Array(items.into_iter().take(32).map(sanitize_json_value).collect()),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, val) in map {
                out.insert(sanitize_short(&k, 128), sanitize_json_value(val));
            }
            Value::Object(out)
        }
        other => other,
    }
}
