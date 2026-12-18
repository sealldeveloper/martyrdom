//! Opt-in offline forensic parser for desktop gaming platforms (Steam, Epic Games,
//! Minecraft, and Roblox) for Martyrdom.
//!
//! Security invariant: raw authentication and session secrets (`ConnectCache`,
//! Epic `[RememberMe]` `Data=`, Minecraft `accessToken`/`refreshToken`/`mojangClientToken`,
//! Roblox `.ROBLOSECURITY`, HTTP `Bearer` tokens) are held only in `Zeroizing` buffers
//! or discarded during parsing and are NEVER emitted in artifacts, errors, or stderr.

pub mod epic;
pub mod minecraft;
pub mod roblox;
pub mod steam;
pub mod time;
pub mod vdf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufRead, Read},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.app.gaming";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const DEFAULT_MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
pub const HARD_MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 50_000;
pub const HARD_MAX_RECORDS: usize = 200_000;
pub const DEFAULT_MAX_LINE_BYTES: usize = 64 * 1024;
pub const HARD_MAX_LINE_BYTES: usize = 256 * 1024;

pub(crate) const MAX_TEXT_CHARS: usize = 1024;
pub(crate) const PROGRESS_INTERVAL: u64 = 2_048;

#[derive(Clone, Deserialize)]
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

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParserConfig {
    pub max_input_bytes: u64,
    pub max_records: usize,
    pub max_line_bytes: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
        }
    }
}

impl ParserConfig {
    /// Parse `start.config` with a strict key allowlist and bounded numeric ranges.
    /// Never reflects untrusted keys or values in error messages.
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let obj = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "maxRecords", "maxLineBytes"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = bounded_u64(
            obj.get("maxInputBytes"),
            DEFAULT_MAX_INPUT_BYTES,
            HARD_MAX_INPUT_BYTES,
        )?;
        let max_records = bounded_usize(
            obj.get("maxRecords"),
            DEFAULT_MAX_RECORDS,
            HARD_MAX_RECORDS,
        )?;
        let max_line_bytes = bounded_usize(
            obj.get("maxLineBytes"),
            DEFAULT_MAX_LINE_BYTES,
            HARD_MAX_LINE_BYTES,
        )?;

        Ok(Self {
            max_input_bytes,
            max_records,
            max_line_bytes,
        })
    }
}

fn bounded_u64(v: Option<&Value>, default: u64, max: u64) -> Result<u64, PluginError> {
    v.map_or(Ok(default), |val| {
        val.as_u64()
            .filter(|n| *n > 0 && *n <= max)
            .ok_or(PluginError::InvalidConfig)
    })
}

fn bounded_usize(v: Option<&Value>, default: usize, max: usize) -> Result<usize, PluginError> {
    v.map_or(Ok(default), |val| {
        val.as_u64()
            .filter(|n| *n > 0 && *n <= max as u64)
            .map(|n| n as usize)
            .ok_or(PluginError::InvalidConfig)
    })
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid gaming parser configuration")]
    InvalidConfig,
    #[error("invalid source context metadata")]
    InvalidContext,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds bounded size limit or is empty")]
    InputLimit,
    #[error("record count exceeds bounded limit ({0})")]
    RecordLimit(usize),
    #[error("gaming artifact file is malformed")]
    Malformed,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure")]
    Io(#[from] std::io::Error),
    #[error("JSON failure")]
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
enum InputKind {
    SteamLoginUsers,
    SteamConfig,
    SteamLocalConfig,
    SteamScreenshots,
    SteamConnectionLog,
    EpicLauncherInstalled,
    EpicGameUserSettings,
    EpicLauncherLog,
    MinecraftLauncherAccounts,
    MinecraftLauncherProfiles,
    MinecraftLatestLog,
    RobloxAppStorage,
    RobloxGlobalBasicSettings,
    RobloxLog,
}

/// Parse a staged gaming artifact file and emit `gaming.account` and/or `gaming.activity` artifacts.
pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let source = resolve_source_path(input)?;
    let meta = std::fs::symlink_metadata(&input.staged_path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() == 0 || meta.len() > config.max_input_bytes {
        return Err(PluginError::InputLimit);
    }

    let basename = extract_basename(&source, &input.staged_path);
    let kind = classify_input(&source, &basename)?;

    match kind {
        InputKind::SteamLoginUsers => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let sha256 = sha256_hex(&bytes);
            steam::parse_loginusers_vdf(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                config.max_records,
                &cancelled,
                sink,
            )
        }
        InputKind::SteamConfig => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let sha256 = sha256_hex(&bytes);
            steam::parse_config_vdf(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                config.max_records,
                &cancelled,
                sink,
            )
        }
        InputKind::SteamLocalConfig => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let sha256 = sha256_hex(&bytes);
            steam::parse_localconfig_vdf(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                config.max_records,
                &cancelled,
                sink,
            )
        }
        InputKind::SteamScreenshots => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let sha256 = sha256_hex(&bytes);
            steam::parse_screenshots_vdf(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                config.max_records,
                &cancelled,
                sink,
            )
        }
        InputKind::SteamConnectionLog => {
            let sha256 =
                hash_file_streaming(&input.staged_path, config.max_input_bytes, &cancelled)?;
            steam::parse_connection_log(
                &input.staged_path,
                config,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::EpicLauncherInstalled => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let sha256 = sha256_hex(&bytes);
            epic::parse_launcher_installed(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                config.max_records,
                &cancelled,
                sink,
            )
        }
        InputKind::EpicGameUserSettings => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let sha256 = sha256_hex(&bytes);
            epic::parse_game_user_settings(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::EpicLauncherLog => {
            let sha256 =
                hash_file_streaming(&input.staged_path, config.max_input_bytes, &cancelled)?;
            epic::parse_launcher_log(
                &input.staged_path,
                config,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::MinecraftLauncherAccounts => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let sha256 = sha256_hex(&bytes);
            minecraft::parse_launcher_accounts(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                config.max_records,
                &cancelled,
                sink,
            )
        }
        InputKind::MinecraftLauncherProfiles => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let sha256 = sha256_hex(&bytes);
            minecraft::parse_launcher_profiles(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                config.max_records,
                &cancelled,
                sink,
            )
        }
        InputKind::MinecraftLatestLog => {
            let sha256 =
                hash_file_streaming(&input.staged_path, config.max_input_bytes, &cancelled)?;
            minecraft::parse_latest_log(
                &input.staged_path,
                config,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::RobloxAppStorage => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let sha256 = sha256_hex(&bytes);
            roblox::parse_app_storage(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                config.max_records,
                &cancelled,
                sink,
            )
        }
        InputKind::RobloxGlobalBasicSettings => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let sha256 = sha256_hex(&bytes);
            roblox::parse_global_basic_settings(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::RobloxLog => {
            let sha256 =
                hash_file_streaming(&input.staged_path, config.max_input_bytes, &cancelled)?;
            roblox::parse_roblox_log(
                &input.staged_path,
                config,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
    }
}

fn classify_input(source: &str, basename: &str) -> Result<InputKind, PluginError> {
    let base = basename.to_ascii_lowercase();
    let src = source.to_ascii_lowercase();

    match base.as_str() {
        "loginusers.vdf" => return Ok(InputKind::SteamLoginUsers),
        "config.vdf" => return Ok(InputKind::SteamConfig),
        "localconfig.vdf" => return Ok(InputKind::SteamLocalConfig),
        "screenshots.vdf" => return Ok(InputKind::SteamScreenshots),
        "launcherinstalled.dat" => return Ok(InputKind::EpicLauncherInstalled),
        "gameusersettings.ini" => return Ok(InputKind::EpicGameUserSettings),
        "epicgameslauncher.log" => return Ok(InputKind::EpicLauncherLog),
        "launcher_accounts.json" => return Ok(InputKind::MinecraftLauncherAccounts),
        "launcher_profiles.json" => return Ok(InputKind::MinecraftLauncherProfiles),
        "latest.log" => return Ok(InputKind::MinecraftLatestLog),
        "appstorage.json" => return Ok(InputKind::RobloxAppStorage),
        "globalbasicsettings_13.xml" => return Ok(InputKind::RobloxGlobalBasicSettings),
        _ => {}
    }

    if base.starts_with("connection_log") && base.ends_with(".txt") {
        return Ok(InputKind::SteamConnectionLog);
    }
    if base.ends_with(".log") && (src.contains("roblox") || base.contains("roblox")) {
        return Ok(InputKind::RobloxLog);
    }
    if base.ends_with(".log")
        && (src.contains("epicgameslauncher") || base.starts_with("epicgameslauncher"))
    {
        return Ok(InputKind::EpicLauncherLog);
    }

    Err(PluginError::UnsupportedInput)
}

#[derive(Default)]
pub(crate) struct AccountFields {
    pub platform: &'static str,
    pub account_id: Option<String>,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub last_login_at: Option<String>,
    pub timestamp: Option<String>,
    pub auto_login: Option<bool>,
    pub most_recent: Option<bool>,
    pub has_saved_session: Option<bool>,
    pub profile_type: Option<String>,
    pub country_code: Option<String>,
    pub extra: Map<String, Value>,
}

pub(crate) fn build_account_artifact(fields: AccountFields, provenance: Provenance) -> Artifact {
    let ts = fields.timestamp.or_else(|| fields.last_login_at.clone());
    let mut attrs = Map::new();
    attrs.insert("platform".into(), json!(fields.platform));
    attrs.insert(
        "account_id".into(),
        opt_sanitized(fields.account_id.as_deref()),
    );
    attrs.insert("username".into(), opt_sanitized(fields.username.as_deref()));
    attrs.insert(
        "display_name".into(),
        opt_sanitized(fields.display_name.as_deref()),
    );
    attrs.insert("email".into(), opt_sanitized(fields.email.as_deref()));
    attrs.insert(
        "last_login_at".into(),
        opt_str(fields.last_login_at.as_deref()),
    );
    attrs.insert("timestamp".into(), opt_str(ts.as_deref()));
    attrs.insert("auto_login".into(), opt_bool(fields.auto_login));
    attrs.insert("most_recent".into(), opt_bool(fields.most_recent));
    attrs.insert(
        "has_saved_session".into(),
        opt_bool(fields.has_saved_session),
    );
    attrs.insert(
        "profile_type".into(),
        opt_sanitized(fields.profile_type.as_deref()),
    );
    attrs.insert(
        "country_code".into(),
        opt_sanitized(fields.country_code.as_deref()),
    );
    for (k, v) in fields.extra {
        attrs.entry(k).or_insert(v);
    }

    Artifact {
        artifact_type: "gaming.account".into(),
        category: "applications".into(),
        timestamp: ts,
        attributes: attrs,
        provenance,
        sensitivity: "private".into(),
    }
}

#[derive(Default)]
pub(crate) struct ActivityFields {
    pub platform: &'static str,
    pub activity_type: &'static str,
    pub account_id: Option<String>,
    pub username: Option<String>,
    pub app_id: Option<String>,
    pub app_name: Option<String>,
    pub install_path: Option<String>,
    pub server_host: Option<String>,
    pub server_port: Option<u16>,
    pub playtime_minutes: Option<u64>,
    pub caption: Option<String>,
    pub timestamp: Option<String>,
    pub extra: Map<String, Value>,
}

pub(crate) fn build_activity_artifact(fields: ActivityFields, provenance: Provenance) -> Artifact {
    let mut attrs = Map::new();
    attrs.insert("platform".into(), json!(fields.platform));
    attrs.insert("activity_type".into(), json!(fields.activity_type));
    attrs.insert(
        "account_id".into(),
        opt_sanitized(fields.account_id.as_deref()),
    );
    attrs.insert("username".into(), opt_sanitized(fields.username.as_deref()));
    attrs.insert("app_id".into(), opt_sanitized(fields.app_id.as_deref()));
    attrs.insert("app_name".into(), opt_sanitized(fields.app_name.as_deref()));
    attrs.insert(
        "install_path".into(),
        opt_sanitized(fields.install_path.as_deref()),
    );
    attrs.insert(
        "server_host".into(),
        opt_sanitized(fields.server_host.as_deref()),
    );
    attrs.insert(
        "server_port".into(),
        match fields.server_port {
            Some(p) => json!(p),
            None => Value::Null,
        },
    );
    attrs.insert(
        "playtime_minutes".into(),
        match fields.playtime_minutes {
            Some(m) => json!(m),
            None => Value::Null,
        },
    );
    attrs.insert("caption".into(), opt_sanitized(fields.caption.as_deref()));
    attrs.insert("timestamp".into(), opt_str(fields.timestamp.as_deref()));
    for (k, v) in fields.extra {
        attrs.entry(k).or_insert(v);
    }

    Artifact {
        artifact_type: "gaming.activity".into(),
        category: "applications".into(),
        timestamp: fields.timestamp,
        attributes: attrs,
        provenance,
        sensitivity: "private".into(),
    }
}

pub(crate) fn build_provenance(
    source: &str,
    input_id: &str,
    operation: &str,
    sha256: &str,
    location: Option<String>,
) -> Provenance {
    Provenance {
        source: source.to_owned(),
        input_id: input_id.to_owned(),
        operation: operation.to_owned(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        sha256: sha256.to_owned(),
        location,
    }
}

pub(crate) fn check_cancelled(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub(crate) fn opt_str(v: Option<&str>) -> Value {
    match v {
        Some(s) if !s.is_empty() => Value::String(s.to_owned()),
        _ => Value::Null,
    }
}

fn opt_sanitized(v: Option<&str>) -> Value {
    match v {
        Some(s) => {
            let cleaned = sanitize_text(s, MAX_TEXT_CHARS);
            if cleaned.is_empty() {
                Value::Null
            } else {
                Value::String(cleaned)
            }
        }
        None => Value::Null,
    }
}

fn opt_bool(v: Option<bool>) -> Value {
    match v {
        Some(b) => Value::Bool(b),
        None => Value::Null,
    }
}

/// Sanitize text by removing control characters, redacting any embedded auth/session tokens,
/// and bounding character length.
pub fn sanitize_text(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let redacted = redact_secrets(&cleaned);
    let trimmed = redacted.trim();
    if trimmed.chars().count() > max_chars {
        let mut out: String = trimmed.chars().take(max_chars).collect();
        out.push_str("...");
        out
    } else {
        trimmed.to_owned()
    }
}

/// Redact bearer tokens, Roblox security cookies, Epic/Minecraft/Steam auth tokens,
/// and common `key=value` secret assignments from arbitrary text.
pub fn redact_secrets(input: &str) -> String {
    let mut s = input.to_owned();

    // 1. Roblox security cookie warning prefix (`_|WARNING:-DO-NOT-SHARE-THIS...`).
    s = redact_prefix_token(&s, "_|WARNING:-DO-NOT-SHARE-THIS", "[REDACTED_TOKEN]");

    // 2. Epic Games `eg1~<jwt>` tokens.
    s = redact_prefix_token(&s, "eg1~", "[REDACTED_TOKEN]");

    // 3. Case-insensitive `Bearer <token>` and `Basic <token>`.
    s = redact_auth_scheme(&s, "bearer ");
    s = redact_auth_scheme(&s, "basic ");

    // 4. Case-insensitive `key=value` / `key: value` / `"key":"value"` secret fields.
    for key in [
        ".roblosecurity",
        "roblosecurity",
        "accesstoken",
        "access_token",
        "refreshtoken",
        "refresh_token",
        "id_token",
        "idtoken",
        "exchange_code",
        "authticket",
        "auth_ticket",
        "connectcache",
        "mojangclienttoken",
        "clienttoken",
        "sessiontoken",
        "session_token",
        "authorization",
    ] {
        s = redact_named_secret(&s, key);
    }

    s
}

fn redact_prefix_token(input: &str, prefix: &str, replacement: &str) -> String {
    let mut result = input.to_owned();
    let mut search_from = 0;
    while search_from < result.len() {
        let Some(rel) = result[search_from..].find(prefix) else {
            break;
        };
        let pos = search_from + rel;
        let end = result[pos..]
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ';' | ',' | '}' | ']' | ')')
            })
            .map_or(result.len(), |r| pos + r);
        result.replace_range(pos..end, replacement);
        search_from = pos + replacement.len();
    }
    result
}

fn redact_auth_scheme(input: &str, scheme_lower: &str) -> String {
    let mut result = input.to_owned();
    let mut search_from = 0;
    while search_from < result.len() {
        let lower = result.to_ascii_lowercase();
        let Some(rel) = lower[search_from..].find(scheme_lower) else {
            break;
        };
        let pos = search_from + rel;
        // Require start-of-string or non-alphanumeric boundary before scheme.
        if pos > 0 && result.as_bytes()[pos - 1].is_ascii_alphanumeric() {
            search_from = pos + scheme_lower.len();
            continue;
        }
        let val_start = pos + scheme_lower.len();
        let ws_skip = result[val_start..]
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        let tok_start = val_start + ws_skip;
        if result[tok_start..].starts_with("[REDACTED]") {
            search_from = tok_start + "[REDACTED]".len();
            continue;
        }
        let tok_end = result[tok_start..]
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ';' | ',' | '}' | ']' | ')')
            })
            .map_or(result.len(), |r| tok_start + r);
        if tok_end > tok_start {
            result.replace_range(tok_start..tok_end, "[REDACTED]");
            search_from = tok_start + "[REDACTED]".len();
        } else {
            search_from = tok_start;
        }
    }
    result
}

fn redact_named_secret(input: &str, key_lower: &str) -> String {
    let mut result = input.to_owned();
    let mut search_from = 0;
    while search_from < result.len() {
        let lower = result.to_ascii_lowercase();
        let Some(rel) = lower[search_from..].find(key_lower) else {
            break;
        };
        let pos = search_from + rel;
        if pos > 0 {
            let prev = result.as_bytes()[pos - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                search_from = pos + key_lower.len();
                continue;
            }
        }
        let mut idx = pos + key_lower.len();
        let bytes = result.as_bytes();
        // Optional closing quote after key in JSON.
        if idx < bytes.len() && (bytes[idx] == b'"' || bytes[idx] == b'\'') {
            idx += 1;
        }
        while idx < bytes.len() && (bytes[idx] == b' ' || bytes[idx] == b'\t') {
            idx += 1;
        }
        if idx >= bytes.len() || (bytes[idx] != b'=' && bytes[idx] != b':') {
            search_from = pos + key_lower.len();
            continue;
        }
        idx += 1;
        while idx < bytes.len() && (bytes[idx] == b' ' || bytes[idx] == b'\t') {
            idx += 1;
        }
        let quote = if idx < bytes.len() && (bytes[idx] == b'"' || bytes[idx] == b'\'') {
            let q = bytes[idx];
            idx += 1;
            Some(q)
        } else {
            None
        };
        if result[idx..].starts_with("[REDACTED]") {
            search_from = idx + "[REDACTED]".len();
            continue;
        }
        let val_end = if let Some(q) = quote {
            result[idx..]
                .find(q as char)
                .map_or(result.len(), |r| idx + r)
        } else {
            result[idx..]
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ';' | ',' | '&' | '}' | ']' | ')')
                })
                .map_or(result.len(), |r| idx + r)
        };
        if val_end > idx {
            result.replace_range(idx..val_end, "[REDACTED]");
            search_from = idx + "[REDACTED]".len();
        } else {
            search_from = idx;
        }
    }
    result
}

/// Extract the first IP/socket address (or `host:port`) from a log line fragment.
pub(crate) fn extract_first_ip_and_port(text: &str) -> (Option<String>, Option<u16>) {
    for raw_tok in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';' | '"' | '\'' | '{' | '}')
    }) {
        if raw_tok.is_empty() {
            continue;
        }
        let tok = raw_tok.trim_end_matches(['.', ':']);
        if let Ok(sock) = tok.parse::<SocketAddr>() {
            return (Some(sock.ip().to_string()), Some(sock.port()));
        }
        let unbracketed = tok
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(tok);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            return (Some(ip.to_string()), None);
        }
        if let Some((_, rhs)) = tok.split_once('=') {
            if let Ok(sock) = rhs.parse::<SocketAddr>() {
                return (Some(sock.ip().to_string()), Some(sock.port()));
            }
            if let Ok(ip) = rhs.parse::<IpAddr>() {
                return (Some(ip.to_string()), None);
            }
        }
    }
    (None, None)
}

/// Read one newline-delimited line bounded to `max_line_bytes`, discarding any trailing bytes
/// on an overlong line so memory remains strictly bounded.
pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_line_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<Option<usize>, PluginError> {
    out.clear();
    let mut total_consumed: usize = 0;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if total_consumed == 0 {
                return Ok(None);
            }
            return Ok(Some(total_consumed));
        }

        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=nl];
            let room = max_line_bytes.saturating_sub(out.len());
            if room > 0 {
                let take = chunk.len().min(room);
                out.extend_from_slice(&chunk[..take]);
            }
            let consumed = nl + 1;
            reader.consume(consumed);
            total_consumed = total_consumed.saturating_add(consumed);
            return Ok(Some(total_consumed));
        }

        let room = max_line_bytes.saturating_sub(out.len());
        if room > 0 {
            let take = available.len().min(room);
            out.extend_from_slice(&available[..take]);
        }
        let len = available.len();
        reader.consume(len);
        total_consumed = total_consumed.saturating_add(len);
    }
}

pub(crate) fn open_regular_file(path: &Path) -> Result<File, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    let file = File::open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    Ok(file)
}

fn read_bounded(path: &Path, max_bytes: u64) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() == 0 || meta.len() > max_bytes {
        return Err(PluginError::InputLimit);
    }
    let file = open_regular_file(path)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(meta.len().min(1024 * 1024) as usize));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.is_empty() || buf.len() as u64 > max_bytes {
        return Err(PluginError::InputLimit);
    }
    Ok(buf)
}

fn hash_file_streaming(
    path: &Path,
    max_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<String, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() == 0 || meta.len() > max_bytes {
        return Err(PluginError::InputLimit);
    }
    let mut file = open_regular_file(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        check_cancelled(cancelled)?;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
    }
    if total == 0 {
        return Err(PluginError::InputLimit);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(val) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
    {
        let s = val.as_str().ok_or(PluginError::InvalidContext)?;
        if s.is_empty() || s.len() > 4096 || s.chars().any(char::is_control) {
            return Err(PluginError::InvalidContext);
        }
        return Ok(s.replace('\\', "/"));
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    if fallback.is_empty() || fallback.len() > 4096 || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback.replace('\\', "/"))
}

fn extract_basename(source: &str, staged_path: &Path) -> String {
    if let Some(name) = source.rsplit(['/', '\\']).find(|part| !part.is_empty()) {
        return name.to_owned();
    }
    staged_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_config_allowlist_and_bounds() {
        assert!(ParserConfig::from_json(&Value::Null).is_ok());
        assert!(ParserConfig::from_json(&json!({})).is_ok());
        let cfg = ParserConfig::from_json(&json!({
            "maxInputBytes": 1024 * 1024,
            "maxRecords": 500,
            "maxLineBytes": 8192
        }))
        .unwrap();
        assert_eq!(cfg.max_input_bytes, 1024 * 1024);
        assert_eq!(cfg.max_records, 500);
        assert_eq!(cfg.max_line_bytes, 8192);

        let err = ParserConfig::from_json(&json!({"unknownSecret": "do-not-echo"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("unknownSecret"));
        assert!(!err.to_string().contains("do-not-echo"));

        assert!(ParserConfig::from_json(&json!({"maxInputBytes": 0})).is_err());
        assert!(
            ParserConfig::from_json(&json!({"maxRecords": HARD_MAX_RECORDS + 1})).is_err()
        );
        assert!(
            ParserConfig::from_json(&json!({"maxLineBytes": HARD_MAX_LINE_BYTES + 1})).is_err()
        );
    }

    #[test]
    fn redacts_tokens_and_cookies() {
        let raw = "Authorization: Bearer eyJhbGci.SECRET_PAYLOAD.SIG cookie=.ROBLOSECURITY=_|WARNING:-DO-NOT-SHARE-THIS.--abc123; access_token=tok999";
        let out = redact_secrets(raw);
        assert!(!out.contains("SECRET_PAYLOAD"));
        assert!(!out.contains("abc123"));
        assert!(!out.contains("tok999"));
        assert!(out.contains("[REDACTED]"));
    }
}
