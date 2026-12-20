//! Bounded offline parser for server service configurations (SSHd, IIS, Nginx, Apache)
//! and host privilege/access policies (`/etc/sudoers`, `/etc/sudoers.d/*`,
//! `/etc/hosts.allow`, `/etc/hosts.deny`).

pub mod iis;
pub mod privilege;
pub mod sshd;
pub mod web;

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    iis::parse_iis_config,
    privilege::{parse_sudoers, parse_tcp_wrappers},
    sshd::parse_sshd_config,
    web::{parse_apache_config, parse_nginx_config},
};

pub const PLUGIN_ID: &str = "org.martyrdom.server.configs";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 50_000;
pub const MAX_RECORDS_CAP: usize = 100_000;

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

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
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
    pub line_start: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_end: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub records_extracted: u64,
    pub truncated: bool,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub progress_updates: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress_updates
            .push((completed, total, message.to_owned()));
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParserConfig {
    pub max_input_bytes: u64,
    pub max_records: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl ParserConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "maxRecords"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_records = obj.get("maxRecords").map_or(Ok(DEFAULT_MAX_RECORDS), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_RECORDS_CAP as u64)
                .map(|n| n as usize)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            max_input_bytes,
            max_records,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid server config parser configuration")]
    InvalidConfig,
    #[error("invalid or untrusted source path context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("malformed or unsupported server configuration input: {0}")]
    Malformed(&'static str),
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} byte limit")]
    OutputLimit(u64),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization failure: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::Malformed(_) => "MALFORMED_INPUT",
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    SshdConfig,
    IisApplicationHost,
    NginxConfig,
    ApacheConfig,
    Sudoers,
    HostsAllow,
    HostsDeny,
}

pub fn path_basename(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or("")
}

fn validate_source_path(path: &str) -> Result<(), PluginError> {
    if path.is_empty() || path.len() > 4096 || path.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    let normalized = path.replace('\\', "/");
    if normalized
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(PluginError::InvalidContext);
    }
    Ok(())
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() || opened_meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(bytes)
}

fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(raw) = input.metadata.get("source_path") {
        let s = raw.as_str().ok_or(PluginError::InvalidContext)?;
        validate_source_path(s)?;
        return Ok(s.to_owned());
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    if fallback.is_empty() || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback)
}

fn decode_config_text(bytes: &[u8]) -> Result<String, PluginError> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        if rest.len() % 2 != 0 {
            return Err(PluginError::Malformed("truncated UTF-16LE configuration"));
        }
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        return String::from_utf16(&units)
            .map_err(|_| PluginError::Malformed("invalid UTF-16LE configuration"));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return Ok(String::from_utf8_lossy(rest).into_owned());
    }
    if bytes.contains(&0) {
        return Err(PluginError::Malformed("unexpected NUL byte in text config"));
    }
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

fn classify_input(source_path: &str) -> Result<InputKind, PluginError> {
    let normalized = source_path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let base = path_basename(&normalized);
    let base_lower = base.to_ascii_lowercase();

    if base_lower == "sshd_config"
        || (lower.contains("/sshd_config.d/") && base_lower.ends_with(".conf"))
    {
        return Ok(InputKind::SshdConfig);
    }
    if base_lower == "applicationhost.config" {
        return Ok(InputKind::IisApplicationHost);
    }
    if base_lower == "nginx.conf"
        || lower.contains("/nginx/sites-enabled/")
        || lower.contains("/nginx/conf.d/")
    {
        return Ok(InputKind::NginxConfig);
    }
    if base_lower == "httpd.conf" || base_lower == "apache2.conf" {
        return Ok(InputKind::ApacheConfig);
    }
    if (base == "sudoers" && normalized.contains("/etc/"))
        || normalized.contains("/etc/sudoers.d/")
    {
        return Ok(InputKind::Sudoers);
    }
    if base == "hosts.allow" && normalized.contains("/etc/") {
        return Ok(InputKind::HostsAllow);
    }
    if base == "hosts.deny" && normalized.contains("/etc/") {
        return Ok(InputKind::HostsDeny);
    }

    Err(PluginError::Malformed(
        "unrecognized server configuration or privilege policy path",
    ))
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        map.insert(key.to_owned(), json!(v));
    }
}

/// Parse a staged server configuration or host privilege policy file and emit artifacts.
pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let source_path = resolve_source_path(input)?;
    let kind = classify_input(&source_path)?;
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = bytes.len() as u64;
    check_cancelled(cancelled)?;

    let sha256 = hex::encode(Sha256::digest(&bytes));
    let text = decode_config_text(&bytes)?;
    check_cancelled(cancelled)?;

    match kind {
        InputKind::SshdConfig => {
            let parsed = parse_sshd_config(&text, config.max_records, cancelled)?;
            let mut emitted = 0u64;
            for rec in parsed.records {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("service".into(), json!("sshd"));
                attributes.insert("directive".into(), json!(rec.directive));
                attributes.insert("value".into(), json!(rec.value));
                insert_opt_str(
                    &mut attributes,
                    "match_context",
                    rec.match_context.as_deref(),
                );
                attributes.insert(
                    "security_notable".into(),
                    json!(!rec.security_flags.is_empty()),
                );
                if !rec.security_flags.is_empty() {
                    attributes.insert("security_flags".into(), json!(rec.security_flags));
                }

                sink.artifact(Artifact {
                    artifact_type: "server.service_config".into(),
                    category: "configuration".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline OpenSSH sshd_config parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: Some(rec.line_number),
                        line_end: Some(rec.line_number),
                    },
                    sensitivity: "internal".into(),
                })?;
                emitted += 1;
            }
            sink.progress(bytes_read, Some(bytes_read), "SSHd config parsing complete")?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                records_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
        InputKind::IisApplicationHost => {
            let parsed = parse_iis_config(&text, config.max_records, cancelled)?;
            let mut emitted = 0u64;

            for site in parsed.sites {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("service".into(), json!("iis"));
                attributes.insert("config_kind".into(), json!("site"));
                attributes.insert("site_name".into(), json!(site.name));
                insert_opt_str(&mut attributes, "site_id", site.id.as_deref());
                insert_opt_str(
                    &mut attributes,
                    "server_auto_start",
                    site.server_auto_start.as_deref(),
                );
                let bindings_json: Vec<Value> = site
                    .bindings
                    .iter()
                    .map(|b| {
                        let mut m = Map::new();
                        m.insert("protocol".into(), json!(b.protocol));
                        m.insert("binding_information".into(), json!(b.binding_information));
                        insert_opt_str(&mut m, "ssl_flags", b.ssl_flags.as_deref());
                        Value::Object(m)
                    })
                    .collect();
                attributes.insert("bindings".into(), Value::Array(bindings_json));

                let vdirs_json: Vec<Value> = site
                    .virtual_directories
                    .iter()
                    .map(|v| {
                        let mut m = Map::new();
                        m.insert("application_path".into(), json!(v.app_path));
                        insert_opt_str(&mut m, "application_pool", v.app_pool.as_deref());
                        m.insert("path".into(), json!(v.path));
                        m.insert("physical_path".into(), json!(v.physical_path));
                        Value::Object(m)
                    })
                    .collect();
                attributes.insert("virtual_directories".into(), Value::Array(vdirs_json));

                sink.artifact(Artifact {
                    artifact_type: "server.service_config".into(),
                    category: "configuration".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline IIS applicationHost.config parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: Some(site.line_start),
                        line_end: Some(site.line_end),
                    },
                    sensitivity: "internal".into(),
                })?;
                emitted += 1;
            }

            for pool in parsed.app_pools {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("service".into(), json!("iis"));
                attributes.insert("config_kind".into(), json!("application_pool"));
                attributes.insert("application_pool".into(), json!(pool.name));
                insert_opt_str(
                    &mut attributes,
                    "managed_runtime_version",
                    pool.managed_runtime_version.as_deref(),
                );
                insert_opt_str(
                    &mut attributes,
                    "managed_pipeline_mode",
                    pool.managed_pipeline_mode.as_deref(),
                );
                insert_opt_str(&mut attributes, "auto_start", pool.auto_start.as_deref());
                insert_opt_str(
                    &mut attributes,
                    "identity_type",
                    pool.identity_type.as_deref(),
                );
                insert_opt_str(&mut attributes, "user_name", pool.user_name.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "server.service_config".into(),
                    category: "configuration".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline IIS applicationHost.config parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: Some(pool.line_start),
                        line_end: Some(pool.line_end),
                    },
                    sensitivity: "internal".into(),
                })?;
                emitted += 1;
            }

            sink.progress(
                bytes_read,
                Some(bytes_read),
                "IIS applicationHost.config parsing complete",
            )?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                records_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
        InputKind::NginxConfig | InputKind::ApacheConfig => {
            let parsed = if kind == InputKind::NginxConfig {
                parse_nginx_config(&text, config.max_records, cancelled)?
            } else {
                parse_apache_config(&text, config.max_records, cancelled)?
            };
            let op = if kind == InputKind::NginxConfig {
                "offline Nginx configuration parsing"
            } else {
                "offline Apache configuration parsing"
            };
            let mut emitted = 0u64;
            for rec in parsed.records {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("service".into(), json!(rec.service));
                attributes.insert("directive".into(), json!(rec.directive));
                attributes.insert("value".into(), json!(rec.value));
                insert_opt_str(
                    &mut attributes,
                    "block_context",
                    rec.block_context.as_deref(),
                );

                sink.artifact(Artifact {
                    artifact_type: "server.service_config".into(),
                    category: "configuration".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: op.into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: Some(rec.line_number),
                        line_end: Some(rec.line_number),
                    },
                    sensitivity: "internal".into(),
                })?;
                emitted += 1;
            }
            sink.progress(bytes_read, Some(bytes_read), "Web server config parsing complete")?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                records_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
        InputKind::Sudoers | InputKind::HostsAllow | InputKind::HostsDeny => {
            let (parsed, op) = match kind {
                InputKind::Sudoers => (
                    parse_sudoers(&text, config.max_records, cancelled)?,
                    "offline sudoers policy parsing",
                ),
                InputKind::HostsAllow => (
                    parse_tcp_wrappers(&text, true, config.max_records, cancelled)?,
                    "offline TCP wrappers hosts.allow parsing",
                ),
                InputKind::HostsDeny => (
                    parse_tcp_wrappers(&text, false, config.max_records, cancelled)?,
                    "offline TCP wrappers hosts.deny parsing",
                ),
                _ => unreachable!(),
            };
            let mut emitted = 0u64;
            for rec in parsed.records {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("policy_source".into(), json!(rec.policy_source));
                attributes.insert("rule_kind".into(), json!(rec.rule_kind));
                insert_opt_str(&mut attributes, "subject", rec.subject.as_deref());
                attributes.insert("raw_rule".into(), json!(rec.raw_rule));
                attributes.insert("security_notable".into(), json!(!rec.flags.is_empty()));
                if !rec.flags.is_empty() {
                    attributes.insert("flags".into(), json!(rec.flags));
                }

                sink.artifact(Artifact {
                    artifact_type: "os.privilege_policy".into(),
                    category: "policy".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: op.into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: Some(rec.line_start),
                        line_end: Some(rec.line_end),
                    },
                    sensitivity: "internal".into(),
                })?;
                emitted += 1;
            }
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "Host privilege policy parsing complete",
            )?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                records_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
    }
}
