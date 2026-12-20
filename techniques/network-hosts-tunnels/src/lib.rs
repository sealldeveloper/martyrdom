//! Opt-in, bounded offline forensic parser for hosts/resolv.conf, Windows Firewall logs,
//! and reverse tunnel/proxy configurations (ngrok, cloudflared, frpc, proxychains, torrc, ZeroTier).

pub mod firewall;
pub mod hosts;
pub mod tunnels;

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
    firewall::parse_pfirewall_log,
    hosts::{parse_hosts_file, parse_resolv_conf},
    tunnels::{
        TunnelConfigReport, parse_cloudflared_json, parse_cloudflared_yaml, parse_frpc_ini,
        parse_frpc_toml, parse_ngrok_yaml, parse_proxychains_conf, parse_torrc,
        parse_zerotier_conf,
    },
};

pub const PLUGIN_ID: &str = "org.martyrdom.network.hosts-tunnels";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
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
    #[error("invalid network hosts/tunnels parser configuration")]
    InvalidConfig,
    #[error("invalid or untrusted source path context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("malformed or unsupported network configuration or log: {0}")]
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
    Hosts,
    Lmhosts,
    ResolvConf,
    FirewallLog,
    NgrokYaml,
    CloudflaredYaml,
    CloudflaredJson,
    FrpcIni,
    FrpcToml,
    Proxychains,
    Torrc,
    ZeroTierConf,
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn path_basename(path: &str) -> &str {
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

fn decode_text(bytes: &[u8]) -> Result<String, PluginError> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        if rest.len() % 2 != 0 {
            return Err(PluginError::Malformed("truncated UTF-16LE sequence"));
        }
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .filter(|u| *u != 0)
            .collect();
        return Ok(String::from_utf16_lossy(&units));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return Ok(String::from_utf8_lossy(rest).into_owned());
    }
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

fn classify_input(source_path: &str) -> Result<InputKind, PluginError> {
    let normalized = source_path.replace('\\', "/").to_ascii_lowercase();
    let basename = path_basename(source_path).to_ascii_lowercase();

    if basename == "hosts" {
        return Ok(InputKind::Hosts);
    }
    if basename == "lmhosts" {
        return Ok(InputKind::Lmhosts);
    }
    if basename == "resolv.conf" {
        return Ok(InputKind::ResolvConf);
    }
    if basename == "pfirewall.log"
        || (normalized.contains("/logfiles/firewall/") && basename.ends_with(".log"))
    {
        return Ok(InputKind::FirewallLog);
    }
    if basename == "ngrok.yml" || basename == "ngrok.yaml" {
        return Ok(InputKind::NgrokYaml);
    }
    if normalized.contains("cloudflared/") {
        if basename.ends_with(".json") {
            return Ok(InputKind::CloudflaredJson);
        }
        if basename.ends_with(".yml") || basename.ends_with(".yaml") {
            return Ok(InputKind::CloudflaredYaml);
        }
    }
    if basename == "frpc.ini" {
        return Ok(InputKind::FrpcIni);
    }
    if basename == "frpc.toml" {
        return Ok(InputKind::FrpcToml);
    }
    if basename == "proxychains.conf" || basename == "proxychains4.conf" {
        return Ok(InputKind::Proxychains);
    }
    if basename == "torrc" {
        return Ok(InputKind::Torrc);
    }
    if normalized.contains("zerotier-one/") && basename.ends_with(".conf") {
        return Ok(InputKind::ZeroTierConf);
    }

    Err(PluginError::Malformed(
        "file is not a recognized hosts, firewall log, or tunnel/proxy configuration",
    ))
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        map.insert(key.to_owned(), json!(v));
    }
}

fn emit_tunnel_report(
    report: TunnelConfigReport,
    source_path: String,
    input_id: &str,
    sha256: String,
    bytes_read: u64,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut attributes = Map::new();
    attributes.insert("tool".into(), json!(report.tool));
    attributes.insert("config_format".into(), json!(report.format));
    insert_opt_str(&mut attributes, "tunnel_id", report.tunnel_id.as_deref());
    insert_opt_str(
        &mut attributes,
        "server_endpoint",
        report.server_endpoint.as_deref(),
    );
    insert_opt_str(&mut attributes, "region", report.region.as_deref());
    insert_opt_str(
        &mut attributes,
        "credentials_file",
        report.credentials_file.as_deref(),
    );
    insert_opt_str(&mut attributes, "chain_mode", report.chain_mode.as_deref());
    if let Some(dns) = report.proxy_dns {
        attributes.insert("proxy_dns".into(), json!(dns));
    }
    if !report.routes.is_empty() {
        attributes.insert("routes".into(), serde_json::to_value(&report.routes)?);
    }
    if !report.proxy_hops.is_empty() {
        attributes.insert(
            "proxy_hops".into(),
            serde_json::to_value(&report.proxy_hops)?,
        );
    }
    if !report.tor_hidden_services.is_empty() {
        attributes.insert(
            "tor_hidden_services".into(),
            serde_json::to_value(&report.tor_hidden_services)?,
        );
    }
    if !report.tor_socks_ports.is_empty() {
        attributes.insert("tor_socks_ports".into(), json!(report.tor_socks_ports));
    }
    if !report.tor_control_ports.is_empty() {
        attributes.insert("tor_control_ports".into(), json!(report.tor_control_ports));
    }
    if !report.tor_bridges.is_empty() {
        attributes.insert("tor_bridges".into(), json!(report.tor_bridges));
    }
    insert_opt_str(
        &mut attributes,
        "zerotier_network_id",
        report.zerotier_network_id.as_deref(),
    );
    if !report.settings.is_empty() {
        attributes.insert("settings".into(), serde_json::to_value(&report.settings)?);
    }
    attributes.insert("has_auth_token".into(), json!(report.has_auth_token));
    if !report.redacted_secret_fields.is_empty() {
        attributes.insert(
            "redacted_secret_fields".into(),
            json!(report.redacted_secret_fields),
        );
    }

    let op = format!("offline {} tunnel/proxy configuration parsing", report.tool);
    let progress_msg = format!("{} tunnel/proxy configuration parsing complete", report.tool);
    let warnings = report.warnings;

    sink.artifact(Artifact {
        artifact_type: "network.tunnel_config".into(),
        category: "network".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source: source_path,
            input_id: input_id.to_owned(),
            operation: op,
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256,
            line_start: None,
            line_end: None,
        },
        sensitivity: "private".into(),
    })?;
    sink.progress(bytes_read, Some(bytes_read), &progress_msg)?;

    Ok(ParseStats {
        artifacts: 1,
        warnings,
        bytes_read,
        records_extracted: 1,
        truncated: false,
        cancelled: false,
    })
}

pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let source_path = resolve_source_path(input)?;
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = bytes.len() as u64;
    check_cancelled(cancelled)?;

    let sha256 = hex::encode(Sha256::digest(&bytes));
    let decoded = decode_text(&bytes)?;
    let kind = classify_input(&source_path)?;

    match kind {
        InputKind::Hosts | InputKind::Lmhosts => {
            let is_lmhosts = matches!(kind, InputKind::Lmhosts);
            let parsed = parse_hosts_file(&decoded, is_lmhosts, config.max_records, cancelled)?;
            let mut emitted = 0u64;
            for entry in parsed.mappings {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("source_format".into(), json!(entry.source_format));
                attributes.insert("ip".into(), json!(entry.ip));
                attributes.insert("hostnames".into(), json!(entry.hostnames));
                attributes.insert(
                    "is_loopback_sinkhole".into(),
                    json!(entry.is_loopback_sinkhole),
                );
                if !entry.lmhosts_tags.is_empty() {
                    attributes.insert("lmhosts_tags".into(), json!(entry.lmhosts_tags));
                }
                attributes.insert("line_number".into(), json!(entry.line_number));

                sink.artifact(Artifact {
                    artifact_type: "network.hosts_entry".into(),
                    category: "network".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline hosts/lmhosts parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: Some(entry.line_number),
                        line_end: Some(entry.line_number),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }
            sink.progress(bytes_read, Some(bytes_read), "hosts file parsing complete")?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                records_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
        InputKind::ResolvConf => {
            let parsed = parse_resolv_conf(&decoded, config.max_records, cancelled)?;
            let mut emitted = 0u64;
            for dir in parsed.directives {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("source_format".into(), json!("resolv.conf"));
                attributes.insert("directive".into(), json!(dir.directive));
                if dir.directive == "nameserver" {
                    if let Some(ip) = dir.values.first() {
                        attributes.insert("ip".into(), json!(ip));
                    }
                } else {
                    attributes.insert("values".into(), json!(dir.values));
                }
                attributes.insert("line_number".into(), json!(dir.line_number));

                sink.artifact(Artifact {
                    artifact_type: "network.hosts_entry".into(),
                    category: "network".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline resolv.conf parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: Some(dir.line_number),
                        line_end: Some(dir.line_number),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }
            sink.progress(bytes_read, Some(bytes_read), "resolv.conf parsing complete")?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                records_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
        InputKind::FirewallLog => {
            let parsed = parse_pfirewall_log(&decoded, config.max_records, cancelled)?;
            let mut emitted = 0u64;
            for ev in parsed.events {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("log_format".into(), json!("windows_pfirewall_w3c"));
                insert_opt_str(&mut attributes, "action", ev.action.as_deref());
                insert_opt_str(&mut attributes, "protocol", ev.protocol.as_deref());
                insert_opt_str(&mut attributes, "src_ip", ev.src_ip.as_deref());
                insert_opt_str(&mut attributes, "dst_ip", ev.dst_ip.as_deref());
                if let Some(p) = ev.src_port {
                    attributes.insert("src_port".into(), json!(p));
                }
                if let Some(p) = ev.dst_port {
                    attributes.insert("dst_port".into(), json!(p));
                }
                if let Some(sz) = ev.size {
                    attributes.insert("size".into(), json!(sz));
                }
                insert_opt_str(&mut attributes, "tcpflags", ev.tcpflags.as_deref());
                insert_opt_str(&mut attributes, "info", ev.info.as_deref());
                insert_opt_str(&mut attributes, "path", ev.path.as_deref());
                if let Some(pid) = ev.pid {
                    attributes.insert("pid".into(), json!(pid));
                }
                attributes.insert("line_number".into(), json!(ev.line_number));

                sink.artifact(Artifact {
                    artifact_type: "network.firewall_event".into(),
                    category: "network".into(),
                    timestamp: ev.timestamp,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline Windows Firewall log parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: Some(ev.line_number),
                        line_end: Some(ev.line_number),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "Windows Firewall log parsing complete",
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
        InputKind::NgrokYaml => emit_tunnel_report(
            parse_ngrok_yaml(&decoded)?,
            source_path,
            &input.input_id,
            sha256,
            bytes_read,
            sink,
        ),
        InputKind::CloudflaredYaml => emit_tunnel_report(
            parse_cloudflared_yaml(&decoded)?,
            source_path,
            &input.input_id,
            sha256,
            bytes_read,
            sink,
        ),
        InputKind::CloudflaredJson => emit_tunnel_report(
            parse_cloudflared_json(&decoded)?,
            source_path,
            &input.input_id,
            sha256,
            bytes_read,
            sink,
        ),
        InputKind::FrpcIni => emit_tunnel_report(
            parse_frpc_ini(&decoded)?,
            source_path,
            &input.input_id,
            sha256,
            bytes_read,
            sink,
        ),
        InputKind::FrpcToml => emit_tunnel_report(
            parse_frpc_toml(&decoded)?,
            source_path,
            &input.input_id,
            sha256,
            bytes_read,
            sink,
        ),
        InputKind::Proxychains => emit_tunnel_report(
            parse_proxychains_conf(&decoded)?,
            source_path,
            &input.input_id,
            sha256,
            bytes_read,
            sink,
        ),
        InputKind::Torrc => emit_tunnel_report(
            parse_torrc(&decoded)?,
            source_path,
            &input.input_id,
            sha256,
            bytes_read,
            sink,
        ),
        InputKind::ZeroTierConf => emit_tunnel_report(
            parse_zerotier_conf(&source_path, &decoded)?,
            source_path,
            &input.input_id,
            sha256,
            bytes_read,
            sink,
        ),
    }
}
