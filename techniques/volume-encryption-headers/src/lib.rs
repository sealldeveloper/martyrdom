//! Opt-in, bounded offline volume encryption header analyzer and passphrase verifier
//! for LUKS1, LUKS2, VeraCrypt, and TrueCrypt containers.
//!
//! Strictly read-only, bounded prefix I/O (never loads multi-gigabyte containers into RAM),
//! no network access, no mounting, and immediate zeroization of all key material.

pub mod luks;
pub mod veracrypt;
pub mod xts;

use std::{
    fs::File,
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
use zeroize::Zeroizing;

use crate::{
    luks::{
        LUKS1_HEADER_SIZE, LUKS2_BINARY_HEADER_SIZE, Luks1Header, Luks2Header, Luks2Kdf,
        LuksError, parse_luks1_header, parse_luks2_binary_header, parse_luks2_header,
        sniff_luks_version, verify_luks1_passphrase, verify_luks2_passphrase,
    },
    veracrypt::{
        MAX_VERACRYPT_ITERATIONS, MAX_VERACRYPT_PIM, VERACRYPT_HEADER_SIZE,
        VERACRYPT_HIDDEN_HEADER_OFFSET, VERACRYPT_PREFIX_BYTES, VeraCryptError,
        VeraCryptFormatPreference, VeraCryptHashPreference, VeraCryptVerifyOptions,
        verify_veracrypt_prefix,
    },
};

pub const PLUGIN_ID: &str = "org.martyrdom.crypto.volume-headers";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum container file size accepted by selectors (16 GiB).
pub const MAX_INPUT_BYTES: u64 = 17_179_869_184;
/// Maximum bounded header/keyslot prefix ever read into memory (16 MiB).
pub const MAX_HEADER_BYTES: usize = 16 * 1024 * 1024;
const INITIAL_PROBE_BYTES: usize = 4096;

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

#[derive(Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub verified: u64,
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
    pub progress_messages: Vec<String>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn progress(
        &mut self,
        _completed: u64,
        _total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress_messages.push(message.to_owned());
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeFormatPreference {
    Auto,
    Luks,
    VeraCrypt,
    TrueCrypt,
}

pub struct AnalysisConfig {
    passphrase: Option<Zeroizing<String>>,
    pub veracrypt_pim: Option<u32>,
    pub volume_format: VolumeFormatPreference,
    pub veracrypt_iterations: Option<u32>,
    pub veracrypt_hash: VeraCryptHashPreference,
    pub max_input_bytes: u64,
    pub max_header_bytes: usize,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            passphrase: None,
            veracrypt_pim: None,
            volume_format: VolumeFormatPreference::Auto,
            veracrypt_iterations: None,
            veracrypt_hash: VeraCryptHashPreference::Auto,
            max_input_bytes: MAX_INPUT_BYTES,
            max_header_bytes: MAX_HEADER_BYTES,
        }
    }
}

impl AnalysisConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let empty = Map::new();
        let obj = match value {
            Value::Null => &empty,
            Value::Object(map) => map,
            _ => return Err(PluginError::InvalidConfig),
        };

        const ALLOWED: &[&str] = &[
            "volumePassphrase",
            "veracryptPim",
            "volumeFormat",
            "veracryptIterations",
            "veracryptHash",
            "maxInputBytes",
            "maxHeaderBytes",
        ];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let passphrase = obj
            .get("volumePassphrase")
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 1024 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let veracrypt_pim = obj
            .get("veracryptPim")
            .map(|v| {
                let n = v.as_u64().ok_or(PluginError::InvalidConfig)?;
                if n == 0 || n > u64::from(MAX_VERACRYPT_PIM) {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(n as u32)
            })
            .transpose()?;

        let volume_format = match obj.get("volumeFormat") {
            None => VolumeFormatPreference::Auto,
            Some(v) => match v.as_str().ok_or(PluginError::InvalidConfig)? {
                "auto" => VolumeFormatPreference::Auto,
                "luks" => VolumeFormatPreference::Luks,
                "veracrypt" => VolumeFormatPreference::VeraCrypt,
                "truecrypt" => VolumeFormatPreference::TrueCrypt,
                _ => return Err(PluginError::InvalidConfig),
            },
        };

        if veracrypt_pim.is_some()
            && matches!(
                volume_format,
                VolumeFormatPreference::Luks | VolumeFormatPreference::TrueCrypt
            )
        {
            return Err(PluginError::InvalidConfig);
        }

        let veracrypt_iterations = obj
            .get("veracryptIterations")
            .map(|v| {
                let n = v.as_u64().ok_or(PluginError::InvalidConfig)?;
                if n == 0 || n > u64::from(MAX_VERACRYPT_ITERATIONS) {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(n as u32)
            })
            .transpose()?;

        let veracrypt_hash = match obj.get("veracryptHash") {
            None => VeraCryptHashPreference::Auto,
            Some(v) => match v.as_str().ok_or(PluginError::InvalidConfig)? {
                "auto" => VeraCryptHashPreference::Auto,
                "sha512" => VeraCryptHashPreference::Sha512,
                "sha256" => VeraCryptHashPreference::Sha256,
                _ => return Err(PluginError::InvalidConfig),
            },
        };

        let max_input_bytes = match obj.get("maxInputBytes") {
            None => MAX_INPUT_BYTES,
            Some(v) => v
                .as_u64()
                .filter(|n| *n >= VERACRYPT_HEADER_SIZE as u64 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)?,
        };

        let max_header_bytes = match obj.get("maxHeaderBytes") {
            None => MAX_HEADER_BYTES,
            Some(v) => {
                let n = v.as_u64().ok_or(PluginError::InvalidConfig)?;
                if n < INITIAL_PROBE_BYTES as u64 || n > MAX_HEADER_BYTES as u64 {
                    return Err(PluginError::InvalidConfig);
                }
                n as usize
            }
        };

        Ok(Self {
            passphrase,
            veracrypt_pim,
            volume_format,
            veracrypt_iterations,
            veracrypt_hash,
            max_input_bytes,
            max_header_bytes,
        })
    }

    pub fn has_passphrase(&self) -> bool {
        self.passphrase.is_some()
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid volume encryption header analysis configuration")]
    InvalidConfig,
    #[error("invalid volume source context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("volume encryption header is truncated or malformed")]
    Malformed,
    #[error("volume encryption format or version is unsupported")]
    UnsupportedVolume,
    #[error("volume KDF or anti-forensic work factor exceeds safety limits")]
    WorkFactorLimit,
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
            Self::InputLimit => "INPUT_LIMIT",
            Self::Malformed => "MALFORMED_VOLUME_HEADER",
            Self::UnsupportedVolume => "UNSUPPORTED_VOLUME_HEADER",
            Self::WorkFactorLimit => "WORK_FACTOR_LIMIT",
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

/// Analyze a single staged volume container or header file using bounded prefix I/O.
pub fn analyze_input(
    input: &InputMessage,
    config: &AnalysisConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = source_path(input)?;
    let (mut file, file_size) = open_regular_file(&input.staged_path, config.max_input_bytes)?;
    check(&cancelled)?;

    let mut prefix = Zeroizing::new(Vec::with_capacity(
        INITIAL_PROBE_BYTES.min(file_size as usize),
    ));
    read_up_to(&mut file, &mut prefix, INITIAL_PROBE_BYTES, file_size)?;
    check(&cancelled)?;

    if let Some(version) = sniff_luks_version(&prefix) {
        if matches!(
            config.volume_format,
            VolumeFormatPreference::VeraCrypt | VolumeFormatPreference::TrueCrypt
        ) {
            return Err(PluginError::UnsupportedVolume);
        }
        return match version {
            1 => analyze_luks1(
                &mut file,
                file_size,
                prefix,
                &source,
                &input.input_id,
                config,
                &cancelled,
                sink,
            ),
            2 => analyze_luks2(
                &mut file,
                file_size,
                prefix,
                &source,
                &input.input_id,
                config,
                &cancelled,
                sink,
            ),
            _ => Err(PluginError::UnsupportedVolume),
        };
    }

    if config.volume_format == VolumeFormatPreference::Luks {
        return Err(PluginError::Malformed);
    }

    let ext = path_extension(&source);
    let is_veracrypt_ext = matches!(ext.as_deref(), Some("hc" | "tc" | "vc"));
    if is_veracrypt_ext
        || matches!(
            config.volume_format,
            VolumeFormatPreference::VeraCrypt | VolumeFormatPreference::TrueCrypt
        )
    {
        if file_size < VERACRYPT_HEADER_SIZE as u64 {
            return Err(PluginError::Malformed);
        }
        let target = VERACRYPT_PREFIX_BYTES.min(config.max_header_bytes);
        read_up_to(&mut file, &mut prefix, target, file_size)?;
        check(&cancelled)?;
        return analyze_veracrypt(
            &prefix,
            file_size,
            &source,
            ext.as_deref(),
            &input.input_id,
            config,
            &cancelled,
            sink,
        );
    }

    Err(PluginError::Malformed)
}

#[allow(clippy::too_many_arguments)]
fn analyze_luks1(
    file: &mut File,
    file_size: u64,
    mut prefix: Zeroizing<Vec<u8>>,
    source: &str,
    input_id: &str,
    config: &AnalysisConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    if prefix.len() < LUKS1_HEADER_SIZE {
        return Err(PluginError::Malformed);
    }
    let header = parse_luks1_header(&prefix).map_err(map_luks_error)?;

    if config.passphrase.is_some() {
        let needed = header
            .max_active_keyslot_end_bytes()
            .unwrap_or(config.max_header_bytes as u64)
            .min(config.max_header_bytes as u64) as usize;
        read_up_to(file, &mut prefix, needed, file_size)?;
        check(cancelled)?;
    }

    let bytes_read = prefix.len() as u64;
    let sha256 = sha256_hex(&prefix);

    let (passphrase_status, verified_keyslot, verified_count, warnings, operation) =
        if let Some(pass) = config.passphrase.as_ref() {
            let outcome = verify_luks1_passphrase(&header, &prefix, pass.as_bytes(), cancelled)
                .map_err(map_luks_error)?;
            let warnings = u64::from(outcome.skipped_unsupported > 0);
            if let Some(slot) = outcome.verified_keyslot {
                (
                    "verified",
                    Some(slot),
                    1u64,
                    warnings,
                    "offline LUKS1 header analysis and passphrase verification (matched)",
                )
            } else {
                (
                    "verification_failed",
                    None,
                    0u64,
                    warnings,
                    "offline LUKS1 header analysis and passphrase verification (no matching keyslot)",
                )
            }
        } else {
            (
                "metadata_only",
                None,
                0u64,
                0u64,
                "offline LUKS1 volume encryption header metadata analysis",
            )
        };

    let artifact = build_luks1_artifact(
        &header,
        file_size,
        bytes_read,
        source,
        input_id,
        &sha256,
        passphrase_status,
        verified_keyslot.as_deref(),
        operation,
    );
    sink.artifact(artifact)?;
    sink.progress(bytes_read, Some(bytes_read), "LUKS1 header analysis complete")?;

    Ok(ParseStats {
        artifacts: 1,
        warnings,
        bytes_read,
        verified: verified_count,
        cancelled: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn analyze_luks2(
    file: &mut File,
    file_size: u64,
    mut prefix: Zeroizing<Vec<u8>>,
    source: &str,
    input_id: &str,
    config: &AnalysisConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    if prefix.len() < LUKS2_BINARY_HEADER_SIZE {
        return Err(PluginError::Malformed);
    }
    let binary = parse_luks2_binary_header(&prefix).map_err(map_luks_error)?;
    let hdr_size = usize::try_from(binary.hdr_size).map_err(|_| PluginError::Malformed)?;
    if hdr_size > config.max_header_bytes || binary.hdr_size > file_size {
        return Err(PluginError::Malformed);
    }

    read_up_to(file, &mut prefix, hdr_size, file_size)?;
    check(cancelled)?;

    let header = parse_luks2_header(&prefix).map_err(map_luks_error)?;

    if config.passphrase.is_some() {
        let needed = header
            .max_keyslot_end_bytes()
            .min(config.max_header_bytes as u64) as usize;
        read_up_to(file, &mut prefix, needed, file_size)?;
        check(cancelled)?;
    }

    let bytes_read = prefix.len() as u64;
    let sha256 = sha256_hex(&prefix);
    let mut warnings = u64::from(!header.checksum_valid);

    let (passphrase_status, verified_keyslot, verified_count, operation) =
        if let Some(pass) = config.passphrase.as_ref() {
            let outcome = verify_luks2_passphrase(&header, &prefix, pass.as_bytes(), cancelled)
                .map_err(map_luks_error)?;
            if outcome.skipped_unsupported > 0 {
                warnings += 1;
            }
            if let Some(slot) = outcome.verified_keyslot {
                (
                    "verified",
                    Some(slot),
                    1u64,
                    "offline LUKS2 header analysis and passphrase verification (matched)",
                )
            } else {
                (
                    "verification_failed",
                    None,
                    0u64,
                    "offline LUKS2 header analysis and passphrase verification (no matching keyslot)",
                )
            }
        } else {
            (
                "metadata_only",
                None,
                0u64,
                "offline LUKS2 volume encryption header metadata analysis",
            )
        };

    let artifact = build_luks2_artifact(
        &header,
        file_size,
        bytes_read,
        source,
        input_id,
        &sha256,
        passphrase_status,
        verified_keyslot.as_deref(),
        operation,
    );
    sink.artifact(artifact)?;
    sink.progress(bytes_read, Some(bytes_read), "LUKS2 header analysis complete")?;

    Ok(ParseStats {
        artifacts: 1,
        warnings,
        bytes_read,
        verified: verified_count,
        cancelled: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn analyze_veracrypt(
    prefix: &[u8],
    file_size: u64,
    source: &str,
    extension: Option<&str>,
    input_id: &str,
    config: &AnalysisConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let bytes_read = prefix.len() as u64;
    let sha256 = sha256_hex(prefix);
    let has_hidden_region =
        file_size >= (VERACRYPT_HIDDEN_HEADER_OFFSET + VERACRYPT_HEADER_SIZE) as u64;

    let Some(passphrase) = config.passphrase.as_ref() else {
        let mut attrs = Map::new();
        attrs.insert(
            "volume_format".into(),
            json!("veracrypt_or_truecrypt_candidate"),
        );
        attrs.insert("version".into(), Value::Null);
        attrs.insert("uuid".into(), Value::Null);
        attrs.insert("label".into(), Value::Null);
        attrs.insert("cipher".into(), Value::Null);
        attrs.insert("sector_size".into(), Value::Null);
        attrs.insert("volume_size".into(), json!(file_size));
        attrs.insert("file_size".into(), json!(file_size));
        attrs.insert("active_keyslots".into(), json!([]));
        attrs.insert("active_keyslot_count".into(), json!(0));
        attrs.insert(
            "kdf_summary".into(),
            json!({
                "algorithms": ["pbkdf2-hmac-sha512", "pbkdf2-hmac-sha256"],
                "status": "unknown_without_passphrase"
            }),
        );
        attrs.insert("passphrase_status".into(), json!("secret_required"));
        attrs.insert("verified_keyslot".into(), Value::Null);
        attrs.insert("has_hidden_header_region".into(), json!(has_hidden_region));
        attrs.insert(
            "candidate_note".into(),
            json!(
                "VeraCrypt and TrueCrypt volume headers are indistinguishable from random bytes without a valid passphrase"
            ),
        );
        attrs.insert("header_bytes_hashed".into(), json!(bytes_read));
        attrs.insert("full_file_hashed".into(), json!(bytes_read == file_size));

        sink.artifact(Artifact {
            artifact_type: "crypto.volume_header".into(),
            category: "encryption".into(),
            timestamp: None,
            attributes: attrs,
            provenance: Provenance {
                source: source.to_owned(),
                input_id: input_id.to_owned(),
                operation:
                    "offline VeraCrypt/TrueCrypt candidate header inspection (passphrase required)"
                        .into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256,
            },
            sensitivity: "restricted".into(),
        })?;
        sink.progress(
            bytes_read,
            Some(bytes_read),
            "VeraCrypt/TrueCrypt candidate inspected (passphrase required)",
        )?;
        return Ok(ParseStats {
            artifacts: 1,
            warnings: 0,
            bytes_read,
            verified: 0,
            cancelled: false,
        });
    };

    let format_preference = match config.volume_format {
        VolumeFormatPreference::VeraCrypt => VeraCryptFormatPreference::VeraCrypt,
        VolumeFormatPreference::TrueCrypt => VeraCryptFormatPreference::TrueCrypt,
        VolumeFormatPreference::Auto | VolumeFormatPreference::Luks => {
            VeraCryptFormatPreference::Auto
        }
    };
    let opts = VeraCryptVerifyOptions {
        format_preference,
        hash_preference: config.veracrypt_hash,
        pim: config.veracrypt_pim,
        iterations_override: config.veracrypt_iterations,
        prefer_truecrypt_first: extension == Some("tc"),
    };

    let verified = verify_veracrypt_prefix(prefix, passphrase.as_bytes(), &opts, cancelled)
        .map_err(map_veracrypt_error)?;

    match verified {
        Some(hdr) => {
            let mut attrs = Map::new();
            attrs.insert("volume_format".into(), json!(hdr.format.as_str()));
            attrs.insert("version".into(), json!(hdr.header_version));
            attrs.insert("uuid".into(), Value::Null);
            attrs.insert("label".into(), Value::Null);
            attrs.insert("cipher".into(), json!("aes-256-xts"));
            attrs.insert("sector_size".into(), json!(hdr.sector_size));
            attrs.insert("volume_size".into(), json!(hdr.volume_size));
            attrs.insert("file_size".into(), json!(file_size));
            attrs.insert(
                "active_keyslots".into(),
                json!([
                    {
                        "id": hdr.header_location.as_str(),
                        "header_offset": hdr.header_location.offset(),
                        "cipher": "aes-256-xts",
                        "kdf": format!("pbkdf2-hmac-{}", hdr.kdf_hash.as_str()),
                        "iterations": hdr.kdf_iterations,
                        "pim": hdr.pim
                    }
                ]),
            );
            attrs.insert("active_keyslot_count".into(), json!(1));
            attrs.insert(
                "kdf_summary".into(),
                json!({
                    "algorithm": format!("pbkdf2-hmac-{}", hdr.kdf_hash.as_str()),
                    "hash": hdr.kdf_hash.as_str(),
                    "iterations": hdr.kdf_iterations,
                    "pim": hdr.pim
                }),
            );
            attrs.insert("passphrase_status".into(), json!("verified"));
            attrs.insert(
                "verified_keyslot".into(),
                json!(hdr.header_location.as_str()),
            );
            attrs.insert("header_location".into(), json!(hdr.header_location.as_str()));
            attrs.insert("header_offset".into(), json!(hdr.header_location.offset()));
            attrs.insert("header_version".into(), json!(hdr.header_version));
            attrs.insert("min_program_version".into(), json!(hdr.min_program_version));
            attrs.insert(
                "encrypted_area_start".into(),
                json!(hdr.encrypted_area_start),
            );
            attrs.insert(
                "encrypted_area_length".into(),
                json!(hdr.encrypted_area_length),
            );
            attrs.insert("hidden_volume_size".into(), json!(hdr.hidden_volume_size));
            attrs.insert("flags".into(), json!(hdr.flags));
            attrs.insert("header_crc32_valid".into(), json!(true));
            attrs.insert("key_area_crc32_valid".into(), json!(true));
            attrs.insert("header_bytes_hashed".into(), json!(bytes_read));
            attrs.insert("full_file_hashed".into(), json!(bytes_read == file_size));

            sink.artifact(Artifact {
                artifact_type: "crypto.volume_header".into(),
                category: "encryption".into(),
                timestamp: None,
                attributes: attrs,
                provenance: Provenance {
                    source: source.to_owned(),
                    input_id: input_id.to_owned(),
                    operation: format!(
                        "offline {} volume header passphrase verification (authenticated via magic and dual CRC-32)",
                        hdr.format.as_str()
                    ),
                    parser: PLUGIN_ID.into(),
                    parser_version: PLUGIN_VERSION.into(),
                    sha256,
                },
                sensitivity: "restricted".into(),
            })?;
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "VeraCrypt/TrueCrypt volume header verified",
            )?;
            Ok(ParseStats {
                artifacts: 1,
                warnings: 0,
                bytes_read,
                verified: 1,
                cancelled: false,
            })
        }
        None => {
            let mut attrs = Map::new();
            attrs.insert(
                "volume_format".into(),
                json!("veracrypt_or_truecrypt_candidate"),
            );
            attrs.insert("version".into(), Value::Null);
            attrs.insert("uuid".into(), Value::Null);
            attrs.insert("label".into(), Value::Null);
            attrs.insert("cipher".into(), Value::Null);
            attrs.insert("sector_size".into(), Value::Null);
            attrs.insert("volume_size".into(), json!(file_size));
            attrs.insert("file_size".into(), json!(file_size));
            attrs.insert("active_keyslots".into(), json!([]));
            attrs.insert("active_keyslot_count".into(), json!(0));
            attrs.insert(
                "kdf_summary".into(),
                json!({
                    "algorithms": ["pbkdf2-hmac-sha512", "pbkdf2-hmac-sha256"],
                    "pim": config.veracrypt_pim,
                    "iterations_override": config.veracrypt_iterations
                }),
            );
            attrs.insert("passphrase_status".into(), json!("verification_failed"));
            attrs.insert("verified_keyslot".into(), Value::Null);
            attrs.insert("has_hidden_header_region".into(), json!(has_hidden_region));
            attrs.insert(
                "candidate_note".into(),
                json!(
                    "Supplied passphrase did not authenticate a VeraCrypt or TrueCrypt AES-256-XTS header"
                ),
            );
            attrs.insert("header_bytes_hashed".into(), json!(bytes_read));
            attrs.insert("full_file_hashed".into(), json!(bytes_read == file_size));

            sink.artifact(Artifact {
                artifact_type: "crypto.volume_header".into(),
                category: "encryption".into(),
                timestamp: None,
                attributes: attrs,
                provenance: Provenance {
                    source: source.to_owned(),
                    input_id: input_id.to_owned(),
                    operation:
                        "offline VeraCrypt/TrueCrypt header passphrase verification (no match)"
                            .into(),
                    parser: PLUGIN_ID.into(),
                    parser_version: PLUGIN_VERSION.into(),
                    sha256,
                },
                sensitivity: "restricted".into(),
            })?;
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "VeraCrypt/TrueCrypt passphrase verification failed",
            )?;
            Ok(ParseStats {
                artifacts: 1,
                warnings: 0,
                bytes_read,
                verified: 0,
                cancelled: false,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_luks1_artifact(
    header: &Luks1Header,
    file_size: u64,
    bytes_read: u64,
    source: &str,
    input_id: &str,
    sha256: &str,
    passphrase_status: &str,
    verified_keyslot: Option<&str>,
    operation: &str,
) -> Artifact {
    let payload_offset_bytes = (header.payload_offset_sectors as u64).saturating_mul(512);
    let volume_size = file_size.checked_sub(payload_offset_bytes);

    let active_slots: Vec<Value> = header
        .active_keyslots()
        .map(|slot| {
            json!({
                "id": slot.slot_index.to_string(),
                "kdf": "pbkdf2",
                "hash": header.hash_spec,
                "iterations": slot.iterations,
                "key_material_offset_sectors": slot.key_material_offset_sectors,
                "key_material_offset_bytes": (slot.key_material_offset_sectors as u64) * 512,
                "stripes": slot.stripes,
            })
        })
        .collect();
    let max_slot_iter = header
        .active_keyslots()
        .map(|s| s.iterations)
        .max();

    let mut attrs = Map::new();
    attrs.insert("volume_format".into(), json!("luks1"));
    attrs.insert("version".into(), json!(header.version));
    attrs.insert("uuid".into(), json!(header.uuid));
    attrs.insert("label".into(), Value::Null);
    attrs.insert("cipher".into(), json!(header.cipher_spec()));
    attrs.insert("sector_size".into(), json!(512));
    attrs.insert(
        "volume_size".into(),
        match volume_size {
            Some(sz) => json!(sz),
            None => Value::Null,
        },
    );
    attrs.insert("file_size".into(), json!(file_size));
    attrs.insert("active_keyslot_count".into(), json!(active_slots.len()));
    attrs.insert("active_keyslots".into(), Value::Array(active_slots));
    attrs.insert(
        "kdf_summary".into(),
        json!({
            "algorithm": "pbkdf2",
            "hash": header.hash_spec,
            "max_keyslot_iterations": max_slot_iter,
            "mk_digest_iterations": header.mk_digest_iter,
        }),
    );
    attrs.insert("passphrase_status".into(), json!(passphrase_status));
    attrs.insert(
        "verified_keyslot".into(),
        match verified_keyslot {
            Some(id) => json!(id),
            None => Value::Null,
        },
    );
    attrs.insert("key_bytes".into(), json!(header.key_bytes));
    attrs.insert("hash_spec".into(), json!(header.hash_spec));
    attrs.insert(
        "payload_offset_sectors".into(),
        json!(header.payload_offset_sectors),
    );
    attrs.insert("payload_offset_bytes".into(), json!(payload_offset_bytes));
    attrs.insert("total_keyslots".into(), json!(header.keyslots.len()));
    attrs.insert("header_bytes_hashed".into(), json!(bytes_read));
    attrs.insert("full_file_hashed".into(), json!(bytes_read == file_size));

    Artifact {
        artifact_type: "crypto.volume_header".into(),
        category: "encryption".into(),
        timestamp: None,
        attributes: attrs,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: operation.to_owned(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: "restricted".into(),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_luks2_artifact(
    header: &Luks2Header,
    file_size: u64,
    bytes_read: u64,
    source: &str,
    input_id: &str,
    sha256: &str,
    passphrase_status: &str,
    verified_keyslot: Option<&str>,
    operation: &str,
) -> Artifact {
    let primary_segment = header.segments.first();
    let cipher = primary_segment
        .map(|s| s.encryption.as_str())
        .or_else(|| header.keyslots.first().map(|k| k.area_encryption.as_str()));
    let sector_size = primary_segment.map(|s| s.sector_size);
    let volume_size = primary_segment.and_then(|seg| {
        if let Some(fixed) = seg.size {
            Some(fixed)
        } else if seg.dynamic_size {
            file_size.checked_sub(seg.offset)
        } else {
            None
        }
    });

    let active_slots: Vec<Value> = header
        .keyslots
        .iter()
        .map(|slot| {
            let kdf_val = match &slot.kdf {
                Luks2Kdf::Pbkdf2 {
                    hash, iterations, ..
                } => json!({
                    "type": "pbkdf2",
                    "hash": hash,
                    "iterations": iterations,
                }),
                Luks2Kdf::Argon2id {
                    time,
                    memory_kib,
                    cpus,
                    ..
                } => json!({
                    "type": "argon2id",
                    "time": time,
                    "memory_kib": memory_kib,
                    "cpus": cpus,
                }),
                Luks2Kdf::Argon2i {
                    time,
                    memory_kib,
                    cpus,
                    ..
                } => json!({
                    "type": "argon2i",
                    "time": time,
                    "memory_kib": memory_kib,
                    "cpus": cpus,
                }),
                Luks2Kdf::Other { kdf_type } => json!({ "type": kdf_type }),
            };
            json!({
                "id": slot.id,
                "type": slot.slot_type,
                "key_size": slot.key_size,
                "area_offset": slot.area_offset,
                "area_size": slot.area_size,
                "area_encryption": slot.area_encryption,
                "area_key_size": slot.area_key_size,
                "af_type": slot.af_type,
                "af_stripes": slot.af_stripes,
                "af_hash": slot.af_hash,
                "kdf": kdf_val,
            })
        })
        .collect();

    let mut kdf_types: Vec<String> = header
        .keyslots
        .iter()
        .map(|k| k.kdf.type_name().to_owned())
        .collect();
    kdf_types.sort();
    kdf_types.dedup();

    let segments_json: Vec<Value> = header
        .segments
        .iter()
        .map(|s| {
            json!({
                "id": s.id,
                "type": s.segment_type,
                "offset": s.offset,
                "size": s.size,
                "dynamic_size": s.dynamic_size,
                "encryption": s.encryption,
                "sector_size": s.sector_size,
            })
        })
        .collect();

    let digests_json: Vec<Value> = header
        .digests
        .iter()
        .map(|d| {
            json!({
                "id": d.id,
                "type": d.digest_type,
                "hash": d.hash,
                "iterations": d.iterations,
                "keyslots": d.keyslots,
                "segments": d.segments,
            })
        })
        .collect();

    let mut attrs = Map::new();
    attrs.insert("volume_format".into(), json!("luks2"));
    attrs.insert("version".into(), json!(header.binary.version));
    attrs.insert("uuid".into(), json!(header.binary.uuid));
    attrs.insert(
        "label".into(),
        if header.binary.label.is_empty() {
            Value::Null
        } else {
            json!(header.binary.label)
        },
    );
    attrs.insert(
        "subsystem".into(),
        if header.binary.subsystem.is_empty() {
            Value::Null
        } else {
            json!(header.binary.subsystem)
        },
    );
    attrs.insert(
        "cipher".into(),
        match cipher {
            Some(c) => json!(c),
            None => Value::Null,
        },
    );
    attrs.insert(
        "sector_size".into(),
        match sector_size {
            Some(s) => json!(s),
            None => Value::Null,
        },
    );
    attrs.insert(
        "volume_size".into(),
        match volume_size {
            Some(v) => json!(v),
            None => Value::Null,
        },
    );
    attrs.insert("file_size".into(), json!(file_size));
    attrs.insert("active_keyslot_count".into(), json!(active_slots.len()));
    attrs.insert("active_keyslots".into(), Value::Array(active_slots));
    attrs.insert(
        "kdf_summary".into(),
        json!({
            "algorithms": kdf_types,
            "keyslot_count": header.keyslots.len(),
            "digest_count": header.digests.len(),
        }),
    );
    attrs.insert("passphrase_status".into(), json!(passphrase_status));
    attrs.insert(
        "verified_keyslot".into(),
        match verified_keyslot {
            Some(id) => json!(id),
            None => Value::Null,
        },
    );
    attrs.insert("seqid".into(), json!(header.binary.seqid));
    attrs.insert("header_size".into(), json!(header.binary.hdr_size));
    attrs.insert("header_checksum_alg".into(), json!(header.binary.csum_alg));
    attrs.insert("header_checksum_valid".into(), json!(header.checksum_valid));
    attrs.insert("segments".into(), Value::Array(segments_json));
    attrs.insert("digests".into(), Value::Array(digests_json));
    attrs.insert("header_bytes_hashed".into(), json!(bytes_read));
    attrs.insert("full_file_hashed".into(), json!(bytes_read == file_size));

    Artifact {
        artifact_type: "crypto.volume_header".into(),
        category: "encryption".into(),
        timestamp: None,
        attributes: attrs,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: operation.to_owned(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: "restricted".into(),
    }
}

fn read_up_to(
    file: &mut File,
    buf: &mut Vec<u8>,
    target_len: usize,
    file_size: u64,
) -> Result<(), PluginError> {
    let clamped = (target_len as u64).min(file_size) as usize;
    if buf.len() >= clamped {
        return Ok(());
    }
    let remaining = clamped - buf.len();
    buf.reserve(remaining);
    file.take(remaining as u64).read_to_end(buf)?;
    Ok(())
}

#[cfg(unix)]
fn open_regular_file(path: &Path, max_input_bytes: u64) -> Result<(File, u64), PluginError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let before = std::fs::symlink_metadata(path)?;
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.len() == 0
        || before.len() > max_input_bytes
    {
        return Err(PluginError::InputLimit);
    }

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;

    let after = file.metadata()?;
    if !after.is_file()
        || after.dev() != before.dev()
        || after.ino() != before.ino()
        || after.len() == 0
        || after.len() > max_input_bytes
    {
        return Err(PluginError::InputLimit);
    }

    Ok((file, after.len()))
}

#[cfg(not(unix))]
fn open_regular_file(path: &Path, max_input_bytes: u64) -> Result<(File, u64), PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() == 0
        || meta.len() > max_input_bytes
    {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let after = file.metadata()?;
    if !after.is_file() || after.len() == 0 || after.len() > max_input_bytes {
        return Err(PluginError::InputLimit);
    }
    Ok((file, after.len()))
}

fn source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(src) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
    {
        if src.is_empty() || src.len() > 4096 || src.chars().any(char::is_control) {
            return Err(PluginError::InvalidContext);
        }
        return Ok(src.to_owned());
    }
    input
        .staged_path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control))
        .map(str::to_owned)
        .ok_or(PluginError::InvalidContext)
}

fn path_extension(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let basename = normalized.rsplit('/').next().unwrap_or("");
    let (_, ext) = basename.rsplit_once('.')?;
    if ext.is_empty() {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn check(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn map_luks_error(err: LuksError) -> PluginError {
    match err {
        LuksError::NotLuks | LuksError::Malformed | LuksError::KeyslotOutOfBounds => {
            PluginError::Malformed
        }
        LuksError::UnsupportedVersion => PluginError::UnsupportedVolume,
        LuksError::WorkFactorLimit | LuksError::KdfFailed => PluginError::WorkFactorLimit,
        LuksError::Cancelled => PluginError::Cancelled,
    }
}

fn map_veracrypt_error(err: VeraCryptError) -> PluginError {
    match err {
        VeraCryptError::TooSmall => PluginError::Malformed,
        VeraCryptError::WorkFactorLimit => PluginError::WorkFactorLimit,
        VeraCryptError::Cancelled => PluginError::Cancelled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        luks::{build_synthetic_luks1_image, build_synthetic_luks2_image},
        veracrypt::{VeraCryptFormat, VeraCryptHash, build_synthetic_veracrypt_header},
    };
    use tempfile::tempdir;

    fn make_input(path: PathBuf, source_path: &str) -> InputMessage {
        let mut metadata = Map::new();
        metadata.insert("source_path".into(), json!(source_path));
        InputMessage {
            input_id: "in-1".into(),
            object_id: None,
            staged_path: path,
            companions: vec![],
            metadata,
        }
    }

    #[test]
    fn analyzes_luks1_metadata_and_verifies_passphrase() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("disk.luks");
        let img = build_synthetic_luks1_image(
            b"luks1-top-secret",
            "aes",
            "xts-plain64",
            "sha256",
            64,
            16,
            200,
            100,
            "11111111-2222-3333-4444-555555555555",
        );
        std::fs::write(&path, &img).unwrap();

        // Metadata only
        let cfg_meta = AnalysisConfig::from_json(&json!({})).unwrap();
        let mut sink = CollectingSink::default();
        let stats = analyze_input(
            &make_input(path.clone(), "/evidence/disk.luks"),
            &cfg_meta,
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 1);
        assert_eq!(stats.verified, 0);
        let art = &sink.artifacts[0];
        assert_eq!(art.artifact_type, "crypto.volume_header");
        assert_eq!(art.category, "encryption");
        assert_eq!(art.sensitivity, "restricted");
        assert_eq!(art.attributes["volume_format"], "luks1");
        assert_eq!(art.attributes["passphrase_status"], "metadata_only");
        assert_eq!(art.attributes["verified_keyslot"], Value::Null);

        // Verified passphrase
        let cfg_ok = AnalysisConfig::from_json(&json!({
            "volumePassphrase": "luks1-top-secret"
        }))
        .unwrap();
        let mut sink_ok = CollectingSink::default();
        let stats_ok = analyze_input(
            &make_input(path.clone(), "/evidence/disk.luks"),
            &cfg_ok,
            Arc::new(AtomicBool::new(false)),
            &mut sink_ok,
        )
        .unwrap();
        assert_eq!(stats_ok.verified, 1);
        assert_eq!(sink_ok.artifacts[0].attributes["passphrase_status"], "verified");
        assert_eq!(sink_ok.artifacts[0].attributes["verified_keyslot"], "0");

        // Secret must never appear in serialized artifact
        let serialized = serde_json::to_string(&sink_ok.artifacts[0]).unwrap();
        assert!(!serialized.contains("luks1-top-secret"));
    }

    #[test]
    fn analyzes_luks2_argon2id_and_veracrypt_candidate() {
        let dir = tempdir().unwrap();

        // LUKS2
        let luks2_path = dir.path().join("luks_backup.img");
        let luks2_img = build_synthetic_luks2_image(
            b"luks2-pass-42",
            true,
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "BACKUP_VOL",
            "dm-crypt",
            16,
        );
        std::fs::write(&luks2_path, &luks2_img).unwrap();

        let cfg = AnalysisConfig::from_json(&json!({
            "volumePassphrase": "luks2-pass-42"
        }))
        .unwrap();
        let mut sink = CollectingSink::default();
        let stats = analyze_input(
            &make_input(luks2_path, "/evidence/luks_backup.img"),
            &cfg,
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.verified, 1);
        let art = &sink.artifacts[0];
        assert_eq!(art.attributes["volume_format"], "luks2");
        assert_eq!(art.attributes["label"], "BACKUP_VOL");
        assert_eq!(art.attributes["header_checksum_valid"], true);
        assert_eq!(art.attributes["passphrase_status"], "verified");
        assert_eq!(art.attributes["verified_keyslot"], "0");

        // VeraCrypt without passphrase -> secret_required
        let vc_path = dir.path().join("secret.hc");
        let vc_hdr = build_synthetic_veracrypt_header(
            VeraCryptFormat::VeraCrypt,
            b"vc-pass-99",
            VeraCryptHash::Sha512,
            200,
            5,
            0x010b,
            0,
            65_536_000,
            131_072,
            65_536_000,
            0,
            512,
            [0x44u8; 64],
        );
        std::fs::write(&vc_path, vc_hdr).unwrap();

        let cfg_no_pass = AnalysisConfig::from_json(&json!({})).unwrap();
        let mut sink_req = CollectingSink::default();
        analyze_input(
            &make_input(vc_path.clone(), "/evidence/secret.hc"),
            &cfg_no_pass,
            Arc::new(AtomicBool::new(false)),
            &mut sink_req,
        )
        .unwrap();
        assert_eq!(
            sink_req.artifacts[0].attributes["volume_format"],
            "veracrypt_or_truecrypt_candidate"
        );
        assert_eq!(
            sink_req.artifacts[0].attributes["passphrase_status"],
            "secret_required"
        );

        // VeraCrypt with passphrase -> verified
        let cfg_vc = AnalysisConfig::from_json(&json!({
            "volumePassphrase": "vc-pass-99",
            "veracryptIterations": 200
        }))
        .unwrap();
        let mut sink_vc = CollectingSink::default();
        let stats_vc = analyze_input(
            &make_input(vc_path, "/evidence/secret.hc"),
            &cfg_vc,
            Arc::new(AtomicBool::new(false)),
            &mut sink_vc,
        )
        .unwrap();
        assert_eq!(stats_vc.verified, 1);
        assert_eq!(sink_vc.artifacts[0].attributes["volume_format"], "veracrypt");
        assert_eq!(sink_vc.artifacts[0].attributes["passphrase_status"], "verified");
        assert_eq!(sink_vc.artifacts[0].attributes["verified_keyslot"], "primary");
        assert_eq!(sink_vc.artifacts[0].attributes["volume_size"], 65_536_000);
        let serialized = serde_json::to_string(&sink_vc.artifacts[0]).unwrap();
        assert!(!serialized.contains("vc-pass-99"));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_input() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let target = dir.path().join("real.hc");
        std::fs::write(&target, vec![0xAAu8; 512]).unwrap();
        let link = dir.path().join("link.hc");
        symlink(&target, &link).unwrap();

        let cfg = AnalysisConfig::default();
        let mut sink = CollectingSink::default();
        let err = analyze_input(
            &make_input(link, "/evidence/link.hc"),
            &cfg,
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap_err();
        assert_eq!(err.code(), "INPUT_LIMIT");
    }

    #[test]
    fn honors_pre_cancelled_token() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.hc");
        std::fs::write(&path, vec![0xAAu8; 512]).unwrap();

        let cfg = AnalysisConfig::default();
        let mut sink = CollectingSink::default();
        let err = analyze_input(
            &make_input(path, "/evidence/test.hc"),
            &cfg,
            Arc::new(AtomicBool::new(true)),
            &mut sink,
        )
        .unwrap_err();
        assert_eq!(err.code(), "CANCELLED");
    }

    #[test]
    fn rejects_invalid_config_options() {
        assert!(AnalysisConfig::from_json(&json!({ "unknownKey": 1 })).is_err());
        assert!(AnalysisConfig::from_json(&json!({ "volumePassphrase": "" })).is_err());
        assert!(AnalysisConfig::from_json(&json!({ "veracryptPim": 0 })).is_err());
        assert!(AnalysisConfig::from_json(&json!({ "veracryptPim": 5001 })).is_err());
        assert!(
            AnalysisConfig::from_json(&json!({
                "volumeFormat": "truecrypt",
                "veracryptPim": 100
            }))
            .is_err()
        );
    }
}
