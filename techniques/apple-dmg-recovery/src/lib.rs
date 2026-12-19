//! Opt-in, bounded offline macOS encrypted DMG (`encrcdsa` v2 / `cdsaencr` v1)
//! header analyzer, passphrase verifier, and optional stream decryptor for Martyrdom.
//!
//! Strictly bounded I/O (never loads multi-gigabyte disk images into RAM),
//! no network access, no mounting, immediate zeroization of all key material,
//! and strict `start.config` allowlisting.

pub mod dmg;

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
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

use crate::dmg::{
    DmgError, DmgFormat, DmgHeader, InnerFormat, KOLY_TRAILER_SIZE, V1_LEGACY_TRAILER_SIZE,
    V1_MAGIC, V1_TRAILER_SIZE, V2_HEADER_MAX_BYTES, V2_HEADER_PROBE_BYTES, V2_MAGIC,
    compute_chunk_iv, decrypt_chunk_in_place, detect_inner_format, is_plain_udif_koly_trailer,
    parse_v1_trailer, parse_v2_header, unwrap_keys,
};

pub const PLUGIN_ID: &str = "org.martyrdom.apple.dmg-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum input image size accepted (16 GiB).
pub const MAX_INPUT_BYTES: u64 = 17_179_869_184;
/// Default maximum decrypted derived DMG size (64 MiB).
pub const DEFAULT_MAX_DERIVED_BYTES: u64 = 64 * 1024 * 1024;
/// Upper safety cap for configurable `maxDerivedBytes` (512 MiB).
pub const HARD_MAX_DERIVED_BYTES: u64 = 512 * 1024 * 1024;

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

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct DerivedFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub relationship: String,
    pub parent_container: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub derived_files: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub verified: u64,
    pub skipped: u64,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError>;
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
    pub derived_files: Vec<DerivedFile>,
    pub progress_messages: Vec<String>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError> {
        self.derived_files.push(file);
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

pub struct AnalysisConfig {
    passphrase: Option<Zeroizing<String>>,
    pub extract_decrypted_dmg: bool,
    pub output_directory: Option<PathBuf>,
    pub max_derived_bytes: u64,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            passphrase: None,
            extract_decrypted_dmg: false,
            output_directory: None,
            max_derived_bytes: DEFAULT_MAX_DERIVED_BYTES,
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
            "dmgPassphrase",
            "extractDecryptedDmg",
            "outputDirectory",
            "maxDerivedBytes",
        ];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let passphrase = obj
            .get("dmgPassphrase")
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 1024 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let extract_decrypted_dmg = match obj.get("extractDecryptedDmg") {
            None => false,
            Some(v) => v.as_bool().ok_or(PluginError::InvalidConfig)?,
        };

        let output_directory = obj
            .get("outputDirectory")
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 4096 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(PathBuf::from(s))
            })
            .transpose()?;

        let max_derived_bytes = match obj.get("maxDerivedBytes") {
            None => DEFAULT_MAX_DERIVED_BYTES,
            Some(v) => v
                .as_u64()
                .filter(|n| *n >= 1 && *n <= HARD_MAX_DERIVED_BYTES)
                .ok_or(PluginError::InvalidConfig)?,
        };

        Ok(Self {
            passphrase,
            extract_decrypted_dmg,
            output_directory,
            max_derived_bytes,
        })
    }

    pub fn has_passphrase(&self) -> bool {
        self.passphrase.is_some()
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid Apple DMG recovery configuration")]
    InvalidConfig,
    #[error("invalid output directory for decrypted copy export")]
    InvalidOutputDirectory,
    #[error("invalid input source context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular non-symlink file")]
    InputLimit,
    #[error("Apple DMG header or trailer is truncated or malformed")]
    Malformed,
    #[error("Apple DMG encryption format or cipher parameters are unsupported")]
    UnsupportedVolume,
    #[error("Apple DMG KDF iteration count exceeds safety limits")]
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
            Self::InvalidOutputDirectory => "INVALID_OUTPUT_DIRECTORY",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::Malformed => "MALFORMED_DMG_HEADER",
            Self::UnsupportedVolume => "UNSUPPORTED_DMG_FORMAT",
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

/// Analyze a single staged `.dmg`, `.sparseimage`, or `.sparsebundle/token` file using bounded I/O.
pub fn analyze_input(
    input: &InputMessage,
    config: &AnalysisConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = source_path(input)?;
    let (mut file, file_size) = open_regular_file(&input.staged_path, MAX_INPUT_BYTES)?;
    check(&cancelled)?;

    let mut prefix = Vec::with_capacity(V2_HEADER_PROBE_BYTES.min(file_size as usize));
    read_up_to(&mut file, &mut prefix, V2_HEADER_PROBE_BYTES, file_size)?;
    check(&cancelled)?;

    let (header, header_bytes_hashed, header_sha256, payload_end_limit) =
        if prefix.len() >= 8 && &prefix[0..8] == V2_MAGIC {
            // If key descriptor table points past 4 KiB but within 64 KiB, extend bounded header read.
            let mut v2_buf = prefix;
            let header = match parse_v2_header(&v2_buf) {
                Ok(h) => h,
                Err(DmgError::Malformed(_))
                    if file_size > V2_HEADER_PROBE_BYTES as u64 =>
                {
                    let extra_target = V2_HEADER_MAX_BYTES.min(file_size as usize);
                    read_up_to(&mut file, &mut v2_buf, extra_target, file_size)?;
                    check(&cancelled)?;
                    parse_v2_header(&v2_buf).map_err(map_dmg_error)?
                }
                Err(err) => return Err(map_dmg_error(err)),
            };
            let hashed_len = v2_buf.len() as u64;
            let digest = sha256_hex(&v2_buf);
            (header, hashed_len, digest, file_size)
        } else if file_size >= V1_TRAILER_SIZE as u64 {
            let tail_offset = file_size - V1_TRAILER_SIZE as u64;
            file.seek(SeekFrom::Start(tail_offset))?;
            let mut tail = vec![0u8; V1_TRAILER_SIZE];
            file.read_exact(&mut tail)?;
            check(&cancelled)?;

            if &tail[0..8] == V1_MAGIC {
                let header = parse_v1_trailer(&tail, file_size).map_err(map_dmg_error)?;
                let digest = sha256_hex(&tail);
                let limit = file_size - V1_TRAILER_SIZE as u64;
                (header, V1_TRAILER_SIZE as u64, digest, limit)
            } else if is_plain_udif_koly_trailer(&tail) {
                let bytes_read = (prefix.len() + tail.len()) as u64;
                sink.progress(
                    bytes_read,
                    Some(bytes_read),
                    "Unencrypted UDIF DMG (koly trailer) skipped",
                )?;
                return Ok(ParseStats {
                    artifacts: 0,
                    derived_files: 0,
                    warnings: 0,
                    bytes_read,
                    verified: 0,
                    skipped: 1,
                    cancelled: false,
                });
            } else if file_size >= V1_LEGACY_TRAILER_SIZE as u64 {
                let legacy_offset = file_size - V1_LEGACY_TRAILER_SIZE as u64;
                file.seek(SeekFrom::Start(legacy_offset))?;
                let mut legacy_tail = vec![0u8; V1_LEGACY_TRAILER_SIZE];
                file.read_exact(&mut legacy_tail)?;
                check(&cancelled)?;
                if &legacy_tail[0..8] == V1_MAGIC {
                    let header =
                        parse_v1_trailer(&legacy_tail, file_size).map_err(map_dmg_error)?;
                    let digest = sha256_hex(&legacy_tail);
                    let limit = file_size - V1_LEGACY_TRAILER_SIZE as u64;
                    (header, V1_LEGACY_TRAILER_SIZE as u64, digest, limit)
                } else {
                    return Err(PluginError::Malformed);
                }
            } else {
                return Err(PluginError::Malformed);
            }
        } else {
            return Err(PluginError::Malformed);
        };

    let mut total_bytes_read = header_bytes_hashed;
    let mut derived_files_emitted = 0u64;
    let mut warnings = 0u64;
    let mut verified_count = 0u64;
    let mut detected_inner = InnerFormat::Unknown;
    let mut chunk0_signature: Option<&'static str> = None;
    let mut decrypted_copy_sha256: Option<String> = None;
    let mut decrypted_copy_skipped_reason: Option<&'static str> = None;

    let (decryption_status, operation) = if let Some(pass) = config.passphrase.as_ref() {
        match unwrap_keys(&header, pass.as_bytes(), &cancelled) {
            Err(DmgError::Cancelled) => return Err(PluginError::Cancelled),
            Err(DmgError::WrongPassphrase) => (
                "wrong_password",
                format!(
                    "offline {} header analysis and passphrase verification (wrong password)",
                    header.format.as_str()
                ),
            ),
            Err(err) => return Err(map_dmg_error(err)),
            Ok(keys) => {
                check(&cancelled)?;
                let has_inline_payload =
                    header.data_size > 0 && header.data_offset < payload_end_limit;

                if has_inline_payload {
                    let chunk0 = read_and_decrypt_chunk(
                        &mut file,
                        &header,
                        payload_end_limit,
                        keys.aes_key(),
                        keys.hmac_key(),
                        0,
                        &mut total_bytes_read,
                    )?;
                    let tail_512 = if header.data_size >= KOLY_TRAILER_SIZE as u64
                        && header
                            .data_offset
                            .checked_add(header.data_size)
                            .is_some_and(|end| end <= payload_end_limit)
                    {
                        read_and_decrypt_tail_512(
                            &mut file,
                            &header,
                            payload_end_limit,
                            keys.aes_key(),
                            keys.hmac_key(),
                            &mut total_bytes_read,
                        )?
                    } else {
                        None
                    };

                    let check_res = detect_inner_format(
                        &chunk0,
                        tail_512.as_deref().map(Vec::as_slice),
                    );
                    if !check_res.confirmed {
                        (
                            "wrong_password",
                            format!(
                                "offline {} passphrase verification failed inner signature confirmation",
                                header.format.as_str()
                            ),
                        )
                    } else {
                        detected_inner = check_res.inner_format;
                        chunk0_signature = Some(check_res.chunk0_signature);
                        verified_count = 1;

                        // Optional bounded decrypted copy export.
                        if config.extract_decrypted_dmg {
                            if let Some(out_dir) = config.output_directory.as_ref() {
                                let full_payload_available = header
                                    .data_offset
                                    .checked_add(header.data_size)
                                    .is_some_and(|end| end <= payload_end_limit);
                                if header.data_size > config.max_derived_bytes {
                                    decrypted_copy_skipped_reason =
                                        Some("exceeds_max_derived_bytes");
                                    warnings += 1;
                                } else if !full_payload_available {
                                    decrypted_copy_skipped_reason = Some("truncated_payload");
                                    warnings += 1;
                                } else {
                                    let derived = export_decrypted_copy(
                                        &mut file,
                                        &header,
                                        payload_end_limit,
                                        keys.aes_key(),
                                        keys.hmac_key(),
                                        out_dir,
                                        &input.input_id,
                                        &source,
                                        &cancelled,
                                        &mut total_bytes_read,
                                    )?;
                                    decrypted_copy_sha256 = Some(derived.sha256.clone());
                                    sink.derived_file(derived)?;
                                    derived_files_emitted = 1;
                                }
                            }
                        }

                        let op = if derived_files_emitted > 0 {
                            format!(
                                "offline {} passphrase verification, chunk inspection, and decrypted copy export",
                                header.format.as_str()
                            )
                        } else {
                            format!(
                                "offline {} passphrase verification and chunk signature inspection (verified)",
                                header.format.as_str()
                            )
                        };
                        ("verified", op)
                    }
                } else {
                    // Header-only token (e.g. .sparsebundle/token with data_size == 0):
                    // keyblob unwrapped with strict PKCS#7 validation.
                    verified_count = 1;
                    (
                        "verified",
                        format!(
                            "offline {} token header passphrase verification (no inline payload)",
                            header.format.as_str()
                        ),
                    )
                }
            }
        }
    } else {
        (
            "locked",
            format!(
                "offline {} volume encryption header inventory (locked)",
                header.format.as_str()
            ),
        )
    };

    let artifact = build_dmg_artifact(
        &header,
        file_size,
        header_bytes_hashed,
        &source,
        &input.input_id,
        &header_sha256,
        decryption_status,
        detected_inner,
        chunk0_signature,
        derived_files_emitted > 0,
        decrypted_copy_sha256.as_deref(),
        decrypted_copy_skipped_reason,
        &operation,
    );
    sink.artifact(artifact)?;
    sink.progress(
        total_bytes_read,
        Some(total_bytes_read),
        &format!(
            "Apple DMG {} analysis complete ({decryption_status})",
            match header.format {
                DmgFormat::V2 => "v2",
                DmgFormat::V1 => "v1",
            }
        ),
    )?;

    Ok(ParseStats {
        artifacts: 1,
        derived_files: derived_files_emitted,
        warnings,
        bytes_read: total_bytes_read,
        verified: verified_count,
        skipped: 0,
        cancelled: false,
    })
}

fn read_and_decrypt_chunk(
    file: &mut File,
    header: &DmgHeader,
    payload_end_limit: u64,
    aes_key: &[u8],
    hmac_key: &[u8; 20],
    chunk_idx: u32,
    total_bytes_read: &mut u64,
) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let block_size = u64::from(header.block_size);
    let chunk_rel_offset = u64::from(chunk_idx)
        .checked_mul(block_size)
        .ok_or(PluginError::Malformed)?;
    if chunk_rel_offset >= header.data_size {
        return Err(PluginError::Malformed);
    }
    let plain_len = block_size.min(header.data_size - chunk_rel_offset) as usize;
    let enc_len = plain_len.div_ceil(16) * 16;

    let file_offset = header
        .data_offset
        .checked_add(chunk_rel_offset)
        .ok_or(PluginError::Malformed)?;
    let file_end = file_offset
        .checked_add(enc_len as u64)
        .ok_or(PluginError::Malformed)?;
    if file_end > payload_end_limit {
        return Err(PluginError::Malformed);
    }

    file.seek(SeekFrom::Start(file_offset))?;
    let mut buf = Zeroizing::new(vec![0u8; enc_len]);
    file.read_exact(&mut buf)?;
    *total_bytes_read = total_bytes_read.saturating_add(enc_len as u64);

    let iv = compute_chunk_iv(hmac_key, chunk_idx);
    decrypt_chunk_in_place(aes_key, &iv, &mut buf).map_err(map_dmg_error)?;
    buf.truncate(plain_len);
    Ok(buf)
}

fn read_and_decrypt_tail_512(
    file: &mut File,
    header: &DmgHeader,
    payload_end_limit: u64,
    aes_key: &[u8],
    hmac_key: &[u8; 20],
    total_bytes_read: &mut u64,
) -> Result<Option<Zeroizing<Vec<u8>>>, PluginError> {
    if header.data_size < KOLY_TRAILER_SIZE as u64 {
        return Ok(None);
    }
    let block_size = u64::from(header.block_size);
    let last_byte = header.data_size - 1;
    let last_chunk_u64 = last_byte / block_size;
    let Ok(last_chunk_idx) = u32::try_from(last_chunk_u64) else {
        return Ok(None);
    };

    let last_chunk = read_and_decrypt_chunk(
        file,
        header,
        payload_end_limit,
        aes_key,
        hmac_key,
        last_chunk_idx,
        total_bytes_read,
    )?;

    if last_chunk.len() >= KOLY_TRAILER_SIZE {
        let start = last_chunk.len() - KOLY_TRAILER_SIZE;
        return Ok(Some(Zeroizing::new(last_chunk[start..].to_vec())));
    }

    // Tail straddles the boundary between (last_chunk_idx - 1) and last_chunk_idx.
    if last_chunk_idx == 0 {
        return Ok(None);
    }
    let prev_chunk = read_and_decrypt_chunk(
        file,
        header,
        payload_end_limit,
        aes_key,
        hmac_key,
        last_chunk_idx - 1,
        total_bytes_read,
    )?;
    let need_from_prev = KOLY_TRAILER_SIZE - last_chunk.len();
    if prev_chunk.len() < need_from_prev {
        return Ok(None);
    }
    let mut tail = Zeroizing::new(Vec::with_capacity(KOLY_TRAILER_SIZE));
    tail.extend_from_slice(&prev_chunk[prev_chunk.len() - need_from_prev..]);
    tail.extend_from_slice(&last_chunk);
    Ok(Some(tail))
}

#[allow(clippy::too_many_arguments)]
fn export_decrypted_copy(
    file: &mut File,
    header: &DmgHeader,
    payload_end_limit: u64,
    aes_key: &[u8],
    hmac_key: &[u8; 20],
    output_root: &Path,
    input_id: &str,
    source: &str,
    cancelled: &AtomicBool,
    total_bytes_read: &mut u64,
) -> Result<DerivedFile, PluginError> {
    let mut target = OutputTarget::prepare(output_root, input_id, source)?;
    let result = stream_decrypt_to_target(
        file,
        header,
        payload_end_limit,
        aes_key,
        hmac_key,
        cancelled,
        total_bytes_read,
        &mut target,
    );
    let sha256_bytes = match result {
        Ok(digest) => digest,
        Err(err) => {
            target.discard();
            return Err(err);
        }
    };

    if let Err(err) = check(cancelled) {
        target.discard();
        return Err(err);
    }

    let relative_path = target.relative_path.clone();
    let name = target.name.clone();
    let final_path = target.commit()?;

    Ok(DerivedFile {
        path: final_path,
        relative_path,
        name,
        relationship: "decrypted_copy".into(),
        parent_container: source.to_owned(),
        size: header.data_size,
        sha256: hex::encode(sha256_bytes),
    })
}

#[allow(clippy::too_many_arguments)]
fn stream_decrypt_to_target(
    file: &mut File,
    header: &DmgHeader,
    payload_end_limit: u64,
    aes_key: &[u8],
    hmac_key: &[u8; 20],
    cancelled: &AtomicBool,
    total_bytes_read: &mut u64,
    target: &mut OutputTarget,
) -> Result<[u8; 32], PluginError> {
    let block_size = u64::from(header.block_size);
    let total_chunks = header.data_size.div_ceil(block_size);
    let mut hasher = Sha256::new();
    let mut buf = Zeroizing::new(vec![0u8; header.block_size as usize]);

    file.seek(SeekFrom::Start(header.data_offset))?;

    for chunk_u64 in 0..total_chunks {
        check(cancelled)?;
        let chunk_idx = u32::try_from(chunk_u64).map_err(|_| PluginError::Malformed)?;
        let offset_rel = chunk_u64.saturating_mul(block_size);
        let plain_len = block_size.min(header.data_size - offset_rel) as usize;
        let enc_len = plain_len.div_ceil(16) * 16;

        let file_end = header
            .data_offset
            .checked_add(offset_rel)
            .and_then(|v| v.checked_add(enc_len as u64))
            .ok_or(PluginError::Malformed)?;
        if file_end > payload_end_limit {
            return Err(PluginError::Malformed);
        }

        let slice = &mut buf[..enc_len];
        file.read_exact(slice)?;
        *total_bytes_read = total_bytes_read.saturating_add(enc_len as u64);

        let iv = compute_chunk_iv(hmac_key, chunk_idx);
        decrypt_chunk_in_place(aes_key, &iv, slice).map_err(map_dmg_error)?;

        let plain = &slice[..plain_len];
        target.file.write_all(plain)?;
        hasher.update(plain);
    }

    let mut digest = [0u8; 32];
    digest.copy_from_slice(&hasher.finalize());
    Ok(digest)
}

#[allow(clippy::too_many_arguments)]
fn build_dmg_artifact(
    header: &DmgHeader,
    file_size: u64,
    header_bytes_hashed: u64,
    source: &str,
    input_id: &str,
    sha256: &str,
    decryption_status: &str,
    detected_inner_format: InnerFormat,
    chunk0_signature: Option<&str>,
    decrypted_copy_emitted: bool,
    decrypted_copy_sha256: Option<&str>,
    decrypted_copy_skipped_reason: Option<&str>,
    operation: &str,
) -> Artifact {
    let mut attrs = Map::new();
    attrs.insert("volume_format".into(), json!(header.format.as_str()));
    attrs.insert("format".into(), json!(header.format.as_str()));
    attrs.insert("header_version".into(), json!(header.version));
    attrs.insert("decryption_status".into(), json!(decryption_status));
    attrs.insert("volume_uuid".into(), json!(header.uuid));
    attrs.insert("uuid".into(), json!(header.uuid));
    attrs.insert("cipher".into(), json!(header.cipher_name()));
    attrs.insert("key_bits".into(), json!(header.key_bits));
    attrs.insert("kdf_algorithm".into(), json!("PBKDF2-HMAC-SHA1"));
    attrs.insert("kdf_iterations".into(), json!(header.kdf_iterations));
    attrs.insert("block_size".into(), json!(header.block_size));
    attrs.insert("data_size".into(), json!(header.data_size));
    attrs.insert("data_offset".into(), json!(header.data_offset));
    attrs.insert("file_size".into(), json!(file_size));
    attrs.insert(
        "detected_inner_format".into(),
        json!(detected_inner_format.as_str()),
    );
    attrs.insert(
        "decrypted_copy_emitted".into(),
        json!(decrypted_copy_emitted),
    );
    if let Some(sig) = chunk0_signature {
        attrs.insert("chunk0_signature".into(), json!(sig));
    }
    if let Some(copy_hash) = decrypted_copy_sha256 {
        attrs.insert("decrypted_copy_sha256".into(), json!(copy_hash));
    }
    if let Some(reason) = decrypted_copy_skipped_reason {
        attrs.insert("decrypted_copy_skipped_reason".into(), json!(reason));
    }
    attrs.insert("header_bytes_hashed".into(), json!(header_bytes_hashed));
    attrs.insert(
        "full_file_hashed".into(),
        json!(header_bytes_hashed == file_size),
    );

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
        sensitivity: "private".into(),
    }
}

struct OutputTarget {
    file: File,
    partial_path: PathBuf,
    final_path: PathBuf,
    relative_path: String,
    name: String,
}

impl OutputTarget {
    fn prepare(configured_root: &Path, input_id: &str, source: &str) -> Result<Self, PluginError> {
        let meta = fs::symlink_metadata(configured_root)
            .map_err(|_| PluginError::InvalidOutputDirectory)?;
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            return Err(PluginError::InvalidOutputDirectory);
        }
        let canonical_root = configured_root
            .canonicalize()
            .map_err(|_| PluginError::InvalidOutputDirectory)?;

        let id_digest = Sha256::digest(input_id.as_bytes());
        let input_dir = canonical_root.join(format!("input-{}", hex::encode(&id_digest[..12])));
        create_restricted_dir(&input_dir)?;

        let input_dir = input_dir
            .canonicalize()
            .map_err(|_| PluginError::InvalidOutputDirectory)?;
        if !input_dir.starts_with(&canonical_root) {
            return Err(PluginError::InvalidOutputDirectory);
        }

        let name = derived_dmg_name(source);
        let final_path = input_dir.join(&name);
        let partial_path = input_dir.join(format!(".{name}.partial"));
        let file = create_restricted_file(&partial_path)?;

        let relative_path = final_path
            .strip_prefix(&canonical_root)
            .map_err(|_| PluginError::InvalidOutputDirectory)?
            .to_string_lossy()
            .replace('\\', "/");

        Ok(Self {
            file,
            partial_path,
            final_path,
            relative_path,
            name,
        })
    }

    fn commit(mut self) -> Result<PathBuf, PluginError> {
        self.file.flush()?;
        self.file.sync_all()?;
        drop(self.file);
        fs::rename(&self.partial_path, &self.final_path)?;
        Ok(self.final_path)
    }

    fn discard(self) {
        drop(self.file);
        let _ = fs::remove_file(self.partial_path);
    }
}

fn derived_dmg_name(source: &str) -> String {
    let leaf = source
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("image");
    let lower = leaf.to_ascii_lowercase();
    let raw_stem = if lower.ends_with(".dmg") && leaf.len() > 4 {
        &leaf[..leaf.len() - 4]
    } else if lower.ends_with(".sparseimage") && leaf.len() > 12 {
        &leaf[..leaf.len() - 12]
    } else {
        leaf
    };

    let mut clean = String::with_capacity(raw_stem.len().min(180));
    for ch in raw_stem.chars().take(180) {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            clean.push(ch);
        } else {
            clean.push('_');
        }
    }
    while clean.starts_with('.') {
        clean.remove(0);
    }
    if clean.is_empty() {
        clean.push_str("image");
    }
    format!("{clean}.decrypted.dmg")
}

#[cfg(unix)]
fn create_restricted_dir(path: &Path) -> Result<(), PluginError> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| PluginError::InvalidOutputDirectory)
}

#[cfg(not(unix))]
fn create_restricted_dir(path: &Path) -> Result<(), PluginError> {
    fs::create_dir(path).map_err(|_| PluginError::InvalidOutputDirectory)
}

#[cfg(unix)]
fn create_restricted_file(path: &Path) -> Result<File, PluginError> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(PluginError::Io)
}

#[cfg(not(unix))]
fn create_restricted_file(path: &Path) -> Result<File, PluginError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(PluginError::Io)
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

    let before = fs::symlink_metadata(path).map_err(|_| PluginError::InputLimit)?;
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.len() == 0
        || before.len() > max_input_bytes
    {
        return Err(PluginError::InputLimit);
    }

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| PluginError::InputLimit)?;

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
    let meta = fs::symlink_metadata(path).map_err(|_| PluginError::InputLimit)?;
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
    if let Some(val) = input.metadata.get("source_path") {
        let s = val.as_str().ok_or(PluginError::InvalidContext)?;
        if s.is_empty() || s.len() > 4096 || s.contains('\0') {
            return Err(PluginError::InvalidContext);
        }
        return Ok(s.to_owned());
    }
    let fallback = input.staged_path.to_string_lossy();
    if fallback.is_empty() || fallback.len() > 4096 || fallback.contains('\0') {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback.into_owned())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn check(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn map_dmg_error(err: DmgError) -> PluginError {
    match err {
        DmgError::Malformed(_) => PluginError::Malformed,
        DmgError::Unsupported(_) => PluginError::UnsupportedVolume,
        DmgError::WorkFactorLimit => PluginError::WorkFactorLimit,
        DmgError::WrongPassphrase => PluginError::Malformed,
        DmgError::Cancelled => PluginError::Cancelled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dmg::{
        build_synthetic_plain_udif_dmg, build_synthetic_v1_dmg, build_synthetic_v2_dmg,
    };
    use tempfile::tempdir;

    fn make_input(id: &str, path: &Path, source: &str) -> InputMessage {
        let mut metadata = Map::new();
        metadata.insert("source_path".into(), json!(source));
        InputMessage {
            input_id: id.into(),
            object_id: None,
            staged_path: path.to_path_buf(),
            companions: Vec::new(),
            metadata,
        }
    }

    #[test]
    fn strict_config_allowlist_rejects_unknown_keys() {
        assert!(AnalysisConfig::from_json(&json!({})).is_ok());
        assert!(AnalysisConfig::from_json(&json!({
            "dmgPassphrase": "secret",
            "extractDecryptedDmg": true,
            "outputDirectory": "/tmp/out",
            "maxDerivedBytes": 1048576
        }))
        .is_ok());
        assert!(AnalysisConfig::from_json(&json!({ "unknownKey": 1 })).is_err());
        assert!(AnalysisConfig::from_json(&json!({ "dmgPassphrase": "" })).is_err());
        assert!(AnalysisConfig::from_json(&json!({ "maxDerivedBytes": 0 })).is_err());
    }

    #[test]
    fn v2_aes128_and_aes256_inventory_verify_export_and_wrong_password() {
        let dir = tempdir().unwrap();
        let out_dir = tempdir().unwrap();
        let payload = build_synthetic_plain_udif_dmg(8192);
        let expected_sha256 = sha256_hex(&payload);
        let uuid = [
            0x12, 0x34, 0x56, 0x78, 0xaa, 0xaa, 0x4b, 0xbb, 0x8c, 0xcc, 0x12, 0x34, 0x56, 0x78,
            0x90, 0xab,
        ];

        for key_bits in [128u32, 256u32] {
            let dmg_bytes =
                build_synthetic_v2_dmg(b"AppleDMG-Pass-2026!", key_bits, 200, 4096, uuid, &payload);
            let dmg_path = dir.path().join(format!("vault_{key_bits}.dmg"));
            fs::write(&dmg_path, &dmg_bytes).unwrap();
            let input = make_input(
                &format!("in-v2-{key_bits}"),
                &dmg_path,
                &format!("/Users/alice/vault_{key_bits}.dmg"),
            );

            // 1. Inventory mode (locked)
            let mut locked_sink = CollectingSink::default();
            let locked_stats = analyze_input(
                &input,
                &AnalysisConfig::default(),
                Arc::new(AtomicBool::new(false)),
                &mut locked_sink,
            )
            .unwrap();
            assert_eq!(locked_stats.artifacts, 1);
            assert_eq!(locked_stats.verified, 0);
            assert_eq!(locked_stats.derived_files, 0);
            let locked_attrs = &locked_sink.artifacts[0].attributes;
            assert_eq!(locked_attrs["volume_format"], "apple_dmg_v2");
            assert_eq!(locked_attrs["decryption_status"], "locked");
            assert_eq!(locked_attrs["key_bits"], key_bits);
            assert_eq!(
                locked_attrs["cipher"],
                if key_bits == 256 {
                    "AES-256-CBC"
                } else {
                    "AES-128-CBC"
                }
            );
            assert_eq!(locked_attrs["kdf_algorithm"], "PBKDF2-HMAC-SHA1");
            assert_eq!(locked_attrs["kdf_iterations"], 200);
            assert_eq!(
                locked_attrs["volume_uuid"],
                "12345678-aaaa-4bbb-8ccc-1234567890ab"
            );
            assert_eq!(locked_attrs["detected_inner_format"], "unknown");
            assert_eq!(locked_attrs["decrypted_copy_emitted"], false);

            // 2. Verified unlock + opt-in derived_file export
            let cfg = AnalysisConfig::from_json(&json!({
                "dmgPassphrase": "AppleDMG-Pass-2026!",
                "extractDecryptedDmg": true,
                "outputDirectory": out_dir.path().to_str().unwrap(),
                "maxDerivedBytes": 1024 * 1024
            }))
            .unwrap();
            let mut ok_sink = CollectingSink::default();
            let ok_stats = analyze_input(
                &input,
                &cfg,
                Arc::new(AtomicBool::new(false)),
                &mut ok_sink,
            )
            .unwrap();
            assert_eq!(ok_stats.artifacts, 1);
            assert_eq!(ok_stats.verified, 1);
            assert_eq!(ok_stats.derived_files, 1);
            let ok_attrs = &ok_sink.artifacts[0].attributes;
            assert_eq!(ok_attrs["decryption_status"], "verified");
            assert_eq!(ok_attrs["detected_inner_format"], "udif_koly");
            assert_eq!(ok_attrs["decrypted_copy_emitted"], true);
            assert_eq!(ok_attrs["decrypted_copy_sha256"], expected_sha256);

            let derived = &ok_sink.derived_files[0];
            assert_eq!(derived.relationship, "decrypted_copy");
            assert_eq!(derived.name, format!("vault_{key_bits}.decrypted.dmg"));
            assert_eq!(derived.size, payload.len() as u64);
            assert_eq!(derived.sha256, expected_sha256);
            assert_eq!(fs::read(&derived.path).unwrap(), payload);

            // 3. Wrong password
            let bad_cfg = AnalysisConfig::from_json(&json!({
                "dmgPassphrase": "TotallyWrongPassword"
            }))
            .unwrap();
            let mut bad_sink = CollectingSink::default();
            let bad_stats = analyze_input(
                &input,
                &bad_cfg,
                Arc::new(AtomicBool::new(false)),
                &mut bad_sink,
            )
            .unwrap();
            assert_eq!(bad_stats.artifacts, 1);
            assert_eq!(bad_stats.verified, 0);
            assert_eq!(
                bad_sink.artifacts[0].attributes["decryption_status"],
                "wrong_password"
            );
            assert_eq!(
                bad_sink.artifacts[0].attributes["detected_inner_format"],
                "unknown"
            );
        }
    }

    #[test]
    fn v1_cdsaencr_verify_and_wrong_password() {
        let dir = tempdir().unwrap();
        let mut payload = vec![0u8; 4096];
        // Embed an APFS container superblock signature at offset 32.
        payload[32..36].copy_from_slice(b"NXSB");
        let uuid = [0xAA; 16];
        let dmg_bytes = build_synthetic_v1_dmg(b"LegacyV1Secret", 150, 4096, uuid, &payload);
        let dmg_path = dir.path().join("legacy.dmg");
        fs::write(&dmg_path, &dmg_bytes).unwrap();
        let input = make_input("in-v1", &dmg_path, "/case/legacy.dmg");

        let cfg = AnalysisConfig::from_json(&json!({ "dmgPassphrase": "LegacyV1Secret" })).unwrap();
        let mut sink = CollectingSink::default();
        let stats = analyze_input(&input, &cfg, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
        assert_eq!(stats.verified, 1);
        let attrs = &sink.artifacts[0].attributes;
        assert_eq!(attrs["volume_format"], "apple_dmg_v1");
        assert_eq!(attrs["decryption_status"], "verified");
        assert_eq!(attrs["cipher"], "AES-128-CBC");
        assert_eq!(attrs["key_bits"], 128);
        assert_eq!(attrs["detected_inner_format"], "apfs");

        let bad_cfg =
            AnalysisConfig::from_json(&json!({ "dmgPassphrase": "WrongLegacyPass" })).unwrap();
        let mut bad_sink = CollectingSink::default();
        let bad_stats =
            analyze_input(&input, &bad_cfg, Arc::new(AtomicBool::new(false)), &mut bad_sink)
                .unwrap();
        assert_eq!(bad_stats.verified, 0);
        assert_eq!(
            bad_sink.artifacts[0].attributes["decryption_status"],
            "wrong_password"
        );
    }

    #[test]
    fn plain_unencrypted_udif_dmg_is_skipped_cleanly() {
        let dir = tempdir().unwrap();
        let plain = build_synthetic_plain_udif_dmg(4096);
        let path = dir.path().join("plain.dmg");
        fs::write(&path, &plain).unwrap();
        let input = make_input("in-plain", &path, "/case/plain.dmg");

        let mut sink = CollectingSink::default();
        let stats = analyze_input(
            &input,
            &AnalysisConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 0);
        assert_eq!(stats.skipped, 1);
        assert!(sink.artifacts.is_empty());
    }
}
