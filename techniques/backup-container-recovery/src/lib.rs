//! Standalone, opt-in Martyrdom forensic decryption technique for encrypted backup
//! containers and keyfiles: RAR5, Age, AESCrypt v2, Restic, and BorgBackup.

pub mod aescrypt;
pub mod age;
pub mod borg;
pub mod crypto;
pub mod msgpack;
pub mod output;
pub mod rar5;
pub mod restic;

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::aescrypt::AESCRYPT_V2_MAGIC;
use crate::age::AGE_HEADER_PREFIX;
use crate::output::{ContainerReport, DerivedFileRecord, OutputSession};
use crate::rar5::RAR5_MAGIC;

pub const PLUGIN_ID: &str = "org.martyrdom.archive.backup-container-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const HARD_MAX_INPUT_BYTES: u64 = 512 * 1024 * 1024;
pub const HARD_MAX_DERIVED_BYTES: u64 = 256 * 1024 * 1024;
pub const HARD_MAX_DERIVED_FILES: usize = 1_000;
const MAX_KEYFILE_BYTES: u64 = 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RequestedConfig {
    #[serde(default)]
    backup_password: Option<String>,
    #[serde(default)]
    output_directory: Option<PathBuf>,
    max_input_bytes: Option<u64>,
    max_derived_bytes: Option<u64>,
    max_derived_files: Option<usize>,
}

pub struct Config {
    backup_password: Option<Zeroizing<String>>,
    output_directory: Option<PathBuf>,
    max_input_bytes: u64,
    max_derived_bytes: u64,
    max_derived_files: usize,
}

impl Config {
    pub fn from_json(value: Value) -> Result<Self, Error> {
        // Never reflect `value` or serde error details that might contain secret text.
        let raw: RequestedConfig = serde_json::from_value(value).map_err(|_| Error::Config)?;
        let backup_password = match raw.backup_password {
            Some(pw) => {
                if pw.is_empty() || pw.len() > 1024 || pw.contains('\0') {
                    return Err(Error::Config);
                }
                Some(Zeroizing::new(pw))
            }
            None => None,
        };
        if let Some(ref dir) = raw.output_directory
            && !dir.is_absolute()
        {
            return Err(Error::Config);
        }
        fn bounded_u64(requested: Option<u64>, hard: u64) -> Result<u64, Error> {
            let v = requested.unwrap_or(hard);
            if v == 0 || v > hard {
                return Err(Error::Config);
            }
            Ok(v)
        }
        let max_derived_files = raw.max_derived_files.unwrap_or(HARD_MAX_DERIVED_FILES);
        if max_derived_files == 0 || max_derived_files > HARD_MAX_DERIVED_FILES {
            return Err(Error::Config);
        }
        Ok(Self {
            backup_password,
            output_directory: raw.output_directory,
            max_input_bytes: bounded_u64(raw.max_input_bytes, HARD_MAX_INPUT_BYTES)?,
            max_derived_bytes: bounded_u64(raw.max_derived_bytes, HARD_MAX_DERIVED_BYTES)?,
            max_derived_files,
        })
    }
}

#[derive(Deserialize)]
pub struct Input {
    pub input_id: String,
    #[serde(default)]
    pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

#[derive(Serialize)]
pub struct RecoveryOutcome {
    pub artifacts: Vec<Value>,
    pub derived_files: Vec<DerivedFileRecord>,
    pub stats: Stats,
}

#[derive(Default, Serialize)]
pub struct Stats {
    pub artifacts: usize,
    pub derived_files: usize,
    pub warnings: usize,
    pub bytes_extracted: u64,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    #[error("invalid backup container recovery configuration")]
    Config,
    #[error("input is not a valid regular backup container file")]
    Input,
    #[error("coordinator-controlled output directory is invalid")]
    Output,
    #[error("backup container recovery exceeded a configured safety limit")]
    Limit,
    #[error("unsupported backup container encryption or entry type")]
    Unsupported,
    #[error("backup container payload authentication failed")]
    Authentication,
    #[error("recovery cancelled")]
    Cancelled,
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config => "INVALID_CONFIG",
            Self::Input => "INVALID_INPUT",
            Self::Output => "INVALID_OUTPUT_DIRECTORY",
            Self::Limit => "RECOVERY_LIMIT",
            Self::Unsupported => "UNSUPPORTED_CONTAINER",
            Self::Authentication => "AUTHENTICATION_FAILED",
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Self::Config => "invalid backup container recovery configuration",
            Self::Input => "input is not a valid regular backup container file",
            Self::Output => "coordinator-controlled output directory is invalid",
            Self::Limit => "backup container recovery exceeded a configured safety limit",
            Self::Unsupported => "unsupported backup container encryption or entry type",
            Self::Authentication => "backup container payload authentication failed",
            Self::Cancelled => "recovery cancelled",
        }
    }
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), Error> {
    if cancel.load(Ordering::Relaxed) {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}

fn open_regular(path: &Path, max_bytes: u64) -> Result<(File, u64), Error> {
    let meta = fs::symlink_metadata(path).map_err(|_| Error::Input)?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() == 0 {
        return Err(Error::Input);
    }
    if meta.len() > max_bytes {
        return Err(Error::Limit);
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|_| Error::Input)?;
    let fm = file.metadata().map_err(|_| Error::Input)?;
    if !fm.is_file() || fm.len() == 0 {
        return Err(Error::Input);
    }
    if fm.len() > max_bytes {
        return Err(Error::Limit);
    }
    Ok((file, fm.len()))
}

fn build_artifact(input: &Input, source: &str, report: &ContainerReport) -> Value {
    let mut attributes = Map::new();
    attributes.insert(
        "container_format".into(),
        json!(report.container_format),
    );
    attributes.insert(
        "decryption_status".into(),
        json!(report.decryption_status),
    );
    attributes.insert("kdf_summary".into(), json!(report.kdf_summary));
    attributes.insert("member_names".into(), json!(report.member_names));
    attributes.insert("extracted_count".into(), json!(report.extracted_count));
    if let Some(ref tool) = report.creator_tool {
        attributes.insert("creator_tool".into(), json!(tool));
    }
    if let Some(ref host) = report.hostname {
        attributes.insert("hostname".into(), json!(host));
    }
    if let Some(ref user) = report.username {
        attributes.insert("username".into(), json!(user));
    }
    if let Some(ref created) = report.created_at {
        attributes.insert("created_at".into(), json!(created));
    }
    for (k, v) in &report.extra_attributes {
        attributes.insert(k.clone(), v.clone());
    }

    json!({
        "type": "crypto.backup_container",
        "category": "encryption",
        "sensitivity": "private",
        "attributes": attributes,
        "provenance": {
            "source": source,
            "input_id": input.input_id,
            "container_format": report.container_format,
            "parser": PLUGIN_ID,
            "parser_version": PLUGIN_VERSION,
        },
    })
}

/// Analyze and optionally decrypt a single staged backup container or keyfile.
pub fn recover(
    input: &Input,
    config: &Config,
    cancel: &AtomicBool,
) -> Result<RecoveryOutcome, Error> {
    check_cancel(cancel)?;
    if !input.companions.is_empty()
        || input.input_id.is_empty()
        || input.input_id.len() > 256
        || input.input_id.chars().any(char::is_control)
    {
        return Err(Error::Input);
    }

    let (mut file, file_size) = open_regular(&input.staged_path, config.max_input_bytes)?;
    check_cancel(cancel)?;

    let source = input
        .metadata
        .get("source_path")
        .and_then(Value::as_str)
        .map(|s| s.replace('\\', "/"))
        .unwrap_or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("container")
                .to_string()
        });

    let mut prefix = [0u8; 64];
    let prefix_len = file.read(&mut prefix).map_err(|_| Error::Input)?;
    let head = &prefix[..prefix_len];

    let password = config.backup_password.as_deref().map(String::as_str);
    let mut session = OutputSession::new(
        config.output_directory.as_deref(),
        &input.input_id,
        &source,
        config.max_derived_bytes,
        config.max_derived_files,
    );

    let report_opt = if head.starts_with(RAR5_MAGIC) {
        rar5::process(&mut file, file_size, password, &mut session, cancel)?
    } else if head.starts_with(AGE_HEADER_PREFIX) {
        age::process(
            &mut file,
            file_size,
            &source,
            password,
            &mut session,
            cancel,
        )?
    } else if head.starts_with(AESCRYPT_V2_MAGIC) {
        aescrypt::process(
            &mut file,
            file_size,
            &source,
            password,
            &mut session,
            cancel,
        )?
    } else if file_size <= MAX_KEYFILE_BYTES {
        // Read bounded keyfile/config bytes for Restic or Borg detection.
        let mut all = Vec::with_capacity(file_size as usize);
        all.extend_from_slice(head);
        file.read_to_end(&mut all).map_err(|_| Error::Input)?;
        if all.starts_with(b"BORG_KEY") {
            borg::process_keyfile(&all, password, cancel)?
        } else {
            let trimmed_start = all
                .iter()
                .position(|b| !b.is_ascii_whitespace())
                .map(|i| &all[i..])
                .unwrap_or(&[]);
            if trimmed_start.starts_with(b"{") {
                restic::process(trimmed_start, password, cancel)?
            } else {
                borg::process_config(&all, password, cancel)?
            }
        }
    } else {
        None
    };

    let Some(report) = report_opt else {
        session.abort();
        return Ok(RecoveryOutcome {
            artifacts: Vec::new(),
            derived_files: Vec::new(),
            stats: Stats::default(),
        });
    };

    let bytes_extracted: u64 = report.derived_files.iter().map(|d| d.size).sum();
    let artifact = build_artifact(input, &source, &report);
    let derived_files = report.derived_files;
    let derived_count = derived_files.len();

    session.finish();

    Ok(RecoveryOutcome {
        artifacts: vec![artifact],
        derived_files,
        stats: Stats {
            artifacts: 1,
            derived_files: derived_count,
            warnings: 0,
            bytes_extracted,
        },
    })
}
