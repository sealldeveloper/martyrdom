//! Offline, bounded, opt-in Standard Security Handler PDF password recovery worker.
//! Supports R2/R3 (RC4-40/128), R4 (AES-128-CBC / RC4-128), and R5/R6 (AES-256-CBC).

use lopdf::{
    DecompressError, Dictionary, Document, EncryptionState, Error as PdfError, LoadOptions,
    encryption::DecryptionError,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const ID: &str = "org.martyrdom.document.pdf-password-recovery";
pub const MAX_INPUT: u64 = 128 * 1024 * 1024;
pub const MIN_INPUT: u64 = 8;
pub const MAX_OUTPUT: usize = 128 * 1024 * 1024;
pub const MAX_DECOMPRESSED_STREAM: usize = 64 * 1024 * 1024;
pub const MAX_PROTOCOL_OUTPUT: u64 = 64 * 1024 * 1024;

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryError {
    #[error("invalid PDF password recovery configuration")]
    InvalidConfig,
    #[error("invalid or malformed staged PDF input")]
    InvalidInput,
    #[error("controlled output directory is missing or invalid")]
    InvalidOutputDirectory,
    #[error("staged PDF exceeds configured input limit")]
    InputLimitExceeded,
    #[error("decrypted PDF exceeds output or decompression limit")]
    OutputLimitExceeded,
    #[error("unsupported PDF security handler or encryption revision")]
    UnsupportedEncryption,
    #[error("PDF password authentication failed")]
    AuthenticationFailed,
    #[error("PDF decryption failed")]
    DecryptionFailed,
    #[error("decrypted PDF verification failed")]
    VerificationFailed,
    #[error("PDF password recovery cancelled")]
    Cancelled,
}

impl RecoveryError {
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidInput => "INVALID_INPUT",
            Self::InvalidOutputDirectory => "INVALID_OUTPUT_DIRECTORY",
            Self::InputLimitExceeded => "INPUT_LIMIT_EXCEEDED",
            Self::OutputLimitExceeded => "OUTPUT_LIMIT_EXCEEDED",
            Self::UnsupportedEncryption => "UNSUPPORTED_ENCRYPTION",
            Self::AuthenticationFailed => "AUTHENTICATION_FAILED",
            Self::DecryptionFailed => "DECRYPTION_FAILED",
            Self::VerificationFailed => "VERIFICATION_FAILED",
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidConfig => "invalid PDF password recovery configuration",
            Self::InvalidInput => "invalid or malformed staged PDF input",
            Self::InvalidOutputDirectory => "controlled output directory is missing or invalid",
            Self::InputLimitExceeded => "staged PDF exceeds configured input limit",
            Self::OutputLimitExceeded => "decrypted PDF exceeds output or decompression limit",
            Self::UnsupportedEncryption => "unsupported PDF security handler or encryption revision",
            Self::AuthenticationFailed => "PDF password authentication failed",
            Self::DecryptionFailed => "PDF decryption failed",
            Self::VerificationFailed => "decrypted PDF verification failed",
            Self::Cancelled => "PDF password recovery cancelled",
        }
    }

    pub fn is_cancelled(self) -> bool {
        matches!(self, Self::Cancelled)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Config {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub output_directory: Option<PathBuf>,
    #[serde(default)]
    pub max_input_bytes: Option<u64>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("output_directory", &self.output_directory)
            .field("max_input_bytes", &self.max_input_bytes)
            .finish()
    }
}

impl Drop for Config {
    fn drop(&mut self) {
        if let Some(ref mut password) = self.password {
            password.zeroize();
        }
    }
}

impl Config {
    pub fn from_json(value: Value) -> Result<Self, RecoveryError> {
        // Never leak serde_json error messages that could echo secret text.
        let config: Self =
            serde_json::from_value(value).map_err(|_| RecoveryError::InvalidConfig)?;
        config.check()?;
        Ok(config)
    }

    pub fn check(&self) -> Result<(), RecoveryError> {
        if let Some(ref password) = self.password {
            if password.len() > 1024 || password.contains('\0') {
                return Err(RecoveryError::InvalidConfig);
            }
            if self.output_directory.is_none() {
                return Err(RecoveryError::InvalidConfig);
            }
        }
        if self
            .max_input_bytes
            .is_some_and(|n| n < 1024 || n > MAX_INPUT)
        {
            return Err(RecoveryError::InvalidConfig);
        }
        if let Some(ref dir) = self.output_directory
            && !dir.is_absolute()
        {
            return Err(RecoveryError::InvalidConfig);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub input_id: String,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
    #[serde(default)]
    pub object_id: Option<Value>,
}

pub struct Outcome {
    pub artifact: Value,
    pub derived_file: Option<Value>,
    pub input_bytes: u64,
    pub output_bytes: u64,
}

struct BoundedVecWriter {
    buf: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl BoundedVecWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Zeroizing::new(Vec::new()),
            limit,
        }
    }

    fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.buf
    }
}

impl Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let next = self
            .buf
            .len()
            .checked_add(data.len())
            .ok_or_else(|| io::Error::other("output limit exceeded"))?;
        if next > self.limit {
            return Err(io::Error::other("output limit exceeded"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), RecoveryError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(RecoveryError::Cancelled)
    } else {
        Ok(())
    }
}

fn source_label(input: &Input) -> Result<String, RecoveryError> {
    match input.metadata.get("source_path") {
        None => Ok("<unknown pdf>".to_owned()),
        Some(value) => {
            let path = value.as_str().ok_or(RecoveryError::InvalidInput)?;
            if path.is_empty() || path.len() >= 4096 || path.chars().any(char::is_control) {
                return Err(RecoveryError::InvalidInput);
            }
            Ok(path.to_owned())
        }
    }
}

fn open_input(path: &Path, maximum: u64) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
    let link_meta = fs::symlink_metadata(path).map_err(|_| RecoveryError::InvalidInput)?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(RecoveryError::InvalidInput);
    }
    if link_meta.len() > maximum {
        return Err(RecoveryError::InputLimitExceeded);
    }
    if link_meta.len() < MIN_INPUT {
        return Err(RecoveryError::InvalidInput);
    }

    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    {
        return Err(RecoveryError::InvalidInput);
    }

    let file = options.open(path).map_err(|_| RecoveryError::InvalidInput)?;
    let meta = file.metadata().map_err(|_| RecoveryError::InvalidInput)?;
    if !meta.is_file() {
        return Err(RecoveryError::InvalidInput);
    }
    if meta.len() > maximum {
        return Err(RecoveryError::InputLimitExceeded);
    }
    if meta.len() < MIN_INPUT {
        return Err(RecoveryError::InvalidInput);
    }

    let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| RecoveryError::InvalidInput)?;
    if bytes.len() as u64 != meta.len() {
        return Err(RecoveryError::InvalidInput);
    }
    if !bytes.starts_with(b"%PDF-") {
        return Err(RecoveryError::InvalidInput);
    }
    Ok(bytes)
}

fn load_options(password: Option<&str>) -> LoadOptions {
    LoadOptions {
        password: password.map(str::to_owned),
        max_decompressed_size: Some(MAX_DECOMPRESSED_STREAM),
        ..Default::default()
    }
}

fn is_supported_standard_revision(version: i64, revision: i64) -> bool {
    matches!((version, revision), (1, 2) | (2, 3) | (4, 4) | (5, 5) | (5, 6))
}

fn classify_encrypt_dict(dict: &Dictionary) -> Result<(i64, i64), RecoveryError> {
    let filter = dict
        .get(b"Filter")
        .and_then(|obj| obj.as_name())
        .map_err(|_| RecoveryError::UnsupportedEncryption)?;
    if filter != b"Standard" {
        return Err(RecoveryError::UnsupportedEncryption);
    }
    let version = dict
        .get(b"V")
        .and_then(|obj| obj.as_i64())
        .map_err(|_| RecoveryError::UnsupportedEncryption)?;
    let revision = dict
        .get(b"R")
        .and_then(|obj| obj.as_i64())
        .map_err(|_| RecoveryError::UnsupportedEncryption)?;
    if !is_supported_standard_revision(version, revision) {
        return Err(RecoveryError::UnsupportedEncryption);
    }
    Ok((version, revision))
}

fn encryption_algorithm_label(state: &EncryptionState) -> &'static str {
    match (state.version(), state.revision()) {
        (1, 2) => "RC4-40",
        (2, 3) => match state.key_length() {
            Some(40) => "RC4-40",
            Some(128) => "RC4-128",
            _ => "RC4",
        },
        (4, 4) => match state.get_stream_filter().method() {
            b"AESV2" => "AES-128-CBC",
            b"V2" => "RC4-128",
            _ => "Standard-R4",
        },
        (5, 5) | (5, 6) => "AES-256-CBC",
        _ => "Standard",
    }
}

fn map_pdf_load_error(err: PdfError) -> RecoveryError {
    match err {
        PdfError::InvalidPassword
        | PdfError::Decryption(DecryptionError::IncorrectPassword) => {
            RecoveryError::AuthenticationFailed
        }
        PdfError::UnsupportedSecurityHandler(_)
        | PdfError::Decryption(
            DecryptionError::UnsupportedEncryption
            | DecryptionError::UnsupportedVersion
            | DecryptionError::UnsupportedRevision,
        ) => RecoveryError::UnsupportedEncryption,
        PdfError::Decompress(DecompressError::MemoryLimitExceeded { .. }) => {
            RecoveryError::OutputLimitExceeded
        }
        PdfError::Decryption(_) => RecoveryError::DecryptionFailed,
        _ => RecoveryError::InvalidInput,
    }
}

fn provenance(parent: &str, input_id: &str) -> Value {
    json!({
        "source": parent,
        "input_id": input_id,
        "operation": "pdf_password_recovery",
        "parser": ID,
        "parser_version": env!("CARGO_PKG_VERSION")
    })
}

fn write_and_verify_plaintext(
    output_directory: &Path,
    input_id: &str,
    plaintext: &[u8],
    cancelled: &AtomicBool,
) -> Result<(PathBuf, String, String, usize), RecoveryError> {
    if plaintext.is_empty() || plaintext.len() > MAX_OUTPUT || !plaintext.starts_with(b"%PDF-") {
        return Err(RecoveryError::VerificationFailed);
    }

    // Verify plaintext loads cleanly unencrypted before touching outputDirectory.
    let reloaded = Document::load_mem_with_options(plaintext, load_options(None))
        .map_err(|_| RecoveryError::VerificationFailed)?;
    if reloaded.is_encrypted()
        || reloaded.was_encrypted()
        || reloaded.trailer.get(b"Encrypt").is_ok()
    {
        return Err(RecoveryError::VerificationFailed);
    }
    let page_count = reloaded.get_pages().len();
    drop(reloaded);

    check_cancelled(cancelled)?;

    let root_meta = fs::symlink_metadata(output_directory)
        .map_err(|_| RecoveryError::InvalidOutputDirectory)?;
    if !root_meta.file_type().is_dir() || root_meta.file_type().is_symlink() {
        return Err(RecoveryError::InvalidOutputDirectory);
    }
    let root = output_directory
        .canonicalize()
        .map_err(|_| RecoveryError::InvalidOutputDirectory)?;
    let dir = root.join(format!(
        "input-{}",
        hex::encode(&Sha256::digest(input_id.as_bytes())[..12])
    ));
    fs::create_dir(&dir).map_err(|_| RecoveryError::InvalidOutputDirectory)?;

    let cleanup_and_err = |err: RecoveryError| -> RecoveryError {
        let _ = fs::remove_dir_all(&dir);
        err
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).is_err() {
            return Err(cleanup_and_err(RecoveryError::InvalidOutputDirectory));
        }
    }

    let name = "recovered.pdf";
    let partial = dir.join(format!(".{name}.partial"));
    let final_path = dir.join(name);

    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match options.open(&partial) {
        Ok(f) => f,
        Err(_) => return Err(cleanup_and_err(RecoveryError::InvalidOutputDirectory)),
    };

    let write_result = (|| {
        file.write_all(plaintext)
            .map_err(|_| RecoveryError::InvalidOutputDirectory)?;
        file.sync_all()
            .map_err(|_| RecoveryError::InvalidOutputDirectory)?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_result {
        return Err(cleanup_and_err(err));
    }

    if cancelled.load(Ordering::Relaxed) {
        return Err(cleanup_and_err(RecoveryError::Cancelled));
    }

    if fs::rename(&partial, &final_path).is_err() {
        return Err(cleanup_and_err(RecoveryError::InvalidOutputDirectory));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::set_permissions(&final_path, fs::Permissions::from_mode(0o400)).is_err() {
            return Err(cleanup_and_err(RecoveryError::InvalidOutputDirectory));
        }
    }
    #[cfg(not(unix))]
    {
        let mut perms = match fs::metadata(&final_path) {
            Ok(m) => m.permissions(),
            Err(_) => return Err(cleanup_and_err(RecoveryError::InvalidOutputDirectory)),
        };
        perms.set_readonly(true);
        if fs::set_permissions(&final_path, perms).is_err() {
            return Err(cleanup_and_err(RecoveryError::InvalidOutputDirectory));
        }
    }

    // Re-read the committed read-only file with O_NOFOLLOW to verify on-disk integrity & SHA-256.
    let mut verify_opts = OpenOptions::new();
    verify_opts.read(true);
    #[cfg(unix)]
    {
        verify_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let verified_file = match verify_opts.open(&final_path) {
        Ok(f) => f,
        Err(_) => return Err(cleanup_and_err(RecoveryError::VerificationFailed)),
    };
    let mut disk_bytes = Zeroizing::new(Vec::with_capacity(plaintext.len()));
    if verified_file
        .take((plaintext.len() as u64) + 1)
        .read_to_end(&mut disk_bytes)
        .is_err()
        || disk_bytes.as_slice() != plaintext
        || !disk_bytes.starts_with(b"%PDF-")
    {
        return Err(cleanup_and_err(RecoveryError::VerificationFailed));
    }

    let digest = hex::encode(Sha256::digest(disk_bytes.as_slice()));
    let relative_path = format!("{}/{}", dir.file_name().unwrap().to_string_lossy(), name);
    Ok((final_path, relative_path, digest, page_count))
}

pub fn recover(
    input: &Input,
    config: &Config,
    cancelled: &AtomicBool,
) -> Result<Outcome, RecoveryError> {
    config.check()?;
    check_cancelled(cancelled)?;

    if !input.companions.is_empty() {
        return Err(RecoveryError::InvalidInput);
    }
    if input.input_id.is_empty()
        || input.input_id.len() > 256
        || input.input_id.chars().any(char::is_control)
    {
        return Err(RecoveryError::InvalidInput);
    }

    let parent = source_label(input)?;
    let max_input = config.max_input_bytes.unwrap_or(MAX_INPUT);
    let bytes = open_input(&input.staged_path, max_input)?;
    let input_bytes = bytes.len() as u64;
    check_cancelled(cancelled)?;

    let (mut doc, unlock_method) = match config.password.as_deref() {
        None => {
            let doc = Document::load_mem_with_options(&bytes, load_options(None))
                .map_err(map_pdf_load_error)?;
            (doc, "empty_user_password")
        }
        Some(password) => {
            match Document::load_mem_with_options(&bytes, load_options(Some(password))) {
                Ok(doc) => {
                    let method = if password.is_empty() {
                        "empty_user_password"
                    } else {
                        "password"
                    };
                    (doc, method)
                }
                Err(PdfError::InvalidPassword) => {
                    // Distinguish wrong password from unsupported security handler/revision.
                    if let Ok(inspect) = Document::load_mem_with_options(&bytes, load_options(None))
                        && inspect.is_encrypted()
                    {
                        let enc_dict = inspect
                            .get_encrypted()
                            .map_err(|_| RecoveryError::UnsupportedEncryption)?;
                        let _ = classify_encrypt_dict(enc_dict)?;
                        if let Err(auth_err) = inspect.authenticate_password(password) {
                            return Err(map_pdf_load_error(auth_err));
                        }
                    }
                    return Err(RecoveryError::AuthenticationFailed);
                }
                Err(err) => return Err(map_pdf_load_error(err)),
            }
        }
    };

    check_cancelled(cancelled)?;

    // Case 1: Unencrypted PDF — emit state-only artifact with zero derived files.
    if !doc.is_encrypted() && !doc.was_encrypted() {
        let page_count = doc.get_pages().len();
        let artifact = json!({
            "type": "file.decrypted",
            "category": "file",
            "attributes": {
                "format": "PDF",
                "decryption_state": "not_encrypted",
                "decryption_authenticated": false,
                "page_count": page_count,
                "materialized": false
            },
            "provenance": provenance(&parent, &input.input_id),
            "sensitivity": "restricted"
        });
        return Ok(Outcome {
            artifact,
            derived_file: None,
            input_bytes,
            output_bytes: 0,
        });
    }

    // Case 2: Encrypted PDF without supplied password where empty user password failed.
    if doc.is_encrypted() {
        if config.password.is_some() {
            return Err(RecoveryError::DecryptionFailed);
        }
        let enc_dict = doc
            .get_encrypted()
            .map_err(|_| RecoveryError::UnsupportedEncryption)?;
        let (version, revision) = classify_encrypt_dict(enc_dict)?;
        let artifact = json!({
            "type": "file.decrypted",
            "category": "file",
            "attributes": {
                "format": "PDF",
                "security_handler": "Standard",
                "decryption_state": "secret_required",
                "decryption_authenticated": false,
                "pdf_encryption_version": version,
                "pdf_encryption_revision": revision,
                "materialized": false
            },
            "provenance": provenance(&parent, &input.input_id),
            "sensitivity": "restricted"
        });
        return Ok(Outcome {
            artifact,
            derived_file: None,
            input_bytes,
            output_bytes: 0,
        });
    }

    // Case 3: Authenticated decryption succeeded.
    let output_directory = config
        .output_directory
        .as_deref()
        .ok_or(RecoveryError::InvalidOutputDirectory)?;

    let Some(state) = doc.encryption_state.take() else {
        return Err(RecoveryError::DecryptionFailed);
    };
    let version = state.version();
    let revision = state.revision();
    if !is_supported_standard_revision(version, revision) {
        return Err(RecoveryError::UnsupportedEncryption);
    }
    let algorithm = encryption_algorithm_label(&state);
    drop(state);

    if doc.trailer.get(b"Encrypt").is_ok() {
        return Err(RecoveryError::VerificationFailed);
    }

    let mut writer = BoundedVecWriter::new(MAX_OUTPUT);
    doc.save_to(&mut writer)
        .map_err(|_| RecoveryError::OutputLimitExceeded)?;
    drop(doc);
    let plaintext = writer.into_inner();
    let output_bytes = plaintext.len() as u64;

    check_cancelled(cancelled)?;

    let (final_path, relative_path, digest, page_count) =
        write_and_verify_plaintext(output_directory, &input.input_id, &plaintext, cancelled)?;

    let derived_file = json!({
        "type": "derived_file",
        "input_id": input.input_id,
        "path": final_path,
        "relative_path": relative_path,
        "name": "recovered.pdf",
        "relationship": "decrypted_copy",
        "mime_type": "application/pdf",
        "parent_container": parent,
        "size": output_bytes,
        "sha256": digest
    });
    let artifact = json!({
        "type": "file.decrypted",
        "category": "file",
        "attributes": {
            "format": "PDF",
            "security_handler": "Standard",
            "algorithm": algorithm,
            "unlock_method": unlock_method,
            "decryption_state": "decrypted",
            "decryption_authenticated": true,
            "pdf_encryption_version": version,
            "pdf_encryption_revision": revision,
            "page_count": page_count,
            "plaintext_sha256": digest,
            "materialized": true
        },
        "provenance": provenance(&parent, &input.input_id),
        "sensitivity": "restricted"
    });

    Ok(Outcome {
        artifact,
        derived_file: Some(derived_file),
        input_bytes,
        output_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::{
        EncryptionVersion, Object, Permissions, Stream, dictionary,
        encryption::crypt_filters::{Aes128CryptFilter, Aes256CryptFilter, CryptFilter},
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn build_sample_pdf(texts: &[&str]) -> Document {
        let mut doc = Document::with_version("1.5");
        doc.trailer.set(
            "ID",
            Object::Array(vec![
                Object::string_literal(b"0123456789abcdef"),
                Object::string_literal(b"fedcba9876543210"),
            ]),
        );

        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });

        let kids: Vec<Object> = texts
            .iter()
            .map(|text| {
                let content = format!("BT\n/F1 12 Tf\n100 700 Td\n({text}) Tj\nET\n");
                let contents_id = doc.add_object(Stream::new(dictionary! {}, content.into_bytes()));
                Object::Reference(doc.add_object(dictionary! {
                    "Type" => "Page",
                    "Parent" => pages_id,
                    "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
                    "Resources" => dictionary! { "Font" => dictionary! { "F1" => font_id } },
                    "Contents" => contents_id,
                }))
            })
            .collect();

        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => kids,
                "Count" => texts.len() as i64,
            }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);
        doc
    }

    fn save_pdf(doc: &mut Document) -> Vec<u8> {
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }

    fn encrypt_r2(owner: &str, user: &str, texts: &[&str]) -> Vec<u8> {
        let mut doc = build_sample_pdf(texts);
        let state = EncryptionState::try_from(EncryptionVersion::V1 {
            document: &doc,
            owner_password: owner,
            user_password: user,
            permissions: Permissions::PRINTABLE,
        })
        .unwrap();
        doc.encrypt(&state).unwrap();
        save_pdf(&mut doc)
    }

    fn encrypt_r3(owner: &str, user: &str, texts: &[&str]) -> Vec<u8> {
        let mut doc = build_sample_pdf(texts);
        let state = EncryptionState::try_from(EncryptionVersion::V2 {
            document: &doc,
            owner_password: owner,
            user_password: user,
            key_length: 128,
            permissions: Permissions::all(),
        })
        .unwrap();
        doc.encrypt(&state).unwrap();
        save_pdf(&mut doc)
    }

    fn encrypt_r4_aes128(owner: &str, user: &str, texts: &[&str]) -> Vec<u8> {
        let mut doc = build_sample_pdf(texts);
        let filter: Arc<dyn CryptFilter> = Arc::new(Aes128CryptFilter);
        let state = EncryptionState::try_from(EncryptionVersion::V4 {
            document: &doc,
            encrypt_metadata: true,
            crypt_filters: BTreeMap::from([(b"StdCF".to_vec(), filter)]),
            stream_filter: b"StdCF".to_vec(),
            string_filter: b"StdCF".to_vec(),
            owner_password: owner,
            user_password: user,
            permissions: Permissions::all(),
        })
        .unwrap();
        doc.encrypt(&state).unwrap();
        save_pdf(&mut doc)
    }

    #[allow(deprecated)]
    fn encrypt_r5_aes256(owner: &str, user: &str, texts: &[&str]) -> Vec<u8> {
        let mut doc = build_sample_pdf(texts);
        let filter: Arc<dyn CryptFilter> = Arc::new(Aes256CryptFilter);
        let state = EncryptionState::try_from(EncryptionVersion::R5 {
            encrypt_metadata: true,
            crypt_filters: BTreeMap::from([(b"StdCF".to_vec(), filter)]),
            file_encryption_key: &[0x42u8; 32],
            stream_filter: b"StdCF".to_vec(),
            string_filter: b"StdCF".to_vec(),
            owner_password: owner,
            user_password: user,
            permissions: Permissions::all(),
        })
        .unwrap();
        doc.encrypt(&state).unwrap();
        save_pdf(&mut doc)
    }

    fn encrypt_r6_aes256(owner: &str, user: &str, texts: &[&str]) -> Vec<u8> {
        let mut doc = build_sample_pdf(texts);
        let filter: Arc<dyn CryptFilter> = Arc::new(Aes256CryptFilter);
        let state = EncryptionState::try_from(EncryptionVersion::V5 {
            encrypt_metadata: true,
            crypt_filters: BTreeMap::from([(b"StdCF".to_vec(), filter)]),
            file_encryption_key: &[0x7au8; 32],
            stream_filter: b"StdCF".to_vec(),
            string_filter: b"StdCF".to_vec(),
            owner_password: owner,
            user_password: user,
            permissions: Permissions::all(),
        })
        .unwrap();
        doc.encrypt(&state).unwrap();
        save_pdf(&mut doc)
    }

    fn make_input(id: &str, staged: PathBuf) -> Input {
        Input {
            input_id: id.into(),
            staged_path: staged,
            companions: vec![],
            metadata: Map::from_iter([("source_path".into(), json!("evidence/report.pdf"))]),
            object_id: None,
        }
    }

    #[test]
    fn config_validation_bounds_and_debug_redaction() {
        assert!(Config::from_json(json!({"password": "ok", "outputDirectory": "/tmp", "extra": 1})).is_err());
        assert!(Config::from_json(json!({"password": "x".repeat(1025), "outputDirectory": "/tmp"})).is_err());
        assert!(Config::from_json(json!({"password": "bad\0pass", "outputDirectory": "/tmp"})).is_err());
        assert!(Config::from_json(json!({"password": "ok", "outputDirectory": "relative/path"})).is_err());
        assert!(Config::from_json(json!({"password": "ok"})).is_err());
        assert!(Config::from_json(json!({"maxInputBytes": 512})).is_err());
        assert!(Config::from_json(json!({"maxInputBytes": MAX_INPUT + 1})).is_err());

        // Empty password is valid when outputDirectory is absolute.
        let empty = Config::from_json(json!({"password": "", "outputDirectory": "/tmp"})).unwrap();
        assert_eq!(empty.password.as_deref(), Some(""));

        // Omitting password is valid for inspection / permissions-only unlock.
        let omitted = Config::from_json(json!({"outputDirectory": "/tmp"})).unwrap();
        assert!(omitted.password.is_none());

        // Debug never exposes password text.
        let cfg = Config::from_json(json!({"password": "SUPER_SECRET_VALUE", "outputDirectory": "/tmp"})).unwrap();
        assert!(!format!("{cfg:?}").contains("SUPER_SECRET_VALUE"));
    }

    #[test]
    fn decrypts_r2_r3_r4_r5_r6_and_verifies_plaintext() {
        let cases: Vec<(&str, i64, i64, Vec<u8>)> = vec![
            ("r2", 1, 2, encrypt_r2("owner-r2", "user-r2", &["Page One R2", "Page Two R2"])),
            ("r3", 2, 3, encrypt_r3("owner-r3", "user-r3", &["Page One R3"])),
            ("r4", 4, 4, encrypt_r4_aes128("owner-r4", "user-r4", &["Page One R4", "Page Two R4"])),
            ("r5", 5, 5, encrypt_r5_aes256("owner-r5", "user-r5", &["Page One R5"])),
            ("r6", 5, 6, encrypt_r6_aes256("owner-r6", "user-r6", &["Page One R6", "Page Two R6", "Page Three R6"])),
        ];

        for (label, expected_v, expected_r, pdf_bytes) in cases {
            let dir = tempfile::tempdir().unwrap();
            let staged = dir.path().join(format!("{label}.pdf"));
            let out = dir.path().join("out");
            fs::write(&staged, &pdf_bytes).unwrap();
            fs::create_dir(&out).unwrap();

            let pw = format!("user-{label}");
            let cfg = Config::from_json(json!({"password": pw, "outputDirectory": out})).unwrap();
            let input = make_input(&format!("pdf-{label}"), staged);
            let outcome = recover(&input, &cfg, &AtomicBool::new(false)).unwrap();

            let attrs = &outcome.artifact["attributes"];
            assert_eq!(outcome.artifact["type"], "file.decrypted");
            assert_eq!(outcome.artifact["sensitivity"], "restricted");
            assert_eq!(attrs["decryption_state"], "decrypted");
            assert_eq!(attrs["decryption_authenticated"], true);
            assert_eq!(attrs["pdf_encryption_version"], expected_v);
            assert_eq!(attrs["pdf_encryption_revision"], expected_r);
            assert_eq!(attrs["materialized"], true);

            let derived = outcome.derived_file.as_ref().expect("derived file expected");
            assert_eq!(derived["relationship"], "decrypted_copy");
            assert_eq!(derived["mime_type"], "application/pdf");
            assert_eq!(derived["name"], "recovered.pdf");

            let saved_path = PathBuf::from(derived["path"].as_str().unwrap());
            let saved_bytes = fs::read(&saved_path).unwrap();
            assert!(saved_bytes.starts_with(b"%PDF-"));
            assert_eq!(hex::encode(Sha256::digest(&saved_bytes)), attrs["plaintext_sha256"].as_str().unwrap());

            let reloaded = Document::load_mem(&saved_bytes).unwrap();
            assert!(!reloaded.is_encrypted());
            assert!(!reloaded.was_encrypted());
            assert_eq!(reloaded.get_pages().len() as u64, attrs["page_count"].as_u64().unwrap());

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let file_mode = fs::metadata(&saved_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(file_mode, 0o400);
                let dir_mode = fs::metadata(saved_path.parent().unwrap()).unwrap().permissions().mode() & 0o777;
                assert_eq!(dir_mode, 0o700);
            }
        }
    }

    #[test]
    fn owner_password_unlocks_and_empty_user_password_auto_unlocks() {
        let dir = tempfile::tempdir().unwrap();

        // Owner password unlocks R4 PDF even when user password differs.
        let staged_owner = dir.path().join("owner.pdf");
        fs::write(&staged_owner, encrypt_r4_aes128("owner-secret", "user-secret", &["Owner Unlocked"])).unwrap();
        let out_owner = dir.path().join("out-owner");
        fs::create_dir(&out_owner).unwrap();
        let cfg_owner = Config::from_json(json!({"password": "owner-secret", "outputDirectory": out_owner})).unwrap();
        let res_owner = recover(&make_input("owner-1", staged_owner), &cfg_owner, &AtomicBool::new(false)).unwrap();
        assert_eq!(res_owner.artifact["attributes"]["decryption_state"], "decrypted");
        let saved = fs::read(res_owner.derived_file.unwrap()["path"].as_str().unwrap()).unwrap();
        let doc = Document::load_mem(&saved).unwrap();
        assert!(doc.extract_text(&[1]).unwrap().contains("Owner Unlocked"));

        // Permissions-only encrypted PDF (empty user password) auto-unlocks when password is omitted.
        let staged_perm = dir.path().join("perms.pdf");
        fs::write(&staged_perm, encrypt_r6_aes256("only-owner-set", "", &["Permissions Only Content"])).unwrap();
        let out_perm = dir.path().join("out-perm");
        fs::create_dir(&out_perm).unwrap();
        let cfg_omitted = Config::from_json(json!({"outputDirectory": out_perm})).unwrap();
        let res_perm = recover(&make_input("perm-1", staged_perm), &cfg_omitted, &AtomicBool::new(false)).unwrap();
        assert_eq!(res_perm.artifact["attributes"]["decryption_state"], "decrypted");
        assert_eq!(res_perm.artifact["attributes"]["unlock_method"], "empty_user_password");
        assert_eq!(res_perm.artifact["attributes"]["materialized"], true);
        let saved_perm = fs::read(res_perm.derived_file.unwrap()["path"].as_str().unwrap()).unwrap();
        let doc_perm = Document::load_mem(&saved_perm).unwrap();
        assert!(doc_perm.extract_text(&[1]).unwrap().contains("Permissions Only Content"));
    }

    #[test]
    fn omitted_password_on_protected_pdf_emits_secret_required_without_derived_file() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("locked.pdf");
        let out = dir.path().join("out");
        fs::write(&staged, encrypt_r6_aes256("owner-pw", "user-pw", &["Locked Content"])).unwrap();
        fs::create_dir(&out).unwrap();

        let cfg = Config::from_json(json!({"outputDirectory": out})).unwrap();
        let outcome = recover(&make_input("locked-1", staged), &cfg, &AtomicBool::new(false)).unwrap();
        assert!(outcome.derived_file.is_none());
        assert_eq!(outcome.output_bytes, 0);
        assert_eq!(outcome.artifact["sensitivity"], "restricted");
        assert_eq!(outcome.artifact["attributes"]["decryption_state"], "secret_required");
        assert_eq!(outcome.artifact["attributes"]["pdf_encryption_version"], 5);
        assert_eq!(outcome.artifact["attributes"]["pdf_encryption_revision"], 6);
        assert_eq!(outcome.artifact["attributes"]["materialized"], false);
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    }

    #[test]
    fn unencrypted_pdf_emits_not_encrypted_with_zero_derived_files() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("plain.pdf");
        let out = dir.path().join("out");
        let mut doc = build_sample_pdf(&["Plain Page"]);
        fs::write(&staged, save_pdf(&mut doc)).unwrap();
        fs::create_dir(&out).unwrap();

        let cfg = Config::from_json(json!({"password": "any", "outputDirectory": out})).unwrap();
        let outcome = recover(&make_input("plain-1", staged), &cfg, &AtomicBool::new(false)).unwrap();
        assert!(outcome.derived_file.is_none());
        assert_eq!(outcome.output_bytes, 0);
        assert_eq!(outcome.artifact["attributes"]["decryption_state"], "not_encrypted");
        assert_eq!(outcome.artifact["attributes"]["materialized"], false);
        assert_eq!(outcome.artifact["attributes"]["page_count"], 1);
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    }

    #[test]
    fn wrong_password_fails_with_authentication_failed_and_leaves_no_output() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("locked.pdf");
        let out = dir.path().join("out");
        fs::write(&staged, encrypt_r4_aes128("owner-pw", "user-pw", &["Secret"])).unwrap();
        fs::create_dir(&out).unwrap();

        let cfg = Config::from_json(json!({"password": "wrong-password", "outputDirectory": out})).unwrap();
        let err = recover(&make_input("wrong-1", staged), &cfg, &AtomicBool::new(false))
            .err()
            .unwrap();
        assert_eq!(err, RecoveryError::AuthenticationFailed);
        assert_eq!(err.code(), "AUTHENTICATION_FAILED");
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    }

    #[test]
    fn rejects_non_pdf_header_symlinks_and_cancellation() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();

        // Non-%PDF- header rejected.
        let fake = dir.path().join("fake.pdf");
        fs::write(&fake, b"NOT-A-PDF-HEADER-CONTENT-1234567890").unwrap();
        let cfg = Config::from_json(json!({"outputDirectory": out})).unwrap();
        assert_eq!(
            recover(&make_input("fake-1", fake), &cfg, &AtomicBool::new(false)).err(),
            Some(RecoveryError::InvalidInput)
        );

        // Symlink staged input rejected.
        #[cfg(unix)]
        {
            let real = dir.path().join("real.pdf");
            fs::write(&real, encrypt_r3("o", "u", &["Real"])).unwrap();
            let link = dir.path().join("link.pdf");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert_eq!(
                recover(&make_input("link-1", link), &cfg, &AtomicBool::new(false)).err(),
                Some(RecoveryError::InvalidInput)
            );

            // Symlink outputDirectory rejected.
            let out_link = dir.path().join("out-link");
            std::os::unix::fs::symlink(&out, &out_link).unwrap();
            let link_cfg = Config::from_json(json!({"password": "u", "outputDirectory": out_link})).unwrap();
            assert_eq!(
                recover(&make_input("out-link-1", real), &link_cfg, &AtomicBool::new(false)).err(),
                Some(RecoveryError::InvalidOutputDirectory)
            );
        }

        // Cancelled flag aborts before writing.
        let valid = dir.path().join("valid.pdf");
        fs::write(&valid, encrypt_r3("o", "u", &["Valid"])).unwrap();
        let valid_cfg = Config::from_json(json!({"password": "u", "outputDirectory": out})).unwrap();
        assert_eq!(
            recover(&make_input("cancel-1", valid.clone()), &valid_cfg, &AtomicBool::new(true)).err(),
            Some(RecoveryError::Cancelled)
        );
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);

        // Input size limit and companion rejection.
        let tight_cfg = Config::from_json(json!({
            "password": "u",
            "outputDirectory": out,
            "maxInputBytes": 1024
        }))
        .unwrap();
        let big = dir.path().join("big.pdf");
        let mut big_bytes = b"%PDF-1.5\n".to_vec();
        big_bytes.resize(2048, b' ');
        fs::write(&big, &big_bytes).unwrap();
        assert_eq!(
            recover(&make_input("big-1", big), &tight_cfg, &AtomicBool::new(false)).err(),
            Some(RecoveryError::InputLimitExceeded)
        );

        let mut with_companion = make_input("comp-1", valid);
        with_companion.companions.push(dir.path().join("extra.bin"));
        assert_eq!(
            recover(&with_companion, &valid_cfg, &AtomicBool::new(false)).err(),
            Some(RecoveryError::InvalidInput)
        );
    }

    #[test]
    fn explicit_empty_password_and_missing_output_directory_behavior() {
        let dir = tempfile::tempdir().unwrap();
        let perm = dir.path().join("perm.pdf");
        fs::write(&perm, encrypt_r4_aes128("owner-only", "", &["Perm Text"])).unwrap();
        let locked = dir.path().join("locked.pdf");
        fs::write(&locked, encrypt_r4_aes128("owner-pw", "user-pw", &["Locked"])).unwrap();
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();

        // Explicit empty password "" unlocks permissions-only PDF.
        let empty_pw_cfg = Config::from_json(json!({"password": "", "outputDirectory": out})).unwrap();
        let res = recover(&make_input("empty-pw-1", perm.clone()), &empty_pw_cfg, &AtomicBool::new(false)).unwrap();
        assert_eq!(res.artifact["attributes"]["decryption_state"], "decrypted");
        assert!(res.derived_file.is_some());

        // Without outputDirectory: locked PDF still reports secret_required, while unlockable PDF fails closed.
        let no_out_cfg = Config::from_json(json!({})).unwrap();
        let state_only = recover(&make_input("no-out-locked", locked), &no_out_cfg, &AtomicBool::new(false)).unwrap();
        assert_eq!(state_only.artifact["attributes"]["decryption_state"], "secret_required");
        assert!(state_only.derived_file.is_none());

        assert_eq!(
            recover(&make_input("no-out-perm", perm), &no_out_cfg, &AtomicBool::new(false)).err(),
            Some(RecoveryError::InvalidOutputDirectory)
        );
    }
}
