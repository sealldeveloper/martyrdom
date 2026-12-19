//! Safe, bounded, coordinator-controlled output file management and path validation.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::Error;

pub const MAX_MEMBER_NAMES_REPORTED: usize = 256;

#[derive(Debug, Clone, Serialize)]
pub struct DerivedFileRecord {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub relationship: String,
    pub parent_container: String,
    pub size: u64,
    pub sha256: String,
}

pub struct ContainerReport {
    pub container_format: &'static str,
    pub decryption_status: &'static str,
    pub kdf_summary: String,
    pub member_names: Vec<String>,
    pub extracted_count: usize,
    pub creator_tool: Option<String>,
    pub hostname: Option<String>,
    pub username: Option<String>,
    pub created_at: Option<String>,
    pub extra_attributes: Map<String, Value>,
    pub derived_files: Vec<DerivedFileRecord>,
}

/// Validate and normalize an archive member path, rejecting absolute paths,
/// traversal (`..`), drive letters, NUL bytes, and control characters.
pub fn validate_member_path(raw: &str) -> Result<String, Error> {
    if raw.is_empty()
        || raw.len() > 4096
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.contains('\0')
        || raw.as_bytes().get(1) == Some(&b':')
    {
        return Err(Error::Input);
    }
    let mut parts = Vec::new();
    for component in raw.replace('\\', "/").split('/') {
        if matches!(component, "" | ".") {
            continue;
        }
        if component == ".." || component.chars().any(char::is_control) {
            return Err(Error::Input);
        }
        parts.push(component.to_string());
    }
    if parts.is_empty() {
        return Err(Error::Input);
    }
    Ok(parts.join("/"))
}

/// Convert a path into a safe flat filename leaf.
pub fn safe_leaf_name(path: &str) -> String {
    let mut name = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("recovered")
        .chars()
        .take(80)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect::<String>();
    while name.starts_with('.') {
        name.remove(0);
    }
    if name.is_empty() {
        "recovered.bin".into()
    } else {
        name
    }
}

/// Strip a case-insensitive suffix (e.g. `.age`, `.aes`) from the source path's basename.
pub fn strip_extension_leaf(source_path: &str, ext_with_dot: &str) -> String {
    let leaf = source_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("recovered.bin");
    let stripped = if leaf.len() > ext_with_dot.len()
        && leaf[leaf.len() - ext_with_dot.len()..].eq_ignore_ascii_case(ext_with_dot)
    {
        &leaf[..leaf.len() - ext_with_dot.len()]
    } else {
        leaf
    };
    safe_leaf_name(stripped)
}

/// Manages a coordinator-controlled per-input directory (`input-<hash>`) with atomic
/// `.partial` writes, `0700`/`0600`/`0400` permissions, byte/file caps, and automatic
/// rollback if not committed.
pub struct OutputSession {
    output_dir: Option<PathBuf>,
    canonical_root: Option<PathBuf>,
    input_root: Option<PathBuf>,
    input_id: String,
    source_label: String,
    max_derived_bytes: u64,
    max_derived_files: usize,
    written_bytes: u64,
    written_files: usize,
    committed: bool,
}

impl OutputSession {
    pub fn new(
        output_dir: Option<&Path>,
        input_id: &str,
        source_label: &str,
        max_derived_bytes: u64,
        max_derived_files: usize,
    ) -> Self {
        Self {
            output_dir: output_dir.map(Path::to_path_buf),
            canonical_root: None,
            input_root: None,
            input_id: input_id.to_string(),
            source_label: source_label.to_string(),
            max_derived_bytes,
            max_derived_files,
            written_bytes: 0,
            written_files: 0,
            committed: false,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.output_dir.is_some()
    }

    pub fn max_derived_bytes(&self) -> u64 {
        self.max_derived_bytes
    }

    pub fn remaining_bytes(&self) -> u64 {
        self.max_derived_bytes.saturating_sub(self.written_bytes)
    }

    fn ensure_dir(&mut self) -> Result<(&Path, &Path), Error> {
        if self.input_root.is_none() {
            let dir = self.output_dir.as_ref().ok_or(Error::Output)?;
            let meta = fs::symlink_metadata(dir).map_err(|_| Error::Output)?;
            if !meta.is_dir() || meta.file_type().is_symlink() {
                return Err(Error::Output);
            }
            let root = dir.canonicalize().map_err(|_| Error::Output)?;
            let id_tag = hex::encode(&Sha256::digest(self.input_id.as_bytes())[..12]);
            let input_root = root.join(format!("input-{id_tag}"));
            fs::create_dir(&input_root).map_err(|_| Error::Output)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if fs::set_permissions(&input_root, fs::Permissions::from_mode(0o700)).is_err() {
                    let _ = fs::remove_dir_all(&input_root);
                    return Err(Error::Output);
                }
            }
            self.canonical_root = Some(root);
            self.input_root = Some(input_root);
        }
        Ok((
            self.canonical_root.as_deref().unwrap(),
            self.input_root.as_deref().unwrap(),
        ))
    }

    /// Begin a new streaming `.partial` derived file inside the per-input output directory.
    pub fn begin_file(
        &mut self,
        leaf_name: &str,
        relationship: &'static str,
    ) -> Result<PendingDerivedFile, Error> {
        if self.written_files >= self.max_derived_files {
            return Err(Error::Limit);
        }
        let index = self.written_files;
        let sanitized = safe_leaf_name(leaf_name);
        let (root, input_root) = self.ensure_dir()?;
        let flat_filename = format!("{index:08}-{sanitized}");
        let partial_path = input_root.join(format!(".{flat_filename}.partial"));
        let target_path = input_root.join(&flat_filename);
        let relative = target_path
            .strip_prefix(root)
            .map_err(|_| Error::Output)?
            .to_string_lossy()
            .replace('\\', "/");

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(&partial_path).map_err(|_| Error::Output)?;

        Ok(PendingDerivedFile {
            file: Some(file),
            partial_path,
            target_path,
            relative_path: relative,
            name: sanitized,
            relationship,
            parent_container: self.source_label.clone(),
            hasher: Sha256::new(),
            bytes_written: 0,
            max_allowed: self.remaining_bytes(),
        })
    }

    /// Record a committed file's byte count into the session totals.
    pub fn register_committed(&mut self, record: &DerivedFileRecord) -> Result<(), Error> {
        self.written_bytes = self
            .written_bytes
            .checked_add(record.size)
            .filter(|&total| total <= self.max_derived_bytes)
            .ok_or(Error::Limit)?;
        self.written_files += 1;
        Ok(())
    }

    /// Write an already-verified in-memory buffer as a restricted derived file.
    pub fn write_verified_bytes(
        &mut self,
        leaf_name: &str,
        relationship: &'static str,
        data: &[u8],
    ) -> Result<DerivedFileRecord, Error> {
        let mut pending = self.begin_file(leaf_name, relationship)?;
        pending.write_chunk(data)?;
        let record = pending.commit()?;
        self.register_committed(&record)?;
        Ok(record)
    }

    /// Mark the session as successfully finished so Drop preserves the committed files.
    pub fn finish(mut self) {
        self.committed = true;
    }

    /// Explicitly discard any created files/directory.
    pub fn abort(&mut self) {
        if let Some(dir) = self.input_root.take() {
            let _ = fs::remove_dir_all(dir);
        }
        self.committed = false;
    }
}

impl Drop for OutputSession {
    fn drop(&mut self) {
        if !self.committed
            && let Some(dir) = self.input_root.take()
        {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

pub struct PendingDerivedFile {
    file: Option<File>,
    partial_path: PathBuf,
    target_path: PathBuf,
    relative_path: String,
    name: String,
    relationship: &'static str,
    parent_container: String,
    hasher: Sha256,
    bytes_written: u64,
    max_allowed: u64,
}

impl PendingDerivedFile {
    pub fn write_chunk(&mut self, data: &[u8]) -> Result<(), Error> {
        let next = self
            .bytes_written
            .checked_add(data.len() as u64)
            .ok_or(Error::Limit)?;
        if next > self.max_allowed {
            return Err(Error::Limit);
        }
        let file = self.file.as_mut().ok_or(Error::Output)?;
        file.write_all(data).map_err(|_| Error::Output)?;
        self.hasher.update(data);
        self.bytes_written = next;
        Ok(())
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    pub fn commit(mut self) -> Result<DerivedFileRecord, Error> {
        if let Some(mut f) = self.file.take() {
            f.flush().map_err(|_| Error::Output)?;
        }
        fs::rename(&self.partial_path, &self.target_path).map_err(|_| Error::Output)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.target_path, fs::Permissions::from_mode(0o400))
                .map_err(|_| Error::Output)?;
        }
        #[cfg(not(unix))]
        {
            let mut perms = fs::metadata(&self.target_path)
                .map_err(|_| Error::Output)?
                .permissions();
            perms.set_readonly(true);
            fs::set_permissions(&self.target_path, perms).map_err(|_| Error::Output)?;
        }
        let sha256 = hex::encode(self.hasher.finalize_reset());
        Ok(DerivedFileRecord {
            path: self.target_path.clone(),
            relative_path: self.relative_path.clone(),
            name: self.name.clone(),
            relationship: self.relationship.to_string(),
            parent_container: self.parent_container.clone(),
            size: self.bytes_written,
            sha256,
        })
    }
}

impl Drop for PendingDerivedFile {
    fn drop(&mut self) {
        if self.file.take().is_some() {
            let _ = fs::remove_file(&self.partial_path);
        }
    }
}
