use crate::PluginError;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};

pub struct OutputTarget {
    pub file: File,
    partial_path: PathBuf,
    final_path: PathBuf,
    pub relative_path: String,
    pub name: String,
    input_directory: PathBuf,
}

impl OutputTarget {
    pub fn prepare(
        root: &Path,
        input_id: &str,
        requested_name: Option<&str>,
    ) -> Result<Self, PluginError> {
        let metadata = fs::symlink_metadata(root)
            .map_err(|e| PluginError::InvalidOutputDirectory(e.to_string()))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(PluginError::InvalidOutputDirectory(
                "path must be an existing non-symlink directory".into(),
            ));
        }
        let root = root.canonicalize()?;
        let digest = Sha256::digest(input_id.as_bytes());
        let input_directory = root.join(format!("input-{}", hex::encode(&digest[..12])));
        fs::create_dir(&input_directory).map_err(|e| {
            PluginError::InvalidOutputDirectory(format!("fresh per-input directory required: {e}"))
        })?;
        let input_directory = input_directory.canonicalize()?;
        if !input_directory.starts_with(&root) {
            return Err(PluginError::InvalidOutputDirectory(
                "output escaped controlled root".into(),
            ));
        }
        let name = safe_name(requested_name.unwrap_or("ios-logical-backup.tar"))?;
        let final_path = input_directory.join(&name);
        let partial_path = input_directory.join(format!(".{name}.partial"));
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&partial_path)?;
        let relative_path = final_path
            .strip_prefix(&root)
            .map_err(|_| {
                PluginError::InvalidOutputDirectory("output escaped controlled root".into())
            })?
            .to_string_lossy()
            .replace('\\', "/");
        Ok(Self {
            file,
            partial_path,
            final_path,
            relative_path,
            name,
            input_directory,
        })
    }
    pub fn commit(mut self) -> Result<PathBuf, PluginError> {
        use std::io::Write;
        self.file.flush()?;
        self.file.sync_all()?;
        drop(self.file);
        fs::rename(&self.partial_path, &self.final_path)?;
        Ok(self.final_path.clone())
    }
    pub fn discard(self) {
        drop(self.file);
        let _ = fs::remove_file(self.partial_path);
        let _ = fs::remove_dir(self.input_directory);
    }
}

fn safe_name(raw: &str) -> Result<String, PluginError> {
    if raw.is_empty()
        || raw == "."
        || raw == ".."
        || raw.len() > 255
        || raw.contains(['/', '\\', '\0'])
        || raw.chars().any(char::is_control)
        || raw.as_bytes().get(1) == Some(&b':')
    {
        return Err(PluginError::InvalidConfig);
    }
    let safe: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe.starts_with('.') || safe.is_empty() {
        return Err(PluginError::InvalidConfig);
    }
    Ok(safe)
}
