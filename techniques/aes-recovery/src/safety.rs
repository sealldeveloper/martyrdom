use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

use crate::model::PluginError;

pub struct OutputTarget {
    pub file: File,
    partial_path: PathBuf,
    final_path: PathBuf,
    pub relative_path: String,
    pub name: String,
}

impl OutputTarget {
    pub fn prepare(
        configured_root: &Path,
        input_id: &str,
        source_path: &Path,
        requested_name: Option<&str>,
    ) -> Result<Self, PluginError> {
        let metadata = fs::symlink_metadata(configured_root).map_err(|error| {
            PluginError::InvalidOutputDirectory(format!(
                "{}: {error}",
                configured_root.to_string_lossy()
            ))
        })?;
        if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
            return Err(PluginError::InvalidOutputDirectory(
                "path must be an existing non-symlink directory created by the coordinator".into(),
            ));
        }
        let canonical_root = configured_root.canonicalize()?;
        let digest = Sha256::digest(input_id.as_bytes());
        let input_directory = canonical_root.join(format!("input-{}", hex::encode(&digest[..12])));
        fs::create_dir(&input_directory).map_err(|error| {
            PluginError::InvalidOutputDirectory(format!(
                "could not create a fresh per-input directory: {error}"
            ))
        })?;
        let input_directory = input_directory.canonicalize()?;
        if !input_directory.starts_with(&canonical_root) {
            return Err(PluginError::InvalidOutputDirectory(
                "per-input directory escaped the controlled root".into(),
            ));
        }

        let original_name = source_path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("recovered.bin");
        let proposed = requested_name
            .map(str::to_owned)
            .unwrap_or_else(|| default_output_name(original_name));
        let name = safe_leaf_name(&proposed)?;
        let final_path = input_directory.join(&name);
        let partial_path = input_directory.join(format!(".{name}.partial"));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&partial_path)?;
        let relative_path = final_path
            .strip_prefix(&canonical_root)
            .map_err(|_| {
                PluginError::InvalidOutputDirectory(
                    "derived path escaped the controlled output root".into(),
                )
            })?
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

    pub fn commit(mut self) -> Result<PathBuf, PluginError> {
        use std::io::Write;
        self.file.flush()?;
        self.file.sync_all()?;
        drop(self.file);
        fs::rename(&self.partial_path, &self.final_path)?;
        Ok(self.final_path)
    }

    pub fn discard(self) {
        drop(self.file);
        let _ = fs::remove_file(self.partial_path);
    }
}

fn default_output_name(input: &str) -> String {
    let lowered = input.to_ascii_lowercase();
    for suffix in [".encrypted", ".enc", ".aes"] {
        if lowered.ends_with(suffix) && input.len() > suffix.len() {
            return input[..input.len() - suffix.len()].to_owned();
        }
    }
    format!("{input}.decrypted")
}

fn safe_leaf_name(raw: &str) -> Result<String, PluginError> {
    if raw.is_empty()
        || raw == "."
        || raw == ".."
        || raw.len() > 255
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains('\0')
        || raw.chars().any(char::is_control)
        || raw.as_bytes().get(1).is_some_and(|value| *value == b':')
    {
        return Err(PluginError::InvalidConfig(
            "outputName must be one portable leaf name".into(),
        ));
    }
    let mut safe = String::with_capacity(raw.len());
    for character in raw.chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') {
            safe.push(character);
        } else {
            safe.push('_');
        }
    }
    while safe.starts_with('.') {
        safe.remove(0);
    }
    if safe.is_empty() {
        return Err(PluginError::InvalidConfig(
            "outputName has no portable characters".into(),
        ));
    }
    Ok(safe)
}

#[cfg(test)]
mod tests {
    use super::{default_output_name, safe_leaf_name};

    #[test]
    fn derives_and_sanitizes_output_leaf_names() {
        assert_eq!(default_output_name("flag.enc"), "flag");
        assert_eq!(default_output_name("data.bin"), "data.bin.decrypted");
        assert_eq!(
            safe_leaf_name("report final.txt").unwrap(),
            "report_final.txt"
        );
        assert!(safe_leaf_name("../escape").is_err());
        assert!(safe_leaf_name("nested/file").is_err());
    }
}
