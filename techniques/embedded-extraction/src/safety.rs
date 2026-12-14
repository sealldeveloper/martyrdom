use std::{
    fs::{self, File, OpenOptions},
    path::{Component, Path, PathBuf},
};

use sha2::{Digest, Sha256};

use crate::model::PluginError;

pub fn normalized_member_path(raw: &str) -> Result<String, PluginError> {
    if raw.is_empty() || raw.len() > 4096 || raw.contains('\0') {
        return Err(PluginError::UnsafePath(raw.chars().take(160).collect()));
    }
    let replaced = raw.replace('\\', "/");
    if replaced.starts_with('/')
        || replaced.starts_with("//")
        || replaced
            .as_bytes()
            .get(1)
            .is_some_and(|character| *character == b':')
    {
        return Err(PluginError::UnsafePath(raw.chars().take(160).collect()));
    }
    let mut components = Vec::new();
    for component in replaced.split('/') {
        match component {
            "" | "." => continue,
            ".." => return Err(PluginError::UnsafePath(raw.chars().take(160).collect())),
            value if value.chars().any(char::is_control) => {
                return Err(PluginError::UnsafePath(raw.chars().take(160).collect()));
            }
            value => components.push(value),
        }
    }
    if components.is_empty() {
        return Err(PluginError::UnsafePath(raw.chars().take(160).collect()));
    }
    Ok(components.join("/"))
}

pub fn safe_leaf_name(member_path: &str) -> String {
    let leaf = member_path.rsplit('/').next().unwrap_or("member");
    let mut safe = String::with_capacity(leaf.len().min(80));
    for character in leaf.chars().take(80) {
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
        "member.bin".into()
    } else {
        safe
    }
}

#[derive(Debug)]
pub struct OutputRoot {
    canonical_root: PathBuf,
    input_root: PathBuf,
}

impl OutputRoot {
    pub fn prepare(configured: &Path, input_id: &str) -> Result<Self, PluginError> {
        let metadata = fs::symlink_metadata(configured).map_err(|error| {
            PluginError::InvalidOutputDirectory(format!(
                "{}: {error}",
                configured.to_string_lossy()
            ))
        })?;
        if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
            return Err(PluginError::InvalidOutputDirectory(
                "path must be an existing non-symlink directory created by the coordinator".into(),
            ));
        }
        let canonical_root = configured.canonicalize()?;
        let digest = Sha256::digest(input_id.as_bytes());
        let input_root = canonical_root.join(format!("input-{}", hex::encode(&digest[..12])));
        fs::create_dir(&input_root).map_err(|error| {
            PluginError::InvalidOutputDirectory(format!(
                "could not create a fresh per-input directory: {error}"
            ))
        })?;
        let canonical_input = input_root.canonicalize()?;
        if !canonical_input.starts_with(&canonical_root) {
            return Err(PluginError::InvalidOutputDirectory(
                "per-input directory escaped the controlled root".into(),
            ));
        }
        Ok(Self {
            canonical_root,
            input_root: canonical_input,
        })
    }

    pub fn create_member(
        &self,
        sequence: u64,
        member_path: &str,
    ) -> Result<(File, PathBuf, String), PluginError> {
        let relative = format!("{sequence:08}-{}", safe_leaf_name(member_path));
        let path = self.input_root.join(&relative);
        if path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        }) && !path.starts_with(&self.input_root)
        {
            return Err(PluginError::InvalidOutputDirectory(
                "derived path escaped the per-input directory".into(),
            ));
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        let coordinator_relative = path
            .strip_prefix(&self.canonical_root)
            .map_err(|_| {
                PluginError::InvalidOutputDirectory(
                    "derived path escaped the controlled output root".into(),
                )
            })?
            .to_string_lossy()
            .replace('\\', "/");
        Ok((file, path, coordinator_relative))
    }
}

#[cfg(test)]
mod tests {
    use super::{normalized_member_path, safe_leaf_name};

    #[test]
    fn rejects_traversal_and_absolute_member_names() {
        for value in ["../escape", "a/../../escape", "/absolute", "C:\\escape"] {
            assert!(normalized_member_path(value).is_err(), "{value}");
        }
        assert_eq!(
            normalized_member_path("safe\\nested/./file.txt").unwrap(),
            "safe/nested/file.txt"
        );
    }

    #[test]
    fn creates_portable_leaf_names() {
        assert_eq!(safe_leaf_name("a/bad:name?.txt"), "bad_name_.txt");
        assert_eq!(safe_leaf_name("..."), "member.bin");
    }
}
