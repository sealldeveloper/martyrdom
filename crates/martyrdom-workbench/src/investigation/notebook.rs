//! Examiner-authored annotations live outside both evidence and UI preferences.
//!
//! Stores per-case notebooks atomically under `<data_dir>/investigation-notebooks/<sha256(case)>.json`
//! using the exact v1 JSON schema shared with Martyrdom Desktop.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

pub const NOTEBOOK_VERSION: u8 = 1;
pub const MAX_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 4096;
pub const MAX_TITLE: usize = 256;
pub const MAX_NOTE: usize = 8192;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotebookEntry {
    pub source: String,
    pub kind: String,
    pub id: String,
    pub title: String,
    pub note: String,
}

impl NotebookEntry {
    pub fn key(&self) -> (&str, &str, &str) {
        (&self.source, &self.kind, &self.id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotebookBook {
    pub version: u8,
    pub case: String,
    pub entries: Vec<NotebookEntry>,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid notebook or limit exceeded",
    )
}

pub fn valid_id(id: &str) -> bool {
    !id.trim().is_empty() && id.len() <= 512 && !id.chars().any(char::is_control)
}

impl NotebookBook {
    pub fn validate(&self, case: &str) -> io::Result<()> {
        if self.version != NOTEBOOK_VERSION
            || self.case != case
            || !valid_id(case)
            || self.entries.len() > MAX_ENTRIES
        {
            return Err(invalid());
        }
        let mut keys = HashSet::new();
        for e in &self.entries {
            if !keys.insert(e.key())
                || !valid_id(&e.id)
                || !valid_id(&e.kind)
                || !valid_id(&e.source)
                || e.title.chars().count() > MAX_TITLE
                || e.note.chars().count() > MAX_NOTE
            {
                return Err(invalid());
            }
        }
        Ok(())
    }

    pub fn path(root: &Path, case: &str) -> io::Result<PathBuf> {
        if !valid_id(case) {
            return Err(invalid());
        }
        let dir = root.join("investigation-notebooks");
        match fs::create_dir(&dir) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
        if !dir.symlink_metadata()?.is_dir() {
            return Err(invalid());
        }
        Ok(dir.join(format!("{:x}.json", Sha256::digest(case.as_bytes()))))
    }

    pub fn load_io(root: &Path, case: &str) -> io::Result<Self> {
        let path = Self::path(root, case)?;
        match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Self {
                    version: NOTEBOOK_VERSION,
                    case: case.into(),
                    entries: vec![],
                });
            }
            Err(e) => return Err(e),
            Ok(m) if !m.is_file() || m.len() > MAX_BYTES => return Err(invalid()),
            Ok(_) => (),
        }
        let mut bytes = Vec::new();
        fs::File::open(path)?
            .take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(invalid());
        }
        let book: Self = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        book.validate(case)?;
        Ok(book)
    }

    /// Atomically replaces the on-disk notebook after checking for concurrent edits.
    ///
    /// Never mutates `self` until atomic replacement succeeds.
    pub fn commit(&mut self, root: &Path, entry: &NotebookEntry, remove: bool) -> io::Result<()> {
        let mut next = self.clone();
        next.entries.retain(|e| e.key() != entry.key());
        if !remove {
            next.entries.push(entry.clone());
        }
        next.validate(&self.case)?;
        let path = Self::path(root, &self.case)?;
        let mut temp = tempfile::NamedTempFile::new_in(path.parent().ok_or_else(invalid)?)?;
        let bytes = serde_json::to_vec(&next).map_err(|_| invalid())?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(invalid());
        }
        temp.write_all(&bytes)?;
        temp.as_file().sync_all()?;
        if Self::load_io(root, &self.case)? != *self {
            return Err(io::Error::other(
                "Notebook changed on disk; reopen before editing",
            ));
        }
        temp.persist(path).map_err(|e| e.error)?;
        *self = next;
        Ok(())
    }

    /// Formats entries as `(reference, title, note)` tuples for HTML report generation.
    pub fn formatted_entries(&self) -> Vec<(String, String, String)> {
        self.entries
            .iter()
            .map(|e| {
                (
                    format!("Source: {} · {} · ID: {}", e.source, e.kind, e.id),
                    e.title.clone(),
                    e.note.clone(),
                )
            })
            .collect()
    }
}

pub fn load(data_dir: &Path, case_id: &str) -> Result<NotebookBook, String> {
    NotebookBook::load_io(data_dir, case_id).map_err(|e| e.to_string())
}

pub fn upsert(
    data_dir: &Path,
    case_id: &str,
    entry: NotebookEntry,
) -> Result<NotebookBook, String> {
    let mut book = NotebookBook::load_io(data_dir, case_id).map_err(|e| e.to_string())?;
    book.commit(data_dir, &entry, false)
        .map_err(|e| e.to_string())?;
    Ok(book)
}

pub fn remove(
    data_dir: &Path,
    case_id: &str,
    source: &str,
    kind: &str,
    id: &str,
) -> Result<NotebookBook, String> {
    if !valid_id(source) || !valid_id(kind) || !valid_id(id) {
        return Err(invalid().to_string());
    }
    let mut book = NotebookBook::load_io(data_dir, case_id).map_err(|e| e.to_string())?;
    let key_entry = NotebookEntry {
        source: source.to_owned(),
        kind: kind.to_owned(),
        id: id.to_owned(),
        title: String::new(),
        note: String::new(),
    };
    book.commit(data_dir, &key_entry, true)
        .map_err(|e| e.to_string())?;
    Ok(book)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> NotebookEntry {
        NotebookEntry {
            source: "source-a".into(),
            kind: "file".into(),
            id: "42".into(),
            title: "Document".into(),
            note: "Review\nnext week".into(),
        }
    }

    #[test]
    fn isolated_restart_edit_and_remove() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut a = NotebookBook::load_io(root, "../a").unwrap();
        let mut item = entry();
        a.commit(root, &item, false).unwrap();
        assert_eq!(NotebookBook::load_io(root, "../a").unwrap(), a);
        assert!(NotebookBook::load_io(root, "b").unwrap().entries.is_empty());
        item.note = "Updated".into();
        a.commit(root, &item, false).unwrap();
        item.source = "source-b".into();
        a.commit(root, &item, false).unwrap();
        assert_eq!(a.entries.len(), 2);
        a.commit(root, &item, true).unwrap();
        assert_eq!(
            NotebookBook::load_io(root, "../a").unwrap().entries[0].note,
            "Updated"
        );
    }

    #[test]
    fn wrong_case_corruption_and_failed_save_leave_state_intact() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut a = NotebookBook::load_io(root, "a").unwrap();
        let mut stale = a.clone();
        a.commit(root, &entry(), false).unwrap();
        assert!(stale.commit(root, &entry(), true).is_err());
        assert!(stale.entries.is_empty());
        let other = NotebookBook::path(root, "b").unwrap();
        fs::copy(NotebookBook::path(root, "a").unwrap(), &other).unwrap();
        assert!(NotebookBook::load_io(root, "b").is_err());
        fs::write(&other, b"{").unwrap();
        assert!(NotebookBook::load_io(root, "b").is_err());
        let mut large = entry();
        large.note = "x".repeat(MAX_NOTE + 1);
        assert!(a.commit(root, &large, false).is_err());
        assert_eq!(a.entries, vec![entry()]);
    }

    #[test]
    fn public_load_upsert_remove_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let empty = load(root, "case-1").unwrap();
        assert!(empty.entries.is_empty());
        let saved = upsert(root, "case-1", entry()).unwrap();
        assert_eq!(saved.entries.len(), 1);
        let after_remove = remove(root, "case-1", "source-a", "file", "42").unwrap();
        assert!(after_remove.entries.is_empty());
    }
}
