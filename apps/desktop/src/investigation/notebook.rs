//! Examiner-authored annotations live outside both evidence and UI preferences.
use eframe::egui;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const MAX_BYTES: u64 = 4 * 1024 * 1024;
const MAX_NOTE: usize = 8192;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    source: String,
    kind: String,
    id: String,
    title: String,
    note: String,
}

impl Entry {
    fn key(&self) -> (&str, &str, &str) {
        (&self.source, &self.kind, &self.id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Book {
    version: u8,
    case: String,
    entries: Vec<Entry>,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid notebook or limit exceeded",
    )
}

fn valid_id(id: &str) -> bool {
    !id.trim().is_empty() && id.len() <= 512 && !id.chars().any(char::is_control)
}

impl Book {
    fn validate(&self, case: &str) -> io::Result<()> {
        if self.version != 1 || self.case != case || !valid_id(case) || self.entries.len() > 4096 {
            return Err(invalid());
        }
        let mut keys = HashSet::new();
        for e in &self.entries {
            if !keys.insert(e.key())
                || !valid_id(&e.id)
                || !valid_id(&e.kind)
                || !valid_id(&e.source)
                || e.title.chars().count() > 256
                || e.note.chars().count() > MAX_NOTE
            {
                return Err(invalid());
            }
        }
        Ok(())
    }

    fn path(root: &Path, case: &str) -> io::Result<PathBuf> {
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

    fn load(root: &Path, case: &str) -> io::Result<Self> {
        let path = Self::path(root, case)?;
        match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Self {
                    version: 1,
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

    // Never publish a draft to reports until the atomic replacement succeeds.
    fn commit(&mut self, root: &Path, entry: &Entry, remove: bool) -> io::Result<()> {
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
        if Self::load(root, &self.case)? != *self {
            return Err(io::Error::other(
                "Notebook changed on disk; reopen before editing",
            ));
        }
        temp.persist(path).map_err(|e| e.error)?;
        *self = next;
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Notebook {
    attempted: Option<String>,
    store: Option<(PathBuf, Book)>,
    draft: Option<Entry>,
    confirm_remove: bool,
    error: Option<String>,
}

impl Notebook {
    pub(super) fn ensure_case(&mut self, case: &str) -> bool {
        if self.attempted.as_deref() != Some(case) {
            *self = Self {
                attempted: Some(case.into()),
                ..Self::default()
            };
            if let Ok(config) = crate::desktop_config()
                && let Ok(book) = Book::load(&config.data_dir, case)
            {
                self.store = Some((config.data_dir, book));
            }
        }
        self.store.is_some()
    }

    pub(super) fn entries(&self) -> Vec<(String, String, String)> {
        let Some((_, book)) = &self.store else {
            return vec![];
        };
        book.entries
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

    pub(super) fn show(&mut self, ui: &mut egui::Ui, case: &str, selected: Option<&super::Item>) {
        if !self.ensure_case(case) {
            ui.colored_label(
                ui.visuals().error_fg_color,
                "Cannot load this notebook. Check workspace permissions and notebook format.",
            );
            if ui.button("Retry").clicked() {
                self.attempted = None;
            }
            return;
        }
        let Some((root, book)) = &mut self.store else {
            return;
        };
        ui.weak("Saved locally in this workspace. Save edits before changing cases.");
        if let Some(error) = &self.error {
            ui.colored_label(ui.visuals().error_fg_color, error);
        }
        if let Some(draft) = &mut self.draft {
            let existing = book.entries.iter().any(|e| e.key() == draft.key());
            ui.label(format!(
                "{} · source {} · ID {}",
                draft.kind, draft.source, draft.id
            ));
            let mut save = false;
            let mut remove = false;
            let mut cancel = false;
            ui.push_id(
                (
                    case,
                    draft.source.clone(),
                    draft.kind.clone(),
                    draft.id.clone(),
                ),
                |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut draft.title)
                            .char_limit(256)
                            .hint_text("Bookmark title"),
                    );
                    egui::ScrollArea::vertical()
                        .max_height(150.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut draft.note)
                                    .char_limit(MAX_NOTE)
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(4)
                                    .hint_text("Investigator note (optional)"),
                            );
                        });
                    ui.horizontal_wrapped(|ui| {
                        save = ui
                            .button(if existing {
                                "Save changes"
                            } else {
                                "Save bookmark"
                            })
                            .clicked();
                        cancel = ui.button("Cancel").clicked();
                        if self.confirm_remove {
                            remove = ui.button("Confirm removal of bookmark and note").clicked();
                        } else if existing && ui.button("Remove").clicked() {
                            self.confirm_remove = true;
                        }
                    });
                },
            );
            if save || remove {
                if let Err(e) = book.commit(root, draft, remove) {
                    self.error = Some(format!("Not saved: {e}"));
                    return;
                }
            }
            if save || remove || cancel {
                self.draft = None;
                self.confirm_remove = false;
                self.error = None;
            }
            return;
        }
        if let Some(item) = selected {
            let existing = book
                .entries
                .iter()
                .find(|e| e.key() == (item.source.as_str(), item.kind.as_str(), item.id.as_str()));
            ui.label(format!("Selected: {} · {}", item.kind, item.id));
            if ui
                .button(if existing.is_some() {
                    "Edit selected bookmark"
                } else {
                    "Bookmark selected evidence"
                })
                .clicked()
            {
                self.draft = Some(existing.cloned().unwrap_or_else(|| Entry {
                    source: item.source.clone(),
                    kind: item.kind.clone(),
                    id: item.id.clone(),
                    title: item.title.chars().take(256).collect(),
                    note: String::new(),
                }));
            }
        } else {
            ui.label("Select a file or artifact to add a bookmark.");
        }
        ui.separator();
        ui.strong(format!("Saved bookmarks ({})", book.entries.len()));
        let height = ui.spacing().interact_size.y;
        egui::ScrollArea::vertical().show_rows(ui, height, book.entries.len(), |ui, range| {
            for i in range {
                let e = &book.entries[book.entries.len() - 1 - i];
                let title = format!("{} · {} · {} · {}", e.title, e.kind, e.source, e.id);
                if ui
                    .add(egui::Button::new(title).truncate())
                    .on_hover_text(&e.note)
                    .clicked()
                {
                    self.draft = Some(e.clone());
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> Entry {
        Entry {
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
        let mut a = Book::load(root, "../a").unwrap();
        let mut item = entry();
        a.commit(root, &item, false).unwrap();
        assert_eq!(Book::load(root, "../a").unwrap(), a);
        assert!(Book::load(root, "b").unwrap().entries.is_empty());
        item.note = "Updated".into();
        a.commit(root, &item, false).unwrap();
        item.source = "source-b".into();
        a.commit(root, &item, false).unwrap();
        assert_eq!(a.entries.len(), 2);
        a.commit(root, &item, true).unwrap();
        assert_eq!(Book::load(root, "../a").unwrap().entries[0].note, "Updated");
    }

    #[test]
    fn wrong_case_corruption_and_failed_save_leave_state_intact() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut a = Book::load(root, "a").unwrap();
        let mut stale = a.clone();
        a.commit(root, &entry(), false).unwrap();
        assert!(stale.commit(root, &entry(), true).is_err());
        assert!(stale.entries.is_empty());
        let other = Book::path(root, "b").unwrap();
        fs::copy(Book::path(root, "a").unwrap(), &other).unwrap();
        assert!(Book::load(root, "b").is_err());
        fs::write(&other, b"{").unwrap();
        assert!(Book::load(root, "b").is_err());
        let mut large = entry();
        large.note = "x".repeat(MAX_NOTE + 1);
        assert!(a.commit(root, &large, false).is_err());
        assert_eq!(a.entries, vec![entry()]);
    }
}
