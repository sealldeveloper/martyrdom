//! Examiner-authored annotations live outside both evidence and UI preferences.
use eframe::egui;
use martyrdom_workbench::investigation::notebook::{
    MAX_NOTE, NotebookBook as Book, NotebookEntry as Entry,
};
use std::path::PathBuf;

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
                && let Ok(book) = Book::load_io(&config.data_dir, case)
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
        book.formatted_entries()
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
    use std::fs;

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
        let mut a = Book::load_io(root, "../a").unwrap();
        let mut item = entry();
        a.commit(root, &item, false).unwrap();
        assert_eq!(Book::load_io(root, "../a").unwrap(), a);
        assert!(Book::load_io(root, "b").unwrap().entries.is_empty());
        item.note = "Updated".into();
        a.commit(root, &item, false).unwrap();
        item.source = "source-b".into();
        a.commit(root, &item, false).unwrap();
        assert_eq!(a.entries.len(), 2);
        a.commit(root, &item, true).unwrap();
        assert_eq!(
            Book::load_io(root, "../a").unwrap().entries[0].note,
            "Updated"
        );
    }

    #[test]
    fn wrong_case_corruption_and_failed_save_leave_state_intact() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut a = Book::load_io(root, "a").unwrap();
        let mut stale = a.clone();
        a.commit(root, &entry(), false).unwrap();
        assert!(stale.commit(root, &entry(), true).is_err());
        assert!(stale.entries.is_empty());
        let other = Book::path(root, "b").unwrap();
        fs::copy(Book::path(root, "a").unwrap(), &other).unwrap();
        assert!(Book::load_io(root, "b").is_err());
        fs::write(&other, b"{").unwrap();
        assert!(Book::load_io(root, "b").is_err());
        let mut large = entry();
        large.note = "x".repeat(MAX_NOTE + 1);
        assert!(a.commit(root, &large, false).is_err());
        assert_eq!(a.entries, vec![entry()]);
    }
}
