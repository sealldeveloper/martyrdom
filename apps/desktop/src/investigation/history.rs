//! Browse indexed historical evidence, not a synthetic reconstruction of a mounted volume.
use super::Item;
use eframe::egui;
use serde_json::Value;
use std::cmp::Reverse;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Category {
    Version,
    Deleted,
    Metadata,
    File,
}

#[derive(Default)]
pub(super) struct View {
    category: Option<Category>,
    search: String,
    focus: Option<(String, String)>,
    newest: bool,
}

fn classify(kind: &str, deleted: bool, a: &Value) -> Option<Category> {
    use Category::*;
    Some(match kind {
        "file" if deleted => Deleted,
        "file" => File,
        "os.deleted_item" | "file.deleted_recovery" => Deleted,
        "fs.usn_record" if a["lifecycle"]["fileDeleteReasonPresent"] == true => Deleted,
        "editor.version"
        | "editor.snapshot"
        | "editor.backup"
        | "office.recovery"
        | "pdf.revision"
        | "file.resident_recovery" => Version,
        "fs.mft_record"
        | "fs.log_transaction"
        | "fs.usn_record"
        | "vss.snapshot"
        | "vss.preserved_block" => Metadata,
        _ => return None,
    })
}

// Never use a USN journal's own path as the path of a deleted object.
fn subject<'a>(kind: &str, path: &'a str, a: &'a Value) -> Option<&'a str> {
    let field = |key: &str| a.get(key)?.as_str().filter(|s| !s.is_empty());
    match kind {
        "file" | "pdf.revision" => (!path.is_empty()).then_some(path),
        "editor.version" | "editor.snapshot" | "editor.backup" => {
            field("resource").or_else(|| field("version_path"))
        }
        "os.deleted_item" | "file.deleted_recovery" | "file.resident_recovery" => {
            field("original_path").or_else(|| field("originalPath"))
        }
        _ => None,
    }
}

fn hint(r: &Item) -> Option<&str> {
    match r.kind.as_str() {
        "fs.usn_record" => r.attrs["filename"].as_str(),
        "fs.mft_record" => r.attrs["fileNames"][0]["filename"].as_str(),
        "office.recovery" => r.attrs["filename_hint"].as_str(),
        "vss.snapshot" | "vss.preserved_block" => r.attrs["store_id_le"].as_str(),
        _ => None,
    }
}

fn stamp(time: &str) -> Option<chrono::DateTime<chrono::FixedOffset>> {
    chrono::DateTime::parse_from_rfc3339(time).ok()
}

impl View {
    pub(super) fn show(&mut self, ui: &mut egui::Ui, rows: &[Item]) -> Option<usize> {
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.category, None, "All");
            for (category, label) in [
                (Category::Version, "Versions & recovery"),
                (Category::Deleted, "Deletion evidence"),
                (Category::Metadata, "Metadata"),
                (Category::File, "Other files"),
            ] {
                ui.selectable_value(&mut self.category, Some(category), label);
            }
            ui.checkbox(&mut self.newest, "Newest first");
        });
        ui.add(
            egui::TextEdit::singleline(&mut self.search)
                .hint_text("Path, name, source, version path or record type")
                .desired_width(f32::INFINITY),
        );
        if let Some((source, path)) = &self.focus {
            let clear = ui
                .horizontal(|ui| {
                    let clear = ui.button("Clear focus").clicked();
                    ui.add(egui::Label::new(format!("{source} · {path}")).truncate());
                    clear
                })
                .inner;
            if clear {
                self.focus = None;
            }
        }
        ui.weak("Focus compares exact paths within one source, not file identity. Names alone are hints. Snapshot metadata does not imply recoverable contents.");
        let needle = self.search.trim().to_lowercase();
        let mut hits = Vec::new();
        for (i, r) in rows.iter().enumerate() {
            let Some(category) = classify(&r.kind, r.deleted, &r.attrs) else {
                continue;
            };
            if self.category.is_some_and(|c| c != category) {
                continue;
            }
            let path = subject(&r.kind, &r.path, &r.attrs);
            if let Some((src, p)) = &self.focus
                && (&r.source != src || path != Some(p.as_str()))
            {
                continue;
            }
            if !needle.is_empty()
                && ![
                    path.unwrap_or_default(),
                    hint(r).unwrap_or_default(),
                    &r.title,
                    &r.path,
                    &r.source,
                    &r.kind,
                    r.attrs["version_path"].as_str().unwrap_or_default(),
                ]
                .iter()
                .any(|s| s.to_lowercase().contains(&needle))
            {
                continue;
            }
            hits.push(i);
        }
        if self.newest {
            hits.sort_by_cached_key(|&i| Reverse(stamp(&rows[i].time)));
        } else {
            hits.sort_unstable_by_key(|&i| {
                let r = &rows[i];
                (
                    &r.source,
                    subject(&r.kind, &r.path, &r.attrs)
                        .or_else(|| hint(r))
                        .unwrap_or(&r.title),
                    r.attrs["revision"].as_u64(),
                    i,
                )
            });
        }
        ui.label(format!(
            "{} indexed records · {}",
            hits.len(),
            if self.newest {
                "unknown times last"
            } else {
                "by source, path or hint, then revision"
            }
        ));
        let mut clicked = None;
        egui::ScrollArea::vertical()
            .id_salt("indexed-history")
            .show_rows(ui, 26., hits.len(), |ui, range| {
                for n in range {
                    let i = hits[n];
                    let r = &rows[i];
                    let path = subject(&r.kind, &r.path, &r.attrs);
                    let time = if r.time.is_empty() {
                        "Undated"
                    } else {
                        &r.time
                    };
                    let detail = match r.kind.as_str() {
                        "pdf.revision" => format!("revision {}", r.attrs["revision"]),
                        "file" if r.deleted => "deleted file".into(),
                        "file" => r
                            .size
                            .map_or_else(|| "file".into(), |size| format!("{size} B")),
                        "fs.mft_record" if r.attrs["inUse"] == false => "unused MFT entry".into(),
                        "fs.usn_record"
                            if r.attrs["lifecycle"]["fileDeleteReasonPresent"] == true =>
                        {
                            "USN delete flag".into()
                        }
                        _ => r.kind.clone(),
                    };
                    let name = path.or_else(|| hint(r)).unwrap_or(&r.title);
                    let text = format!("{time} · {detail} · {name} · {}", r.source);
                    ui.horizontal(|ui| {
                        if let Some(p) = path
                            && self.focus.is_none()
                            && ui.small_button("Focus").clicked()
                        {
                            self.focus = Some((r.source.clone(), p.to_owned()));
                            self.category = None;
                            self.search.clear();
                        }
                        if ui
                            .add(egui::Button::selectable(false, &text).truncate())
                            .on_hover_text(format!(
                                "{text}\n{} · {}\n{}",
                                r.kind,
                                r.id,
                                r.attrs["version_path"].as_str().unwrap_or(&r.path)
                            ))
                            .clicked()
                        {
                            clicked = Some(i);
                        }
                    });
                }
            });
        clicked
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn distinguishes_deletion_from_unused_metadata() {
        assert_eq!(
            classify("file", true, &Value::Null),
            Some(Category::Deleted)
        );
        assert_eq!(
            classify(
                "fs.usn_record",
                false,
                &json!({"lifecycle":{"fileDeleteReasonPresent":true}})
            ),
            Some(Category::Deleted)
        );
        assert_eq!(
            classify("fs.mft_record", false, &json!({"inUse":false})),
            Some(Category::Metadata)
        );
        assert_eq!(classify("web.history", true, &Value::Null), None);
    }

    #[test]
    fn subject_is_not_container_or_name_hint() {
        assert_eq!(
            subject("fs.usn_record", "$J", &json!({"filename":"a"})),
            None
        );
        assert_eq!(
            subject(
                "editor.version",
                "entries.json",
                &json!({"resource":"file:///a","version_path":"copy"})
            ),
            Some("file:///a")
        );
        assert_eq!(
            subject("os.deleted_item", "$I", &json!({"original_path":"D:/a"})),
            Some("D:/a")
        );
    }

    #[test]
    fn newest_sort_respects_offsets_and_missing_dates() {
        assert!(stamp("2025-01-01T10:00:00+04:00") < stamp("2025-01-01T08:00:00Z"));
        assert!(stamp("").is_none());
    }
}
