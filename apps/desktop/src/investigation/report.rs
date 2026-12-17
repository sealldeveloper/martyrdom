use super::{Snapshot, egui, notebook::Notebook};
use std::io::Write;
#[derive(Default)]
pub(super) struct Builder {
    title: String,
    author: String,
    summary: String,
    notes: bool,
    status: String,
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
impl Builder {
    fn html(&self, case: &str, entries: &[(String, String, String)], partial: bool) -> String {
        let title = if self.title.is_empty() {
            "Investigation report"
        } else {
            &self.title
        };
        let mut text = format!(
            "<!doctype html><meta charset=utf-8><meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>{}</title><style>body{{max-width:52rem;margin:3rem auto;font:16px/1.5 sans-serif;overflow-wrap:anywhere}}article{{border-top:1px solid #888;break-inside:avoid}}p{{white-space:pre-wrap}}</style><h1>{}</h1><p>Case: {}<br>Examiner: {}</p><p>{}</p><h2>{} saved bookmarks</h2>",
            escape(title),
            escape(title),
            escape(case),
            escape(&self.author),
            escape(&self.summary),
            entries.len()
        );
        if partial {
            text.push_str("<p>Partial case index. This report includes saved bookmarks, not a complete evidence inventory.</p>")
        }
        for (reference, name, note) in entries {
            text.push_str(&format!(
                "<article><h3>{}</h3><p>{}</p>",
                escape(name),
                escape(reference)
            ));
            if self.notes {
                text.push_str(&format!("<p>{}</p>", escape(note)))
            }
            text.push_str("</article>")
        }
        text
    }
    pub(super) fn show(&mut self, ui: &mut egui::Ui, case: &str, book: &Notebook, s: &Snapshot) {
        let rows = book.entries();
        ui.label("Report title");
        ui.text_edit_singleline(&mut self.title);
        ui.label("Examiner");
        ui.text_edit_singleline(&mut self.author);
        ui.label("Summary");
        ui.text_edit_multiline(&mut self.summary);
        ui.checkbox(&mut self.notes, "Include saved investigator notes");
        ui.label(format!(
            "{} saved bookmarks · Export contains evidence identifiers",
            rows.len()
        ));
        if ui.button("Save HTML report…").clicked()
            && let Some(path) = rfd::FileDialog::new()
                .add_filter("HTML", &["html"])
                .set_file_name("investigation.html")
                .save_file()
        {
            let result = (|| -> std::io::Result<()> {
                let mut file = tempfile::NamedTempFile::new_in(
                    path.parent().ok_or(std::io::ErrorKind::InvalidInput)?,
                )?;
                file.write_all(self.html(case, &rows, s.partial).as_bytes())?;
                file.as_file().sync_all()?;
                file.persist_noclobber(&path)?;
                Ok(())
            })();
            self.status = match result {
                Ok(()) => format!("Saved {}", path.display()),
                Err(e) => format!("Report not saved: {e}"),
            }
        }
        ui.label(&self.status);
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (id, title, note) in &rows {
                ui.strong(title);
                ui.label(id);
                if self.notes {
                    ui.label(note);
                }
                ui.separator();
            }
        });
    }
}
#[test]
fn untrusted_text_and_optional_notes() {
    let mut b = Builder::default();
    let e = [("ID".into(), "<script>".into(), "private".into())];
    let html = b.html("sample", &e, true);
    assert!(html.contains("&lt;script&gt;") && !html.contains("private"));
    b.notes = true;
    assert!(b.html("sample", &e, false).contains("private"))
}
