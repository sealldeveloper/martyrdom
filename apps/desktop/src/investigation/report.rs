use super::{Snapshot, egui, notebook::Notebook};
use martyrdom_workbench::investigation::report::{
    ReportOptions, render_html_from_entries, write_html_noclobber,
};

#[derive(Default)]
pub(super) struct Builder {
    title: String,
    author: String,
    summary: String,
    notes: bool,
    status: String,
}

impl Builder {
    fn html(&self, case: &str, entries: &[(String, String, String)], partial: bool) -> String {
        render_html_from_entries(
            case,
            entries,
            &ReportOptions {
                title: self.title.clone(),
                author: self.author.clone(),
                summary: self.summary.clone(),
                include_notes: self.notes,
                partial,
            },
        )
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
            let html = self.html(case, &rows, s.partial);
            self.status = match write_html_noclobber(&path, &html) {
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
