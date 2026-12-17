//! A bounded, local query language. Expressions never become SQL or regexes.
use super::Item;
use eframe::egui;
use martyrdom_workbench::investigation::query::{Expr, parse};
use std::time::{Duration, Instant};

type Parsed<T> = Result<T, &'static str>;

#[derive(Default)]
pub(super) struct View {
    input: String,
    compiled: Option<Parsed<Expr>>,
    key: (usize, usize),
    scanned: usize,
    hits: Vec<usize>,
}
impl View {
    pub(super) fn show(&mut self, ui: &mut egui::Ui, rows: &[Item]) -> Option<usize> {
        let changed = ui
            .horizontal(|ui| {
                let changed = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.input)
                            .desired_width((ui.available_width() - 65.).max(80.))
                            .char_limit(1024)
                            .hint_text("extension:pdf AND size:>1MB"),
                    )
                    .changed();
                if ui.button("Clear").clicked() {
                    self.input.clear();
                    true
                } else {
                    changed
                }
            })
            .inner;
        ui.collapsing("Query syntax",|ui|{
            ui.label("Case-insensitive substrings: id, source (ID), type / kind / event, title, text, path, hash, browser, attr.key (exact key). Exact extension. has:key checks for a non-null lowercase attribute. Dates are inclusive UTC days.");
            ui.label("Use quotes for phrases. NOT, AND (or spaces), OR in decreasing precedence.");
            ui.monospace("(extension:pdf OR title:\"annual report\") NOT deleted:true\ntype:web.download date:2025-01-01..2025-12-31\nsize:>=512KiB AND attr.status:pending");
        });
        let key = (rows.as_ptr() as usize, rows.len());
        if changed || self.compiled.is_none() || self.key != key {
            self.compiled = Some(parse(&self.input));
            self.key = key;
            self.scanned = 0;
            self.hits.clear()
        }
        let expr = match self.compiled.as_ref()? {
            Err(message) => {
                ui.colored_label(ui.visuals().error_fg_color, *message);
                return None;
            }
            Ok(e) => e,
        };
        let started = Instant::now();
        for i in self.scanned..(self.scanned + 2048).min(rows.len()) {
            if expr.matches(&rows[i]) {
                self.hits.push(i)
            }
            self.scanned = i + 1;
            if started.elapsed() >= Duration::from_millis(4) {
                break;
            }
        }
        if self.scanned < rows.len() {
            ui.ctx().request_repaint()
        }
        ui.label(format!(
            "{} matches · {} of {} rows examined",
            self.hits.len(),
            self.scanned,
            rows.len()
        ));
        let mut clicked = None;
        egui::ScrollArea::vertical()
            .id_salt(("investigation_query", &self.input))
            .show_rows(ui, 24., self.hits.len(), |ui, visible| {
                for &i in &self.hits[visible] {
                    let r = &rows[i];
                    let label = format!(
                        "{:.60} · {:.128} · {:.64} · {:.128}",
                        r.kind, r.title, r.source, r.path
                    );
                    if ui
                        .add_sized(
                            [ui.available_width(), 24.],
                            egui::Button::new(label).truncate(),
                        )
                        .on_hover_text(format!("{:.64} · {:.64}\n{:.256}", r.id, r.time, r.text))
                        .clicked()
                    {
                        clicked = Some(i)
                    }
                }
            });
        clicked
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Item {
        Item {
            title: "Annual Report".into(),
            source: "device A".into(),
            path: r"C:\Report.PDF".into(),
            time: "2026-01-01T00:15:00+01:00".into(),
            size: Some(1024),
            attrs: serde_json::json!({"stateCode":12}),
            ..Default::default()
        }
    }
    #[test]
    fn precedence_and_phrases() {
        let row = sample();
        assert!(parse("annual OR absent AND absent").unwrap().matches(&row));
        assert!(
            !parse("(annual OR absent) AND absent")
                .unwrap()
                .matches(&row)
        );
        assert!(
            parse("source:\"device A\" title:\"annual report\" NOT deleted:true attr.stateCode:12")
                .unwrap()
                .matches(&row)
        );
    }
    #[test]
    fn typed_fields() {
        let row = sample();
        assert!(
            parse("size:>=1KiB size:>1KB extension:pdf date:2025-11-01..2025-12-31")
                .unwrap()
                .matches(&row)
        );
        assert!(
            !parse("date:2026-01-01 OR size:>1KiB")
                .unwrap()
                .matches(&row)
        );
        assert!(!parse("size:0").unwrap().matches(&Item::default()));
    }
    #[test]
    fn rejects_invalid_or_costly_input() {
        for bad in [
            "bad:value",
            "(foo",
            "foo OR",
            "()",
            "x)",
            "\"no",
            "size:18446744073709551615GB",
            "date:2025-02-29",
            "deleted:yes",
            "foo AND OR bar",
        ] {
            assert!(parse(bad).is_err(), "{bad}")
        }
        assert!(parse(&"x ".repeat(100)).is_err());
        assert!(parse(&format!("{}x", "NOT ".repeat(14))).is_err());
    }
}
