//! One-hop evidence graph. A value node represents a recorded field, never a person.
use super::Item;
use eframe::egui;
#[cfg(test)]
use martyrdom_workbench::investigation::graph::digest;
use martyrdom_workbench::investigation::graph::{
    FIELDS, caption, field_value as value, matches_query, same_scope, scope,
};

#[derive(Default)]
pub(super) struct View {
    search: String,
    focus: Option<(String, String)>,
    field: Option<&'static str>,
    page: usize,
}

impl View {
    fn center(&mut self, r: &Item) {
        self.focus = Some((r.source.clone(), r.id.clone()));
        self.field = None;
        self.page = 0;
    }
    pub(super) fn show(&mut self, ui: &mut egui::Ui, rows: &[Item]) -> Option<usize> {
        const LIMIT: usize = 20_000;
        const PAGE: usize = 8;
        ui.weak("Edges mean matching recorded fields, not ownership or contact. Digest and email can span sources. File IDs are source-local; other IDs require the same source, parser and file.");
        if rows.len() > LIMIT {
            ui.label("Partial graph: first 20,000 records only.");
        }
        let rows = &rows[..rows.len().min(LIMIT)];
        ui.horizontal_wrapped(|ui| {
            if ui.button("Choose record").clicked() {
                self.focus = None;
            }
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text("Title, type, source or identifier")
                        .char_limit(128),
                )
                .changed()
            {
                self.focus = None;
            }
        });
        let anchor = self.focus.as_ref().and_then(|(source, id)| {
            rows.iter()
                .enumerate()
                .find(|(_, r)| r.source == *source && r.id == *id)
        });
        let Some((idx, r)) = anchor else {
            let needle = self.search.trim().to_lowercase();
            let mut clicked = None;
            ui.weak("Select a starting record. First 100 matches shown.");
            egui::ScrollArea::vertical()
                .id_salt("graph_search")
                .show(ui, |ui| {
                    for (i, row) in rows
                        .iter()
                        .enumerate()
                        .filter(|(_, r)| matches_query(r, &needle))
                        .take(100)
                    {
                        let title = caption(row);
                        if ui
                            .add(egui::Button::new(&title).truncate())
                            .on_hover_text(&title)
                            .clicked()
                        {
                            self.center(row);
                            clicked = Some(i);
                        }
                    }
                });
            return clicked;
        };
        let mut clicked = None;
        if ui.link(caption(r)).clicked() {
            clicked = Some(idx);
        }
        let keys: Vec<_> = ["digest", "file"]
            .into_iter()
            .chain(FIELDS)
            .filter_map(|k| Some((k, value(r, k)?)))
            .collect();
        if keys.is_empty() {
            ui.label("No supported identifiers with sufficient scope on this record.");
            return clicked;
        }
        ui.horizontal_wrapped(|ui| {
            for (k, v) in &keys {
                if ui
                    .selectable_label(self.field == Some(*k), *k)
                    .on_hover_text(v.as_str())
                    .clicked()
                {
                    self.field = Some(*k);
                    self.page = 0;
                }
            }
        });
        let Some((key, v)) = keys.iter().find(|(k, _)| self.field == Some(*k)) else {
            ui.label("Choose a field to expand its edges.");
            return clicked;
        };
        let matches: Vec<_> = rows
            .iter()
            .enumerate()
            .filter(|(i, x)| {
                *i != idx
                    && same_scope(key, scope(r), scope(x))
                    && value(x, key).as_ref() == Some(v)
            })
            .collect();
        let last = matches.len().saturating_sub(1) / PAGE;
        self.page = self.page.min(last);
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "{} other records · page {} of {}",
                matches.len(),
                self.page + 1,
                last + 1
            ));
            if ui
                .add_enabled(self.page > 0, egui::Button::new("Previous"))
                .clicked()
            {
                self.page -= 1;
            }
            if ui
                .add_enabled(self.page < last, egui::Button::new("Next"))
                .clicked()
            {
                self.page += 1;
            }
        });
        ui.label(format!("{key}: {v}"));
        if matches.is_empty() {
            return clicked;
        }
        ui.weak("Select a connected record to inspect it and re-center the graph.");
        egui::ScrollArea::vertical()
            .id_salt("graph_edges")
            .show(ui, |ui| {
                let visible = matches.iter().skip(self.page * PAGE).take(PAGE);
                let width = ui.available_width().max(120.);
                let (rect, _) = ui.allocate_exact_size(
                    egui::vec2(width, visible.len() as f32 * 36.),
                    egui::Sense::hover(),
                );
                let root = egui::Rect::from_center_size(
                    egui::pos2(rect.left() + width * 0.15, rect.center().y),
                    egui::vec2(width * 0.30, 30.),
                );
                if ui
                    .put(root, egui::Button::new(*key).truncate())
                    .on_hover_text(v.as_str())
                    .clicked()
                {
                    clicked = Some(idx);
                }
                for (n, &(i, x)) in visible.enumerate() {
                    let node = egui::Rect::from_min_size(
                        egui::pos2(rect.left() + width * 0.42, rect.top() + n as f32 * 36. + 3.),
                        egui::vec2(width * 0.58, 30.),
                    );
                    ui.painter().line_segment(
                        [root.right_center(), node.left_center()],
                        egui::Stroke::new(1.5, ui.visuals().hyperlink_color),
                    );
                    let name = caption(x);
                    if ui
                        .put(node, egui::Button::new(&name).truncate())
                        .on_hover_text(&name)
                        .clicked()
                    {
                        self.center(x);
                        clicked = Some(i);
                    }
                }
            });
        clicked
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope_is_field_specific() {
        let a = ("src", "chat", "db");
        let b = ("src", "other", "db");
        let c = ("copy", "chat", "db");
        assert!(!same_scope("sender_id", a, b));
        assert!(!same_scope("conversation_id", a, ("src", "chat", "db2")));
        assert!(same_scope("file", a, b));
        assert!(!same_scope("file", a, c));
        assert!(same_scope("digest", a, c));
    }
    #[test]
    fn digest_excludes_placeholders() {
        assert_eq!(digest(&"AB".repeat(32)), Some("ab".repeat(32)));
        for v in ["0".repeat(64), "g".repeat(64), "ab".repeat(8)] {
            assert!(digest(&v).is_none());
        }
    }
}
