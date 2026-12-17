//! Compare indexed worker fingerprints; never load image bytes on the UI thread.
use super::Item;
use eframe::egui;
use serde_json::Value;

pub(super) struct View {
    reference: Option<(String, String)>,
    filter: String,
    metric: &'static str,
    limit: u32,
    other_sources: bool,
}

impl Default for View {
    fn default() -> Self {
        Self {
            reference: None,
            filter: String::new(),
            metric: "phash",
            limit: 10,
            other_sources: false,
        }
    }
}

fn fingerprint(attrs: &Value, metric: &str) -> Option<u64> {
    if attrs["algorithm"] != "triangle-gray-dct32-v1" {
        return None;
    }
    let hex = attrs[metric].as_str()?;
    if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn rank(images: &[(usize, u64)], reference: (usize, u64), limit: u32) -> Vec<(u32, usize)> {
    let mut hits = Vec::new();
    for &(i, bits) in images {
        let distance = (bits ^ reference.1).count_ones();
        if i != reference.0 && distance <= limit {
            hits.push((distance, i));
        }
    }
    hits.sort_unstable();
    hits
}

fn label(r: &Item) -> String {
    let name = if r.path.is_empty() { &r.title } else { &r.path };
    format!("{name} · {} · {}", r.source, r.id)
}

impl View {
    pub(super) fn show(&mut self, ui: &mut egui::Ui, rows: &[Item]) -> Option<usize> {
        ui.horizontal_wrapped(|ui| {
            for (key, name) in [("phash", "pHash"), ("dhash", "dHash"), ("ahash", "aHash")] {
                ui.selectable_value(&mut self.metric, key, name);
            }
            ui.add(egui::Slider::new(&mut self.limit, 0..=64).text("Max differing bits"));
            ui.checkbox(&mut self.other_sources, "Other sources only");
        });
        let mut skipped = 0;
        let mut images = Vec::new();
        for (i, r) in rows.iter().enumerate() {
            if r.kind != "image.perceptual_hash" {
                continue;
            }
            if let Some(bits) = fingerprint(&r.attrs, self.metric) {
                images.push((i, bits));
            } else {
                skipped += 1;
            }
        }
        ui.weak(format!("{} compatible fingerprints · {skipped} unsupported or malformed. Even zero differing bits does not prove identical files.", images.len()));
        if images.is_empty() {
            ui.label("Run perceptual hashing on the case images and refresh the index.");
            return None;
        }
        let reference = images.iter().copied().find(|&(i, _)| {
            self.reference
                .as_ref()
                .is_some_and(|(source, id)| rows[i].id == *id && rows[i].source == *source)
        });
        let mut clicked = None;
        let Some((index, bits)) = reference else {
            ui.label("Choose a reference image. This filter only narrows the reference list.");
            ui.add(
                egui::TextEdit::singleline(&mut self.filter).hint_text("Path, title, source or ID"),
            );
            let needle = self.filter.trim().to_lowercase();
            if !needle.is_empty() {
                images.retain(|&(i, _)| {
                    let r = &rows[i];
                    [&r.path, &r.title, &r.source, &r.id]
                        .iter()
                        .any(|s| s.to_lowercase().contains(&needle))
                });
            }
            ui.label(format!("{} references", images.len()));
            egui::ScrollArea::vertical()
                .id_salt("hash-reference")
                .show_rows(ui, 24., images.len(), |ui, range| {
                    for n in range {
                        let i = images[n].0;
                        let r = &rows[i];
                        if ui
                            .add(egui::Button::selectable(false, label(r)).truncate())
                            .clicked()
                        {
                            self.reference = Some((r.source.clone(), r.id.clone()));
                            clicked = Some(i);
                        }
                    }
                });
            return clicked;
        };
        let r = &rows[index];
        ui.horizontal(|ui| {
            if ui.button("Change reference").clicked() {
                self.reference = None;
            }
            if ui
                .add(egui::Button::selectable(true, label(r)).truncate())
                .clicked()
            {
                clicked = Some(index);
            }
        });
        if self.other_sources {
            images.retain(|&(i, _)| rows[i].source != r.source);
        }
        let hits = rank(&images, (index, bits), self.limit);
        ui.label(format!(
            "{} candidates · reference {bits:016x} · closest first",
            hits.len()
        ));
        egui::ScrollArea::vertical()
            .id_salt(("hash-results", index))
            .show_rows(ui, 24., hits.len(), |ui, range| {
                for n in range {
                    let (distance, i) = hits[n];
                    let candidate = &rows[i];
                    let text = format!(
                        "{distance}/64 · {} · {}",
                        candidate.attrs[self.metric].as_str().unwrap_or_default(),
                        label(candidate)
                    );
                    if ui
                        .add(egui::Button::selectable(false, text).truncate())
                        .clicked()
                    {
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
    use serde_json::json;

    #[test]
    fn strict_worker_format() {
        let mut a = json!({"algorithm":"triangle-gray-dct32-v1","phash":"FFFFFFFFFFFFFFFF","ahash":"+000000000000001"});
        assert_eq!(fingerprint(&a, "phash"), Some(u64::MAX));
        assert_eq!(fingerprint(&a, "ahash"), None);
        assert_eq!(fingerprint(&a, "dhash"), None);
        a["algorithm"] = json!("other");
        assert_eq!(fingerprint(&a, "phash"), None);
    }

    #[test]
    fn keeps_collisions_not_reference_and_preserves_row_indices() {
        let images = [(40, 3), (21, 0), (9, 0), (51, 1), (70, u64::MAX)];
        assert_eq!(rank(&images, (21, 0), 2), vec![(0, 9), (1, 51), (2, 40)]);
        assert_eq!(rank(&images, (21, 0), 0), vec![(0, 9)]);
    }
}
