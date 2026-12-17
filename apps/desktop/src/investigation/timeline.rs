//! UTC timeline over an immutable investigation snapshot. Keep original row indices.
use super::Item;
use chrono::{DateTime, Utc};
use eframe::egui;
use std::ops::Range;

type Event = (DateTime<Utc>, usize);
fn event(time: &str, i: usize) -> Option<Event> {
    let t = DateTime::parse_from_rfc3339(time).ok()?;
    Some((t.with_timezone(&Utc), i))
}

// Half-open buckets, including both endpoints of the observed interval. Partition
// the sorted slice rather than walking the whole timeline on every repaint.
fn buckets(events: &[Event], n: usize) -> Vec<Range<usize>> {
    if events.is_empty() {
        return vec![];
    }
    let start = events[0].0.timestamp_millis();
    let span = events.last().unwrap().0.timestamp_millis() - start + 1;
    let count = n.clamp(1, 64).min(span.try_into().unwrap_or(64));
    let mut left = 0;
    (1..=count)
        .map(|i| {
            let boundary = start + span * i as i64 / count as i64;
            let right = events.partition_point(|e| e.0.timestamp_millis() < boundary);
            let bucket = left..right;
            left = right;
            bucket
        })
        .collect()
}
fn stamp(e: Event) -> String {
    e.0.format("%Y-%m-%d %H:%M:%S%.f").to_string()
}

fn histogram(ui: &mut egui::Ui, events: &[Event]) -> Option<Range<usize>> {
    let width = ui.available_width().max(1.);
    let bins = buckets(events, (width / 15.) as usize);
    let peak = bins.iter().map(Range::len).max()? as f32;
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 76.), egui::Sense::click());
    let step = rect.width() / bins.len() as f32;
    let mut selected = None;
    ui.painter()
        .rect_filled(rect, 3., ui.visuals().faint_bg_color);
    for (i, bin) in bins.into_iter().enumerate() {
        if bin.is_empty() {
            continue;
        }
        let x = rect.left() + i as f32 * step;
        let hovered = response
            .hover_pos()
            .is_some_and(|p| p.x >= x && p.x < x + step);
        let color = if hovered {
            ui.visuals().strong_text_color()
        } else {
            ui.visuals().selection.bg_fill
        };
        let height = ((rect.height() - 3.) * bin.len() as f32 / peak).max(3.);
        ui.painter().rect_filled(
            egui::Rect::from_min_size(
                egui::pos2(x, rect.bottom() - height),
                egui::vec2((step - 2.).max(1.), height),
            ),
            1.,
            color,
        );
        if hovered {
            response.clone().on_hover_text(format!(
                "{} events · UTC\nFirst: {}\nLast: {}",
                bin.len(),
                stamp(events[bin.start]),
                stamp(events[bin.end - 1])
            ));
            if response.clicked() && bin.len() < events.len() {
                selected = Some(bin)
            }
        }
    }
    selected
}

#[derive(Default)]
pub(super) struct View {
    key: (usize, usize),
    scanned: usize,
    events: Vec<Event>,
    zoom: Vec<Range<usize>>,
    newest: bool,
    filter: String,
    missing: usize,
}
impl View {
    pub(super) fn show(&mut self, ui: &mut egui::Ui, rows: &[Item]) -> Option<usize> {
        let key = (rows.as_ptr() as usize, rows.len());
        let changed = ui
            .horizontal_wrapped(|ui| {
                let changed = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.filter)
                            .hint_text("Source or event type")
                            .char_limit(128),
                    )
                    .changed();
                ui.checkbox(&mut self.newest, "Newest first");
                if ui
                    .add_enabled(!self.zoom.is_empty(), egui::Button::new("Zoom out"))
                    .clicked()
                {
                    self.zoom.pop();
                }
                if ui.button("Full range").clicked() {
                    self.zoom.clear()
                }
                changed
            })
            .inner;
        if key != self.key || changed {
            self.key = key;
            self.scanned = 0;
            self.events.clear();
            self.zoom.clear();
            self.missing = 0;
        }
        if self.scanned < rows.len() {
            let needle = self.filter.trim().to_lowercase();
            let stop = (self.scanned + 2048).min(rows.len());
            for (offset, r) in rows[self.scanned..stop].iter().enumerate() {
                if !needle.is_empty()
                    && !r.source.to_lowercase().contains(&needle)
                    && !r.kind.to_lowercase().contains(&needle)
                {
                    continue;
                }
                if let Some(entry) = event(&r.time, self.scanned + offset) {
                    self.events.push(entry)
                } else {
                    self.missing += 1
                }
            }
            self.scanned = stop;
            if stop < rows.len() {
                ui.label(format!("Indexing {stop} of {} rows…", rows.len()));
                ui.ctx().request_repaint();
                return None;
            }
            self.events.sort_unstable();
        }
        let range = self.zoom.last().cloned().unwrap_or(0..self.events.len());
        let events = &self.events[range.clone()];
        ui.label(format!(
            "{} of {} events · {} matching rows without usable timestamps",
            events.len(),
            self.events.len(),
            self.missing
        ));
        let first = events.first()?;
        ui.weak(format!(
            "UTC  {}  to  {} · Click a bar to zoom",
            stamp(*first),
            stamp(events[events.len() - 1])
        ));
        if let Some(bin) = histogram(ui, events) {
            self.zoom
                .push(range.start + bin.start..range.start + bin.end);
            ui.ctx().request_repaint();
        }
        let mut clicked = None;
        egui::ScrollArea::vertical()
            .id_salt(("investigation_timeline", range, self.newest))
            .show_rows(ui, 24., events.len(), |ui, visible| {
                for n in visible {
                    let e = events[if self.newest { events.len() - 1 - n } else { n }];
                    let r = &rows[e.1];
                    let label = format!(
                        "{} · {:.64} · {:.128} · {:.80}",
                        stamp(e),
                        r.kind,
                        r.title,
                        r.source
                    );
                    if ui
                        .add_sized(
                            [ui.available_width(), 24.],
                            egui::Button::new(label).truncate(),
                        )
                        .on_hover_text(format!("Original: {}\n{:.256}", r.time, r.path))
                        .clicked()
                    {
                        clicked = Some(e.1)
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
    fn orders_instants_and_keeps_indices() {
        let mut events = [
            event("2026-01-01T00:00:00Z", 0).unwrap(),
            event("2026-01-01T00:15:00+01:00", 1).unwrap(),
        ];
        events.sort_unstable();
        assert_eq!(events[0].1, 1);
        assert!(event("missing", 2).is_none());
    }
    #[test]
    fn includes_last_instant_and_ties() {
        let a = event("1969-12-31T23:59:59Z", 1).unwrap();
        let b = event("1970-01-01T00:00:00Z", 3).unwrap();
        assert_eq!(buckets(&[a, a, b], 3), vec![0..2, 2..2, 2..3]);
        assert_eq!(buckets(&[b, b], 3), vec![0..2]);
        assert!(buckets(&[], 1).is_empty());
    }
}
