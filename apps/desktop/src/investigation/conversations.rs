//! Explore message records without inferring participants from display names.
use super::Item;
use eframe::egui;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct View {
    filter: String,
    selected: Option<Thread>,
    page: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Thread {
    source: String,
    parser: String,
    store: String,
    account: Option<String>,
    field: &'static str,
    value: String,
}

pub(super) fn identifier(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.to_string()),
        Value::String(s)
            if s.len() <= 256
                && !s.trim().is_empty()
                && !s.chars().any(char::is_control)
                && !["unknown", "null", "none", "n/a"]
                    .iter()
                    .any(|k| s.trim().eq_ignore_ascii_case(k)) =>
        {
            Some(s.clone())
        }
        _ => None,
    }
}

fn thread(source: &str, parser: &str, store: &str, a: &Value) -> Option<Thread> {
    if [source, parser, store]
        .iter()
        .any(|s| s.trim().is_empty() || s.len() > 512)
    {
        return None;
    }
    let account = match a.get("account_id") {
        None | Some(Value::Null) => None,
        Some(v) => Some(identifier(v)?),
    };
    for field in ["conversation_id", "thread_id", "chat_id", "channel_id"] {
        if let Some(v) = a.get(field).filter(|v| !v.is_null()) {
            return Some(Thread {
                source: source.into(),
                parser: parser.into(),
                store: store.into(),
                account,
                field,
                value: identifier(v)?,
            });
        }
    }
    None
}

fn is_message(kind: &str) -> bool {
    matches!(
        kind,
        "chat.message"
            | "mobile.message"
            | "communications.message"
            | "macos.message"
            | "macos.mail_message"
            | "email.message"
            | "phone.message"
            | "ai.message"
    )
}

fn body(r: &Item) -> &str {
    ["body", "text", "content", "snippet", "subject"]
        .iter()
        .find_map(|&k| r.attrs[k].as_str().filter(|s| !s.is_empty()))
        .unwrap_or(if r.text.is_empty() { &r.title } else { &r.text })
}

fn timestamp(s: &str) -> (bool, Option<chrono::DateTime<chrono::FixedOffset>>) {
    let parsed = chrono::DateTime::parse_from_rfc3339(s).ok();
    (parsed.is_none(), parsed)
}

fn preview(s: &str) -> String {
    let cut = s.floor_char_boundary(1024.min(s.len()));
    if cut == s.len() {
        s.to_owned()
    } else {
        format!("{}…", &s[..cut])
    }
}

impl View {
    pub(super) fn show(&mut self, ui: &mut egui::Ui, rows: &[Item]) -> Option<usize> {
        const LIMIT: usize = 4096;
        const PAGE: usize = 30;
        ui.weak("Threads require a recorded ID in the same source, parser and store. Times without an offset or valid date sort last.");
        if ui
            .add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("Filter message previews, sender, source, parser or thread ID")
                    .char_limit(128),
            )
            .changed()
        {
            self.page = 0;
            self.selected = None;
        }
        let needle = self.filter.trim().to_lowercase();
        let mut groups = BTreeMap::<Thread, usize>::new();
        let mut hits = Vec::new();
        let mut count = 0;
        let mut ungrouped = 0;
        for (i, r) in rows
            .iter()
            .enumerate()
            .take(100_000)
            .filter(|(_, r)| is_message(&r.kind))
        {
            count += 1;
            if count > LIMIT {
                break;
            }
            let store = if r.file_id.is_empty() {
                &r.path
            } else {
                &r.file_id
            };
            let key = thread(&r.source, &r.parser, store, &r.attrs);
            let sender = ["sender_id", "sender", "from", "role", "address"]
                .iter()
                .find_map(|&k| identifier(&r.attrs[k]).map(|s| format!("{k}: {s}")))
                .unwrap_or_default();
            if !needle.is_empty()
                && ![
                    body(r),
                    &sender,
                    &r.source,
                    &r.parser,
                    key.as_ref().map_or("", |k| k.value.as_str()),
                ]
                .iter()
                .any(|s| preview(s).to_lowercase().contains(&needle))
            {
                continue;
            }
            let include = self.selected.is_none() || key == self.selected;
            if let Some(k) = key {
                *groups.entry(k).or_default() += 1;
            } else {
                ungrouped += 1;
            }
            if include {
                hits.push((i, sender));
            }
        }
        if count > LIMIT || rows.len() > 100_000 {
            ui.label("Partial view: first 4,096 messages within 100,000 rows. Narrow the input scope to see others.");
        }
        hits.sort_by_cached_key(|(i, _)| timestamp(&rows[*i].time));
        let mut clicked = None;
        ui.horizontal_wrapped(|ui| {
            if ui
                .selectable_label(self.selected.is_none(), "All messages")
                .clicked()
            {
                self.selected = None;
                self.page = 0;
            }
            ui.label(format!(
                "{} threads · {ungrouped} without a reliable grouping key",
                groups.len()
            ));
        });
        egui::ScrollArea::vertical()
            .id_salt("threads")
            .max_height(110.)
            .show(ui, |ui| {
                for (k, n) in groups.iter().take(150) {
                    let label = format!(
                        "{n} · {}: {} · {} · {} · {} · {}",
                        k.field,
                        k.value,
                        k.parser,
                        k.source,
                        k.store,
                        k.account.as_deref().unwrap_or("account unavailable")
                    );
                    if ui
                        .add(
                            egui::Button::selectable(self.selected.as_ref() == Some(k), &label)
                                .truncate(),
                        )
                        .on_hover_text(&label)
                        .clicked()
                    {
                        self.selected = Some(k.clone());
                        self.page = 0;
                    }
                }
                if groups.len() > 150 {
                    ui.weak("First 150 threads shown. Filter by ID to narrow the list.");
                }
            });
        let last = hits.len().saturating_sub(1) / PAGE;
        self.page = self.page.min(last);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(self.page > 0, egui::Button::new("Earlier"))
                .clicked()
            {
                self.page -= 1;
            }
            ui.label(format!(
                "{} messages · page {} of {}",
                hits.len(),
                self.page + 1,
                last + 1
            ));
            if ui
                .add_enabled(self.page < last, egui::Button::new("Later"))
                .clicked()
            {
                self.page += 1;
            }
        });
        egui::ScrollArea::vertical()
            .id_salt(("messages", self.page))
            .show(ui, |ui| {
                for (i, sender) in hits.into_iter().skip(self.page * PAGE).take(PAGE) {
                    let r = &rows[i];
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        if ui.link("Evidence").clicked() {
                            clicked = Some(i);
                        }
                        ui.strong(if r.time.is_empty() {
                            "Undated"
                        } else {
                            &r.time
                        });
                        ui.label(sender);
                        if r.deleted {
                            ui.label("Deleted");
                        }
                    });
                    ui.label(preview(body(r)));
                    ui.weak(format!("{} · {} · {}", r.parser, r.source, r.id));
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
    fn local_ids_are_scoped() {
        let a = json!({"conversation_id":7,"thread_id":"reply"});
        let base = thread("s", "p", "db", &a).unwrap();
        assert_eq!(base.value, "7");
        for (s, p, f) in [("b", "p", "db"), ("s", "q", "db"), ("s", "p", "db2")] {
            assert_ne!(thread(s, p, f, &a).unwrap(), base);
        }
        assert!(thread("s", "p", "", &a).is_none());
        assert!(
            thread(
                "s",
                "p",
                "db",
                &json!({"sender":"Alice","conversation_id":"unknown"})
            )
            .is_none()
        );
    }
    #[test]
    fn dates_use_offsets_and_invalid_dates_sort_last() {
        assert!(timestamp("2025-01-02T00:00:00+02:00") < timestamp("2025-01-01T23:00:00Z"));
        assert!(timestamp("2025-01-01T23:00:00Z") < timestamp("invalid"));
    }
}
