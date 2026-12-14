use super::{ArtifactRecord, ContentSlice, FileRecord, egui};
use serde_json::Value;
fn range(v: &Value) -> Option<(u64, u64)> {
    let number = |a: &str, b: &str| {
        let n = v.get(a).or_else(|| v.get(b))?;
        n.as_u64().or_else(|| n.as_str()?.parse().ok())
    };
    let start = number("byteOffset", "byte_offset")?;
    let length = number("byteLength", "byte_length")?;
    (length > 0).then_some((start, start.checked_add(length)?))
}
fn span(a: &ArtifactRecord) -> Option<(u64, u64)> {
    if a.artifact_type == "network.wifi" {
        return range(&a.provenance);
    }
    if a.artifact_type != "os.autorun_entry" {
        return None;
    }
    let fields = &a.details["attributes"]["field_provenance"];
    ["exec", "command", "program", "target"]
        .into_iter()
        .find_map(|k| range(&fields[k]))
        .or_else(|| range(&a.provenance))
}
pub(super) fn offset(a: &ArtifactRecord) -> Option<u64> {
    span(a).map(|r| r.0)
}
pub(super) fn show(ui: &mut egui::Ui, a: &ArtifactRecord, file: &FileRecord, c: &ContentSlice) {
    let Some((start, end)) = span(a) else { return };
    let Some(pos) = start
        .checked_sub(c.offset)
        .and_then(|n| usize::try_from(n).ok())
        .filter(|&n| n < c.bytes.len() && end <= c.total)
    else {
        ui.weak("Recorded range unavailable in this file");
        return;
    };
    let stop = (end - c.offset).min(c.bytes.len() as u64) as usize;
    let begin = pos.saturating_sub(240);
    let limit = (stop + 400).min(c.bytes.len()).min(pos + 8192);
    ui.strong(format!("{} · bytes {}–{}", file.name, start, end - 1));
    if limit < stop || end - c.offset > c.bytes.len() as u64 {
        ui.weak("Partial entry · open Text or Hex for the rest");
    }
    let binary = c.bytes[begin..limit].contains(&0);
    let mut job = egui::text::LayoutJob::default();
    for (part, selected) in [
        (&c.bytes[begin..pos], false),
        (&c.bytes[pos..stop.min(limit)], true),
        (&c.bytes[stop.min(limit)..limit], false),
    ] {
        let text = if binary {
            part.iter().map(|b| format!("{b:02X} ")).collect::<String>()
        } else {
            String::from_utf8_lossy(part).into_owned()
        };
        job.append(
            &text,
            0.,
            egui::TextFormat {
                font_id: egui::FontId::monospace(13.),
                color: if selected {
                    egui::Color32::BLACK
                } else {
                    ui.visuals().text_color()
                },
                background: if selected {
                    egui::Color32::from_rgb(255, 211, 104)
                } else {
                    egui::Color32::TRANSPARENT
                },
                ..Default::default()
            },
        );
    }
    ui.add(egui::Label::new(job).wrap().selectable(true));
}
#[test]
fn byte_ranges_are_checked() {
    use serde_json::json;
    assert_eq!(
        range(&json!({"byteOffset":"12","byteLength":"5"})),
        Some((12, 17))
    );
    assert_eq!(
        range(&json!({"byte_offset":0,"byte_length":2})),
        Some((0, 2))
    );
    assert_eq!(
        range(&json!({"byte_offset":u64::MAX,"byte_length":2})),
        None
    );
}
