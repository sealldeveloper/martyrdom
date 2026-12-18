use super::{TechniqueSummary, egui};
use std::collections::HashSet;

#[cfg(test)]
fn all(catalog: &[TechniqueSummary]) -> Vec<String> {
    catalog.iter().map(|t| t.id.clone()).collect()
}

// Source kinds are enforced by the coordinator. Keep the user's full selection
// for review and source-kind changes, but never submit an unsupported ID.
pub fn runnable_count(catalog: &[TechniqueSummary], kind: &str, selection: &[String]) -> usize {
    if selection.is_empty() || catalog.is_empty() {
        return 0;
    }
    let supported: HashSet<&str> = catalog
        .iter()
        .filter(|t| t.supported_source_kinds.iter().any(|k| k == kind))
        .map(|t| t.id.as_str())
        .collect();
    selection
        .iter()
        .filter(|id| supported.contains(id.as_str()))
        .count()
}

pub fn runnable(catalog: &[TechniqueSummary], kind: &str, selection: &[String]) -> Vec<String> {
    if selection.is_empty() || catalog.is_empty() {
        return Vec::new();
    }
    let supported: HashSet<&str> = catalog
        .iter()
        .filter(|t| t.supported_source_kinds.iter().any(|k| k == kind))
        .map(|t| t.id.as_str())
        .collect();
    selection
        .iter()
        .filter(|id| supported.contains(id.as_str()))
        .cloned()
        .collect()
}

pub fn review(
    ui: &mut egui::Ui,
    catalog: &[TechniqueSummary],
    kind: &str,
    selection: &mut Vec<String>,
) {
    if selection.is_empty() {
        return;
    }
    let skipped: Vec<_> = {
        let selected: HashSet<&str> = selection.iter().map(String::as_str).collect();
        catalog
            .iter()
            .filter(|t| {
                selected.contains(t.id.as_str())
                    && !t.supported_source_kinds.iter().any(|k| k == kind)
            })
            .collect()
    };
    if skipped.is_empty() {
        return;
    }
    ui.colored_label(
        ui.visuals().warn_fg_color,
        format!(
            "{} selected · {} unavailable and will be skipped",
            selection.len(),
            skipped.len()
        ),
    );
    for t in skipped {
        let reason = if t.supported_source_kinds.is_empty() {
            "no source runner available".to_owned()
        } else {
            format!("requires {}", t.supported_source_kinds.join(" or "))
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("{}: {reason}", t.name))
                .on_hover_text(&t.id);
            if ui.small_button("Remove").clicked() {
                selection.retain(|id| id != &t.id);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_includes_nondefaults_and_preserves_skips_across_source_changes() {
        let fixture = |id: &str, kinds: &[&str]| TechniqueSummary {
            id: id.into(),
            name: id.into(),
            description: String::new(),
            version: "1".into(),
            category: "fixture".into(),
            enabled_by_default: false,
            supported_source_kinds: kinds.iter().map(|k| k.to_string()).collect(),
        };
        let catalog = [
            fixture("optional", &["directory", "disk-image"]),
            fixture("container", &["disk-image"]),
            fixture("unscheduled", &[]),
        ];
        let selected = all(&catalog);
        assert_eq!(selected, ["optional", "container", "unscheduled"]);
        assert_eq!(runnable(&catalog, "directory", &selected), ["optional"]);
        assert_eq!(runnable_count(&catalog, "directory", &selected), 1);
        assert_eq!(
            runnable(&catalog, "disk-image", &selected),
            ["optional", "container"]
        );
        assert_eq!(runnable_count(&catalog, "disk-image", &selected), 2);
        assert!(runnable(&catalog, "directory", &selected[1..]).is_empty());
        assert_eq!(runnable_count(&catalog, "directory", &selected[1..]), 0);
    }
}
