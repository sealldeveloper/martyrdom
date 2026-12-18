use super::{TechniqueSummary, egui};
use martyrdom_workbench::technique_selection as workbench;
use std::collections::HashSet;

fn all(catalog: &[TechniqueSummary]) -> Vec<String> {
    workbench::all_ids(catalog)
}

fn compatible(catalog: &[TechniqueSummary], kind: &str) -> Vec<String> {
    workbench::compatible_ids(catalog, kind)
}

pub fn presets(
    ui: &mut egui::Ui,
    catalog: &[TechniqueSummary],
    kind: &str,
    custom: &mut bool,
    selection: &mut Vec<String>,
) {
    if !selection.is_empty() {
        let known: HashSet<&str> = catalog.iter().map(|t| t.id.as_str()).collect();
        selection.retain(|id| known.contains(id.as_str()));
    }
    if ui
        .add_enabled(!catalog.is_empty(), egui::Button::new("All techniques"))
        .on_hover_text(
            "Select every installed technique. Unavailable techniques will be listed and skipped.",
        )
        .clicked()
    {
        *custom = true;
        *selection = all(catalog);
    }
    if ui.button("All compatible techniques").clicked() {
        *custom = true;
        *selection = compatible(catalog, kind);
    }
}

// Source kinds are enforced by the coordinator. Keep the user's full selection
// for review and source-kind changes, but never submit an unsupported ID.
pub fn runnable_count(catalog: &[TechniqueSummary], kind: &str, selection: &[String]) -> usize {
    workbench::runnable_count(catalog, kind, selection)
}

pub fn runnable(catalog: &[TechniqueSummary], kind: &str, selection: &[String]) -> Vec<String> {
    workbench::runnable(catalog, kind, selection)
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
    let plan = workbench::plan_selection(catalog, kind, selection);
    if plan.skipped.is_empty() {
        return;
    }
    ui.colored_label(
        ui.visuals().warn_fg_color,
        format!(
            "{} selected · {} unavailable and will be skipped",
            selection.len(),
            plan.skipped.len()
        ),
    );
    for t in plan.skipped {
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("{}: {}", t.name, t.reason))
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
