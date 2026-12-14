use super::{TechniqueSummary, egui};

fn all(catalog: &[TechniqueSummary]) -> Vec<String> {
    catalog.iter().map(|t| t.id.clone()).collect()
}

pub fn presets(
    ui: &mut egui::Ui,
    catalog: &[TechniqueSummary],
    kind: &str,
    custom: &mut bool,
    selection: &mut Vec<String>,
) {
    selection.retain(|id| catalog.iter().any(|t| &t.id == id));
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
        *selection = runnable(catalog, kind, &all(catalog));
    }
}

// Source kinds are enforced by the coordinator. Keep the user's full selection
// for review and source-kind changes, but never submit an unsupported ID.
pub fn runnable(catalog: &[TechniqueSummary], kind: &str, selection: &[String]) -> Vec<String> {
    selection
        .iter()
        .filter(|id| {
            catalog
                .iter()
                .any(|t| &t.id == *id && t.supported_source_kinds.iter().any(|k| k == kind))
        })
        .cloned()
        .collect()
}

pub fn review(
    ui: &mut egui::Ui,
    catalog: &[TechniqueSummary],
    kind: &str,
    selection: &mut Vec<String>,
) {
    let skipped: Vec<_> = catalog
        .iter()
        .filter(|t| {
            selection.contains(&t.id) && !t.supported_source_kinds.iter().any(|k| k == kind)
        })
        .collect();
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
        assert_eq!(
            runnable(&catalog, "disk-image", &selected),
            ["optional", "container"]
        );
        assert!(runnable(&catalog, "directory", &selected[1..]).is_empty());
    }
}
