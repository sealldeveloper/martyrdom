use super::*;
use std::borrow::Borrow;
use std::hash::{Hash, Hasher};

pub(super) trait FolderKeyRef {
    fn key_parts(&self) -> (&str, Option<&str>);
}

impl PartialEq for dyn FolderKeyRef + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for dyn FolderKeyRef + '_ {}

impl Hash for dyn FolderKeyRef + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
}

impl FolderKeyRef for (String, Option<String>) {
    fn key_parts(&self) -> (&str, Option<&str>) {
        (&self.0, self.1.as_deref())
    }
}

impl FolderKeyRef for (&str, Option<&str>) {
    fn key_parts(&self) -> (&str, Option<&str>) {
        *self
    }
}

impl<'a> Borrow<dyn FolderKeyRef + 'a> for (String, Option<String>) {
    fn borrow(&self) -> &(dyn FolderKeyRef + 'a) {
        self
    }
}

impl Desktop {
    pub(super) fn directory_tree(
        &mut self,
        ui: &mut egui::Ui,
        source: &str,
        child: Option<(&SourceExplorer, &FileRecord)>,
    ) {
        let Some(case) = self.active_id() else { return };
        let lookup: (&str, Option<&str>) = (source, child.map(|(_, f)| f.id.as_str()));
        // Temporarily own the page so descendants can independently load and paginate.
        let mut pending = None;
        let (key, mut folder) = match self.folders.remove_entry(&lookup as &dyn FolderKeyRef) {
            Some(entry) => entry,
            None => {
                let mut f = child
                    .map(|(p, _)| p.clone())
                    .unwrap_or_else(|| SourceExplorer::new(case));
                pending = match child {
                    Some((_, entry)) => f.enter_directory(entry).ok(),
                    None => f.select_source(source),
                };
                if pending.is_none() {
                    ui.weak("Folder unavailable");
                    return;
                }
                ((source.to_owned(), child.map(|(_, f)| f.id.clone())), f)
            }
        };
        if folder.is_loading() {
            ui.spinner();
        } else if let Some(err) = folder.error() {
            ui.weak(err);
            if ui.small_button("Retry").clicked() {
                pending = folder.refresh();
            }
        } else {
            if folder.entries().is_empty() {
                ui.weak("Empty folder");
            }
            let clip = ui.clip_rect();
            let stride_id = egui::Id::unique((
                "directory_tree.row_stride",
                ui.ctx().pixels_per_point().to_bits(),
                ui.spacing().interact_size.y.to_bits(),
                ui.spacing().item_spacing.y.to_bits(),
            ));
            let mut row_stride = ui.ctx().data(|d| d.get_temp::<f32>(stride_id));
            let mut pending_space = 0.0_f32;
            let mut pending_skip = 0usize;
            let cull_enabled = folder.entries().len() > 24;
            for entry in folder.entries() {
                let dir = entry.kind == "directory";
                let dir_id =
                    dir.then(|| ui.make_persistent_id((folder.case_id(), source, &entry.id)));
                let dir_state = dir_id.map(|id| {
                    egui::collapsing_header::CollapsingState::load_with_default_open(
                        ui.ctx(),
                        id,
                        false,
                    )
                });
                let dir_open = dir_state.as_ref().is_some_and(|state| state.is_open());
                if cull_enabled
                    && !dir_open
                    && let Some(stride) = row_stride
                {
                    let y = ui.next_widget_position().y + pending_space;
                    if y + stride < clip.top() || y > clip.bottom() {
                        pending_space += stride;
                        pending_skip += 1;
                        continue;
                    }
                }
                if pending_space > 0.0 {
                    ui.add_space(pending_space);
                    pending_space = 0.0;
                }
                if pending_skip > 0 {
                    ui.skip_ahead_auto_ids(pending_skip);
                    pending_skip = 0;
                }
                let y_before =
                    (!dir_open && row_stride.is_none()).then(|| ui.next_widget_position().y);
                let name = display_file_name(&entry.name);
                let mut open = false;
                if let Some(state) = dir_state {
                    let head = state.show_header(ui, |ui| {
                        let selected = self.tab == ResultsTab::Explorer
                            && self.explorer.parent_id() == Some(entry.id.as_str());
                        let response = ui
                            .add(
                                egui::Button::selectable(
                                    selected,
                                    RichText::new(name).color(theme::ACCENT),
                                )
                                .truncate(),
                            )
                            .on_hover_ui(|ui| {
                                ui.label(&entry.path);
                            });
                        self.entry_menu(&response, entry);
                        open = response.clicked();
                    });
                    head.body(|ui| self.directory_tree(ui, source, Some((&folder, entry))));
                } else {
                    ui.horizontal(|ui| {
                        ui.add_space(ui.spacing().indent);
                        let response = ui
                            .add(
                                egui::Button::selectable(
                                    self.selected_file.as_ref() == Some(&entry.id),
                                    name,
                                )
                                .truncate(),
                            )
                            .on_hover_ui(|ui| {
                                ui.label(&entry.path);
                            });
                        self.entry_menu(&response, entry);
                        open = response.clicked();
                    });
                }
                if let Some(y0) = y_before {
                    let still_closed = dir_id.is_none_or(|id| {
                        !egui::collapsing_header::CollapsingState::load_with_default_open(
                            ui.ctx(),
                            id,
                            false,
                        )
                        .is_open()
                    });
                    if still_closed {
                        let measured = ui.next_widget_position().y - y0;
                        if measured > 0.0 {
                            row_stride = Some(measured);
                            ui.ctx().data_mut(|d| d.insert_temp(stride_id, measured));
                        }
                    }
                }
                if open {
                    let (target, request) = match self.explorer.sidebar_target(&folder, entry) {
                        Ok(target) => target,
                        Err(error) => {
                            self.error = Some(format!("Cannot open that entry: {error:?}"));
                            continue;
                        }
                    };
                    self.select_scope(Some(source.to_owned()));
                    self.explorer_tab(ResultsTab::Explorer);
                    self.invalidate_hex_search();
                    self.invalidate_content();
                    self.explorer = target;
                    if let Some(req) = request {
                        self.selected_file = None;
                        self.dispatch_explorer(req);
                    } else {
                        self.selected_file = Some(entry.id.clone());
                        self.inspector_tab = super::file_tab(entry);
                    }
                }
            }
            if pending_space > 0.0 {
                ui.add_space(pending_space);
            }
            if pending_skip > 0 {
                ui.skip_ahead_auto_ids(pending_skip);
            }
            if folder.can_previous_page() || folder.can_next_page() {
                ui.horizontal_wrapped(|ui| {
                    if folder.can_previous_page() && ui.small_button("Previous").clicked() {
                        pending = folder.previous_page();
                    }
                    if folder.can_next_page() && ui.small_button("Next").clicked() {
                        pending = folder.next_page();
                    }
                });
            }
        }
        if let Some(mut req) = pending {
            req.sidebar = true;
            if !self.dispatch(Command::Explorer(req.clone())) {
                folder.apply_error(&req, "Folder request unavailable");
            }
        }
        self.folders.insert(key, folder);
    }
}

#[cfg(test)]
mod tests {
    use super::FolderKeyRef;
    use std::collections::HashMap;

    #[test]
    fn borrowed_folder_key_matches_owned_entries() {
        let mut map: HashMap<(String, Option<String>), usize> = HashMap::new();
        map.insert(("src-1".into(), None), 1);
        map.insert(("src-1".into(), Some("dir-a".into())), 2);

        let root_lookup: (&str, Option<&str>) = ("src-1", None);
        let child_lookup: (&str, Option<&str>) = ("src-1", Some("dir-a"));
        let miss_lookup: (&str, Option<&str>) = ("src-1", Some("missing"));

        assert_eq!(map.get(&root_lookup as &dyn FolderKeyRef), Some(&1));
        assert_eq!(map.get(&child_lookup as &dyn FolderKeyRef), Some(&2));
        assert_eq!(map.get(&miss_lookup as &dyn FolderKeyRef), None);

        let removed = map.remove_entry(&child_lookup as &dyn FolderKeyRef);
        assert_eq!(removed, Some((("src-1".into(), Some("dir-a".into())), 2)));
        assert_eq!(map.len(), 1);
    }
}
