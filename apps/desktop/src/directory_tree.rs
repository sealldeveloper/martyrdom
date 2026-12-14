use super::*;

impl Desktop {
    pub(super) fn directory_tree(
        &mut self,
        ui: &mut egui::Ui,
        source: &str,
        child: Option<(&SourceExplorer, &FileRecord)>,
    ) {
        let Some(case) = self.active_id() else { return };
        let key = (source.to_owned(), child.map(|(_, f)| f.id.clone()));
        // Temporarily own the page so descendants can independently load and paginate.
        let mut pending = None;
        let mut folder = match self.folders.remove(&key) {
            Some(f) => f,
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
                f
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
            for entry in folder.entries() {
                let dir = entry.kind == "directory";
                let name = display_file_name(&entry.name);
                let mut open = false;
                if dir {
                    let state = egui::collapsing_header::CollapsingState::load_with_default_open(
                        ui.ctx(),
                        ui.make_persistent_id((folder.case_id(), source, &entry.id)),
                        false,
                    );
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
                            .on_hover_text(&entry.path);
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
                            .on_hover_text(&entry.path);
                        self.entry_menu(&response, entry);
                        open = response.clicked();
                    });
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
