use super::{
    BrowserArtifactScope, BrowserFileScope, CaseViewState, Desktop, ResultsTab, SourceExplorer,
    egui,
};

#[derive(Default)]
pub(super) struct History {
    back: Vec<Visit>,
    forward: Vec<Visit>,
    current: Option<Visit>,
}
struct Visit {
    case: String,
    view: CaseViewState,
    explorer: Option<SourceExplorer>,
    tag: Option<String>,
    entropy: bool,
    files: Option<BrowserFileScope>,
    artifacts: Option<BrowserArtifactScope>,
    page: u64,
}
impl Visit {
    fn same_menu(&self, other: &Self) -> bool {
        let (a, b) = (&self.view, &other.view);
        a.tab == b.tab
            && a.source_filter == b.source_filter
            && match a.tab {
                ResultsTab::Explorer => {
                    self.explorer
                        .as_ref()
                        .map(|e| (e.source_id(), e.parent_id()))
                        == other
                            .explorer
                            .as_ref()
                            .map(|e| (e.source_id(), e.parent_id()))
                }
                ResultsTab::Artifacts => {
                    a.applied_artifact_type == b.applied_artifact_type
                        && self.entropy == other.entropy
                        && self.artifacts == other.artifacts
                        && a.applied_search == b.applied_search
                }
                ResultsTab::Files => {
                    self.tag == other.tag
                        && self.files == other.files
                        && a.file_kind_filter == b.file_kind_filter
                        && a.file_allocation_filter == b.file_allocation_filter
                        && a.file_derived_filter == b.file_derived_filter
                        && a.mime_family_filter == b.mime_family_filter
                        && a.applied_mime_type == b.applied_mime_type
                        && a.applied_search == b.applied_search
                        && a.file_sort_by == b.file_sort_by
                }
                _ => true,
            }
    }
}
impl History {
    fn current(&self) -> Option<&Visit> {
        self.current.as_ref()
    }

    fn observe(&mut self, visit: Visit) {
        if let Some(old) = self.current.replace(visit) {
            let next = self.current.as_ref().unwrap();
            if old.case != next.case {
                self.back.clear();
                self.forward.clear();
            } else if !old.same_menu(next) {
                if self.back.len() >= 64 {
                    self.back.remove(0);
                }
                self.back.push(old);
                self.forward.clear();
            }
        }
    }
    fn step(&mut self, forward: bool) -> Option<Visit> {
        let (from, to) = if forward {
            (&mut self.forward, &mut self.back)
        } else {
            (&mut self.back, &mut self.forward)
        };
        let next = from.pop()?;
        if let Some(old) = self.current.take() {
            to.push(old);
        }
        Some(next)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn visit(case: &str, mime: &str) -> Visit {
        Visit {
            case: case.into(),
            view: CaseViewState {
                applied_mime_type: mime.into(),
                ..Default::default()
            },
            explorer: None,
            tag: None,
            entropy: false,
            files: None,
            artifacts: None,
            page: 1,
        }
    }

    #[test]
    fn menu_history_tracks_mime_leaves_and_discards_forward_branch() {
        let mut history = History::default();
        history.observe(visit("case", "image/png"));
        history.observe(visit("case", "image/png"));
        history.observe(visit("case", "text/plain"));
        assert_eq!(history.back.len(), 1);
        let previous = history.step(false).unwrap();
        assert_eq!(previous.view.applied_mime_type, "image/png");
        history.observe(previous);
        let next = history.step(true).unwrap();
        assert_eq!(next.view.applied_mime_type, "text/plain");
        history.observe(next);
        let previous = history.step(false).unwrap();
        history.observe(previous);
        history.observe(visit("case", "audio/wav"));
        assert!(history.forward.is_empty());
        history.observe(visit("another", "audio/wav"));
        assert!(history.back.is_empty());
    }
}

impl Desktop {
    fn matches_visit(&self, case: &str, visit: &Visit) -> bool {
        visit.case == case
            && visit.page == self.file_page
            && visit.entropy == self.options.high_entropy
            && visit.tag == self.options.file_tag
            && visit.files == self.browser_file_scope
            && visit.artifacts == self.browser_artifact_scope
            && self.matches_case_view(&visit.view)
            && match (self.tab == ResultsTab::Explorer, &visit.explorer) {
                (false, None) => true,
                (true, Some(saved)) => {
                    saved.case_id() == self.explorer.case_id()
                        && saved.source_id() == self.explorer.source_id()
                        && saved.requested_page() == self.explorer.requested_page()
                        && saved.breadcrumbs().eq(self.explorer.breadcrumbs())
                }
                _ => false,
            }
    }

    pub(super) fn remember_menu(&mut self) {
        let Some(case) = self.active_case.as_deref() else {
            self.menus = History::default();
            return;
        };
        if !self.sources_verified {
            return;
        }
        if self
            .menus
            .current()
            .is_some_and(|visit| self.matches_visit(case, visit))
        {
            return;
        }
        let visit = Visit {
            case: case.to_owned(),
            view: self.capture_case_view(),
            explorer: (self.tab == ResultsTab::Explorer).then(|| self.explorer.bookmark()),
            tag: self.options.file_tag.clone(),
            entropy: self.options.high_entropy,
            files: self.browser_file_scope.clone(),
            artifacts: self.browser_artifact_scope.clone(),
            page: self.file_page,
        };
        self.menus.observe(visit);
    }
    pub(super) fn menu_controls(&mut self, ui: &mut egui::Ui) {
        let keys = self.table_keys_available(ui);
        for (forward, label, key) in [
            (false, "Back", egui::Key::ArrowLeft),
            (true, "Forward", egui::Key::ArrowRight),
        ] {
            let enabled = self.sources_verified
                && if forward {
                    !self.menus.forward.is_empty()
                } else {
                    !self.menus.back.is_empty()
                };
            let arrow = egui::Atom::paint([13., 12.], move |ui, args| {
                let c = args.rect.center();
                let dx = if forward { 5. } else { -5. };
                let stroke = egui::Stroke::new(1.6, ui.visuals().text_color());
                ui.painter()
                    .line_segment([c - egui::vec2(dx, 0.), c + egui::vec2(dx, 0.)], stroke);
                for y in [-5., 5.] {
                    ui.painter()
                        .line_segment([c + egui::vec2(dx, 0.), c + egui::vec2(0., y)], stroke);
                }
            });
            let click = ui
                .add_enabled(enabled, egui::Button::new(arrow).frame(false))
                .on_hover_text(format!(
                    "{label} · Alt+{}",
                    if forward { "Right" } else { "Left" }
                ))
                .clicked();
            if enabled
                && (click || (keys && ui.input_mut(|i| i.consume_key(egui::Modifiers::ALT, key))))
            {
                self.go_menu(forward);
            }
        }
    }
    fn go_menu(&mut self, forward: bool) {
        let Some(mut dest) = self.menus.step(forward) else {
            return;
        };
        if self.active_case.as_ref() != Some(&dest.case)
            || [
                dest.view.source_filter.as_deref(),
                dest.explorer.as_ref().and_then(|e| e.source_id()),
            ]
            .into_iter()
            .flatten()
            .any(|id| !self.sources.iter().any(|s| s.id == id))
        {
            self.menus = History::default();
            return;
        }
        self.clear_scoped_pages();
        self.clear_source_summary();
        self.pending_deleted_file = None;
        self.geo_navigation = None;
        let previous = self.tab;
        let target = dest.view.tab;
        dest.view.tab = previous;
        self.restore_case_view(dest.view);
        self.explorer_resume_source = None;
        self.browser_file_scope = dest.files;
        self.browser_artifact_scope = dest.artifacts;
        self.options.file_tag = dest.tag;
        self.options.high_entropy = dest.entropy;
        self.file_page = dest.page;
        self.refresh_files(self.file_cursor.clone());
        self.refresh_artifacts(self.artifact_cursor.clone());
        self.sync_navigation();
        self.sync_artifact_facets_scope();
        self.explorer_tab(target);
        if let Some(folder) = dest.explorer
            && let Some(request) = self.explorer.restore_bookmark(folder)
        {
            self.dispatch_explorer(request);
        }
        if target == previous
            && target == ResultsTab::Summary
            && let Some(id) = self.source_filter.clone()
        {
            self.request_source_summary(id);
        }
        self.remember_menu();
    }
}
