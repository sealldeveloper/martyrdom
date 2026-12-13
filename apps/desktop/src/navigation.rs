//! Navigation is based on indexed evidence, never on a filtered results page.
use super::{Desktop, ResultsTab};
use postmortem_api::native::NavigationPresence;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Scope {
    pub case: String,
    pub source: Option<String>,
    revisions: Vec<(String, String, String, String, u64, u64)>,
}

#[derive(Default)]
pub(super) struct Navigation {
    scope: Option<Scope>,
    pub generation: u64,
    presence: Option<NavigationPresence>,
    pub failure: Option<String>,
}

impl Navigation {
    pub fn invalidate(&mut self) {
        self.scope = None;
        self.generation = self.generation.wrapping_add(1);
        self.presence = None;
        self.failure = None;
    }

    pub fn visible(&self, tab: ResultsTab) -> bool {
        use ResultsTab::*;
        let Some(p) = &self.presence else {
            return false;
        };
        match tab {
            Files | Explorer => p.files,
            Artifacts => p.artifacts,
            Browser => p.browser,
            Accounts => p.accounts,
            Registry => p.registry,
            DeletedFiles => p.deleted,
            Geolocation => p.geo,
            Summary => {
                self.scope.as_ref().is_some_and(|s| s.source.is_some()) && (p.files || p.artifacts)
            }
        }
    }

    pub fn reason(&self, tab: ResultsTab) -> &str {
        if let Some(error) = &self.failure {
            return error;
        }
        if self.pending() {
            return "Checking the index…";
        }
        match tab {
            ResultsTab::Summary => "Select a data source with indexed results.",
            ResultsTab::Accounts => {
                "No indexed OS accounts in this scope. Check account analysis coverage."
            }
            ResultsTab::Geolocation => "No indexed location records in this scope.",
            ResultsTab::Registry => "No supported registry hives indexed in this scope.",
            ResultsTab::Browser => "No indexed browser data in this scope.",
            ResultsTab::DeletedFiles => "No deleted entries indexed in this scope.",
            ResultsTab::Artifacts => "No artifacts indexed here yet. Check analysis coverage.",
            _ => "No files indexed in this scope.",
        }
    }

    pub fn file_types(&self) -> &[postmortem_api::native::FileTypeGroup] {
        self.presence
            .as_ref()
            .map_or(&[], |p| p.file_types.as_slice())
    }

    pub fn tag(&self, tag: &str) -> bool {
        self.presence.as_ref().is_some_and(|p| match tag {
            "Browser data" => p.browser_tag,
            "Sensitive" => p.sensitive,
            "Notable" => p.notable,
            _ => false,
        })
    }
    pub fn pending(&self) -> bool {
        self.presence.is_none() && self.failure.is_none()
    }
}

impl Desktop {
    // A tree destination is scoped to the case/source, not the current page,
    // search, browser profile, deleted-file selection or other file facets.
    pub(super) fn open_file_type(&mut self, family: Option<String>, exact: String) {
        self.explorer_tab(ResultsTab::Files);
        self.search_text.clear();
        self.applied_search.clear();
        self.options.file_tag = None;
        self.browser_file_scope = None;
        self.web_artifact_tree_view.clear_selection();
        self.file_kind_filter = None;
        self.file_allocation_filter = None;
        self.file_derived_filter = None;
        self.mime_family_filter = family;
        self.mime_type_input.clone_from(&exact);
        self.applied_mime_type = exact;
        self.file_sort_by = "name".into();
        self.file_desc = false;
        self.file_history.clear();
        self.pending_file = None;
        self.selected_file = None;
        self.invalidate_hex_search();
        self.invalidate_content();
        self.refresh_files(None);
    }

    fn navigation_scope(&self) -> Option<Scope> {
        if !self.sources_verified || self.preferences_loading || self.deletion_pending.is_some() {
            return None;
        }
        let case = self.active_id()?;
        let source = self.source_filter.clone();
        let revisions = self
            .sources
            .iter()
            .filter(|s| s.case_id == case && source.as_ref().is_none_or(|id| *id == s.id))
            .map(|s| {
                (
                    s.id.clone(),
                    s.created_at.clone(),
                    s.updated_at.clone(),
                    s.status.clone(),
                    s.file_count,
                    s.artifact_count,
                )
            })
            .collect();
        Some(Scope {
            case,
            source,
            revisions,
        })
    }

    pub(super) fn refresh_navigation_index(&mut self) {
        if let Some(scope) = self.navigation_scope()
            && self.navigation.scope.as_ref() == Some(&scope)
        {
            let generation = self.navigation.generation.wrapping_add(1);
            if self.navigation_tx.try_send((scope, generation)).is_ok() {
                self.navigation.generation = generation;
            }
        }
    }

    pub(super) fn sync_navigation(&mut self) {
        let scope = self.navigation_scope();
        if scope == self.navigation.scope {
            return;
        }
        // Running jobs update counts and timestamps frequently. Keep existing
        // navigation until its replacement arrives, but never across identities.
        let same_sources = self
            .navigation
            .scope
            .as_ref()
            .zip(scope.as_ref())
            .is_some_and(|(a, b)| {
                a.case == b.case
                    && a.source == b.source
                    && a.revisions.len() == b.revisions.len()
                    && a.revisions.iter().all(|old| {
                        b.revisions
                            .iter()
                            .any(|new| old.0 == new.0 && old.1 == new.1)
                    })
            });
        let retained = same_sources
            .then(|| self.navigation.presence.take())
            .flatten();
        self.navigation.invalidate();
        let Some(scope) = scope else {
            return;
        };
        // Counts are authoritative for the top-level views even while the
        // detailed index checks are pending. Never guess specialized views.
        let mut presence = retained.unwrap_or_default();
        presence.files |= scope.revisions.iter().any(|r| r.4 != 0);
        presence.artifacts |= scope.revisions.iter().any(|r| r.5 != 0);
        self.navigation.presence = Some(presence);
        self.navigation.scope = Some(scope.clone());
        if self
            .navigation_tx
            .try_send((scope, self.navigation.generation))
            .is_err()
        {
            self.navigation.failure = Some("Unable to load views".into());
        }
    }

    pub(super) fn apply_navigation(
        &mut self,
        scope: Scope,
        generation: u64,
        result: super::Result<NavigationPresence>,
    ) {
        if self.navigation.generation != generation
            || self.navigation_scope().as_ref() != Some(&scope)
        {
            return;
        }
        let presence = match result {
            Ok(p) => p,
            Err(e) => {
                self.navigation.failure = Some(e);
                return;
            }
        };
        #[cfg(debug_assertions)]
        if std::env::var_os("POSTMORTEM_NAV_DIAGNOSTICS").is_some() {
            eprintln!("Navigation index ready: {presence:?}");
        }
        self.navigation.presence = Some(presence);
        // A manually opened indexed file need not be a catalog candidate.
        // A late navigation scan must not close that exact-file view, but
        // must still hide an empty Registry menu for ordinary navigation.
        let inspecting_file = self.tab == ResultsTab::Registry
            && self.registry_view.scope() == Some((scope.case.as_str(), scope.source.as_deref()))
            && self.registry_view.selected_hive().is_some_and(|hive| {
                hive.case_id == scope.case
                    && self.registry_scope_valid(&scope.case, Some(&hive.data_source_id))
            });
        if !self.navigation.visible(self.tab) && !inspecting_file {
            let fallback = if self.navigation.visible(ResultsTab::Artifacts)
                && !self.navigation.visible(ResultsTab::Files)
            {
                ResultsTab::Artifacts
            } else {
                ResultsTab::Files
            };
            if fallback != self.tab {
                self.explorer_tab(fallback);
            }
        }
        if self
            .options
            .file_tag
            .as_ref()
            .is_some_and(|t| !self.navigation.tag(t))
        {
            self.options.file_tag = None;
            self.file_history.clear();
            self.refresh_files(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalidation_drops_previous_scope_type_counts() {
        let mut nav = Navigation {
            presence: Some(NavigationPresence {
                files: true,
                file_types: vec![postmortem_api::native::FileTypeGroup {
                    label: "Documents",
                    filter: "type:Documents".into(),
                    count: 2,
                    types: vec![("application/pdf".into(), 2)],
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(nav.file_types()[0].count, 2);
        nav.invalidate();
        assert!(nav.file_types().is_empty());
    }

    #[test]
    fn empty_scope_hides_specialized_views_and_does_not_infer_summary() {
        let mut nav = Navigation {
            presence: Some(NavigationPresence::default()),
            ..Default::default()
        };
        for tab in [
            ResultsTab::Files,
            ResultsTab::Artifacts,
            ResultsTab::Registry,
            ResultsTab::Geolocation,
            ResultsTab::Accounts,
            ResultsTab::DeletedFiles,
            ResultsTab::Summary,
            ResultsTab::Explorer,
            ResultsTab::Browser,
        ] {
            assert!(!nav.visible(tab));
        }
        nav.presence = Some(NavigationPresence {
            files: true,
            registry: true,
            sensitive: true,
            ..Default::default()
        });
        assert!(nav.visible(ResultsTab::Registry));
        assert!(!nav.visible(ResultsTab::Summary));
        nav.scope = Some(Scope {
            case: "case".into(),
            source: Some("one".into()),
            revisions: vec![],
        });
        assert!(nav.visible(ResultsTab::Summary));
        assert!(nav.tag("Sensitive"));
        assert!(!nav.tag("Notable"));
        nav.invalidate();
        assert!(!nav.visible(ResultsTab::Registry));
        assert!(nav.pending());
    }
}
