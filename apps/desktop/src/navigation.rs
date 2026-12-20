//! Navigation is based on indexed evidence, never on a filtered results page.
use super::{Desktop, ResultsTab};
use martyrdom_api::native::NavigationPresence;
use std::sync::{
    Arc,
    mpsc::{SyncSender, TrySendError},
};

type Revision = (String, String, String, String, u64, u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Scope {
    pub case: String,
    pub source: Option<String>,
    // The UI and the worker must see the same immutable revision snapshot.
    revisions: Arc<Vec<Revision>>,
}

impl Scope {
    fn same_sources(&self, next: &Self) -> bool {
        if self.case != next.case
            || self.source != next.source
            || self.revisions.len() != next.revisions.len()
        {
            return false;
        }
        // Counts change frequently, but source order usually stays stable.
        if self
            .revisions
            .iter()
            .zip(next.revisions.iter())
            .all(|(a, b)| a.0 == b.0 && a.1 == b.1)
        {
            return true;
        }
        // Avoid allocating an index for small, reordered catalogs.
        if self.revisions.len() < 64 {
            return self
                .revisions
                .iter()
                .all(|a| next.revisions.iter().any(|b| a.0 == b.0 && a.1 == b.1));
        }
        let identities: std::collections::HashSet<_> =
            next.revisions.iter().map(|r| (&r.0, &r.1)).collect();
        self.revisions
            .iter()
            .all(|r| identities.contains(&(&r.0, &r.1)))
    }
}

#[test]
fn source_identity_survives_reordering_but_not_recreation() {
    let mut current = Scope {
        case: "case".into(),
        source: None,
        revisions: Arc::new(vec![
            ("a".into(), "created".into(), "".into(), "".into(), 0, 0),
            ("b".into(), "created".into(), "".into(), "".into(), 0, 0),
        ]),
    };
    for i in 2..128 {
        let mut revision = current.revisions[0].clone();
        revision.0 = i.to_string();
        Arc::make_mut(&mut current.revisions).push(revision);
    }
    let old = current.clone();
    assert!(Arc::ptr_eq(&old.revisions, &current.revisions));
    Arc::make_mut(&mut current.revisions)[0].4 = 100;
    assert_eq!(old.revisions[0].4, 0);
    assert!(old.same_sources(&current));
    Arc::make_mut(&mut current.revisions).reverse();
    assert!(old.same_sources(&current));
    Arc::make_mut(&mut current.revisions)[0].1 = "recreated".into();
    assert!(!old.same_sources(&current));
}

#[derive(Default)]
pub(super) struct Navigation {
    scope: Option<Scope>,
    pub generation: u64,
    presence: Option<NavigationPresence>,
    pub failure: Option<String>,
    pending_request: Option<(Scope, u64)>,
}

impl Navigation {
    pub fn invalidate(&mut self) {
        self.scope = None;
        self.generation = self.generation.wrapping_add(1);
        self.presence = None;
        self.failure = None;
        self.pending_request = None;
    }

    fn send_pending(&mut self, sender: &SyncSender<(Scope, u64)>) {
        let Some(request) = self.pending_request.take() else {
            return;
        };
        match sender.try_send(request) {
            Ok(()) => self.failure = None,
            Err(TrySendError::Full(request)) => {
                // Keep only the latest scope and retry on the next frame. Older
                // replies remain fenced by generation while the queue drains.
                self.pending_request = Some(request);
            }
            Err(TrySendError::Disconnected(_)) => {
                self.failure = Some("Unable to load views: navigation worker disconnected".into());
            }
        }
    }

    pub fn visible(&self, tab: ResultsTab) -> bool {
        use ResultsTab::*;
        let Some(p) = &self.presence else {
            return false;
        };
        match tab {
            Files | Explorer => p.files,
            Artifacts => p.artifacts,
            Cypher | Compare => p.files || p.artifacts,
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
            ResultsTab::Cypher => "No indexed files or artifacts available to query in this scope.",
            ResultsTab::Compare => "Add indexed data sources to compare files and artifacts.",
            _ => "No files indexed in this scope.",
        }
    }

    pub fn file_types(&self) -> &[martyrdom_api::native::FileTypeGroup] {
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
            revisions: Arc::new(revisions),
        })
    }

    pub(super) fn refresh_navigation_index(&mut self) {
        if let Some(scope) = self.navigation.scope.as_ref()
            && self.matches_navigation_scope(Some(scope))
        {
            let request_scope = scope.clone();
            self.navigation.generation = self.navigation.generation.wrapping_add(1);
            self.navigation.pending_request = Some((request_scope, self.navigation.generation));
            self.navigation.failure = None;
            self.navigation.send_pending(&self.navigation_tx);
        }
    }

    // Called every frame. Compare the same ordered revisions as navigation_scope
    // without allocating an owned request until something actually changes.
    fn matches_navigation_scope(&self, candidate: Option<&Scope>) -> bool {
        let Some(case) = self.active_case.as_deref().filter(|_| {
            self.sources_verified && !self.preferences_loading && self.deletion_pending.is_none()
        }) else {
            return candidate.is_none();
        };
        let Some(scope) = candidate else {
            return false;
        };
        scope.case == case
            && scope.source == self.source_filter
            && self
                .sources
                .iter()
                .filter(|s| s.case_id == case && scope.source.as_ref().is_none_or(|id| *id == s.id))
                .map(|s| {
                    (
                        &s.id,
                        &s.created_at,
                        &s.updated_at,
                        &s.status,
                        s.file_count,
                        s.artifact_count,
                    )
                })
                .eq(scope
                    .revisions
                    .iter()
                    .map(|r| (&r.0, &r.1, &r.2, &r.3, r.4, r.5)))
    }

    pub(super) fn sync_navigation(&mut self) {
        if self.matches_navigation_scope(self.navigation.scope.as_ref()) {
            self.navigation.send_pending(&self.navigation_tx);
            return;
        }
        let scope = self.navigation_scope();
        // Running jobs update counts and timestamps frequently. Keep existing
        // navigation until its replacement arrives, but never across identities.
        let same_sources = self
            .navigation
            .scope
            .as_ref()
            .zip(scope.as_ref())
            .is_some_and(|(a, b)| a.same_sources(b));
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
        self.navigation.pending_request = Some((scope, self.navigation.generation));
        self.navigation.send_pending(&self.navigation_tx);
    }

    pub(super) fn apply_navigation(
        &mut self,
        scope: Scope,
        generation: u64,
        result: super::Result<NavigationPresence>,
    ) {
        if self.navigation.generation != generation || !self.matches_navigation_scope(Some(&scope))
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
        if std::env::var_os("MARTYRDOM_NAV_DIAGNOSTICS").is_some() {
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

    fn scope(source: &str) -> Scope {
        Scope {
            case: "case".into(),
            source: Some(source.into()),
            revisions: Arc::default(),
        }
    }

    #[test]
    fn saturated_queue_retries_only_the_latest_scope() {
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        sender.try_send((scope("old"), 0)).unwrap();
        let mut nav = Navigation::default();
        nav.generation = 1;
        nav.pending_request = Some((scope("intermediate"), 1));
        nav.send_pending(&sender);
        assert!(nav.pending_request.is_some());
        assert!(nav.failure.is_none());
        nav.generation = 2;
        nav.scope = Some(scope("latest"));
        nav.pending_request = Some((scope("latest"), 2));
        nav.send_pending(&sender);
        assert_eq!(receiver.try_recv().unwrap(), (scope("old"), 0));
        nav.send_pending(&sender);
        assert_eq!(receiver.try_recv().unwrap(), (scope("latest"), 2));
        assert!(nav.pending_request.is_none());
        assert!(nav.failure.is_none());
    }

    #[test]
    fn invalidation_cancels_unsent_navigation_and_disconnect_is_an_error() {
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let mut nav = Navigation::default();
        nav.pending_request = Some((scope("removed"), 0));
        nav.invalidate();
        nav.send_pending(&sender);
        assert!(receiver.try_recv().is_err());
        drop(receiver);
        nav.pending_request = Some((scope("current"), nav.generation));
        nav.send_pending(&sender);
        assert!(nav.pending_request.is_none());
        assert!(nav.failure.as_deref().unwrap().contains("disconnected"));
    }
    #[test]
    fn invalidation_drops_previous_scope_type_counts() {
        let mut nav = Navigation {
            presence: Some(NavigationPresence {
                files: true,
                file_types: vec![martyrdom_api::native::FileTypeGroup {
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
            revisions: Arc::default(),
        });
        assert!(nav.visible(ResultsTab::Summary));
        assert!(nav.tag("Sensitive"));
        assert!(!nav.tag("Notable"));
        nav.invalidate();
        assert!(!nav.visible(ResultsTab::Registry));
        assert!(nav.pending());
    }
}
