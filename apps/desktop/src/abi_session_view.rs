use super::{Command, Desktop, ResultsTab, evidence_links};
use eframe::egui;
use martyrdom_api::models::{ArtifactRecord, FileRecord};
use martyrdom_workbench::session_ipc::{
    SessionServer, UiAction, UiArtifactSelection, UiFileSelection, UiStateSnapshot,
};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, atomic::AtomicBool};

pub const SKILL: &str = include_str!("../skills/martyrdom/SKILL.md");

const ALL_TABS: [ResultsTab; 11] = [
    ResultsTab::Files,
    ResultsTab::Artifacts,
    ResultsTab::Cypher,
    ResultsTab::Compare,
    ResultsTab::Accounts,
    ResultsTab::Registry,
    ResultsTab::Summary,
    ResultsTab::Explorer,
    ResultsTab::Browser,
    ResultsTab::Geolocation,
    ResultsTab::DeletedFiles,
];

fn tab_to_view_name(tab: ResultsTab) -> &'static str {
    match tab {
        ResultsTab::Files => "files",
        ResultsTab::Artifacts => "artifacts",
        ResultsTab::Cypher => "query",
        ResultsTab::Compare => "compare",
        ResultsTab::Accounts => "accounts",
        ResultsTab::Registry => "registry",
        ResultsTab::Summary => "summary",
        ResultsTab::Explorer => "explorer",
        ResultsTab::Browser => "web",
        ResultsTab::Geolocation => "geo",
        ResultsTab::DeletedFiles => "deleted",
    }
}

fn view_name_to_tab(view: &str) -> Option<ResultsTab> {
    match view {
        "files" => Some(ResultsTab::Files),
        "artifacts" => Some(ResultsTab::Artifacts),
        "query" | "cypher" => Some(ResultsTab::Cypher),
        "compare" => Some(ResultsTab::Compare),
        "accounts" => Some(ResultsTab::Accounts),
        "registry" => Some(ResultsTab::Registry),
        "summary" => Some(ResultsTab::Summary),
        "explorer" => Some(ResultsTab::Explorer),
        "web" => Some(ResultsTab::Browser),
        "geo" => Some(ResultsTab::Geolocation),
        "deleted" => Some(ResultsTab::DeletedFiles),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ToolKind {
    Coverage,
    Snapshots,
    Gallery,
    Investigation,
    Sessions,
    MemoryExplorer,
    BrowserDownloads,
    CrossDeviceCorrelation,
}

const ALL_TOOLS: [ToolKind; 8] = [
    ToolKind::Coverage,
    ToolKind::Snapshots,
    ToolKind::Gallery,
    ToolKind::Investigation,
    ToolKind::Sessions,
    ToolKind::MemoryExplorer,
    ToolKind::BrowserDownloads,
    ToolKind::CrossDeviceCorrelation,
];

impl ToolKind {
    fn name(self) -> &'static str {
        match self {
            Self::Coverage => "coverage",
            Self::Snapshots => "snapshots",
            Self::Gallery => "gallery",
            Self::Investigation => "investigation",
            Self::Sessions => "sessions",
            Self::MemoryExplorer => "memory_explorer",
            Self::BrowserDownloads => "browser_downloads",
            Self::CrossDeviceCorrelation => "cross_device_correlation",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "coverage" => Some(Self::Coverage),
            "snapshots" => Some(Self::Snapshots),
            "gallery" => Some(Self::Gallery),
            "investigation" => Some(Self::Investigation),
            "sessions" => Some(Self::Sessions),
            "memory_explorer" => Some(Self::MemoryExplorer),
            "browser_downloads" => Some(Self::BrowserDownloads),
            "cross_device_correlation" => Some(Self::CrossDeviceCorrelation),
            _ => None,
        }
    }
}

fn open_tools_from_mask(mask: u8) -> Vec<String> {
    ALL_TOOLS
        .into_iter()
        .enumerate()
        .filter(|(bit, _)| mask & (1u8 << bit) != 0)
        .map(|(_, tool)| tool.name().to_owned())
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SnapshotStamp {
    online: bool,
    active_case_hash: Option<u64>,
    active_case_name_hash: Option<u64>,
    source_filter_hash: Option<u64>,
    tab: ResultsTab,
    available_mask: u16,
    active_jobs: usize,
    sources_verified: bool,
    source_count: usize,
    refreshing: bool,
    selected_file_hash: Option<u64>,
    selected_artifact_hash: Option<u64>,
    open_tools_mask: u8,
    allow_secrets: bool,
}

fn hash_str(value: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

fn hash_file(file: &FileRecord) -> u64 {
    let mut hasher = DefaultHasher::new();
    file.id.hash(&mut hasher);
    file.data_source_id.hash(&mut hasher);
    file.name.hash(&mut hasher);
    file.path.hash(&mut hasher);
    file.kind.hash(&mut hasher);
    file.size.hash(&mut hasher);
    file.mime_type.hash(&mut hasher);
    hasher.finish()
}

fn hash_artifact(artifact: &ArtifactRecord) -> u64 {
    let mut hasher = DefaultHasher::new();
    artifact.id.hash(&mut hasher);
    artifact.data_source_id.hash(&mut hasher);
    artifact.artifact_type.hash(&mut hasher);
    artifact.title.hash(&mut hasher);
    artifact.file_id.hash(&mut hasher);
    hasher.finish()
}

#[derive(Default)]
pub struct Integration {
    pub open: bool,
    session: Option<SessionServer>,
    allow_secrets: bool,
    snapshot_stamp: Option<SnapshotStamp>,
    message: &'static str,
}

impl Integration {
    pub(super) fn invalidate_snapshot(&mut self) {
        self.snapshot_stamp = None;
    }
}

impl Desktop {
    fn open_tools_mask(&self) -> u8 {
        let flags = [
            self.coverage.open,
            self.snapshots.open,
            self.gallery.open,
            self.investigation.open,
            self.sessions.open,
            self.memory_explorer.open,
            self.links.mode == Some(evidence_links::Mode::Downloads),
            self.links.mode == Some(evidence_links::Mode::Devices),
        ];
        flags.into_iter().enumerate().fold(0u8, |mask, (bit, is_open)| {
            if is_open { mask | (1u8 << bit) } else { mask }
        })
    }

    pub(super) fn abi_session_ui(&mut self, ctx: &egui::Context) {
        if !self.online {
            self.abi_session = Integration::default();
            return;
        }
        let core_handle = Arc::clone(&self.core_handle);
        let Integration {
            open,
            session,
            allow_secrets,
            snapshot_stamp,
            message,
        } = &mut self.abi_session;
        if *open {
            egui::Window::new("ABI session")
                .open(open)
                .default_width(440.)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.set_max_width(440.);
                    ui.label("Connect a local ABI client or automation script to this live desktop session. It can drive the workbench UI and run forensic operations on the open workspace without lock conflicts.");
                    ui.separator();
                    let mut disable = false;
                    if let Some(server) = session.as_ref() {
                        ui.strong(format!("Enabled on 127.0.0.1:{}", server.port()));
                        ui.label("Paste the copied session JSON into your local ABI client or script environment. The private token expires when you disable this session or quit Martyrdom.");
                        if ui
                            .checkbox(allow_secrets, "Allow secret reveal and recovery")
                            .changed()
                        {
                            server.set_allow_secrets(*allow_secrets);
                            *snapshot_stamp = None;
                            *message = if *allow_secrets {
                                "Secret reveal and recovery enabled for this session."
                            } else {
                                "Secret reveal and recovery disabled for this session."
                            };
                        }
                        ui.horizontal_wrapped(|ui| {
                            if ui.button("Copy session config").clicked() {
                                ctx.copy_text(server.config_json(None, None));
                                *message =
                                    "Session configuration copied. Clear your clipboard after setup.";
                            }
                            if ui.button("Disable").clicked() {
                                disable = true;
                            }
                        });
                    } else if ui.button("Enable for this session").clicked() {
                        let wake_ctx = ctx.clone();
                        match SessionServer::start(
                            Arc::clone(&core_handle),
                            Arc::new(AtomicBool::new(false)),
                            move || wake_ctx.request_repaint(),
                        ) {
                            Ok(server) => {
                                *session = Some(server);
                                *allow_secrets = false;
                                *snapshot_stamp = None;
                                *message = "";
                            }
                            Err(_) => *message = "Could not start the local ABI session.",
                        }
                    }
                    if disable {
                        *session = None;
                        *allow_secrets = false;
                        *snapshot_stamp = None;
                        *message = "Session disabled and token revoked.";
                    }
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Copy skill").clicked() {
                            ctx.copy_text(SKILL.into());
                            *message = "Skill copied.";
                        }
                        ui.weak("Save as martyrdom/SKILL.md for your agent or worker.");
                    });
                    if !message.is_empty() {
                        ui.label(*message);
                    }
                });
        }
        if self.abi_session.session.is_none() {
            return;
        }

        let active_case_name = self.active_case.as_deref().and_then(|id| {
            self.cases
                .iter()
                .find(|case| case.id == id)
                .map(|case| case.name.as_str())
        });
        let available_mask = ALL_TABS
            .iter()
            .enumerate()
            .fold(0u16, |mask, (bit, &tab)| {
                if self.navigation.visible(tab) {
                    mask | (1u16 << bit)
                } else {
                    mask
                }
            });
        let active_jobs = self
            .jobs
            .iter()
            .filter(|job| matches!(job.status.as_str(), "queued" | "running"))
            .count();
        let source_count = self
            .active_case
            .as_deref()
            .filter(|_| self.sources_verified)
            .map_or(0, |case_id| {
                self.sources
                    .iter()
                    .filter(|source| source.case_id == case_id)
                    .count()
            });
        let refreshing = self.files_loading
            || self.artifacts_loading
            || self.artifact_facets_view.is_loading()
            || self.summary_loading
            || self.preferences_loading;
        let selected_file_record = self.inspector_file().or_else(|| {
            self.selected_file
                .as_deref()
                .and_then(|id| self.files.iter().find(|file| file.id == id))
        });
        let selected_artifact_record = self
            .selected_artifact
            .as_deref()
            .and_then(|id| self.artifacts.iter().find(|artifact| artifact.id == id));
        let open_tools_mask = self.open_tools_mask();
        let allow_secrets = self.abi_session.allow_secrets;

        let stamp = SnapshotStamp {
            online: self.online,
            active_case_hash: self.active_case.as_deref().map(hash_str),
            active_case_name_hash: active_case_name.map(hash_str),
            source_filter_hash: self.source_filter.as_deref().map(hash_str),
            tab: self.tab,
            available_mask,
            active_jobs,
            sources_verified: self.sources_verified,
            source_count,
            refreshing,
            selected_file_hash: selected_file_record.map(hash_file),
            selected_artifact_hash: selected_artifact_record.map(hash_artifact),
            open_tools_mask,
            allow_secrets,
        };

        if self.abi_session.snapshot_stamp != Some(stamp) {
            let available_views = ALL_TABS
                .into_iter()
                .enumerate()
                .filter(|(bit, _)| available_mask & (1u16 << bit) != 0)
                .map(|(_, tab)| tab_to_view_name(tab).to_owned())
                .collect();
            let snapshot = UiStateSnapshot {
                online: self.online,
                case_open: self.active_case.is_some(),
                active_case_id: self.active_case.clone(),
                active_case_name: active_case_name.map(str::to_owned),
                active_source_filter: self.source_filter.clone(),
                view: tab_to_view_name(self.tab).to_owned(),
                available_views,
                active_jobs,
                sources_verified: self.sources_verified,
                source_count,
                refreshing,
                selected_file: selected_file_record.map(|file| UiFileSelection {
                    id: file.id.clone(),
                    data_source_id: file.data_source_id.clone(),
                    name: file.name.clone(),
                    path: file.path.clone(),
                    kind: file.kind.clone(),
                    size: file.size,
                    mime_type: file.mime_type.clone(),
                }),
                selected_artifact: selected_artifact_record.map(|artifact| UiArtifactSelection {
                    id: artifact.id.clone(),
                    data_source_id: artifact.data_source_id.clone(),
                    artifact_type: artifact.artifact_type.clone(),
                    title: artifact.title.clone(),
                    file_id: artifact.file_id.clone(),
                }),
                open_tools: open_tools_from_mask(open_tools_mask),
                secrets_allowed: allow_secrets,
            };
            if let Some(server) = self.abi_session.session.as_ref() {
                server.update_ui_state(snapshot);
            }
            self.abi_session.snapshot_stamp = Some(stamp);
        }

        if ctx.memory(|m| m.top_modal_layer().is_some())
            || self.deletion_pending.is_some()
            || self.deletion_target.is_some()
        {
            return;
        }

        let actions = self
            .abi_session
            .session
            .as_ref()
            .map(SessionServer::drain_ui_actions)
            .unwrap_or_default();
        if actions.is_empty() {
            return;
        }
        for action in actions {
            self.apply_abi_ui_action(action);
        }
        self.abi_session.snapshot_stamp = None;
        ctx.request_repaint();
    }

    fn apply_abi_ui_action(&mut self, action: UiAction) {
        match action {
            UiAction::Navigate { view } => {
                if let Some(target) = view_name_to_tab(&view)
                    && self.navigation.visible(target)
                {
                    self.explorer_tab(target);
                }
            }
            UiAction::SelectCase { case_id } => {
                self.dispatch(Command::ListCases);
                self.open_case(case_id);
            }
            UiAction::SelectSource { source_id } => {
                self.select_scope(source_id);
            }
            UiAction::SelectFile { file_id } => {
                self.select_files_row(file_id);
                if self.tab != ResultsTab::Files
                    && self.tab != ResultsTab::Explorer
                    && self.navigation.visible(ResultsTab::Files)
                {
                    self.explorer_tab(ResultsTab::Files);
                }
            }
            UiAction::SelectArtifact { artifact_id } => {
                self.selected_artifact = Some(artifact_id);
                self.artifact_reveal.clear();
                if self.navigation.visible(ResultsTab::Artifacts) {
                    self.explorer_tab(ResultsTab::Artifacts);
                }
            }
            UiAction::OpenTool { tool, open } => {
                let Some(kind) = ToolKind::from_name(&tool) else {
                    return;
                };
                match kind {
                    ToolKind::Coverage => self.coverage.open = open,
                    ToolKind::Snapshots => self.snapshots.open = open,
                    ToolKind::Gallery => self.gallery.open = open,
                    ToolKind::Investigation => self.investigation.open = open,
                    ToolKind::Sessions => self.sessions.open = open,
                    ToolKind::MemoryExplorer => {
                        self.memory_explorer.open = open;
                        if open && let Some(source) = &self.source_filter {
                            self.memory_explorer.source.clone_from(source);
                        }
                    }
                    ToolKind::BrowserDownloads => {
                        if open {
                            self.links.mode = Some(evidence_links::Mode::Downloads);
                        } else if self.links.mode == Some(evidence_links::Mode::Downloads) {
                            self.links.mode = None;
                        }
                    }
                    ToolKind::CrossDeviceCorrelation => {
                        if open {
                            self.links.mode = Some(evidence_links::Mode::Devices);
                        } else if self.links.mode == Some(evidence_links::Mode::Devices) {
                            self.links.mode = None;
                        }
                    }
                }
            }
            UiAction::Refresh => {
                self.dispatch(Command::ListCases);
                if let Some(case_id) = self.active_case.clone() {
                    self.dispatch(Command::OpenCase(case_id));
                    self.refresh_files(None);
                    self.refresh_artifacts(None);
                    self.refresh_artifact_facets();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_name_round_trips() {
        let expected = [
            (ResultsTab::Files, "files"),
            (ResultsTab::Artifacts, "artifacts"),
            (ResultsTab::Cypher, "query"),
            (ResultsTab::Compare, "compare"),
            (ResultsTab::Accounts, "accounts"),
            (ResultsTab::Registry, "registry"),
            (ResultsTab::Summary, "summary"),
            (ResultsTab::Explorer, "explorer"),
            (ResultsTab::Browser, "web"),
            (ResultsTab::Geolocation, "geo"),
            (ResultsTab::DeletedFiles, "deleted"),
        ];
        assert_eq!(ALL_TABS.len(), expected.len());
        for (tab, name) in expected {
            assert_eq!(tab_to_view_name(tab), name);
            assert_eq!(view_name_to_tab(name), Some(tab));
        }
        for tab in ALL_TABS {
            let name = tab_to_view_name(tab);
            assert_eq!(view_name_to_tab(name), Some(tab));
        }
        assert_eq!(view_name_to_tab(""), None);
        assert_eq!(view_name_to_tab("browser"), None);
        assert_eq!(view_name_to_tab("geolocation"), None);
        assert_eq!(view_name_to_tab("deletedfiles"), None);
    }

    #[test]
    fn tool_name_round_trips() {
        let expected = [
            (ToolKind::Coverage, "coverage"),
            (ToolKind::Snapshots, "snapshots"),
            (ToolKind::Gallery, "gallery"),
            (ToolKind::Investigation, "investigation"),
            (ToolKind::Sessions, "sessions"),
            (ToolKind::MemoryExplorer, "memory_explorer"),
            (ToolKind::BrowserDownloads, "browser_downloads"),
            (ToolKind::CrossDeviceCorrelation, "cross_device_correlation"),
        ];
        assert_eq!(ALL_TOOLS.len(), expected.len());
        for (idx, (tool, name)) in expected.into_iter().enumerate() {
            assert_eq!(tool.name(), name);
            assert_eq!(ToolKind::from_name(name), Some(tool));
            assert_eq!(open_tools_from_mask(1u8 << idx), vec![name.to_owned()]);
        }
        assert_eq!(
            open_tools_from_mask(u8::MAX),
            ALL_TOOLS
                .into_iter()
                .map(|tool| tool.name().to_owned())
                .collect::<Vec<_>>()
        );
        assert!(open_tools_from_mask(0).is_empty());
        assert_eq!(ToolKind::from_name(""), None);
        assert_eq!(ToolKind::from_name("unknown_tool"), None);
    }
}
