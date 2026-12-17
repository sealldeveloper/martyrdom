use super::{Desktop, ResultsTab, mcp::Bridge};
use eframe::egui;
use serde_json::json;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

pub const SKILL: &str = include_str!("../skills/martyrdom/SKILL.md");

#[derive(Clone, Copy, PartialEq, Eq)]
struct SnapshotStamp {
    case_hash: u64,
    source_filter_hash: u64,
    source_filtered: bool,
    tab: ResultsTab,
    available_mask: u8,
    active_jobs: usize,
    sources_verified: bool,
    sources_len: usize,
    sources_hash: u64,
    facets_ready: bool,
    facets_loading: bool,
    observed_len: usize,
    observed_hash: u64,
}

fn hash_str(value: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

#[derive(Default)]
pub struct Integration {
    pub open: bool,
    session: Option<(String, Bridge)>,
    snapshot_stamp: Option<SnapshotStamp>,
    message: &'static str,
}

fn executable() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let mut path = exe;
    if let (Some(dir), Some(image)) = (std::env::var_os("APPDIR"), std::env::var_os("APPIMAGE")) {
        if path.starts_with(dir) && std::path::Path::new(&image).is_absolute() {
            path = image.into();
        }
    }
    path.into_os_string().into_string().ok()
}

impl Desktop {
    pub(super) fn mcp_ui(&mut self, ctx: &egui::Context) {
        let Some(case) = self.active_case.as_deref().filter(|_| self.online) else {
            self.mcp = Integration::default();
            return;
        };
        if self.mcp.session.as_ref().is_some_and(|(id, _)| id != case) {
            self.mcp = Integration::default();
        }
        let Integration {
            open,
            session,
            message,
            snapshot_stamp,
        } = &mut self.mcp;
        if *open {
            egui::Window::new("MCP integration").open(open).default_width(420.).resizable(false).show(ctx, |ui| {
                ui.set_max_width(420.);
                ui.label("Connect a local MCP client to this case. It can see source summaries and artifact counts, and switch views. It cannot read evidence or start analysis.");
                ui.separator();
                if let Some((_, bridge)) = session.as_ref() {
                    ui.strong("Enabled for this case");
                    ui.label("Paste the configuration into your client's local MCP settings. It contains a private token that expires when you disable access, change cases or quit.");
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Copy configuration").clicked() {
                            if let Some(path) = executable() {
                                ctx.copy_text(bridge.config(&path));
                                *message = "Configuration copied. Clear your clipboard after setup.";
                            } else { *message = "Could not locate the desktop executable."; }
                        }
                    });
                    if ui.button("Disable").clicked() {
                        *session = None;
                        *snapshot_stamp = None;
                        *message = "Access revoked.";
                    }
                } else if ui.button("Enable for this session").clicked() {
                    let wake_ctx = ctx.clone();
                    match Bridge::start_with_wake(move || wake_ctx.request_repaint()) {
                        Ok(bridge) => {
                            *session = Some((case.into(), bridge));
                            *snapshot_stamp = None;
                            *message = "";
                        }
                        Err(_) => *message = "Could not start the local MCP connection.",
                    }
                }
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Copy skill").clicked() {
                        ctx.copy_text(SKILL.into());
                        *message = "Skill copied.";
                    }
                    ui.weak("Save as martyrdom/SKILL.md in your client’s skills directory.");
                });
                if !message.is_empty() { ui.label(*message); }
            });
        }
        let Some((_, bridge)) = session else { return };
        let available_tabs = [
            ResultsTab::Files,
            ResultsTab::Artifacts,
            ResultsTab::Accounts,
            ResultsTab::Registry,
            ResultsTab::Summary,
        ];
        let available_mask = available_tabs
            .iter()
            .enumerate()
            .fold(0u8, |mask, (bit, &tab)| {
                if self.navigation.visible(tab) {
                    mask | (1u8 << bit)
                } else {
                    mask
                }
            });
        let active_jobs = self
            .jobs
            .iter()
            .filter(|j| matches!(j.status.as_str(), "queued" | "running"))
            .count();
        let sources_hash = if self.sources_verified {
            let mut hasher = DefaultHasher::new();
            let mut count = 0usize;
            for s in self.sources.iter().filter(|s| s.case_id == case).take(256) {
                count += 1;
                s.kind.hash(&mut hasher);
                s.status.hash(&mut hasher);
                s.file_count.hash(&mut hasher);
                s.artifact_count.hash(&mut hasher);
            }
            count.hash(&mut hasher);
            hasher.finish()
        } else {
            0
        };
        let facets = &self.artifact_facets_view;
        let facets_ready = self.sources_verified
            && facets.scope() == Some((case, self.source_filter.as_deref()))
            && facets.tree().is_some();
        let observed = facets.observed_types();
        let observed_hash = if facets_ready {
            let mut hasher = DefaultHasher::new();
            for t in observed.iter().take(1024) {
                t.artifact_type.hash(&mut hasher);
                t.count.hash(&mut hasher);
            }
            hasher.finish()
        } else {
            0
        };
        let stamp = SnapshotStamp {
            case_hash: hash_str(case),
            source_filter_hash: self.source_filter.as_deref().map_or(0, hash_str),
            source_filtered: self.source_filter.is_some(),
            tab: self.tab,
            available_mask,
            active_jobs,
            sources_verified: self.sources_verified,
            sources_len: self.sources.len(),
            sources_hash,
            facets_ready,
            facets_loading: facets.is_loading(),
            observed_len: observed.len(),
            observed_hash,
        };
        if *snapshot_stamp != Some(stamp) {
            *snapshot_stamp = Some(stamp);
            let sources = self.sources_verified.then(|| {
                self.sources
                    .iter()
                    .filter(|s| s.case_id == case)
                    .take(256)
                    .map(|s| {
                        json!({"kind":s.kind,"status":s.status,"files":s.file_count,"artifacts":s.artifact_count})
                    })
                    .collect::<Vec<_>>()
            });
            let counts = facets_ready.then(|| {
                observed
                    .iter()
                    .take(1024)
                    .map(|t| json!({"type":t.artifact_type,"count":t.count}))
                    .collect::<Vec<_>>()
            });
            let available: Vec<_> = available_tabs
                .into_iter()
                .enumerate()
                .filter(|(bit, _)| available_mask & (1u8 << bit) != 0)
                .map(|(_, tab)| format!("{tab:?}").to_lowercase())
                .collect();
            bridge.update(json!({
                "status":{"available_views":available,"case_open":true,"view":format!("{:?}",self.tab).to_lowercase(),"active_jobs":active_jobs},
                "sources":{"items":sources,"truncated":self.sources.len()>256},
                "artifact_counts":{"items":counts,"source_filtered":self.source_filter.is_some(),"refreshing":facets.is_loading(),"truncated":observed.len()>1024}
            }));
        }
        if ctx.memory(|m| m.top_modal_layer().is_some())
            || self.deletion_pending.is_some()
            || self.deletion_target.is_some()
        {
            return;
        }
        let target = match bridge.take_navigation().as_deref() {
            Some("files") => ResultsTab::Files,
            Some("artifacts") => ResultsTab::Artifacts,
            Some("accounts") => ResultsTab::Accounts,
            Some("registry") => ResultsTab::Registry,
            Some("summary") => ResultsTab::Summary,
            _ => return,
        };
        if self.navigation.visible(target) {
            self.explorer_tab(target);
        }
    }
}
