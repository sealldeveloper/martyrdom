use super::{Desktop, ResultsTab, mcp::Bridge};
use eframe::egui;
use serde_json::json;
use std::time::{Duration, Instant};

pub const SKILL: &str = include_str!("../skills/martyrdom/SKILL.md");

#[derive(Default)]
pub struct Integration {
    pub open: bool,
    session: Option<(String, Bridge)>,
    refreshed: Option<Instant>,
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
            refreshed,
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
                        *message = "Access revoked.";
                    }
                } else if ui.button("Enable for this session").clicked() {
                    match Bridge::start() {
                        Ok(bridge) => {
                            *session = Some((case.into(), bridge));
                            *refreshed = None;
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
        let interval = Duration::from_millis(250);
        ctx.request_repaint_after(interval);
        if refreshed.is_none_or(|time| time.elapsed() >= interval) {
            *refreshed = Some(Instant::now());
            let sources = self.sources_verified.then(|| self.sources.iter().filter(|s| s.case_id == case).take(256).map(|s| {
                json!({"kind":s.kind,"status":s.status,"files":s.file_count,"artifacts":s.artifact_count})
            }).collect::<Vec<_>>());
            let facets = &self.artifact_facets_view;
            let counts = (self.sources_verified
                && facets.scope() == Some((case, self.source_filter.as_deref()))
                && facets.tree().is_some())
            .then(|| {
                facets
                    .observed_types()
                    .iter()
                    .take(1024)
                    .map(|t| json!({"type":t.artifact_type,"count":t.count}))
                    .collect::<Vec<_>>()
            });
            let available: Vec<_> = [
                ResultsTab::Files,
                ResultsTab::Artifacts,
                ResultsTab::Accounts,
                ResultsTab::Registry,
                ResultsTab::Summary,
            ]
            .into_iter()
            .filter(|tab| self.navigation.visible(*tab))
            .map(|tab| format!("{tab:?}").to_lowercase())
            .collect();
            bridge.update(json!({
                "status":{"available_views":available,"case_open":true,"view":format!("{:?}",self.tab).to_lowercase(),"active_jobs":self.jobs.iter().filter(|j| matches!(j.status.as_str(), "queued" | "running")).count()},
                "sources":{"items":sources,"truncated":self.sources.len()>256},
                "artifact_counts":{"items":counts,"source_filtered":self.source_filter.is_some(),"refreshing":facets.is_loading(),"truncated":facets.observed_types().len()>1024}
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
