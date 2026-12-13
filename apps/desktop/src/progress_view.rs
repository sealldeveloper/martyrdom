//! Read-only, bounded job/run drilldown. Queries and joins run on the case worker.
use eframe::egui;
use postmortem_api::{
    NativeCore,
    models::{DataSourceRecord, JobRecord, ModuleRunRecord, TechniqueSummary},
    native::NativeProgress,
};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

const POLL: Duration = Duration::from_secs(2);
const PAGE: usize = 25;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Request {
    case: String,
    source: Option<String>,
    serial: u64,
}

pub(super) struct Snapshot {
    records: NativeProgress,
    by_job: HashMap<String, usize>,
}

impl Request {
    pub(super) fn load(&self, core: &NativeCore) -> super::Result<Snapshot> {
        let records = core
            .analysis_progress(&self.case, self.source.as_deref())
            .map_err(|e| e.to_string())?;
        self.project(records)
    }

    fn project(&self, mut records: NativeProgress) -> super::Result<Snapshot> {
        let matches = |case: &str, source: &str| {
            case == self.case && self.source.as_deref().is_none_or(|id| id == source)
        };
        if records
            .jobs
            .iter()
            .any(|job| !matches(&job.case_id, &job.data_source_id))
            || records
                .runs
                .iter()
                .any(|run| !matches(&run.case_id, &run.data_source_id))
        {
            return Err("Progress records did not match the requested scope.".into());
        }
        records.jobs.reverse();
        records.runs.reverse();
        let by_job = records
            .jobs
            .iter()
            .enumerate()
            .map(|(i, job)| (job.id.clone(), i))
            .collect();
        Ok(Snapshot { records, by_job })
    }
}

impl Snapshot {
    // A legacy run can lack a job, or its job can be outside the bounded page.
    // Never infer a total, phase, or parent from a different attempt.
    fn job_for(&self, run: &ModuleRunRecord) -> Option<&JobRecord> {
        self.by_job
            .get(&run.job_id)
            .and_then(|i| self.records.jobs.get(*i))
            .filter(|job| {
                !run.job_id.is_empty()
                    && job.case_id == run.case_id
                    && job.data_source_id == run.data_source_id
                    && job.technique_id.as_deref() == Some(run.technique_id.as_str())
                    && job.technique_version.as_deref() == Some(run.technique_version.as_str())
            })
    }
}

#[derive(Default)]
pub(super) struct ProgressView {
    pub(super) open: bool,
    serial: u64,
    request: Option<Request>,
    loading: bool,
    refreshed: Option<Instant>,
    data: Option<Snapshot>,
    error: Option<String>,
    history: bool,
    jobs_tab: bool,
    page: usize,
}

fn progress_counts(processed: u64, total: Option<u64>) -> (f32, String) {
    let Some(n) = total.filter(|&n| n > 0) else {
        return (0., format!("{processed} processed"));
    };
    // Rounding 999/1000 to 100% would imply the last unit was processed.
    let percent = u128::from(processed.min(n)) * 100 / u128::from(n);
    let fraction = (processed.min(n) as f64 / n as f64) as f32;
    (fraction, format!("{processed} / {n}   ·   {percent}%"))
}

impl ProgressView {
    pub(super) fn clear(&mut self) {
        *self = Self {
            serial: self.serial,
            ..Self::default()
        };
    }

    fn begin(&mut self, case: &str, source: Option<&str>) -> Request {
        self.serial = self
            .serial
            .checked_add(1)
            .expect("progress request counter exhausted");
        let request = Request {
            case: case.to_owned(),
            source: source.map(str::to_owned),
            serial: self.serial,
        };
        self.request = Some(request.clone());
        self.loading = true;
        self.error = None;
        request
    }

    pub(super) fn apply(&mut self, request: Request, result: super::Result<Snapshot>) {
        if !self.loading || self.request.as_ref() != Some(&request) {
            return;
        }
        self.loading = false;
        self.refreshed = Some(Instant::now());
        match result {
            Ok(snapshot) => {
                // An ingest-only case has jobs but no technique runs. Open the
                // populated tab once; subsequent refreshes respect the user's tab.
                if self.data.is_none()
                    && snapshot.records.runs.is_empty()
                    && !snapshot.records.jobs.is_empty()
                {
                    self.jobs_tab = true;
                    self.page = 0;
                }
                self.data = Some(snapshot);
            }
            Err(message) => {
                self.data = None;
                self.error = Some(message);
            }
        }
    }

    pub(super) fn dock(
        &mut self,
        ui: &mut egui::Ui,
        case: &str,
        source: Option<&str>,
        sources: &[DataSourceRecord],
        techniques: &[TechniqueSummary],
        jobs: &[JobRecord],
        latest: Option<&[JobRecord]>,
        enabled: bool,
        can_retry: bool,
    ) -> (Option<Request>, Option<super::Command>) {
        let mut parents: Vec<_> = jobs
            .iter()
            .filter(|j| {
                j.case_id == case
                    && j.parent_job_id.is_none()
                    && source.is_none_or(|id| id == j.data_source_id)
                    && sources
                        .iter()
                        .any(|s| s.case_id == case && s.id == j.data_source_id)
            })
            .collect();
        parents.sort_by_key(|j| match j.status.as_str() {
            "running" => 0,
            "queued" => 1,
            _ => 2,
        });
        let Some(current) = parents.first() else {
            self.clear();
            return (None, None);
        };
        let active = parents
            .iter()
            .filter(|j| matches!(j.status.as_str(), "running" | "queued"))
            .count();
        let mut action = None;
        let mut request = None;
        egui::Panel::bottom("analysis-summary")
            .exact_size(32.)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(super::theme::SUBTLE)
                    .inner_margin(egui::Margin::symmetric(10, 0)),
            )
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    if ui
                        .button(if self.open { "Hide details" } else { "Details" })
                        .clicked()
                    {
                        if self.open {
                            self.clear();
                        } else {
                            self.open = true;
                        }
                    }
                    ui.strong("Current run")
                        .on_hover_text("Progress for this plan only, not the entire source.");
                    let color = match current.status.as_str() {
                        "failed" => ui.visuals().error_fg_color,
                        "cancelled" | "skipped" => super::theme::MUTED,
                        "complete" => egui::Color32::from_rgb(114, 189, 145),
                        _ => super::theme::ACCENT,
                    };
                    ui.colored_label(color, &current.status);
                    if active > 1 {
                        ui.small(format!("{active} active"));
                    }
                    if ui.available_width() > 570. {
                        let name = source_label(sources, &current.data_source_id);
                        ui.add_sized(
                            [190., 20.],
                            egui::Label::new(name.replace(['\r', '\n'], " ")).truncate(),
                        )
                        .on_hover_text(name);
                    }
                    let total = current.total.filter(|&n| n > 0);
                    let (fraction, text) = progress_counts(current.processed, total);
                    if total.is_none() && active > 0 {
                        ui.spinner();
                    }
                    let counts = ui.painter().layout_no_wrap(
                        text.clone(),
                        egui::FontId::proportional(12.),
                        ui.visuals().text_color(),
                    );
                    let width =
                        ui.available_width() - counts.size().x - ui.spacing().item_spacing.x - 2.;
                    let message = current.error.as_ref().unwrap_or(&current.message);
                    // Missing totals have no meaningful percentage. Avoid a misleading
                    // empty bar on a completed job; use the space for its status instead.
                    let toggled = if width >= 48. {
                        let meter = if total.is_some() {
                            ui.add(
                                egui::ProgressBar::new(fraction)
                                    .corner_radius(0)
                                    .desired_width(width)
                                    .desired_height(9.)
                                    .fill(color),
                            )
                        } else {
                            ui.add_sized(
                                [width, 20.],
                                egui::Label::new(
                                    egui::RichText::new(message.replace(['\r', '\n'], " ")).small(),
                                )
                                .truncate(),
                            )
                        };
                        meter
                            .interact(egui::Sense::click())
                            .on_hover_text(message)
                            .clicked()
                    } else {
                        false
                    };
                    ui.add(egui::Label::new(egui::RichText::new(&text).size(12.)).truncate())
                        .on_hover_text(text);
                    if toggled {
                        if self.open {
                            self.clear();
                        } else {
                            self.open = true;
                        }
                    }
                });
            });
        if self.open {
            let mut details = |ui: &mut egui::Ui| {
                let visible = active.max(1);
                let previous = parents.len() - visible;
                let has_children = |job: &JobRecord| {
                    jobs.iter().any(|child| {
                        child.case_id == case
                            && child.data_source_id == job.data_source_id
                            && child.parent_job_id.as_ref() == Some(&job.id)
                    })
                };
                let standalone = visible == 1 && !has_children(current);
                ui.spacing_mut().item_spacing.y = 3.;
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.history, false, "Current");
                    let label = if previous == 0 {
                        "History".to_owned()
                    } else {
                        format!("History ({previous})")
                    };
                    ui.selectable_value(&mut self.history, true, label)
                        .on_hover_text(
                            "Previous attempts and all recorded jobs and technique runs",
                        );
                    if !self.history
                        && visible == 1
                        && let Some(latest) = latest
                        && let Some(s) = sources
                            .iter()
                            .find(|s| s.case_id == case && s.id == current.data_source_id)
                    {
                        let coverage = super::coverage::SourceCoverage::new(s, techniques, latest);
                        if coverage.total > 0 {
                            ui.separator();
                            let caption = coverage.caption();
                            ui.add(egui::Label::new(&caption).truncate())
                                .on_hover_text(&caption);
                        }
                    }
                    if !self.history && visible == 1 && !standalone {
                        ui.separator();
                        ui.add(
                            egui::Label::new(current.message.replace(['\r', '\n'], " ")).truncate(),
                        )
                        .on_hover_text(&current.message);
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt((
                        "analysis-dock-scroll",
                        case,
                        source,
                        self.history,
                        &current.id,
                    ))
                    .min_scrolled_height(36.)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let mut attempt = |ui: &mut egui::Ui, job: &JobRecord| {
                            let show_details = !self.history && standalone;
                            let analysis = !show_details && has_children(job);
                            let error_id = ui.scope_id().with(("attempt-error", &job.id));
                            let mut expanded =
                                ui.data(|d| d.get_temp::<bool>(error_id).unwrap_or(false));
                            ui.horizontal_wrapped(|ui| {
                                let name = source_label(sources, &job.data_source_id);
                                let width = (ui.available_width() * 0.36).min(320.);
                                let label = egui::Label::new(
                                    egui::RichText::new(name.replace(['\r', '\n'], " ")).strong(),
                                )
                                .truncate();
                                if show_details {
                                    ui.add(label).on_hover_text(name);
                                } else {
                                    ui.add_sized([width, 20.], label).on_hover_text(name);
                                }
                                if self.history || visible > 1 || show_details {
                                    ui.label(&job.status);
                                    ui.label(progress_counts(job.processed, job.total).1);
                                }
                                if analysis
                                    && matches!(job.status.as_str(), "queued" | "running")
                                    && ui
                                        .add_enabled(enabled, egui::Button::new("Cancel"))
                                        .clicked()
                                {
                                    action = Some(super::Command::CancelAnalysis {
                                        case_id: case.into(),
                                        source_id: job.data_source_id.clone(),
                                        job_id: job.id.clone(),
                                    });
                                }
                                if analysis
                                    && matches!(
                                        job.status.as_str(),
                                        "failed" | "skipped" | "cancelled"
                                    )
                                    && ui
                                        .add_enabled(
                                            enabled && can_retry,
                                            egui::Button::new("Retry"),
                                        )
                                        .clicked()
                                {
                                    action = Some(super::Command::RetryAnalysis {
                                        case_id: case.into(),
                                        source_id: job.data_source_id.clone(),
                                        job_id: job.id.clone(),
                                    });
                                }
                                // Keep the summary beside Retry so it doesn't cost a progress row.
                                if let Some(err) = &job.error {
                                    if ui
                                        .button(if expanded { "Hide error" } else { "Show error" })
                                        .clicked()
                                    {
                                        expanded = !expanded;
                                        ui.data_mut(|d| d.insert_temp(error_id, expanded));
                                    }
                                    if !expanded {
                                        let first = err
                                            .lines()
                                            .find(|s| !s.trim().is_empty())
                                            .unwrap_or("Error");
                                        let text = egui::RichText::new(first)
                                            .color(ui.visuals().error_fg_color);
                                        ui.add(egui::Label::new(text).truncate())
                                            .on_hover_text(err);
                                    }
                                } else if self.history || visible > 1 {
                                    let short = job.message.replace(['\r', '\n'], " ");
                                    ui.add(
                                        egui::Label::new(egui::RichText::new(short).small())
                                            .truncate(),
                                    )
                                    .on_hover_text(&job.message);
                                }
                            });
                            if show_details {
                                // Without child rows the summary used to be just a
                                // source name, with the job message clipped in the tabs.
                                diagnostics(ui, job.warning_count, &job.message, None);
                                times(
                                    ui,
                                    &job.created_at,
                                    job.started_at.as_deref(),
                                    job.completed_at.as_deref(),
                                );
                            }
                            if let Some(err) = job.error.as_ref().filter(|_| expanded) {
                                ui.colored_label(ui.visuals().error_fg_color, err);
                            }
                        };
                        if self.history {
                            if visible < parents.len() {
                                ui.strong("Previous attempts");
                                for job in &parents[visible..] {
                                    attempt(ui, job);
                                }
                                ui.separator();
                            }
                        } else {
                            for parent in &parents[..visible] {
                                attempt(ui, parent);
                                let mut children: Vec<_> = jobs
                                    .iter()
                                    .filter(|j| {
                                        j.case_id == case
                                            && j.data_source_id == parent.data_source_id
                                            && j.parent_job_id.as_ref() == Some(&parent.id)
                                    })
                                    .collect();
                                children.sort_by_key(|j| match j.status.as_str() {
                                    "running" => 0,
                                    "failed" => 1,
                                    "queued" => 2,
                                    _ => 3,
                                });
                                for (i, child) in children.iter().enumerate() {
                                    let run = self.data.as_ref().and_then(|s| {
                                        s.records.runs.iter().find(|r| {
                                            r.job_id == child.id && s.job_for(r).is_some()
                                        })
                                    });
                                    current_row(ui, child, run, techniques, sources, i);
                                }
                            }
                        }
                        request = self.show(ui, case, source, sources, techniques);
                    });
            };
            // On a short viewport the minimum dock leaves no room for a
            // result table. Show the same controls as a dismissible overlay
            // instead of clipping both lists or resetting the normal splitter.
            if ui.available_height() < 360. {
                let ctx = ui.ctx().clone();
                let mut close = false;
                let modal =
                    egui::Modal::new(egui::Id::unique("compact-progress")).show(&ctx, |ui| {
                        let size = ctx.content_rect().size() - egui::vec2(52., 52.);
                        ui.set_width(size.x.min(980.));
                        ui.horizontal(|ui| {
                            ui.strong("Analysis & ingest");
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    close = ui.button("Close").clicked();
                                },
                            );
                        });
                        ui.allocate_ui(
                            egui::vec2(ui.available_width(), (size.y - 36.).max(90.)),
                            &mut details,
                        );
                    });
                if close || modal.should_close() {
                    self.clear();
                    request = None;
                }
            } else {
                let height = (ui.available_height() * 0.4).clamp(125., 390.);
                egui::Panel::bottom("analysis-details")
                    .resizable(true)
                    .default_size(height.min(295.))
                    .min_size(110.)
                    .max_size(height)
                    .show(ui, details);
            }
        }
        (request, action)
    }

    fn show(
        &mut self,
        ui: &mut egui::Ui,
        case: &str,
        source: Option<&str>,
        sources: &[DataSourceRecord],
        techniques: &[TechniqueSummary],
    ) -> Option<Request> {
        if !self.open {
            return None;
        }
        if self
            .request
            .as_ref()
            .is_some_and(|r| r.case != case || r.source.as_deref() != source)
        {
            self.clear();
            self.open = true;
        }
        let mut refresh = false;
        if self.history || self.error.is_some() {
            ui.vertical(|ui| {
            ui.horizontal_wrapped(|ui| {
                let scope = match source {
                    Some(id) => format!("Source: {}", source_label(sources, id)),
                    None => "All sources in this case".to_string(),
                };
                refresh = ui.add_enabled(!self.loading, egui::Button::new("Refresh")).clicked();
                if self.loading { ui.spinner(); }
                ui.add(egui::Label::new(scope.replace(['\r', '\n'], " ")).truncate()).on_hover_text(scope);
            });
            if let Some(error) = &self.error { ui.colored_label(ui.visuals().error_fg_color, error); }
            let Some(snapshot) = &self.data else { return; };
            let records = &snapshot.records;
            if records.at_limit {
                ui.colored_label(ui.visuals().warn_fg_color, "Only the first 5,000 jobs and 5,000 runs are queried. Newer activity may be missing.");
            }
            ui.small("All attempts · updates every 2 seconds");
            ui.horizontal_wrapped(|ui| {
                if ui.selectable_value(&mut self.jobs_tab, false, format!("Technique runs ({})", records.runs.len())).changed() {
                    self.page = 0;
                }
                if ui.selectable_value(&mut self.jobs_tab, true, format!("Jobs ({})", records.jobs.len())).changed() {
                    self.page = 0;
                }
            });
            let count = if self.jobs_tab { records.jobs.len() } else { records.runs.len() };
            if count == 0 { ui.label("No records in this scope."); return; }
            let pages = count.div_ceil(PAGE);
            self.page = self.page.min(pages - 1);
            ui.horizontal(|ui| {
                if ui.add_enabled(self.page > 0, egui::Button::new("Previous")).clicked() { self.page -= 1; }
                ui.label(format!("Page {} of {pages}", self.page + 1));
                if ui.add_enabled(self.page + 1 < pages, egui::Button::new("Next")).clicked() { self.page += 1; }
            });
            let start = self.page * PAGE;
            ui.vertical(|ui| {
                for index in start..count.min(start + PAGE) {
                    if self.jobs_tab {
                        let job = &records.jobs[index];
                        egui::CollapsingHeader::new(summary(job.technique_id.as_deref(), techniques, &job.status, job.processed, job.total, job.warning_count, job.error.is_some()))
                            .wrap_mode(egui::TextWrapMode::Wrap)
                            .id_salt((case, "job", &job.id)).show(ui, |ui| {
                                job_details(ui, job, sources);
                            });
                    } else {
                        let run = &records.runs[index];
                        let job = snapshot.job_for(run);
                        egui::CollapsingHeader::new(summary(Some(&run.technique_id), techniques, &run.status, run.processed, job.and_then(|j| j.total), run.warning_count, run.error.is_some()))
                            .wrap_mode(egui::TextWrapMode::Wrap)
                            .id_salt((case, "run", &run.id)).show(ui, |ui| {
                                ui.label(format!("{} · {} · {}", run.technique_id, run.technique_version, crate::count_label(run.artifact_count, "artifact")));
                                ui.small(format!("Source: {} ({}) · Run: {}", source_label(sources, &run.data_source_id), run.data_source_id, run.id));
                                times(ui, &run.created_at, run.started_at.as_deref(), run.completed_at.as_deref());
                                diagnostics(ui, run.warning_count, &run.message, run.error.as_deref());
                                ui.separator();
                                if let Some(job) = job { job_details(ui, job, sources); }
                                else { ui.label(format!("Matching job unavailable in this snapshot: {}", run.job_id)); }
                            });
                    }
                }
            });
        });
        }
        if self.loading {
            return None;
        }
        let remaining = POLL.saturating_sub(self.refreshed.map_or(POLL, |last| last.elapsed()));
        if refresh || (self.error.is_none() && remaining.is_zero()) {
            return Some(self.begin(case, source));
        }
        if self.error.is_none() {
            ui.ctx().request_repaint_after(remaining);
        }
        None
    }
}

fn source_label<'a>(sources: &'a [DataSourceRecord], id: &'a str) -> &'a str {
    sources
        .iter()
        .find(|s| s.id == id)
        .map_or(id, |s| s.name.as_str())
}

fn current_row(
    ui: &mut egui::Ui,
    job: &JobRecord,
    run: Option<&ModuleRunRecord>,
    techniques: &[TechniqueSummary],
    sources: &[DataSourceRecord],
    index: usize,
) {
    use super::theme;
    let name = job.technique_id.as_deref().map_or("Worker", |id| {
        techniques
            .iter()
            .find(|t| t.id == id)
            .map_or(id, |t| t.name.as_str())
    });
    let color = match job.status.as_str() {
        "failed" => ui.visuals().error_fg_color,
        "running" => theme::ACCENT,
        "complete" => egui::Color32::from_rgb(114, 189, 145),
        _ => theme::SECONDARY,
    };
    let id = ui.make_persistent_id(("current-worker", &job.id));
    let fill = if index % 2 == 0 {
        theme::SURFACE
    } else {
        theme::BG
    };
    egui::Frame::new()
        .fill(fill)
        .inner_margin(egui::Margin::symmetric(5, 1))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.spacing_mut().interact_size.y = 21.;
            ui.spacing_mut().item_spacing.x = 6.;
            let (toggle, _, _) = egui::collapsing_header::CollapsingState::load_with_default_open(
                ui.ctx(),
                id,
                false,
            )
            .show_header(ui, |ui| {
                let width = ui.available_width();
                let cell = |ui: &mut egui::Ui, w: f32, text: &str, c| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(w, 19.),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_min_width(w);
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(text.replace(['\n', '\r'], " ")).color(c),
                                )
                                .truncate(),
                            )
                            .on_hover_text(text);
                        },
                    );
                };
                cell(ui, (width * 0.24).min(320.), name, theme::TEXT);
                cell(ui, 80., &job.status, color);
                if width > 860. {
                    let (fraction, _) = progress_counts(job.processed, job.total);
                    let meter = width * 0.14;
                    if job.total.is_some_and(|n| n > 0) {
                        ui.add(
                            egui::ProgressBar::new(fraction)
                                .corner_radius(0)
                                .desired_width(meter)
                                .desired_height(6.)
                                .fill(color),
                        );
                    } else {
                        ui.add_space(meter + ui.spacing().item_spacing.x);
                    }
                }
                if width > 580. {
                    let (_, counts) = progress_counts(job.processed, job.total);
                    cell(
                        ui,
                        132.,
                        if job.status == "queued" { "" } else { &counts },
                        theme::SECONDARY,
                    );
                }
                let findings = match run.map(|r| r.artifact_count) {
                    Some(1) => "1 finding".to_owned(),
                    Some(n) => format!("{n} findings"),
                    None => String::new(),
                };
                cell(ui, 100., &findings, theme::SECONDARY);
                if job.warning_count > 0 {
                    let warn = ui.visuals().warn_fg_color;
                    cell(
                        ui,
                        88.,
                        &crate::count_label(job.warning_count, "warning"),
                        warn,
                    );
                }
                let message = job.error.as_ref().unwrap_or(&job.message);
                let ink = if job.status == "failed" {
                    color
                } else {
                    theme::SECONDARY
                };
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(message.replace(['\n', '\r'], " ")).color(ink),
                    )
                    .truncate(),
                )
                .on_hover_text(message);
            })
            .body(|ui| {
                job_details(ui, job, sources);
                if let Some(r) = run {
                    diagnostics(ui, r.warning_count, &r.message, r.error.as_deref());
                }
            });
            if toggle.gained_focus() {
                toggle.scroll_to_me(None);
            }
        });
}

fn summary(
    id: Option<&str>,
    techniques: &[TechniqueSummary],
    status: &str,
    processed: u64,
    total: Option<u64>,
    warnings: u64,
    error: bool,
) -> String {
    let name = id.map_or("Job", |id| {
        techniques
            .iter()
            .find(|t| t.id == id)
            .map_or(id, |t| t.name.as_str())
    });
    let total = total.map_or_else(|| "?".into(), |t| t.to_string());
    let mut label = format!("{name} · {status} · {processed} / {total}");
    if warnings > 0 {
        label.push_str(&format!(" · warnings: {warnings}"));
    }
    if error {
        label.push_str(" · error");
    }
    label
}

fn job_details(ui: &mut egui::Ui, job: &JobRecord, sources: &[DataSourceRecord]) {
    ui.label(format!("Job: {} · {} · {}", job.id, job.status, job.phase));
    ui.small(format!(
        "Source: {} ({})",
        source_label(sources, &job.data_source_id),
        job.data_source_id
    ));
    if let Some(parent) = &job.parent_job_id {
        ui.small(format!("Parent job: {parent}"));
    }
    if let Some(id) = &job.technique_id {
        ui.small(format!(
            "Technique: {id} · {}",
            job.technique_version
                .as_deref()
                .unwrap_or("unknown version")
        ));
    }
    times(
        ui,
        &job.created_at,
        job.started_at.as_deref(),
        job.completed_at.as_deref(),
    );
    diagnostics(ui, job.warning_count, &job.message, job.error.as_deref());
}

fn times(ui: &mut egui::Ui, created: &str, start: Option<&str>, finish: Option<&str>) {
    // Wrap between timestamps, never between a label and its value.
    ui.horizontal_wrapped(|ui| {
        for (label, value) in [
            ("Created", created),
            ("Started", start.unwrap_or("Not recorded")),
            ("Finished", finish.unwrap_or("Not recorded")),
        ] {
            ui.add(
                egui::Label::new(egui::RichText::new(format!("{label}: {value}")).small()).extend(),
            );
        }
    });
}

fn diagnostics(ui: &mut egui::Ui, warnings: u64, message: &str, error: Option<&str>) {
    if warnings > 0 {
        ui.colored_label(ui.visuals().warn_fg_color, format!("Warnings: {warnings}"));
    }
    if !message.is_empty() {
        ui.label(message);
    }
    if let Some(error) = error {
        ui.colored_label(ui.visuals().error_fg_color, format!("Error: {error}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> NativeProgress {
        let job = JobRecord {
            id: "job1".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            technique_id: Some("tech".into()),
            technique_version: Some("1".into()),
            parent_job_id: Some("root".into()),
            status: "failed".into(),
            phase: "finalizing".into(),
            processed: 10,
            total: Some(20),
            warning_count: 2,
            message: "partial".into(),
            error: Some("job failed".into()),
            created_at: "time".into(),
            started_at: None,
            completed_at: None,
        };
        let run = ModuleRunRecord {
            id: "run1".into(),
            case_id: job.case_id.clone(),
            data_source_id: job.data_source_id.clone(),
            job_id: job.id.clone(),
            technique_id: "tech".into(),
            technique_version: "1".into(),
            status: "failed".into(),
            processed: 9,
            artifact_count: 3,
            warning_count: 1,
            message: "partial run".into(),
            error: Some("run failed".into()),
            created_at: "time".into(),
            started_at: None,
            completed_at: None,
        };
        NativeProgress {
            jobs: vec![job],
            runs: vec![run],
            at_limit: false,
        }
    }

    #[test]
    fn bottom_bar_never_rounds_unfinished_counts_to_complete() {
        assert!(progress_counts(999, Some(1000)).1.ends_with("99%"));
        assert!(
            progress_counts(u64::MAX - 1, Some(u64::MAX))
                .1
                .ends_with("99%")
        );
        assert!(progress_counts(10, Some(10)).1.ends_with("100%"));
        assert_eq!(progress_counts(4, Some(10)).0, 0.4);
        for total in [None, Some(0)] {
            assert_eq!(progress_counts(42, total), (0., "42 processed".into()));
        }
    }
    #[test]
    fn progress_rejects_wrong_case_source_and_late_same_scope_replies() {
        let mut view = ProgressView::default();
        assert!(view.begin("wrong", None).project(fixture()).is_err());
        assert!(
            view.begin("case", Some("wrong"))
                .project(fixture())
                .is_err()
        );
        let old = view.begin("case", None);
        view.clear();
        let current = view.begin("case", None);
        view.apply(old.clone(), old.project(fixture()));
        assert!(view.loading && view.data.is_none());
        view.apply(current.clone(), current.project(fixture()));
        assert!(!view.loading && view.data.is_some());
        let refresh = view.begin("case", None);
        view.apply(refresh, Err("unavailable".into()));
        assert!(view.data.is_none());
        assert_eq!(view.error.as_deref(), Some("unavailable"));
    }

    #[test]
    fn ingest_history_opens_jobs_once_and_respects_manual_tab_changes() {
        let mut view = ProgressView::default();
        let ingest = || {
            let mut records = fixture();
            records.runs.clear();
            records.jobs[0].parent_job_id = None;
            records
        };
        let request = view.begin("case", None);
        view.apply(request.clone(), request.project(ingest()));
        assert!(view.jobs_tab);
        view.jobs_tab = false;
        let refresh = view.begin("case", None);
        view.apply(refresh.clone(), refresh.project(ingest()));
        assert!(!view.jobs_tab);
    }

    #[test]
    fn run_link_preserves_independent_errors_and_requires_matching_attempt() {
        let request = ProgressView::default().begin("case", None);
        let snapshot = request.project(fixture()).unwrap();
        let mut run = snapshot.records.runs[0].clone();
        let job = snapshot.job_for(&run).unwrap();
        assert_eq!(job.total, Some(20));
        assert_eq!(job.error.as_deref(), Some("job failed"));
        assert_eq!(run.error.as_deref(), Some("run failed"));
        assert_eq!(run.message, "partial run");
        run.data_source_id = "other".into();
        assert!(snapshot.job_for(&run).is_none());
        run.data_source_id = "source".into();
        run.technique_version = "2".into();
        assert!(snapshot.job_for(&run).is_none());
        run.technique_version = "1".into();
        run.job_id.clear();
        assert!(snapshot.job_for(&run).is_none());
    }

    #[test]
    fn status_discloses_unknown_total_and_diagnostics_without_guessing_completion() {
        assert_eq!(
            summary(Some("tech"), &[], "failed", 3, None, 1, true),
            "tech · failed · 3 / ? · warnings: 1 · error"
        );
        assert_eq!(
            summary(None, &[], "queued", 0, Some(0), 0, false),
            "Job · queued · 0 / 0"
        );
    }
}
