//! An independent, source-scoped reader. Never borrows the main artifact pager.
use super::{
    ArtifactQuery, ArtifactRecord, DataSourceRecord, JobRecord, NativeCore, Result,
    artifact_display, memory_compare, memory_process, memory_related, memory_view, theme,
};
use eframe::egui;
use std::time::{Duration, Instant};

const TYPES: &[(&str, &str)] = &[
    ("Overview", "memory.overview"),
    ("Processes", "memory.process"),
    ("Network", "memory.network"),
    ("Modules", "memory.module"),
    ("Services", "memory.service"),
    ("Hives", "memory.hive"),
    ("Map", "memory.map"),
];
const DISK: &[&str] = &[
    "os.prefetch_execution",
    "os.program_presence",
    "fs.mft_record",
];

#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    case: String,
    primary: String,
    other: Option<String>,
    disk: bool,
    revision: Vec<(String, u64, String)>,
}

#[derive(Default)]
pub struct Snapshot {
    primary: Vec<ArtifactRecord>,
    other: Vec<ArtifactRecord>,
    partial: Vec<String>,
}

impl Request {
    pub fn load(&self, core: &NativeCore) -> Result<Snapshot> {
        let mut data = Snapshot::default();
        let mut remaining = 48 * 1024 * 1024usize;
        'sources: for (source, rows, disk) in [
            (Some(&self.primary), &mut data.primary, false),
            (self.other.as_ref(), &mut data.other, self.disk),
        ] {
            let Some(source) = source else { continue };
            let kinds: Vec<_> = if disk {
                DISK.to_vec()
            } else {
                TYPES.iter().map(|(_, k)| *k).collect()
            };
            for kind in kinds {
                let mut cursor = None;
                let mut mark = None;
                let mut seen = std::collections::HashSet::new();
                let mut count = 0;
                let page_limit = if kind == "memory.module" { 32 } else { 10 };
                for page_no in 1..=page_limit {
                    let page = core
                        .list_artifacts(
                            &self.case,
                            ArtifactQuery {
                                data_source_id: Some(source.clone()),
                                artifact_type: Some(kind.into()),
                                page: Some(page_no),
                                limit: Some(500),
                                cursor: cursor.take(),
                                ..Default::default()
                            },
                        )
                        .map_err(|e| e.to_string())?;
                    if mark.is_some_and(|m| m != (page.as_of_watermark, page.total))
                        || page.items.iter().any(|r| {
                            r.case_id != self.case
                                || r.data_source_id != *source
                                || r.artifact_type != kind
                        })
                    {
                        return Err("Inventory changed while loading. Refresh to retry.".into());
                    }
                    mark = Some((page.as_of_watermark, page.total));
                    for row in page.items {
                        let bytes = serde_json::to_vec(&row).map_err(|e| e.to_string())?.len();
                        if bytes > remaining {
                            data.partial.push("48 MiB inventory limit".into());
                            break 'sources;
                        }
                        remaining -= bytes;
                        rows.push(row);
                        count += 1;
                    }
                    if count >= page.total {
                        break;
                    }
                    cursor = page.next_cursor;
                    if page_no == page_limit
                        || !cursor
                            .as_ref()
                            .is_some_and(|c| !c.is_empty() && seen.insert(c.clone()))
                    {
                        data.partial
                            .push(format!("{kind}: {count} of {}", page.total));
                        break;
                    }
                }
            }
        }
        Ok(data)
    }
}

#[derive(Default)]
pub struct Explorer {
    pub open: bool,
    pub source: String,
    other: String,
    disk: String,
    tab: &'static str,
    loaded: Option<Request>,
    pending: Option<Request>,
    discard_pending: bool,
    data: Snapshot,
    error: Option<String>,
    last: Option<Instant>,
    selected: Option<usize>,
    filter: String,
}

impl Explorer {
    pub fn failed(&mut self) {
        self.pending = None;
        self.error = Some("Could not request memory inventory. Refresh to retry.".into());
    }

    pub fn apply(&mut self, request: Request, result: Result<Snapshot>) {
        if self.pending.as_ref() != Some(&request) {
            return;
        }
        self.pending = None;
        if std::mem::take(&mut self.discard_pending) {
            return;
        }
        self.last = Some(Instant::now());
        match result {
            Ok(snapshot) => {
                self.selected = self
                    .selected
                    .and_then(|i| self.data.primary.get(i))
                    .and_then(|old| snapshot.primary.iter().position(|row| row.id == old.id));
                self.data = snapshot;
                self.loaded = Some(request);
                self.error = None;
            }
            Err(error) => self.error = Some(error),
        }
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        case: &str,
        sources: &[DataSourceRecord],
        jobs: &[JobRecord],
    ) -> Option<Request> {
        if !self.open {
            return None;
        }
        let mut open = true;
        let mut dispatch = None;
        egui::Window::new("Memory explorer").open(&mut open).default_size([980., 630.]).min_size([380., 280.])
            .show(ctx, |ui| {
                ui.set_min_size(ui.available_size());
                let dumps: Vec<_> = sources.iter().filter(|s| s.case_id == case && (s.kind == "memory-dump" || super::memory_snapshot::is_snapshot(s))).collect();
                if dumps.is_empty() {
                    ui.label("Choose Add source > Memory dump to begin.");
                    memory_view::symbols(ui);
                    return;
                }
                let mut refresh = false;
                ui.horizontal_wrapped(|ui| {
                    picker(ui, "Source", &dumps, &mut self.source);
                    refresh = ui.button("Refresh").clicked();
                    if self.pending.is_some() { ui.spinner(); }
                });
                let snapshot = dumps.iter().any(|s| s.id == self.source && super::memory_snapshot::is_snapshot(s));
                if self.tab.is_empty() || (snapshot && matches!(self.tab, "Map" | "Network" | "Hives" | "Symbols")) { self.tab = "Overview"; }
                ui.horizontal_wrapped(|ui| {
                    for label in TYPES.iter().map(|t| t.0).chain(["Timeline", "Compare", "Related evidence", "Coverage", "Symbols"]) {
                        if snapshot && matches!(label, "Map" | "Network" | "Hives" | "Symbols") { continue; }
                        if ui.selectable_value(&mut self.tab, label, label).changed() { self.filter.clear(); }
                    }
                });
                ui.separator();
                let disk = self.tab == "Related evidence";
                let other = if self.tab == "Compare" || disk {
                    let choices: Vec<_> = sources.iter().filter(|s| s.case_id == case && s.id != self.source && if disk {
                        matches!(s.kind.as_str(), "directory" | "disk-image") && !super::memory_snapshot::is_snapshot(s)
                    } else if snapshot { super::memory_snapshot::is_snapshot(s) } else { s.kind == "memory-dump" }).collect();
                    if choices.is_empty() {
                        ui.label(if disk { "Add an indexed disk image or directory to this case." } else { "Add another source of the same type to compare inventories." });
                        return;
                    }
                    let id = if disk { &mut self.disk } else { &mut self.other };
                    ui.horizontal_wrapped(|ui| picker(ui, if disk { "Evidence" } else { "After" }, &choices, id));
                    Some(id.clone())
                } else { None };
                let request = Request { case: case.into(), primary: self.source.clone(), other: other.clone(), disk,
                    revision: sources.iter().filter(|s| s.case_id == case && (s.id == self.source || other.as_ref() == Some(&s.id)))
                        .map(|s| (s.id.clone(), s.artifact_count, s.updated_at.clone())).collect() };
                let scope_changed = self.loaded.as_ref().or(self.pending.as_ref()).is_some_and(|r|
                    r.case != case || r.primary != self.source || r.other != other || r.disk != disk);
                if scope_changed {
                    self.loaded = None;
                    self.discard_pending = self.pending.is_some();
                    self.data = Snapshot::default();
                    self.selected = None;
                    self.error = None;
                    self.filter.clear();
                }
                let running = jobs.iter().any(|j| j.case_id == case && (j.data_source_id == self.source || Some(&j.data_source_id) == other.as_ref()) && matches!(j.status.as_str(), "queued" | "running"));
                let due = self.last.is_none_or(|t| t.elapsed() >= Duration::from_secs(2));
                if running { ctx.request_repaint_after(Duration::from_secs(1)); }
                if self.discard_pending { ui.weak("Switching inventory…"); }
                if self.pending.is_none() && (refresh || (self.error.is_none() && (self.loaded.as_ref() != Some(&request) || running && due))) {
                    self.discard_pending = false;
                    self.pending = Some(request.clone());
                    dispatch = Some(request);
                }
                if let Some(error) = &self.error { ui.colored_label(ui.visuals().error_fg_color, error); }
                if !self.data.partial.is_empty() { ui.colored_label(ui.visuals().warn_fg_color, format!("Partial inventory: {}", self.data.partial.join(", "))); }
                let rows = &self.data.primary;
                if snapshot && rows.first().is_some_and(|r| r.artifact_type == "memory.overview" && r.details["attributes"]["partial"] == true) {
                    ui.colored_label(ui.visuals().warn_fg_color, "Partial snapshot: some process, module or service metadata was unavailable or filtered.");
                }
                ui.push_id((case, &self.source, self.tab), |ui| {
                    match self.tab {
                        "Symbols" => memory_view::symbols(ui),
                        _ if self.loaded.is_none() => { ui.weak("Waiting for indexed results"); }
                        "Coverage" => coverage(ui, jobs, &self.source, rows, snapshot),
                        "Processes" => memory_process::show(ui, rows, &mut self.selected),
                        "Compare" => memory_compare::compare(ui, rows, &self.data.other),
                        "Related evidence" => memory_related::related(ui, rows, &self.data.other),
                        "Timeline" => if let Some(i) = memory_compare::timeline(ui, rows) {
                            self.selected = Some(i);
                            self.tab = "Processes";
                        },
                        "Overview" | "Map" => overview(ui, rows, self.tab == "Map"),
                        label => if let Some((_, kind)) = TYPES.iter().find(|t| t.0 == label) {
                            if let Some(i) = table(ui, rows, kind, &mut self.filter) {
                                self.selected = Some(i);
                                self.tab = "Processes";
                            }
                        },
                    }
                });
            });
        self.open = open;
        dispatch
    }
}

#[test]
fn changing_sources_discards_inflight_results() {
    let request = Request {
        case: "case".into(),
        primary: "before".into(),
        other: None,
        disk: false,
        revision: vec![],
    };
    let mut explorer = Explorer {
        pending: Some(request.clone()),
        discard_pending: true,
        ..Default::default()
    };
    let newer = Request {
        primary: "after".into(),
        ..request.clone()
    };
    explorer.apply(newer.clone(), Err("unexpected reply".into()));
    assert!(explorer.pending.is_some() && explorer.error.is_none());
    explorer.apply(request, Ok(Snapshot::default()));
    assert!(explorer.pending.is_none() && explorer.loaded.is_none());
    explorer.pending = Some(newer.clone());
    explorer.apply(newer.clone(), Ok(Snapshot::default()));
    assert!(explorer.loaded == Some(newer));
}

fn picker(ui: &mut egui::Ui, label: &str, choices: &[&DataSourceRecord], id: &mut String) {
    let current = choices
        .iter()
        .find(|s| s.id == *id)
        .copied()
        .unwrap_or(choices[0]);
    id.clone_from(&current.id);
    ui.strong(label);
    egui::ComboBox::from_id_salt(label)
        .width(220.)
        .selected_text(&current.name)
        .show_ui(ui, |ui| {
            for s in choices {
                ui.selectable_value(id, s.id.clone(), &s.name)
                    .on_hover_text(&s.path);
            }
        });
    ui.weak(&current.status);
}

fn coverage(
    ui: &mut egui::Ui,
    jobs: &[JobRecord],
    source: &str,
    rows: &[ArtifactRecord],
    snapshot: bool,
) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.strong("Latest technique runs");
        let names: &[&str] = if snapshot { &["memprocfs"] } else { &["memory-overview", "memory-map", "volatility"] };
        for &name in names {
            let id = format!("org.martyrdom.{name}");
            ui.horizontal_wrapped(|ui| {
                ui.label(name);
                if let Some(job) = jobs.iter().filter(|j| j.data_source_id == source && j.technique_id.as_deref() == Some(&id)).max_by_key(|j| &j.created_at) {
                    ui.label(format!("{} · {} warnings", job.status, job.warning_count));
                    if let Some(error) = &job.error { ui.colored_label(ui.visuals().error_fg_color, error); }
                } else { ui.weak("No run recorded"); }
            });
        }
        ui.separator();
        ui.strong("Loaded records");
        for &(title, kind) in TYPES {
            let n = rows.iter().filter(|r| r.artifact_type == kind).count();
            ui.label(format!("{title}: {n}"));
        }
        ui.weak("Zero rows may indicate a skipped plugin, missing symbols, unsupported input or no matches. Check Jobs for warnings.");
    });
}

fn overview(ui: &mut egui::Ui, rows: &[ArtifactRecord], map_only: bool) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        let mut found = false;
        for row in rows
            .iter()
            .filter(|r| matches!(r.artifact_type.as_str(), "memory.overview" | "memory.map"))
        {
            found = true;
            ui.strong(if row.artifact_type == "memory.map" {
                "Memflow"
            } else if row.details["attributes"]["backend"] == "memprocfs" {
                "MemProcFS inventory"
            } else {
                "Dump overview"
            });
            let attrs = &row.details["attributes"];
            if let Some(map) = attrs["sample_map"].as_str().filter(|m| {
                !m.is_empty() && m.len() <= 4096 && m.bytes().all(|b| matches!(b, b'0' | b'1'))
            }) {
                ui.label(format!(
                    "{} samples in file order · blue: nonzero · gray: zero",
                    map.len()
                ));
                let cols = (ui.available_width() / 10.).floor().max(1.) as usize;
                let (rect, _) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), map.len().div_ceil(cols) as f32 * 10.),
                    egui::Sense::hover(),
                );
                for (i, b) in map.bytes().enumerate() {
                    let pos =
                        rect.min + egui::vec2((i % cols) as f32 * 10., (i / cols) as f32 * 10.);
                    ui.painter().rect_filled(
                        egui::Rect::from_min_size(pos, egui::vec2(8., 8.)),
                        1.,
                        if b == b'1' {
                            theme::ACCENT
                        } else {
                            theme::SECONDARY
                        },
                    );
                }
                ui.weak("Sampled content only. A zero page is not evidence of an acquisition gap.");
            } else if map_only {
                ui.weak("No sample map in this result. Rerun the updated memory technique.");
            }
            if !map_only || row.artifact_type == "memory.map" {
                ui.label(artifact_display::redacted_record(row));
            }
        }
        if !found {
            ui.label("No overview indexed. Check Coverage or run Memory overview.");
        }
    });
}

fn table(
    ui: &mut egui::Ui,
    rows: &[ArtifactRecord],
    kind: &str,
    filter: &mut String,
) -> Option<usize> {
    ui.add(egui::TextEdit::singleline(filter).hint_text("Filter records"));
    let needle = filter.trim().to_lowercase();
    let matches: Vec<_> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            r.artifact_type == kind
                && (needle.is_empty()
                    || artifact_display::redacted_record(r)
                        .to_lowercase()
                        .contains(&needle))
        })
        .collect();
    if matches.is_empty() {
        ui.weak("No matching records. Check Coverage for technique status.");
        return None;
    }
    let mut open = None;
    let mut header = artifact_display::columns(kind);
    let inventory = matches[0].1.details["attributes"]["backend"] == "memprocfs";
    if inventory && kind == "memory.module" {
        header[1].0 = "PID";
        header[3].0 = "Reader";
    }
    if inventory && kind == "memory.service" {
        header[3].0 = "PID";
    }
    ui.columns(4, |cols| {
        for (col, (label, _)) in cols.iter_mut().zip(header) {
            col.strong(label);
        }
    });
    egui::ScrollArea::vertical().show_rows(ui, 24., matches.len(), |ui, range| {
        for &(index, row) in &matches[range] {
            ui.columns(4, |cols| {
                let mut cells = artifact_display::cells(row, false).map(str::to_owned);
                if inventory {
                    let a = &row.details["attributes"];
                    let number =
                        |key: &str| a[key].as_u64().map(|n| n.to_string()).unwrap_or_default();
                    if kind == "memory.module" {
                        cells[1] = number("pid");
                        cells[2] = number("size");
                        cells[3] = "MemProcFS".into();
                    }
                    if kind == "memory.service" {
                        cells[3] = number("pid");
                    }
                }
                for (col, value) in cols.iter_mut().zip(cells) {
                    let response = col
                        .add(
                            egui::Label::new(value)
                                .truncate()
                                .sense(egui::Sense::click()),
                        )
                        .on_hover_ui(|ui| {
                            ui.label(artifact_display::redacted_record(row));
                        });
                    if response.clicked() && (inventory || kind == "memory.network") {
                        open = memory_process::owner(rows, index);
                    }
                }
            });
        }
    });
    open
}
