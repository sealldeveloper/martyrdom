//! Investigation techniques consume an immutable case index, not original files.
use super::{
    ArtifactQuery, DataSourceRecord, FileQuery, GeoSourceStamp, NativeCore, Result, egui,
    geo_catalog_matches, geo_source_catalog,
};
use serde_json::Value;
mod conversations;
mod graph;
mod history;
mod notebook;
mod query;
mod report;
mod similarity;
mod timeline;
#[derive(Default, Clone, Debug)]
struct Item {
    id: String,
    source: String,
    kind: String,
    title: String,
    path: String,
    time: String,
    text: String,
    hash: String,
    parser: String,
    file_id: String,
    size: Option<u64>,
    deleted: bool,
    attrs: Value,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    case: String,
    catalog: Vec<GeoSourceStamp>,
    epoch: u64,
}
#[derive(Default)]
pub struct Snapshot {
    rows: Vec<Item>,
    partial: bool,
}
fn limited(s: &str, n: usize) -> String {
    s[..s.floor_char_boundary(n)].to_string()
}
pub fn load(core: &NativeCore, r: &Request) -> Result<Snapshot> {
    let mut snap = Snapshot::default();
    let mut cursor = None;
    for _ in 0..80 {
        let page = core
            .list_files(
                &r.case,
                FileQuery {
                    cursor: cursor.take(),
                    limit: Some(250),
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
        for f in page.items {
            if f.case_id != r.case {
                return Err("Case changed during file scan".into());
            }
            snap.rows.push(Item {
                id: f.id.clone(),
                source: f.data_source_id,
                kind: "file".into(),
                title: f.name,
                path: f.path,
                time: f.modified_at.unwrap_or_default(),
                hash: f.hash.unwrap_or_default(),
                size: f.size,
                file_id: f.id,
                deleted: matches!(f.allocation.as_str(), "deleted" | "unallocated"),
                ..Default::default()
            })
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    snap.partial = cursor.is_some();
    cursor = None;
    let mut budget = 48usize << 20;
    for _ in 0..80 {
        let page = core
            .list_artifacts(
                &r.case,
                ArtifactQuery {
                    cursor: cursor.take(),
                    limit: Some(250),
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
        for mut a in page.items {
            if a.case_id != r.case {
                return Err("Case changed during artifact scan".into());
            }
            let mut attrs = a
                .details
                .get_mut("attributes")
                .map(Value::take)
                .unwrap_or(a.details);
            let bytes = serde_json::to_vec(&attrs).map_err(|e| e.to_string())?.len();
            if bytes > 65536 || budget < bytes {
                attrs = Value::Null;
                snap.partial = true
            } else {
                budget -= bytes
            }
            let text = limited(
                attrs["text"]
                    .as_str()
                    .or(attrs["body"].as_str())
                    .unwrap_or(&a.value),
                4096,
            );
            snap.rows.push(Item {
                id: a.id,
                source: a.data_source_id,
                kind: a.artifact_type,
                title: limited(&a.title, 512),
                path: limited(attrs["source_path"].as_str().unwrap_or(&a.source), 2048),
                time: a.timestamp.unwrap_or_default(),
                text,
                hash: attrs["sha256"].as_str().unwrap_or_default().into(),
                parser: a.parser_id,
                file_id: a.file_id.unwrap_or_default(),
                size: attrs["size"].as_u64(),
                deleted: attrs["deleted"].as_bool().unwrap_or(false),
                attrs,
            })
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    snap.partial |= cursor.is_some();
    Ok(snap)
}
#[derive(Default)]
struct Views {
    timeline: timeline::View,
    query: query::View,
    conversations: conversations::View,
    graph: graph::View,
    similarity: similarity::View,
    history: history::View,
}
#[derive(Default)]
pub struct Workspace {
    pub open: bool,
    epoch: u64,
    request: Option<Request>,
    result: Option<Result<Snapshot>>,
    views: Views,
    book: notebook::Notebook,
    report: report::Builder,
    tab: usize,
    selection: Option<usize>,
}
impl Workspace {
    pub fn receive(&mut self, r: Request, result: Result<Snapshot>) {
        if self.request.as_ref() == Some(&r) {
            self.result = Some(result);
            self.views = Views::default();
            self.selection = None
        }
    }
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        case: Option<&str>,
        sources: &[DataSourceRecord],
        selected: Option<&str>,
    ) -> Option<Request> {
        if self.request.as_ref().is_some_and(|r| case != Some(&r.case)) {
            *self = Self {
                epoch: self.epoch,
                ..Default::default()
            }
        }
        if !self.open {
            return None;
        }
        let case = case?;
        let mut open = true;
        let mut refresh = self
            .request
            .as_ref()
            .is_none_or(|r| !geo_catalog_matches(&r.catalog, sources, case));
        if refresh {
            self.result = None
        }
        egui::Window::new("Investigation techniques")
            .open(&mut open)
            .default_size([940., 610.])
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    for (n, name) in [
                        "Notebook",
                        "Timeline",
                        "Search",
                        "Conversations",
                        "Graph",
                        "Similar images",
                        "File history",
                        "Report",
                    ]
                    .iter()
                    .enumerate()
                    {
                        ui.selectable_value(&mut self.tab, n, *name);
                    }
                });
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(self.result.is_some(), egui::Button::new("Refresh"))
                        .clicked()
                    {
                        refresh = true
                    }
                    ui.weak(format!("All case sources · {}", sources.len()));
                    if let Some(Ok(s)) = &self.result {
                        ui.label(format!("{} indexed records", s.rows.len()));
                        if s.partial {
                            ui.colored_label(
                                ui.visuals().warn_fg_color,
                                "Partial index: record or attribute limits reached",
                            );
                        }
                    }
                });
                let Some(result) = &self.result else {
                    ui.spinner();
                    ui.label("Reading the case index…");
                    return;
                };
                let snapshot = match result {
                    Ok(s) => s,
                    Err(e) => {
                        ui.colored_label(ui.visuals().error_fg_color, e);
                        return;
                    }
                };
                let rows = &snapshot.rows;
                if self.selection.is_none() {
                    self.selection = selected.and_then(|id| rows.iter().position(|r| r.id == id))
                }
                let item = self.selection.and_then(|n| rows.get(n));
                if let Some(row) = item {
                    ui.horizontal_wrapped(|ui| {
                        if self.tab != 0 && ui.button("Open in notebook").clicked() {
                            self.tab = 0
                        }
                        ui.label(format!(
                            "Selected: {} · {}",
                            row.kind,
                            limited(&row.title, 80)
                        ))
                        .on_hover_text(format!("{}\n{}\n{}", row.source, row.id, row.path));
                    });
                }
                ui.separator();
                ui.push_id((self.epoch, self.tab), |ui| {
                    let v = &mut self.views;
                    let clicked = match self.tab {
                        0 => {
                            if item.is_none() {
                                ui.weak("Select a result in Search or Timeline to bookmark it.");
                            }
                            self.book.show(ui, case, item);
                            None
                        }
                        1 => v.timeline.show(ui, rows),
                        2 => v.query.show(ui, rows),
                        3 => v.conversations.show(ui, rows),
                        4 => v.graph.show(ui, rows),
                        5 => v.similarity.show(ui, rows),
                        6 => v.history.show(ui, rows),
                        _ => {
                            if self.book.ensure_case(case) {
                                self.report.show(ui, case, &self.book, snapshot)
                            } else {
                                ui.label("Notebook unavailable");
                            }
                            None
                        }
                    };
                    if let Some(index) = clicked.filter(|&n| n < rows.len()) {
                        self.selection = Some(index)
                    }
                });
            });
        self.open = open;
        if !open || !refresh {
            return None;
        }
        self.result = None;
        self.selection = None;
        self.epoch += 1;
        let r = Request {
            case: case.to_owned(),
            catalog: geo_source_catalog(sources, case),
            epoch: self.epoch,
        };
        self.request = Some(r.clone());
        Some(r)
    }
}
