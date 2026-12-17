//! Compare two indexed data sources, never live files on the investigator's host.
use super::{DataSourceRecord, NativeCore, Result, egui};
pub use martyrdom_workbench::snapshots::SnapshotDifference as Difference;

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    case: String,
    sources: [String; 2],
    epoch: u64,
}

pub fn run(core: &NativeCore, r: &Request) -> Result<Vec<Difference>> {
    martyrdom_workbench::snapshots::run(core, &r.case, &r.sources[0], &r.sources[1])
        .map(|comparison| comparison.differences)
}

#[derive(Default)]
pub struct Window {
    pub open: bool,
    case: String,
    sources: [String; 2],
    epoch: u64,
    pending: bool,
    result: Option<Result<Vec<Difference>>>,
    filter: String,
    include_same: bool,
    page: usize,
    cached_hits_key: Option<(u64, bool, bool, String)>,
    cached_hits: Vec<usize>,
}
impl Window {
    pub fn receive(&mut self, r: Request, result: Result<Vec<Difference>>) {
        if self.pending && r.case == self.case && r.sources == self.sources && r.epoch == self.epoch
        {
            self.result = Some(result);
            self.pending = false;
            self.cached_hits_key = None;
            self.cached_hits.clear();
        }
    }
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        case: Option<&str>,
        sources: &[DataSourceRecord],
    ) -> Option<Request> {
        let case = case.unwrap_or_default();
        if self.case != case {
            *self = Self {
                case: case.into(),
                epoch: self.epoch.wrapping_add(1),
                ..Self::default()
            };
        }
        if !self.open || case.is_empty() {
            return None;
        }
        let mut request = None;
        let bounds = ctx.content_rect().shrink(12.);
        let size = egui::vec2(780., 500.).min(bounds.size());
        egui::Window::new("Snapshot comparison")
            .default_rect(egui::Rect::from_center_size(bounds.center(), size))
            .min_size(egui::vec2(480., 295.).min(bounds.size()))
            .constrain_to(bounds).max_size(bounds.size()).vscroll(true).open(&mut self.open).show(ctx,|ui|{
            ui.weak("Compare exact indexed file paths. Added and removed describe listings, not proof of creation or deletion. Re-run after ingest.");
            let old=self.sources.clone();
            for (i,label) in ["Before","After"].iter().enumerate(){
                let selected=&mut self.sources[i];
                let current=sources.iter().find(|s|s.case_id==case && s.id==*selected);
                if current.is_none(){selected.clear();}
                ui.horizontal(|ui| {
                    ui.add_sized([55., 24.], egui::Label::new(egui::RichText::new(*label).strong()));
                    let name = current.map_or("Select a data source", |s| s.name.as_str());
                    let picker = egui::ComboBox::from_id_salt(("snapshot", i))
                        .width(ui.available_width()).truncate()
                        .selected_text(name.replace(['\r', '\n'], " "))
                        .show_ui(ui, |ui| {
                            for s in sources.iter().filter(|s| s.case_id == case) {
                                let text = format!("{} · {}", s.name, s.id);
                                let entry = egui::Button::selectable(*selected == s.id, &text).wrap();
                                if ui.add(entry).clicked() { *selected = s.id.clone(); }
                            }
                        });
                    if let Some(s) = current { picker.response.on_hover_text(format!("{}\n{}", s.name, s.id)); }
                });
                if !selected.is_empty() {
                    ui.add(egui::Label::new(egui::RichText::new(format!("{label} ID · {selected}")).weak()).truncate())
                        .on_hover_text(selected.as_str());
                }
            }
            if old!=self.sources {self.result=None;self.pending=false;self.page=0;self.cached_hits_key=None;self.cached_hits.clear();}
            let ready=self.sources.iter().all(|id|!id.is_empty()) && self.sources[0]!=self.sources[1];
            let search_width = (ui.available_width() - 252.).clamp(120., 280.);
            ui.horizontal_wrapped(|ui|{
                if ui.add_enabled(ready && !self.pending,egui::Button::new("Compare")).clicked(){
                    self.epoch=self.epoch.wrapping_add(1);self.result=None;self.pending=true;self.page=0;self.cached_hits_key=None;self.cached_hits.clear();
                    request=Some(Request{case:case.into(),sources:self.sources.clone(),epoch:self.epoch});
                }
                if self.pending {ui.spinner();}
                let query_changed = ui.add(egui::TextEdit::singleline(&mut self.filter).desired_width(search_width).hint_text("Path or change")).changed();
                let matching_changed = ui.checkbox(&mut self.include_same,"Show matching digests").changed();
                if query_changed || matching_changed { self.page=0; }
            });
            match &self.result {
                Some(Err(e))=>{ui.label(e);}
                Some(Ok(rows))=>{
                    let needs_hits = self.cached_hits_key.as_ref().is_none_or(
                        |(epoch, present, include_same, filter)| {
                            *epoch != self.epoch
                                || !*present
                                || *include_same != self.include_same
                                || *filter != self.filter
                        },
                    );
                    if needs_hits {
                        let query = self.filter.to_lowercase();
                        self.cached_hits.clear();
                        self.cached_hits.extend(
                            rows.iter().enumerate().filter_map(|(idx, d)| {
                                ((self.include_same || d.change != "Matching digest")
                                    && (query.is_empty()
                                        || d.path.to_lowercase().contains(&query)
                                        || d.change.to_lowercase().contains(&query)))
                                    .then_some(idx)
                            }),
                        );
                        self.cached_hits_key = Some((
                            self.epoch,
                            true,
                            self.include_same,
                            self.filter.clone(),
                        ));
                    }
                    let hits = &self.cached_hits;
                    ui.horizontal_wrapped(|ui|{
                        ui.label(format!("{} of {} · page {}", crate::grouped_count(hits.len() as u64), crate::count_label(rows.len() as u64, "path"), self.page+1));
                        if self.page>0 && ui.button("Previous").clicked(){self.page-=1;}
                        if hits.len()>(self.page+1)*100 && ui.button("Next").clicked(){self.page+=1;}
                    });
                    if hits.is_empty() {
                        if rows.is_empty() {
                            ui.weak("Neither source has indexed paths to compare.");
                        } else {
                            ui.horizontal_wrapped(|ui| {
                                ui.weak("No paths match these filters.");
                                if ui.button("Show all paths").clicked() {
                                    self.include_same = true;
                                    self.filter.clear();
                                    self.page = 0;
                                }
                            });
                        }
                    }
                    crate::theme::tool_results(ui, "snapshot-results", |ui|{
                        for &idx in hits.iter().skip(self.page*100).take(100) {
                            let d = &rows[idx];
                            egui::CollapsingHeader::new(format!("{} · {}",d.change,d.path.replace(['\r', '\n'], " ")))
                                .wrap_mode(egui::TextWrapMode::Truncate)
                                .id_salt((case, &self.sources, &d.path)).show(ui, |ui| {
                                    ui.add(egui::Label::new(egui::RichText::new(&d.path).monospace()).wrap());
                                    ui.monospace(&d.detail);
                                }).header_response.on_hover_text(&d.path);
                        }
                    });
                }
                None if !ready => {ui.weak("Choose two different sources to compare.");}
                None=>()
            }
        });
        request
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compares_two_native_directory_indexes() {
        use crate::{Config, CreateCase, CreateDataSource};
        let temp = tempfile::tempdir().unwrap();
        let mut config = Config::for_data_dir(temp.path().join("workspace"));
        config.technique_root =
            Some(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Snapshot fixture".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap();
        let sources = ["before", "after"].map(|name| {
            let path = temp.path().join(name);
            std::fs::create_dir(&path).unwrap();
            std::fs::write(
                path.join("changed.txt"),
                if name == "before" { "old" } else { "longer" },
            )
            .unwrap();
            std::fs::write(path.join(format!("{name}.txt")), "fixture").unwrap();
            core.create_source(
                &case.id,
                CreateDataSource {
                    name: Some(name.into()),
                    path: path.to_string_lossy().into_owned(),
                    kind: "directory".into(),
                    technique_ids: Some(vec![]),
                    bitlocker_unlock: None,
                },
            )
            .unwrap()
            .id
        });
        let start = std::time::Instant::now();
        loop {
            let listed = core.list_sources(&case.id).unwrap();
            if listed.len() == 2 && listed.iter().all(|s| s.file_count >= 2) {
                break;
            }
            assert!(
                start.elapsed().as_secs() < 15,
                "Incomplete source indexes: {listed:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let diff = run(
            &core,
            &Request {
                case: case.id,
                sources,
                epoch: 1,
            },
        )
        .unwrap();
        let removed = diff
            .iter()
            .find(|d| d.path.ends_with("before.txt"))
            .unwrap();
        assert!(removed.detail.contains("After: absent"));
        for (suffix, label) in [
            ("before.txt", "Removed"),
            ("after.txt", "Added"),
            ("changed.txt", "Size changed"),
        ] {
            assert!(
                diff.iter().any(|d| d.path.ends_with(suffix)
                    && d.change.split(" · ").any(|field| field == label)),
                "{diff:?}"
            );
        }
    }
}
