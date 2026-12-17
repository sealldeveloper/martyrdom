//! Compare two indexed data sources, never live files on the investigator's host.
use super::{DataSourceRecord, FileQuery, NativeCore, Result, egui};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    case: String,
    sources: [String; 2],
    epoch: u64,
}
#[derive(Debug, Default)]
struct Entry {
    id: String,
    size: Option<u64>,
    modified: Option<String>,
    hash: Option<String>,
    allocation: String,
}
type Index = BTreeMap<String, Vec<Entry>>;
#[derive(Debug)]
pub struct Difference {
    path: String,
    change: String,
    detail: String,
}

fn change(a: &[Entry], b: &[Entry]) -> String {
    let (x, y) = match (a, b) {
        ([], [_]) => return "Added".into(),
        ([_], []) => return "Removed".into(),
        ([x], [y]) => (x, y),
        _ => return "Ambiguous path".into(),
    };
    // Keep every changed field searchable, even when size and digest both differ.
    let mut changes = Vec::with_capacity(4);
    if x.allocation != y.allocation {
        changes.push("Allocation changed");
    }
    if x.size != y.size {
        changes.push(if x.size.is_some() && y.size.is_some() {
            "Size changed"
        } else {
            "Size availability changed"
        });
    }
    let hashes = x
        .hash
        .as_deref()
        .zip(y.hash.as_deref())
        .filter(|(l, r)| !l.is_empty() && !r.is_empty());
    if let Some((l, r)) = hashes
        && !l.eq_ignore_ascii_case(r)
    {
        changes.push("Digest changed");
    }
    if x.modified != y.modified {
        if let (Some(left), Some(right)) = (&x.modified, &y.modified) {
            match (
                chrono::DateTime::parse_from_rfc3339(left),
                chrono::DateTime::parse_from_rfc3339(right),
            ) {
                (Ok(a), Ok(b)) if a == b => (),
                (Ok(_), Ok(_)) => changes.push("Timestamp changed"),
                _ => changes.push("Timestamp text differs · instant unverified"),
            }
        } else {
            changes.push("Timestamp availability changed");
        }
    }
    if changes.is_empty() {
        return if hashes.is_some() {
            "Matching digest"
        } else {
            "Content unverified"
        }
        .into();
    }
    changes.join(" · ")
}

fn index(core: &NativeCore, case: &str, source: &str) -> Result<Index> {
    let mut rows = Index::new();
    let mut cursor = None;
    let mut seen = BTreeSet::new();
    let mut expected = None;
    let mut budget = 64usize << 20;
    loop {
        let page = core
            .list_files(
                case,
                FileQuery {
                    data_source_id: Some(source.into()),
                    kind: Some("file".into()),
                    limit: Some(500),
                    cursor,
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
        if page.total > 100000 {
            return Err("Comparison supports up to 100,000 files per source".into());
        }
        if *expected.get_or_insert((page.total, page.as_of_watermark))
            != (page.total, page.as_of_watermark)
        {
            return Err("Catalog changed during comparison; refresh and retry".into());
        }
        if page.items.is_empty() && page.next_cursor.is_some() {
            return Err("Incomplete file page".into());
        }
        for f in page.items {
            if f.case_id != case
                || f.data_source_id != source
                || !seen.insert(f.id.clone())
                || seen.len() > 100000
            {
                return Err("Unexpected scope or duplicate file ID".into());
            }
            budget = budget
                .checked_sub(
                    f.path.len()
                        + f.id.len()
                        + f.hash.as_ref().map_or(0, String::len)
                        + f.modified_at.as_ref().map_or(0, String::len),
                )
                .ok_or("Catalog memory limit")?;
            rows.entry(f.path).or_default().push(Entry {
                id: f.id,
                size: f.size,
                modified: f.modified_at,
                hash: f.hash,
                allocation: f.allocation,
            });
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            if seen.len() as u64 != page.total {
                return Err("Incomplete file listing; comparison withheld".into());
            }
            return Ok(rows);
        }
    }
}
fn describe(entries: &[Entry]) -> String {
    match entries {
        [] => "absent".into(),
        [e] => format!(
            "{} · {} · {} bytes · {} · {}",
            e.id,
            e.allocation,
            e.size.map_or_else(|| "?".into(), |s| s.to_string()),
            e.modified.as_deref().unwrap_or("no modified time"),
            e.hash.as_deref().unwrap_or("no digest")
        ),
        _ => format!("{} entries at this path", entries.len()),
    }
}
pub fn run(core: &NativeCore, r: &Request) -> Result<Vec<Difference>> {
    if r.sources[0] == r.sources[1] {
        return Err("Select two different sources".into());
    }
    let [before, after] = r.sources.each_ref().map(|id| index(core, &r.case, id));
    let (a, b) = (before?, after?);
    let paths: BTreeSet<_> = a.keys().chain(b.keys()).collect();
    Ok(paths
        .into_iter()
        .map(|path| {
            let left = a.get(path).map_or(&[][..], Vec::as_slice);
            let right = b.get(path).map_or(&[][..], Vec::as_slice);
            Difference {
                path: path.clone(),
                change: change(left, right),
                detail: format!("Before: {}\nAfter: {}", describe(left), describe(right)),
            }
        })
        .collect())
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
    #[test]
    fn compares_timestamp_instants_without_assuming_a_zone() {
        let entry = |time: &str| Entry {
            modified: Some(time.into()),
            hash: Some("abcd".into()),
            ..Default::default()
        };
        let before = [entry("2026-02-01T23:30:00.100Z")];
        let equivalent = [entry("2026-02-02T00:30:00.1+01:00")];
        assert_eq!(change(&before, &equivalent), "Matching digest");
        assert!(describe(&equivalent).contains("00:30:00.1+01:00"));
        assert_eq!(
            change(&before, &[entry("2026-02-01T23:30:00.101Z")]),
            "Timestamp changed"
        );
        assert_eq!(
            change(&before, &[entry("2026-02-01T23:30:00.100")]),
            "Timestamp text differs · instant unverified"
        );
        assert_eq!(
            change(&before, &[Entry::default()]),
            "Timestamp availability changed"
        );
        let mut no_hash = equivalent;
        no_hash[0].hash = None;
        assert_eq!(change(&before, &no_hash), "Content unverified");
    }
    #[test]
    fn simultaneous_changes_are_searchable() {
        let entry = |size, hash: &str, allocation: &str, time: &str| Entry {
            size,
            hash: Some(hash.into()),
            allocation: allocation.into(),
            modified: Some(time.into()),
            ..Default::default()
        };
        let before = [entry(Some(5), "aaaa", "allocated", "2026-01-01T00:00:00Z")];
        let after = [entry(Some(8), "bbbb", "deleted", "2026-01-02T00:00:00Z")];
        assert_eq!(
            change(&before, &after),
            "Allocation changed · Size changed · Digest changed · Timestamp changed"
        );
        let unknown = [entry(None, "aaaa", "allocated", "2026-01-01T00:00:00Z")];
        assert_eq!(change(&before, &unknown), "Size availability changed");
    }
    #[test]
    fn distinguishes_absence_from_unknown_content() {
        let file = |s: &str| Entry {
            hash: Some(s.into()),
            ..Default::default()
        };
        assert_eq!(change(&[], &[file("x")]), "Added");
        assert_eq!(change(&[file("x")], &[]), "Removed");
        assert_eq!(change(&[file("")], &[file("")]), "Content unverified");
        assert_eq!(change(&[file("a")], &[file("b")]), "Digest changed");
        assert_eq!(change(&[file("a")], &[file("A")]), "Matching digest");
        assert_eq!(change(&[file("a"), file("b")], &[]), "Ambiguous path");
    }
}
