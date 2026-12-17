//! Read-only, source-scoped time clusters. No attribution to a user or process.
use super::{DataSourceRecord, NativeCore, Result, egui};
#[cfg(test)]
use martyrdom_workbench::sessions::SessionEvent as Row;
pub use martyrdom_workbench::sessions::{SessionsReport as Report, grouped_ranges};

#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    case: String,
    source: Option<String>,
    generation: u64,
}

pub fn run(core: &NativeCore, r: &Request) -> Result<Report> {
    martyrdom_workbench::sessions::run(core, &r.case, r.source.as_deref())
}

#[cfg(test)]
fn grouped(rows: &[Row], gap: i64) -> Vec<&[Row]> {
    grouped_ranges(rows, gap)
        .into_iter()
        .map(|(start, end)| &rows[start..end])
        .collect()
}

#[derive(Default)]
pub struct Workspace {
    pub open: bool,
    request: Option<Request>,
    generation: u64,
    result: Option<Result<Report>>,
    gap: i64,
    offset: usize,
    cached_groups_key: Option<(u64, i64)>,
    cached_groups: Vec<(usize, usize)>,
}

impl Workspace {
    pub fn receive(&mut self, r: Request, result: Result<Report>) {
        if self.request.as_ref() == Some(&r) {
            self.result = Some(result);
            self.cached_groups_key = None;
            self.cached_groups.clear();
        }
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        case: Option<&str>,
        source: Option<&str>,
        sources: &[DataSourceRecord],
    ) -> Option<Request> {
        if !self.open || case.is_none() {
            self.request = None;
            self.result = None;
            self.cached_groups_key = None;
            self.cached_groups.clear();
            return None;
        }
        let case = case?;
        let mut refresh = self
            .request
            .as_ref()
            .is_none_or(|r| r.case != case || r.source.as_deref() != source);
        if refresh {
            self.result = None;
            self.offset = 0;
            self.cached_groups_key = None;
            self.cached_groups.clear();
        }
        if self.gap == 0 {
            self.gap = 30
        }
        egui::Window::new("Activity sessions").open(&mut self.open).default_size([760.,500.]).show(ctx,|ui|{
 ui.horizontal_wrapped(|ui|{if ui.button("Refresh").clicked(){refresh=true}ui.label("Split after inactivity:");if ui.add(egui::DragValue::new(&mut self.gap).range(1..=1440).suffix(" min")).changed(){self.offset=0}});
 ui.weak("Inferred from time gaps within each source. Events do not establish a user session. Times in UTC.");
 let Some(result)=&self.result else{ui.spinner();return};let report=match result{Ok(report)=>report,Err(e)=>{ui.colored_label(ui.visuals().error_fg_color,e);return}};
 if self.cached_groups_key != Some((self.generation, self.gap)) {
     self.cached_groups = grouped_ranges(&report.rows, self.gap);
     self.cached_groups_key = Some((self.generation, self.gap));
 }
 let groups = &self.cached_groups;
 ui.label(format!("{} sessions · {} events · {} without a usable time",groups.len(),report.rows.len(),report.skipped));if report.partial{ui.label("Partial results: scan limited to 10,000 records.");}if groups.is_empty(){ui.label("No timestamped artifacts in this selection.");return}
 ui.horizontal(|ui|{if ui.add_enabled(self.offset>0,egui::Button::new("Previous")).clicked(){self.offset=self.offset.saturating_sub(50)}ui.label(format!("{} to {}",self.offset+1,(self.offset+50).min(groups.len())));if ui.add_enabled(self.offset+50<groups.len(),egui::Button::new("Next")).clicked(){self.offset+=50}});
 egui::ScrollArea::vertical().show(ui,|ui|{for (idx,&(start,end)) in groups.iter().enumerate().skip(self.offset).take(50){let g=&report.rows[start..end];let first=&g[0];let name=sources.iter().find(|s|s.id==first.source).map_or(first.source.as_str(),|s|s.name.as_str());let fmt=|ms|chrono::DateTime::from_timestamp_millis(ms).unwrap().format("%F %R").to_string();
 egui::CollapsingHeader::new(format!("{} to {} · {name} · {} events",fmt(first.when_ms),fmt(g.last().unwrap().when_ms),g.len())).id_salt((self.generation,self.gap,idx)).show(ui,|ui|{for row in g{ui.push_id(&row.evidence,|ui|{ui.collapsing(&row.label,|ui|{ui.label(&row.evidence);ui.label(format!("Source ID: {}",row.source));});});}});}});
 });
        if !refresh {
            return None;
        }
        self.generation += 1;
        self.offset = 0;
        self.result = None;
        self.cached_groups_key = None;
        self.cached_groups.clear();
        let r = Request {
            case: case.into(),
            source: source.map(str::to_owned),
            generation: self.generation,
        };
        self.request = Some(r.clone());
        Some(r)
    }
}

#[test]
fn gaps_and_sources() {
    let row = |s: &str, when_ms| Row {
        source: s.into(),
        when_ms,
        timestamp: String::new(),
        artifact_id: String::new(),
        artifact_type: String::new(),
        label: String::new(),
        evidence: String::new(),
    };
    let rows = [row("a", 0), row("a", 60000), row("a", 120001), row("b", 0)];
    assert_eq!(grouped(&rows, 1).len(), 3);
    assert_eq!(grouped(&rows, 2).len(), 2)
}
