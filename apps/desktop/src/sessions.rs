//! Read-only, source-scoped time clusters. No attribution to a user or process.
use super::{ArtifactQuery, DataSourceRecord, NativeCore, Result, egui};
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    case: String,
    source: Option<String>,
    generation: u64,
}
struct Row {
    source: String,
    when: i64,
    label: String,
    evidence: String,
}
#[derive(Default)]
pub struct Report {
    rows: Vec<Row>,
    skipped: usize,
    partial: bool,
}
pub fn run(core: &NativeCore, r: &Request) -> Result<Report> {
    let mut report = Report::default();
    let mut cursor = None;
    for _ in 0..40 {
        let page = core
            .list_artifacts(
                &r.case,
                ArtifactQuery {
                    data_source_id: r.source.clone(),
                    cursor: cursor.take(),
                    limit: Some(250),
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
        for a in page.items {
            let Some(t) = a
                .timestamp
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            else {
                report.skipped += 1;
                continue;
            };
            let title = a.title.chars().take(120).collect::<String>();
            report.rows.push(Row {
                source: a.data_source_id,
                when: t.timestamp_millis(),
                label: format!(
                    "{} · {} · {}",
                    t.to_utc().format("%H:%M:%S"),
                    a.artifact_type,
                    title
                ),
                evidence: format!(
                    "Artifact: {}\nFile: {}\nParser: {}\nOriginal time: {}\nSource: {}",
                    a.id,
                    a.file_id.as_deref().unwrap_or("Not linked"),
                    a.parser_id,
                    t,
                    a.source.chars().take(512).collect::<String>()
                ),
            });
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    report.partial = cursor.is_some();
    report
        .rows
        .sort_by(|a, b| (&a.source, a.when).cmp(&(&b.source, b.when)));
    Ok(report)
}
fn grouped_ranges(rows: &[Row], gap: i64) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start = 0;
    for chunk in rows.chunk_by(|a, b| a.source == b.source && b.when - a.when <= gap * 60000) {
        let end = start + chunk.len();
        ranges.push((start, end));
        start = end;
    }
    ranges.sort_by_key(|&(s, _)| rows[s].when);
    ranges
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
 egui::CollapsingHeader::new(format!("{} to {} · {name} · {} events",fmt(first.when),fmt(g.last().unwrap().when),g.len())).id_salt((self.generation,self.gap,idx)).show(ui,|ui|{for row in g{ui.push_id(&row.evidence,|ui|{ui.collapsing(&row.label,|ui|{ui.label(&row.evidence);ui.label(format!("Source ID: {}",row.source));});});}});}});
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
    let row = |s: &str, when| Row {
        source: s.into(),
        when,
        label: String::new(),
        evidence: String::new(),
    };
    let rows = [row("a", 0), row("a", 60000), row("a", 120001), row("b", 0)];
    assert_eq!(grouped(&rows, 1).len(), 3);
    assert_eq!(grouped(&rows, 2).len(), 2)
}
