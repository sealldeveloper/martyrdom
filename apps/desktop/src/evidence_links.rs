//! Query persisted evidence, never browser profile files. A producer's identity is
//! provenance, not a condition for admission to the download view.
use super::{
    DataSourceRecord, GeoSourceStamp, NativeCore, Result, egui, geo_catalog_matches,
    geo_source_catalog,
};
pub use martyrdom_workbench::evidence_links::{
    EvidenceLinkMode as Mode, EvidenceLinksReport as Report,
};

#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    mode: Mode,
    case: String,
    source: Option<String>,
    catalog: Vec<GeoSourceStamp>,
    generation: u64,
}

pub fn run(core: &NativeCore, r: &Request) -> Result<Report> {
    martyrdom_workbench::evidence_links::run_scoped(core, &r.case, r.source.as_deref(), r.mode)
}

#[derive(Default)]
pub struct Workspace {
    pub mode: Option<Mode>,
    generation: u64,
    pending: Option<Request>,
    result: Option<Result<Report>>,
    offset: usize,
}

impl Workspace {
    pub fn receive(&mut self, r: Request, result: Result<Report>) {
        if self.pending.as_ref() == Some(&r) {
            self.result = Some(result)
        }
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        case: Option<&str>,
        filter: Option<&str>,
        sources: &[DataSourceRecord],
    ) -> Option<Request> {
        let (Some(mode), Some(case)) = (self.mode, case) else {
            self.pending = None;
            self.result = None;
            return None;
        };
        let downloads = mode == Mode::Downloads;
        let source = if downloads { filter } else { None };
        let mut open = true;
        let mut refresh = self.pending.as_ref().is_none_or(|r| {
            r.case != case
                || r.mode != mode
                || r.source.as_deref() != source
                || !geo_catalog_matches(&r.catalog, sources, case)
        });
        if refresh {
            self.result = None
        }
        egui::Window::new(if downloads{"Browser downloads"}else{"Cross-device correlation"}).open(&mut open).default_size([780.,500.]).show(ctx,|ui|{
 ui.weak(if downloads{"All web.download producers in the selected scope. Path and filename matches are hints, not proof of completion."}else{"All case sources. Matching identifiers do not establish ownership or prove a transfer."});
 if ui.button("Refresh").clicked(){refresh=true}
 let Some(result)=&self.result else{ui.spinner();return};let report=match result{Ok(v)=>v,Err(e)=>{ui.colored_label(ui.visuals().error_fg_color,e);return}};
 let count=report.rows.len();ui.label(format!("{count} results · {} records examined",report.scanned));if report.partial{ui.label("Partial results: scan limit reached.");}if count==0{ui.label(if downloads{"No download artifacts found. Run compatible browser analysis first."}else{"No matching evidence across distinct sources."});return}
 ui.horizontal(|ui|{if ui.add_enabled(self.offset>0,egui::Button::new("Previous")).clicked(){self.offset=self.offset.saturating_sub(50)}ui.label(format!("{} to {}",self.offset+1,(self.offset+50).min(count)));if ui.add_enabled(self.offset+50<count,egui::Button::new("Next")).clicked(){self.offset+=50}});
 egui::ScrollArea::vertical().show(ui,|ui|{for (n,entry) in report.rows.iter().enumerate().skip(self.offset).take(50){egui::CollapsingHeader::new(&entry.label).id_salt((self.generation,n)).show(ui,|ui|{for row in &entry.details{ui.label(row);}});}});
 });
        if !open {
            self.mode = None;
            self.pending = None;
            self.result = None;
            return None;
        }
        if !refresh {
            return None;
        }
        self.offset = 0;
        self.generation += 1;
        self.result = None;
        let request = Request {
            case: case.into(),
            mode,
            source: source.map(str::to_owned),
            catalog: geo_source_catalog(sources, case),
            generation: self.generation,
        };
        self.pending = Some(request.clone());
        Some(request)
    }
}
