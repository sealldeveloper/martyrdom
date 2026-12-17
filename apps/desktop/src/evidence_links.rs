//! Query persisted evidence, never browser profile files. A producer's identity is
//! provenance, not a condition for admission to the download view.
use super::{
    ArtifactQuery, DataSourceRecord, FileQuery, GeoSourceStamp, NativeCore, Result, egui,
    geo_catalog_matches, geo_source_catalog,
};
use serde_json::Value;
use std::collections::HashMap;
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    Downloads,
    Devices,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    mode: Mode,
    case: String,
    source: Option<String>,
    catalog: Vec<GeoSourceStamp>,
    generation: u64,
}
#[derive(Default)]
pub struct Report {
    rows: Vec<(String, Vec<String>)>,
    partial: bool,
    scanned: usize,
}
fn clip(s: &str) -> String {
    s.chars().take(1024).collect()
}
fn path_key(s: &str) -> String {
    let mut path = s.replace('\\', "/");
    if let Some(uri) = path.strip_prefix("file://") {
        let b = uri.as_bytes();
        let mut bytes = vec![];
        let mut n = 0;
        while n < b.len() {
            if b[n] == b'%'
                && let Some(pair) = uri.get(n + 1..n + 3)
                && let Ok(x) = u8::from_str_radix(pair, 16)
            {
                bytes.push(x);
                n += 3;
                continue;
            }
            bytes.push(b[n]);
            n += 1
        }
        path = String::from_utf8_lossy(&bytes).replace('\\', "/");
    }
    if path.trim_start_matches('/').as_bytes().get(1) == Some(&b':') {
        path = path.trim_start_matches('/').to_ascii_lowercase()
    }
    path
}
fn first<'a>(a: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| a[*k].as_str().filter(|v| !v.is_empty()))
}
fn target(a: &Value) -> Option<&str> {
    first(
        a,
        &[
            "target_path",
            "destination_uri",
            "destination_path",
            "targetPath",
            "destinationUri",
            "target",
            "destination",
            "local_path",
            "path",
            "current_path",
            "file_path",
        ],
    )
}
fn url(a: &Value) -> Option<&str> {
    first(
        a,
        &[
            "url",
            "source_url",
            "original_url",
            "download_url",
            "sourceUrl",
            "final_url",
        ],
    )
    .or_else(|| a["url_chain"].get(0)?.as_str())
}
#[derive(Default)]
struct Matches(HashMap<String, HashMap<String, Vec<String>>>);
impl Matches {
    fn add_with(&mut self, source: &str, key: String, label: impl FnOnce() -> String) {
        if let Some(by_key) = self.0.get_mut(source) {
            let rows = by_key.entry(key).or_default();
            if rows.len() < 8 {
                rows.push(label());
            }
            return;
        }
        let mut by_key = HashMap::new();
        by_key.insert(key, vec![label()]);
        self.0.insert(source.to_owned(), by_key);
    }

    fn get(&self, source: &str, key: &str) -> Option<&[String]> {
        self.0.get(source)?.get(key).map(Vec::as_slice)
    }
}
type Groups = HashMap<String, HashMap<String, Vec<String>>>;
fn identity(groups: &mut Groups, key: String, source: &str, record: String) {
    let by_source = groups.entry(key).or_default();
    if let Some(rows) = by_source.get_mut(source) {
        if rows.len() < 8 {
            rows.push(record);
        }
        return;
    }
    by_source.insert(source.to_owned(), vec![record]);
}
fn device_keys(kind: &str, parser: &str, a: &Value) -> Vec<String> {
    let mut keys = vec![];
    for field in [
        "device_id",
        "account_id",
        "message_id",
        "resource_id",
        "key_id",
        "email",
        "id",
        "address",
    ] {
        if field == "id" && kind != "drive.item" || field == "address" && kind != "bluetooth.device"
        {
            continue;
        }
        let Some(v) = a[field].as_str().map(str::trim).filter(|s| {
            (6..=256).contains(&s.len())
                && !s.eq_ignore_ascii_case("unknown")
                && !s.chars().all(|c| c == '0' || c == '-')
        }) else {
            continue;
        };
        let scope = if field == "email" { "shared" } else { parser };
        keys.push(format!("Identifier candidate · {scope} · {field}: {v}"));
    }
    keys
}
pub fn run(core: &NativeCore, r: &Request) -> Result<Report> {
    let mut report = Report::default();
    let mut matches = Matches::default();
    let mut groups = Groups::new();
    let mut cursor = None;
    for _ in 0..40 {
        let page = core
            .list_files(
                &r.case,
                FileQuery {
                    cursor: cursor.take(),
                    data_source_id: r.source.clone(),
                    limit: Some(250),
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
        for f in page.items {
            report.scanned += 1;
            if r.mode == Mode::Downloads {
                matches.add_with(&f.data_source_id, path_key(&f.path), || {
                    format!("Path candidate · file {} · {}", f.id, clip(&f.path))
                })
            } else if let Some(hash) = f.hash.filter(|s| {
                s.len() == 64
                    && s.bytes().all(|b| b.is_ascii_hexdigit())
                    && s.bytes().any(|b| b != b'0')
            }) {
                identity(
                    &mut groups,
                    format!("Exact digest · {}", hash.to_lowercase()),
                    &f.data_source_id,
                    format!("File {} · {}", f.id, clip(&f.path)),
                )
            }
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    report.partial = cursor.is_some();
    let types = if r.mode == Mode::Downloads {
        vec![
            Some("os.download_origin"),
            Some("fs.usn_record"),
            Some("web.download"),
        ]
    } else {
        vec![None]
    };
    for kind in types {
        cursor = None;
        for _ in 0..40 {
            let page = core
                .list_artifacts(
                    &r.case,
                    ArtifactQuery {
                        cursor: cursor.take(),
                        limit: Some(250),
                        data_source_id: r.source.clone(),
                        artifact_type: kind.map(str::to_owned),
                        ..Default::default()
                    },
                )
                .map_err(|e| e.to_string())?;
            for row in page.items {
                report.scanned += 1;
                let a = row.details.get("attributes").unwrap_or(&row.details);
                let src = &row.data_source_id;
                let stamp = row.timestamp.as_deref().unwrap_or("Time unavailable");
                let make_evidence = || {
                    format!(
                        "{} · {} · artifact {} · {}",
                        stamp, row.parser_id, row.id, src
                    )
                };
                match kind {
                    None => {
                        let keys = device_keys(&row.artifact_type, &row.parser_id, a);
                        if !keys.is_empty() {
                            let evidence = make_evidence();
                            let mut iter = keys.into_iter();
                            if let Some(first_key) = iter.next() {
                                for key in iter {
                                    identity(&mut groups, key, src, evidence.clone());
                                }
                                identity(&mut groups, first_key, src, evidence);
                            }
                        }
                    }
                    Some("os.download_origin") => {
                        if let Some(path) = a["parentEvidence"]["path"].as_str() {
                            matches.add_with(src, path_key(path), || {
                                format!("Origin path candidate · {}", make_evidence())
                            })
                        }
                    }
                    Some("fs.usn_record") => {
                        if let Some(name) = a["filename"].as_str() {
                            matches.add_with(
                                src,
                                format!("name:{}", name.to_ascii_lowercase()),
                                || format!("USN filename only · {}", make_evidence()),
                            )
                        }
                    }
                    _ => {
                        let dest = target(a);
                        let link = url(a);
                        let label = format!(
                            "{stamp} · {} · {}",
                            row.parser_id,
                            clip(dest.or(link).unwrap_or(&row.title))
                        );
                        let mut details = vec![make_evidence()];
                        if let Some(link) = link {
                            details.push(format!("URL: {}", clip(link)))
                        }
                        for key in [
                            "browser",
                            "browser_family",
                            "profile",
                            "url_chain",
                            "url_chain_entries",
                            "redirect_chain",
                            "original_url",
                            "final_url",
                            "state",
                            "status",
                            "interrupt_reason",
                            "received_bytes",
                            "total_bytes",
                            "end_time",
                            "current_path",
                        ] {
                            if let Some(v) = a.get(key).filter(|v| !v.is_null()) {
                                details.push(format!("{key}: {}", clip(&v.to_string())))
                            }
                        }
                        if let Some(path) = dest {
                            let key = path_key(path);
                            let name = key
                                .rsplit('/')
                                .next()
                                .unwrap_or_default()
                                .to_ascii_lowercase();
                            for k in [key, format!("name:{name}")] {
                                if let Some(rows) = matches.get(src, &k) {
                                    details.extend(rows.iter().cloned())
                                }
                            }
                        }
                        report.rows.push((label, details));
                    }
                }
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        report.partial |= cursor.is_some()
    }
    let mut sorted_groups: Vec<_> = groups
        .into_iter()
        .filter(|(_, by_source)| by_source.len() >= 2)
        .collect();
    sorted_groups.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    for (label, by_source) in sorted_groups {
        let mut sorted_sources: Vec<_> = by_source.into_iter().collect();
        sorted_sources.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let mut details = vec![];
        for (src, rows) in sorted_sources {
            details.push(format!("Source: {src}"));
            details.extend(rows)
        }
        report.rows.push((label, details))
    }
    Ok(report)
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
 egui::ScrollArea::vertical().show(ui,|ui|{for (n,(name,rows)) in report.rows.iter().enumerate().skip(self.offset).take(50){egui::CollapsingHeader::new(name).id_salt((self.generation,n)).show(ui,|ui|{for row in rows{ui.label(row);}});}});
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
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn browser_contract() {
        for row in [
            json!({"target_path":"C:\\A B.zip"}),
            json!({"destination_uri":"file:///C:/A%20B.zip"}),
            json!({"targetPath":"C:/A B.zip","browser":"New producer"}),
        ] {
            assert_eq!(path_key(target(&row).unwrap()), "c:/a b.zip")
        }
        assert_eq!(
            url(&json!({"url_chain":["https://example.test"]})),
            Some("https://example.test")
        );
    }
    #[test]
    fn distinct_sources() {
        let mut m = Groups::new();
        for s in ["a", "a", "b"] {
            identity(&mut m, "hash".into(), s, "record".into())
        }
        assert_eq!(m["hash"].len(), 2);
        assert!(device_keys("chat.message", "app", &json!({"message_id":42})).is_empty())
    }
}
