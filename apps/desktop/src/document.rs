use eframe::egui;
use egui::text::LayoutJob;
use std::sync::{Arc, Mutex, OnceLock};
use syntect::{easy::HighlightLines, highlighting::ThemeSet, parsing::SyntaxSet};

struct SyntectSettings {
    ps: SyntaxSet,
    ts: ThemeSet,
}

static SETTINGS: OnceLock<SyntectSettings> = OnceLock::new();
const MAX_LINE: usize = 4096;
const MAX_SOURCE: usize = 512 * 1024;

// Worker only. In particular, format() must never wait for initialization.
fn settings() -> &'static SyntectSettings {
    SETTINGS.get_or_init(|| SyntectSettings {
        ps: two_face::syntax::extra_newlines(),
        ts: ThemeSet::load_defaults(),
    })
}

/// Call at startup so extension-only previews become available on repaint.
pub fn warmup(ctx: &egui::Context) {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            settings();
            ctx.request_repaint();
        });
    });
}

fn detect(settings: &'static SyntectSettings, name: &str, mime: &str, text: &str) -> &'static str {
    let ps = &settings.ps;
    let ext = name.rsplit('.').next().unwrap_or(name);
    let mime = mime.split(';').next().unwrap_or_default();
    let hint = match mime {
        "application/xhtml+xml" => "html",
        "image/svg+xml" => "xml",
        t if t.ends_with("+json") => "json",
        t if t.ends_with("+xml") => "xml",
        _ => mime
            .rsplit('/')
            .next()
            .unwrap_or("")
            .trim_start_matches("x-"),
    };
    ps.find_syntax_by_extension(name)
        .or_else(|| ps.find_syntax_by_extension(ext))
        .or_else(|| {
            let first = text.lines().next().filter(|s| s.len() <= MAX_LINE)?;
            ps.find_syntax_by_first_line(first)
        })
        .or_else(|| ps.find_syntax_by_token(hint))
        .map_or("Plain Text", |s| s.name.as_str())
}

fn language(name: &str, mime: &str, text: &str) -> &'static str {
    detect(settings(), name, mime, text)
}

struct Request {
    name: String,
    mime: String,
    text: String,
    font: egui::FontId,
    dark: bool,
}

struct Highlight {
    language: &'static str,
    job: Option<LayoutJob>,
}

fn colorize(req: &Request, lang: &str, cancelled: impl Fn() -> bool) -> Option<LayoutJob> {
    if lang == "Plain Text" || req.text.lines().any(|line| line.len() > MAX_LINE) {
        return None;
    }
    let settings = settings();
    let syntax = settings.ps.find_syntax_by_name(lang)?;
    let theme = if req.dark {
        "base16-ocean.dark"
    } else {
        "base16-ocean.light"
    };
    let mut highlighter = HighlightLines::new(syntax, settings.ts.themes.get(theme)?);
    let mut job = LayoutJob::default();
    for line in req.text.split_inclusive('\n') {
        if cancelled() {
            return None;
        }
        for (style, token) in highlighter.highlight_line(line, &settings.ps).ok()? {
            if job.sections.len() >= 32768 {
                return None;
            }
            let c = style.foreground;
            job.append(
                token,
                0.0,
                egui::TextFormat {
                    font_id: req.font.clone(),
                    color: egui::Color32::from_rgb(c.r, c.g, c.b),
                    ..Default::default()
                },
            );
        }
    }
    (job.text == req.text).then_some(job)
}

// One running worker and one replaceable target per session. The worker exits
// when caught up. Identity, not a filename or hash, guards publication.
#[derive(Default)]
struct Queue {
    latest: Option<Arc<Request>>,
    ready: Option<Arc<Highlight>>,
    running: bool,
}

impl Queue {
    fn current(&self, req: &Arc<Request>) -> bool {
        self.latest.as_ref().is_some_and(|r| Arc::ptr_eq(r, req))
    }

    fn replace(&mut self, request: Option<Arc<Request>>) {
        self.latest = request;
        self.ready = None;
    }
}

fn run(queue: Arc<Mutex<Queue>>, ctx: egui::Context) {
    loop {
        let req = {
            let mut q = queue.lock().unwrap();
            let Some(req) = q.latest.clone() else {
                q.running = false;
                return;
            };
            req
        };
        let result = std::panic::catch_unwind(|| {
            let language = language(&req.name, &req.mime, &req.text);
            let job = colorize(&req, language, || !queue.lock().unwrap().current(&req));
            Highlight { language, job }
        })
        .unwrap_or(Highlight {
            language: "Plain Text",
            job: None,
        });
        let mut q = queue.lock().unwrap();
        if q.current(&req) {
            q.ready = Some(Arc::new(result));
            q.running = false;
            drop(q);
            ctx.request_repaint();
            return;
        }
    }
}

fn highlight(ui: &egui::Ui, name: &str, mime: &str, text: &str) -> Option<Arc<Highlight>> {
    let id = egui::Id::new("document.highlight");
    let queue = ui
        .ctx()
        .data_mut(|d| d.get_temp_mut_or_default::<Arc<Mutex<Queue>>>(id).clone());
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    let dark = ui.visuals().dark_mode;
    let mut q = queue.lock().unwrap();
    if text.len() > MAX_SOURCE {
        q.replace(None);
        return None;
    }
    if q.latest.as_ref().is_some_and(|r| {
        r.name == name && r.mime == mime && r.dark == dark && r.font == font && r.text == text
    }) {
        return q.ready.clone();
    }
    q.replace(Some(Arc::new(Request {
        name: name.into(),
        mime: mime.into(),
        text: text.into(),
        font,
        dark,
    })));
    if !q.running {
        q.running = true;
        drop(q);
        let ctx = ui.ctx().clone();
        std::thread::spawn(move || run(queue, ctx));
    }
    None
}

pub fn source(ui: &mut egui::Ui, name: &str, mime: &str, text: &str) {
    source_at(ui, name, mime, text, 1);
}

pub fn source_at(ui: &mut egui::Ui, name: &str, mime: &str, text: &str, first_line: usize) {
    let result = highlight(ui, name, mime, text);
    let line_id = egui::Id::new("document.line_numbers");
    let mut numbers = ui
        .ctx()
        .data(|d| d.get_temp::<bool>(line_id))
        .unwrap_or(false);
    let id = egui::Id::new("document.word_wrap");
    let mut wrap = ui.ctx().data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
    ui.horizontal_wrapped(|ui| {
        if ui.checkbox(&mut wrap, "Word wrap").changed() {
            ui.ctx().data_mut(|d| d.insert_temp(id, wrap));
        }
        if ui.checkbox(&mut numbers, "Line numbers").changed() {
            ui.ctx().data_mut(|d| d.insert_temp(line_id, numbers));
        }
        ui.weak(result.as_ref().map_or("Plain Text", |r| r.language));
    });
    // Never shorten the source to fit the highlighting budget.
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    let mut job = result
        .as_ref()
        .and_then(|r| r.job.clone())
        .unwrap_or_else(|| {
            LayoutJob::simple(
                text.into(),
                font.clone(),
                ui.visuals().text_color(),
                f32::INFINITY,
            )
        });
    let first_line = first_line.max(1);
    let color = ui.visuals().weak_text_color();
    ui.horizontal_top(|ui| {
        let gutter = numbers.then(|| {
            let last = first_line.saturating_add(text.matches('\n').count());
            let width = ui
                .painter()
                .layout_no_wrap(last.to_string(), font.clone(), color)
                .size()
                .x;
            ui.allocate_space(egui::vec2(width, 0.0)).1.right()
        });
        let width = ui.available_width().max(1.0);
        job.wrap.max_width = if wrap { width } else { f32::INFINITY };
        let galley = ui.painter().layout_job(job);
        let label = egui::Label::new(galley.clone()).selectable(true);
        let response = if wrap {
            ui.add(label)
        } else {
            egui::ScrollArea::horizontal()
                .id_salt(("code", name))
                .max_width(width)
                .show(ui, |ui| ui.add(label))
                .inner
        };
        if let Some(x) = gutter {
            let clip = ui.clip_rect();
            for (n, row) in galley
                .rows
                .iter()
                .enumerate()
                .filter(|(i, _)| *i == 0 || galley.rows[*i - 1].ends_with_newline)
                .map(|(_, row)| row)
                .enumerate()
            {
                let y = response.rect.top() + row.pos.y;
                if y > clip.bottom() {
                    break;
                }
                if y + row.size.y >= clip.top() {
                    ui.painter().text(
                        egui::pos2(x, y),
                        egui::Align2::RIGHT_TOP,
                        first_line.saturating_add(n).to_string(),
                        font.clone(),
                        color,
                    );
                }
            }
        }
    });
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Format {
    Html,
    Xml,
    Yaml,
    Json,
    Code,
}
pub fn format(name: &str, mime: &str) -> Option<Format> {
    let ext = name.rsplit('.').next()?.to_ascii_lowercase();
    let mime = mime.split(';').next().unwrap_or("");
    Some(match ext.as_str() {
        "html" | "htm" | "xhtml" => Format::Html,
        "xml" | "xaml" | "csproj" | "svg" | "xsd" | "rss" | "xsl" => Format::Xml,
        "yaml" | "yml" => Format::Yaml,
        "json" | "geojson" => Format::Json,
        _ if matches!(mime, "text/html" | "application/xhtml+xml") => Format::Html,
        _ if mime.ends_with("/xml") || mime.ends_with("+xml") => Format::Xml,
        _ if mime.ends_with("/json") || mime.ends_with("+json") => Format::Json,
        _ if mime.ends_with("yaml") => Format::Yaml,
        _ if mime.starts_with("text/")
            || SETTINGS
                .get()
                .is_some_and(|s| detect(s, name, mime, "") != "Plain Text") =>
        {
            Format::Code
        }
        _ => return None,
    })
}

#[derive(Debug)]
pub struct Node(String, Vec<Node>);
impl Node {
    fn show(&self, ui: &mut egui::Ui, depth: usize) {
        if self.1.is_empty() {
            ui.add(egui::Label::new(&self.0).selectable(true).wrap());
            return;
        }
        egui::CollapsingHeader::new(egui::RichText::new(&self.0).strong())
            .default_open(depth == 0)
            .show(ui, |ui| {
                for (i, n) in self.1.iter().enumerate() {
                    ui.push_id(i, |ui| n.show(ui, depth + 1));
                }
            });
    }
}
fn xml(n: roxmltree::Node<'_, '_>, depth: usize) -> Result<Node, String> {
    if depth > 64 {
        return Err("XML nesting exceeds preview depth".into());
    }
    let mut children: Vec<_> = n
        .attributes()
        .map(|a| Node(format!("@{} = {}", a.name(), a.value()), vec![]))
        .collect();
    for child in n.children() {
        if child.is_element() {
            children.push(xml(child, depth + 1)?);
        } else if child.is_text()
            && let Some(t) = child.text().filter(|t| !t.trim().is_empty())
        {
            children.push(Node(t.into(), vec![]));
        }
    }
    Ok(Node(format!("<{}>", n.tag_name().name()), children))
}
fn data(label: &str, value: &serde_json::Value, depth: usize) -> Result<Node, String> {
    if depth > 64 {
        return Err("Document nesting exceeds preview depth".into());
    }
    let mut children = Vec::new();
    match value {
        serde_json::Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                children.push(data(&format!("[{i}]"), v, depth + 1)?);
            }
        }
        serde_json::Value::Object(o) => {
            for (key, v) in o {
                children.push(data(key, v, depth + 1)?);
            }
        }
        _ => return Ok(Node(format!("{label}: {value}"), children)),
    }
    Ok(Node(format!("{label}  ·  {}", children.len()), children))
}

#[path = "document/html_page.rs"]
mod html_page;
#[derive(Debug)]
pub enum Document {
    Wifi(Vec<(String, String)>),
    Tree(Node),
    Html(html_page::Page),
}

impl Document {
    pub fn directory_index(mut value: serde_json::Value) -> Result<Self, String> {
        let entries = value["entries"].take();
        value
            .as_object_mut()
            .ok_or("Invalid directory index")?
            .remove("entries");
        let mut rows = Vec::new();
        for entry in entries.as_array().ok_or("Missing index entries")? {
            let name = entry["filename"].as_str().unwrap_or("Unknown");
            let kind = if entry["source"] == "slack_candidate" {
                "Slack candidate"
            } else {
                "Index entry"
            };
            let mut row = data("Entry", entry, 1)?;
            row.0 = format!(
                "{name}  ·  {kind}  ·  MFT {}  ·  {} bytes",
                entry["file_reference"]["mft_record"], entry["real_size"]
            );
            rows.push(row);
        }
        let heading = format!(
            "NTFS directory index · $I30  ·  {} entries  ·  {} slack candidates",
            value["index_entry_count"], value["slack_candidate_count"]
        );
        rows.push(data("Index structure and interpretation", &value, 1)?);
        Ok(Self::Tree(Node(heading, rows)))
    }

    pub fn tree(label: &str, value: &serde_json::Value) -> Result<Self, String> {
        data(label, value, 0).map(Self::Tree)
    }
    pub fn parse(kind: Format, text: &str) -> Result<Self, String> {
        match kind {
            Format::Html => html_page::Page::parse(text).map(Self::Html),
            Format::Xml => {
                let doc = roxmltree::Document::parse_with_options(
                    text,
                    roxmltree::ParsingOptions {
                        nodes_limit: 50000,
                        ..Default::default()
                    },
                )
                .map_err(|e| e.to_string())?;
                xml(doc.root_element(), 0).map(Self::Tree)
            }
            Format::Yaml => data(
                "YAML",
                &serde_yaml_ng::from_str(text).map_err(|e| e.to_string())?,
                0,
            )
            .map(Self::Tree),
            Format::Json => data(
                "JSON",
                &serde_json::from_str(text).map_err(|e| e.to_string())?,
                0,
            )
            .map(Self::Tree),
            Format::Code => Err("Use Text for source".into()),
        }
    }
    pub fn show(&self, ui: &mut egui::Ui) {
        match self {
            Self::Wifi(lines) => {
                for (tag, line) in lines {
                    if tag.is_empty() {
                        ui.strong(line);
                    } else {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(line)
                                    .monospace()
                                    .color(egui::Color32::BLACK)
                                    .background_color(egui::Color32::from_rgb(255, 211, 104)),
                            )
                            .selectable(true)
                            .wrap(),
                        );
                    }
                }
            }
            Self::Tree(root) => root.show(ui, 0),
            Self::Html(page) => page.show(ui),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(text: &str) -> Arc<Request> {
        Arc::new(Request {
            name: "a.rs".into(),
            mime: String::new(),
            text: text.into(),
            font: egui::FontId::monospace(12.0),
            dark: true,
        })
    }

    #[test]
    fn replacing_target_invalidates_result_and_running_work() {
        let mut q = Queue::default();
        let original = request("a");
        q.replace(Some(original.clone()));
        q.ready = Some(Arc::new(Highlight {
            language: "Rust",
            job: None,
        }));
        q.replace(Some(request("b")));
        q.replace(Some(request("a")));
        assert!(!q.current(&original));
        assert!(q.ready.is_none());
    }

    #[test]
    fn exact_source_or_plain_fallback() {
        let req = request("// λ\r\n\nfn main() {}");
        assert_eq!(colorize(&req, "Rust", || false).unwrap().text, req.text);
        assert!(colorize(&req, "Rust", || true).is_none());
        let long = request(&"λ".repeat(MAX_LINE));
        assert!(colorize(&long, "Rust", || false).is_none());
    }

    #[test]
    fn bundled_languages() {
        for ext in [
            "xml", "html", "py", "js", "cs", "css", "rs", "ts", "swift", "kt", "go", "lua", "rb",
            "sh", "sql", "yaml",
        ] {
            assert_ne!(
                language(&format!("test.{ext}"), "", ""),
                "Plain Text",
                "{ext}"
            );
        }
        assert_ne!(language("run", "", "#!/usr/bin/env python3"), "Plain Text");
        assert_eq!(format("sample.rs", ""), Some(Format::Code));
    }
    #[test]
    fn html_depth_limit() {
        assert!(Document::parse(Format::Html, &"<div>".repeat(70)).is_err());
    }
    #[test]
    fn nested_data() {
        for (kind, text) in [
            (Format::Yaml, "items:\n  - one"),
            (Format::Json, r#"{"items":["one"]}"#),
            (Format::Xml, "<root><items>one</items></root>"),
        ] {
            let Document::Tree(n) = Document::parse(kind, text).unwrap() else {
                panic!()
            };
            assert!(n.1[0].1[0].0.contains("one"));
        }
    }
}
