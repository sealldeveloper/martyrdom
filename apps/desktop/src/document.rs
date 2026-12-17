use eframe::egui;
use egui::text::LayoutJob;
use std::collections::HashSet;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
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

fn hash_text(text: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    text.hash(&mut hasher);
    hasher.finish()
}

struct Request {
    name: String,
    mime: String,
    text: String,
    text_hash: u64,
    font: egui::FontId,
    dark: bool,
}

struct Highlight {
    language: &'static str,
    job: Option<LayoutJob>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SourceGalleyKey {
    text_len: usize,
    text_hash: u64,
    highlight_ptr: usize,
    wrap_width_bits: u32,
    pixels_per_point_bits: u32,
    dark_mode: bool,
    font_size_bits: u32,
    text_color: egui::Color32,
}

#[derive(Clone)]
struct CachedSourceGalley {
    key: SourceGalleyKey,
    // Retain the highlighted Arc while cached so pointer reuse cannot alias a stale key.
    _highlight: Option<Arc<Highlight>>,
    galley: Arc<egui::Galley>,
    newlines: usize,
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

fn highlight(
    ui: &egui::Ui,
    name: &str,
    mime: &str,
    text: &str,
    text_hash: u64,
) -> Option<Arc<Highlight>> {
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
        r.name == name
            && r.mime == mime
            && r.dark == dark
            && r.font == font
            && r.text.len() == text.len()
            && r.text_hash == text_hash
            && r.text == text
    }) {
        return q.ready.clone();
    }
    q.replace(Some(Arc::new(Request {
        name: name.into(),
        mime: mime.into(),
        text: text.into(),
        text_hash,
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
    let text_hash = hash_text(text);
    let result = highlight(ui, name, mime, text, text_hash);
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
    let galley_id = egui::Id::unique("document.source_galley");
    let cached = ui
        .ctx()
        .data(|d| d.get_temp::<CachedSourceGalley>(galley_id));
    let cached_matches_text = cached.as_ref().is_some_and(|c| {
        c.key.text_len == text.len()
            && c.key.text_hash == text_hash
            && c.galley.text() == text
    });
    let newlines = if cached_matches_text {
        cached.as_ref().unwrap().newlines
    } else {
        text.as_bytes().iter().filter(|&&b| b == b'\n').count()
    };
    let first_line = first_line.max(1);
    let color = ui.visuals().weak_text_color();
    let text_color = ui.visuals().text_color();
    let dark_mode = ui.visuals().dark_mode;
    let pixels_per_point_bits = ui.ctx().pixels_per_point().to_bits();
    let font_size_bits = font.size.to_bits();
    let highlight_ptr = result.as_ref().map_or(0, |r| Arc::as_ptr(r) as usize);
    ui.horizontal_top(|ui| {
        let gutter = numbers.then(|| {
            let last = first_line.saturating_add(newlines);
            let width = ui
                .painter()
                .layout_no_wrap(last.to_string(), font.clone(), color)
                .size()
                .x;
            ui.allocate_space(egui::vec2(width, 0.0)).1.right()
        });
        let width = ui.available_width().max(1.0);
        let wrap_width = if wrap { width } else { f32::INFINITY };
        let key = SourceGalleyKey {
            text_len: text.len(),
            text_hash,
            highlight_ptr,
            wrap_width_bits: wrap_width.to_bits(),
            pixels_per_point_bits,
            dark_mode,
            font_size_bits,
            text_color,
        };
        let galley = if cached_matches_text
            && cached.as_ref().is_some_and(|c| c.key == key)
        {
            Arc::clone(&cached.as_ref().unwrap().galley)
        } else {
            let mut job = result
                .as_ref()
                .and_then(|r| r.job.clone())
                .unwrap_or_else(|| {
                    LayoutJob::simple(text.into(), font.clone(), text_color, f32::INFINITY)
                });
            job.wrap.max_width = wrap_width;
            let galley = ui.painter().layout_job(job);
            ui.ctx().data_mut(|d| {
                d.insert_temp(
                    galley_id,
                    CachedSourceGalley {
                        key,
                        _highlight: result.clone(),
                        galley: Arc::clone(&galley),
                        newlines,
                    },
                );
            });
            galley
        };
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

#[derive(Clone, Copy)]
struct FlatTreeRow {
    parent_row: u32,
    child_idx: u32,
    node_id: u64,
    depth: u16,
    is_branch: bool,
    open: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct TreeSignature {
    root_label_hash: u64,
    root_label_len: usize,
    root_children_len: usize,
    first_child_hash: u64,
    last_child_hash: u64,
}

impl TreeSignature {
    fn of(root: &Node) -> Self {
        let child_sig = |n: Option<&Node>| match n {
            Some(c) => {
                let mut h = DefaultHasher::new();
                c.0.hash(&mut h);
                c.1.len().hash(&mut h);
                h.finish()
            }
            None => 0,
        };
        Self {
            root_label_hash: hash_text(&root.0),
            root_label_len: root.0.len(),
            root_children_len: root.1.len(),
            first_child_hash: child_sig(root.1.first()),
            last_child_hash: child_sig(root.1.last()),
        }
    }
}

#[derive(Default)]
struct TreeViewState {
    sig: Option<TreeSignature>,
    /// Node IDs whose open state differs from the default (`depth == 0`).
    toggled: HashSet<u64>,
    visible: Arc<Vec<FlatTreeRow>>,
}

fn mix_node_id(parent_id: u64, child_idx: usize) -> u64 {
    let mut x =
        parent_id.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (child_idx as u64).wrapping_add(1);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn flatten_visible(root: &Node, toggled: &HashSet<u64>) -> Vec<FlatTreeRow> {
    let mut rows = Vec::new();
    let mut stack: Vec<(&Node, u32, u32, u64, u16)> = Vec::with_capacity(64);
    stack.push((root, u32::MAX, 0, 0, 0));
    while let Some((node, parent_row, child_idx, node_id, depth)) = stack.pop() {
        let is_branch = !node.1.is_empty();
        let open = is_branch && ((depth == 0) ^ toggled.contains(&node_id));
        let row_idx = rows.len() as u32;
        rows.push(FlatTreeRow {
            parent_row,
            child_idx,
            node_id,
            depth,
            is_branch,
            open,
        });
        if open {
            let child_depth = depth.saturating_add(1);
            for (i, child) in node.1.iter().enumerate().rev() {
                let cid = mix_node_id(node_id, i);
                stack.push((child, row_idx, i as u32, cid, child_depth));
            }
        }
    }
    rows
}

fn resolve_node<'a>(
    root: &'a Node,
    rows: &[FlatTreeRow],
    row_idx: usize,
    path: &mut Vec<usize>,
) -> Option<&'a Node> {
    path.clear();
    let mut cur = row_idx;
    while let Some(row) = rows.get(cur) {
        if row.parent_row == u32::MAX {
            break;
        }
        path.push(row.child_idx as usize);
        cur = row.parent_row as usize;
    }
    let mut node = root;
    for &idx in path.iter().rev() {
        node = node.1.get(idx)?;
    }
    Some(node)
}

#[derive(Debug)]
pub struct Node(String, Vec<Node>);
impl Node {
    fn show(&self, ui: &mut egui::Ui) {
        let cache_id = ui.make_persistent_id("document.tree.state");
        let cache = ui
            .ctx()
            .data_mut(|d| d.get_temp_mut_or_default::<Arc<Mutex<TreeViewState>>>(cache_id).clone());
        let sig = TreeSignature::of(self);
        let visible = {
            let mut state = cache.lock().unwrap();
            if state.sig != Some(sig) || state.visible.is_empty() {
                state.toggled.clear();
                state.sig = Some(sig);
                state.visible = Arc::new(flatten_visible(self, &state.toggled));
            }
            Arc::clone(&state.visible)
        };
        let row_height = ui.text_style_height(&egui::TextStyle::Body).max(18.0);
        let indent_step = ui.spacing().indent;
        let indent_cap = (ui.available_width() * 0.45).max(0.0);
        let icon_size = ui.spacing().icon_width;
        let mut toggled_id: Option<u64> = None;
        let mut path_buf = Vec::with_capacity(16);
        egui::ScrollArea::vertical()
            .id_salt("document-tree-scroll")
            .auto_shrink([false, true])
            .min_scrolled_height(0.0)
            .show_rows(ui, row_height, visible.len(), |ui, range| {
                for row_idx in range {
                    let row = visible[row_idx];
                    let Some(node) = resolve_node(self, &visible, row_idx, &mut path_buf) else {
                        continue;
                    };
                    let indent = (f32::from(row.depth) * indent_step).min(indent_cap);
                    if row.is_branch {
                        ui.horizontal(|ui| {
                            if indent > 0.0 {
                                ui.add_space(indent);
                            }
                            let (_, icon_resp) = ui.allocate_exact_size(
                                egui::vec2(icon_size, row_height),
                                egui::Sense::click(),
                            );
                            egui::collapsing_header::paint_default_icon(
                                ui,
                                if row.open { 1.0 } else { 0.0 },
                                &icon_resp,
                            );
                            let text_resp = ui.add(
                                egui::Label::new(egui::RichText::new(&node.0).strong())
                                    .sense(egui::Sense::click()),
                            );
                            if icon_resp.hovered() || text_resp.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                            if icon_resp.clicked() || text_resp.clicked() {
                                toggled_id = Some(row.node_id);
                            }
                        });
                    } else {
                        ui.horizontal_top(|ui| {
                            if indent > 0.0 {
                                ui.add_space(indent);
                            }
                            ui.add(egui::Label::new(&node.0).selectable(true).wrap());
                        });
                    }
                }
            });
        if let Some(node_id) = toggled_id {
            let mut state = cache.lock().unwrap();
            if !state.toggled.remove(&node_id) {
                state.toggled.insert(node_id);
            }
            state.visible = Arc::new(flatten_visible(self, &state.toggled));
            ui.ctx().request_repaint();
        }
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
    #[allow(dead_code)]
    pub fn manages_scroll(&self) -> bool {
        match self {
            Self::Tree(_) => true,
            Self::Wifi(lines) => lines.len() > 64,
            Self::Html(_) => false,
        }
    }

    pub fn show(&self, ui: &mut egui::Ui) {
        match self {
            Self::Wifi(lines) => {
                let render_line = |ui: &mut egui::Ui, (tag, line): &(String, String)| {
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
                };
                if lines.len() > 64 {
                    let row_height = ui
                        .text_style_height(&egui::TextStyle::Monospace)
                        .max(ui.text_style_height(&egui::TextStyle::Body));
                    egui::ScrollArea::vertical()
                        .id_salt("document-wifi-scroll")
                        .auto_shrink([false, true])
                        .min_scrolled_height(0.0)
                        .show_rows(ui, row_height, lines.len(), |ui, range| {
                            for entry in &lines[range] {
                                render_line(ui, entry);
                            }
                        });
                } else {
                    for entry in lines {
                        render_line(ui, entry);
                    }
                }
            }
            Self::Tree(root) => root.show(ui),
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
            text_hash: hash_text(text),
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

    #[test]
    fn tree_flatten_and_toggle_resolve_nodes() {
        let Document::Tree(root) =
            Document::parse(Format::Xml, "<root><branch><leaf>value</leaf></branch></root>")
                .unwrap()
        else {
            panic!()
        };
        let mut toggled = HashSet::new();
        let rows = flatten_visible(&root, &toggled);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].open);
        assert!(!rows[1].open);
        let mut path = Vec::new();
        assert_eq!(resolve_node(&root, &rows, 0, &mut path).unwrap().0, "<root>");
        assert_eq!(
            resolve_node(&root, &rows, 1, &mut path).unwrap().0,
            "<branch>"
        );
        toggled.insert(rows[1].node_id);
        let expanded = flatten_visible(&root, &toggled);
        assert_eq!(expanded.len(), 3);
        assert_eq!(
            resolve_node(&root, &expanded, 2, &mut path).unwrap().0,
            "<leaf>"
        );
    }
}
