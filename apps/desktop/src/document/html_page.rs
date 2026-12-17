//! Offline HTML projection. Only presentation, local fragments and boolean controls
//! survive parsing. The renderer never receives the DOM or a resource URL.
use eframe::egui::{self, Color32, Id, RichText, Ui};
use scraper::ElementRef;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, Mutex};

#[derive(Debug)]
pub struct Page {
    id: Id,
    body: Vec<Item>,
    top_items: Vec<TopItem>,
    anchors: HashMap<Id, usize>,
}

#[derive(Debug)]
enum TopItem {
    Block {
        parent: Vec<usize>,
        index: usize,
    },
    InlineRun {
        parent: Vec<usize>,
        start: usize,
        end: usize,
    },
}

#[derive(Default)]
struct HeightCache {
    width_bits: u32,
    ppp_bits: u32,
    heights: Vec<Option<f32>>,
    pending_jump: Option<(usize, u8)>,
}

#[derive(Debug)]
enum Item {
    Text(String, Style),
    Anchor(Id),
    Check {
        key: usize,
        checked: bool,
        disabled: bool,
    },
    Block(Block, Vec<Item>),
}

#[derive(Debug)]
enum Block {
    Group,
    Paragraph,
    Heading,
    Quote,
    Pre,
    Break,
    Rule,
    Marker(String),
    Row,
    Cell,
    Summary,
    Details {
        key: usize,
        open: bool,
        title: String,
    },
}

#[derive(Clone, Copy, Debug, Default)]
struct Style {
    bold: bool,
    italic: bool,
    underline: bool,
    strike: bool,
    mono: bool,
    pre: bool,
    size: Option<f32>,
    color: Option<Color32>,
    background: Option<Color32>,
    fragment: Option<Id>,
}

fn color(value: &str) -> Option<Color32> {
    match value {
        "red" => Some(Color32::RED),
        "blue" => Some(Color32::BLUE),
        "green" => Some(Color32::from_rgb(0, 128, 0)),
        "black" => Some(Color32::BLACK),
        "white" => Some(Color32::WHITE),
        "yellow" => Some(Color32::YELLOW),
        "gray" | "grey" => Some(Color32::GRAY),
        _ if value.is_ascii() && matches!(value.len(), 4 | 7) && value.starts_with('#') => {
            Color32::from_hex(value).ok()
        }
        _ => None,
    }
}

impl Style {
    fn child(mut self, el: ElementRef<'_>) -> Option<Self> {
        match el.value().name() {
            tag @ ("h1" | "h2" | "h3" | "h4" | "h5" | "h6") => {
                self.bold = true;
                self.size =
                    Some([30., 25., 21., 18., 16., 14.][(tag.as_bytes()[1] - b'1') as usize]);
            }
            "strong" | "b" | "th" | "dt" | "caption" => self.bold = true,
            "em" | "i" | "blockquote" | "cite" => self.italic = true,
            "u" | "ins" => self.underline = true,
            "del" | "s" => self.strike = true,
            "pre" => {
                self.mono = true;
                self.pre = true;
            }
            "code" | "kbd" | "samp" => self.mono = true,
            "small" => self.size = Some(11.),
            "mark" => {
                self.color = Some(Color32::BLACK);
                self.background = Some(Color32::YELLOW);
            }
            "a" => {
                self.fragment = el
                    .attr("href")
                    .and_then(|s| s.strip_prefix('#'))
                    .map(Id::unique)
            }
            _ => {}
        }
        // Deliberately no stylesheet, selectors, functions, imports or URL resolution.
        for declaration in el.attr("style").unwrap_or_default().split(';') {
            let Some((name, value)) = declaration.split_once(':') else {
                continue;
            };
            let value = value.trim().to_ascii_lowercase();
            match (name.trim().to_ascii_lowercase().as_str(), value.as_str()) {
                ("display", "none") | ("visibility", "hidden") => return None,
                ("color", v) => self.color = color(v).or(self.color),
                ("background-color" | "background", v) => {
                    self.background = color(v).or(self.background)
                }
                ("font-weight", "bold" | "600" | "700" | "800" | "900") => self.bold = true,
                ("font-weight", "normal") => self.bold = false,
                ("font-style", "italic" | "oblique") => self.italic = true,
                ("font-family", "monospace") => self.mono = true,
                ("text-decoration", "underline") => self.underline = true,
                ("text-decoration", "line-through") => self.strike = true,
                ("white-space", "pre" | "pre-wrap") => self.pre = true,
                ("font-size", v) => {
                    if let Some(px) = v
                        .strip_suffix("px")
                        .and_then(|s| s.parse::<f32>().ok())
                        .filter(|x| x.is_finite())
                    {
                        self.size = Some(px.clamp(10., 40.));
                    }
                }
                _ => {}
            }
        }
        Some(self)
    }

    fn rich(self, text: &str) -> RichText {
        let mut t = RichText::new(text);
        if self.bold {
            t = t.strong();
        }
        if self.mono {
            t = t.monospace();
        }
        if self.italic {
            t = t.italics();
        }
        if self.underline {
            t = t.underline();
        }
        if self.strike {
            t = t.strikethrough();
        }
        if let Some(size) = self.size {
            t = t.size(size);
        }
        if let Some(color) = self.color {
            t = t.color(color);
        }
        if let Some(bg) = self.background {
            t = t.background_color(bg);
        }
        t
    }
}

fn text(out: &mut Vec<Item>, raw: &str, style: Style) {
    if style.pre {
        out.push(Item::Text(raw.into(), style));
        return;
    }
    // Collapse whitespace as before, but decide whether to keep a leading
    // space before writing it instead of copying the whole text node.
    let keep_leading = match out.last() {
        Some(Item::Text(prev, _)) => !prev.ends_with(' '),
        Some(Item::Check { .. } | Item::Anchor(_)) => true,
        _ => false,
    };
    let mut s = String::new();
    let mut space = false;
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() {
            space = keep_leading || !s.is_empty();
        } else {
            if space {
                s.push(' ');
            }
            s.push(ch);
            space = false;
        }
    }
    if space {
        s.push(' ');
    }
    if !s.is_empty() {
        out.push(Item::Text(s, style));
    }
}

fn summary(items: &[Item], title: &mut String) {
    for item in items {
        match item {
            Item::Text(s, _) => title.push_str(s),
            Item::Block(_, children) => summary(children, title),
            _ => {}
        }
    }
}

fn project(
    el: ElementRef<'_>,
    parent: Style,
    out: &mut Vec<Item>,
    depth: usize,
    count: &mut usize,
    ordinal: Option<i32>,
) -> Result<(), String> {
    if depth > 64 {
        return Err("HTML nesting exceeds preview depth".into());
    }
    *count += 1;
    let key = *count;
    if key > 50_000 {
        return Err("HTML exceeds preview element limit".into());
    }
    let tag = el.value().name();
    if el.attr("hidden").is_some()
        || matches!(
            tag,
            "head"
                | "script"
                | "style"
                | "template"
                | "iframe"
                | "object"
                | "embed"
                | "svg"
                | "math"
                | "canvas"
                | "audio"
                | "video"
                | "textarea"
                | "select"
                | "button"
                | "datalist"
                | "noscript"
        )
    {
        return Ok(());
    }
    let Some(style) = parent.child(el) else {
        return Ok(());
    };
    let mut block = match tag {
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => Some(Block::Heading),
        "p" | "section" | "article" | "figure" | "table" => Some(Block::Paragraph),
        "div" | "main" | "header" | "footer" | "aside" | "address" | "nav" | "form"
        | "fieldset" | "figcaption" | "ol" | "ul" | "dl" | "dt" | "dd" | "caption" => {
            Some(Block::Group)
        }
        "li" => Some(Block::Marker(
            ordinal.map_or_else(|| "•".into(), |n| format!("{n}.")),
        )),
        "tr" => Some(Block::Row),
        "td" | "th" => Some(Block::Cell),
        "blockquote" => Some(Block::Quote),
        "pre" => Some(Block::Pre),
        "hr" => Some(Block::Rule),
        "br" => Some(Block::Break),
        "summary" => Some(Block::Summary),
        "details" => Some(Block::Details {
            key,
            open: el.attr("open").is_some(),
            title: String::new(),
        }),
        _ => None,
    };
    let mut children = Vec::new();
    let dest = if block.is_some() {
        &mut children
    } else {
        &mut *out
    };
    if let Some(name) = el
        .attr("id")
        .or_else(|| if tag == "a" { el.attr("name") } else { None })
    {
        dest.push(Item::Anchor(Id::unique(name)));
    }
    if tag == "input"
        && el
            .attr("type")
            .is_some_and(|v| v.eq_ignore_ascii_case("checkbox"))
    {
        dest.push(Item::Check {
            key,
            checked: el.attr("checked").is_some(),
            disabled: el.attr("disabled").is_some(),
        });
    } else if tag == "img"
        && let Some(alt) = el.attr("alt")
    {
        text(dest, alt, style);
    }
    let mut next = el
        .attr("start")
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(1);
    for child in el.children() {
        if let Some(e) = ElementRef::wrap(child) {
            let number = (tag == "ol" && e.value().name() == "li").then(|| {
                let n = e.attr("value").and_then(|s| s.parse().ok()).unwrap_or(next);
                next = n.saturating_add(1);
                n
            });
            project(e, style, dest, depth + 1, count, number)?;
        } else if let Some(raw) = child.value().as_text() {
            text(dest, raw, style);
        }
    }
    if let Some(Block::Details { title, .. }) = &mut block {
        if let Some(i) = children
            .iter()
            .position(|x| matches!(x, Item::Block(Block::Summary, _)))
        {
            summary(&[children.remove(i)], title);
        }
        if title.trim().is_empty() {
            *title = "Details".into();
        }
    }
    if let Some(kind) = block {
        out.push(Item::Block(kind, children));
    }
    Ok(())
}

fn collect_item_anchors(item: &Item, block_idx: usize, anchors: &mut HashMap<Id, usize>) {
    match item {
        Item::Anchor(id) => {
            anchors.entry(*id).or_insert(block_idx);
        }
        Item::Block(_, children) => {
            for child in children {
                collect_item_anchors(child, block_idx, anchors);
            }
        }
        Item::Text(..) | Item::Check { .. } => {}
    }
}

fn flatten_top_items(
    items: &[Item],
    parent: &mut Vec<usize>,
    top_items: &mut Vec<TopItem>,
    anchors: &mut HashMap<Id, usize>,
) {
    let mut i = 0;
    while i < items.len() {
        match &items[i] {
            Item::Block(Block::Group, children) => {
                parent.push(i);
                flatten_top_items(children, parent, top_items, anchors);
                parent.pop();
                i += 1;
            }
            Item::Block(_, _) => {
                let block_idx = top_items.len();
                collect_item_anchors(&items[i], block_idx, anchors);
                top_items.push(TopItem::Block {
                    parent: parent.clone(),
                    index: i,
                });
                i += 1;
            }
            Item::Anchor(id) => {
                anchors.entry(*id).or_insert(top_items.len());
                i += 1;
            }
            _ => {
                let start = i;
                let block_idx = top_items.len();
                while i < items.len() && !matches!(items[i], Item::Block(..)) {
                    if let Item::Anchor(id) = items[i] {
                        anchors.entry(id).or_insert(block_idx);
                    }
                    i += 1;
                }
                top_items.push(TopItem::InlineRun {
                    parent: parent.clone(),
                    start,
                    end: i,
                });
            }
        }
    }
}

fn resolve_slice<'a>(body: &'a [Item], parent: &[usize]) -> &'a [Item] {
    let mut slice = body;
    for &idx in parent {
        match slice.get(idx) {
            Some(Item::Block(_, children)) => slice = children,
            _ => return &[],
        }
    }
    slice
}

impl Page {
    pub(super) fn parse(source: &str) -> Result<Self, String> {
        let dom = scraper::Html::parse_document(source);
        let mut body = Vec::new();
        project(
            dom.root_element(),
            Style::default(),
            &mut body,
            0,
            &mut 0,
            None,
        )?;
        let mut top_items = Vec::new();
        let mut anchors = HashMap::new();
        anchors.insert(Id::unique(""), 0);
        flatten_top_items(&body, &mut Vec::new(), &mut top_items, &mut anchors);
        // Do not put raw source into egui's debug ID registry.
        let mut hash = DefaultHasher::new();
        source.hash(&mut hash);
        Ok(Self {
            id: Id::unique(("offline-html", hash.finish())),
            body,
            top_items,
            anchors,
        })
    }

    pub(super) fn show(&self, ui: &mut Ui) {
        let view_id = ui.make_persistent_id(self.id);
        let mut view = View {
            id: view_id,
            jump: None,
        };
        let width = ui.available_width().min(860.);
        let pad = (width * 0.045).min(32.) as i8;
        let width_bits = width.to_bits();
        let ppp_bits = ui.ctx().pixels_per_point().to_bits();
        let cache_id = view_id.with("html-heights");
        let cache_arc = ui
            .ctx()
            .data_mut(|d| d.get_temp_mut_or_default::<Arc<Mutex<HeightCache>>>(cache_id).clone());
        let mut cache = cache_arc.lock().unwrap();
        if cache.width_bits != width_bits
            || cache.ppp_bits != ppp_bits
            || cache.heights.len() != self.top_items.len()
        {
            cache.width_bits = width_bits;
            cache.ppp_bits = ppp_bits;
            cache.heights = vec![None; self.top_items.len()];
        }
        let (mut sum_h, mut count_h) = (0.0_f32, 0usize);
        for h in cache.heights.iter().flatten() {
            if *h > 0.0 {
                sum_h += *h;
                count_h += 1;
            }
        }
        let default_est = if count_h > 0 {
            (sum_h / count_h as f32).clamp(16.0, 200.0)
        } else {
            24.0
        };
        let mut top_pos = ui.next_widget_position();
        ui.horizontal_top(|ui| {
            ui.add_space(((ui.available_width() - width) / 2.).max(0.));
            ui.vertical(|ui| {
                ui.set_width(width);
                ui.weak("Offline HTML · local interactions only");
                egui::Frame::group(ui.style())
                    .inner_margin(pad)
                    .fill(ui.visuals().panel_fill)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 5.;
                        top_pos = ui.next_widget_position();
                        if self.body.is_empty() {
                            ui.weak("No readable HTML body. Open Text to inspect the source.");
                            return;
                        }
                        let clip = ui.clip_rect();
                        let mut pending_space = 0.0_f32;
                        let mut pending_skip = 0usize;
                        for (idx, top_item) in self.top_items.iter().enumerate() {
                            let cursor_y = ui.next_widget_position().y + pending_space;
                            if let Some(h) = cache.heights[idx] {
                                if cursor_y + h < clip.top() || cursor_y > clip.bottom() {
                                    pending_space += h;
                                    pending_skip += 1;
                                    continue;
                                }
                            } else if cursor_y > clip.bottom() {
                                pending_space += default_est;
                                pending_skip += 1;
                                continue;
                            }
                            if pending_space > 0.0 {
                                ui.add_space(pending_space);
                                pending_space = 0.0;
                            }
                            if pending_skip > 0 {
                                ui.skip_ahead_auto_ids(pending_skip);
                                pending_skip = 0;
                            }
                            let y0 = ui.next_widget_position().y;
                            ui.push_id(idx, |ui| match top_item {
                                TopItem::Block { parent, index } => {
                                    let slice = resolve_slice(&self.body, parent);
                                    if let Some(Item::Block(kind, children)) = slice.get(*index) {
                                        view.block(ui, kind, children);
                                    }
                                }
                                TopItem::InlineRun { parent, start, end } => {
                                    let slice = resolve_slice(&self.body, parent);
                                    if let Some(run) = slice.get(*start..*end) {
                                        view.inline_run(ui, run);
                                    }
                                }
                            });
                            let y1 = ui.next_widget_position().y;
                            cache.heights[idx] = Some((y1 - y0).max(0.0));
                        }
                        if pending_space > 0.0 {
                            ui.add_space(pending_space);
                        }
                        if pending_skip > 0 {
                            ui.skip_ahead_auto_ids(pending_skip);
                        }
                    });
            });
        });
        // Resolve fragments from pre-indexed block positions without per-frame HashMap rebuilds.
        let jump_target = if let Some(fragment) = view.jump {
            self.anchors.get(&fragment).copied().map(|idx| {
                let measured = idx < cache.heights.len() && cache.heights[idx].is_some();
                (idx, if measured { 0u8 } else { 1u8 })
            })
        } else {
            cache.pending_jump.take()
        };
        if let Some((target_idx, refine)) = jump_target {
            let mut y = top_pos.y;
            for h in cache.heights.iter().take(target_idx) {
                y += h.unwrap_or(default_est);
            }
            let target_h = cache
                .heights
                .get(target_idx)
                .and_then(|h| *h)
                .unwrap_or(default_est)
                .max(1.0);
            ui.scroll_to_rect(
                egui::Rect::from_min_size(egui::pos2(top_pos.x, y), egui::vec2(1.0, target_h)),
                Some(egui::Align::Min),
            );
            if refine > 0 {
                cache.pending_jump = Some((target_idx, refine - 1));
                ui.ctx().request_repaint();
            }
        }
    }
}

struct View {
    id: Id,
    jump: Option<Id>,
}

impl View {
    fn inline_run(&mut self, ui: &mut Ui, items: &[Item]) {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 0.;
            for item in items {
                self.inline(ui, item);
            }
        });
    }

    fn flow(&mut self, ui: &mut Ui, mut items: &[Item]) {
        while let Some((first, rest)) = items.split_first() {
            match first {
                Item::Block(kind, children) => self.block(ui, kind, children),
                Item::Anchor(_) => {}
                _ => {
                    let n = items
                        .iter()
                        .take_while(|x| !matches!(x, Item::Block(..)))
                        .count();
                    self.inline_run(ui, &items[..n]);
                    items = &items[n..];
                    continue;
                }
            }
            items = rest;
        }
    }

    fn inline(&mut self, ui: &mut Ui, item: &Item) {
        match item {
            Item::Text(s, style) => {
                if let Some(fragment) = style.fragment {
                    if ui.link(style.rich(s)).clicked() {
                        self.jump = Some(fragment);
                    }
                } else {
                    ui.add(egui::Label::new(style.rich(s)).wrap());
                }
            }
            Item::Anchor(_) => {}
            Item::Check {
                key,
                checked,
                disabled,
            } => {
                let id = self.id.with(*key);
                let mut value = ui
                    .ctx()
                    .data(|d| d.get_temp::<bool>(id))
                    .unwrap_or(*checked);
                if ui
                    .add_enabled(!disabled, egui::Checkbox::without_text(&mut value))
                    .changed()
                {
                    ui.ctx().data_mut(|d| d.insert_temp(id, value));
                }
            }
            Item::Block(..) => unreachable!(),
        }
    }

    fn block(&mut self, ui: &mut Ui, kind: &Block, children: &[Item]) {
        let children = if let Some((Item::Anchor(_), rest)) = children.split_first() {
            rest
        } else {
            children
        };
        match kind {
            Block::Rule => {
                ui.separator();
            }
            Block::Break => {
                ui.add_space(1.);
            }
            Block::Heading | Block::Paragraph => {
                ui.add_space(if matches!(kind, Block::Heading) {
                    10.
                } else {
                    4.
                });
                self.flow(ui, children);
            }
            Block::Quote | Block::Pre => {
                egui::Frame::group(ui.style())
                    .fill(ui.visuals().faint_bg_color)
                    .show(ui, |ui| self.flow(ui, children));
            }
            Block::Marker(marker) => {
                ui.horizontal_top(|ui| {
                    ui.strong(marker);
                    ui.vertical(|ui| self.flow(ui, children));
                });
            }
            Block::Row => {
                let cells = children
                    .iter()
                    .filter(|x| matches!(x, Item::Block(Block::Cell, _)))
                    .count();
                if cells > 0 && cells as f32 * 72. <= ui.available_width() {
                    ui.columns(cells, |columns| {
                        let contents = children.iter().filter_map(|item| match item {
                            Item::Block(Block::Cell, contents) => Some(contents),
                            _ => None,
                        });
                        for (col, cell) in columns.iter_mut().zip(contents) {
                            self.flow(col, cell);
                        }
                    });
                } else {
                    self.flow(ui, children);
                }
                ui.separator();
            }
            Block::Details { key, open, title } => {
                egui::CollapsingHeader::new(title.as_str())
                    .id_salt(self.id.with(*key))
                    .default_open(*open)
                    .show(ui, |ui| self.flow(ui, children));
            }
            Block::Group | Block::Cell | Block::Summary => self.flow(ui, children),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_style_and_whitespace() {
        let page = Page::parse("<h1>A &amp; B</h1><p style='color:#123'>read  <b style='font-size:999px'>this</b>!</p><pre>a  b\nc</pre>").unwrap();
        let [
            Item::Block(Block::Heading, h),
            Item::Block(Block::Paragraph, p),
            Item::Block(Block::Pre, pre),
        ] = &page.body[..]
        else {
            panic!()
        };
        assert!(matches!(&h[..], [Item::Text(t, s)] if t == "A & B" && s.bold));
        let [Item::Text(a, _), Item::Text(b, style), Item::Text(c, _)] = &p[..] else {
            panic!()
        };
        assert_eq!(format!("{a}{b}{c}"), "read this!");
        assert!(style.bold);
        assert_eq!(style.color, Some(Color32::from_rgb(17, 34, 51)));
        assert_eq!(style.size, Some(40.));
        assert!(matches!(&pre[..], [Item::Text(t, s)] if t == "a  b\nc" && s.mono));
    }

    #[test]
    fn only_local_links_survive() {
        let page = Page::parse(concat!(
            "<a href='https://example.org'>web</a><a href='file:///tmp/x'>file</a>",
            "<a href='javascript:alert(1)'>script</a><a href='#end'><b>jump</b></a><a name='end'></a>"
        )).unwrap();
        let [
            Item::Text(_, a),
            Item::Text(_, b),
            Item::Text(_, c),
            Item::Text(_, jump),
            Item::Anchor(target),
        ] = &page.body[..]
        else {
            panic!()
        };
        assert!(a.fragment.is_none() && b.fragment.is_none() && c.fragment.is_none());
        assert_eq!(jump.fragment, Some(*target));
    }

    #[test]
    fn discard_active_content_and_form_data() {
        let page = Page::parse(concat!(
            "<style>hidden</style><script>bad()</script><iframe>hidden</iframe>",
            "<div hidden>hidden</div><span style='display:none'>hidden</span>",
            "<form action='/login'><input type=password value=secret><textarea>secret</textarea>",
            "<button>submit</button><input type=checkbox checked disabled></form>",
            "<img src='file:///path' alt='diagram'>"
        ))
        .unwrap();
        let [Item::Block(Block::Group, form), Item::Text(alt, _)] = &page.body[..] else {
            panic!()
        };
        assert!(matches!(
            &form[..],
            [Item::Check {
                checked: true,
                disabled: true,
                ..
            }]
        ));
        assert_eq!(alt, "diagram");
    }

    #[test]
    fn structured_content() {
        let page = Page::parse(concat!(
            "<details open><summary><b>More</b></summary><ol start=3><li>A<li>B</ol></details>",
            "<table><tr><th>X</th><td>Y</td></tr></table>"
        ))
        .unwrap();
        let [
            Item::Block(
                Block::Details {
                    open: true, title, ..
                },
                body,
            ),
            Item::Block(_, table),
        ] = &page.body[..]
        else {
            panic!()
        };
        assert_eq!(title, "More");
        let [Item::Block(Block::Group, list)] = &body[..] else {
            panic!()
        };
        assert!(matches!(&list[1], Item::Block(Block::Marker(n), _) if n == "4."));
        let [Item::Block(Block::Row, cells)] = &table[..] else {
            panic!()
        };
        assert!(matches!(
            &cells[..],
            [Item::Block(Block::Cell, _), Item::Block(Block::Cell, _)]
        ));
    }

    #[test]
    fn anchors_are_preindexed_across_groups() {
        let page = Page::parse(concat!(
            "<div><p id='first'>One</p><p id='second'>Two</p></div>",
            "<h2 id='third'>Three</h2>"
        ))
        .unwrap();
        assert_eq!(page.top_items.len(), 3);
        assert_eq!(page.anchors.get(&Id::unique("")), Some(&0));
        assert_eq!(page.anchors.get(&Id::unique("first")), Some(&0));
        assert_eq!(page.anchors.get(&Id::unique("second")), Some(&1));
        assert_eq!(page.anchors.get(&Id::unique("third")), Some(&2));
    }
}
