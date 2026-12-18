//! Safe, inert HTML sanitization and structured projection engine.
//!
//! Only safe text, structural blocks (headings, paragraphs, lists, code, quotes,
//! tables, dividers), local fragment anchors (`#...`), and inert checkbox/radio
//! indicators survive parsing. Active content (`<script>`, `<style>`, `<iframe>`,
//! `<object>`, `<embed>`, `<template>`, `<noscript>`, event handlers, form
//! actions, and remote/script URLs) is stripped and never returned.

use std::collections::HashSet;

use scraper::ElementRef;
use serde::{Deserialize, Serialize};

/// Maximum UTF-8 input bytes accepted before safe boundary truncation (1 MiB).
pub const MAX_HTML_INPUT_BYTES: usize = 1024 * 1024;
/// Maximum DOM nesting depth walked during projection (matching desktop `html_page`).
pub const MAX_HTML_DEPTH: usize = 64;
/// Maximum DOM elements visited during projection (matching desktop `html_page`).
pub const MAX_HTML_ELEMENTS: usize = 50_000;
/// Maximum structured blocks emitted in one document.
pub const MAX_HTML_BLOCKS: usize = 10_000;
/// Maximum cumulative projected text bytes emitted across all blocks (512 KiB).
pub const MAX_HTML_TEXT_BYTES: usize = 512 * 1024;
/// Maximum number of unique local anchors recorded per document.
pub const MAX_HTML_ANCHORS: usize = 4_096;
/// Maximum bytes retained for document `<title>` or an individual anchor ID.
const MAX_TITLE_BYTES: usize = 512;
const MAX_ANCHOR_BYTES: usize = 256;

/// One sanitized, inert block in a projected HTML document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SafeHtmlBlock {
    Heading {
        level: u8,
        text: String,
        anchor: Option<String>,
    },
    Paragraph {
        text: String,
    },
    ListItem {
        depth: usize,
        ordered: bool,
        text: String,
    },
    Code {
        text: String,
    },
    Quote {
        text: String,
    },
    TableRow {
        cells: Vec<String>,
    },
    Control {
        kind: String,
        label: String,
        checked: bool,
        disabled: bool,
    },
    Divider,
}

/// Sanitized, structured offline HTML projection free of DOM nodes, scripts,
/// styles, form actions, and remote URLs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeHtmlDocument {
    pub title: Option<String>,
    pub anchors: Vec<String>,
    pub blocks: Vec<SafeHtmlBlock>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy)]
struct ListContext {
    depth: usize,
    ordered: bool,
}

struct Projector {
    anchors: Vec<String>,
    seen_anchors: HashSet<String>,
    blocks: Vec<SafeHtmlBlock>,
    inline_buf: String,
    elements: usize,
    text_bytes: usize,
    truncated: bool,
}

impl Projector {
    fn new(input_truncated: bool) -> Self {
        Self {
            anchors: Vec::new(),
            seen_anchors: HashSet::new(),
            blocks: Vec::new(),
            inline_buf: String::new(),
            elements: 0,
            text_bytes: 0,
            truncated: input_truncated,
        }
    }

    fn remaining_text_budget(&self) -> usize {
        MAX_HTML_TEXT_BYTES.saturating_sub(self.text_bytes)
    }

    fn budget_exhausted(&self) -> bool {
        self.elements > MAX_HTML_ELEMENTS
            || self.blocks.len() >= MAX_HTML_BLOCKS
            || self.text_bytes >= MAX_HTML_TEXT_BYTES
    }

    fn visit_element(&mut self, depth: usize) -> bool {
        if depth > MAX_HTML_DEPTH {
            self.truncated = true;
            return false;
        }
        self.elements += 1;
        if self.elements > MAX_HTML_ELEMENTS {
            self.truncated = true;
            return false;
        }
        if self.blocks.len() >= MAX_HTML_BLOCKS || self.text_bytes >= MAX_HTML_TEXT_BYTES {
            self.truncated = true;
            return false;
        }
        true
    }

    fn record_anchor(&mut self, el: ElementRef<'_>) -> Option<String> {
        let tag = el.value().name();
        let raw = el
            .attr("id")
            .or_else(|| if tag == "a" { el.attr("name") } else { None })?;
        let candidate = sanitize_anchor(raw)?;
        if self.seen_anchors.contains(&candidate) {
            return Some(candidate);
        }
        if self.anchors.len() >= MAX_HTML_ANCHORS {
            self.truncated = true;
            return Some(candidate);
        }
        self.seen_anchors.insert(candidate.clone());
        self.anchors.push(candidate.clone());
        Some(candidate)
    }

    fn push_block(&mut self, block: SafeHtmlBlock) {
        if self.blocks.len() >= MAX_HTML_BLOCKS {
            self.truncated = true;
            return;
        }
        let added = block_text_len(&block);
        if self.text_bytes.saturating_add(added) > MAX_HTML_TEXT_BYTES {
            self.truncated = true;
            return;
        }
        self.text_bytes += added;
        self.blocks.push(block);
    }

    fn flush_inline_as_paragraph(&mut self) {
        if self.inline_buf.is_empty() {
            return;
        }
        let text = std::mem::take(&mut self.inline_buf);
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            self.push_block(SafeHtmlBlock::Paragraph {
                text: trimmed.to_owned(),
            });
        }
    }

    fn push_inline_collapsed(&mut self, raw: &str) {
        let budget = self.remaining_text_budget();
        if push_collapsed_bounded(&mut self.inline_buf, raw, budget) {
            self.truncated = true;
        }
    }

    fn push_inline_break(&mut self) {
        if self.inline_buf.is_empty() || self.inline_buf.ends_with('\n') {
            return;
        }
        while self.inline_buf.ends_with(' ') {
            self.inline_buf.pop();
        }
        if !self.inline_buf.is_empty() && self.inline_buf.len() < self.remaining_text_budget() {
            self.inline_buf.push('\n');
        }
    }

    fn project_node(&mut self, el: ElementRef<'_>, depth: usize, list_ctx: Option<ListContext>) {
        if !self.visit_element(depth) {
            return;
        }
        let tag = el.value().name();
        if is_stripped_tag(tag) || is_hidden_element(el) {
            return;
        }

        match tag {
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                self.flush_inline_as_paragraph();
                let level = tag.as_bytes()[1] - b'0';
                let own_anchor = self.record_anchor(el);
                let mut text = String::new();
                let mut nested_anchor = None;
                self.collect_inline_text(el, depth + 1, &mut text, &mut nested_anchor, false);
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    self.push_block(SafeHtmlBlock::Heading {
                        level,
                        text: trimmed.to_owned(),
                        anchor: own_anchor.or(nested_anchor),
                    });
                }
            }
            "hr" => {
                self.flush_inline_as_paragraph();
                self.record_anchor(el);
                self.push_block(SafeHtmlBlock::Divider);
            }
            "br" => {
                self.push_inline_break();
            }
            "pre" => {
                self.flush_inline_as_paragraph();
                self.record_anchor(el);
                let mut text = String::new();
                self.collect_pre_text(el, depth + 1, &mut text);
                if !text.is_empty() && !text.trim().is_empty() {
                    self.push_block(SafeHtmlBlock::Code { text });
                }
            }
            "blockquote" => {
                self.flush_inline_as_paragraph();
                self.record_anchor(el);
                let mut text = String::new();
                let mut unused_anchor = None;
                self.collect_inline_text(el, depth + 1, &mut text, &mut unused_anchor, true);
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    self.push_block(SafeHtmlBlock::Quote {
                        text: trimmed.to_owned(),
                    });
                }
            }
            "ul" | "ol" => {
                self.flush_inline_as_paragraph();
                self.record_anchor(el);
                let next_ctx = ListContext {
                    depth: list_ctx.map_or(0, |ctx| ctx.depth + 1),
                    ordered: tag == "ol",
                };
                self.project_children(el, depth + 1, Some(next_ctx));
                self.flush_inline_as_paragraph();
            }
            "li" => {
                self.flush_inline_as_paragraph();
                self.record_anchor(el);
                let ctx = list_ctx.unwrap_or(ListContext {
                    depth: 0,
                    ordered: false,
                });
                self.project_list_item(el, depth + 1, ctx);
            }
            "table" | "thead" | "tbody" | "tfoot" => {
                self.flush_inline_as_paragraph();
                self.record_anchor(el);
                self.project_children(el, depth + 1, list_ctx);
                self.flush_inline_as_paragraph();
            }
            "tr" => {
                self.flush_inline_as_paragraph();
                self.record_anchor(el);
                let mut cells = Vec::new();
                self.collect_table_row_cells(el, depth + 1, &mut cells);
                if !cells.is_empty() {
                    self.push_block(SafeHtmlBlock::TableRow { cells });
                }
            }
            "input" => {
                self.record_anchor(el);
                if let Some((kind, checked, disabled)) = inert_control_attrs(el) {
                    self.flush_inline_as_paragraph();
                    let label = el
                        .attr("aria-label")
                        .or_else(|| el.attr("title"))
                        .map(collapse_whitespace)
                        .unwrap_or_default();
                    self.push_block(SafeHtmlBlock::Control {
                        kind: kind.to_owned(),
                        label,
                        checked,
                        disabled,
                    });
                }
            }
            "label" => {
                self.record_anchor(el);
                if let Some((kind, checked, disabled)) = find_embedded_control(el, 0) {
                    self.flush_inline_as_paragraph();
                    let mut label = String::new();
                    let mut unused_anchor = None;
                    self.collect_inline_text(el, depth + 1, &mut label, &mut unused_anchor, false);
                    self.push_block(SafeHtmlBlock::Control {
                        kind: kind.to_owned(),
                        label: label.trim().to_owned(),
                        checked,
                        disabled,
                    });
                } else {
                    self.project_children(el, depth + 1, list_ctx);
                }
            }
            "img" => {
                self.record_anchor(el);
                if let Some(alt) = el.attr("alt") {
                    self.push_inline_collapsed(alt);
                }
            }
            "p" | "div" | "main" | "section" | "article" | "header" | "footer" | "aside"
            | "address" | "nav" | "form" | "fieldset" | "figure" | "figcaption" | "dl" | "dt"
            | "dd" | "caption" | "details" | "summary" => {
                self.flush_inline_as_paragraph();
                self.record_anchor(el);
                self.project_children(el, depth + 1, list_ctx);
                self.flush_inline_as_paragraph();
            }
            _ => {
                self.record_anchor(el);
                self.project_children(el, depth + 1, list_ctx);
            }
        }
    }

    fn project_children(
        &mut self,
        el: ElementRef<'_>,
        depth: usize,
        list_ctx: Option<ListContext>,
    ) {
        for child in el.children() {
            if self.budget_exhausted() {
                self.truncated = true;
                return;
            }
            if let Some(child_el) = ElementRef::wrap(child) {
                self.project_node(child_el, depth, list_ctx);
            } else if let Some(text) = child.value().as_text() {
                self.push_inline_collapsed(text);
            }
        }
    }

    fn project_list_item(&mut self, el: ElementRef<'_>, depth: usize, ctx: ListContext) {
        let mut item_text = String::new();
        for child in el.children() {
            if self.budget_exhausted() {
                self.truncated = true;
                break;
            }
            if let Some(child_el) = ElementRef::wrap(child) {
                let child_tag = child_el.value().name();
                if is_stripped_tag(child_tag) || is_hidden_element(child_el) {
                    continue;
                }
                if matches!(
                    child_tag,
                    "ul" | "ol" | "table" | "pre" | "blockquote" | "hr"
                ) {
                    let trimmed = item_text.trim();
                    if !trimmed.is_empty() {
                        self.push_block(SafeHtmlBlock::ListItem {
                            depth: ctx.depth,
                            ordered: ctx.ordered,
                            text: trimmed.to_owned(),
                        });
                        item_text.clear();
                    }
                    self.project_node(child_el, depth, Some(ctx));
                } else if inert_control_attrs(child_el).is_some()
                    || (child_tag == "label" && find_embedded_control(child_el, 0).is_some())
                {
                    let trimmed = item_text.trim();
                    if !trimmed.is_empty() {
                        self.push_block(SafeHtmlBlock::ListItem {
                            depth: ctx.depth,
                            ordered: ctx.ordered,
                            text: trimmed.to_owned(),
                        });
                        item_text.clear();
                    }
                    self.project_node(child_el, depth, Some(ctx));
                } else {
                    let mut unused_anchor = None;
                    if self.visit_element(depth) {
                        self.record_anchor(child_el);
                        if child_tag == "img" {
                            if let Some(alt) = child_el.attr("alt") {
                                let budget = self.remaining_text_budget();
                                if push_collapsed_bounded(&mut item_text, alt, budget) {
                                    self.truncated = true;
                                }
                            }
                        } else if child_tag == "br" {
                            push_line_break(&mut item_text, self.remaining_text_budget());
                        } else {
                            self.collect_inline_text(
                                child_el,
                                depth + 1,
                                &mut item_text,
                                &mut unused_anchor,
                                false,
                            );
                        }
                    }
                }
            } else if let Some(text) = child.value().as_text() {
                let budget = self.remaining_text_budget();
                if push_collapsed_bounded(&mut item_text, text, budget) {
                    self.truncated = true;
                }
            }
        }
        let trimmed = item_text.trim();
        if !trimmed.is_empty() {
            self.push_block(SafeHtmlBlock::ListItem {
                depth: ctx.depth,
                ordered: ctx.ordered,
                text: trimmed.to_owned(),
            });
        }
    }

    fn collect_table_row_cells(
        &mut self,
        el: ElementRef<'_>,
        depth: usize,
        cells: &mut Vec<String>,
    ) {
        if depth > MAX_HTML_DEPTH {
            self.truncated = true;
            return;
        }
        for child in el.children() {
            if self.budget_exhausted() {
                self.truncated = true;
                return;
            }
            let Some(child_el) = ElementRef::wrap(child) else {
                continue;
            };
            if !self.visit_element(depth) {
                return;
            }
            let tag = child_el.value().name();
            if is_stripped_tag(tag) || is_hidden_element(child_el) {
                continue;
            }
            self.record_anchor(child_el);
            if matches!(tag, "td" | "th") {
                let mut cell_text = String::new();
                let mut unused_anchor = None;
                self.collect_inline_text(
                    child_el,
                    depth + 1,
                    &mut cell_text,
                    &mut unused_anchor,
                    false,
                );
                cells.push(cell_text.trim().to_owned());
            }
        }
    }

    fn collect_inline_text(
        &mut self,
        el: ElementRef<'_>,
        depth: usize,
        out: &mut String,
        first_anchor: &mut Option<String>,
        preserve_block_breaks: bool,
    ) {
        if depth > MAX_HTML_DEPTH {
            self.truncated = true;
            return;
        }
        for child in el.children() {
            if self.budget_exhausted() {
                self.truncated = true;
                return;
            }
            if let Some(child_el) = ElementRef::wrap(child) {
                if !self.visit_element(depth) {
                    return;
                }
                let tag = child_el.value().name();
                if is_stripped_tag(tag) || is_hidden_element(child_el) {
                    continue;
                }
                if let Some(anchor) = self.record_anchor(child_el)
                    && first_anchor.is_none()
                {
                    *first_anchor = Some(anchor);
                }
                if tag == "br" {
                    push_line_break(out, self.remaining_text_budget());
                } else if tag == "img" {
                    if let Some(alt) = child_el.attr("alt") {
                        let budget = self.remaining_text_budget();
                        if push_collapsed_bounded(out, alt, budget) {
                            self.truncated = true;
                        }
                    }
                } else if tag == "input" {
                    // Never read input values into inline text.
                } else {
                    let is_block = preserve_block_breaks
                        && matches!(tag, "p" | "div" | "li" | "blockquote" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6");
                    if is_block {
                        push_line_break(out, self.remaining_text_budget());
                    }
                    self.collect_inline_text(
                        child_el,
                        depth + 1,
                        out,
                        first_anchor,
                        preserve_block_breaks,
                    );
                    if is_block {
                        push_line_break(out, self.remaining_text_budget());
                    }
                }
            } else if let Some(text) = child.value().as_text() {
                let budget = self.remaining_text_budget();
                if push_collapsed_bounded(out, text, budget) {
                    self.truncated = true;
                }
            }
        }
    }

    fn collect_pre_text(&mut self, el: ElementRef<'_>, depth: usize, out: &mut String) {
        if depth > MAX_HTML_DEPTH {
            self.truncated = true;
            return;
        }
        for child in el.children() {
            if self.budget_exhausted() {
                self.truncated = true;
                return;
            }
            if let Some(child_el) = ElementRef::wrap(child) {
                if !self.visit_element(depth) {
                    return;
                }
                let tag = child_el.value().name();
                if is_stripped_tag(tag) || is_hidden_element(child_el) {
                    continue;
                }
                self.record_anchor(child_el);
                if tag == "br" {
                    let budget = self.remaining_text_budget();
                    if out.len() < budget {
                        out.push('\n');
                    } else {
                        self.truncated = true;
                    }
                } else {
                    self.collect_pre_text(child_el, depth + 1, out);
                }
            } else if let Some(text) = child.value().as_text() {
                let budget = self.remaining_text_budget();
                if push_raw_bounded(out, text, budget) {
                    self.truncated = true;
                }
            }
        }
    }
}

/// Parse untrusted HTML into a bounded, inert structured document.
pub fn parse_safe_html(html: &str) -> SafeHtmlDocument {
    let (bounded_html, input_truncated) = truncate_utf8(html, MAX_HTML_INPUT_BYTES);
    let dom = scraper::Html::parse_document(bounded_html);
    let root = dom.root_element();

    let title = extract_title(root);
    let mut projector = Projector::new(input_truncated);
    projector.project_node(root, 0, None);
    projector.flush_inline_as_paragraph();

    SafeHtmlDocument {
        title,
        anchors: projector.anchors,
        blocks: projector.blocks,
        truncated: projector.truncated,
    }
}

fn truncate_utf8(input: &str, max_bytes: usize) -> (&str, bool) {
    if input.len() <= max_bytes {
        return (input, false);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (&input[..end], true)
}

fn is_stripped_tag(tag: &str) -> bool {
    matches!(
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
            | "applet"
            | "frame"
            | "frameset"
            | "noframes"
            | "portal"
            | "base"
            | "link"
            | "meta"
            | "source"
            | "track"
            | "param"
    )
}

fn is_hidden_element(el: ElementRef<'_>) -> bool {
    if el.attr("hidden").is_some() {
        return true;
    }
    if let Some(style) = el.attr("style") {
        for declaration in style.split(';') {
            let Some((name, value)) = declaration.split_once(':') else {
                continue;
            };
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_ascii_lowercase();
            if matches!(
                (name.as_str(), value.as_str()),
                ("display", "none") | ("visibility", "hidden")
            ) {
                return true;
            }
        }
    }
    false
}

fn inert_control_attrs(el: ElementRef<'_>) -> Option<(&'static str, bool, bool)> {
    if el.value().name() != "input" {
        return None;
    }
    let kind = el.attr("type")?;
    let normalized = if kind.eq_ignore_ascii_case("checkbox") {
        "checkbox"
    } else if kind.eq_ignore_ascii_case("radio") {
        "radio"
    } else {
        return None;
    };
    Some((
        normalized,
        el.attr("checked").is_some(),
        el.attr("disabled").is_some(),
    ))
}

fn find_embedded_control(
    el: ElementRef<'_>,
    depth: usize,
) -> Option<(&'static str, bool, bool)> {
    if depth > 8 {
        return None;
    }
    for child in el.children() {
        let Some(child_el) = ElementRef::wrap(child) else {
            continue;
        };
        let tag = child_el.value().name();
        if is_stripped_tag(tag) || is_hidden_element(child_el) {
            continue;
        }
        if let Some(control) = inert_control_attrs(child_el) {
            return Some(control);
        }
        if let Some(control) = find_embedded_control(child_el, depth + 1) {
            return Some(control);
        }
    }
    None
}

fn extract_title(root: ElementRef<'_>) -> Option<String> {
    fn walk(el: ElementRef<'_>, depth: usize, visited: &mut usize) -> Option<String> {
        if depth > 8 || *visited > 1_024 {
            return None;
        }
        *visited += 1;
        if el.value().name() == "title" {
            let mut buf = String::new();
            for child in el.children() {
                if let Some(text) = child.value().as_text() {
                    push_collapsed_bounded(&mut buf, text, MAX_TITLE_BYTES);
                }
            }
            let trimmed = buf.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
            return None;
        }
        for child in el.children() {
            if let Some(child_el) = ElementRef::wrap(child)
                && matches!(child_el.value().name(), "html" | "head" | "title")
                && let Some(found) = walk(child_el, depth + 1, visited)
            {
                return Some(found);
            }
        }
        None
    }
    walk(root, 0, &mut 0)
}

fn sanitize_anchor(raw: &str) -> Option<String> {
    let trimmed = raw.trim().strip_prefix('#').unwrap_or(raw.trim()).trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ANCHOR_BYTES
        || trimmed.chars().any(|c| c.is_control())
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn collapse_whitespace(raw: &str) -> String {
    let mut out = String::new();
    push_collapsed_bounded(&mut out, raw, MAX_TITLE_BYTES);
    out.trim().to_owned()
}

/// Appends collapsed ASCII whitespace text into `buf` without exceeding `max_len`.
/// Returns `true` if text was truncated by the byte budget.
fn push_collapsed_bounded(buf: &mut String, raw: &str, max_len: usize) -> bool {
    let mut pending_space = false;
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() {
            if !buf.is_empty() && !buf.ends_with([' ', '\n']) {
                pending_space = true;
            }
        } else {
            let needed = ch.len_utf8() + usize::from(pending_space);
            if buf.len().saturating_add(needed) > max_len {
                return true;
            }
            if pending_space {
                buf.push(' ');
                pending_space = false;
            }
            buf.push(ch);
        }
    }
    if pending_space && buf.len() < max_len {
        buf.push(' ');
    }
    false
}

/// Appends raw preformatted text into `buf` without exceeding `max_len`.
/// Returns `true` if text was truncated by the byte budget.
fn push_raw_bounded(buf: &mut String, raw: &str, max_len: usize) -> bool {
    let remaining = max_len.saturating_sub(buf.len());
    if raw.len() <= remaining {
        buf.push_str(raw);
        return false;
    }
    let (slice, _) = truncate_utf8(raw, remaining);
    buf.push_str(slice);
    true
}

fn push_line_break(buf: &mut String, max_len: usize) {
    if buf.is_empty() || buf.ends_with('\n') {
        return;
    }
    while buf.ends_with(' ') {
        buf.pop();
    }
    if !buf.is_empty() && buf.len() < max_len {
        buf.push('\n');
    }
}

fn block_text_len(block: &SafeHtmlBlock) -> usize {
    match block {
        SafeHtmlBlock::Heading { text, anchor, .. } => {
            text.len() + anchor.as_ref().map_or(0, String::len)
        }
        SafeHtmlBlock::Paragraph { text }
        | SafeHtmlBlock::ListItem { text, .. }
        | SafeHtmlBlock::Code { text }
        | SafeHtmlBlock::Quote { text } => text.len(),
        SafeHtmlBlock::TableRow { cells } => cells.iter().map(String::len).sum(),
        SafeHtmlBlock::Control { kind, label, .. } => kind.len() + label.len(),
        SafeHtmlBlock::Divider => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_scripts_styles_embeds_event_handlers_form_actions_and_remote_urls() {
        let html = concat!(
            "<html><head><title>  Forensic   Note </title>",
            "<style>body { background: url(https://evil.example/bg.png); }</style>",
            "<script>alert('xss'); fetch('https://evil.example/beacon');</script>",
            "</head><body>",
            "<noscript>hidden noscript</noscript>",
            "<template><p>hidden template</p></template>",
            "<iframe src='https://evil.example/frame'>iframe fallback</iframe>",
            "<object data='https://evil.example/obj'>obj</object>",
            "<embed src='https://evil.example/embed'>",
            "<div hidden>secret hidden div</div>",
            "<span style='display: none'>secret display none</span>",
            "<span style='visibility:hidden'>secret visibility hidden</span>",
            "<p onclick='steal()' onmouseover='bad()'>Visit ",
            "<a href='https://evil.example/phish' onclick='evil()'>remote link</a>, ",
            "<a href='file:///etc/passwd'>local file</a>, and ",
            "<a href='javascript:alert(1)'>js link</a>.</p>",
            "<form action='https://evil.example/login'>",
            "<input type='password' value='supersecretpassword'>",
            "<input type='text' value='secretuser'>",
            "<textarea>secret textarea</textarea>",
            "<button>Submit</button>",
            "<label><input type='checkbox' checked disabled> Preserve evidence</label>",
            "<input type='radio' aria-label='Read only'>",
            "</form>",
            "<img src='https://evil.example/track.gif' onerror='xss()' alt='Network diagram'>",
            "</body></html>"
        );

        let doc = parse_safe_html(html);
        assert_eq!(doc.title.as_deref(), Some("Forensic Note"));
        assert!(!doc.truncated);

        let serialized = serde_json::to_string(&doc).unwrap();
        for forbidden in [
            "evil.example",
            "alert(",
            "steal()",
            "xss",
            "supersecretpassword",
            "secretuser",
            "secret hidden div",
            "secret display none",
            "secret visibility hidden",
            "secret textarea",
            "hidden noscript",
            "hidden template",
            "iframe fallback",
            "file:///etc/passwd",
            "javascript:",
            "/login",
            "track.gif",
            "Submit",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "sanitized output leaked forbidden content {forbidden:?}: {serialized}"
            );
        }

        assert_eq!(
            doc.blocks,
            vec![
                SafeHtmlBlock::Paragraph {
                    text: "Visit remote link, local file, and js link.".into(),
                },
                SafeHtmlBlock::Control {
                    kind: "checkbox".into(),
                    label: "Preserve evidence".into(),
                    checked: true,
                    disabled: true,
                },
                SafeHtmlBlock::Control {
                    kind: "radio".into(),
                    label: "Read only".into(),
                    checked: false,
                    disabled: false,
                },
                SafeHtmlBlock::Paragraph {
                    text: "Network diagram".into(),
                },
            ]
        );
    }

    #[test]
    fn preserves_local_anchors_and_structured_blocks() {
        let html = concat!(
            "<h1 id='intro'>Introduction</h1>",
            "<p>Jump to <a href='#details'>details</a> or <a href='#end'>end</a>.</p>",
            "<ul><li>Alpha<ol><li>Nested one</li><li>Nested two</li></ol></li><li>Beta</li></ul>",
            "<blockquote><p>Line one</p><p>Line two</p></blockquote>",
            "<pre><code>a  b\nc</code></pre>",
            "<table><thead><tr><th>Col A</th><th>Col B</th></tr></thead>",
            "<tbody><tr><td>Val 1</td><td>Val 2</td></tr></tbody></table>",
            "<hr>",
            "<h2><a name='details'></a>Details</h2>",
            "<a name='end'></a>"
        );

        let doc = parse_safe_html(html);
        assert!(!doc.truncated);
        assert_eq!(doc.anchors, vec!["intro", "details", "end"]);
        assert_eq!(
            doc.blocks,
            vec![
                SafeHtmlBlock::Heading {
                    level: 1,
                    text: "Introduction".into(),
                    anchor: Some("intro".into()),
                },
                SafeHtmlBlock::Paragraph {
                    text: "Jump to details or end.".into(),
                },
                SafeHtmlBlock::ListItem {
                    depth: 0,
                    ordered: false,
                    text: "Alpha".into(),
                },
                SafeHtmlBlock::ListItem {
                    depth: 1,
                    ordered: true,
                    text: "Nested one".into(),
                },
                SafeHtmlBlock::ListItem {
                    depth: 1,
                    ordered: true,
                    text: "Nested two".into(),
                },
                SafeHtmlBlock::ListItem {
                    depth: 0,
                    ordered: false,
                    text: "Beta".into(),
                },
                SafeHtmlBlock::Quote {
                    text: "Line one\nLine two".into(),
                },
                SafeHtmlBlock::Code {
                    text: "a  b\nc".into(),
                },
                SafeHtmlBlock::TableRow {
                    cells: vec!["Col A".into(), "Col B".into()],
                },
                SafeHtmlBlock::TableRow {
                    cells: vec!["Val 1".into(), "Val 2".into()],
                },
                SafeHtmlBlock::Divider,
                SafeHtmlBlock::Heading {
                    level: 2,
                    text: "Details".into(),
                    anchor: Some("details".into()),
                },
            ]
        );

        // Verify camelCase tagged JSON serialization and roundtrip.
        let json = serde_json::to_value(&doc).unwrap();
        assert_eq!(json["blocks"][0]["type"], "heading");
        assert_eq!(json["blocks"][0]["anchor"], "intro");
        assert_eq!(json["blocks"][2]["type"], "listItem");
        assert_eq!(json["blocks"][8]["type"], "tableRow");
        assert_eq!(json["blocks"][10]["type"], "divider");
        let roundtrip: SafeHtmlDocument = serde_json::from_value(json).unwrap();
        assert_eq!(roundtrip, doc);
    }

    #[test]
    fn truncates_deep_and_oversized_inputs_safely() {
        // 1. Input byte limit with multi-byte UTF-8 boundary.
        let chunk = "é"; // 2 bytes
        let oversized = format!("<p>{}</p>", chunk.repeat((MAX_HTML_INPUT_BYTES / 2) + 64));
        let doc = parse_safe_html(&oversized);
        assert!(doc.truncated);

        // 2. Excessively deep nesting exceeds MAX_HTML_DEPTH.
        let deep = format!(
            "{}too deep{}",
            "<div>".repeat(MAX_HTML_DEPTH + 10),
            "</div>".repeat(MAX_HTML_DEPTH + 10)
        );
        let deep_doc = parse_safe_html(&deep);
        assert!(deep_doc.truncated);
        assert!(deep_doc.blocks.is_empty());

        // 3. Excessive block count stops cleanly at MAX_HTML_BLOCKS.
        let many_blocks = "<p>item</p>".repeat(MAX_HTML_BLOCKS + 50);
        let many_doc = parse_safe_html(&many_blocks);
        assert!(many_doc.truncated);
        assert_eq!(many_doc.blocks.len(), MAX_HTML_BLOCKS);
    }
}
