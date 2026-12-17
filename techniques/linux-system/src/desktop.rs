//! Offline desktop metadata. Never resolve references or retain raw records.
use crate::{
    InputMessage, ParseStats, PluginError,
    model::source_name,
    parser::{Emitter, artifact_for_file, base_attributes, redact_command},
};
use chrono::{DateTime, NaiveDateTime, SecondsFormat};
use percent_encoding::percent_decode_str;
use quick_xml::{Reader, events::Event};
use serde_json::{Map, Value, json};
use std::{fs::File, io::Read};

type Fields = Map<String, Value>;
const TRASH: &str = "linux.trash_info";
const RECENT: &str = "linux.recent_document";
const BOOKMARK: &str = "linux.gtk_bookmark";
const MIME: &str = "linux.mime_association";
const LAUNCHER: &str = "linux.desktop_launcher";
const THUMB: &str = "linux.thumbnail";

pub fn parse(
    input: &InputMessage,
    out: &mut Emitter<'_>,
    stats: &mut ParseStats,
) -> Result<bool, PluginError> {
    let path = source_name(input);
    let (dir, name) = path.rsplit_once('/').unwrap_or_default();
    let (kind, limit) = match name {
        "recently-used.xbel" if dir.ends_with("/.local/share") => (RECENT, 8 << 20),
        ".recently-used.xbel" => (RECENT, 8 << 20),
        ".gtk-bookmarks" => (BOOKMARK, 1 << 20),
        "bookmarks" if dir.ends_with("/.config/gtk-3.0") || dir.ends_with("/.config/gtk-4.0") => {
            (BOOKMARK, 1 << 20)
        }
        "mimeapps.list" if dir.ends_with("/.config") || dir.ends_with("/etc/xdg") => {
            (MIME, 1 << 20)
        }
        "mimeapps.list" | "defaults.list" if dir.ends_with("/share/applications") => {
            (MIME, 1 << 20)
        }
        _ if name.ends_with(".desktop")
            && (path.contains("/Desktop/") || path.contains("/share/applications/")) =>
        {
            (LAUNCHER, 1 << 18)
        }
        _ if name.ends_with(".trashinfo")
            && dir.ends_with("/info")
            && (dir.ends_with("/Trash/info")
                || dir.contains("/.Trash-")
                || dir.contains("/.Trash/")) =>
        {
            (TRASH, 1 << 18)
        }
        _ if name.ends_with(".png")
            && (path.contains("/.cache/thumbnails/") || path.contains("/.thumbnails/")) =>
        {
            (THUMB, 4 << 20)
        }
        _ => return Ok(false),
    };
    out.check_cancelled()?;
    let limit = out.config.max_input_bytes.min(limit);
    let file = File::open(&input.staged_path)?;
    let hint = file.metadata().map(|m| m.len().min(limit)).unwrap_or(0) as usize;
    let mut data = Vec::with_capacity(hint);
    file.take(limit + 1).read_to_end(&mut data)?;
    stats.bytes_read = data.len() as u64;
    if stats.bytes_read > limit {
        return Err(PluginError::InputTooLarge {
            actual: stats.bytes_read,
            limit,
        });
    }
    let mut ctx = Context {
        input,
        out,
        stats,
        kind,
    };
    let ok = if kind == THUMB {
        ctx.png(&data)?
    } else if let Ok(text) = std::str::from_utf8(&data) {
        if kind == RECENT {
            ctx.xbel(text)?
        } else {
            ctx.lines(text)?
        }
    } else {
        false
    };
    if !ok {
        ctx.out.warning(
            input,
            "INVALID_DESKTOP_METADATA",
            "Malformed or over-limit desktop metadata",
            ctx.stats,
        )?;
    }
    Ok(true)
}

// Local paths only. Discard URI authority, queries and fragments rather than collecting remote targets.
fn local(uri: &str) -> Option<String> {
    let raw = uri
        .strip_prefix("file://localhost/")
        .or_else(|| uri.strip_prefix("file:///"))?;
    let raw = raw.split(['?', '#']).next()?;
    if raw.starts_with('/') {
        return None;
    }
    decode_path(&format!("/{raw}"))
}
fn decode_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 4096 {
        return None;
    }
    let s = percent_decode_str(raw).decode_utf8().ok()?;
    if s.contains(['?', '#', '=', ':', '@', '`', '$', ';', '|'])
        || s.chars().any(char::is_control)
        || redact_command(&s).1
    {
        return None;
    }
    Some(s.into_owned())
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
        && !redact_command(s).1
}
fn mime(s: &str) -> bool {
    s.split_once('/')
        .is_some_and(|(a, b)| identifier(a) && identifier(b))
}

struct Context<'a, 'b> {
    input: &'a InputMessage,
    out: &'a mut Emitter<'b>,
    stats: &'a mut ParseStats,
    kind: &'static str,
}
impl Context<'_, '_> {
    fn record(&mut self) -> Result<(), PluginError> {
        self.out.check_cancelled()?;
        if self.stats.records_seen >= self.out.config.max_records {
            return Err(PluginError::RecordLimit(self.out.config.max_records));
        }
        self.stats.records_seen += 1;
        Ok(())
    }
    fn emit(&mut self, format: &str, locator: String, fields: Fields) -> Result<(), PluginError> {
        let mut attrs = base_attributes(self.kind, self.input);
        attrs.extend(fields);
        let timestamp = attrs
            .get("visited")
            .and_then(Value::as_str)
            .map(String::from);
        self.out.artifact(
            self.input,
            artifact_for_file(
                self.input, self.kind, format, locator, timestamp, attrs, "private",
            ),
            self.stats,
        )
    }
    fn lines(&mut self, text: &str) -> Result<bool, PluginError> {
        let mut section = "";
        let mut fields = Fields::new();
        for (i, line) in text.lines().enumerate() {
            self.out.check_cancelled()?;
            if line.len() > self.out.config.max_text_bytes {
                return Ok(false);
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            if self.kind == BOOKMARK {
                self.record()?;
                if let Some(path) = line.split_whitespace().next().and_then(local) {
                    let mut row = Fields::new();
                    row.insert("path".into(), json!(path));
                    self.emit("GTK bookmarks", format!("line:{}", i + 1), row)?;
                }
                continue;
            }
            if line.starts_with('[') {
                section = line;
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match (self.kind, section, key.trim()) {
                (TRASH, "[Trash Info]", "Path") => {
                    if let Some(path) = decode_path(value) {
                        fields.insert("original_path".into(), json!(path));
                    }
                }
                (TRASH, "[Trash Info]", "DeletionDate")
                    if value.len() == 19
                        && NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S").is_ok() =>
                {
                    fields.insert("deletion_date_local".into(), json!(value));
                }
                (LAUNCHER, "[Desktop Entry]", "Type")
                    if matches!(value, "Application" | "Link" | "Directory") =>
                {
                    fields.insert("entry_type".into(), json!(value));
                }
                (LAUNCHER, "[Desktop Entry]", "Name")
                    if value.len() <= 256
                        && value
                            .chars()
                            .all(|c| c.is_alphanumeric() || " .-_+()".contains(c))
                        && !redact_command(value).1 =>
                {
                    fields.insert("name".into(), json!(value));
                }
                (LAUNCHER, "[Desktop Entry]", k @ ("Hidden" | "Terminal" | "NoDisplay")) => {
                    if let Ok(flag) = value.parse::<bool>() {
                        fields.insert(k.to_ascii_lowercase(), json!(flag));
                    }
                }
                (LAUNCHER, "[Desktop Entry]", "MimeType") => {
                    let types: Vec<_> = value.split(';').filter(|s| mime(s)).take(64).collect();
                    fields.insert("mime_types".into(), json!(types));
                }
                (MIME, group, k) if mime(k) => {
                    let relation = match group {
                        "[Default Applications]" => "default",
                        "[Added Associations]" => "added",
                        "[Removed Associations]" => "removed",
                        _ => continue,
                    };
                    self.record()?;
                    let ids: Vec<_> = value
                        .split(';')
                        .map(str::trim)
                        .filter(|s| s.ends_with(".desktop") && identifier(s))
                        .take(64)
                        .collect();
                    if !ids.is_empty() {
                        let mut row = Fields::new();
                        row.insert("association".into(), json!(relation));
                        row.insert("mime_type".into(), json!(k));
                        row.insert("desktop_ids".into(), json!(ids));
                        self.emit("XDG MIME applications", format!("line:{}", i + 1), row)?;
                    }
                }
                _ => {}
            }
        }
        if matches!(self.kind, TRASH | LAUNCHER) {
            self.record()?;
            let (required, format, section) = if self.kind == TRASH {
                ("original_path", "XDG trashinfo", "Trash Info")
            } else {
                ("entry_type", "XDG desktop entry", "Desktop Entry")
            };
            if !fields.contains_key(required) {
                return Ok(false);
            }
            self.emit(format, format!("section:{section}"), fields)?;
        }
        Ok(true)
    }

    fn xbel(&mut self, text: &str) -> Result<bool, PluginError> {
        let mut reader = Reader::from_str(text);
        reader.config_mut().expand_empty_elements = true;
        let mut depth = 0;
        let mut root = false;
        let mut row = Fields::new();
        let mut bookmark = false;
        loop {
            self.out.check_cancelled()?;
            let start = reader.buffer_position();
            let event = reader.read_event();
            if reader.buffer_position() - start > self.out.config.max_text_bytes as u64 {
                return Ok(false);
            }
            match event {
                Ok(Event::Start(tag)) => {
                    depth += 1;
                    if depth > 32 {
                        return Ok(false);
                    }
                    if depth == 1 {
                        if root || tag.name().as_ref() != b"xbel" {
                            return Ok(false);
                        }
                        root = true;
                    }
                    if depth == 2 && tag.name().as_ref() == b"bookmark" {
                        self.record()?;
                        bookmark = true;
                        for (i, attr) in tag.attributes().enumerate() {
                            if i >= 32 {
                                return Ok(false);
                            }
                            let Ok(attr) = attr else { return Ok(false) };
                            let key = attr.key.as_ref();
                            if !matches!(key, b"href" | b"added" | b"visited" | b"modified") {
                                continue;
                            }
                            let Ok(value) = attr.unescape_value() else {
                                return Ok(false);
                            };
                            if key == b"href" {
                                if let Some(path) = local(&value) {
                                    row.insert("path".into(), json!(path));
                                }
                            } else if let Ok(ts) = DateTime::parse_from_rfc3339(&value) {
                                row.insert(
                                    String::from_utf8_lossy(key).into_owned(),
                                    json!(ts.to_utc().to_rfc3339_opts(SecondsFormat::AutoSi, true)),
                                );
                            }
                        }
                    }
                }
                Ok(Event::End(_)) => {
                    if depth == 2 && bookmark {
                        if row.contains_key("path") {
                            self.emit(
                                "GTK XBEL",
                                format!("bookmark:{}", self.stats.records_seen),
                                std::mem::take(&mut row),
                            )?;
                        }
                        row.clear();
                        bookmark = false;
                    }
                    depth -= 1;
                }
                Ok(Event::Eof) => return Ok(root && depth == 0),
                Ok(Event::DocType(_)) | Err(_) => return Ok(false),
                _ => {}
            }
        }
    }

    // Walk framed chunks only. No pixel decoding, decompression or arbitrary comments.
    fn png(&mut self, data: &[u8]) -> Result<bool, PluginError> {
        let Some(mut rest) = data.strip_prefix(b"\x89PNG\r\n\x1a\n") else {
            return Ok(false);
        };
        self.record()?;
        let mut fields = Fields::new();
        for index in 0..4096 {
            self.out.check_cancelled()?;
            if rest.len() < 12 {
                return Ok(false);
            }
            let n = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            if n > rest.len() - 12
                || crc32fast::hash(&rest[4..8 + n]).to_be_bytes() != rest[8 + n..12 + n]
            {
                return Ok(false);
            }
            let chunk = &rest[4..8];
            let body = &rest[8..8 + n];
            rest = &rest[12 + n..];
            if index == 0 && (chunk != b"IHDR" || n != 13) {
                return Ok(false);
            }
            if chunk == b"IEND" {
                if n != 0 || !rest.is_empty() {
                    return Ok(false);
                }
                if fields.contains_key("original_path") {
                    self.emit("PNG thumbnail", "chunks:tEXt".into(), fields)?;
                }
                return Ok(true);
            }
            if chunk != b"tEXt" || n > self.out.config.max_text_bytes.min(8192) {
                continue;
            }
            let Some((key, value)) = std::str::from_utf8(body)
                .ok()
                .and_then(|s| s.split_once('\0'))
            else {
                continue;
            };
            match key {
                "Thumb::URI" => {
                    if let Some(path) = local(value) {
                        fields.insert("original_path".into(), json!(path));
                    }
                }
                "Thumb::Mimetype" if mime(value) => {
                    fields.insert("mime_type".into(), json!(value));
                }
                "Thumb::MTime" | "Thumb::Size" => {
                    if let Ok(num) = value.parse::<u64>() {
                        fields.insert(
                            if key == "Thumb::Size" {
                                "original_size"
                            } else {
                                "original_mtime_epoch"
                            }
                            .into(),
                            json!(num.to_string()),
                        );
                    }
                }
                _ => {}
            }
        }
        Ok(false)
    }
}
