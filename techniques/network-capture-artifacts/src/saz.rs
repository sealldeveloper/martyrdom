//! Bounded Fiddler Session Archive (`.saz` ZIP) parser with zip-bomb and path-traversal protection.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek},
};

use zip::ZipArchive;

use crate::{
    ArtifactSink, ParseContext, ParseStats, PluginError, emit_artifact,
    protocols::{
        HttpSessionData, build_http_session_artifact, parse_http_request_head,
        parse_http_response_head,
    },
    redact::sanitize_text,
    time::sanitize_iso_timestamp,
};

const MAX_ZIP_ENTRIES: usize = 250_000;
const MIN_TOTAL_DECOMPRESSED_CAP: u64 = 64 * 1024 * 1024;
const HARD_TOTAL_DECOMPRESSED_CAP: u64 = 512 * 1024 * 1024;

#[derive(Default)]
struct SazSessionIndices {
    client_idx: Option<usize>,
    server_idx: Option<usize>,
    meta_idx: Option<usize>,
}

#[derive(Default)]
struct FiddlerMeta {
    timestamp: Option<String>,
    client_process: Option<String>,
    src_ip: Option<String>,
    dst_ip: Option<String>,
}

/// Parse a Fiddler `.saz` ZIP archive and emit `network.http_session` artifacts.
pub(crate) fn parse_saz(
    file: &mut File,
    ctx: &ParseContext<'_>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    ctx.check_cancelled()?;
    let mut archive = ZipArchive::new(file)
        .map_err(|_| PluginError::MalformedInput("invalid ZIP/SAZ archive"))?;

    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(PluginError::MalformedInput("SAZ archive exceeds entry limit"));
    }

    let mut sessions: BTreeMap<(u64, String), SazSessionIndices> = BTreeMap::new();

    for idx in 0..archive.len() {
        ctx.check_cancelled()?;
        let name = {
            let entry = archive
                .by_index_raw(idx)
                .map_err(|_| PluginError::MalformedInput("unreadable SAZ ZIP entry"))?;
            match entry.name() {
                Ok(n) => n.into_owned(),
                Err(_) => {
                    stats.warnings = stats.warnings.saturating_add(1);
                    continue;
                }
            }
        };

        if !is_safe_zip_path(&name) {
            stats.warnings = stats.warnings.saturating_add(1);
            continue;
        }

        if let Some((session_id, kind)) = classify_saz_member(&name) {
            let sort_num = session_id.parse::<u64>().unwrap_or(u64::MAX);
            let key = (sort_num, session_id);
            if !sessions.contains_key(&key) && sessions.len() >= ctx.config.max_records {
                return Err(PluginError::RecordLimit(ctx.config.max_records));
            }
            let slot = sessions.entry(key).or_default();
            match kind {
                SazMemberKind::Client => slot.client_idx = Some(idx),
                SazMemberKind::Server => slot.server_idx = Some(idx),
                SazMemberKind::Meta => slot.meta_idx = Some(idx),
            }
        }
    }

    let total_cap = ctx
        .config
        .max_input_bytes
        .clamp(MIN_TOTAL_DECOMPRESSED_CAP, HARD_TOTAL_DECOMPRESSED_CAP);
    let mut total_decompressed: u64 = 0;

    for ((_, session_id), indices) in sessions {
        ctx.check_cancelled()?;

        let req = match indices.client_idx {
            Some(idx) => {
                let bytes = read_bounded_zip_entry(
                    &mut archive,
                    idx,
                    ctx.config.max_zip_entry_bytes,
                    total_cap,
                    &mut total_decompressed,
                )?;
                parse_http_request_head(&bytes)
            }
            None => None,
        };

        let resp = match indices.server_idx {
            Some(idx) => {
                let bytes = read_bounded_zip_entry(
                    &mut archive,
                    idx,
                    ctx.config.max_zip_entry_bytes,
                    total_cap,
                    &mut total_decompressed,
                )?;
                parse_http_response_head(&bytes)
            }
            None => None,
        };

        let meta = match indices.meta_idx {
            Some(idx) => {
                let bytes = read_bounded_zip_entry(
                    &mut archive,
                    idx,
                    ctx.config.max_zip_entry_bytes,
                    total_cap,
                    &mut total_decompressed,
                )?;
                parse_fiddler_meta_xml(&bytes)
            }
            None => FiddlerMeta::default(),
        };

        if req.is_none() && resp.is_none() {
            stats.warnings = stats.warnings.saturating_add(1);
            continue;
        }

        let has_auth_header = req.as_ref().is_some_and(|r| r.has_auth_header)
            || resp.as_ref().is_some_and(|r| r.has_auth_header);
        let mut auth_headers = req
            .as_ref()
            .map(|r| r.auth_headers.clone())
            .unwrap_or_default();
        if let Some(r) = resp.as_ref() {
            for (k, v) in &r.auth_headers {
                auth_headers.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }

        let artifact = build_http_session_artifact(
            HttpSessionData {
                source_format: "saz",
                timestamp: meta.timestamp,
                src_ip: meta.src_ip,
                dst_ip: meta.dst_ip,
                host: req.as_ref().and_then(|r| r.host.clone()),
                method: req.as_ref().map(|r| r.method.clone()),
                url: req.as_ref().map(|r| r.url.clone()),
                status_code: resp.as_ref().map(|r| r.status_code),
                content_type: resp.as_ref().and_then(|r| r.content_type.clone()),
                response_bytes: resp.as_ref().and_then(|r| r.response_bytes),
                user_agent: req.as_ref().and_then(|r| r.user_agent.clone()),
                referer: req.as_ref().and_then(|r| r.referer.clone()),
                authorization: req.as_ref().and_then(|r| r.authorization.clone()),
                proxy_authorization: req.as_ref().and_then(|r| r.proxy_authorization.clone()),
                cookie: req.as_ref().and_then(|r| r.cookie.clone()),
                set_cookie: resp
                    .as_ref()
                    .map(|r| r.set_cookie.clone())
                    .unwrap_or_default(),
                auth_headers,
                client_process: meta.client_process,
                has_auth_header,
                location: Some(format!("saz:session:{session_id}")),
            },
            ctx,
        );

        emit_artifact(
            artifact,
            ctx.config.max_records,
            stats,
            sink,
            "parsing Fiddler SAZ sessions",
        )?;
    }

    Ok(())
}

#[derive(Clone, Copy)]
enum SazMemberKind {
    Client,
    Server,
    Meta,
}

/// Rejects path traversal (`..`), absolute paths, drive-letter prefixes, null bytes, and control chars.
pub(crate) fn is_safe_zip_path(name: &str) -> bool {
    if name.is_empty() || name.len() > 1024 {
        return false;
    }
    if name.chars().any(|c| c == '\0' || c.is_control()) {
        return false;
    }
    let normalized = name.replace('\\', "/");
    if normalized.starts_with('/') {
        return false;
    }
    // Reject Windows drive prefix like `C:/...`
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    for segment in normalized.split('/') {
        if segment == ".." {
            return false;
        }
    }
    true
}

fn classify_saz_member(name: &str) -> Option<(String, SazMemberKind)> {
    let normalized = name.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let rest = lower.strip_prefix("raw/")?;
    if rest.contains('/') {
        return None;
    }
    let (id, kind) = if let Some(id) = rest.strip_suffix("_c.txt") {
        (id, SazMemberKind::Client)
    } else if let Some(id) = rest.strip_suffix("_s.txt") {
        (id, SazMemberKind::Server)
    } else if let Some(id) = rest.strip_suffix("_m.xml") {
        (id, SazMemberKind::Meta)
    } else {
        return None;
    };

    if id.is_empty() || id.len() > 16 || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((id.to_owned(), kind))
}

fn read_bounded_zip_entry<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    index: usize,
    max_entry_bytes: u64,
    total_cap: u64,
    total_decompressed: &mut u64,
) -> Result<Vec<u8>, PluginError> {
    let entry = archive
        .by_index(index)
        .map_err(|_| PluginError::MalformedInput("failed to open SAZ ZIP entry"))?;

    if entry.size() > max_entry_bytes {
        return Err(PluginError::ZipLimit(max_entry_bytes));
    }

    let remaining_total = total_cap.saturating_sub(*total_decompressed);
    let read_cap = max_entry_bytes.min(remaining_total);

    let mut out = Vec::with_capacity((entry.size().min(read_cap) as usize).min(64 * 1024));
    let mut limited = entry.take(read_cap.saturating_add(1));
    limited.read_to_end(&mut out)?;

    if out.len() as u64 > max_entry_bytes {
        return Err(PluginError::ZipLimit(max_entry_bytes));
    }
    if out.len() as u64 > remaining_total {
        return Err(PluginError::ZipLimit(total_cap));
    }

    *total_decompressed = total_decompressed.saturating_add(out.len() as u64);
    Ok(out)
}

/// Extract `SessionTimers` and `SessionFlags` attributes from Fiddler `raw/<id>_m.xml`.
fn parse_fiddler_meta_xml(bytes: &[u8]) -> FiddlerMeta {
    let text = String::from_utf8_lossy(bytes);
    let mut meta = FiddlerMeta::default();

    // Parse <SessionTimers ... />
    if let Some(tag_body) = find_xml_tag_body(&text, "SessionTimers") {
        for attr_name in ["ClientBeginRequest", "ClientConnected", "ServerGotRequest"] {
            if let Some(raw_ts) = extract_xml_attr(tag_body, attr_name) {
                if let Some(ts) = sanitize_iso_timestamp(&unescape_xml(&raw_ts)) {
                    meta.timestamp = Some(ts);
                    break;
                }
            }
        }
    }

    // Parse all <SessionFlag N="..." V="..." /> entries
    let mut cursor = text.as_ref();
    for _ in 0..256 {
        let Some(pos) = cursor.find("<SessionFlag") else {
            break;
        };
        let after = &cursor[pos + "<SessionFlag".len()..];
        let Some(end) = after.find('>') else {
            break;
        };
        let body = &after[..end];
        cursor = &after[end + 1..];

        let Some(n) = extract_xml_attr(body, "N") else {
            continue;
        };
        let Some(v) = extract_xml_attr(body, "V") else {
            continue;
        };
        let key = n.to_ascii_lowercase();
        let val = sanitize_text(&unescape_xml(&v), 256);
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "x-processinfo" | "x-clientprocess" if meta.client_process.is_none() => {
                meta.client_process = Some(val);
            }
            "x-hostip" | "x-egressip" if meta.dst_ip.is_none() => {
                meta.dst_ip = Some(normalize_fiddler_ip(&val));
            }
            "x-clientip" if meta.src_ip.is_none() => {
                meta.src_ip = Some(normalize_fiddler_ip(&val));
            }
            _ => {}
        }
    }

    meta
}

fn normalize_fiddler_ip(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches(['[', ']']);
    trimmed
        .strip_prefix("::ffff:")
        .or_else(|| trimmed.strip_prefix("::FFFF:"))
        .unwrap_or(trimmed)
        .to_owned()
}

fn find_xml_tag_body<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let needle = format!("<{tag}");
    let start = xml.find(&needle)?;
    let after = &xml[start + needle.len()..];
    let end = after.find('>')?;
    Some(&after[..end])
}

fn extract_xml_attr(tag_body: &str, name: &str) -> Option<String> {
    let bytes = tag_body.as_bytes();
    let name_bytes = name.as_bytes();
    let mut i = 0usize;

    while i + name_bytes.len() + 2 <= bytes.len() {
        let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
        if prev_ok
            && bytes[i..i + name_bytes.len()].eq_ignore_ascii_case(name_bytes)
            && bytes[i + name_bytes.len()] == b'='
        {
            let quote_pos = i + name_bytes.len() + 1;
            let quote = *bytes.get(quote_pos)?;
            if quote == b'"' || quote == b'\'' {
                let val_start = quote_pos + 1;
                let rest = &tag_body[val_start..];
                let val_end = rest.find(quote as char)?;
                return Some(rest[..val_end].to_owned());
            }
        }
        i += 1;
    }
    None
}

fn unescape_xml(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zip_path_traversal_entries() {
        assert!(!is_safe_zip_path("../evil.txt"));
        assert!(!is_safe_zip_path("raw/../../etc/passwd"));
        assert!(!is_safe_zip_path("/etc/passwd"));
        assert!(!is_safe_zip_path("C:\\Windows\\system32"));
        assert!(!is_safe_zip_path("raw/01_c.txt\0.jpg"));
        assert!(is_safe_zip_path("raw/01_c.txt"));
        assert!(is_safe_zip_path("raw/0001_m.xml"));
    }

    #[test]
    fn parses_fiddler_session_metadata_xml() {
        let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<Session SID="1" BitFlags="0">
  <SessionTimers ClientConnected="0001-01-01T00:00:00" ClientBeginRequest="2024-06-10T14:22:31.500Z" />
  <SessionFlags>
    <SessionFlag N="x-processinfo" V="firefox:8821" />
    <SessionFlag N="x-hostip" V="93.184.216.34" />
    <SessionFlag N="x-clientip" V="::ffff:127.0.0.1" />
  </SessionFlags>
</Session>"#;
        let meta = parse_fiddler_meta_xml(xml);
        assert_eq!(meta.timestamp.as_deref(), Some("2024-06-10T14:22:31.500Z"));
        assert_eq!(meta.client_process.as_deref(), Some("firefox:8821"));
        assert_eq!(meta.dst_ip.as_deref(), Some("93.184.216.34"));
        assert_eq!(meta.src_ip.as_deref(), Some("127.0.0.1"));
    }
}
