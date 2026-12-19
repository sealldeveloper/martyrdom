//! Claude Desktop MCP and main log forensic parser (`logs/mcp*.log`, `logs/main.log`).
//!
//! Parses ISO-8601 and electron-log timestamped lines, extracting server lifecycle
//! events, MCP JSON-RPC tool invocations, errors, and normalized timestamps into
//! `ai.mcp_event` artifacts.

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseStats, ParserConfig, PluginError, base_provenance,
    basename_lower, check_cancelled, source_path_string, timestamp::normalize_iso_timestamp,
    truncate_utf8,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read},
    sync::atomic::AtomicBool,
};

const MAX_LINE_BYTES: usize = 256 * 1024;
const MAX_SUMMARY_BYTES: usize = 4_096;

pub fn parse_claude_log(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    sink.progress(0, None, "Reading Claude Desktop MCP log")?;

    let meta = fs::symlink_metadata(&input.staged_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            PluginError::UnsupportedInput
        } else {
            PluginError::Io(err)
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() > config.max_log_bytes {
        return Err(PluginError::InputLimit);
    }

    let source = source_path_string(input);
    let log_file = basename_lower(&source);
    let is_main_log = log_file == "main.log";
    let filename_server = infer_server_from_filename(&log_file);

    // Compute exact SHA-256 and enforce bounded byte count while streaming into memory or two-pass.
    // Two-pass streaming avoids holding 64 MiB logs in RAM at once.
    let (total_bytes, sha256) = hash_bounded_file(&input.staged_path, config.max_log_bytes, cancelled)?;

    let mut stats = ParseStats {
        bytes_read: total_bytes,
        ..Default::default()
    };

    let file = File::open(&input.staged_path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut raw_buf = Vec::with_capacity(1024);
    let mut line_number: u64 = 0;

    loop {
        check_cancelled(cancelled)?;
        raw_buf.clear();
        let n = read_bounded_log_line(&mut reader, &mut raw_buf, MAX_LINE_BYTES)?;
        if n == 0 {
            break;
        }
        line_number += 1;
        stats.rows_scanned += 1;

        let line = String::from_utf8_lossy(&raw_buf);
        let trimmed = line.trim_end_matches(['\r', '\n']).trim();
        if trimmed.is_empty() {
            continue;
        }

        let Some(parsed) = parse_log_line(trimmed, filename_server.as_deref()) else {
            continue;
        };

        // For `main.log`, keep MCP-relevant lines so generic Electron UI logs don't drown forensic signals.
        if is_main_log && !is_mcp_relevant_main_line(&parsed) {
            continue;
        }

        if stats.artifacts as usize >= config.max_events {
            stats.warnings += 1;
            break;
        }

        let (summary, truncated) = truncate_utf8(&parsed.summary, MAX_SUMMARY_BYTES);
        if truncated {
            stats.truncated += 1;
        }

        let mut attrs = Map::new();
        attrs.insert("app".into(), json!("Claude Desktop"));
        attrs.insert("log_file".into(), json!(log_file));
        if let Some(server) = parsed.server_name {
            attrs.insert("server_name".into(), json!(server));
        }
        attrs.insert("level".into(), json!(parsed.level));
        attrs.insert("event_type".into(), json!(parsed.event_type));
        if let Some(tool) = parsed.tool_name {
            attrs.insert("tool_name".into(), json!(tool));
        }
        if let Some(method) = parsed.rpc_method {
            attrs.insert("rpc_method".into(), json!(method));
        }
        if let Some(rpc_id) = parsed.rpc_id {
            attrs.insert("rpc_id".into(), rpc_id);
        }
        if let Some(dir) = parsed.direction {
            attrs.insert("direction".into(), json!(dir));
        }
        attrs.insert("summary".into(), json!(summary));
        attrs.insert("truncated".into(), json!(truncated));
        attrs.insert("raw_timestamp".into(), json!(parsed.raw_timestamp));
        attrs.insert("line_number".into(), json!(line_number));

        let mut prov = base_provenance(
            input,
            "offline Claude Desktop MCP log parsing",
            &sha256,
        );
        prov.line_number = Some(line_number);

        sink.artifact(Artifact {
            artifact_type: "ai.mcp_event".into(),
            category: "ai".into(),
            timestamp: parsed.timestamp,
            attributes: attrs,
            provenance: prov,
            sensitivity: "private".into(),
        })?;
        stats.artifacts += 1;

        if stats.artifacts > 0 && stats.artifacts % 500 == 0 {
            sink.progress(stats.artifacts, None, "Parsing Claude Desktop MCP log")?;
        }
    }

    sink.progress(
        stats.artifacts,
        Some(stats.artifacts),
        "Claude Desktop MCP log parsing complete",
    )?;
    Ok(stats)
}

#[derive(Debug)]
struct ParsedLogEvent {
    timestamp: Option<String>,
    raw_timestamp: String,
    server_name: Option<String>,
    level: String,
    event_type: &'static str,
    tool_name: Option<String>,
    rpc_method: Option<String>,
    rpc_id: Option<Value>,
    direction: Option<&'static str>,
    summary: String,
}

fn parse_log_line(line: &str, filename_server: Option<&str>) -> Option<ParsedLogEvent> {
    let (raw_ts, rest) = extract_leading_timestamp(line)?;
    let timestamp = normalize_iso_timestamp(raw_ts);

    let mut server_name: Option<String> = filename_server.map(str::to_owned);
    let mut level: Option<String> = None;
    let mut remainder = rest.trim_start();

    // Parse up to 3 leading bracketed tags such as `[git] [info]` or `[info] [mcp]`.
    for _ in 0..3 {
        let Some(after_open) = remainder.strip_prefix('[') else {
            break;
        };
        let Some(close_idx) = after_open.find(']') else {
            break;
        };
        let tag = after_open[..close_idx].trim();
        let next = after_open[close_idx + 1..].trim_start();

        if let Some(norm_level) = normalize_level(tag)
            && level.is_none()
        {
            level = Some(norm_level.to_owned());
        } else if !tag.is_empty() && !tag.eq_ignore_ascii_case("mcp") && server_name.is_none() {
            server_name = Some(tag.to_owned());
        } else if !tag.is_empty()
            && !tag.eq_ignore_ascii_case("mcp")
            && filename_server.is_some()
            && level.is_none()
        {
            // Tag explicitly names the server (matches or overrides filename server).
            server_name = Some(tag.to_owned());
        }

        remainder = next;
    }

    let level = level.unwrap_or_else(|| "info".into());

    // Detect direction and extract embedded JSON-RPC payload if present.
    let direction = if remainder.starts_with("Message from client:") {
        Some("client_to_server")
    } else if remainder.starts_with("Message from server:") {
        Some("server_to_client")
    } else {
        None
    };

    let json_payload = extract_embedded_json(remainder);
    let mut rpc_method: Option<String> = None;
    let mut rpc_id: Option<Value> = None;
    let mut tool_name: Option<String> = None;
    let mut rpc_has_error = false;
    let mut rpc_error_msg: Option<String> = None;

    if let Some(ref v) = json_payload {
        rpc_method = v.get("method").and_then(Value::as_str).map(str::to_owned);
        rpc_id = v.get("id").cloned();

        if rpc_method.as_deref() == Some("tools/call") {
            tool_name = v
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .map(str::to_owned);
        }

        if let Some(err) = v.get("error") {
            rpc_has_error = true;
            rpc_error_msg = err
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
    }

    if tool_name.is_none() {
        tool_name = extract_tool_name_from_text(remainder);
    }

    if server_name.is_none() {
        server_name = extract_server_name_from_text(remainder);
    }

    let event_type = classify_event(
        &level,
        remainder,
        rpc_method.as_deref(),
        tool_name.as_deref(),
        rpc_has_error,
    );

    let summary = build_summary(
        remainder,
        rpc_method.as_deref(),
        tool_name.as_deref(),
        rpc_error_msg.as_deref(),
    );

    Some(ParsedLogEvent {
        timestamp,
        raw_timestamp: raw_ts.to_owned(),
        server_name,
        level,
        event_type,
        tool_name,
        rpc_method,
        rpc_id,
        direction,
        summary,
    })
}

fn extract_leading_timestamp(line: &str) -> Option<(&str, &str)> {
    // Format 1: `[2026-01-15 10:15:30.123] ...` or `[2026-01-15T10:15:30.123Z] ...`
    if let Some(after_open) = line.strip_prefix('[')
        && let Some(close) = after_open.find(']')
    {
        let candidate = after_open[..close].trim();
        if looks_like_timestamp(candidate) {
            return Some((candidate, &after_open[close + 1..]));
        }
    }

    // Format 2: `2026-01-15T10:15:30.123Z ...`
    if line.len() >= 19 && looks_like_timestamp(&line[..19]) {
        if line.as_bytes()[10] == b'T' || line.as_bytes()[10] == b't' {
            let end = line
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(line.len());
            let candidate = &line[..end];
            if looks_like_timestamp(candidate) {
                return Some((candidate, &line[end..]));
            }
        } else if line.as_bytes()[10] == b' ' {
            // `YYYY-MM-DD HH:MM:SS(.fff)` followed by whitespace
            let mut end = 19;
            if line[19..].starts_with('.') {
                let frac_len = line[20..]
                    .bytes()
                    .take_while(|b| b.is_ascii_digit())
                    .count();
                if frac_len > 0 {
                    end = 20 + frac_len;
                }
            }
            if line[end..].starts_with('Z') || line[end..].starts_with('z') {
                end += 1;
            }
            let candidate = &line[..end];
            if looks_like_timestamp(candidate) {
                return Some((candidate, &line[end..]));
            }
        }
    }

    None
}

fn looks_like_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 19
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
        && (b[10] == b'T' || b[10] == b't' || b[10] == b' ')
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[13] == b':'
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[16] == b':'
        && b[17..19].iter().all(u8::is_ascii_digit)
}

fn normalize_level(tag: &str) -> Option<&'static str> {
    match tag.to_ascii_lowercase().as_str() {
        "info" | "information" => Some("info"),
        "warn" | "warning" => Some("warn"),
        "error" | "err" => Some("error"),
        "fatal" | "critical" => Some("fatal"),
        "debug" => Some("debug"),
        "trace" | "verbose" => Some("trace"),
        _ => None,
    }
}

fn extract_embedded_json(text: &str) -> Option<Value> {
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    if end <= start {
        return None;
    }
    serde_json::from_str::<Value>(&text[start..=end]).ok()
}

fn extract_tool_name_from_text(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    for marker in ["calling tool ", "tool call: ", "invoking tool "] {
        if let Some(idx) = lower.find(marker) {
            let after = text[idx + marker.len()..].trim_start();
            let token = after
                .trim_start_matches(['"', '\''])
                .split(['"', '\'', ' ', ',', ';', ')', '}'])
                .next()
                .unwrap_or("")
                .trim();
            if !token.is_empty() && token.len() <= 128 {
                return Some(token.to_owned());
            }
        }
    }
    None
}

fn extract_server_name_from_text(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    for marker in [
        "mcp server \"",
        "mcp server '",
        "starting mcp server ",
        "connected to server ",
        "server \"",
    ] {
        if let Some(idx) = lower.find(marker) {
            let after = text[idx + marker.len()..].trim_start();
            let token = after
                .split(['"', '\'', ' ', ':', ',', ';'])
                .next()
                .unwrap_or("")
                .trim();
            if !token.is_empty()
                && token.len() <= 128
                && !matches!(
                    token.to_ascii_lowercase().as_str(),
                    "started" | "disconnected" | "transport" | "from" | "to"
                )
            {
                return Some(token.to_owned());
            }
        }
    }
    None
}

fn classify_event(
    level: &str,
    text: &str,
    rpc_method: Option<&str>,
    tool_name: Option<&str>,
    rpc_has_error: bool,
) -> &'static str {
    if tool_name.is_some() || rpc_method == Some("tools/call") {
        return "tool_call";
    }
    if level == "error" || level == "fatal" || rpc_has_error {
        return "error";
    }

    let lower = text.to_ascii_lowercase();
    if lower.contains("disconnected")
        || lower.contains("failed to start")
        || lower.contains("transport closed unexpectedly")
        || lower.contains("unexpected error")
        || lower.contains("enoent")
        || lower.contains("econnrefused")
        || lower.contains("crash")
    {
        return "error";
    }

    if rpc_method == Some("initialize")
        || rpc_method == Some("notifications/initialized")
        || lower.contains("initializing server")
        || lower.contains("server started")
        || lower.contains("connected successfully")
        || lower.contains("starting mcp server")
        || lower.contains("using mcp server command")
    {
        return "server_start";
    }

    "message"
}

fn build_summary(
    remainder: &str,
    rpc_method: Option<&str>,
    tool_name: Option<&str>,
    rpc_error_msg: Option<&str>,
) -> String {
    if let Some(tool) = tool_name {
        return format!("MCP tool call: {tool}");
    }
    if let Some(err) = rpc_error_msg {
        return format!("MCP JSON-RPC error: {err}");
    }
    if let Some(method) = rpc_method {
        if let Some(prefix_end) = remainder.find('{') {
            let prefix = remainder[..prefix_end].trim();
            if !prefix.is_empty() {
                return format!("{prefix} {method}");
            }
        }
        return format!("MCP JSON-RPC {method}");
    }
    remainder.to_owned()
}

fn is_mcp_relevant_main_line(ev: &ParsedLogEvent) -> bool {
    if ev.tool_name.is_some() || ev.rpc_method.is_some() {
        return true;
    }
    let lower = ev.summary.to_ascii_lowercase();
    lower.contains("mcp")
        || lower.contains("model context")
        || lower.contains("server started")
        || lower.contains("server disconnected")
        || lower.contains("tools/call")
        || ev.server_name.is_some()
}

fn infer_server_from_filename(basename_lower: &str) -> Option<String> {
    let stem = basename_lower.strip_suffix(".log")?;
    let name = stem.strip_prefix("mcp-server-")?;
    if name.is_empty() {
        None
    } else {
        Some(name.to_owned())
    }
}

fn hash_bounded_file(
    path: &std::path::Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<(u64, String), PluginError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;

    loop {
        check_cancelled(cancelled)?;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if total > limit {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Read one line from `reader` into `out`, truncating stored bytes at `max_bytes`
/// while draining any excess tail of that line up to `\n` so memory stays bounded.
fn read_bounded_log_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, PluginError> {
    let mut total_consumed = 0usize;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(total_consumed);
        }
        let (take, done) = match buf.iter().position(|b| *b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (buf.len(), false),
        };
        let remaining_cap = max_bytes.saturating_sub(out.len());
        if remaining_cap > 0 {
            let copy_len = take.min(remaining_cap);
            out.extend_from_slice(&buf[..copy_len]);
        }
        reader.consume(take);
        total_consumed += take;
        if done {
            return Ok(total_consumed);
        }
    }
}
