//! Offline Cline v3.38.3 VS Code task-history structure only. Never materialize bodies.
mod model;
mod reader;
pub mod protocol;

pub use model::{Artifact, Attributes, InputMessage, ParseConfig, ParseStats, PluginError, Provenance};
use model::{MAX_BLOCKS, MAX_BLOCKS_PER_MESSAGE, MAX_MESSAGES, MAX_PHYSICAL_BYTES, PLUGIN_ID, PLUGIN_VERSION};
use reader::{check_cancelled, read_staged};
use serde_json::Value;
use std::sync::{Arc, atomic::AtomicBool};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, code: &'static str, message: &'static str) -> Result<(), PluginError>;
}

/// Reject unproven source paths before any staged metadata or open. Parse and
/// validate *every* message before emitting the first artifact; a malformed
/// tail must not create a seemingly complete partial history.
pub fn parse_input(input: &InputMessage, config: &ParseConfig, cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    if config.max_input_bytes == 0 || config.max_input_bytes > MAX_PHYSICAL_BYTES {
        return Err(PluginError::InvalidConfig);
    }
    if !input.companions.is_empty() || input.metadata.contains_key("materialization")
        || input.staged_path.as_os_str().len() > 16 * 1024 {
        return Err(PluginError::UnsupportedInput);
    }
    let mut stats = ParseStats::default();
    let source = input.metadata.get("source_path").and_then(Value::as_str);
    if !source.is_some_and(valid_source)
        || input.metadata.get("sourcePath").is_some_and(|v| v.as_str() != source)
        || input.metadata.get("basename").is_some_and(|v| v.as_str().is_none_or(|s| !s.eq_ignore_ascii_case("api_conversation_history.json"))) {
        sink.warning("UNSUPPORTED_CLINE_SOURCE", "Not a direct per-user VS Code Cline task history; no staged file was read.")?;
        stats.warnings = 1;
        return Ok(stats);
    }
    #[cfg(windows)]
    require_local_windows_stage(&input.staged_path)?;
    // A declared source length is mandatory; staging a prefix cannot pass.
    let declared = input.metadata.get("size").and_then(Value::as_u64).ok_or(PluginError::Protocol)?;
    if declared > config.max_input_bytes { return Err(PluginError::InputLimit); }
    let staged = read_staged(&input.staged_path, config.max_input_bytes, Some(declared), &cancelled)?;
    let messages = parse_history(&staged.bytes, &cancelled)?;
    stats.bytes_read = staged.staged_size;
    for attrs in messages {
        check_cancelled(&cancelled)?;
        sink.artifact(Artifact {
            artifact_type: "chat.cline_message_structure", category: "communications", sensitivity: "private",
            provenance: Provenance {
                source: "Cline VS Code task history (path withheld)",
                record_path: format!("/messages/{}", attrs.message_ordinal - 1),
                parser: PLUGIN_ID, parser_version: PLUGIN_VERSION,
            },
            attributes: attrs,
        })?;
        stats.artifacts += 1;
    }
    Ok(stats)
}

/// Image-relative (optionally /-rooted) or DOS-drive path. A single safe task
/// ID is the *only* directory between tasks/ and the canonical filename.
fn valid_source(source: &str) -> bool {
    if source.is_empty() || source.len() > 4096 || source.chars().any(char::is_control)
        || source.starts_with("//") || source.starts_with("\\\\") { return false; }
    let b = source.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/');
    let rest = if drive { &source[3..] } else { source.strip_prefix('/').unwrap_or(source) };
    let sep = if drive && b[2] == b'\\' { '\\' } else { '/' };
    if rest.contains(':') || rest.contains(if sep == '/' { '\\' } else { '/' }) { return false; }
    let parts: Vec<_> = rest.split(sep).collect();
    if parts.len() != 11 || parts.iter().any(|p| p.is_empty() || *p == "." || *p == ".."
        || p.len() > 255 || p.ends_with([' ', '.']) || p.bytes().any(|c| b"<>:\"|?*".contains(&c))
        || windows_device_name(p)) { return false; }
    if parts[1].len() > 128 || parts[9].len() > 128 || !parts[9].bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') { return false; }
    ["Users", "AppData", "Roaming", "Code", "User", "globalStorage",
        "saoudrizwan.claude-dev", "tasks", "api_conversation_history.json"]
        .iter().zip([parts[0], parts[2], parts[3], parts[4], parts[5], parts[6], parts[7], parts[8], parts[10]])
        .all(|(expected, actual)| actual.eq_ignore_ascii_case(expected))
}
fn windows_device_name(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") { return true; }
    stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|s| matches!(s, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
}

/// v3.38.3 src/shared/messages/content.ts: roles user/assistant; content
/// string or an array of the seven known Anthropic/Cline block variants.
/// Tool-result nested content is validated but *never* surfaced or counted as
/// separate messages. Entire JSON must parse and pass this grammar.
fn parse_history(bytes: &[u8], cancelled: &AtomicBool) -> Result<Vec<Attributes>, PluginError> {
    let root: Value = serde_json::from_slice(bytes).map_err(|_| PluginError::Malformed)?;
    let entries = root.as_array().ok_or(PluginError::Malformed)?;
    if entries.len() > MAX_MESSAGES { return Err(PluginError::RecordLimit); }
    let mut result = Vec::with_capacity(entries.len());
    let mut total_blocks = 0_usize;
    for (index, message) in entries.iter().enumerate() {
        check_cancelled(cancelled)?;
        let msg = message.as_object().ok_or(PluginError::Malformed)?;
        let role = match msg.get("role").and_then(Value::as_str) {
            Some("user") => "user", Some("assistant") => "assistant", _ => return Err(PluginError::Malformed),
        };
        let content = msg.get("content").ok_or(PluginError::Malformed)?;
        let mut attrs = Attributes { message_ordinal: index + 1, role,
            text_blocks: 0, tool_use_blocks: 0, tool_result_blocks: 0, other_blocks: 0 };
        if content.is_string() {
            attrs.text_blocks = 1;
            total_blocks += 1;
        } else {
            let blocks = content.as_array().ok_or(PluginError::Malformed)?;
            if blocks.len() > MAX_BLOCKS_PER_MESSAGE { return Err(PluginError::RecordLimit); }
            total_blocks += blocks.len();
            if total_blocks > MAX_BLOCKS { return Err(PluginError::RecordLimit); }
            for block in blocks {
                check_cancelled(cancelled)?;
                let obj = block.as_object().ok_or(PluginError::Malformed)?;
                match obj.get("type").and_then(Value::as_str) {
                    Some("text") if obj.get("text").is_some_and(Value::is_string) => attrs.text_blocks += 1,
                    Some("tool_use") if role == "assistant" && obj.get("id").is_some_and(Value::is_string)
                        && obj.get("name").is_some_and(Value::is_string) && obj.get("input").is_some_and(Value::is_object) => attrs.tool_use_blocks += 1,
                    Some("tool_result") if role == "user" && obj.get("tool_use_id").is_some_and(Value::is_string)
                        && obj.get("content").is_none_or(valid_tool_result_content) => attrs.tool_result_blocks += 1,
                    Some("image") if obj.get("source").is_some_and(valid_image_source) => attrs.other_blocks += 1,
                    Some("document") if obj.get("source").is_some_and(valid_document_source) => attrs.other_blocks += 1,
                    Some("thinking") if role == "assistant" && obj.get("thinking").is_some_and(Value::is_string)
                        && obj.get("signature").is_some_and(Value::is_string) => attrs.other_blocks += 1,
                    Some("redacted_thinking") if role == "assistant" && obj.get("data").is_some_and(Value::is_string) => attrs.other_blocks += 1,
                    _ => return Err(PluginError::Malformed),
                }
            }
        }
        if total_blocks > MAX_BLOCKS { return Err(PluginError::RecordLimit); }
        result.push(attrs);
    }
    Ok(result)
}
fn valid_image_source(value: &Value) -> bool {
    let Some(source) = value.as_object() else { return false; };
    match source.get("type").and_then(Value::as_str) {
        Some("base64") => matches!(source.get("media_type").and_then(Value::as_str),
            Some("image/jpeg" | "image/png" | "image/gif" | "image/webp"))
            && source.get("data").is_some_and(Value::is_string),
        Some("url") => source.get("url").is_some_and(Value::is_string),
        _ => false,
    }
}
fn valid_document_source(value: &Value) -> bool {
    let Some(source) = value.as_object() else { return false; };
    match source.get("type").and_then(Value::as_str) {
        Some("base64") => source.get("media_type").and_then(Value::as_str) == Some("application/pdf")
            && source.get("data").is_some_and(Value::is_string),
        Some("text") => source.get("data").is_some_and(Value::is_string),
        Some("content") => source.get("content").is_some_and(|v| v.is_array() && valid_tool_result_content(v)),
        Some("url") => source.get("url").is_some_and(Value::is_string),
        _ => false,
    }
}
fn valid_tool_result_content(value: &Value) -> bool {
    if value.is_string() { return true; }
    value.as_array().is_some_and(|items| items.len() <= MAX_BLOCKS_PER_MESSAGE && items.iter().all(|item| {
        let Some(obj) = item.as_object() else { return false; };
        match obj.get("type").and_then(Value::as_str) {
            Some("text") => obj.get("text").is_some_and(Value::is_string),
            Some("image") => obj.get("source").is_some_and(valid_image_source),
            _ => false,
        }
    }))
}

#[cfg(windows)]
fn require_local_windows_stage(path: &std::path::Path) -> Result<(), PluginError> {
    // reader::read_staged repeats this gate before any filesystem metadata.
    // The gate and all related Windows lexical/volume/reparse checks live there.
    reader::check_windows_local_staged_path(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_only_exact_direct_per_user_task() {
        for s in ["Users/u/AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/12345/api_conversation_history.json",
            "/Users/u/AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/01ARZ3NDEKTSV4RRFFQ69G5FAV/api_conversation_history.json",
            r"C:\Users\u\AppData\Roaming\Code\User\globalStorage\saoudrizwan.claude-dev\tasks\task-1\api_conversation_history.json",
            "D:/Users/u/AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/12345/api_conversation_history.json"] {
            assert!(valid_source(s), "{s}");
        }
        let base = "Users/u/AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/12345/api_conversation_history.json";
        for s in [base.replace("/tasks/12345/", "/tasks/12345/nested/"), base.replace("Users/u/", "tmp/Users/u/"),
            base.replace("/tasks/12345/", "/tasks/../"), base.replace("/12345/", "/CON/"),
            base.replace("/12345/", "/a.b/"), base.replace("/Code/", "/Code - Insiders/"),
            base.replace(".json", ".json-wal"), format!("{base}:ads"), format!("//server/{base}"),
            base.replace("/tasks/12345/", "/tasks/12345\\"), base.replace("Users/u/", "Users/u./")] {
            assert!(!valid_source(&s), "{s}");
        }
    }
}
