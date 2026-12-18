//! Narrow, noncredential reader of Slack's native desktop workspace index.
//! This is not a Slack export, session reader, or evidence of complete workspace activity.
use crate::{Artifact, Config, Error, Guard, Input, Service, Sink, Stats, VERSION};
use serde_json::{Map, Value, json};
use std::{fs, io::Read};

const MAX_PROFILE_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_WORKSPACES: usize = 128;
const INVALID: Error = Error::Malformed("Slack workspace profile metadata");

/// A source path must be supplied by the coordinator; staging names aren't evidence.
/// Recognise exact profile suffixes rather than any nearby 'Slack' directory name.
fn source_platform(input: &Input) -> Result<(&str, &'static str), Error> {
    let source = input.metadata.get("source_path").and_then(Value::as_str)
        .ok_or(Error::Unsafe("native profile requires coordinator source_path"))?;
    if source.is_empty() || source.len() > 4096 || source.chars().any(char::is_control) {
        return Err(Error::Unsafe("invalid native profile source path"));
    }
    let normalized = source.replace('\\', "/");
    if normalized.contains("//") { return Err(Error::Unsafe("ambiguous native profile source path")); }
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    if parts.iter().any(|p| *p == "." || *p == "..") {
        return Err(Error::Unsafe("unsafe native profile source path"));
    }
    let has = |suffix: &[&str], case_sensitive: bool| {
        parts.len() >= suffix.len() && parts[parts.len()-suffix.len()..].iter().zip(suffix)
            .all(|(actual, expected)| if case_sensitive { actual == expected } else { actual.eq_ignore_ascii_case(expected) })
    };
    let users_home = |suffix_len: usize, windows: bool| {
        let start = parts.len().checked_sub(suffix_len + 2);
        match start {
            Some(0) => if windows { parts[0].eq_ignore_ascii_case("Users") } else { parts[0] == "Users" },
            Some(1) if windows => parts[1].eq_ignore_ascii_case("Users") && parts[0].len() == 2
                && parts[0].as_bytes()[0].is_ascii_alphabetic() && parts[0].ends_with(':'),
            _ => false,
        }
    };
    if users_home(5, true) && has(&["AppData", "Roaming", "Slack", "storage", "root-state.json"], false)
        || users_home(9, true) && has(&["AppData", "Local", "Packages", "com.tinyspeck.slackdesktop_8yrtsj140pw4g", "LocalCache", "Roaming", "Slack", "storage", "root-state.json"], false)
        || users_home(9, true) && has(&["AppData", "Local", "Packages", "91750D7E.Slack_8she8kybcnzg4", "LocalCache", "Roaming", "Slack", "storage", "root-state.json"], false) {
        return Ok((source, "windows"));
    }
    if users_home(5, false) && has(&["Library", "Application Support", "Slack", "storage", "root-state.json"], true)
        || users_home(9, false) && has(&["Library", "Containers", "com.tinyspeck.slackmacgap", "Data", "Library", "Application Support", "Slack", "storage", "root-state.json"], true) {
        return Ok((source, "macos"));
    }
    if (parts.len() == 6 && parts.first() == Some(&"home")
        || parts.len() == 5 && parts.first() == Some(&"root"))
        && has(&[".config", "Slack", "storage", "root-state.json"], true) {
        return Ok((source, "linux"));
    }
    Err(Error::Unsafe("unrecognised Slack native profile source path"))
}

fn team_id(value: &str) -> bool {
    (3..=32).contains(&value.len()) && value.starts_with('T')
        && value.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}
fn domain(value: &str) -> bool {
    (1..=128).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.as_bytes()[value.len()-1].is_ascii_alphanumeric()
}
fn name(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}
fn canonical_url(value: &str, slug: &str) -> bool {
    let Some(tail) = value.strip_prefix("https://") else { return false; };
    let host = tail.split(['/', '?', '#']).next().unwrap_or("");
    host == format!("{slug}.slack.com") && (tail.len() == host.len() || tail[host.len()..].starts_with('/'))
        && !value.chars().any(char::is_control)
}

struct Workspace { name: String, domain: String, id: String }

/// No output for absent/partial/unknown formats. Do not mistake map keys for
/// corroborated team identities. Known structurally invalid entries fail closed.
fn parse(bytes: &[u8], guard: &Guard, max_records: u64) -> Result<Option<Vec<Workspace>>, Error> {
    guard.check()?;
    let document: Value = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    let root = document.as_object().ok_or(INVALID)?;
    let Some(entries) = root.get("workspaces").and_then(Value::as_object) else { return Ok(None); };
    if entries.is_empty() { return Ok(None); }
    if entries.len() > MAX_WORKSPACES || entries.len() as u64 > max_records {
        return Err(Error::Limit("Slack workspace records"));
    }
    let mut output = Vec::with_capacity(entries.len());
    for (key, entry) in entries {
        guard.check()?;
        let Some(entry) = entry.as_object() else { return Ok(None); };
        // Other clients store empty or partial maps; do not infer identity from a key.
        let (Some(id), Some(slug), Some(label)) = (
            entry.get("id").and_then(Value::as_str), entry.get("domain").and_then(Value::as_str), entry.get("name").and_then(Value::as_str)
        ) else { return Ok(None); };
        if !team_id(key) || !team_id(id) || id != key || !domain(slug) || !name(label) {
            return Err(INVALID);
        }
        if let Some(url) = entry.get("url") {
            let Some(url) = url.as_str() else { return Err(INVALID); };
            if !canonical_url(url, slug) { return Err(INVALID); }
        }
        output.push(Workspace { name: label.to_owned(), domain: slug.to_owned(), id: id.to_owned() });
    }
    Ok(Some(output))
}

pub fn parse_input(service: Service, input: &Input, config: Config, guard: Guard, sink: &mut dyn Sink) -> Result<Stats, Error> {
    guard.check()?;
    let (source, platform) = source_platform(input)?;
    let limit = config.max_input_bytes.min(MAX_PROFILE_BYTES);
    let meta = fs::symlink_metadata(&input.staged_path)?;
    if !meta.file_type().is_file() || !input.companions.is_empty() {
        return Err(Error::Unsafe("expected single regular Slack profile file"));
    }
    if meta.len() > limit { return Err(Error::Limit("Slack workspace profile bytes")); }
    let mut bytes = Vec::new();
    fs::File::open(&input.staged_path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit { return Err(Error::Limit("Slack workspace profile bytes")); }
    let mut stats = Stats { bytes_read: bytes.len() as u64, ..Stats::default() };
    let Some(workspaces) = parse(&bytes, &guard, config.max_records)? else {
        guard.check()?;
        sink.warning("UNSUPPORTED_PROFILE_STATE", "no complete supported workspace identity in Slack root-state.json")?;
        stats.warnings = 1;
        return Ok(stats);
    };
    stats.records_seen = workspaces.len() as u64;
    for workspace in workspaces {
        guard.check()?;
        let mut attributes = Map::new();
        attributes.insert("id".into(), json!(workspace.id));
        attributes.insert("domain".into(), json!(workspace.domain));
        attributes.insert("name".into(), json!(workspace.name));
        sink.artifact(Artifact {
            artifact_type: "app.slack_workspace".into(), category: "applications", sensitivity: "private", timestamp: None, attributes,
            provenance: json!({"parser":service.id(),"parserVersion":VERSION,"format":"slack_root_state_workspaces","schemaVersion":"1","source_file":source,"locator":"workspaces","workspace_key":workspace.id,"platform":platform}),
        })?;
        stats.artifacts += 1;
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_path_requires_known_exact_profile_location() {
        let mut input = Input { input_id:"x".into(), staged_path:"/tmp/0".into(), object_id:None, companions:vec![], metadata:Map::new() };
        assert!(source_platform(&input).is_err());
        for (path,platform) in [
            (r"C:\Users\Alice\AppData\Roaming\Slack\storage\root-state.json", "windows"),
            (r"C:\Users\Alice\AppData\Local\Packages\com.tinyspeck.slackdesktop_8yrtsj140pw4g\LocalCache\Roaming\Slack\storage\root-state.json", "windows"),
            ("/Users/Alice/Library/Application Support/Slack/storage/root-state.json", "macos"),
            ("/Users/Alice/Library/Containers/com.tinyspeck.slackmacgap/Data/Library/Application Support/Slack/storage/root-state.json", "macos"),
            ("/home/alice/.config/Slack/storage/root-state.json", "linux"),
        ] {
            input.metadata.insert("source_path".into(), json!(path));
            assert_eq!(source_platform(&input).unwrap().1, platform);
        }
        for path in ["/tmp/Slack/storage/root-state.json", "/tmp/AppData/Roaming/Slack/storage/root-state.json", "/tmp/Users/Alice/AppData/Roaming/Slack/storage/root-state.json", "/tmp/Users/Alice/Library/Application Support/Slack/storage/root-state.json", "/tmp/home/alice/.config/Slack/storage/root-state.json", "/home/alice/.config/Other/storage/root-state.json", "/home/alice/.config/Slack/storage/../root-state.json", "/home/alice/.config/Slack//storage/root-state.json", "/home/alice/.config/Slack/storage/root-state.json/extra"] {
            input.metadata.insert("source_path".into(), json!(path));
            assert!(source_platform(&input).is_err(), "{path}");
        }
    }
}
