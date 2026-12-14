//! Staged metadata only. Never follow paths or copy free-form log fields.
use std::{fs::File, io::Read, sync::atomic::AtomicBool};

use chrono::{DateTime, Utc};
use quick_xml::{Reader, events::Event};
use serde_json::{Map, Value};

use crate::{
    model::{
        Artifact, InputMessage, ParseConfig, ParseStats, PluginError, input_basename, source_name,
    },
    parser::{ArtifactSink, artifact, check_cancelled, emit_artifact, looks_secret, put_string},
};

const CODE: &str = "Visual Studio Code";
const DESKTOP: &str = "GitHub Desktop";
const VM: &str = "VMware Fusion";

pub fn read(input: &InputMessage, config: ParseConfig, mib: u64) -> Result<Vec<u8>, PluginError> {
    let limit = config.max_input_bytes.min(mib << 20);
    let mut bytes = Vec::new();
    File::open(&input.staged_path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(PluginError::InputTooLarge {
            actual: bytes.len() as u64,
            limit,
        });
    }
    Ok(bytes)
}

// Accept local metadata, not remote authorities, URI parameters, environment
// substitutions, shell syntax, or arbitrary percent-encoded payloads.
pub fn safe(value: &str, config: ParseConfig) -> bool {
    if value.trim().is_empty() || value.len() > config.max_text_bytes.min(4096) {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    !looks_secret(value)
        && !value.contains("//")
        && ![
            "ghp_",
            "github_pat_",
            "bearer ",
            "password",
            "secret",
            "token",
            "akia",
            "sk-",
        ]
        .iter()
        .any(|key| lower.contains(key))
        && value
            .chars()
            .all(|c| c.is_alphanumeric() || "/._-+ ~()@".contains(c))
}

pub fn trace(
    input: &InputMessage,
    app: &str,
    kind: &str,
    item: &str,
    timestamp: Option<String>,
    format: &str,
    locator: &str,
) -> Artifact {
    let mut attrs = Map::new();
    put_string(&mut attrs, "platform", "macos");
    put_string(&mut attrs, "application_name", app);
    put_string(&mut attrs, "evidence_kind", kind);
    put_string(&mut attrs, "item", item);
    artifact(
        input,
        "os.developer_activity",
        timestamp,
        attrs,
        format,
        locator,
        "private",
        None,
    )
}

struct Writer<'a> {
    input: &'a InputMessage,
    config: ParseConfig,
    cancelled: &'a AtomicBool,
    sink: &'a mut dyn ArtifactSink,
    stats: ParseStats,
}

impl Writer<'_> {
    fn record(&mut self) -> Result<(), PluginError> {
        check_cancelled(self.cancelled)?;
        if self.stats.records_seen >= self.config.max_records {
            return Err(PluginError::RecordLimit(self.config.max_records));
        }
        self.stats.records_seen += 1;
        Ok(())
    }

    fn emit(
        &mut self,
        app: &str,
        kind: &str,
        item: &str,
        time: Option<String>,
        format: &str,
        locator: &str,
    ) -> Result<(), PluginError> {
        if app == CODE
            && !item.starts_with(['/', '~'])
            && !item.starts_with("file:///")
            && !(kind == "workspace_folder"
                && (item.starts_with("./") || item.starts_with("../") || !item.contains(' ')))
        {
            return Ok(());
        }
        if item.len() > self.config.max_text_bytes.min(4096) {
            return Ok(());
        }
        let item = item
            .strip_prefix("file:///")
            .map(|p| format!("/{p}"))
            .unwrap_or_else(|| item.to_owned())
            .replace("%20", " ");
        if !safe(&item, self.config) {
            return Ok(());
        }
        emit_artifact(
            trace(self.input, app, kind, &item, time, format, locator),
            self.config,
            &mut self.stats,
            self.sink,
        )
    }
}

pub fn parse(
    input: &InputMessage,
    source: &str,
    file: &str,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<Option<ParseStats>, PluginError> {
    let mut out = Writer {
        input,
        config,
        cancelled,
        sink,
        stats: ParseStats::default(),
    };
    let pref = match file {
        "com.apple.terminal.plist" => Some("Terminal"),
        "com.googlecode.iterm2.plist" | "net.sourceforge.iterm.plist" => Some("iTerm2"),
        "com.github.githubclient.plist" | "com.github.githubdesktop.plist" => Some(DESKTOP),
        _ => None,
    };
    let git = source.ends_with("/.git/logs/head") || source.contains("/.git/logs/refs/heads/");
    let desktop = source.contains("/application support/github desktop/");
    let vmware = file == "inventory.vmls" && source.contains("/vmware fusion/");
    let log = desktop && source.contains("/logs/") && file.ends_with(".log");
    let workspace = (file == "workspace.json" && source.contains("/code/user/workspacestorage/"))
        || file.ends_with(".code-workspace");
    let history = file == "entries.json" && source.contains("/code/user/history/");
    let repositories = file == "repositories.json" && desktop;
    let context = file == "meta.json" && source.contains("/.docker/contexts/meta/");
    let container = file == "config.v2.json" && source.contains("/docker/containers/");
    let projects = file == "recentprojects.xml" && source.contains("/jetbrains/");
    let vmx = file.ends_with(".vmx") && source.contains(".vmwarevm/");
    let preference = pref.filter(|_| source.contains("/library/preferences/"));
    if !(git
        || log
        || vmware
        || workspace
        || history
        || repositories
        || context
        || container
        || projects
        || vmx
        || preference.is_some())
    {
        return Ok(None);
    }
    if !safe(&source_name(input), config) {
        return Ok(Some(out.stats));
    }
    if let Some(app) = preference {
        // Preserve the generic application reference. Do not inspect profiles,
        // commands, environment variables or saved terminal contents.
        if let Some(stats) = crate::application_trace::parse(input, config, cancelled, out.sink)? {
            out.stats = stats;
        }
        out.stats.records_seen = 1;
        out.emit(app, "preferences", file, None, "source-path", "source_path")?;
    } else if vmx {
        out.record()?;
        out.emit(
            VM,
            "vm_configuration",
            &input_basename(input),
            None,
            "source-path",
            "source_path",
        )?;
    } else if git || vmware || log {
        let bytes = read(input, config, 16)?;
        for (n, raw) in bytes.split_inclusive(|b| *b == b'\n').enumerate() {
            out.record()?;
            if raw.len() > config.max_text_bytes {
                return Err(PluginError::TextLimit(config.max_text_bytes));
            }
            let loc = format!("line:{}", n + 1);
            if git {
                // Discard the message before decoding (it need not be UTF-8).
                let head = raw.split(|b| *b == b'\t').next().unwrap_or_default();
                if let Ok(header) = std::str::from_utf8(head)
                    && let Some((oid, time)) = reflog(header)
                {
                    out.emit("Git", "reflog_target", oid, Some(time), "git-reflog", &loc)?;
                }
            } else if let Ok(line) = std::str::from_utf8(raw) {
                if vmware {
                    if let Some((key, value)) = line.split_once('=')
                        && key
                            .trim()
                            .strip_prefix("vmlist")
                            .and_then(|v| v.strip_suffix(".config"))
                            .is_some_and(|id| id.parse::<u32>().is_ok())
                    {
                        let path = value.trim().trim_matches('"');
                        if path.starts_with('/') && path.ends_with(".vmx") {
                            out.emit(VM, "vm_inventory", path, None, "vmware-vmls", &loc)?;
                        }
                    }
                } else if let Some(time) = line.split_whitespace().next().and_then(iso) {
                    out.emit(
                        DESKTOP,
                        "log_timestamp",
                        "application log",
                        Some(time),
                        "desktop-log",
                        &loc,
                    )?;
                }
            }
        }
    } else if projects {
        jetbrains(&read(input, config, 4)?, &mut out)?;
    } else {
        let root: Value = serde_json::from_slice(&read(input, config, 4)?)
            .map_err(|_| PluginError::Malformed("invalid developer JSON".into()))?;
        if history {
            let resource = root["resource"].as_str().unwrap_or_default();
            for (i, entry) in root["entries"].as_array().into_iter().flatten().enumerate() {
                out.record()?;
                if let Some(time) = entry["timestamp"].as_i64().and_then(millis) {
                    out.emit(
                        CODE,
                        "history_entry",
                        resource,
                        Some(time),
                        "json",
                        &format!("/entries/{i}"),
                    )?;
                }
            }
        } else if workspace {
            for key in ["folder", "workspace"] {
                if let Some(path) = root[key].as_str() {
                    out.record()?;
                    out.emit(CODE, "workspace", path, None, "json", &format!("/{key}"))?;
                }
            }
            for (i, folder) in root["folders"].as_array().into_iter().flatten().enumerate() {
                out.record()?;
                if let Some(path) = folder["path"].as_str() {
                    out.emit(
                        CODE,
                        "workspace_folder",
                        path,
                        None,
                        "json",
                        &format!("/folders/{i}/path"),
                    )?;
                }
            }
        } else if repositories {
            let (list, prefix) = if root.is_array() {
                (&root, "")
            } else {
                (&root["repositories"], "/repositories")
            };
            for (i, repo) in list.as_array().into_iter().flatten().enumerate() {
                out.record()?;
                if let Some(path) = repo["path"].as_str().filter(|p| p.starts_with('/')) {
                    out.emit(
                        DESKTOP,
                        "repository",
                        path,
                        None,
                        "json",
                        &format!("{prefix}/{i}/path"),
                    )?;
                }
            }
        } else {
            out.record()?;
            if let Some(name) = root["Name"].as_str() {
                let name = name.trim_start_matches('/');
                if name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                {
                    let kind = if context {
                        "docker_context"
                    } else {
                        "docker_container"
                    };
                    let time = root["Created"].as_str().and_then(iso);
                    out.emit("Docker", kind, name, time, "json", "/Name")?;
                }
            }
        }
    }
    Ok(Some(out.stats))
}

fn iso(value: &str) -> Option<String> {
    Some(
        DateTime::parse_from_rfc3339(value)
            .ok()?
            .to_utc()
            .to_rfc3339(),
    )
}

fn millis(value: i64) -> Option<String> {
    Some(DateTime::<Utc>::from_timestamp_millis(value)?.to_rfc3339())
}

fn reflog(header: &str) -> Option<(&str, String)> {
    let mut fields = header.split_whitespace();
    let old = fields.next()?;
    let new = fields.next()?;
    let zone = fields.next_back()?;
    let seconds = fields.next_back()?.parse().ok()?;
    if !matches!(new.len(), 40 | 64)
        || old.len() != new.len()
        || !old
            .bytes()
            .chain(new.bytes())
            .all(|b| b.is_ascii_hexdigit())
        || new.bytes().all(|b| b == b'0')
        || zone.len() != 5
        || !zone.starts_with(['+', '-'])
        || !zone[1..].bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((
        new,
        DateTime::<Utc>::from_timestamp(seconds, 0)?.to_rfc3339(),
    ))
}

fn jetbrains(bytes: &[u8], out: &mut Writer<'_>) -> Result<(), PluginError> {
    let mut xml = Reader::from_reader(bytes);
    xml.config_mut().expand_empty_elements = true;
    let invalid = || PluginError::Malformed("invalid JetBrains XML".into());
    let mut depth = 0usize;
    let mut entry = None;
    loop {
        check_cancelled(out.cancelled)?;
        let offset = xml.buffer_position();
        match xml.read_event().map_err(|_| invalid())? {
            Event::Start(tag) => {
                depth += 1;
                if depth > out.config.max_plist_depth {
                    return Err(PluginError::PlistDepthLimit(out.config.max_plist_depth));
                }
                let max_text = out.config.max_text_bytes;
                let attr = |key: &str| -> Result<Option<String>, PluginError> {
                    let Some(a) = tag.try_get_attribute(key).map_err(|_| invalid())? else {
                        return Ok(None);
                    };
                    if a.value.len() > max_text {
                        return Err(PluginError::TextLimit(max_text));
                    }
                    Ok(Some(
                        a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                            .map_err(|_| invalid())?
                            .into_owned(),
                    ))
                };
                if tag.name().as_ref() == "entry" && entry.is_none() {
                    out.record()?;
                    if let Some(path) = attr("key")? {
                        entry = Some((depth, path, None, offset));
                    }
                } else if tag.name().as_ref() == "option" {
                    let name = attr("name")?;
                    if let Some((_, _, time, _)) = &mut entry {
                        if name.as_deref() == Some("projectOpenTimestamp") {
                            *time = attr("value")?.and_then(|v| v.parse().ok()).and_then(millis);
                        }
                    } else if name.is_none() || name.as_deref() == Some("lastProjectLocation") {
                        out.record()?;
                        if let Some(path) = attr("value")? {
                            project(out, &path, None, offset)?;
                        }
                    }
                }
            }
            Event::End(_) => {
                if entry.as_ref().is_some_and(|e| e.0 == depth)
                    && let Some((_, path, time, offset)) = entry.take()
                {
                    project(out, &path, time, offset)?;
                }
                depth = depth.checked_sub(1).ok_or_else(invalid)?;
            }
            Event::DocType(_) => return Err(invalid()),
            Event::Eof if depth != 0 => return Err(invalid()),
            Event::Eof => return Ok(()),
            _ => {}
        }
    }
}

fn project(
    out: &mut Writer<'_>,
    path: &str,
    time: Option<String>,
    offset: u64,
) -> Result<(), PluginError> {
    let path = path.replacen("$USER_HOME$/", "~/", 1);
    if path.starts_with('/') || path.starts_with("~/") {
        out.emit(
            "JetBrains",
            "recent_project",
            &path,
            time,
            "xml",
            &format!("byte:{offset}"),
        )?;
    }
    Ok(())
}
