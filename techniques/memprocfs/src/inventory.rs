use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs::File, io::Read, path::Path};

const NAME: &str = "martyrdom-memprocfs.json";
const LIMIT: u64 = 8 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    format: String,
    system: System,
    processes: Vec<Process>,
    modules: Vec<Module>,
    services: Vec<Service>,
    #[serde(default)]
    partial: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct System {
    version: String,
}

// These closed types are also the complete allowlist for row attributes.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Process {
    pid: u32,
    ppid: u32,
    process_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    wow64: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    create_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_time: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Module {
    module_name: String,
    size: std::num::NonZeroU32,
    pid: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Service {
    service_name: String,
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
}

fn name(s: &str) -> bool {
    s.len() <= 255 && !matches!(s.trim(), "" | "." | "..")
        && !s.contains(['/', '\\', ':', '"', '<', '>', '|', '?', '*'])
        && !s.chars().any(|c| c.is_control() || matches!(c,
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
}

fn utc(s: &str) -> bool {
    s.len() <= 35
        && s.as_bytes().get(10) == Some(&b'T')
        && (s.ends_with('Z') || s.ends_with("+00:00"))
        && chrono::DateTime::parse_from_rfc3339(s).is_ok()
}

impl Inventory {
    fn valid(&self) -> bool {
        let version = &self.system.version;
        self.format == "martyrdom.memprocfs/v1"
            && version.split('.').count() == 3
            && version
                .split('.')
                .all(|v| (1..=10).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit()))
            && self.processes.len() <= 4096
            && self.modules.len() <= 32768
            && self.services.len() <= 4096
            && self.processes.iter().all(|p| {
                p.process_name.is_ascii()
                    && p.process_name.len() <= 15
                    && name(&p.process_name)
                    && p.create_time.as_deref().is_none_or(utc)
                    && p.exit_time.as_deref().is_none_or(utc)
            })
            && self.modules.iter().all(|m| name(&m.module_name))
            && self.services.iter().all(|s| {
                name(&s.service_name)
                    && s.display_name.as_deref().is_none_or(name)
                    && matches!(
                        s.state.as_str(),
                        "stopped"
                            | "start_pending"
                            | "stop_pending"
                            | "running"
                            | "continue_pending"
                            | "pause_pending"
                            | "paused"
                    )
            })
    }

    pub fn load(path: &Path, metadata: &Value) -> Option<Self> {
        if path.file_name()?.to_str()? != NAME {
            return None;
        }
        for key in ["source_path", "basename"] {
            if let Some(value) = metadata.get(key)
                && value.as_str()?.rsplit(['/', '\\']).next()? != NAME
            {
                return None;
            }
        }
        let before = path.symlink_metadata().ok()?;
        if !before.is_file() || !(1..=LIMIT).contains(&before.len()) {
            return None;
        }
        if let Some(size) = metadata.get("size")
            && size.as_u64()? != before.len()
        {
            return None;
        }
        let mut file = File::open(path).ok()?;
        let stable = |f: &File| {
            f.metadata().is_ok_and(|m| {
                m.is_file()
                    && m.len() == before.len()
                    && m.modified().ok() == before.modified().ok()
            })
        };
        if !stable(&file) {
            return None;
        }
        let mut data = Vec::with_capacity(before.len() as usize + 1);
        file.by_ref()
            .take(before.len() + 1)
            .read_to_end(&mut data)
            .ok()?;
        if data.len() as u64 != before.len() || !stable(&file) {
            return None;
        }
        let inventory: Self = serde_json::from_slice(&data).ok()?;
        inventory.valid().then_some(inventory)
    }

    pub fn artifacts(&self) -> impl Iterator<Item = Value> + '_ {
        let overview = json!({
            "format":"MemProcFS", "system_version":self.system.version, "partial":self.partial,
            "process_count":self.processes.len(), "module_count":self.modules.len(),
            "service_count":self.services.len()
        });
        std::iter::once(("memory.overview", overview))
            .chain(self.processes.iter().map(|r| ("memory.process", json!(r))))
            .chain(self.modules.iter().map(|r| ("memory.module", json!(r))))
            .chain(self.services.iter().map(|r| ("memory.service", json!(r))))
            .map(|(kind, mut attributes)| {
                attributes["backend"] = json!("memprocfs");
                let mut artifact = json!({
                    "type":kind, "category":"data", "sensitivity":"private", "attributes":attributes,
                    "provenance":{"technique":"org.martyrdom.memprocfs","format":"martyrdom.memprocfs/v1"}
                });
                if let Some(time) = attributes.get("create_time") {
                    artifact["timestamp"] = time.clone();
                }
                artifact
            })
    }
}
