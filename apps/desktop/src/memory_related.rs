//! Candidate associations only. Never search rendered artifact text or payloads.
use crate::ArtifactRecord;
use eframe::egui;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const LIMIT: usize = 1_000;

fn basename(path: &str) -> Option<&str> {
    if path.len() > 32_768 || path.contains(char::is_control) || path.contains('"') {
        return None;
    }
    let name = path.rsplit(['/', '\\']).next()?;
    if name.len() > 255
        || name.trim() != name
        || name.ends_with('.')
        || !name.chars().any(char::is_alphanumeric)
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || " ._-+()[]".contains(c))
    {
        return None;
    }
    Some(name)
}

fn memory_name(row: &ArtifactRecord) -> Option<&str> {
    let a = &row.details["attributes"];
    let name = match row.artifact_type.as_str() {
        "memory.process" => a["process_name"].as_str(),
        "memory.module" => a["module_name"].as_str().or_else(|| a["path"].as_str()),
        _ => None,
    }?;
    basename(name)
}

fn disk_names(row: &ArtifactRecord) -> BTreeSet<String> {
    let a = &row.details["attributes"];
    let mut names = BTreeSet::new();
    let mut add = |field: &Value| {
        if let Some(name) = field.as_str().and_then(basename) {
            names.insert(name.to_ascii_lowercase());
        }
    };
    match row.artifact_type.as_str() {
        "os.program_presence" => {
            add(&a["file_name"]);
            add(&a["path"]);
        }
        "os.prefetch_execution" => add(&a["executableName"]),
        "fs.mft_record" if a["isDirectory"] == false => {
            for alias in a["fileNames"].as_array().into_iter().flatten() {
                add(&alias["filename"]);
            }
        }
        _ => {}
    }
    names
}

struct Candidate<'a> {
    name: &'a str,
    memory: &'a ArtifactRecord,
    disk: &'a ArtifactRecord,
}

fn candidate_entries<'a>(
    memory: &'a [ArtifactRecord],
    disk: &'a [ArtifactRecord],
) -> Vec<(usize, usize, &'a str)> {
    let mut index = BTreeMap::new();
    for (mem_idx, row) in memory.iter().enumerate() {
        if !row.case_id.is_empty()
            && !row.data_source_id.is_empty()
            && let Some(name) = memory_name(row)
        {
            index
                .entry((&row.case_id, name.to_ascii_lowercase()))
                .or_insert_with(Vec::new)
                .push((mem_idx, row, name));
        }
    }
    let mut pairs = Vec::new();
    if index.is_empty() {
        return pairs;
    }
    for (disk_idx, row) in disk.iter().enumerate() {
        if row.data_source_id.is_empty() {
            continue;
        }
        for key in disk_names(row) {
            if let Some(matches) = index.get(&(&row.case_id, key)) {
                for &(mem_idx, memory_row, name) in matches {
                    if memory_row.data_source_id != row.data_source_id {
                        pairs.push((mem_idx, disk_idx, name));
                        // One extra pair distinguishes truncation from an exact fit.
                        if pairs.len() > LIMIT {
                            return pairs;
                        }
                    }
                }
            }
        }
    }
    pairs
}

#[cfg(test)]
fn candidates<'a>(memory: &'a [ArtifactRecord], disk: &'a [ArtifactRecord]) -> Vec<Candidate<'a>> {
    candidate_entries(memory, disk)
        .into_iter()
        .map(|(mem_idx, disk_idx, name)| Candidate {
            name,
            memory: &memory[mem_idx],
            disk: &disk[disk_idx],
        })
        .collect()
}

fn description(pair: &Candidate<'_>) -> String {
    let mem = &pair.memory.details["attributes"];
    let disk = &pair.disk.details["attributes"];
    let kind = if pair.memory.artifact_type == "memory.process" {
        mem["pid"]
            .as_u64()
            .map_or_else(|| "Process".into(), |pid| format!("PID {pid}"))
    } else {
        String::from("Module")
    };
    let observation = match pair.disk.artifact_type.as_str() {
        "os.prefetch_execution" => disk["run_count"].as_u64().map_or_else(
            || "Prefetch".into(),
            |n| format!("Prefetch · run count {n}"),
        ),
        "fs.mft_record" => String::from(match disk["inUse"].as_bool() {
            Some(true) => "MFT · allocated",
            Some(false) => "MFT · unallocated",
            None => "MFT record",
        }),
        _ => String::from("Program presence"),
    };
    format!("{} · {kind} · {observation}", pair.name)
}

struct CachedPair {
    name: String,
    memory_idx: usize,
    disk_idx: usize,
}

#[derive(Default)]
pub(crate) struct RelatedCache {
    version: Option<u64>,
    has_memory_names: bool,
    pairs: Vec<CachedPair>,
}

impl RelatedCache {
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
pub fn related(ui: &mut egui::Ui, memory: &[ArtifactRecord], disk: &[ArtifactRecord]) {
    let mut cache = RelatedCache::default();
    related_cached(ui, memory, disk, 0, &mut cache);
}

pub(crate) fn related_cached(
    ui: &mut egui::Ui,
    memory: &[ArtifactRecord],
    disk: &[ArtifactRecord],
    version: u64,
    cache: &mut RelatedCache,
) {
    ui.label("Exact filenames across sources, ignoring ASCII case. A shared name does not establish the same host, binary or execution.");
    if cache.version != Some(version) {
        cache.has_memory_names = memory.iter().any(|r| memory_name(r).is_some());
        cache.pairs = if cache.has_memory_names && !disk.is_empty() {
            candidate_entries(memory, disk)
                .into_iter()
                .map(|(memory_idx, disk_idx, name)| CachedPair {
                    name: name.to_owned(),
                    memory_idx,
                    disk_idx,
                })
                .collect()
        } else {
            Vec::new()
        };
        cache.version = Some(version);
    }
    if !cache.has_memory_names {
        ui.weak("No usable process or module names in the loaded inventory.");
        return;
    }
    if disk.is_empty() {
        ui.weak("No disk records loaded. Check program presence, Prefetch and MFT analysis on another source.");
        return;
    }
    let pairs = &cache.pairs;
    if pairs.is_empty() {
        ui.weak("No matching names in the loaded records. This does not rule out a relationship.");
        return;
    }
    let count = if pairs.len() > LIMIT {
        format!("First {LIMIT}")
    } else {
        pairs.len().to_string()
    };
    ui.weak(format!(
        "{count} candidate pairs · Hover for source and artifact IDs"
    ));
    ui.separator();
    let height = ui.text_style_height(&egui::TextStyle::Body);
    egui::ScrollArea::vertical()
        .id_salt("memory-related")
        .show_rows(ui, height, pairs.len().min(LIMIT), |ui, range| {
            for cached in &pairs[range] {
                let pair = Candidate {
                    name: &cached.name,
                    memory: &memory[cached.memory_idx],
                    disk: &disk[cached.disk_idx],
                };
                let label = description(&pair);
                ui.add(egui::Label::new(&label).truncate())
                    .on_hover_ui(|ui| {
                        ui.strong(label);
                        for (role, row) in [("Memory", pair.memory), ("Disk", pair.disk)] {
                            ui.separator();
                            ui.label(format!("{role} source: {}", row.data_source_id));
                            ui.label(format!("Artifact: {}", row.id));
                        }
                    });
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(source: &str, kind: &str, attrs: Value) -> ArtifactRecord {
        ArtifactRecord {
            id: "record".into(),
            case_id: "case".into(),
            data_source_id: source.into(),
            file_id: None,
            artifact_type: kind.into(),
            title: "ignored.exe".into(),
            value: "ignored.exe".into(),
            source: String::new(),
            timestamp: None,
            domain: None,
            details: json!({"attributes":attrs}),
            parser_id: String::new(),
            parser_version: String::new(),
            provenance: Value::Null,
        }
    }

    #[test]
    fn joins_only_named_metadata_and_deduplicates_aliases() {
        let memory = [
            row(
                "ram",
                "memory.process",
                json!({"process_name":"Demo.exe", "pid":7}),
            ),
            row("ram", "memory.module", json!({"path":"/lib/Demo.sys"})),
        ];
        let disk = [
            row(
                "disk",
                "os.program_presence",
                json!({"path": r"C:\bin\demo.exe", "file_name":"DEMO.EXE"}),
            ),
            row(
                "disk",
                "os.prefetch_execution",
                json!({"executableName":"DEMO.EXE", "run_count":3}),
            ),
            row(
                "disk",
                "fs.mft_record",
                json!({"isDirectory":false,"inUse":false,
                "fileNames":[{"filename":"other.sys"},{"filename":"demo.sys"},{"filename":"DEMO.SYS"}]}),
            ),
        ];
        let pairs = candidates(&memory, &disk);
        assert_eq!(pairs.len(), 3);
        assert_eq!(
            description(&pairs[1]),
            "Demo.exe · PID 7 · Prefetch · run count 3"
        );
        assert_eq!(
            description(&pairs[2]),
            "Demo.sys · Module · MFT · unallocated"
        );
    }

    #[test]
    fn rejects_wrong_scope_substrings_directories_and_unrelated_fields() {
        let memory = [row(
            "ram",
            "memory.process",
            json!({"process_name":"ignored.exe"}),
        )];
        let mut foreign = row(
            "disk",
            "os.program_presence",
            json!({"file_name":"ignored.exe"}),
        );
        foreign.case_id = "other".into();
        let disk = [
            foreign,
            row(
                "ram",
                "os.program_presence",
                json!({"file_name":"ignored.exe"}),
            ),
            row(
                "disk",
                "os.program_presence",
                json!({"path":"notignored.exe"}),
            ),
            row(
                "disk",
                "fs.mft_record",
                json!({"isDirectory":true,"fileNames":[{"filename":"ignored.exe"}]}),
            ),
            row(
                "disk",
                "os.prefetch_execution",
                json!({"referencedFiles":["ignored.exe"]}),
            ),
            row("disk", "other", json!({"file_name":"ignored.exe"})),
        ];
        assert!(candidates(&memory, &disk).is_empty());
    }
}
