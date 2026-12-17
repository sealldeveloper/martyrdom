//! Comparisons describe loaded observations, not object identity or complete captures.
use crate::ArtifactRecord;
use chrono::{DateTime, NaiveDateTime, Utc};
use eframe::egui;
use serde_json::Value;
use std::collections::BTreeMap;

fn field(row: &ArtifactRecord, key: &str) -> Option<String> {
    match &row.details["attributes"][key] {
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) if s.len() <= 256 && !s.chars().any(char::is_control) => {
            let s = s.trim();
            (!matches!(s, "" | "-" | "?" | "N/A" | "Not Available")).then(|| s.to_owned())
        }
        _ => None,
    }
}

// Separate fields in the key so punctuation in names cannot merge observations.
type Key = Vec<(&'static str, String)>;

fn observation(row: &ArtifactRecord) -> Option<Key> {
    let (required, optional): (&[&'static str], &[&'static str]) = match row.artifact_type.as_str()
    {
        "memory.process" => (
            &["process_name", "pid"],
            &["create_time", "exit_time", "ppid"],
        ),
        "memory.module" => (&["module_name"], &["size"]),
        "memory.network" => (
            &["protocol", "local_address", "local_port"],
            &["remote_address", "remote_port", "pid", "state"],
        ),
        "memory.service" => (
            &["service_name"],
            &["state", "start_type", "service_type", "pid"],
        ),
        _ => return None,
    };
    let mut key = Vec::with_capacity(required.len() + optional.len());
    for &name in required {
        key.push((name, field(row, name)?));
    }
    for &name in optional {
        if let Some(value) = field(row, name) {
            key.push((name, value));
        }
    }
    Some(key)
}

#[derive(Default)]
struct Inventory {
    usable: [usize; 2],
    skipped: [usize; 2],
    counts: BTreeMap<Key, [usize; 2]>,
}

impl Inventory {
    fn differences(self) -> Option<Vec<(Key, [usize; 2])>> {
        if self.usable.contains(&0) {
            return None;
        }
        Some(
            self.counts
                .into_iter()
                .filter(|(_, [a, b])| a != b)
                .collect(),
        )
    }
}

fn inventories(before: &[ArtifactRecord], after: &[ArtifactRecord]) -> [Inventory; 4] {
    let mut result: [Inventory; 4] = Default::default();
    for (side, rows) in [before, after].into_iter().enumerate() {
        for row in rows {
            let index = match row.artifact_type.as_str() {
                "memory.process" => 0,
                "memory.module" => 1,
                "memory.network" => 2,
                "memory.service" => 3,
                _ => continue,
            };
            let inventory = &mut result[index];
            if let Some(key) = observation(row) {
                inventory.usable[side] += 1;
                inventory.counts.entry(key).or_default()[side] += 1;
            } else {
                inventory.skipped[side] += 1;
            }
        }
    }
    result
}

struct SectionDiff {
    usable: [usize; 2],
    skipped: [usize; 2],
    differences: Option<Vec<(Key, [usize; 2])>>,
}

#[derive(Default)]
pub(crate) struct CompareCache {
    version: Option<u64>,
    sections: Option<[SectionDiff; 4]>,
}

impl CompareCache {
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
pub fn compare(ui: &mut egui::Ui, before: &[ArtifactRecord], after: &[ArtifactRecord]) {
    let mut cache = CompareCache::default();
    compare_cached(ui, before, after, 0, &mut cache);
}

pub(crate) fn compare_cached(
    ui: &mut egui::Ui,
    before: &[ArtifactRecord],
    after: &[ArtifactRecord],
    version: u64,
    cache: &mut CompareCache,
) {
    if cache.version != Some(version) || cache.sections.is_none() {
        let sections = inventories(before, after).map(|inventory| SectionDiff {
            usable: inventory.usable,
            skipped: inventory.skipped,
            differences: inventory.differences(),
        });
        cache.sections = Some(sections);
        cache.version = Some(version);
    }
    let sections = cache.sections.as_ref().unwrap();
    let labels = ["Processes", "Modules", "Network", "Services"];
    egui::ScrollArea::vertical().id_salt("memory_compare").show(ui, |ui| {
        ui.label("Before and after: loaded record counts by metadata. Missing fields, repeated runs or incomplete captures can change counts. Differences do not prove creation or removal.");
        ui.weak("Confirm both dumps are from the same host and in capture order. Names and PIDs can be reused.");
        for (label, section) in labels.into_iter().zip(sections.iter()) {
            ui.separator();
            let [a, b] = section.usable;
            let [sa, sb] = section.skipped;
            ui.horizontal_wrapped(|ui| {
                ui.strong(label);
                ui.label(format!("Comparable rows: {a} to {b}"));
                if sa + sb > 0 {
                    ui.label(format!("Incomplete rows skipped: {sa} to {sb}"));
                }
            });
            let Some(diff) = section.differences.as_deref() else {
                ui.weak("Insufficient coverage: one or both inventories have no usable rows.");
                continue;
            };
            if diff.is_empty() {
                ui.weak("No differences in compared fields.");
                continue;
            }
            ui.label(format!("{} differing observations", diff.len()));
            egui::ScrollArea::vertical().id_salt(label).max_height(176.0)
                .show_rows(ui, 22.0, diff.len(), |ui, range| {
                    for (key, [a, b]) in &diff[range] {
                        let fields = key.iter().map(|(name, value)| format!("{name}: {value}"))
                            .collect::<Vec<_>>().join(" · ");
                        let text = format!("{a} to {b}   {fields}");
                        ui.add_sized([ui.available_width(), 22.0], egui::Label::new(&text).truncate())
                            .on_hover_text(text);
                    }
                });
        }
    });
}

fn parse_time(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim().replace(" UTC+", "+").replace(" UTC-", "-");
    if let Ok(seconds) = s.parse::<i64>() {
        return DateTime::from_timestamp(seconds, 0);
    }
    DateTime::parse_from_rfc3339(&s)
        .or_else(|_| DateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S%.f%z"))
        .map(|t| t.to_utc())
        .or_else(|_| NaiveDateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S%.f").map(|t| t.and_utc()))
        .ok()
}

#[derive(Default)]
struct Timeline {
    events: Vec<(DateTime<Utc>, usize, &'static str)>,
    processes: usize,
    undated: usize,
    invalid: usize,
}

fn process_events(rows: &[ArtifactRecord]) -> Timeline {
    let mut result = Timeline::default();
    for (index, row) in rows.iter().enumerate() {
        if row.artifact_type != "memory.process" {
            continue;
        }
        result.processes += 1;
        let previous = result.events.len();
        for (name, label) in [("create_time", "Created"), ("exit_time", "Exited")] {
            if let Some(raw) = field(row, name) {
                if let Some(time) = parse_time(&raw) {
                    result.events.push((time, index, label));
                } else {
                    result.invalid += 1;
                }
            }
        }
        // A generic artifact timestamp does not necessarily denote process creation.
        if result.events.len() == previous {
            if let Some(time) = row.timestamp.as_deref().and_then(parse_time) {
                result.events.push((time, index, "Record time"));
            } else {
                result.undated += 1;
            }
        }
    }
    result.events.sort_unstable();
    result
}

const EXPORT_LIMIT: usize = 10_000;

fn export_csv(
    path: &std::path::Path,
    data: &Timeline,
    rows: &[ArtifactRecord],
) -> std::io::Result<()> {
    use chrono::Datelike;
    use std::io::{ErrorKind, Write};
    if !(1..=EXPORT_LIMIT).contains(&data.events.len()) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let parent = path.parent().ok_or(ErrorKind::InvalidInput)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    {
        let mut out = std::io::BufWriter::new(&mut temp);
        out.write_all(b"datetime,timestamp_desc,message\r\n")?;
        for (time, index, event) in &data.events {
            let row = rows.get(*index).ok_or(ErrorKind::InvalidInput)?;
            if row.artifact_type != "memory.process" || !(1..=9999).contains(&time.year()) {
                return Err(ErrorKind::InvalidInput.into());
            }
            let name = field(row, "process_name").unwrap_or_else(|| "Unknown process".into());
            let pid = field(row, "pid")
                .and_then(|s| s.parse::<u32>().ok())
                .map(|n| n.to_string())
                .unwrap_or_else(|| "?".into());
            // Only this quoted cell contains evidence text. Always start it with
            // a literal word, not a formula marker, and escape embedded quotes.
            let message = format!("Process: {name} (PID {pid})").replace('"', "\"\"");
            let utc = time.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
            write!(out, "{utc},{event},\"{message}\"\r\n")?;
        }
        out.flush()?;
    }
    temp.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(())
}

fn export_button(ui: &mut egui::Ui, data: &Timeline, rows: &[ArtifactRecord]) {
    if data.events.len() > EXPORT_LIMIT {
        ui.weak("Timesketch export is limited to 10,000 events. No rows were exported.");
        return;
    }
    let id = ui.make_persistent_id(("timesketch_export", &rows[data.events[0].1].data_source_id));
    if ui
        .button("Export Timesketch CSV…")
        .on_hover_text("Save loaded process events only. Choose a new filename.")
        .clicked()
    {
        ui.data_mut(|d| d.remove::<String>(id));
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("CSV", &["csv"])
            .set_file_name("process-timeline.csv")
            .save_file()
        {
            let status = match export_csv(&path, data, rows) {
                Ok(()) => format!("Saved {} process events.", data.events.len()),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    "File already exists. Choose another filename.".to_owned()
                }
                Err(_) => {
                    "Could not save CSV. Check the destination and timestamp range.".to_owned()
                }
            };
            ui.data_mut(|d| d.insert_temp(id, status));
        }
    }
    if let Some(status) = ui.data(|d| d.get_temp::<String>(id)) {
        ui.label(status);
    }
}

#[derive(Default)]
pub(crate) struct TimelineCache {
    version: Option<u64>,
    data: Timeline,
}

impl TimelineCache {
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
pub fn timeline(ui: &mut egui::Ui, rows: &[ArtifactRecord]) -> Option<usize> {
    let mut cache = TimelineCache::default();
    timeline_cached(ui, rows, 0, &mut cache)
}

pub(crate) fn timeline_cached(
    ui: &mut egui::Ui,
    rows: &[ArtifactRecord],
    version: u64,
    cache: &mut TimelineCache,
) -> Option<usize> {
    if cache.version != Some(version) {
        cache.data = process_events(rows);
        cache.version = Some(version);
    }
    let data = &cache.data;
    if data.processes == 0 {
        ui.weak("No process inventory loaded. Run process analysis to populate the timeline.");
        return None;
    }
    ui.label(format!(
        "{} events · {} undated processes · {} invalid event times",
        data.events.len(),
        data.undated,
        data.invalid
    ));
    ui.weak("UTC (assumed for unzoned times). Missing exit times do not establish that a process was running.");
    if data.events.is_empty() {
        ui.label("No usable process timestamps.");
        return None;
    }
    export_button(ui, data, rows);
    let mut clicked = None;
    egui::ScrollArea::vertical()
        .id_salt("memory_timeline")
        .show_rows(ui, 26.0, data.events.len(), |ui, range| {
            for (time, index, event) in &data.events[range] {
                let row = &rows[*index];
                let name = field(row, "process_name").unwrap_or_else(|| "Unknown process".into());
                let pid = field(row, "pid").unwrap_or_else(|| "?".into());
                let text = format!(
                    "{}   {event}   {name}   PID {pid}",
                    time.format("%Y-%m-%d %H:%M:%S%.f")
                );
                if ui
                    .add_sized(
                        [ui.available_width(), 26.0],
                        egui::Button::selectable(false, text.as_str()).truncate(),
                    )
                    .on_hover_text(text)
                    .clicked()
                {
                    clicked = Some(*index);
                }
            }
        });
    clicked
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(kind: &str, attributes: Value) -> ArtifactRecord {
        ArtifactRecord {
            id: "r".into(),
            case_id: "c".into(),
            data_source_id: "s".into(),
            file_id: None,
            artifact_type: format!("memory.{kind}"),
            title: "PRIVATE".into(),
            value: "PRIVATE".into(),
            source: String::new(),
            timestamp: None,
            domain: None,
            details: json!({"attributes": attributes}),
            parser_id: String::new(),
            parser_version: String::new(),
            provenance: Value::Null,
        }
    }

    #[test]
    fn missing_or_malformed_inventory_is_not_an_empty_snapshot() {
        let valid = row("process", json!({"pid":2,"process_name":"app"}));
        let bad = row("process", json!({"pid":2}));
        let result = inventories(&[valid], &[bad]);
        assert_eq!(result[0].skipped, [0, 1]);
        assert!(result.into_iter().all(|i| i.differences().is_none()));
    }

    #[test]
    fn keeps_multiplicity_pid_reuse_and_state_differences_without_raw_fields() {
        let before = vec![
            row(
                "process",
                json!({"pid":2,"process_name":"app","create_time":100}),
            ),
            row("module", json!({"module_name":"a","path":"PRIVATE"})),
            row(
                "network",
                json!({"protocol":"TCP","local_address":"::1","local_port":5,"state":"LISTEN"}),
            ),
            row(
                "service",
                json!({"service_name":"svc","start_type":"Manual","command":"PRIVATE"}),
            ),
        ];
        let mut after = before.clone();
        after[0].details["attributes"]["create_time"] = json!(200);
        after.push(before[1].clone());
        after[2].details["attributes"]["state"] = json!("CLOSED");
        after[3].details["attributes"]["start_type"] = json!("Automatic");
        let changes = inventories(&before, &after).map(|i| i.differences().unwrap());
        assert_eq!(changes[1][0].1, [1, 2]);
        assert!(!format!("{changes:?}").contains("PRIVATE"));
        assert_eq!(changes.map(|v| v.len()), [2, 1, 2, 2]);
    }

    #[test]
    fn csv_uses_utc_safe_cells_and_only_process_metadata() {
        let rows = [
            row(
                "process",
                json!({"pid":"=1", "process_name":"=a,\"b\"", "command":"PRIVATE",
                "create_time":"2024-01-01T01:30:00.125+02:00"}),
            ),
            row("module", json!({"create_time":1})),
        ];
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.csv");
        let data = process_events(&rows);
        export_csv(&path, &data, &rows).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            concat!(
                "datetime,timestamp_desc,message\r\n",
                "2023-12-31T23:30:00.125Z,Created,\"Process: =a,\"\"b\"\" (PID ?)\"\r\n"
            )
        );
        std::fs::write(&path, b"keep").unwrap();
        assert!(export_csv(&path, &data, &rows).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
    }

    #[test]
    fn csv_rejects_excess_events_without_partial_file() {
        let rows = [row("process", json!({"pid":1,"create_time":1}))];
        let mut data = process_events(&rows);
        let event = data.events[0];
        data.events.resize(EXPORT_LIMIT + 1, event);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oversized.csv");
        assert!(export_csv(&path, &data, &rows).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn timeline_keeps_source_indices_normalizes_offsets_and_marks_uncertainty() {
        let mut rows = vec![
            row("module", json!({"create_time":1})),
            row(
                "process",
                json!({"create_time":"2024-01-01T01:00:00+01:00","exit_time":"2024-01-01 00:03:00 UTC+0000"}),
            ),
            row("process", json!({"create_time":"2024-01-01 00:01:00"})),
            row("process", json!({"exit_time":"bad"})),
            row("process", json!({})),
        ];
        rows[4].timestamp = Some("2024-01-01T00:02:00Z".into());
        let result = process_events(&rows);
        assert_eq!(
            (result.processes, result.undated, result.invalid),
            (4, 1, 1)
        );
        let order: Vec<_> = result
            .events
            .iter()
            .map(|&(_, i, label)| (i, label))
            .collect();
        assert_eq!(
            order,
            [
                (1, "Created"),
                (2, "Created"),
                (4, "Record time"),
                (1, "Exited")
            ]
        );
    }
}
