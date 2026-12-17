//! Evidence-backed file biography and one-hop correlation graph.
use super::{ArtifactQuery, FileQuery, FileRecord, NativeCore, Result, egui};

#[derive(Debug, Clone)]
pub struct Request {
    file: FileRecord,
    epoch: u64,
}
#[derive(Debug)]
struct Link {
    time: Option<String>,
    label: String,
    reference: String,
    inferred: bool,
    record: Option<String>,
    target: Option<Box<FileRecord>>,
}

fn artifact_record(a: &super::ArtifactRecord) -> String {
    super::artifact_display::redacted_record(a)
}
#[derive(Debug, Default)]
pub struct History {
    links: Vec<Link>,
    partial: bool,
    scanned: [usize; 2],
    linked_sources: std::collections::BTreeSet<String>,
}

fn relation(file: &FileRecord, other: &FileRecord) -> Option<(&'static str, bool)> {
    if file.case_id != other.case_id || file.id == other.id {
        return None;
    }
    if file.parent_id.as_ref() == Some(&other.id) {
        return Some(("Parent", false));
    }
    if other.parent_id.as_ref() == Some(&file.id) {
        return Some(("Child", false));
    }
    if let Some((a, b)) = file.hash.as_ref().zip(other.hash.as_ref())
        && !a.is_empty()
        && a.eq_ignore_ascii_case(b)
    {
        return Some(("Matching digest", false));
    }
    if file.name == other.name && file.size.is_some() && file.size == other.size {
        return Some(("Same name and size", true));
    }
    None
}
// Keep the original timestamp for display. Only timestamps
// with an explicit zone can be ordered on the same absolute timeline.
pub(crate) fn time_key(raw: Option<&str>) -> (u8, i64, u32) {
    let Some(raw) = raw else { return (2, 0, 0) };
    match chrono::DateTime::parse_from_rfc3339(raw) {
        Ok(t) => (0, t.timestamp(), t.timestamp_subsec_nanos()),
        Err(_) => (1, 0, 0),
    }
}
fn short(s: &str) -> String {
    s.chars().take(1024).collect()
}

fn attributes(details: &serde_json::Value) -> &serde_json::Value {
    details
        .get("attributes")
        .filter(|v| v.is_object())
        .unwrap_or(details)
}

fn inferred_match(
    path: &str,
    name: &str,
    same_source: bool,
    details: &serde_json::Value,
) -> Option<&'static str> {
    let fields = attributes(details);
    for key in [
        "original_path",
        "originalPath",
        "oldPath",
        "newPath",
        "old_path",
        "new_path",
        "target_path",
        "path",
        "local_path",
    ] {
        if let Some(raw) = fields.get(key).and_then(|v| v.as_str())
            && !path.is_empty()
        {
            if raw == path {
                return Some("Exact path attribute");
            }
            if raw.contains('\\')
                && raw
                    .replace('\\', "/")
                    .eq_ignore_ascii_case(&path.replace('\\', "/"))
            {
                return Some("Normalized Windows path");
            }
        }
    }
    if same_source && !name.is_empty() {
        if let Some(rename) = fields.get("rename")
            && rename
                .get("name")
                .and_then(|v| v.as_str())
                .is_some_and(|n| name.eq_ignore_ascii_case(n))
        {
            return match rename.get("role").and_then(|v| v.as_str()) {
                Some("old-name") => Some("Rename old name only · unpaired"),
                Some("new-name") => Some("Rename new name only · unpaired"),
                _ => Some("Rename name only · ambiguous"),
            };
        }
        if fields
            .get("original_name")
            .and_then(|v| v.as_str())
            .is_some_and(|n| name.eq_ignore_ascii_case(n))
        {
            return Some("Original filename only · verify path");
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn cross_source_links_keep_evidence_and_inference_separate() {
        use crate::{Config, CreateCase, CreateDataSource};
        let root = tempfile::tempdir().unwrap();
        let mut config = Config::for_data_dir(root.path().join("workspace"));
        config.technique_root =
            Some(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Correlation fixture".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap();
        let sources = ["alpha", "bravo"].map(|name| {
            let folder = root.path().join(name);
            std::fs::create_dir(&folder).unwrap();
            std::fs::write(folder.join("meeting.txt"), name).unwrap();
            core.create_source(
                &case.id,
                CreateDataSource {
                    name: Some(name.into()),
                    kind: "directory".into(),
                    path: folder.to_string_lossy().into_owned(),
                    technique_ids: Some(vec![]),
                    bitlocker_unlock: None,
                },
            )
            .unwrap()
            .id
        });
        let start = std::time::Instant::now();
        let files = loop {
            let page = core
                .list_files(
                    &case.id,
                    FileQuery {
                        kind: Some("file".into()),
                        ..Default::default()
                    },
                )
                .unwrap();
            if page.items.len() == 2 {
                break page.items;
            }
            assert!(start.elapsed().as_secs() < 15, "Source indexing timed out");
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        let file = files
            .iter()
            .find(|f| f.data_source_id == sources[0])
            .unwrap()
            .clone();
        let other = files
            .iter()
            .find(|f| f.data_source_id == sources[1])
            .unwrap();
        let history = run(
            &core,
            &Request {
                file: file.clone(),
                epoch: 1,
            },
        )
        .unwrap();
        let link = history
            .links
            .iter()
            .find(|l| l.label.contains("Same name and size"))
            .unwrap();
        assert!(
            link.inferred
                && link.reference.contains(&sources[1])
                && link.reference.contains(&other.id)
        );
        assert!(
            history
                .links
                .iter()
                .any(|l| l.label == "Modified" && !l.inferred && l.reference.contains(&file.id))
        );
        let mut foreign = other.clone();
        foreign.case_id = "different".into();
        assert!(relation(&file, &foreign).is_none());
        let source_list = core.list_sources(&case.id).unwrap();
        let mut window = Window::default();
        let request = window.start(file);
        window.selected = history.links.iter().position(|l| l.inferred);
        window.receive(request, Ok(history));
        for graph in [false, true] {
            window.graph = graph;
            egui::__run_test_ctx(|ctx| window.show(ctx, Some(&case.id), &source_list));
            assert!(window.open && window.selected.is_some());
        }
        let original = window.request.as_ref().unwrap().clone();
        let index = window.selected.unwrap();
        window.navigation = Some(Some(index));
        let next = window.navigate(Some(&case.id), &source_list).unwrap();
        assert_eq!(next.file.data_source_id, sources[1]);
        assert!(window.graph && window.selected.is_none());
        window.receive(original, Err("late response".into()));
        assert!(window.result.is_none());
        window.receive(next.clone(), run(&core, &next));
        window.navigation = Some(None);
        let back = window.navigate(Some(&case.id), &source_list).unwrap();
        assert_eq!(back.file.data_source_id, sources[0]);
        assert!(window.trail.is_empty());
        window.receive(back.clone(), run(&core, &back));
        let retained: Vec<_> = source_list
            .iter()
            .filter(|s| s.id == sources[0])
            .cloned()
            .collect();
        egui::__run_test_ctx(|ctx| window.show(ctx, Some(&case.id), &retained));
        assert!(matches!(window.result, Some(Err(_))) && window.selected.is_none());
        egui::__run_test_ctx(|ctx| window.show(ctx, Some("different"), &source_list));
        assert!(!window.open && window.request.is_none() && window.result.is_none());
    }
    fn forged_restricted_artifact(kind: &str) -> super::super::ArtifactRecord {
        super::super::ArtifactRecord {
            id: "PRIVATE-ARTIFACT-ID".into(),
            case_id: "fixture".into(),
            data_source_id: "PRIVATE-SOURCE-ID".into(),
            file_id: Some("PRIVATE-FILE-ID".into()),
            artifact_type: kind.into(),
            title: "PRIVATE-TITLE /Users/person/private".into(),
            value: "PRIVATE-VALUE /Users/person/private".into(),
            source: "/Users/person/PRIVATE-SOURCE-PATH".into(),
            timestamp: Some("2026-04-03T01:02:03+09:30".into()),
            domain: Some("PRIVATE-DOMAIN".into()),
            details: json!({"attributes": {
                "oldPath": "PRIVATE-OLD-PATH", "newPath": "PRIVATE-NEW-PATH",
                "event": "PRIVATE-EVENT", "logger_timezone": "PRIVATE-LOGGER-TIMEZONE",
                "local_path": "PRIVATE-LOCAL-PATH", "folder_id": "PRIVATE-FOLDER-ID"
            }}),
            parser_id: "PRIVATE-PARSER-ID".into(),
            parser_version: "PRIVATE-PARSER-VERSION".into(),
            provenance: json!({"logger_timezone": "PRIVATE-PROVENANCE-TIMEZONE"}),
        }
    }
    #[test]
    fn restricted_artifact_links_exclude_forged_private_fields_and_time() {
        for kind in [
            "cloud.onedrive_odl_record", "cloud.syncthing_configured_folder",
            "security.keepass2_recent_vault", "security.keepassxc_recent_vault",
            "cloud.dropbox_sync_root", "cloud.dropbox_sync_event",
            "app.teams_desktop_config", "app.zoom_qos_observation", "chat.opencode_log_event",
            "chat.telegram_log_lifecycle",
            "app.filezilla_server_config", "cloud.google_drive_sync_log_event",
            "cloud.megasync_log_level", "chat.mirc_log_session",
            "chat.cline_message_structure",
        ] {
            let artifact = forged_restricted_artifact(kind);
            for direct in [true, false] {
                let reason = if direct { "Indexed file reference" } else { "Path match only" };
                let link = artifact_link(&artifact, reason, direct);
                assert_eq!(link.inferred, !direct, "{kind}");
                assert_eq!(link.time, None, "{kind}");
                assert_eq!(link.label, format!("{kind} · {}", restricted_artifact_title(kind).unwrap()));
                assert!(link.reference.starts_with(reason), "{kind}");
                assert!(link.reference.contains(restricted_artifact_title(kind).unwrap()), "{kind}");
                assert!(link.reference.contains("Restricted assessment"), "{kind}");
                assert_eq!(link.record.as_deref(), Some(RESTRICTED_ARTIFACT_RECORD), "{kind}");
                let visible = format!("{}\n{}\n{}\n{}", link.label, link.reference,
                    link.time.as_deref().unwrap_or(""), link.record.as_deref().unwrap_or(""));
                for private in [
                    "PRIVATE-", "/Users/person/", "+09:30", "2026-04-03",
                    "logger_timezone", "oldPath", "newPath", "local_path",
                ] {
                    assert!(!visible.contains(private), "{kind} exposed {private} in link");
                }
            }
        }
    }
    #[test]
    fn opencode_biography_link_hides_even_valid_header_and_private_body() {
        let mut row = forged_restricted_artifact("chat.opencode_log_event");
        let id = "org.martyrdom.chat.opencode-log";
        row.parser_id = id.into();
        row.timestamp = Some("2026-07-06T21:08:22.134Z".into());
        row.provenance = json!({"parser":id, "techniqueId":id,
            "source":"opencode_v1_17_14_structured_log", "lineNumber":7,
            "byteOffset":142, "runId":"PRIVATE-RUN"});
        row.details = json!({"category":"chat", "sensitivity":"private",
            "attributes":{"level":"ERROR"}, "message":"PRIVATE-CREDENTIAL"});
        for direct in [true, false] {
            let link = artifact_link(&row, if direct { "Indexed file reference" } else { "Path match only" }, direct);
            assert_eq!(link.time, None);
            assert_eq!(link.inferred, !direct);
            assert_eq!(link.record.as_deref(), Some(RESTRICTED_ARTIFACT_RECORD));
            assert_eq!(link.label, "chat.opencode_log_event · OpenCode log header (experimental)");
            let shown = format!("{}\n{}\n{}", link.label, link.reference, link.record.unwrap());
            for private in ["PRIVATE", "2026-07-06", "runId", "lineNumber", "ERROR"] {
                assert!(!shown.contains(private), "OpenCode biography leaked {private}: {shown}");
            }
        }
    }

    #[test]
    fn cline_biography_link_never_exposes_content_or_infers_time() {
        let mut row = forged_restricted_artifact("chat.cline_message_structure");
        row.parser_id = "org.martyrdom.chat.cline-task-history".into();
        row.provenance = json!({"parser":row.parser_id, "techniqueId":row.parser_id,
            "source":"PRIVATE-TASK", "tool_name":"PRIVATE-TOOL"});
        row.details = json!({"category":"communications", "sensitivity":"private",
            "attributes":{"message_ordinal":1,"role":"assistant","text_blocks":2,
                "tool_use_blocks":1,"tool_result_blocks":1,"other_blocks":0},
            "content":"PRIVATE-CONTENT"});
        for direct in [true, false] {
            let link = artifact_link(&row, if direct { "Indexed file reference" } else { "Path match only" }, direct);
            assert_eq!(link.time, None);
            assert_eq!(link.inferred, !direct);
            assert_eq!(link.record.as_deref(), Some(RESTRICTED_ARTIFACT_RECORD));
            assert_eq!(link.label, "chat.cline_message_structure · Cline message structure (offline)");
            let shown = format!("{}\n{}\n{}", link.label, link.reference, link.record.unwrap());
            for private in ["PRIVATE", "/Users/person/", "+09:30", "2026-04-03", "message_ordinal"] {
                assert!(!shown.contains(private), "Cline link exposed {private}: {shown}");
            }
        }
    }

    #[test]
    fn mirc_biography_link_never_shows_private_channel_or_forces_utc_time() {
        let mut row = forged_restricted_artifact("chat.mirc_log_session");
        row.parser_id = "org.martyrdom.chat.mirc-logs".into();
        row.details["attributes"]["local_clock"] = json!("Thu Feb 29 01:02:03 2024");
        row.details["attributes"]["event_kind"] = json!("session_start");
        row.details["attributes"]["message"] = json!("PRIVATE-CHAT-BODY");
        row.details["attributes"]["identity"] = json!("PRIVATE-NICKNAME");
        for direct in [true, false] {
            let reason = if direct { "Indexed file reference" } else { "Path match only" };
            let link = artifact_link(&row, reason, direct);
            assert_eq!(link.time, None);
            assert_eq!(link.record.as_deref(), Some(RESTRICTED_ARTIFACT_RECORD));
            assert_eq!(link.label, "chat.mirc_log_session · mIRC historical session header");
            let shown = format!("{}\n{}\n{}", link.label, link.reference, link.record.unwrap());
            for private in ["PRIVATE", "/Users/person/", "+09:30", "2026-04-03", "Feb 29"] {
                assert!(!shown.contains(private), "mIRC link exposed {private}");
            }
        }
    }

    #[test]
    fn megasync_biography_link_does_not_infer_log_year_or_show_source() {
        let mut row = forged_restricted_artifact("cloud.megasync_log_level");
        row.parser_id = "org.martyrdom.cloud.megasync-logs".into();
        row.details["attributes"]["utc_clock"] = json!("02/29-23:59:59.999999");
        row.details["attributes"]["message"] = json!("PRIVATE-SYNC-SUCCESS-LIE");
        row.details["attributes"]["level"] = json!("WARN");
        for direct in [true, false] {
            let reason = if direct { "Indexed file reference" } else { "Path match only" };
            let link = artifact_link(&row, reason, direct);
            assert_eq!(link.time, None);
            assert_eq!(link.record.as_deref(), Some(RESTRICTED_ARTIFACT_RECORD));
            assert_eq!(link.label, "cloud.megasync_log_level · MEGAsync log level marker");
            let shown = format!("{}\n{}\n{}", link.label, link.reference, link.record.unwrap());
            for private in ["PRIVATE", "/Users/person/", "+09:30", "2026-04-03", "02/29-"] {
                assert!(!shown.contains(private), "MEGAsync link exposed {private}");
            }
        }
    }

    #[test]
    fn legacy_drive_log_biography_link_hides_message_and_offset_time() {
        let mut row = forged_restricted_artifact("cloud.google_drive_sync_log_event");
        row.parser_id = "org.martyrdom.cloud.google-drive-sync-log".into();
        row.details["attributes"]["message"] = json!("PRIVATE-LOG-BODY");
        row.details["attributes"]["code_filename"] = json!("PRIVATE-CODE.py");
        row.details["attributes"]["pid"] = json!("PRIVATE-PID");
        for direct in [true, false] {
            let reason = if direct { "Indexed file reference" } else { "Path match only" };
            let link = artifact_link(&row, reason, direct);
            assert_eq!(link.time, None);
            assert_eq!(link.record.as_deref(), Some(RESTRICTED_ARTIFACT_RECORD));
            assert_eq!(link.label, "cloud.google_drive_sync_log_event · Legacy Google Drive log event");
            let shown = format!("{}\n{}\n{}", link.label, link.reference, link.record.unwrap());
            for private in ["PRIVATE", "/Users/person/", "+09:30", "2026-04-03"] {
                assert!(!shown.contains(private), "legacy Drive link exposed {private}");
            }
        }
    }

    #[test]
    fn filezilla_biography_link_uses_static_setting_title_not_endpoint_or_forged_time() {
        let mut row = forged_restricted_artifact("app.filezilla_server_config");
        row.details["attributes"]["host"] = json!("PRIVATE-ENDPOINT");
        row.details["attributes"]["port"] = json!(22);
        row.details["attributes"]["password"] = json!("PRIVATE-PASSWORD");
        row.details["attributes"]["source_kind"] = json!("site_manager");
        row.details["attributes"]["assessment"] = json!("PRIVATE-FORGED-SUCCESS");
        for direct in [true, false] {
            let reason = if direct { "Indexed file reference" } else { "Path match only" };
            let link = artifact_link(&row, reason, direct);
            assert_eq!(link.time, None);
            assert_eq!(link.record.as_deref(), Some(RESTRICTED_ARTIFACT_RECORD));
            assert_eq!(link.label, "app.filezilla_server_config · FileZilla saved server setting");
            let shown = format!("{}\n{}\n{}", link.label, link.reference, link.record.unwrap());
            for private in ["PRIVATE", "/Users/person/", "+09:30", "2026-04-03"] {
                assert!(!shown.contains(private), "FileZilla link exposed {private}");
            }
        }
    }

    #[test]
    fn skype_classic_links_hide_body_profile_ids_and_forged_time() {
        let mut row = forged_restricted_artifact("chat.message");
        row.parser_id = "org.martyrdom.chat.skype-classic".into();
        row.details["attributes"]["service"] = json!("skype_classic");
        row.details["attributes"]["body"] = json!("PRIVATE-CHAT-BODY");
        row.details["attributes"]["author"] = json!("PRIVATE-AUTHOR");
        row.details["attributes"]["conversation_id"] = json!("PRIVATE-CONVERSATION");
        for direct in [true, false] {
            let reason = if direct { "Indexed file reference" } else { "Path match only" };
            let link = artifact_link(&row, reason, direct);
            assert_eq!(link.inferred, !direct);
            assert_eq!(link.time, None);
            assert_eq!(link.record.as_deref(), Some(RESTRICTED_ARTIFACT_RECORD));
            assert_eq!(link.label, "chat.message · Skype classic message (offline snapshot)");
            let shown = format!("{}\n{}\n{}", link.label, link.reference,
                link.record.as_deref().unwrap());
            for private in ["PRIVATE", "person", "/Users/", "+09:30", "2026-04-03"] {
                assert!(!shown.contains(private), "Skype link exposed {private}");
            }
        }
        // A different chat.message worker must not inherit Skype's policy.
        row.parser_id = "other-chat-worker".into();
        row.details["attributes"]["service"] = json!("other_chat");
        assert!(artifact_link(&row, "Indexed file reference", true).time.is_some());
    }

    #[test]
    fn ordinary_artifact_links_keep_shared_record_projection() {
        let artifact = forged_restricted_artifact("os.other_record");
        let link = artifact_link(&artifact, "Indexed file reference", true);
        assert_eq!(link.record, Some(artifact_record(&artifact)));
        assert!(link.reference.contains(&artifact.data_source_id));
        assert_eq!(link.time, artifact.timestamp);
    }
    #[test]
    fn orders_by_instant_without_guessing_a_zone() {
        let first = time_key(Some("2026-04-03T01:00:00+03:00"));
        assert_eq!(first, time_key(Some("2026-04-02T22:00:00Z")));
        assert!(first < time_key(Some("2026-04-02T22:00:00.001Z")));
        assert!(first < time_key(Some("2026-04-02T23:00:00Z")));
        assert!(first < time_key(Some("2026-01-01 01:00:00")));
        assert!(time_key(Some("unknown")) < time_key(None));
    }
    #[test]
    fn nested_recycle_metadata_and_unpaired_rename() {
        let recycle = json!({"attributes":{"original_path":"C:\\Docs\\Note.txt", "original_name":"Note.txt"}});
        assert_eq!(
            inferred_match("c:/docs/note.txt", "note.txt", true, &recycle),
            Some("Normalized Windows path")
        );
        assert_eq!(
            inferred_match("elsewhere", "note.txt", false, &recycle),
            None
        );
        let rename = json!({"rename":{"role":"old-name","name":"Note.txt","paired":false}});
        assert_eq!(
            inferred_match("elsewhere", "note.txt", true, &rename),
            Some("Rename old name only · unpaired")
        );
        assert_eq!(
            inferred_match("elsewhere", "different", true, &rename),
            None
        );
        assert_eq!(
            inferred_match("elsewhere", "note.txt", false, &rename),
            None
        );
    }
}
fn reference(f: &FileRecord) -> String {
    format!(
        "Source {} · file {}\n{}\nAllocation: {} · digest: {}",
        f.data_source_id,
        f.id,
        short(&f.path),
        f.allocation,
        f.hash.as_deref().unwrap_or("not reported")
    )
}

// Biography links are a separate display surface from the artifact table.
// Never derive a restricted link's title, reference or time from imported
// artifact fields: even apparently harmless fields may be forged with paths,
// account IDs or a logger's private timezone. Keep these titles static.
fn restricted_artifact_title(kind: &str) -> Option<&'static str> {
    match kind {
        "cloud.onedrive_odl_record" => Some("OneDrive log code event"),
        "cloud.google_drive_sync_log_event" => Some("Legacy Google Drive log event"),
        "cloud.megasync_log_level" => Some("MEGAsync log level marker"),
        "chat.mirc_log_session" => Some("mIRC historical session header"),
        "chat.cline_message_structure" => Some("Cline message structure (offline)"),
        "cloud.syncthing_configured_folder" => Some("Syncthing folder declaration"),
        "security.keepass2_recent_vault" => Some("KeePass 2 recent vault reference"),
        "security.keepassxc_recent_vault" => Some("Last-active KeePassXC vault"),
        "cloud.dropbox_sync_root" => Some("Dropbox sync root"),
        "cloud.dropbox_sync_event" => Some("Dropbox sync event"),
        "app.teams_desktop_config" => Some("Classic Teams desktop settings"),
        "app.zoom_qos_observation" => Some("Zoom QoS sample (experimental)"),
        "chat.opencode_log_event" => Some("OpenCode log header (experimental)"),
        "app.filezilla_server_config" => Some("FileZilla saved server setting"),
        "chat.telegram_log_lifecycle" => Some("Telegram log lifecycle"),
        _ => None,
    }
}

const RESTRICTED_ARTIFACT_RECORD: &str =
    "Restricted artifact metadata hidden in file biography; inspect the case artifact in its dedicated view.";

fn artifact_link(a: &super::ArtifactRecord, reason: &str, direct: bool) -> Link {
    // chat.message is shared by other parsers. Restrict only the legacy Skype
    // worker/service; never interpolate its private body, identity, provenance,
    // source path, IDs or forged time into a separate file-biography link.
    let title = if super::artifact_display::skype_classic_row(a) {
        Some("Skype classic message (offline snapshot)")
    } else {
        restricted_artifact_title(&a.artifact_type)
    };
    if let Some(title) = title {
        return Link {
            target: None,
            record: Some(RESTRICTED_ARTIFACT_RECORD.into()),
            time: None,
            label: format!("{} · {title}", a.artifact_type),
            inferred: !direct,
            reference: format!("{reason} · {title} · Restricted assessment; private artifact metadata hidden"),
        };
    }
    let mut detail = String::new();
    if let Some(fields) = attributes(&a.details).as_object() {
        for key in [
            "oldPath", "newPath", "oldName", "newName", "originalPath", "original_path",
            "original_name", "original_size", "deletedAt", "deletion_time", "reason",
            "action", "event", "application", "latitude", "longitude", "deviceName",
        ] {
            if let Some(v) = fields.get(key)
                && (v.is_string() || v.is_number())
            {
                detail.push_str(&format!("\n{key}: {}", short(&v.to_string())));
            }
        }
    }
    let title = super::artifact_display::table_title(a);
    let value = super::artifact_display::table_value(a);
    Link {
        target: None,
        record: Some(artifact_record(a)),
        time: a.timestamp.clone(),
        label: format!("{} · {}", a.artifact_type, short(title)),
        inferred: !direct,
        reference: format!(
            "{reason} · source {} · artifact {}\n{} · {} {}\n{}{}",
            a.data_source_id,
            a.id,
            short(&a.source),
            a.parser_id,
            a.parser_version,
            short(value),
            detail
        ),
    }
}

pub fn run(core: &NativeCore, req: &Request) -> Result<History> {
    let file = &req.file;
    let mut history = History::default();
    for (label, stamp) in [
        ("Created", &file.created_at),
        ("Modified", &file.modified_at),
        ("Accessed", &file.accessed_at),
    ] {
        if stamp.is_some() {
            history.links.push(Link {
                time: stamp.clone(),
                label: label.into(),
                reference: reference(file),
                inferred: false,
                record: None,
                target: None,
            });
        }
    }
    let mut cursor = None;
    for _ in 0..100 {
        let page = core
            .list_artifacts(
                &file.case_id,
                ArtifactQuery {
                    cursor: cursor.take(),
                    limit: Some(250),
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
        for a in page.items {
            if a.case_id != file.case_id {
                return Err("Artifact scope changed".into());
            }
            history.scanned[0] += 1;
            let direct =
                a.file_id.as_ref() == Some(&file.id) && a.data_source_id == file.data_source_id;
            // Private Skype messages, FileZilla settings, Drive and MEGAsync
            // logs, and mIRC session headers carry arbitrary paths/imported
            // fields, not correlation claims. Trust only direct file IDs.
            if !direct && (super::artifact_display::skype_classic_row(&a)
                || super::artifact_display::filezilla_client_row(&a)
                || super::artifact_display::google_drive_sync_log_row(&a)
                || super::artifact_display::megasync_log_row(&a)
                || super::artifact_display::mirc_log_row(&a)
                || super::artifact_display::cline_task_history_row(&a)
                || super::artifact_display::zoom_qos_row(&a)
                || super::artifact_display::opencode_log_row(&a)) {
                continue;
            }
            let reason = if direct {
                "Indexed file reference"
            } else if !file.path.is_empty() && (a.value == file.path || a.source == file.path) {
                "Path match only"
            } else if let Some(reason) = inferred_match(
                &file.path,
                &file.name,
                a.data_source_id == file.data_source_id,
                &a.details,
            ) {
                reason
            } else {
                continue;
            };
            if history.links.len() >= 1500 {
                history.partial = true;
                break;
            }
            history.linked_sources.insert(a.data_source_id.clone());
            history.links.push(artifact_link(&a, reason, direct));
        }
        cursor = page.next_cursor;
        if cursor.is_none() || history.partial {
            break;
        }
    }
    history.partial |= cursor.is_some();
    cursor = None;
    for _ in 0..100 {
        let page = core
            .list_files(
                &file.case_id,
                FileQuery {
                    cursor: cursor.take(),
                    limit: Some(500),
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
        for other in page.items {
            history.scanned[1] += 1;
            if let Some((reason, inferred)) = relation(file, &other) {
                if history.links.len() >= 2000 {
                    history.partial = true;
                    break;
                }
                history.linked_sources.insert(other.data_source_id.clone());
                history.links.push(Link {
                    time: None,
                    label: format!("{reason} · {}", short(&other.name)),
                    reference: reference(&other),
                    inferred,
                    record: None,
                    target: Some(Box::new(other)),
                });
            }
        }
        cursor = page.next_cursor;
        if cursor.is_none() || history.links.len() >= 2000 {
            break;
        }
    }
    history.partial |= cursor.is_some();
    history
        .links
        .sort_by_cached_key(|l| time_key(l.time.as_deref()));
    Ok(history)
}

#[derive(Default)]
pub struct Window {
    pub open: bool,
    epoch: u64,
    request: Option<Request>,
    result: Option<Result<History>>,
    graph: bool,
    inferred: bool,
    page: usize,
    selected: Option<usize>,
    filter: String,
    trail: Vec<FileRecord>,
    navigation: Option<Option<usize>>,
    checked_sources: Option<(u64, Vec<(String, String)>)>,
    cached_hits_key: Option<(u64, bool, String)>,
    cached_hits: Vec<usize>,
}
impl Window {
    pub fn start(&mut self, file: FileRecord) -> Request {
        let epoch = self.epoch.wrapping_add(1);
        let r = Request { file, epoch };
        *self = Self {
            open: true,
            epoch,
            request: Some(r.clone()),
            inferred: true,
            ..Default::default()
        };
        r
    }
    pub fn navigate(
        &mut self,
        case: Option<&str>,
        sources: &[super::DataSourceRecord],
    ) -> Option<Request> {
        let action = self.navigation.take()?;
        let current = &self.request.as_ref()?.file;
        let available = |f: &FileRecord| {
            case == Some(f.case_id.as_str())
                && sources
                    .iter()
                    .any(|s| s.case_id == f.case_id && s.id == f.data_source_id)
        };
        if !available(current) {
            return None;
        }
        self.trail.retain(available);
        let next = if let Some(i) = action {
            let link = self.result.as_ref()?.as_ref().ok()?.links.get(i)?;
            if link.inferred && !self.inferred {
                return None;
            }
            let file = link.target.as_deref()?;
            if !available(file) {
                return None;
            }
            if self.trail.len() == 32 {
                self.trail.remove(0);
            }
            self.trail.push(current.clone());
            file.clone()
        } else {
            self.trail.pop()?
        };
        let trail = std::mem::take(&mut self.trail);
        let (graph, inferred) = (self.graph, self.inferred);
        let request = self.start(next);
        self.trail = trail;
        self.graph = graph;
        self.inferred = inferred;
        Some(request)
    }
    pub fn receive(&mut self, r: Request, result: Result<History>) {
        if self.epoch == r.epoch && self.request.is_some() {
            self.result = Some(result);
            self.checked_sources = None;
            self.cached_hits_key = None;
            self.cached_hits.clear();
        }
    }
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        case: Option<&str>,
        sources: &[super::DataSourceRecord],
    ) {
        let Some(req) = &self.request else { return };
        let f = &req.file;
        if case != Some(f.case_id.as_str())
            || !sources
                .iter()
                .any(|s| s.case_id == f.case_id && s.id == f.data_source_id)
        {
            *self = Self {
                epoch: self.epoch.wrapping_add(1),
                ..Default::default()
            };
            return;
        }
        if !self.open {
            return;
        }
        if let Some(Ok(history)) = &self.result {
            let sources_checked = self.checked_sources.as_ref().is_some_and(|(ep, prev)| {
                *ep == self.epoch
                    && prev.len() == sources.len()
                    && prev
                        .iter()
                        .zip(sources.iter())
                        .all(|((c, id), s)| c == &s.case_id && id == &s.id)
            });
            if !sources_checked {
                let available: std::collections::HashSet<_> = sources
                    .iter()
                    .filter(|s| s.case_id == f.case_id)
                    .map(|s| s.id.as_str())
                    .collect();
                if history
                    .linked_sources
                    .iter()
                    .any(|id| !available.contains(id.as_str()))
                {
                    self.result = Some(Err("A linked source is no longer available. Reopen file history to refresh the graph.".into()));
                    self.selected = None;
                    self.cached_hits_key = None;
                    self.cached_hits.clear();
                } else {
                    self.checked_sources = Some((
                        self.epoch,
                        sources
                            .iter()
                            .map(|s| (s.case_id.clone(), s.id.clone()))
                            .collect(),
                    ));
                }
            }
        }
        let bounds = ctx.content_rect().shrink(12.);
        let size = egui::vec2(800., 580.).min(bounds.size());
        egui::Window::new("File biography & evidence graph")
            .default_rect(egui::Rect::from_center_size(bounds.center(), size))
            .min_size(egui::vec2(480., 280.).min(bounds.size()))
            .constrain_to(bounds).max_size(bounds.size()).vscroll(true).open(&mut self.open).show(ctx,|ui|{
            if !self.trail.is_empty() && ui.button("Back to previous file").clicked() {
                self.navigation = Some(None);
            }
            let display_name = crate::display_file_name(&f.name).replace(['\r', '\n'], " ");
            ui.add(egui::Label::new(egui::RichText::new(&display_name).heading()).truncate())
                .on_hover_text(&f.name);
            ui.add(egui::Label::new(short(&f.path).replace(['\r', '\n'], " ")).truncate())
                .on_hover_text(&f.path);
            let metadata = format!("Allocation: {} · digest: {}", f.allocation, f.hash.as_deref().unwrap_or("not reported"));
            ui.add(egui::Label::new(&metadata).truncate()).on_hover_text(reference(f));
            let h=match &self.result {None=>{ui.spinner();return;},Some(Err(e))=>{ui.label(e);return;},Some(Ok(h))=>h};
            ui.label(format!("{} · {} and {} scanned",
                crate::count_label(h.links.len() as u64, "linked record"),
                crate::count_label(h.scanned[0] as u64, "artifact"),
                crate::count_label(h.scanned[1] as u64, "file")));
            if h.partial {ui.colored_label(ui.visuals().warn_fg_color,"Partial results · scan or relationship limit reached");}
            let ordering = "Sorted by instant, then unrecognized and missing times. Original offsets shown.";
            if bounds.height() < 420. {
                ui.weak("Linked events may describe the artifact rather than the file.").on_hover_text(ordering);
            } else {
                ui.weak(format!("{ordering} Linked events may describe the artifact rather than the file."));
            }
            let search_width = (ui.available_width() - 327.).clamp(126., 280.);
            ui.horizontal_wrapped(|ui|{
                ui.selectable_value(&mut self.graph,false,"History");ui.selectable_value(&mut self.graph,true,"Evidence graph");
                if ui.checkbox(&mut self.inferred,"Include inferred links").changed() {self.page=0;self.selected=None;}
                if ui.add(egui::TextEdit::singleline(&mut self.filter).desired_width(search_width).hint_text("Find event or reference")).changed(){self.page=0;self.selected=None;}
            });
            let needs_hits = self
                .cached_hits_key
                .as_ref()
                .is_none_or(|(ep, inf, filt)| {
                    *ep != self.epoch || *inf != self.inferred || *filt != self.filter
                });
            if needs_hits {
                let q = self.filter.to_lowercase();
                self.cached_hits.clear();
                self.cached_hits.extend(h.links.iter().enumerate().filter_map(|(idx, l)| {
                    ((self.inferred || !l.inferred)
                        && (q.is_empty()
                            || l.label.to_lowercase().contains(&q)
                            || l.reference.to_lowercase().contains(&q)))
                        .then_some(idx)
                }));
                self.cached_hits_key = Some((self.epoch, self.inferred, self.filter.clone()));
            }
            let hits = &self.cached_hits;
            ui.horizontal_wrapped(|ui|{
                if self.page>0 && ui.button("Previous").clicked(){self.page-=1;self.selected=None;}
                ui.label(format!("Page {} · {}", self.page + 1, crate::count_label(hits.len() as u64, "result")));
                if hits.len()>(self.page+1)*8 && ui.button("Next").clicked(){self.page+=1;self.selected=None;}
            });
            crate::theme::tool_results(ui, "biography-results", |ui|{
                if hits.is_empty() {
                    if h.links.is_empty() {
                        ui.weak("No linked records found in this scan.");
                    } else {
                        ui.horizontal_wrapped(|ui| {
                            ui.weak("No records match these filters.");
                            if ui.button("Reset filters").clicked() {
                                self.filter.clear();
                                self.inferred = true;
                                self.page = 0;
                                self.selected = None;
                            }
                        });
                    }
                    return;
                }
                let mut nodes=vec![];
                let root = if self.graph {
                    Some(ui.horizontal(|ui| {
                        let (dot, _) = ui.allocate_exact_size(egui::vec2(12., 12.), egui::Sense::hover());
                        ui.painter().circle_filled(dot.center(), 3.5, ui.visuals().hyperlink_color);
                        ui.add(egui::Label::new(egui::RichText::new(&display_name).strong()).truncate()).on_hover_text(&f.name);
                        dot.center()
                    }).inner)
                } else { None };
                for &i in hits.iter().skip(self.page*8).take(8) {
                    let link = &h.links[i];
                    let label=if link.inferred {"Inferred"} else {"Recorded"};
                    let time=link.time.as_deref().unwrap_or("Undated");
                    ui.horizontal(|ui|{
                        if self.graph {ui.add_space(32.);}
                        let row = egui::Button::selectable(self.selected == Some(i), format!("{time} · {label} · {}", link.label)).wrap();
                        let response = ui.add(row);
                        nodes.push(response.rect.left_center());
                        if response.clicked(){self.selected=Some(i);}
                    });
                }
                if let Some(r)=root {
                    for p in nodes {ui.painter().line(vec![r,egui::pos2(r.x,p.y),p],egui::Stroke::new(1.,ui.visuals().hyperlink_color));}
                }
                if let Some(i)=self.selected {
                    let link=&h.links[i];
                    ui.separator();ui.strong("Supporting record");ui.monospace(&link.reference);
                    if let Some(record)=&link.record {
                        egui::CollapsingHeader::new("Indexed artifact & provenance").id_salt((&f.id,i)).show(ui,|ui|{
                            ui.monospace(record);
                        });
                    }
                    if link.target.is_some() && ui.button("Explore linked file").clicked() {
                        self.navigation = Some(Some(i));
                    }
                }
            });
        });
    }
}
