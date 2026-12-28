//! Allowlisted projections only: titles, values, commands, event data and payloads
//! can contain credentials, even when the artifact itself isn't a secret type.
use super::{ArtifactRecord, Value, candidate_is_sensitive, schema, text};

pub(super) fn columns(kind: &str) -> Option<[(&'static str, &'static str); 4]> {
    let (item, context, origin) = match kind {
        "os.event_log_record" => ("Event ID", "Provider", "Computer"),
        "os.logon_event" | "os.rdp_session" => ("Account", "Action", "Remote address"),
        "os.device_connection" => ("Device", "Action", "Computer"),
        "os.system_time_change" => ("Computer", "Account", "Provider"),
        "os.account" => ("Account", "Value / action", "Source path"),
        "os.timeline_activity" => ("Application", "Activity type", "Status"),
        "os.user_access_logging" => ("Client row", "Total accesses", "SUM table"),
        "os.application_usage" | "os.resource_usage" | "os.network_usage" => {
            ("Application", "User SID", "SRUM table")
        }
        "os.program_execution" => ("Program", "Evidence", "User / computer"),
        "os.program_presence" => ("Program", "Inventory evidence", "Publisher"),
        "os.autorun_entry" => ("Startup entry", "Scope", "Evidence"),
        "os.scheduled_task" => ("Task", "Action type", "Enabled"),
        "os.application_mru" => ("Application", "Recent item", "Profile"),
        "os.prefetch_execution" => ("Executable", "Path", "Prefetch hash"),
        "os.deleted_item" => ("Deleted item", "Original path", "Payload state"),
        "fs.mft_record" => {
            return Some([
                ("Path / Filename", ""),
                ("File reference", ""),
                ("Allocation", ""),
                ("SI modified", "timestamp"),
            ]);
        }
        "fs.usn_record" => ("Filename", "First reason", "USN"),
        _ => return None,
    };
    Some(schema(item, context, origin, "Timestamp"))
}

fn safe<'a>(row: &ArtifactRecord, v: &'a Value) -> Option<&'a str> {
    let s = text(v.as_str()?)?;
    if s.bytes().any(|b| b.is_ascii_control()) || candidate_is_sensitive(row, s) {
        return None;
    }
    Some(s)
}

fn evidence(raw: &str) -> &str {
    match raw {
        "amcache_inventory_application" => "Amcache application",
        "amcache_program_legacy" => "Amcache legacy program",
        "amcache_inventory_application_file" => "Amcache file",
        "amcache_file_entry_legacy" => "Amcache legacy file",
        "shimcache_appcompatcache" => "Shimcache",
        "background_activity_manager" => "BAM",
        "desktop_activity_moderator" => "DAM",
        "prefetch" => "Prefetch",
        "pca_app_launch_dic" => "PCA AppLaunchDic",
        "pca_general_db" => "PCA GeneralDb",
        "process_created" => "Process creation",
        "successful_logon" => "Successful logon",
        "session_logon" => "Session logon",
        "session_disconnected" => "Session disconnected",
        "session_reconnected" => "Session reconnected",
        other => other,
    }
}

pub(super) fn cells(row: &ArtifactRecord) -> Option<[&str; 4]> {
    let a = &row.details["attributes"];
    let field = |keys: &[&str]| keys.iter().find_map(|k| safe(row, &a[*k])).unwrap_or("");
    let account = || {
        field(&[
            "target_user_name",
            "subject_user_name",
            "target_user_sid",
            "subject_user_sid",
        ])
    };
    let action = || evidence(field(&["action", "event_id"]));
    let evtx = || {
        a.get("event_record_id").is_some()
            || a.get("event_id").is_some()
            || row.parser_id == "org.martyrdom.windows.event-logs"
    };
    let time = row.timestamp.as_deref().unwrap_or("");
    let (item, context, origin) = match row.artifact_type.as_str() {
        "os.event_log_record" => (
            field(&["event_id"]),
            field(&["provider", "channel"]),
            field(&["computer"]),
        ),
        "os.logon_event" | "os.rdp_session" => (
            account(),
            action(),
            field(&["source_ip", "workstation_name"]),
        ),
        "os.device_connection" => (
            field(&["device_description", "device_instance_id", "device_id"]),
            action(),
            field(&["computer"]),
        ),
        "os.system_time_change" => (field(&["computer"]), account(), field(&["provider"])),
        // Account and service are also emitted by other OS techniques.
        "os.account" if evtx() => (account(), action(), row.source.as_str()),
        "os.service"
            if evtx()
                || a.get("service_name").is_some()
                || row.parser_id == "org.martyrdom.windows.execution" =>
        {
            let manager = if evtx() {
                "Event log"
            } else {
                "Windows registry"
            };
            return Some([
                field(&["service_name"]),
                field(&["display_name", "action", "start_type"]),
                manager,
                &row.source,
            ]);
        }
        "os.timeline_activity" => (
            field(&["application_id", "activity_id"]),
            field(&["activity_type"]),
            field(&["activity_status"]),
        ),
        "os.user_access_logging" => (
            field(&["source_row_id"]),
            field(&["total_accesses"]),
            field(&["source_table"]),
        ),
        "os.application_usage" | "os.resource_usage" | "os.network_usage" => (
            field(&["application_id", "application_id_index"]),
            field(&["user_sid"]),
            field(&["source_table"]),
        ),
        "os.program_execution" => {
            let kind = if a.get("value_name_rot13").is_some() {
                "UserAssist"
            } else {
                evidence(field(&[
                    "evidence_kind",
                    "source_artifact",
                    "action",
                    "provider",
                ]))
            };
            (
                field(&[
                    "process_path",
                    "executable_name",
                    "executableName",
                    "executable_path",
                    "executablePath",
                    "path",
                    "program",
                ]),
                kind,
                field(&[
                    "subject_user_name",
                    "target_user_name",
                    "profile_name",
                    "user_sid",
                    "computer",
                    "vendor",
                ]),
            )
        }
        "os.program_presence" => (
            field(&["name", "file_name", "path", "product_name"]),
            evidence(field(&["evidence_kind", "hive"])),
            field(&["publisher"]),
        ),
        "os.autorun_entry" => (
            field(&["entry_name"]),
            field(&["autorun_scope"]),
            field(&["evidence_kind"]),
        ),
        "os.scheduled_task" => (
            field(&["task_path"]),
            safe(row, &a["actions"][0]["action_type"]).unwrap_or(""),
            field(&["enabled"]),
        ),
        "os.application_mru" => (
            field(&["application"]),
            field(&["item"]),
            field(&["profile_name", "user_sid"]),
        ),
        "os.prefetch_execution" => (
            field(&["executableName", "program"]),
            field(&["executablePath"]),
            field(&["prefetchHash"]),
        ),
        "os.deleted_item" => (
            field(&["original_name", "original_path"]),
            field(&["original_path"]),
            field(&["payload_state"]),
        ),
        "fs.mft_record" => {
            let full_path = safe(row, &a["fullPath"]);
            let filename = full_path.or_else(|| {
                a["fileNames"]
                    .as_array()
                    .and_then(|names| names.iter().find_map(|name| safe(row, &name["filename"])))
            });
            let allocation = match a["inUse"].as_bool() {
                Some(true) => "In use",
                Some(false) => "Not in use",
                None => "",
            };
            let modified = &a["standardInformation"]["timestamps"]["modified"];
            return Some([
                filename.unwrap_or("Unnamed record"),
                safe(row, &a["fileReference"]["raw"]).unwrap_or(""),
                allocation,
                safe(row, &modified["utc"]).unwrap_or(time),
            ]);
        }
        "fs.usn_record" => (
            field(&["filename"]),
            safe(row, &a["reason"]["flags"][0])
                .or_else(|| safe(row, &a["reason"]["rawHex"]))
                .unwrap_or(""),
            field(&["usn"]),
        ),
        _ => return None,
    };
    Some([item, context, origin, time])
}

fn mft_times(row: &ArtifactRecord, lines: &mut Vec<String>, prefix: &str, times: &Value) {
    for (label, key) in [
        ("created", "created"),
        ("modified", "modified"),
        ("MFT changed", "mftChanged"),
        ("accessed", "accessed"),
    ] {
        let stamp = &times[key];
        if let Some(utc) = safe(row, &stamp["utc"]) {
            lines.push(format!("{prefix} {label}: {utc}"));
        } else if let Some(raw) = safe(row, &stamp["filetime"]).and_then(|s| s.parse::<u64>().ok())
        {
            lines.push(format!("{prefix} {label} (FILETIME): {raw}"));
        }
    }
}

fn mft_details(row: &ArtifactRecord) -> Vec<String> {
    let a = &row.details["attributes"];
    let mut lines = Vec::new();
    for (label, value) in [
        ("Record number", &a["fileReference"]["recordNumber"]),
        ("Sequence number", &a["fileReference"]["sequenceNumber"]),
        ("Record index", &a["recordIndex"]),
        ("Record offset", &a["recordOffset"]),
        ("Record length (bytes)", &a["recordLength"]),
        ("Used bytes", &a["usedBytes"]),
        ("Link count", &a["linkCount"]),
        ("Flags", &a["flags"]),
        ("In use", &a["inUse"]),
        ("Directory", &a["isDirectory"]),
    ] {
        if value.is_u64() || value.is_boolean() {
            lines.push(format!("{label}: {value}"));
        }
    }
    mft_times(
        row,
        &mut lines,
        "SI",
        &a["standardInformation"]["timestamps"],
    );
    if let Some(names) = a["fileNames"].as_array() {
        for (index, entry) in names.iter().enumerate() {
            let prefix = format!("FN {}", index + 1);
            if let Some(name) = safe(row, &entry["filename"]) {
                lines.push(format!("{prefix} filename: {name}"));
            }
            let parent = &entry["parentFileReference"];
            for (label, value) in [
                ("namespace", &entry["namespace"]),
                ("parent record", &parent["recordNumber"]),
                ("parent sequence", &parent["sequenceNumber"]),
            ] {
                if let Some(number) = value.as_u64() {
                    lines.push(format!("{prefix} {label}: {number}"));
                }
            }
            if let Some(raw) = safe(row, &parent["raw"]) {
                lines.push(format!("{prefix} parent reference: {raw}"));
            }
            mft_times(row, &mut lines, &prefix, &entry["timestamps"]);
        }
    }
    lines
}

// Use the same narrow projection for the inspector and indexed record preview.
// JSON numbers (including zero) cannot be returned by the borrowed cells API.
pub(super) fn summary(row: &ArtifactRecord) -> Option<Vec<String>> {
    if row.artifact_type == "fs.mft_record" {
        return Some(mft_details(row));
    }
    let values = cells(row)?;
    let a = &row.details["attributes"];
    let mut lines = Vec::new();
    for ((label, key), value) in super::columns(&row.artifact_type).into_iter().zip(values) {
        if key != "source" && !value.is_empty() {
            lines.push(format!("{label}: {value}"));
        }
    }
    let kind = row.artifact_type.as_str();
    let extra: &[(&str, &str)] = match kind {
        "os.user_access_logging" => &[],
        "os.timeline_activity" => &[
            ("Activity ID", "activity_id"),
            ("Device", "platform_device_id"),
            ("Table", "source_table"),
            ("Row", "source_row_id"),
            ("Payload bytes", "payload_bytes"),
        ],
        "os.application_usage" | "os.resource_usage" | "os.network_usage" => {
            lines.push("SRUM accounting does not prove execution.".into());
            &[
                ("Row", "source_row_id"),
                ("Application index", "application_id_index"),
                ("User index", "user_id_index"),
                ("Bytes sent", "bytes_sent"),
                ("Bytes received", "bytes_received"),
                ("Connected time", "connected_time"),
                ("Foreground cycles", "foreground_cycle_time"),
                ("Background cycles", "background_cycle_time"),
                ("Foreground bytes read", "foreground_bytes_read"),
                ("Background bytes read", "background_bytes_read"),
                ("Total energy", "total_energy"),
            ]
        }
        "os.program_presence" => {
            lines.push("Inventory evidence does not prove execution.".into());
            &[
                ("Path", "path"),
                ("Root directory", "root_directory"),
                ("Product", "product_name"),
                ("Version", "version"),
                ("File version", "file_version"),
                ("SHA-1", "sha1"),
                ("Size (bytes)", "size"),
                ("Time basis", "timestamp_scope"),
            ]
        }
        "os.program_execution" if a.get("event_id").is_none() => &[
            ("Executable name", "executable_name"),
            ("Executable path", "executable_path"),
            ("Executable path", "executablePath"),
            ("Source artifact", "source_artifact"),
            ("Product name", "product_name"),
            ("Vendor", "vendor"),
            ("File version", "file_version"),
            ("Exit message", "exit_message"),
            ("Run count", "run_count"),
            ("Prefetch hash", "prefetchHash"),
            ("User SID", "user_sid"),
        ],
        "os.prefetch_execution" => &[
            ("Run count", "runCount"),
            ("Format version", "formatVersion"),
            ("Path basis", "executablePathBasis"),
        ],
        "os.autorun_entry" | "os.application_mru" => &[
            ("Registry key", "registry_key"),
            ("User SID", "user_sid"),
            ("Time basis", "timestamp_scope"),
        ],
        "os.scheduled_task" => &[
            ("Author", "author"),
            ("Registration date", "registration_date"),
        ],
        "os.service" if a.get("event_id").is_none() => &[
            ("Start type", "start_type"),
            ("Service account", "service_account"),
            ("Control set", "control_set"),
        ],
        "os.deleted_item" => &[
            ("Original size (bytes)", "original_size_bytes"),
            ("Recycle Bin SID", "recycle_bin_sid"),
            ("Metadata file", "recycle_metadata_name"),
            ("Content recovered", "content_recovered"),
        ],
        "fs.usn_record" => {
            lines.push(
                "Journal basename only; reason flags do not indicate current file state.".into(),
            );
            if let Some(flags) = a["reason"]["flags"].as_array() {
                for flag in flags.iter().skip(1).filter_map(|v| safe(row, v)) {
                    lines.push(format!("Additional reason: {flag}"));
                }
            }
            for (label, key) in [
                ("File reference", "fileReference"),
                ("Parent reference", "parentFileReference"),
            ] {
                if let Some(id) = safe(row, &a[key]["rawHex"])
                    .or_else(|| safe(row, &a[key]["rawLittleEndianHex"]))
                {
                    lines.push(format!("{label}: {id}"));
                }
            }
            &[("Security ID", "securityId")]
        }
        _ => &[
            ("Event ID", "event_id"),
            ("Record ID", "event_record_id"),
            ("Channel", "channel"),
            ("Provider", "provider"),
            ("Computer", "computer"),
            ("Action", "action"),
            ("Subject", "subject_user_name"),
            ("Target", "target_user_name"),
            ("Logon type", "logon_type"),
            ("Session ID", "session_id"),
            ("Process ID", "process_id"),
            ("Parent process", "parent_process_path"),
            ("Service account", "service_account"),
            ("Device instance", "device_instance_id"),
        ],
    };
    for &(label, key) in extra {
        let value = &a[key];
        if let Some(s) = safe(row, value) {
            if !values.contains(&s) {
                lines.push(format!("{label}: {s}"));
            }
        } else if value.is_number() || value.is_boolean() {
            lines.push(format!("{label}: {value}"));
        }
    }
    Some(lines)
}

#[cfg(test)]
mod tests {
    use super::super::{ArtifactRecord, cells, columns, redacted_record, table_title, table_value};
    use serde_json::{Value, json};

    fn row(kind: &str, attributes: Value) -> ArtifactRecord {
        ArtifactRecord {
            id: "id".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            file_id: None,
            artifact_type: kind.into(),
            title: "hidden-marker".into(),
            value: "hidden-marker".into(),
            source: "fixture".into(),
            timestamp: Some("now".into()),
            domain: None,
            parser_id: "test".into(),
            parser_version: "1".into(),
            provenance: json!({"locator":"hidden-marker"}),
            details: json!({"attributes":attributes}),
        }
    }

    #[test]
    fn evtx_aliases_and_private_fields() {
        let mut event = row(
            "os.event_log_record",
            json!({
                "event_id":"4624", "provider":"Security", "computer":"PC",
                "target_user_name":"Alex", "action":"successful_logon", "source_ip":"192.0.2.1",
                "event_data":{"Message":"hidden-marker"}, "command_line":"hidden-marker"
            }),
        );
        assert_eq!(cells(&event, false), ["4624", "Security", "PC", "now"]);
        event.artifact_type = "os.logon_event".into();
        assert_eq!(
            cells(&event, false),
            ["Alex", "Successful logon", "192.0.2.1", "now"]
        );
        assert_eq!(
            cells(&event, true),
            ["os.logon_event", "Alex", "fixture", "now"]
        );
        assert_eq!(table_title(&event), "Alex");
        assert_eq!(table_value(&event), "Successful logon");
        assert!(!redacted_record(&event).contains("hidden-marker"));
        assert!(super::cells(&row("os.service", json!({"manager":"systemd"}))).is_none());
        assert!(super::cells(&row("os.account", json!({"username":"Alex"}))).is_none());
    }

    #[test]
    fn mft_preserves_numeric_zero_and_each_names_parent_and_times() {
        let record = row(
            "fs.mft_record",
            json!({
                "fileReference":{"raw":"42", "recordNumber":42, "sequenceNumber":0},
                "recordIndex":0, "linkCount":2, "inUse":false, "isDirectory":false,
                "standardInformation":{"timestamps":{"modified":{"utc":"2024-01-01T00:00:00Z"}}},
                "fileNames":[
                    {"filename":"a.txt", "namespace":1, "parentFileReference":{"recordNumber":5},
                     "timestamps":{"created":{"utc":"2023-01-01T00:00:00Z"}}},
                    {"filename":"b.txt", "parentFileReference":{"recordNumber":8, "sequenceNumber":0},
                     "timestamps":{"mftChanged":{"utc":null,"filetime":"0"}}, "payload":"hidden-marker"}
                ]
            }),
        );
        assert_eq!(
            cells(&record, false),
            ["a.txt", "42", "Not in use", "2024-01-01T00:00:00Z"]
        );
        let details = redacted_record(&record);
        for expected in [
            "Record index: 0",
            "In use: false",
            "SI modified: 2024-01-01T00:00:00Z",
            "FN 1 parent record: 5",
            "FN 1 created: 2023-01-01T00:00:00Z",
            "FN 2 filename: b.txt",
            "FN 2 parent record: 8",
            "FN 2 parent sequence: 0",
            "FN 2 MFT changed (FILETIME): 0",
        ] {
            assert!(details.contains(expected), "{expected}");
        }
        assert!(!details.contains("hidden-marker"));
    }

    #[test]
    fn windows_fields_and_evidence_limits() {
        for (kind, attrs, item, detail) in [
            (
                "os.timeline_activity",
                json!({"application_id":"App", "activity_type":"5", "payload":"hidden-marker"}),
                "App",
                "Activity type: 5",
            ),
            (
                "os.network_usage",
                json!({"application_id":"Net", "bytes_sent":"1234567890123456789"}),
                "Net",
                "Bytes sent: 1234567890123456789",
            ),
            (
                "os.program_presence",
                json!({"file_name":"a.exe", "evidence_kind":"amcache_inventory_application_file"}),
                "a.exe",
                "does not prove execution",
            ),
            (
                "os.program_execution",
                json!({"path":"b.exe", "evidence_kind":"background_activity_manager"}),
                "b.exe",
                "BAM",
            ),
            (
                "os.program_execution",
                json!({"executable_name":"tool.exe", "executable_path":"C:\\Users\\analyst\\tool.exe", "source_artifact":"pca_app_launch_dic"}),
                "tool.exe",
                "PCA AppLaunchDic",
            ),
            (
                "os.prefetch_execution",
                json!({"executableName":"C.EXE", "runCount":0}),
                "C.EXE",
                "Run count: 0",
            ),
            (
                "os.scheduled_task",
                json!({"task_path":"Task", "actions":[{"action_type":"Exec", "arguments":"hidden-marker"}]}),
                "Task",
                "Exec",
            ),
            (
                "os.deleted_item",
                json!({"original_name":"a.txt", "original_size_bytes":19}),
                "a.txt",
                "Original size (bytes): 19",
            ),
            (
                "fs.usn_record",
                json!({"filename":"b.txt", "usn":"4", "reason":{"flags":["FILE_CREATE", "CLOSE"]}}),
                "b.txt",
                "Additional reason: CLOSE",
            ),
        ] {
            let record = row(kind, attrs);
            assert_eq!(columns(kind)[3].1, "timestamp");
            assert_eq!(cells(&record, false)[0], item);
            let display = redacted_record(&record);
            assert!(display.contains(detail), "{kind}");
            assert!(!display.contains("hidden-marker"));
        }
    }

    #[test]
    fn safe_allows_urls_queries_and_equals_but_rejects_controls_and_secrets() {
        let url_mru = row(
            "os.application_mru",
            json!({
                "application": "Edge",
                "item": "https://example.test/download?id=42&mode=raw",
                "profile_name": "analyst"
            }),
        );
        assert_eq!(
            cells(&url_mru, false),
            [
                "Edge",
                "https://example.test/download?id=42&mode=raw",
                "analyst",
                "now"
            ]
        );
        assert!(
            redacted_record(&url_mru)
                .contains("Recent item: https://example.test/download?id=42&mode=raw")
        );

        let eq_path = row(
            "os.deleted_item",
            json!({
                "original_name": "report=final.txt",
                "original_path": "C:\\Users\\analyst\\report=final.txt",
                "payload_state": "present"
            }),
        );
        assert_eq!(
            cells(&eq_path, false),
            [
                "report=final.txt",
                "C:\\Users\\analyst\\report=final.txt",
                "present",
                "now"
            ]
        );

        for bad in [
            "line1\nline2",
            "line1\rline2",
            "nul\x00byte",
            "tab\tchar",
            "del\x7fchar",
        ] {
            let record = row(
                "os.application_mru",
                json!({"application": "App", "item": bad}),
            );
            assert_eq!(cells(&record, false)[1], "");
        }

        let sensitive = row(
            "os.application_mru",
            json!({
                "application": "App",
                "item": "super-secret-value",
                "password": "super-secret-value"
            }),
        );
        assert_eq!(cells(&sensitive, false)[1], "");
    }
}
