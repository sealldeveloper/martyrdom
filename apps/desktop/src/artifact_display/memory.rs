//! Memory records can contain arbitrary recovered data. Never fall back to raw fields.
use super::{ArtifactRecord, Value, candidate_is_sensitive, text};

type Field = (&'static str, &'static str);

struct Projection {
    table: [Field; 4],
    extra: &'static [Field],
}

fn projection(kind: &str) -> Option<Projection> {
    Some(match kind {
        "memory.overview" => Projection {
            table: [
                ("Format", "format"),
                ("Platform", "platform"),
                ("Architecture", "architecture"),
                ("Endianness", "endianness"),
            ],
            extra: &[
                ("System version", "system_version"),
                ("Process", "process_name"),
                ("PID", "pid"),
                ("PPID", "ppid"),
                ("Processes", "process_count"),
                ("Threads", "thread_count"),
                ("Modules", "module_count"),
                ("Services", "service_count"),
                ("Partial inventory", "partial"),
                ("Container version", "container_version"),
                ("Detection basis", "format_basis"),
                ("Filename hint", "format_hint"),
                ("Dump type", "dump_type"),
                ("Bugcheck", "bugcheck_name"),
                ("Bugcheck code", "bugcheck_hex"),
                ("DTB", "directory_table_base"),
                ("PsActiveProcessHead", "ps_active_process_head"),
                ("PsLoadedModuleList", "ps_loaded_module_list"),
                ("Exception code", "exception_code"),
                ("Breakpad Linux", "breakpad_linux"),
                ("LiME ranges", "lime_range_count"),
                ("Physical bytes", "physical_bytes"),
                ("ELF type", "elf_type"),
                ("ELF machine", "elf_machine"),
                ("ELF ABI", "elf_osabi"),
                ("Load segments", "load_segment_count"),
                ("Mapped bytes", "mapped_bytes"),
                ("Mapped files", "mapped_file_count"),
                ("Bits", "bits"),
                ("Processor count", "processor_count"),
                ("Version major", "version_major"),
                ("Version minor", "version_minor"),
                ("Build number", "build_number"),
                ("Stream count", "stream_count"),
                ("Size (bytes)", "size_bytes"),
                ("System root", "system_root"),
                ("Capture time (Unix)", "timestamp_unix"),
                ("Page size", "page_size"),
                ("Total pages", "total_pages"),
                ("Sampled pages", "sampled_pages"),
                ("Sampled bytes", "sampled_bytes"),
                ("Zero pages", "zero_pages"),
                ("Nonzero pages", "nonzero_pages"),
            ],
        },
        "memory.filesystem_entry" => Projection {
            table: [
                ("Filesystem", "filesystem"),
                ("Entry", "entry_kind"),
                ("PID", "pid"),
                ("Process", "process_name"),
            ],
            extra: &[
                ("PPID", "ppid"),
                ("Module", "module_name"),
                ("Code size", "code_size"),
                ("Kernel release", "kernel_release"),
                ("OS version", "os_version"),
            ],
        },
        "memory.service" => Projection {
            table: [
                ("Service", "service_name"),
                ("Display name", "display_name"),
                ("State", "state"),
                ("Start", "start_type"),
            ],
            extra: &[("PID", "pid"), ("Type", "service_type")],
        },
        "memory.hive" => Projection {
            table: [
                ("Hive", "hive_path"),
                ("Offset", "offset"),
                ("Backend", "backend"),
                ("Last write", "last_write_time"),
            ],
            extra: &[
                ("Size (bytes)", "size"),
                ("Version", "volatility_version"),
            ],
        },
        "memory.map" => Projection {
            table: [
                ("Reader", "backend"),
                ("Layout", "layout"),
                ("Sampled", "sampled_pages"),
                ("Pages", "total_pages"),
            ],
            extra: &[
                ("Segments", "segment_count"),
                ("Mapped bytes", "mapped_bytes"),
                ("Page size", "page_size"),
                ("Size", "size_bytes"),
                ("Zero", "zero_pages"),
                ("Nonzero", "nonzero_pages"),
            ],
        },
        "memory.process" => Projection {
            table: [
                ("Process", "process_name"),
                ("PID", "pid"),
                ("PPID", "ppid"),
                ("Create time", "create_time"),
            ],
            extra: &[
                ("State", "state"),
                ("UID", "uid"),
                ("EUID", "euid"),
                ("GID", "gid"),
                ("Hidden (DKOM)", "hidden_dkom"),
                ("In PsList", "in_pslist"),
                ("In PsScan", "in_psscan"),
                ("DTB", "dtb"),
                ("Command line", "command_line"),
                ("Profile", "profile"),
                ("Threads", "threads"),
                ("Handles", "handles"),
                ("Session ID", "session_id"),
                ("WOW64", "wow64"),
                ("Exit time", "exit_time"),
                ("Offset", "offset"),
            ],
        },
        "memory.module" => Projection {
            table: [
                ("Module", "module_name"),
                ("Base", "base"),
                ("Size", "size"),
                ("Path", "path"),
            ],
            extra: &[
                ("PID", "pid"),
                ("Offset", "offset"),
                ("Code size", "code_size"),
                ("Architecture", "architecture"),
                ("UUID", "uuid"),
                ("Code signed", "code_signed"),
                ("Unloaded", "unloaded"),
                ("Timestamp (Unix)", "timestamp_unix"),
                ("Source format", "source_format"),
            ],
        },
        "memory.network" => Projection {
            table: [
                ("Protocol", "protocol"),
                ("Local address", "local_address"),
                ("Remote address", "remote_address"),
                ("State", "state"),
            ],
            extra: &[
                ("Local port", "local_port"),
                ("Remote port", "remote_port"),
                ("PID", "pid"),
                ("Process", "process_name"),
                ("Created", "created"),
                ("Offset", "offset"),
            ],
        },
        "memory.carved_image" => Projection {
            table: [
                ("Format", "format"),
                ("Dimensions", "dimensions"),
                ("Offset", "offset"),
                ("Category", "category_hint"),
            ],
            extra: &[
                ("Size (bytes)", "size_bytes"),
                ("Width", "width"),
                ("Height", "height"),
                ("SHA-256", "sha256"),
                ("Offset (bytes)", "offset_bytes"),
            ],
        },
        "memory.framebuffer" => Projection {
            table: [
                ("Pixel format", "pixel_format"),
                ("Dimensions", "dimensions"),
                ("Offset", "offset"),
                ("Size (bytes)", "size_bytes"),
            ],
            extra: &[
                ("Estimated width", "estimated_width"),
                ("Estimated height", "estimated_height"),
                ("Pixels", "pixel_count"),
                ("Opaque alpha %", "alpha_opaque_pct"),
                ("Offset (bytes)", "offset_bytes"),
            ],
        },
        "memory.process_indicator" => Projection {
            table: [
                ("Kind", "kind"),
                ("Value", "value"),
                ("Encoding", "encoding"),
                ("Offset", "offset"),
            ],
            extra: &[
                ("Process", "process_name"),
                ("PID", "pid"),
                ("Virtual address", "virtual_address"),
                ("Offset (bytes)", "offset_bytes"),
            ],
        },
        _ => return None,
    })
}

fn safe<'a>(row: &ArtifactRecord, value: &'a Value) -> Option<&'a str> {
    let s = text(value.as_str()?)?;
    if s.contains("://")
        || s.contains(['?', '='])
        || s.contains(char::is_control)
        || candidate_is_sensitive(row, s)
    {
        return None;
    }
    Some(s)
}

/// Display filter for explicit forensic content fields (e.g. `memory.process_indicator.value`,
/// `memory.network.remote_address`, `memory.process.command_line`) that legitimately contain
/// `://` or `=` (URLs, crash-header key=value pairs, cmdline flags) while still rejecting
/// control characters and sensitive secrets via `candidate_is_sensitive`.
fn safe_field<'a>(row: &ArtifactRecord, key: &str, value: &'a Value) -> Option<&'a str> {
    let allow_rich = matches!(
        (row.artifact_type.as_str(), key),
        ("memory.process_indicator", "value")
            | ("memory.network", "remote_address")
            | ("memory.process", "command_line")
    );
    if !allow_rich {
        return safe(row, value);
    }
    let s = text(value.as_str()?)?;
    if s.contains(char::is_control) || candidate_is_sensitive(row, s) {
        return None;
    }
    Some(s)
}

pub(super) fn columns(kind: &str) -> Option<[Field; 4]> {
    Some(projection(kind)?.table.map(|(label, _)| (label, "")))
}

pub(super) fn cells(row: &ArtifactRecord) -> Option<[&str; 4]> {
    let fields = projection(&row.artifact_type)?.table;
    let attrs = &row.details["attributes"];
    Some(fields.map(|(_, key)| safe_field(row, key, &attrs[key]).unwrap_or("")))
}

// Read the original scalars here: borrowed table cells cannot represent JSON numbers.
pub(super) fn summary(row: &ArtifactRecord) -> Option<Vec<String>> {
    let fields = projection(&row.artifact_type)?;
    let attrs = &row.details["attributes"];
    let mut lines = Vec::new();
    for (label, key) in fields
        .table
        .into_iter()
        .chain(fields.extra.iter().copied())
        .chain([
            ("Engine", "engine_version"),
            ("Volatility version", "volatility_version"),
            ("Backend", "backend"),
        ])
    {
        let value = &attrs[key];
        if let Some(s) = safe_field(row, key, value) {
            lines.push(format!("{label}: {s}"));
        } else if value.is_number() || value.is_boolean() {
            lines.push(format!("{label}: {value}"));
        }
    }
    if let Some(plugin) = safe(row, &row.provenance["volatility_plugin"]) {
        lines.push(format!("Volatility plugin: {plugin}"));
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
            timestamp: None,
            domain: None,
            parser_id: "test".into(),
            parser_version: "1".into(),
            provenance: json!({"volatility_plugin":"fixture.plugin", "locator":"hidden-marker"}),
            details: json!({"attributes":attributes}),
        }
    }

    #[test]
    fn memory_projections_and_scalar_metadata() {
        for (kind, mut attrs, label, expected, detail) in [
            (
                "memory.overview",
                json!({"format":"raw", "platform":"Windows", "architecture":"x64", "endianness":"little", "zero_pages":0}),
                "Format",
                ["raw", "Windows", "x64", "little"],
                "Zero pages: 0",
            ),
            (
                "memory.process",
                json!({"process_name":"app.exe", "pid":"12", "ppid":"0", "create_time":"now", "wow64":false}),
                "Process",
                ["app.exe", "12", "0", "now"],
                "WOW64: false",
            ),
            (
                "memory.module",
                json!({"module_name":"a.sys", "base":"0x1000", "size":4096, "path":"/a.sys"}),
                "Module",
                ["a.sys", "0x1000", "", "/a.sys"],
                "Size: 4096",
            ),
            (
                "memory.network",
                json!({"protocol":"TCP", "local_address":"::1", "remote_address":"::2", "state":"OPEN", "remote_port":443}),
                "Protocol",
                ["TCP", "::1", "::2", "OPEN"],
                "Remote port: 443",
            ),
        ] {
            attrs["backend"] = json!("fixture");
            attrs["volatility_version"] = json!("3.0");
            attrs["unprojected_secret"] = json!("hidden-marker");
            let record = row(kind, attrs);
            assert_eq!(columns(kind)[0].0, label);
            assert_eq!(cells(&record, false), expected);
            assert_eq!(cells(&record, true), [kind, expected[0], "fixture", ""]);
            assert_eq!(table_title(&record), expected[0]);
            assert_eq!(table_value(&record), expected[1]);
            let preview = redacted_record(&record);
            for line in [
                detail,
                "Backend: fixture",
                "Volatility version: 3.0",
                "Volatility plugin: fixture.plugin",
            ] {
                assert!(preview.lines().any(|s| s == line), "{line}");
            }
            assert!(!preview.contains("hidden-marker"));
        }
    }

    #[test]
    fn unsafe_or_missing_metadata_never_falls_back_to_raw_values() {
        let mut record = row(
            "memory.module",
            json!({
                "module_name":"https://hidden-marker", "base":{"raw":"hidden-marker"},
                "path":"token=hidden-marker", "process_name":"hidden-marker"
            }),
        );
        record.provenance["volatility_plugin"] = json!("bad\nhidden-marker");
        assert_eq!(cells(&record, false), [""; 4]);
        assert_eq!(table_title(&record), "");
        assert_eq!(table_value(&record), "");
        assert_eq!(redacted_record(&record).trim(), "memory.module");
    }
}
