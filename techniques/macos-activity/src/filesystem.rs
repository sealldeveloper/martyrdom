//! Offline FSEvents logs and Quick Look cache indexes. Never resolve recorded paths.
use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, check_cancelled,
    emit,
    model::{input_basename, provenance},
    warning,
};
use chrono::{DateTime, Utc};
use flate2::read::MultiGzDecoder;
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Map, json};
use std::{
    fs::File,
    io::{BufRead, BufReader, Read},
    sync::atomic::AtomicBool,
};

type Result<T> = std::result::Result<T, PluginError>;
const MAX_LOG: u64 = 64 << 20;

pub(crate) fn parse(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats> {
    check_cancelled(cancelled)?;
    let mut stats = if input_basename(input).eq_ignore_ascii_case("index.sqlite") {
        quicklook(input, config, cancelled, sink)?
    } else {
        events(input, config, cancelled, sink)?
    };
    if stats.artifacts == 0 {
        warning(
            "NO_SUPPORTED_ROWS",
            "No filesystem metadata records",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn record(
    stats: &mut ParseStats,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<()> {
    check_cancelled(cancelled)?;
    if stats.records_seen >= config.max_records {
        return Err(PluginError::RecordLimit(config.max_records));
    }
    stats.records_seen += 1;
    if stats.records_seen.is_multiple_of(config.progress_interval) {
        sink.progress(stats.records_seen, None, "parsing filesystem metadata")?;
    }
    Ok(())
}

fn invalid(reason: &str) -> PluginError {
    PluginError::Malformed(format!("FSEvents: {reason}"))
}

// Disk logs are 16 hexadecimal characters directly beneath .fseventsd. Marker
// files (fseventsd-uuid, no_log, etc.) and unrelated nested files must never
// be interpreted as event streams, even when a broad selector stages them.
fn disk_log_path(input: &InputMessage) -> bool {
    let path = crate::model::source_name(input);
    let mut parts = path.rsplit('/');
    let Some(name) = parts.next() else {
        return false;
    };
    let Some(parent) = parts.next() else {
        return false;
    };
    parent.eq_ignore_ascii_case(".fseventsd")
        && !path.split('/').any(|part| matches!(part, "." | ".."))
        && name.len() == 16
        && name.bytes().all(|c| c.is_ascii_hexdigit())
}

// Flags in *archived disk records*, not the similarly named live FSEventStream
// API bitmask. These symbolic names come from the on-disk FSE constants;
// unknown bits are explicitly retained in flags and unknown_flags_raw.
const DISK_FLAGS: &[(u32, &str)] = &[
    (0x0000_0001, "create_file"),
    (0x0000_0002, "delete"),
    (0x0000_0004, "stat_changed"),
    (0x0000_0008, "rename"),
    (0x0000_0010, "content_modified"),
    (0x0000_0020, "exchange"),
    (0x0000_0040, "finder_info_changed"),
    (0x0000_0080, "create_dir"),
    (0x0000_0100, "chown"),
    (0x0000_0200, "xattr_modified"),
    (0x0000_0400, "xattr_removed"),
    (0x0000_0800, "docid_created"),
    (0x0000_1000, "docid_changed"),
    (0x0000_2000, "unmount_pending"),
    (0x0000_4000, "clone"),
    (0x0001_0000, "mode_clone"),
    (0x0002_0000, "truncated_path"),
    (0x0004_0000, "remote_dir_event"),
    (0x0008_0000, "mode_last_hlink"),
    (0x0010_0000, "mode_hlink"),
    (0x0040_0000, "symbolic_link"),
    (0x0080_0000, "file"),
    (0x0100_0000, "directory"),
    (0x0200_0000, "mount"),
    (0x0400_0000, "unmount"),
    (0x2000_0000, "end_of_transaction"),
];

fn events(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats> {
    if !disk_log_path(input) {
        return Err(PluginError::UnsupportedInput(
            "expected a 16-hex-digit log directly beneath .fseventsd".into(),
        ));
    }
    let file = File::open(&input.staged_path)?;
    let bytes_read = file.metadata()?.len();
    let limit = config.max_input_bytes.min(MAX_LOG);
    if bytes_read > limit {
        return Err(PluginError::InputTooLarge {
            actual: bytes_read,
            limit,
        });
    }
    let mut reader = BufReader::new(file.take(bytes_read));
    let gzip = reader.fill_buf()?.starts_with(&[0x1f, 0x8b]);
    let mut stream: Box<dyn Read> = if gzip {
        Box::new(MultiGzDecoder::new(reader))
    } else {
        Box::new(reader)
    };
    // Validate all gzip members (including CRC) before emitting evidence.
    let mut data = Vec::new();
    let mut buf = [0; 32768];
    loop {
        check_cancelled(cancelled)?;
        let n = stream.read(&mut buf).map_err(|e| {
            if gzip {
                invalid("invalid gzip stream")
            } else {
                e.into()
            }
        })?;
        if n == 0 {
            break;
        }
        let actual = (data.len() + n) as u64;
        if actual > limit {
            return Err(PluginError::InputTooLarge { actual, limit });
        }
        data.extend_from_slice(&buf[..n]);
    }
    if data.is_empty() {
        return Err(invalid("missing DLS header"));
    }
    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };
    let mut page = 0;
    while page < data.len() {
        check_cancelled(cancelled)?;
        let header = data
            .get(page..page + 12)
            .ok_or_else(|| invalid("short DLS header"))?;
        let (version, tail) = match &header[..4] {
            b"1SLD" => (1, 12),
            b"2SLD" => (2, 20),
            b"3SLD" => (3, 24),
            _ => return Err(invalid("unknown DLS signature")),
        };
        // The little-endian page length includes the 12-byte header.
        let len = u32::from_le_bytes(header[8..12].try_into().unwrap()) as usize;
        if !(12..=data.len() - page).contains(&len) {
            return Err(invalid("bad page length"));
        }
        let end = page + len;
        let header_unknown_raw = u32::from_le_bytes(header[4..8].try_into().unwrap());
        let mut pos = page + 12;
        while pos < end {
            record(&mut stats, config, cancelled, sink)?;
            let remaining = &data[pos..end];
            let path_len = remaining
                .iter()
                .take(config.max_text_bytes.saturating_add(1))
                .position(|&b| b == 0)
                .ok_or_else(|| {
                    if remaining.len() > config.max_text_bytes {
                        PluginError::TextLimit(config.max_text_bytes)
                    } else {
                        invalid("unterminated path")
                    }
                })?;
            let path = std::str::from_utf8(&remaining[..path_len])
                .map_err(|_| invalid("non-UTF-8 path"))?;
            let size = path_len + 1 + tail;
            let fields = remaining
                .get(path_len + 1..size)
                .ok_or_else(|| invalid("truncated record"))?;
            let mut attributes = Map::new();
            attributes.insert("path".into(), path.into());
            attributes.insert("dls_version".into(), version.into());
            attributes.insert("page_header_unknown_raw".into(), header_unknown_raw.into());
            attributes.insert(
                "event_id".into(),
                u64::from_le_bytes(fields[..8].try_into().unwrap()).into(),
            );
            let flags = u32::from_le_bytes(fields[8..12].try_into().unwrap());
            attributes.insert("flags".into(), flags.into());
            let names: Vec<_> = DISK_FLAGS
                .iter()
                .filter_map(|&(bit, name)| (flags & bit != 0).then_some(name))
                .collect();
            attributes.insert("disk_flag_names".into(), json!(names));
            let known = DISK_FLAGS.iter().fold(0u32, |bits, (bit, _)| bits | bit);
            attributes.insert("unknown_flags_raw".into(), (flags & !known).into());
            if version >= 2 {
                attributes.insert(
                    "file_id".into(),
                    u64::from_le_bytes(fields[12..20].try_into().unwrap()).into(),
                );
            }
            if version == 3 {
                // The extra DLS3 field has no confirmed universal semantics.
                attributes.insert(
                    "dls3_extra_raw".into(),
                    u32::from_le_bytes(fields[20..24].try_into().unwrap()).into(),
                );
            }
            let provenance = if gzip {
                provenance(
                    input,
                    "gzip/fsevents-dls",
                    format!("uncompressed_offset={pos};length={size}"),
                )
            } else {
                let mut p = provenance(input, "fsevents-dls", format!("offset={pos}"));
                p.byte_offset = Some(pos as u64);
                p.byte_length = Some(size as u64);
                p
            };
            emit(
                Artifact {
                    artifact_type: "os.fsevent".into(),
                    category: "operating-system".into(),
                    sensitivity: "internal".into(),
                    timestamp: None,
                    attributes,
                    provenance,
                },
                config,
                &mut stats,
                sink,
            )?;
            pos += size;
        }
        page = end;
    }
    Ok(stats)
}

const NUMERIC: [&str; 5] = [
    "width",
    "height",
    "hit_count",
    "bitmapdata_location",
    "bitmapdata_length",
];

// Only interpolate fixed identifiers. Avoid selecting thumbnail data, version blobs,
// or even materializing over-limit strings in the SQLite result row.
fn projection(conn: &Connection) -> Result<String> {
    let has = |table: &str, field: &str| -> rusqlite::Result<bool> {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name=?2 COLLATE NOCASE)",
            [table, field],
            |r| r.get(0),
        )
    };
    if !has("files", "file_name")? && !has("files", "fs_id")? {
        return Err(PluginError::UnsupportedInput(
            "missing Quick Look files schema".into(),
        ));
    }
    let thumbnails = has("thumbnails", "file_id")?;
    let mut fields = vec!["f.rowid".to_owned()];
    for name in ["folder", "file_name", "fs_id"] {
        fields.push(if has("files", name)? {
            format!("CASE WHEN typeof(f.{name})='text' THEN CASE WHEN octet_length(f.{name})>?1 THEN zeroblob(0) ELSE f.{name} END WHEN typeof(f.{name})='integer' THEN f.{name} END")
        } else { "NULL".into() });
    }
    fields.push(if thumbnails { "t.rowid" } else { "NULL" }.into());
    for name in NUMERIC.into_iter().chain(["last_hit_date"]) {
        fields.push(if thumbnails && has("thumbnails", name)? {
            format!("CASE WHEN typeof(t.{name}) IN ('integer','real') THEN t.{name} END")
        } else {
            "NULL".into()
        });
    }
    let join = if thumbnails {
        "LEFT JOIN thumbnails t ON t.file_id=f.rowid"
    } else {
        ""
    };
    Ok(format!("SELECT {} FROM files f {join}", fields.join(",")))
}

fn quicklook(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats> {
    let dir = tempfile::tempdir()?;
    let (path, bytes_read) = crate::sqlite::copy_database(input, dir.path(), config, cancelled)?;
    let mut conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
    // Bound work before the first row, including unindexed thumbnail joins.
    let mut ticks = 100 + config.max_records.min(5_000_000) / 32;
    conn.progress_handler(
        10_000,
        Some(move || {
            ticks = ticks.saturating_sub(1);
            ticks == 0
        }),
    )?;
    let mut stmt = conn.prepare(&projection(&conn)?)?;
    let mut rows = stmt.query([config.max_text_bytes as i64])?;
    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };
    while let Some(row) = rows.next()? {
        record(&mut stats, config, cancelled, sink)?;
        let mut attributes = Map::new();
        for (i, name) in ["folder", "file_name", "fs_id"].into_iter().enumerate() {
            let value = match row.get_ref(i + 1)? {
                ValueRef::Text(b) if b.len() > config.max_text_bytes => {
                    return Err(PluginError::TextLimit(config.max_text_bytes));
                }
                ValueRef::Text(b) if !b.is_empty() => std::str::from_utf8(b)
                    .map_err(|_| PluginError::Malformed("invalid Quick Look text".into()))?
                    .into(),
                ValueRef::Blob(_) => return Err(PluginError::TextLimit(config.max_text_bytes)),
                ValueRef::Integer(n) if name == "fs_id" => n.into(),
                _ => continue,
            };
            attributes.insert(name.into(), value);
        }
        let file_id: i64 = row.get(0)?;
        let mut locator = format!("table=files;rowid={file_id}");
        attributes.insert("file_id".into(), file_id.into());
        if let Some(id) = row.get::<_, Option<i64>>(4)? {
            attributes.insert("thumbnail_id".into(), id.into());
            locator.push_str(&format!(";thumbnails.rowid={id}"));
        }
        for (i, name) in NUMERIC.into_iter().enumerate() {
            if let ValueRef::Integer(n) = row.get_ref(i + 5)? {
                attributes.insert(name.into(), n.into());
            }
        }
        let mut timestamp = None;
        if let Some(raw) = row.get::<_, Option<f64>>(5 + NUMERIC.len())?
            && raw.is_finite()
            && raw > 0.0
        {
            timestamp = (raw as i64)
                .checked_add(978307200)
                .and_then(|s| DateTime::<Utc>::from_timestamp(s, (raw.fract() * 1e9) as u32))
                .map(|d| d.to_rfc3339());
            attributes.insert("timestamps".into(), json!({"last_hit": {
                "raw":raw.to_string(), "sourceField":"last_hit_date", "epoch":"apple_cf_absolute_time",
                "unit":"seconds", "timezone":"UTC", "normalizedUtc":timestamp
            }}));
        }
        emit(
            Artifact {
                artifact_type: "os.quicklook".into(),
                category: "operating-system".into(),
                sensitivity: "internal".into(),
                timestamp,
                attributes,
                provenance: provenance(input, "sqlite/quicklook", locator),
            },
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}
