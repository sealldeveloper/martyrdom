use std::{
    fs::File,
    io::{BufReader, Read},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use chrono::{DateTime, Utc};
use serde_json::json;

use crate::{
    model::{InputMessage, ParseConfig, ParseStats, PluginError, source_name},
    parser::{Emitter, artifact_for_region, base_attributes, validate_regular_file},
};

const RECORD_SIZE: usize = 384;
const READER_BUFFER_CAPACITY: usize = 64 * 1024;

pub fn parse(
    input: &InputMessage,
    kind: &str,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let size = validate_regular_file(input, config)?;
    let source = source_name(input);
    let mut reader =
        BufReader::with_capacity(READER_BUFFER_CAPACITY, File::open(&input.staged_path)?);
    let mut record = [0u8; RECORD_SIZE];
    let mut index = 0u64;
    loop {
        if cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let mut got = 0;
        while got < RECORD_SIZE {
            let n = reader.read(&mut record[got..])?;
            if n == 0 {
                break;
            }
            got += n
        }
        if got == 0 {
            break;
        }
        if got != RECORD_SIZE {
            emitter.warning(
                input,
                "TRAILING_UTMP_BYTES",
                format!(
                    "ignored {got} trailing bytes after {} complete records",
                    index
                ),
                stats,
            )?;
            break;
        }
        emitter.seen_record(stats)?;
        parse_record(input, &source, kind, index, &record, emitter, stats)?;
        index += 1;
    }
    stats.bytes_read = size;
    Ok(())
}

fn parse_record(
    input: &InputMessage,
    source: &str,
    kind: &str,
    index: u64,
    b: &[u8; RECORD_SIZE],
    emitter: &mut Emitter<'_>,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let record_type = i16::from_le_bytes([b[0], b[1]]);
    if !(0..=9).contains(&record_type) {
        emitter.warning(input,"UNSUPPORTED_UTMP_LAYOUT",format!("record {index} has implausible little-endian ut_type {record_type}; only glibc 384-byte records are supported"),stats)?;
        return Ok(());
    }
    let pid = i32_at(b, 4);
    let line = cstr(&b[8..40]);
    let id = cstr(&b[40..44]);
    let user = cstr(&b[44..76]);
    let host = cstr(&b[76..332]);
    let termination = i16::from_le_bytes([b[332], b[333]]);
    let exit = i16::from_le_bytes([b[334], b[335]]);
    let session = i32_at(b, 336);
    let seconds = i32_at(b, 340);
    let micros = i32_at(b, 344);
    let timestamp = if seconds >= 0 && micros >= 0 && micros < 1_000_000 {
        DateTime::<Utc>::from_timestamp(seconds as i64, micros as u32 * 1000)
            .map(|v| v.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
    } else {
        None
    };
    let mut a = base_attributes("os.login_session", source);
    a.insert("database".into(), json!(kind));
    a.insert("record_index".into(), json!(index.to_string()));
    a.insert("record_type_code".into(), json!(record_type.to_string()));
    a.insert("session_event".into(), json!(event_name(kind, record_type)));
    a.insert("pid".into(), json!(pid.to_string()));
    a.insert("session_id".into(), json!(session.to_string()));
    a.insert(
        "timestamp_raw_unix_seconds".into(),
        json!(seconds.to_string()),
    );
    a.insert(
        "timestamp_raw_microseconds".into(),
        json!(micros.to_string()),
    );
    a.insert("timestamp_basis".into(), json!("unix-epoch-utc"));
    if !line.is_empty() {
        a.insert("terminal".into(), json!(line));
    }
    if !id.is_empty() {
        a.insert("terminal_id".into(), json!(id));
    }
    if !user.is_empty() {
        a.insert("username".into(), json!(user));
    }
    if !host.is_empty() {
        a.insert("remote_host".into(), json!(host));
    }
    if termination != 0 {
        a.insert("exit_termination".into(), json!(termination.to_string()));
    }
    if exit != 0 {
        a.insert("exit_status".into(), json!(exit.to_string()));
    }
    if kind == "btmp" {
        a.insert("outcome".into(), json!("failure"));
    } else {
        a.insert("outcome".into(), json!("observed"));
    }
    emitter.artifact(
        input,
        artifact_for_region(
            input,
            source,
            "os.login_session",
            "glibc utmp",
            format!("record:{index}"),
            index * RECORD_SIZE as u64,
            RECORD_SIZE as u64,
            timestamp,
            a,
            "private",
        ),
        stats,
    )
}
fn i32_at(b: &[u8], o: usize) -> i32 {
    i32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|v| *v == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_owned()
}
fn event_name(kind: &str, t: i16) -> &'static str {
    if kind == "btmp" && t == 7 {
        return "failed_login";
    }
    match t {
        1 => "runlevel",
        2 => "boot",
        3 => "time_change_old",
        4 => "time_change_new",
        5 => "init_process",
        6 => "login_process",
        7 => "login",
        8 => "logout",
        9 => "accounting",
        _ => "empty",
    }
}
