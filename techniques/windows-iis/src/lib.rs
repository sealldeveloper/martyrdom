//! Bounded IIS W3C request metadata parser.
use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read},
    path::{Component, Path},
    sync::atomic::{AtomicBool, Ordering},
};
mod privacy;

pub const ID: &str = "org.martyrdom.windows.iis";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_OUTPUT: u64 = 256 * 1024 * 1024;
pub type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub input: u64,
    pub records: u64,
    pub line: usize,
    pub text: usize,
    pub output: u64,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            input: 64 * 1024 * 1024,
            records: 100_000,
            line: 65536,
            text: 8192,
            output: MAX_OUTPUT - 65536,
        }
    }
}
impl Config {
    pub fn from_json(v: &Value) -> Result<Self> {
        if !v.is_object() && !v.is_null() {
            return Err("INVALID_CONFIG");
        }
        let mut c = Self::default();
        if let Some(o) = v.as_object() {
            for (k, v) in o {
                let n = v.as_u64().ok_or("INVALID_CONFIG")?;
                let max = match k.as_str() {
                    "maxInputBytes" => 64 * 1024 * 1024,
                    "maxRecords" => 100_000,
                    "maxRecordBytes" => 65536,
                    "maxTextBytes" => 8192,
                    "maxOutputBytes" => MAX_OUTPUT - 65536,
                    _ => return Err("INVALID_CONFIG"),
                };
                if n == 0 || n > max {
                    return Err("INVALID_CONFIG");
                }
                match k.as_str() {
                    "maxInputBytes" => c.input = n,
                    "maxRecords" => c.records = n,
                    "maxRecordBytes" => c.line = n as usize,
                    "maxTextBytes" => c.text = n as usize,
                    "maxOutputBytes" => c.output = n,
                    _ => unreachable!(),
                }
            }
        }
        Ok(c)
    }
}
#[derive(Debug, Deserialize)]
pub struct Input {
    pub input_id: String,
    pub staged_path: std::path::PathBuf,
    #[serde(default)]
    pub object_id: Option<Value>,
    #[serde(default)]
    pub metadata: serde_json::Map<String, Value>,
    #[serde(default)]
    pub companions: Vec<std::path::PathBuf>,
}
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Stats {
    pub artifacts: u64,
    pub records_seen: u64,
    pub malformed_records: u64,
    pub skipped_lines: u64,
    pub field_directives: u64,
    pub bytes_scanned: u64,
}

/// Does not allocate beyond cap, including when the input has no newline.
pub fn bounded_line<R: BufRead>(r: &mut R, cap: usize, cancel: &AtomicBool) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(cap);
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("CANCELLED");
        }
        let b = r.fill_buf().map_err(|_| "IO_ERROR")?;
        if b.is_empty() {
            return Ok(out);
        }
        let n = b
            .iter()
            .position(|v| *v == b'\n')
            .map(|p| p + 1)
            .unwrap_or(b.len());
        if out.len().saturating_add(n) > cap {
            return Err("RECORD_LIMIT");
        }
        out.extend_from_slice(&b[..n]);
        r.consume(n);
        if out.last() == Some(&b'\n') {
            return Ok(out);
        }
    }
}

/// Open every path component relative to an already-open directory with NOFOLLOW.
/// Linux only; no permission-based fallback that could update access timestamps.
#[cfg(target_os = "linux")]
pub fn open_evidence(path: &Path) -> Result<File> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        },
    };
    let mut dir = File::open(if path.is_absolute() { "/" } else { "." }).map_err(|_| "IO_ERROR")?;
    let parts: Vec<_> = path
        .components()
        .filter_map(|c| match c {
            Component::RootDir | Component::CurDir => None,
            _ => Some(c),
        })
        .collect();
    if parts.is_empty() {
        return Err("UNSUPPORTED_INPUT");
    }
    for (i, c) in parts.iter().enumerate() {
        let Component::Normal(name) = c else {
            return Err("UNSAFE_PATH");
        };
        let name = CString::new(name.as_bytes()).map_err(|_| "UNSAFE_PATH")?;
        let last = i + 1 == parts.len();
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if last {
                libc::O_NOATIME
            } else {
                libc::O_DIRECTORY
            };
        // SAFETY: valid directory fd and nul-terminated component, owned returned fd.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err("SAFE_OPEN_FAILED");
        }
        dir = unsafe { File::from_raw_fd(fd) };
    }
    if !dir.metadata().map_err(|_| "IO_ERROR")?.is_file() {
        return Err("UNSUPPORTED_INPUT");
    }
    Ok(dir)
}
#[cfg(not(target_os = "linux"))]
pub fn open_evidence(_: &Path) -> Result<File> {
    Err("NO_ATIME_UNSUPPORTED")
}

pub fn parse(
    input: &Input,
    c: Config,
    cancel: &AtomicBool,
    mut emit: impl FnMut(Value) -> Result<()>,
) -> Result<Stats> {
    if !input.companions.is_empty() {
        return Err("UNSUPPORTED_COMPANIONS");
    }
    let source = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| input.staged_path.to_string_lossy().into_owned());
    if source.len() > 4096
        || input.input_id.len() > 256
        || input.object_id.as_ref().is_some_and(|v| {
            (!v.is_null() && !v.is_string() && !v.is_u64())
                || serde_json::to_vec(v).map_or(true, |v| v.len() > 1024)
        })
    {
        return Err("TEXT_LIMIT");
    }
    let f = open_evidence(&input.staged_path)?;
    let size = f.metadata().map_err(|_| "IO_ERROR")?.len();
    if size > c.input {
        return Err("INPUT_TOO_LARGE");
    }
    let mut reader = BufReader::with_capacity(8192, f.take(c.input + 1));
    let mut stats = Stats::default();
    let mut fields: Vec<String> = Vec::new();
    let mut line_no = 0u64;
    let mut fields_line = 0;
    let mut fields_offset = 0;
    let mut total_output = 0;
    loop {
        let raw = bounded_line(&mut reader, c.line, cancel)?;
        if raw.is_empty() {
            break;
        }
        let offset = stats.bytes_scanned;
        stats.bytes_scanned += raw.len() as u64;
        line_no += 1;
        if stats.bytes_scanned > c.input {
            return Err("INPUT_TOO_LARGE");
        }
        let line = std::str::from_utf8(&raw)
            .map_err(|_| "INVALID_UTF8")?
            .trim_end_matches(['\r', '\n']);
        let line = if line_no == 1 {
            line.trim_start_matches('\u{feff}')
        } else {
            line
        };
        if let Some(header) = line.strip_prefix("#Fields:") {
            fields = header
                .split_ascii_whitespace()
                .take(65)
                .map(str::to_ascii_lowercase)
                .collect();
            if fields.is_empty()
                || fields.len() > 64
                || fields.iter().any(|v| v.len() > 64 || !v.is_ascii())
            {
                return Err("INVALID_FIELDS");
            }
            let mut unique = std::collections::HashSet::new();
            if fields.iter().any(|v| !unique.insert(v)) {
                return Err("INVALID_FIELDS");
            }
            fields_line = line_no;
            fields_offset = offset;
            stats.field_directives += 1;
            continue;
        }
        if line.starts_with('#') || line.trim().is_empty() {
            stats.skipped_lines += 1;
            continue;
        }
        if stats.records_seen >= c.records {
            return Err("RECORDS_LIMIT");
        }
        stats.records_seen += 1;
        let values: Vec<_> = line.split_ascii_whitespace().take(65).collect();
        if fields.is_empty() || values.len() != fields.len() {
            stats.malformed_records += 1;
            continue;
        }
        if values.iter().any(|v| v.len() > c.text) {
            return Err("TEXT_LIMIT");
        }
        let get = |name: &str| {
            fields
                .iter()
                .position(|s| s == name)
                .and_then(|i| values.get(i))
                .copied()
                .filter(|s| *s != "-")
        };
        let numeric = |name: &str| {
            get(name)
                .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|v| v.parse::<u64>().ok())
        };
        let ip = |name: &str| {
            get(name)
                .and_then(|v| v.parse::<std::net::IpAddr>().ok())
                .map(|v| v.to_string())
        };
        let date = get("date").filter(|v| lexical(v, b"0000-00-00"));
        let time = get("time").filter(|v| lexical(v, b"00:00:00"));
        let timestamp = date
            .zip(time)
            .and_then(|(d, t)| {
                NaiveDateTime::parse_from_str(&format!("{d} {t}"), "%Y-%m-%d %H:%M:%S").ok()
            })
            .filter(|t| t.and_utc().timestamp_subsec_nanos() == 0)
            .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string());
        let method = get("cs-method").filter(|v| {
            matches!(
                *v,
                "GET"
                    | "HEAD"
                    | "POST"
                    | "PUT"
                    | "DELETE"
                    | "OPTIONS"
                    | "PATCH"
                    | "TRACE"
                    | "CONNECT"
            )
        });
        let status = numeric("sc-status").filter(|n| (100..=599).contains(n));
        let uri_path = privacy::path(get("cs-uri-stem"));
        // Display metadata is derived from validated method/status and the preserved path.
        let status_display = status
            .map(|n| n.to_string())
            .unwrap_or_else(|| "[status unavailable]".into());
        let path_display = uri_path
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or("[path omitted]");
        let mut summary = format!(
            "{} {status_display} {path_display}",
            method.unwrap_or("[method unavailable]")
        );
        if summary.len() > 512 {
            let mut end = 512;
            while !summary.is_char_boundary(end) {
                end -= 1;
            }
            summary.truncate(end);
        }
        let present = |k: &str| get(k).is_some();
        let mut attributes = json!({
            "title":summary,"value":summary,
            "schema_version":"1.0.0", "log_format":"iis_w3c", "classification":"request_metadata_not_compromise_evidence",
            "date_raw":date,"time_raw":time,"time_basis":if timestamp.is_some(){"W3C UTC convention; server clock not verified"}else{"unresolved"},
            "method":method,"server_ip":ip("s-ip"),"client_ip":ip("c-ip"),"server_port":numeric("s-port").filter(|n|*n<=65535),
            "status":status,"substatus":numeric("sc-substatus"),"win32_status":numeric("sc-win32-status"),"duration_ms":numeric("time-taken"),
            "uri_path":uri_path,"host":privacy::host(get("cs-host")),"account":privacy::account(get("cs-username")),"query":privacy::query(get("cs-uri-query")),"user_agent":privacy::user_agent(get("cs(user-agent)")),"referer":privacy::referer(get("cs(referer)")),"cookie":privacy::cookie(get("cs(cookie)")),"authorization":privacy::authorization(get("cs(authorization)")),
            "uri_path_bytes":get("cs-uri-stem").map(str::len),"query_present":present("cs-uri-query"),"cookie_present":present("cs(cookie)"),"authorization_present":present("cs(authorization)"),"username_present":present("cs-username"),"user_agent_present":present("cs(user-agent)"),"referer_present":present("cs(referer)"),
            "redaction_policy":"preserve_bounded_path_host_account_query_user_agent_referer_cookie_authorization; omit_unknown_columns",
            "field_count":fields.len(),"fields_line":fields_line,"fields_byte_offset":fields_offset
        });
        // Only known names may leave the parser; custom field names are untrusted text.
        attributes["supported_columns"] = json!(
            fields
                .iter()
                .filter(|f| KNOWN.contains(&f.as_str()))
                .collect::<Vec<_>>()
        );
        attributes["unknown_column_count"] = json!(
            fields
                .iter()
                .filter(|f| !KNOWN.contains(&f.as_str()))
                .count()
        );
        let artifact = json!({"type":"web.server_request","category":"web","timestamp":timestamp,"attributes":attributes,"sensitivity":"sensitive",
            "provenance":{"source":source,"sourceObjectId":input.object_id,"parser":ID,"parserVersion":VERSION,"format":"iis-w3c","locator":format!("line:{line_no}"),"schemaVersion":"1.0.0","byteOffset":offset,"byteLength":raw.len(),"lineNumber":line_no}});
        let bytes = serde_json::to_vec(&artifact)
            .map_err(|_| "JSON_ERROR")?
            .len() as u64;
        if total_output + bytes > c.output {
            return Err("OUTPUT_LIMIT");
        }
        total_output += bytes;
        emit(artifact)?;
        stats.artifacts += 1;
    }
    Ok(stats)
}
const KNOWN: &[&str] = &[
    "date",
    "time",
    "s-ip",
    "c-ip",
    "s-port",
    "cs-host",
    "cs-method",
    "cs-uri-stem",
    "cs-uri-query",
    "cs-username",
    "cs(user-agent)",
    "cs(cookie)",
    "cs(authorization)",
    "cs(referer)",
    "sc-status",
    "sc-substatus",
    "sc-win32-status",
    "time-taken",
];
fn lexical(s: &str, pattern: &[u8]) -> bool {
    s.len() == pattern.len()
        && s.bytes().zip(pattern).all(|(b, p)| {
            if *p == b'0' {
                b.is_ascii_digit()
            } else {
                b == *p
            }
        })
}

pub fn io_write_error(_: io::Error) -> &'static str {
    "OUTPUT_IO_ERROR"
}
