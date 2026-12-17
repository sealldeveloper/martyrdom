mod model;

pub use model::*;

use std::{
    borrow::Cow,
    fs::File,
    io::{BufRead, BufReader, Read},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};

const JOURNAL_MAGIC: &[u8; 8] = b"LPKSHHRH";
const READER_BUFFER_CAPACITY: usize = 64 * 1024;
const LINE_CHANNEL_CAPACITY: usize = 64;
const MAX_RECYCLED_LINE_CAPACITY: usize = 64 * 1024;
const OUTPUT_FIELDS: &str = "MESSAGE,MESSAGE_ID,PRIORITY,SYSLOG_FACILITY,SYSLOG_IDENTIFIER,SYSLOG_PID,_TRANSPORT,_HOSTNAME,_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT,_SYSTEMD_SLICE,_SYSTEMD_CGROUP,_SYSTEMD_INVOCATION_ID,_COMM,_EXE,_CMDLINE,_PID,_UID,_GID,_AUDIT_TYPE,_AUDIT_SESSION,_AUDIT_LOGINUID,_SELINUX_CONTEXT,CODE_FILE,CODE_LINE,CODE_FUNC";
const FIELD_NAMES: &[&str] = &[
    "MESSAGE",
    "MESSAGE_ID",
    "PRIORITY",
    "SYSLOG_FACILITY",
    "SYSLOG_IDENTIFIER",
    "SYSLOG_PID",
    "_TRANSPORT",
    "_HOSTNAME",
    "_SYSTEMD_UNIT",
    "_SYSTEMD_USER_UNIT",
    "_SYSTEMD_SLICE",
    "_SYSTEMD_CGROUP",
    "_SYSTEMD_INVOCATION_ID",
    "_COMM",
    "_EXE",
    "_CMDLINE",
    "_PID",
    "_UID",
    "_GID",
    "_AUDIT_TYPE",
    "_AUDIT_SESSION",
    "_AUDIT_LOGINUID",
    "_SELINUX_CONTEXT",
    "CODE_FILE",
    "CODE_LINE",
    "CODE_FUNC",
];

struct AdapterChild {
    child: Child,
    armed: bool,
}

impl std::ops::Deref for AdapterChild {
    type Target = Child;
    fn deref(&self) -> &Self::Target {
        &self.child
    }
}

impl std::ops::DerefMut for AdapterChild {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.child
    }
}

impl Drop for AdapterChild {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

pub trait ArtifactSink {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        input_id: &str,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

pub fn probe_adapter() -> Result<String, PluginError> {
    let version = Command::new(JOURNALCTL)
        .arg("--version")
        .output()
        .map_err(|e| {
            PluginError::AdapterUnavailable(format!("cannot execute {JOURNALCTL}: {e}"))
        })?;
    if !version.status.success() {
        return Err(PluginError::AdapterUnavailable(format!(
            "{JOURNALCTL} --version exited {}",
            version.status
        )));
    }
    let stdout = String::from_utf8_lossy(&version.stdout);
    let first = stdout.lines().next().unwrap_or_default().trim();
    if !first.starts_with("systemd ") {
        return Err(PluginError::AdapterUnavailable(format!(
            "unexpected version output {first:?}"
        )));
    }
    let help = Command::new(JOURNALCTL)
        .arg("--help")
        .output()
        .map_err(|e| PluginError::AdapterUnavailable(format!("capability probe failed: {e}")))?;
    if !help.status.success() {
        return Err(PluginError::AdapterUnavailable(
            "journalctl --help failed".into(),
        ));
    }
    let help = String::from_utf8_lossy(&help.stdout);
    for capability in ["--file=", "--output-fields=", "json"] {
        if !help.contains(capability) {
            return Err(PluginError::AdapterUnavailable(format!(
                "required capability {capability:?} is absent"
            )));
        }
    }
    Ok(first.to_owned())
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    adapter_version: &str,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(PluginError::Cancelled);
    }
    let metadata = std::fs::metadata(&input.staged_path)?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(
            "journal input is not a regular file".into(),
        ));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    let mut file = File::open(&input.staged_path)?;
    let mut magic = [0_u8; 8];
    file.read_exact(&mut magic).map_err(|_| {
        PluginError::UnsupportedInput("file is shorter than the systemd journal header".into())
    })?;
    if &magic != JOURNAL_MAGIC {
        return Err(PluginError::UnsupportedInput(
            "systemd journal magic is absent".into(),
        ));
    }

    let source = evidence_path(input);
    let child = Command::new(JOURNALCTL)
        .arg("--file")
        .arg(&input.staged_path)
        .arg("--no-pager")
        .arg("--quiet")
        .arg("--output=json")
        .arg(format!("--output-fields={OUTPUT_FIELDS}"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| PluginError::AdapterUnavailable(format!("cannot start adapter: {e}")))?;
    let mut child = AdapterChild { child, armed: true };

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| PluginError::AdapterFailed("stdout pipe unavailable".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| PluginError::AdapterFailed("stderr pipe unavailable".into()))?;
    let (tx, rx) = mpsc::sync_channel::<Result<Option<Vec<u8>>, std::io::Error>>(LINE_CHANNEL_CAPACITY);
    let (recycle_tx, recycle_rx) = mpsc::sync_channel::<Vec<u8>>(LINE_CHANNEL_CAPACITY);
    let max_line = config.max_record_bytes;
    let reader = thread::spawn(move || {
        let mut reader = BufReader::with_capacity(READER_BUFFER_CAPACITY, stdout);
        loop {
            let mut buffer = recycle_rx.try_recv().unwrap_or_default();
            let item = match read_bounded_line(&mut reader, max_line, &mut buffer) {
                Ok(true) => Ok(Some(buffer)),
                Ok(false) => Ok(None),
                Err(error) => Err(error),
            };
            let done = matches!(item, Ok(None));
            if tx.send(item).is_err() || done {
                break;
            }
        }
    });
    let stderr_reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stderr.take(64 * 1024 + 1).read_to_end(&mut bytes);
        bytes
    });

    let mut stats = ParseStats {
        bytes_read: metadata.len(),
        ..ParseStats::default()
    };
    let mut limit_reached = false;
    loop {
        if cancelled.load(Ordering::Relaxed) {
            drop(rx);
            drop(recycle_tx);
            let _ = child.kill();
            let _ = child.wait();
            child.armed = false;
            let _ = reader.join();
            let _ = stderr_reader.join();
            return Err(PluginError::Cancelled);
        }
        let next = match rx.try_recv() {
            Ok(item) => Ok(item),
            Err(mpsc::TryRecvError::Empty) => rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::TryRecvError::Disconnected) => Err(mpsc::RecvTimeoutError::Disconnected),
        };
        match next {
            Ok(Ok(Some(mut line))) => {
                if line.is_empty() {
                    recycle_line_buffer(&recycle_tx, line);
                    continue;
                }
                if stats.records_seen >= config.max_records
                    || stats.artifacts >= config.max_artifacts
                {
                    limit_reached = true;
                    let _ = child.kill();
                    break;
                }
                stats.records_seen = stats.records_seen.saturating_add(1);
                let parsed = serde_json::from_slice::<Value>(&line);
                line.clear();
                recycle_line_buffer(&recycle_tx, line);
                match parsed {
                    Ok(record) => {
                        if let Some(artifact) = parse_record(
                            &record,
                            input,
                            &source,
                            adapter_version,
                            config.max_field_bytes,
                        ) {
                            let kind = artifact.artifact_type.clone();
                            sink.artifact(&input.input_id, artifact)?;
                            stats.record(&kind);
                        }
                    }
                    Err(error) => {
                        stats.warnings += 1;
                        sink.warning(
                            &input.input_id,
                            Warning {
                                code: "MALFORMED_ADAPTER_RECORD".into(),
                                message: format!(
                                    "journalctl emitted invalid bounded JSON: {error}"
                                ),
                            },
                        )?;
                    }
                }
                if stats.records_seen % config.progress_interval == 0 {
                    sink.progress(
                        &input.input_id,
                        stats.records_seen,
                        None,
                        "streaming systemd journal entries",
                    )?;
                }
            }
            Ok(Ok(None)) => break,
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::InvalidData => {
                stats.records_seen = stats.records_seen.saturating_add(1);
                stats.warnings += 1;
                sink.warning(
                    &input.input_id,
                    Warning {
                        code: "OVERSIZED_RECORD_SKIPPED".into(),
                        message: format!(
                            "journal entry exceeded maxRecordBytes ({}) and was skipped",
                            config.max_record_bytes
                        ),
                    },
                )?;
            }
            Ok(Err(error)) => {
                drop(rx);
                drop(recycle_tx);
                let _ = child.kill();
                return Err(PluginError::Io(error));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if child.try_wait()?.is_some() && reader.is_finished() {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    drop(rx);
    drop(recycle_tx);
    let status = child.wait()?;
    child.armed = false;
    let _ = reader.join();
    let stderr = stderr_reader.join().unwrap_or_default();
    let stderr = String::from_utf8_lossy(&stderr).trim().to_owned();
    if limit_reached {
        stats.warnings += 1;
        sink.warning(
            &input.input_id,
            Warning {
                code: "RECORD_LIMIT_REACHED".into(),
                message: format!(
                    "stopped after configured bound of {} records/artifacts",
                    config.max_records.min(config.max_artifacts)
                ),
            },
        )?;
    } else if !status.success() {
        return Err(PluginError::AdapterFailed(if stderr.is_empty() {
            format!("exit status {status}")
        } else {
            stderr
        }));
    } else if !stderr.is_empty() {
        stats.warnings += 1;
        sink.warning(
            &input.input_id,
            Warning {
                code: "ADAPTER_DIAGNOSTIC".into(),
                message: truncate_utf8(&stderr, 4096).0,
            },
        )?;
    }
    Ok(stats)
}

fn recycle_line_buffer(recycle_tx: &mpsc::SyncSender<Vec<u8>>, mut buffer: Vec<u8>) {
    buffer.clear();
    if buffer.capacity() <= MAX_RECYCLED_LINE_CAPACITY {
        let _ = recycle_tx.try_send(buffer);
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    limit: usize,
    output: &mut Vec<u8>,
) -> std::io::Result<bool> {
    output.clear();
    let mut oversized = false;
    let mut saw = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if !saw {
                Ok(false)
            } else if oversized {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "record too large",
                ))
            } else {
                Ok(true)
            };
        }
        saw = true;
        let take = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |index| index + 1);
        let chunk = &available[..take];
        if !oversized {
            let content = if chunk.last() == Some(&b'\n') {
                &chunk[..chunk.len() - 1]
            } else {
                chunk
            };
            if output.len().saturating_add(content.len()) > limit {
                oversized = true;
                output.clear();
            } else {
                output.extend_from_slice(content);
            }
        }
        let ended = chunk.last() == Some(&b'\n');
        reader.consume(take);
        if ended {
            return if oversized {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "record too large",
                ))
            } else {
                Ok(true)
            };
        }
    }
}

pub fn parse_record(
    record: &Value,
    input: &InputMessage,
    source: &str,
    adapter_version: &str,
    max_field_bytes: usize,
) -> Option<Artifact> {
    let object = record.as_object()?;
    let cursor = string_field(object, "__CURSOR").unwrap_or_else(|| "cursor-unavailable".into());
    let realtime_raw = string_field(object, "__REALTIME_TIMESTAMP");
    let monotonic_raw = string_field(object, "__MONOTONIC_TIMESTAMP");
    let boot_id = string_field(object, "_BOOT_ID");
    let timestamp = realtime_raw.as_deref().and_then(timestamp_from_micros);
    let (artifact_type, reason) = classify(object);
    let mut selected = Map::new();
    let mut truncated = Vec::new();
    for name in FIELD_NAMES {
        if let Some(value) = object
            .get(*name)
            .and_then(|value| sanitize_value(value, max_field_bytes))
        {
            if value.1 {
                truncated.push((*name).to_owned());
            }
            selected.insert((*name).to_owned(), value.0);
        }
    }
    let mut attributes = Map::new();
    attributes.insert("semantic_type".into(), Value::String(artifact_type.into()));
    attributes.insert("platform".into(), Value::String("linux".into()));
    attributes.insert("evidence_path".into(), Value::String(source.into()));
    attributes.insert("classification_reason".into(), Value::String(reason.into()));
    attributes.insert("cursor".into(), Value::String(cursor.clone()));
    if let Some(value) = realtime_raw {
        attributes.insert(
            "realtime_timestamp_raw_microseconds".into(),
            Value::String(value),
        );
    }
    if let Some(value) = monotonic_raw {
        attributes.insert(
            "monotonic_timestamp_raw_microseconds".into(),
            Value::String(value),
        );
    }
    if let Some(value) = boot_id {
        attributes.insert("boot_id".into(), Value::String(value));
    }
    if !truncated.is_empty() {
        attributes.insert("truncated_fields".into(), json!(truncated));
    }
    attributes.insert("fields".into(), Value::Object(selected));
    attributes.insert("timestamp_interpretation".into(), Value::String("__REALTIME_TIMESTAMP is Unix epoch microseconds normalized to UTC; __MONOTONIC_TIMESTAMP is preserved raw and is boot-relative".into()));

    Some(Artifact {
        artifact_type: artifact_type.into(),
        category: "data".into(),
        timestamp,
        attributes,
        provenance: Provenance {
            source: source.into(),
            source_object_id: input.object_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            adapter: JOURNALCTL.into(),
            adapter_version: adapter_version.into(),
            format: "systemd-journal-via-journalctl-json".into(),
            locator: cursor,
            schema_version: "1".into(),
        },
        sensitivity: "private".into(),
    })
}

fn classify(object: &Map<String, Value>) -> (&'static str, &'static str) {
    let transport = str_field(object, "_TRANSPORT");
    let identifier = str_field(object, "SYSLOG_IDENTIFIER").or_else(|| str_field(object, "_COMM"));
    if object.contains_key("_AUDIT_TYPE")
        || transport
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("audit"))
        || identifier
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("audit") || v.eq_ignore_ascii_case("auditd"))
    {
        return (
            "os.audit_event",
            "journal audit transport or audit metadata",
        );
    }
    let auth_program = identifier.as_deref().is_some_and(|id| {
        [
            "sshd",
            "ssh",
            "sudo",
            "su",
            "login",
            "systemd-logind",
            "polkitd",
            "gdm-password",
            "lightdm",
        ]
        .iter()
        .any(|candidate| id.eq_ignore_ascii_case(candidate))
    });
    let message = str_field(object, "MESSAGE");
    let msg = message.as_deref().unwrap_or("");
    let auth_message = [
        "pam_unix",
        "authentication failure",
        "failed password",
        "accepted password",
        "accepted publickey",
        "invalid user",
        "session opened",
        "session closed",
    ]
    .iter()
    .any(|needle| contains_ascii_ignore_case(msg, needle));
    if auth_program || auth_message {
        return (
            "os.authentication_event",
            "recognized authentication/authorization producer or PAM/login message",
        );
    }
    let systemd = identifier.as_deref().is_some_and(|id| {
        id.eq_ignore_ascii_case("systemd") || id.eq_ignore_ascii_case("systemd-user")
    }) || str_field(object, "_COMM")
        .as_deref()
        .is_some_and(|value| value == "systemd");
    let service_state = [
        "starting ",
        "started ",
        "stopping ",
        "stopped ",
        "failed to start ",
        "reached target ",
    ]
    .iter()
    .any(|needle| starts_with_ascii_ignore_case(msg, needle));
    if systemd
        && (service_state
            || object.contains_key("_SYSTEMD_UNIT")
            || object.contains_key("_SYSTEMD_USER_UNIT"))
    {
        return (
            "os.service_event",
            "systemd producer with unit context or lifecycle message",
        );
    }
    ("os.system_log_event", "general systemd journal record")
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    let first = n[0];
    let first_upper = first.to_ascii_uppercase();
    let mut i = 0;
    let limit = h.len() - n.len();
    while i <= limit {
        let b = h[i];
        if (b == first || b == first_upper) && h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return true;
        }
        i += 1;
    }
    false
}

fn starts_with_ascii_ignore_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|slice| slice.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn str_field<'a>(object: &'a Map<String, Value>, key: &str) -> Option<Cow<'a, str>> {
    match object.get(key)? {
        Value::String(value) => Some(Cow::Borrowed(value.as_str())),
        Value::Number(value) => Some(Cow::Owned(value.to_string())),
        Value::Array(values) => values
            .iter()
            .find_map(|value| value.as_str().map(Cow::Borrowed)),
        _ => None,
    }
}

fn string_field(object: &Map<String, Value>, key: &str) -> Option<String> {
    str_field(object, key).map(Cow::into_owned)
}

fn sanitize_value(value: &Value, limit: usize) -> Option<(Value, bool)> {
    match value {
        Value::String(text) => {
            let (text, cut) = truncate_utf8(text, limit);
            Some((Value::String(text), cut))
        }
        Value::Number(_) | Value::Bool(_) | Value::Null => Some((value.clone(), false)),
        Value::Array(values) => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let count = values.len().min(limit);
            let mut hex = String::with_capacity(count * 2);
            for value in values.iter().take(limit) {
                let byte = value
                    .as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .unwrap_or(b'?');
                hex.push(HEX[(byte >> 4) as usize] as char);
                hex.push(HEX[(byte & 0x0f) as usize] as char);
            }
            Some((
                json!({"encoding":"hex-prefix","original_length":values.len(),"value":hex}),
                values.len() > limit,
            ))
        }
        Value::Object(_) => None,
    }
}

fn truncate_utf8(value: &str, max: usize) -> (String, bool) {
    if value.len() <= max {
        return (value.to_owned(), false);
    }
    let mut end = max;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    (value[..end].to_owned(), true)
}

fn timestamp_from_micros(value: &str) -> Option<String> {
    let micros = value.parse::<i64>().ok()?;
    let seconds = micros.div_euclid(1_000_000);
    let nanos = micros.rem_euclid(1_000_000) as u32 * 1000;
    DateTime::<Utc>::from_timestamp(seconds, nanos)
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Micros, true))
}

fn evidence_path(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| input.staged_path.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn input() -> InputMessage {
        InputMessage {
            input_id: "x".into(),
            object_id: None,
            staged_path: PathBuf::from("/tmp/system.journal"),
            companions: vec![],
            metadata: Map::new(),
        }
    }

    #[test]
    fn classifies_and_preserves_clock_domains() {
        let record = json!({"__CURSOR":"s=1;i=2", "__REALTIME_TIMESTAMP":"1719458499534260", "__MONOTONIC_TIMESTAMP":"424296106", "_BOOT_ID":"boot", "SYSLOG_IDENTIFIER":"sudo", "MESSAGE":"pam_unix(sudo:session): session opened"});
        let artifact = parse_record(
            &record,
            &input(),
            "/var/log/journal/x/system.journal",
            "systemd 257",
            1024,
        )
        .unwrap();
        assert_eq!(artifact.artifact_type, "os.authentication_event");
        assert_eq!(
            artifact.timestamp.as_deref(),
            Some("2024-06-27T03:21:39.534260Z")
        );
        assert_eq!(
            artifact.attributes["monotonic_timestamp_raw_microseconds"],
            "424296106"
        );
        assert_eq!(artifact.provenance.locator, "s=1;i=2");
    }

    #[test]
    fn bounds_selected_fields_and_omits_unknown_fields() {
        let record = json!({"__CURSOR":"c", "MESSAGE":"abcdefgh", "SECRET":"do-not-copy"});
        let artifact = parse_record(&record, &input(), "source", "systemd 257", 4).unwrap();
        assert_eq!(artifact.attributes["fields"]["MESSAGE"], "abcd");
        assert!(artifact.attributes["fields"].get("SECRET").is_none());
        assert_eq!(artifact.attributes["truncated_fields"][0], "MESSAGE");
    }

    #[test]
    fn audit_precedes_other_semantics() {
        let record = json!({"__CURSOR":"c", "_TRANSPORT":"audit", "SYSLOG_IDENTIFIER":"sshd", "MESSAGE":"session opened"});
        assert_eq!(
            parse_record(&record, &input(), "source", "systemd 257", 1024)
                .unwrap()
                .artifact_type,
            "os.audit_event"
        );
    }
}
