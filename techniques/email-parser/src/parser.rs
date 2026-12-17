use std::{
    borrow::Cow,
    fs::File,
    io::Read,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

const PROBE_BYTES: usize = 64 * 1024;

use crate::{
    Artifact, CompoundFormat, CompoundMailAdapter, InputMessage, NoCompoundMailAdapter,
    ParseConfig, ParseStats, PluginError, Warning,
    native::{EmitContext, NativeMessage, check_cancel, emit_native_message, emit_warning},
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress.push((completed, total, message.into()));
        Ok(())
    }
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    parse_input_with_adapter(input, config, cancelled, sink, &NoCompoundMailAdapter)
}

pub fn parse_input_with_adapter(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
    adapter: &dyn CompoundMailAdapter,
) -> Result<ParseStats, PluginError> {
    check_cancel(&cancelled)?;
    sink.progress(0, None, "Reading email container")?;
    let (mut reader, mut bytes, declared_len, reached_eof) =
        open_and_probe(&input.staged_path, config.max_input_bytes, &cancelled)?;
    let source = normalized_source_path(input);
    let detected = detect_format(&bytes, &source)?;

    match detected {
        DetectedFormat::Compound(format) => {
            if adapter.supports(format) {
                return adapter.parse(format, input, config, cancelled, sink);
            }
            let mut stats = ParseStats::default();
            stats.formats.insert(format.as_str().into(), 1);
            stats.adapter_required = Some(format.as_str().into());
            emit_warning(
                sink,
                &mut stats,
                "ADAPTER_REQUIRED",
                format!(
                    "{} was signature-recognized, but this worker has no proprietary container decoder; install a reviewed CompoundMailAdapter",
                    format.as_str()
                ),
            )?;
            sink.progress(1, Some(1), "Recognized proprietary email container")?;
            Ok(stats)
        }
        DetectedFormat::Eml => {
            if declared_len > config.max_message_bytes {
                return Err(PluginError::MessageTooLarge {
                    actual: declared_len,
                    limit: config.max_message_bytes,
                });
            }
            if !reached_eof {
                read_remainder(
                    &mut reader,
                    &mut bytes,
                    declared_len,
                    config.max_input_bytes,
                    &cancelled,
                )?;
            }
            parse_eml(input, &bytes, &source, config, cancelled, sink)
        }
        DetectedFormat::Mbox => {
            if !reached_eof {
                read_remainder(
                    &mut reader,
                    &mut bytes,
                    declared_len,
                    config.max_input_bytes,
                    &cancelled,
                )?;
            }
            parse_mbox(input, &bytes, &source, config, cancelled, sink)
        }
    }
}

fn parse_eml(
    input: &InputMessage,
    bytes: &[u8],
    source: &str,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    if bytes.len() as u64 > config.max_message_bytes {
        return Err(PluginError::MessageTooLarge {
            actual: bytes.len() as u64,
            limit: config.max_message_bytes,
        });
    }
    let context = EmitContext {
        input,
        source,
        format: "eml",
        config,
        cancelled,
    };
    let mut stats = ParseStats::default();
    emit_native_message(
        NativeMessage {
            bytes,
            message_index: 0,
            offset_start: Some(0),
            offset_end: Some(bytes.len() as u64),
            envelope_from: None,
            envelope_date_raw: None,
        },
        &context,
        sink,
        &mut stats,
    )?;
    stats.formats.insert("eml".into(), stats.messages);
    sink.progress(1, Some(1), "Parsed EML message")?;
    Ok(stats)
}

fn parse_mbox(
    input: &InputMessage,
    bytes: &[u8],
    source: &str,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let entries = split_mbox(bytes)?;
    let total = entries.len() as u64;
    let context = EmitContext {
        input,
        source,
        format: "mboxrd",
        config,
        cancelled,
    };
    let mut stats = ParseStats::default();

    for (position, entry) in entries.iter().enumerate() {
        check_cancel(&context.cancelled)?;
        if position as u64 >= config.max_messages {
            stats.skipped_messages += total.saturating_sub(position as u64);
            emit_warning(
                sink,
                &mut stats,
                "MESSAGE_LIMIT",
                format!(
                    "MBOX contains more than the configured {} messages; remaining messages were not parsed",
                    config.max_messages
                ),
            )?;
            break;
        }
        let unquoted = unquote_mboxrd(&bytes[entry.message_start..entry.message_end]);
        let native = NativeMessage {
            bytes: &unquoted,
            message_index: position as u64,
            offset_start: Some(entry.message_start as u64),
            offset_end: Some(entry.message_end as u64),
            envelope_from: entry.envelope_from.clone(),
            envelope_date_raw: entry.envelope_date_raw.clone(),
        };
        match emit_native_message(native, &context, sink, &mut stats) {
            Ok(()) => {}
            Err(PluginError::Cancelled) => return Err(PluginError::Cancelled),
            Err(PluginError::ArtifactLimit(limit)) => {
                return Err(PluginError::ArtifactLimit(limit));
            }
            Err(error) => {
                stats.skipped_messages += 1;
                emit_warning(
                    sink,
                    &mut stats,
                    error.code(),
                    format!("MBOX message {position} was skipped: {error}"),
                )?;
            }
        }
        let completed = position as u64 + 1;
        if completed.is_multiple_of(config.progress_interval) || completed == total {
            sink.progress(completed, Some(total), "Parsing MBOX messages")?;
        }
    }
    stats.formats.insert("mboxrd".into(), stats.messages);
    if total == 0 {
        return Err(PluginError::MalformedMessage(
            "MBOX contains no envelope-delimited messages".into(),
        ));
    }
    Ok(stats)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetectedFormat {
    Eml,
    Mbox,
    Compound(CompoundFormat),
}

fn detect_format(bytes: &[u8], source: &str) -> Result<DetectedFormat, PluginError> {
    if bytes.starts_with(b"!BDN") {
        let extension = Path::new(source)
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        return Ok(DetectedFormat::Compound(
            if extension.eq_ignore_ascii_case("ost") {
                CompoundFormat::OutlookOst
            } else if extension.eq_ignore_ascii_case("pst") {
                CompoundFormat::OutlookPst
            } else {
                CompoundFormat::OutlookPstOrOst
            },
        ));
    }
    if bytes.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])
        && Path::new(source)
            .extension()
            .and_then(|value| value.to_str())
            .is_some_and(|value| value.eq_ignore_ascii_case("msg"))
    {
        return Ok(DetectedFormat::Compound(CompoundFormat::OutlookMsg));
    }
    if bytes.starts_with(b"From ") && first_line(bytes).is_some_and(looks_like_mbox_separator) {
        return Ok(DetectedFormat::Mbox);
    }
    if looks_like_rfc5322(bytes) {
        return Ok(DetectedFormat::Eml);
    }
    Err(PluginError::UnsupportedInput(format!(
        "{source:?} does not have an EML, MBOX, PST/OST, or MSG signature"
    )))
}

fn open_and_probe(
    path: &Path,
    limit: u64,
    cancelled: &Arc<AtomicBool>,
) -> Result<(std::io::Take<File>, Vec<u8>, u64, bool), PluginError> {
    let metadata = std::fs::metadata(path)?;
    let declared_len = metadata.len();
    if declared_len > limit {
        return Err(PluginError::InputTooLarge {
            actual: declared_len,
            limit,
        });
    }
    let probe_cap = (declared_len as usize).min(PROBE_BYTES).min(limit as usize);
    let mut probe = Vec::with_capacity(probe_cap);
    let mut reader = File::open(path)?.take(limit + 1);
    let mut chunk = [0u8; 16 * 1024];
    let mut reached_eof = false;
    while probe.len() < PROBE_BYTES {
        check_cancel(cancelled)?;
        let want = (PROBE_BYTES - probe.len()).min(chunk.len());
        let read = reader.read(&mut chunk[..want])?;
        if read == 0 {
            reached_eof = true;
            break;
        }
        probe.extend_from_slice(&chunk[..read]);
        if probe.len() as u64 > limit {
            return Err(PluginError::InputTooLarge {
                actual: probe.len() as u64,
                limit,
            });
        }
    }
    Ok((reader, probe, declared_len, reached_eof))
}

fn read_remainder(
    reader: &mut std::io::Take<File>,
    bytes: &mut Vec<u8>,
    declared_len: u64,
    limit: u64,
    cancelled: &Arc<AtomicBool>,
) -> Result<(), PluginError> {
    let target = declared_len.min(limit) as usize;
    if target > bytes.len() {
        bytes.reserve(target - bytes.len());
    }
    let mut chunk = [0u8; 64 * 1024];
    loop {
        check_cancel(cancelled)?;
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..read]);
        if bytes.len() as u64 > limit {
            return Err(PluginError::InputTooLarge {
                actual: bytes.len() as u64,
                limit,
            });
        }
    }
    Ok(())
}

#[derive(Debug)]
struct MboxEntry {
    message_start: usize,
    message_end: usize,
    envelope_from: Option<String>,
    envelope_date_raw: Option<String>,
}

fn split_mbox(bytes: &[u8]) -> Result<Vec<MboxEntry>, PluginError> {
    let mut separators = Vec::new();
    let mut line_start = 0usize;
    while line_start < bytes.len() {
        let line_end = bytes[line_start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|relative| line_start + relative + 1)
            .unwrap_or(bytes.len());
        let line = trim_line_ending(&bytes[line_start..line_end]);
        if looks_like_mbox_separator(line) {
            separators.push((line_start, line_end, parse_envelope(line)));
        }
        line_start = line_end;
    }
    if separators.first().map(|entry| entry.0) != Some(0) {
        return Err(PluginError::MalformedMessage(
            "MBOX does not begin with a valid From_ envelope line".into(),
        ));
    }
    let mut entries = Vec::with_capacity(separators.len());
    for (index, (_, message_start, envelope)) in separators.iter().enumerate() {
        let message_end = separators
            .get(index + 1)
            .map(|entry| entry.0)
            .unwrap_or(bytes.len());
        entries.push(MboxEntry {
            message_start: *message_start,
            message_end,
            envelope_from: envelope.0.clone(),
            envelope_date_raw: envelope.1.clone(),
        });
    }
    Ok(entries)
}

fn looks_like_mbox_separator(line: &[u8]) -> bool {
    if !line.starts_with(b"From ") || line.len() > 4096 {
        return false;
    }
    let Ok(line) = std::str::from_utf8(line) else {
        return false;
    };
    let mut parts = line.split_whitespace();
    let _from = parts.next();
    let Some(sender) = parts.next() else {
        return false;
    };
    if sender.contains(':') {
        return false;
    }
    let mut count = 2usize;
    let mut has_time = false;
    for part in parts {
        count += 1;
        if !has_time {
            let colon_count = part.bytes().filter(|byte| *byte == b':').count();
            if colon_count == 2
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b':')
            {
                has_time = true;
            }
        }
    }
    count >= 6 && has_time
}

fn parse_envelope(line: &[u8]) -> (Option<String>, Option<String>) {
    let line = String::from_utf8_lossy(line);
    let remainder = line.strip_prefix("From ").unwrap_or_default();
    match remainder.split_once(char::is_whitespace) {
        Some((sender, date)) => (
            (!sender.is_empty()).then(|| sender.to_string()),
            (!date.trim().is_empty()).then(|| date.trim().to_string()),
        ),
        None => (None, None),
    }
}

fn unquote_mboxrd(bytes: &[u8]) -> Cow<'_, [u8]> {
    let mut output: Option<Vec<u8>> = None;
    let mut line_start = 0usize;
    while line_start < bytes.len() {
        let line_end = bytes[line_start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|relative| line_start + relative + 1)
            .unwrap_or(bytes.len());
        let line = &bytes[line_start..line_end];
        let leading = line.iter().take_while(|byte| **byte == b'>').count();
        if leading > 0 && line[leading..].starts_with(b"From ") {
            let buffer = output.get_or_insert_with(|| {
                let mut buffer = Vec::with_capacity(bytes.len());
                buffer.extend_from_slice(&bytes[..line_start]);
                buffer
            });
            buffer.extend_from_slice(&line[1..]);
        } else if let Some(buffer) = output.as_mut() {
            buffer.extend_from_slice(line);
        }
        line_start = line_end;
    }
    match output {
        Some(buffer) => Cow::Owned(buffer),
        None => Cow::Borrowed(bytes),
    }
}

fn looks_like_rfc5322(bytes: &[u8]) -> bool {
    let prefix = &bytes[..bytes.len().min(64 * 1024)];
    let normalized = String::from_utf8_lossy(prefix).replace("\r\n", "\n");
    let header_block = normalized.split("\n\n").next().unwrap_or_default();
    let mut header_count = 0usize;
    let mut strong_header = false;
    for line in header_block.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        let Some((name, _)) = line.split_once(':') else {
            return false;
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return false;
        }
        header_count += 1;
        strong_header |= matches!(
            name.to_ascii_lowercase().as_str(),
            "from" | "to" | "date" | "subject" | "message-id" | "mime-version" | "content-type"
        );
    }
    header_count >= 2 && strong_header
}

fn first_line(bytes: &[u8]) -> Option<&[u8]> {
    let end = bytes
        .iter()
        .position(|byte| *byte == b'\n')
        .unwrap_or(bytes.len());
    (!bytes.is_empty()).then(|| trim_line_ending(&bytes[..end]))
}

fn trim_line_ending(mut line: &[u8]) -> &[u8] {
    while line
        .last()
        .is_some_and(|byte| *byte == b'\r' || *byte == b'\n')
    {
        line = &line[..line.len() - 1];
    }
    line
}

fn normalized_source_path(input: &InputMessage) -> String {
    for key in ["source_path", "sourcePath", "path"] {
        if let Some(value) = input.metadata.get(key).and_then(serde_json::Value::as_str) {
            return value.replace('\\', "/");
        }
    }
    input.staged_path.to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::{CompoundFormat, DetectedFormat, detect_format, split_mbox, unquote_mboxrd};

    #[test]
    fn detects_native_and_compound_signatures() {
        assert_eq!(
            detect_format(b"From a@example.test Sat Jan  1 10:20:30 2022\nFrom: a@example.test\nSubject: hi\n\nbody\n", "Inbox").unwrap(),
            DetectedFormat::Mbox
        );
        assert_eq!(
            detect_format(
                b"From: a@example.test\r\nSubject: hi\r\n\r\nbody",
                "mail.bin"
            )
            .unwrap(),
            DetectedFormat::Eml
        );
        assert_eq!(
            detect_format(b"!BDNxxxx", "archive.ost").unwrap(),
            DetectedFormat::Compound(CompoundFormat::OutlookOst)
        );
        let mut msg = vec![0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
        msg.extend_from_slice(b"rest");
        assert_eq!(
            detect_format(&msg, "message.MSG").unwrap(),
            DetectedFormat::Compound(CompoundFormat::OutlookMsg)
        );
    }

    #[test]
    fn splits_and_unquotes_mboxrd() {
        let bytes = b"From a@example.test Sat Jan  1 10:20:30 2022\nFrom: a@example.test\nSubject: one\n\n>From escaped\n\nFrom b@example.test Sun Jan  2 11:21:31 2022\nFrom: b@example.test\nSubject: two\n\nbody\n";
        let entries = split_mbox(bytes).unwrap();
        assert_eq!(entries.len(), 2);
        let first = unquote_mboxrd(&bytes[entries[0].message_start..entries[0].message_end]);
        assert!(
            std::str::from_utf8(&first)
                .unwrap()
                .contains("\nFrom escaped\n")
        );
        assert_eq!(entries[0].envelope_from.as_deref(), Some("a@example.test"));
    }
}
