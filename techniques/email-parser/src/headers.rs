//! Explicit RFC 5322 header-prefix analysis, independent of full MIME parsing.
use std::{
    fs::File,
    io::Read,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use mail_parser::{Address, MessageParser, MimeHeaders};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::InputMessage;

pub const HEADER_PLUGIN_ID: &str = "org.martyrdom.email.headers";
pub const HEADER_PROTOCOL_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_HEADER_SOURCE_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_HEADER_BYTES: usize = (isize::MAX - 1) as usize;
pub const MAX_HEADER_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_FIELDS: usize = 256;
const ALLOWED: &[&str] = &[
    "from",
    "to",
    "subject",
    "date",
    "message-id",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
];

#[derive(Debug, Clone, Copy)]
pub struct HeaderConfig {
    pub max_input_bytes: u64,
    pub max_header_bytes: usize,
    pub max_read_prefix_bytes: usize,
    pub max_field_bytes: usize,
    pub max_output_bytes: u64,
}
impl Default for HeaderConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_HEADER_SOURCE_BYTES,
            max_header_bytes: MAX_HEADER_BYTES,
            max_read_prefix_bytes: MAX_HEADER_BYTES + 1,
            max_field_bytes: (isize::MAX - 1) as usize,
            max_output_bytes: MAX_HEADER_OUTPUT_BYTES,
        }
    }
}
impl HeaderConfig {
    pub fn from_json(value: &Value) -> Result<Self, HeaderError> {
        let mut config = Self::default();
        if value.is_null() {
            return Ok(config);
        }
        let values = value.as_object().ok_or(HeaderError::InvalidConfig)?;
        for (name, value) in values {
            let n = value.as_u64().ok_or(HeaderError::InvalidConfig)?;
            let maximum = match name.as_str() {
                "maxInputBytes" => MAX_HEADER_SOURCE_BYTES,
                "maxHeaderBytes" => MAX_HEADER_BYTES as u64,
                "maxReadPrefixBytes" => MAX_HEADER_BYTES as u64 + 1,
                "maxFieldBytes" => (isize::MAX - 1) as u64,
                "maxOutputBytes" => MAX_HEADER_OUTPUT_BYTES,
                _ => return Err(HeaderError::InvalidConfig),
            };
            if n == 0 || n > maximum {
                return Err(HeaderError::InvalidConfig);
            }
            match name.as_str() {
                "maxInputBytes" => config.max_input_bytes = n,
                "maxHeaderBytes" => config.max_header_bytes = n as usize,
                "maxReadPrefixBytes" => config.max_read_prefix_bytes = n as usize,
                "maxFieldBytes" => config.max_field_bytes = n as usize,
                "maxOutputBytes" => config.max_output_bytes = n,
                _ => unreachable!(),
            }
        }
        Ok(config)
    }
    fn validate(self) -> Result<(), HeaderError> {
        Self::from_json(&json!({"maxInputBytes":self.max_input_bytes,
            "maxHeaderBytes":self.max_header_bytes,"maxReadPrefixBytes":self.max_read_prefix_bytes,
            "maxFieldBytes":self.max_field_bytes,"maxOutputBytes":self.max_output_bytes}))
        .map(|_| ())
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    #[error("invalid header-only configuration")]
    InvalidConfig,
    #[error("input cancelled")]
    Cancelled,
    #[error("unsafe or unsupported header-only input")]
    UnsafeInput,
    #[error("mandatory no-atime safe open failed")]
    SafeOpen,
    #[error("source exceeds configured byte limit")]
    InputTooLarge,
    #[error("header block exceeds configured byte or field count limit")]
    HeaderLimit,
    #[error("read-prefix limit reached before complete header block")]
    ReadPrefixLimit,
    #[error("no complete RFC 5322 header separator")]
    MissingSeparator,
    #[error("malformed or ambiguous RFC 5322 headers")]
    Malformed,
    #[error("header metadata text or address limit exceeded")]
    TextLimit,
    #[error("source changed during header analysis")]
    InputChanged,
    #[error("header-only output byte limit reached")]
    OutputLimit,
    #[error("invalid header-only protocol message")]
    Protocol,
    #[error("I/O failure during header-only analysis")]
    Io,
}
impl HeaderError {
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::Cancelled => "CANCELLED",
            Self::UnsafeInput => "UNSUPPORTED_INPUT",
            Self::SafeOpen => "SAFE_OPEN_FAILED",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::HeaderLimit => "HEADER_LIMIT",
            Self::ReadPrefixLimit => "READ_PREFIX_LIMIT",
            Self::MissingSeparator => "MISSING_HEADER_SEPARATOR",
            Self::Malformed => "MALFORMED_HEADERS",
            Self::TextLimit => "TEXT_LIMIT",
            Self::InputChanged => "INPUT_CHANGED",
            Self::OutputLimit => "OUTPUT_LIMIT",
            Self::Protocol => "PROTOCOL_ERROR",
            Self::Io => "IO_ERROR",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct HeaderArtifact {
    #[serde(rename = "type")]
    pub artifact_type: &'static str,
    pub category: &'static str,
    pub timestamp: Option<String>,
    pub sensitivity: &'static str,
    pub attributes: Value,
    pub provenance: HeaderProvenance,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderProvenance {
    pub source: String,
    pub source_object_id: Option<Value>,
    pub parser: &'static str,
    pub parser_version: &'static str,
    pub format: &'static str,
    pub schema_version: &'static str,
    pub byte_offset: u64,
    pub byte_length: u64,
    pub line_start: u64,
    pub line_end: u64,
    pub locator: String,
}
#[derive(Debug, Default, Serialize)]
pub struct HeaderStats {
    pub artifacts: u64,
    pub header_records: u64,
    pub messages: u64,
    pub attachments: u64,
    pub source_bytes: u64,
    pub read_prefix_bytes: u64,
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), HeaderError> {
    if cancel.load(Ordering::Relaxed) {
        Err(HeaderError::Cancelled)
    } else {
        Ok(())
    }
}

/// No BufReader/prefetch: valid input stops before the first byte of its body.
fn read_prefix(
    reader: &mut impl Read,
    config: HeaderConfig,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, HeaderError> {
    let mut bytes = Vec::with_capacity(config.max_header_bytes.min(64 * 1024));
    let mut line_start = 0;
    loop {
        check_cancel(cancel)?;
        if bytes.len() >= config.max_read_prefix_bytes {
            return Err(HeaderError::ReadPrefixLimit);
        }
        let mut byte = [0];
        match reader.read(&mut byte) {
            Ok(0) => return Err(HeaderError::MissingSeparator),
            Ok(_) => bytes.push(byte[0]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(HeaderError::Io),
        }
        if bytes.len() > config.max_header_bytes {
            return Err(HeaderError::HeaderLimit);
        }
        if byte[0] == b'\n' {
            let line = &bytes[line_start..];
            if line == b"\n" || line == b"\r\n" {
                return Ok(bytes);
            }
            line_start = bytes.len();
        }
    }
}

#[cfg(target_os = "linux")]
fn open_source(path: &Path) -> Result<File, HeaderError> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        },
        path::Component,
    };
    let mut directory = File::open(if path.is_absolute() { "/" } else { "." })
        .map_err(|_| HeaderError::SafeOpen)?;
    let components: Vec<_> = path
        .components()
        .filter(|v| !matches!(v, Component::RootDir | Component::CurDir))
        .collect();
    if components.is_empty() {
        return Err(HeaderError::UnsafeInput);
    }
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(name) = component else {
            return Err(HeaderError::UnsafeInput);
        };
        let name = CString::new(name.as_bytes()).map_err(|_| HeaderError::UnsafeInput)?;
        let last = index + 1 == components.len();
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if last {
                libc::O_NOATIME
            } else {
                libc::O_DIRECTORY
            };
        // SAFETY: live directory fd, nul-terminated single component, owned fd.
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(HeaderError::SafeOpen);
        }
        directory = unsafe { File::from_raw_fd(fd) };
    }
    if !directory.metadata().map_err(|_| HeaderError::Io)?.is_file() {
        return Err(HeaderError::UnsafeInput);
    }
    Ok(directory)
}
#[cfg(not(target_os = "linux"))]
fn open_source(_: &Path) -> Result<File, HeaderError> {
    Err(HeaderError::SafeOpen)
}

/// Structural validation and allowlisting precede semantic parsing; unknown
/// values (including authentication headers) are never given to mail-parser.
fn filtered_headers(
    prefix: &[u8],
    config: HeaderConfig,
) -> Result<(Vec<u8>, Vec<String>, usize), HeaderError> {
    let mut filtered = Vec::new();
    let mut retained = Vec::new();
    let mut field_count = 0;
    let mut current_allowed = false;
    let mut current_value_bytes = 0;
    let mut crlf = None;
    let mut ended = false;
    for raw in prefix.split_inclusive(|b| *b == b'\n') {
        if !raw.ends_with(b"\n") {
            return Err(HeaderError::Malformed);
        }
        let mut line = &raw[..raw.len() - 1];
        let uses_crlf = line.ends_with(b"\r");
        if let Some(expected) = crlf {
            if expected != uses_crlf {
                return Err(HeaderError::Malformed);
            }
        }
        crlf = Some(uses_crlf);
        if uses_crlf {
            line = &line[..line.len() - 1];
        }
        if line.contains(&b'\r')
            || line.len() > 998
            || line.iter().any(|b| *b < 32 && *b != b'\t' || *b == 127)
        {
            return Err(HeaderError::Malformed);
        }
        if line.is_empty() {
            ended = true;
            filtered.extend_from_slice(b"\r\n");
            break;
        }
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            if field_count == 0 {
                return Err(HeaderError::Malformed);
            }
            current_value_bytes += line.len();
        } else {
            let colon = line
                .iter()
                .position(|b| *b == b':')
                .ok_or(HeaderError::Malformed)?;
            if colon == 0
                || !line[..colon]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            {
                return Err(HeaderError::Malformed);
            }
            field_count += 1;
            if field_count > MAX_FIELDS {
                return Err(HeaderError::HeaderLimit);
            }
            let name = std::str::from_utf8(&line[..colon])
                .map_err(|_| HeaderError::Malformed)?
                .to_ascii_lowercase();
            current_allowed = ALLOWED.contains(&name.as_str());
            if current_allowed {
                if retained.contains(&name) {
                    return Err(HeaderError::Malformed);
                }
                retained.push(name);
            }
            current_value_bytes = line.len() - colon - 1;
        }
        if current_value_bytes > config.max_field_bytes {
            return Err(HeaderError::TextLimit);
        }
        if current_allowed {
            filtered.extend_from_slice(line);
            filtered.extend_from_slice(b"\r\n");
        }
    }
    if !ended || retained.is_empty() {
        return Err(HeaderError::Malformed);
    }
    Ok((filtered, retained, field_count))
}

fn text(value: Option<&str>, maximum: usize) -> Result<Option<String>, HeaderError> {
    value
        .map(|s| {
            if s.len() > maximum
                || s.chars()
                    .any(|c| c.is_control() && c != '\t' && c != '\r' && c != '\n')
            {
                return Err(HeaderError::TextLimit);
            }
            Ok(s.split_whitespace().collect::<Vec<_>>().join(" "))
        })
        .transpose()
}
fn addresses(value: Option<&Address<'_>>) -> Result<Value, HeaderError> {
    let mut output = Vec::new();
    if let Some(value) = value {
        for address in value.iter() {
            if output.len() >= 64 {
                return Err(HeaderError::TextLimit);
            }
            output.push(
                json!({"name":text(address.name(),512)?,"address":text(address.address(),320)?}),
            );
        }
    }
    Ok(json!(output))
}

pub fn parse_headers_input(
    input: &InputMessage,
    config: HeaderConfig,
    cancel: Arc<AtomicBool>,
    mut emit: impl FnMut(HeaderArtifact) -> Result<(), HeaderError>,
) -> Result<HeaderStats, HeaderError> {
    config.validate()?;
    check_cancel(&cancel)?;
    if !input.companions.is_empty() {
        return Err(HeaderError::UnsafeInput);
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
        || input.staged_path.as_os_str().as_encoded_bytes().len() > 4096
    {
        return Err(HeaderError::TextLimit);
    }
    if !source.to_ascii_lowercase().ends_with(".eml") {
        return Err(HeaderError::UnsafeInput);
    }
    if input.object_id.as_ref().is_some_and(|v| {
        (!v.is_null() && !v.is_string() && !v.is_u64())
            || serde_json::to_vec(v).map_or(true, |b| b.len() > 1024)
    }) {
        return Err(HeaderError::TextLimit);
    }
    let mut file = open_source(&input.staged_path)?;
    let before = file.metadata().map_err(|_| HeaderError::Io)?;
    if before.len() > config.max_input_bytes {
        return Err(HeaderError::InputTooLarge);
    }
    let prefix = read_prefix(&mut file, config, &cancel)?;
    let (filtered, retained, field_count) = filtered_headers(&prefix, config)?;
    check_cancel(&cancel)?;
    let message = MessageParser::default()
        .parse_headers(&filtered)
        .ok_or(HeaderError::Malformed)?;
    let timestamp = message.date().map(|d| d.to_rfc3339());
    let subject = text(message.subject(), 4096)?;
    let date_raw = if timestamp.is_some() {
        text(message.header_raw("Date"), 4096)?
    } else {
        None
    };
    let message_id = text(message.message_id(), 1024)?;
    let media_type = message
        .parts
        .first()
        .and_then(|p| p.content_type())
        .and_then(|t| {
            let subtype = t.c_subtype.as_deref()?;
            let valid = |s: &str| {
                !s.is_empty()
                    && s.len() <= 127
                    && s.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+' | b'_')
                    })
            };
            if valid(&t.c_type) && valid(subtype) {
                Some(format!("{}/{subtype}", t.c_type))
            } else {
                None
            }
        });
    let version = message
        .header_raw("MIME-Version")
        .filter(|v| v.trim() == "1.0")
        .map(|_| "1.0");
    let transfer = message
        .header_raw("Content-Transfer-Encoding")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| ["7bit", "8bit", "binary", "quoted-printable", "base64"].contains(&s.as_str()));
    let digest = format!("{:x}", Sha256::digest(&prefix));
    let lines = prefix.iter().filter(|b| **b == b'\n').count() as u64;
    let attributes = json!({
        "schema_version":"1.0.0","analysis_mode":"headers_only","metadata_only":true,
        "title":"RFC 5322 header metadata only","subject":subject,"from":addresses(message.from())?,"to":addresses(message.to())?,
        "date_raw":date_raw,"date_present":retained.iter().any(|n|n=="date"),"message_id":message_id,
        "mime_version":version,"media_type":media_type,"content_transfer_encoding":transfer,"mime_parameters_omitted":true,
        "source_size_bytes":before.len(),"header_bytes":prefix.len(),"read_prefix_bytes":prefix.len(),
        "header_prefix_sha256":digest,"hash_scope":"exact_header_bytes_including_blank_separator",
        "body_analysis":{"status":"not_performed","reason":"header_only_mode"},
        "attachment_analysis":{"status":"not_performed","reason":"header_only_mode"},
        "header_field_count":field_count,"retained_field_names":retained,"omitted_field_count":field_count-retained.len(),
        "classification":"sensitive_header_metadata_not_full_message_coverage"
    });
    let artifact = HeaderArtifact {
        artifact_type: "email.message_headers",
        category: "email",
        timestamp,
        sensitivity: "sensitive",
        attributes,
        provenance: HeaderProvenance {
            source,
            source_object_id: input.object_id.clone(),
            parser: HEADER_PLUGIN_ID,
            parser_version: env!("CARGO_PKG_VERSION"),
            format: "rfc5322-headers-only",
            schema_version: "1.0.0",
            byte_offset: 0,
            byte_length: prefix.len() as u64,
            line_start: 1,
            line_end: lines,
            locator: format!("bytes:0-{};lines:1-{lines}", prefix.len()),
        },
    };
    if serde_json::to_vec(&artifact)
        .map_err(|_| HeaderError::Io)?
        .len() as u64
        > config.max_output_bytes
    {
        return Err(HeaderError::OutputLimit);
    }
    check_cancel(&cancel)?;
    let after = file.metadata().map_err(|_| HeaderError::Io)?;
    if before.len() != after.len() || before.modified().ok() != after.modified().ok() {
        return Err(HeaderError::InputChanged);
    }
    emit(artifact)?;
    Ok(HeaderStats {
        artifacts: 1,
        header_records: 1,
        source_bytes: before.len(),
        read_prefix_bytes: prefix.len() as u64,
        ..HeaderStats::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reader_never_prefetches_body_and_observes_mid_read_cancel() {
        struct Counting<'a> {
            data: &'a [u8],
            read: usize,
            cancel: &'a AtomicBool,
            stop: usize,
        }
        impl Read for Counting<'_> {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                assert_eq!(b.len(), 1);
                if self.read == self.data.len() {
                    return Ok(0);
                }
                b[0] = self.data[self.read];
                self.read += 1;
                if self.read == self.stop {
                    self.cancel.store(true, Ordering::Relaxed);
                }
                Ok(1)
            }
        }
        let data = b"Subject: example\r\n\r\nBODY_MUST_NOT_BE_READ";
        let cancel = AtomicBool::new(false);
        let mut reader = Counting {
            data,
            read: 0,
            cancel: &cancel,
            stop: usize::MAX,
        };
        let prefix = read_prefix(&mut reader, HeaderConfig::default(), &cancel).unwrap();
        assert_eq!(prefix, b"Subject: example\r\n\r\n");
        assert_eq!(reader.read, prefix.len());
        let mut reader = Counting {
            data,
            read: 0,
            cancel: &cancel,
            stop: 5,
        };
        assert_eq!(
            read_prefix(&mut reader, HeaderConfig::default(), &cancel).unwrap_err(),
            HeaderError::Cancelled
        );
        assert_eq!(reader.read, 5);
        cancel.store(false, Ordering::Relaxed);
        let mut reader = Counting {
            data,
            read: 0,
            cancel: &cancel,
            stop: usize::MAX,
        };
        assert_eq!(
            read_prefix(
                &mut reader,
                HeaderConfig {
                    max_header_bytes: 4,
                    ..HeaderConfig::default()
                },
                &cancel
            )
            .unwrap_err(),
            HeaderError::HeaderLimit
        );
        assert_eq!(reader.read, 5); // exactly one sentinel, not an extra body read
        let mut reader = Counting {
            data,
            read: 0,
            cancel: &cancel,
            stop: usize::MAX,
        };
        assert_eq!(
            read_prefix(
                &mut reader,
                HeaderConfig {
                    max_read_prefix_bytes: 4,
                    ..HeaderConfig::default()
                },
                &cancel
            )
            .unwrap_err(),
            HeaderError::ReadPrefixLimit
        );
        assert_eq!(reader.read, 4);
    }
}
