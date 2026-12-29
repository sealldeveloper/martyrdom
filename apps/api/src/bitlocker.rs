use std::{
    collections::HashMap,
    env,
    ffi::OsString,
    io::{BufRead, BufReader, BufWriter, Write},
    path::Path,
    process::{Child, ChildStdin, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::{
    error::{AppError, AppResult},
    image::{DiskImageSpec, validate_disk_image},
    models::{BitlockerProbeResponse, BitlockerSourceUnlock, BitlockerVolume, EphemeralSecret},
};

const PROTOCOL: &str = "martyrdom.tsk-worker/v1";
// A maximum read is base64-encoded inside a JSON frame, so the frame bound
// must accommodate the encoded 4 MiB payload plus metadata.
const MAX_FRAME_BYTES: usize = 6 * 1024 * 1024;
const MAX_ENUMERATE_ROWS: u32 = 10_000;
const MAX_READ_BYTES: u64 = 4 * 1024 * 1024;

pub(crate) const fn max_read_bytes() -> u64 {
    MAX_READ_BYTES
}
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

type SharedClient = Arc<Mutex<TskWorkerClient>>;

#[derive(Clone, Default)]
pub(crate) struct BitlockerLeases(Arc<Mutex<HashMap<String, SharedClient>>>);

#[derive(Debug, Clone)]
pub(crate) struct BitlockerObject {
    pub object_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub path: String,
    pub allocation: String,
    pub metadata: Value,
}

pub(crate) fn encoded_file_id(source_id: &str, object_id: &str) -> String {
    format!(
        "{source_id}:bitlocker:{}",
        URL_SAFE_NO_PAD.encode(object_id)
    )
}

pub(crate) fn decoded_object_id(source_id: &str, file_id: &str) -> Option<AppResult<String>> {
    let encoded = encoded_object_locator(source_id, file_id)?;
    Some(
        URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| AppError::BadRequest("invalid BitLocker object locator".into()))
            .and_then(|bytes| {
                String::from_utf8(bytes)
                    .map_err(|_| AppError::BadRequest("invalid BitLocker object locator".into()))
            }),
    )
}

pub(crate) fn is_encoded_file_id(source_id: &str, file_id: &str) -> bool {
    encoded_object_locator(source_id, file_id).is_some()
}

fn encoded_object_locator<'a>(source_id: &str, file_id: &'a str) -> Option<&'a str> {
    let prefix = format!("{source_id}:bitlocker:");
    file_id.strip_prefix(&prefix)
}

pub(crate) fn probe_path(path: &str) -> AppResult<BitlockerProbeResponse> {
    let spec = validate_disk_image(Path::new(path))?;
    if let Some(luks_resp) = crate::luks::probe_as_unlock_response(&spec)? {
        return Ok(luks_resp);
    }
    let mut client = TskWorkerClient::spawn()?;
    let capabilities = client.capabilities()?;
    let available = capabilities
        .get("supports_bitlocker_recovery_password")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let random_access_only = capabilities
        .get("bitlocker_random_access_only")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let probe = client.probe(&spec)?;
    let detected_format = string_field(&probe, "detected_format")?;
    let source_id = probe
        .pointer("/identity/source_id")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::Unavailable("TSK worker probe omitted source identity".into()))?
        .to_owned();
    let opened = client.open(&spec)?;
    let volumes = volume_records(
        opened
            .get("root_objects")
            .and_then(Value::as_array)
            .ok_or_else(|| AppError::Unavailable("TSK worker open omitted root objects".into()))?,
    )?;
    client.close_best_effort();
    Ok(BitlockerProbeResponse {
        available,
        random_access_only,
        detected_format,
        source_id,
        volumes,
    })
}

impl BitlockerLeases {
    /// Freshly re-probes and opens the evidence, requires an exact current root
    /// volume object, performs the one-shot unlock, then transfers the live worker
    /// into this instance's lease registry. Nothing secret or selector-bearing is
    /// persisted. A coordinator restart deliberately invalidates every lease.
    pub(crate) fn unlock_and_register(
        &self,
        source_id: &str,
        spec: &DiskImageSpec,
        unlock: BitlockerSourceUnlock,
    ) -> AppResult<()> {
        self.unlock_and_register_with_program(source_id, spec, unlock, worker_program())
    }

    fn unlock_and_register_with_program(
        &self,
        source_id: &str,
        spec: &DiskImageSpec,
        unlock: BitlockerSourceUnlock,
        program: OsString,
    ) -> AppResult<()> {
        let mut client = TskWorkerClient::spawn_with_program(program)?;
        let capabilities = client.capabilities()?;
        if !capabilities
            .get("supports_bitlocker_recovery_password")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(AppError::Unavailable(
                "the configured TSK worker does not advertise BitLocker recovery-password support"
                    .into(),
            ));
        }
        if !capabilities
            .get("bitlocker_random_access_only")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(AppError::Unavailable(
                "the configured BitLocker bridge does not enforce random-access-only unlocking"
                    .into(),
            ));
        }
        let probe = client.probe(spec)?;
        if !probe
            .get("open_supported")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(AppError::Unavailable(
                "the configured TSK worker cannot open this image format".into(),
            ));
        }
        let opened = client.open(spec)?;
        let opened_identity = opened
            .pointer("/identity/source_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                AppError::Unavailable("TSK worker open omitted source identity".into())
            })?;
        let probed_identity = probe
            .pointer("/identity/source_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                AppError::Unavailable("TSK worker probe omitted source identity".into())
            })?;
        if opened_identity != probed_identity {
            return Err(AppError::Conflict(
                "disk image identity changed between BitLocker probe and open".into(),
            ));
        }
        let roots = opened
            .get("root_objects")
            .and_then(Value::as_array)
            .ok_or_else(|| AppError::Unavailable("TSK worker open omitted root objects".into()))?;
        let matches = roots
            .iter()
            .filter(|object| {
                object.get("object_id").and_then(Value::as_str)
                    == Some(unlock.volume_object_id.as_str())
                    && object.pointer("/kind").and_then(Value::as_str) == Some("volume")
            })
            .count();
        if matches != 1 {
            return Err(AppError::BadRequest(
                "BitLocker volumeObjectId must identify exactly one current root volume".into(),
            ));
        }
        let unlocked = client.unlock(&unlock.volume_object_id, unlock.recovery_password)?;
        if unlocked.get("read_only").and_then(Value::as_bool) != Some(true)
            || unlocked.get("random_access").and_then(Value::as_bool) != Some(true)
        {
            return Err(AppError::Unavailable(
                "BitLocker bridge did not confirm read-only random-access operation".into(),
            ));
        }
        if !client
            .unlocked_roots
            .iter()
            .any(|object| object.metadata.get("kind").and_then(Value::as_str) == Some("file_system"))
        {
            return Err(AppError::Unavailable(
                "BitLocker authentication succeeded, but the selected volume exposed only a raw decrypted-volume projection and no enumerable filesystem"
                    .into(),
            ));
        }
        let mut registry = self
            .0
            .lock()
            .map_err(|_| AppError::Internal("BitLocker lease registry is poisoned".into()))?;
        if registry
            .insert(source_id.to_owned(), Arc::new(Mutex::new(client)))
            .is_some()
        {
            return Err(AppError::Conflict(
                "BitLocker source lease already exists".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn remove_lease(&self, source_id: &str) {
        if let Ok(mut registry) = self.0.lock() {
            registry.remove(source_id);
        }
    }

    pub(crate) fn root_objects(&self, source_id: &str) -> AppResult<Vec<BitlockerObject>> {
        self.with_client(source_id, |client| Ok(client.unlocked_roots.clone()))
    }

    pub(crate) fn enumerate(
        &self,
        source_id: &str,
        parent_id: Option<&str>,
        cursor: Option<&str>,
    ) -> AppResult<(Vec<BitlockerObject>, Option<String>)> {
        self.with_client(source_id, |client| client.enumerate(parent_id, cursor))
    }

    pub(crate) fn read(
        &self,
        source_id: &str,
        object_id: &str,
        offset: u64,
        length: usize,
    ) -> AppResult<Vec<u8>> {
        if length as u64 > MAX_READ_BYTES {
            return Err(AppError::PayloadTooLarge(format!(
                "BitLocker read exceeds the {MAX_READ_BYTES}-byte worker bound"
            )));
        }
        self.with_client(source_id, |client| {
            client.read(object_id, offset, length as u64)
        })
    }

    fn with_client<T>(
        &self,
        source_id: &str,
        operation: impl FnOnce(&mut TskWorkerClient) -> AppResult<T>,
    ) -> AppResult<T> {
        let client = self
            .0
            .lock()
            .map_err(|_| AppError::Internal("BitLocker lease registry is poisoned".into()))?
            .get(source_id)
            .cloned()
            .ok_or_else(|| {
                AppError::Unavailable(
                    "BitLocker unlock lease is unavailable; re-add the source after coordinator restart"
                        .into(),
                )
            })?;
        let mut client = client
            .lock()
            .map_err(|_| AppError::Internal("BitLocker worker lease is poisoned".into()))?;
        operation(&mut client)
    }
}

#[derive(Serialize)]
struct UnlockCommand<'a> {
    #[serde(rename = "type")]
    command_type: &'static str,
    request_id: &'a str,
    handle: &'a str,
    volume_object_id: &'a str,
    recovery_password: &'a str,
}

struct TskWorkerClient {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    frames: mpsc::Receiver<std::io::Result<Vec<u8>>>,
    reader: Option<thread::JoinHandle<()>>,
    handle: Option<String>,
    unlocked_roots: Vec<BitlockerObject>,
}

impl TskWorkerClient {
    fn spawn() -> AppResult<Self> {
        Self::spawn_with_program(worker_program())
    }

    fn spawn_with_program(program: OsString) -> AppResult<Self> {
        let mut command = Command::new(&program);
        crate::configure_background_child(&mut command);
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| {
                AppError::Unavailable(format!(
                    "could not start TSK source worker '{}': {error}",
                    Path::new(&program).display()
                ))
            })?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| AppError::Internal("TSK worker stdin was not piped".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AppError::Internal("TSK worker stdout was not piped".into()))?;
        let (sender, frames) = mpsc::sync_channel(2);
        let reader = thread::spawn(move || {
            let mut stdout = BufReader::new(stdout);
            loop {
                let frame = read_bounded_frame(&mut stdout);
                let terminal = frame.as_ref().map(|bytes| bytes.is_empty()).unwrap_or(true);
                if sender.send(frame).is_err() || terminal {
                    break;
                }
            }
        });
        let mut client = Self {
            child,
            stdin: BufWriter::new(stdin),
            frames,
            reader: Some(reader),
            handle: None,
            unlocked_roots: Vec::new(),
        };
        let request_id = Ulid::new().to_string();
        let frame = client.request(
            json!({"type":"hello","request_id":request_id,"protocol":PROTOCOL}),
            "ready",
        )?;
        if frame.get("protocol").and_then(Value::as_str) != Some(PROTOCOL) {
            return Err(AppError::Unavailable("TSK worker protocol mismatch".into()));
        }
        Ok(client)
    }

    fn capabilities(&mut self) -> AppResult<Value> {
        self.request_payload(
            json!({"type":"capabilities"}),
            "capabilities",
            "capabilities",
        )
    }

    fn probe(&mut self, spec: &DiskImageSpec) -> AppResult<Value> {
        self.request_payload(
            json!({"type":"probe","source":source_spec(spec)}),
            "probe_result",
            "probe",
        )
    }

    fn open(&mut self, spec: &DiskImageSpec) -> AppResult<Value> {
        let opened = self.request_payload(
            json!({"type":"open","source":source_spec(spec)}),
            "opened",
            "opened",
        )?;
        self.handle = Some(string_field(&opened, "handle")?);
        Ok(opened)
    }

    fn unlock(&mut self, volume_object_id: &str, secret: EphemeralSecret) -> AppResult<Value> {
        let handle = self
            .handle
            .clone()
            .ok_or_else(|| AppError::Internal("TSK worker source is not open".into()))?;
        let request_id = Ulid::new().to_string();
        let frame = self.request_serializable(
            &UnlockCommand {
                command_type: "unlock_bitlocker",
                request_id: &request_id,
                handle: &handle,
                volume_object_id,
                recovery_password: secret.expose(),
            },
            &request_id,
            "unlocked",
        )?;
        let unlocked = frame
            .get("unlocked")
            .cloned()
            .ok_or_else(|| AppError::Unavailable("TSK worker omitted unlocked payload".into()))?;
        self.handle = Some(string_field(&unlocked, "handle")?);
        self.unlocked_roots = object_records(
            unlocked
                .get("root_objects")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    AppError::Unavailable("BitLocker unlock omitted root objects".into())
                })?,
        )?;
        Ok(unlocked)
    }

    fn enumerate(
        &mut self,
        parent_id: Option<&str>,
        cursor: Option<&str>,
    ) -> AppResult<(Vec<BitlockerObject>, Option<String>)> {
        let handle = self
            .handle
            .clone()
            .ok_or_else(|| AppError::Internal("TSK worker source is not open".into()))?;
        let page = self.request_payload(
            json!({
                "type":"enumerate",
                "handle":handle,
                "parent_id":parent_id,
                "cursor":cursor,
                "limit":MAX_ENUMERATE_ROWS,
                "include_deleted":true,
                "include_unallocated":false,
            }),
            "objects",
            "page",
        )?;
        let objects = object_records(page.get("objects").and_then(Value::as_array).ok_or_else(
            || AppError::Unavailable("TSK worker enumeration omitted objects".into()),
        )?)?;
        let next = page
            .get("next_cursor")
            .and_then(Value::as_str)
            .map(str::to_owned);
        Ok((objects, next))
    }

    fn read(&mut self, object_id: &str, offset: u64, length: u64) -> AppResult<Vec<u8>> {
        let handle = self
            .handle
            .clone()
            .ok_or_else(|| AppError::Internal("TSK worker source is not open".into()))?;
        let read = self.request_payload(
            json!({
                "type":"read",
                "handle":handle,
                "target":{"target":"object","object_id":object_id},
                "offset":offset,
                "length":length,
            }),
            "bytes",
            "read",
        )?;
        if read.get("offset").and_then(Value::as_u64) != Some(offset)
            || read.get("requested_length").and_then(Value::as_u64) != Some(length)
        {
            return Err(AppError::Unavailable(
                "TSK worker returned mismatched read geometry".into(),
            ));
        }
        let returned = read
            .get("returned_length")
            .and_then(Value::as_u64)
            .ok_or_else(|| AppError::Unavailable("TSK worker read omitted length".into()))?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(
                read.get("data_base64")
                    .and_then(Value::as_str)
                    .ok_or_else(|| AppError::Unavailable("TSK worker read omitted bytes".into()))?,
            )
            .map_err(|_| AppError::Unavailable("TSK worker returned invalid base64".into()))?;
        if bytes.len() as u64 != returned || returned > length {
            return Err(AppError::Unavailable(
                "TSK worker returned an inconsistent read length".into(),
            ));
        }
        let expected_sha256 = read
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::Unavailable("TSK worker read omitted SHA-256".into()))?;
        let actual_sha256 = format!("{:x}", Sha256::digest(&bytes));
        if expected_sha256 != actual_sha256 {
            return Err(AppError::Conflict(
                "TSK worker read failed its SHA-256 integrity check".into(),
            ));
        }
        Ok(bytes)
    }

    fn request_payload(
        &mut self,
        mut command: Value,
        expected_type: &str,
        payload: &str,
    ) -> AppResult<Value> {
        let request_id = Ulid::new().to_string();
        command
            .as_object_mut()
            .ok_or_else(|| AppError::Internal("invalid TSK worker command".into()))?
            .insert("request_id".into(), Value::String(request_id.clone()));
        let frame = self.request(command, expected_type)?;
        frame
            .get(payload)
            .cloned()
            .ok_or_else(|| AppError::Unavailable(format!("TSK worker omitted {payload} payload")))
    }

    fn request(&mut self, command: Value, expected_type: &str) -> AppResult<Value> {
        let request_id = command
            .get("request_id")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::Internal("TSK worker command omitted request id".into()))?
            .to_owned();
        self.request_serializable(&command, &request_id, expected_type)
    }

    fn request_serializable<T: Serialize>(
        &mut self,
        command: &T,
        request_id: &str,
        expected_type: &str,
    ) -> AppResult<Value> {
        let mut encoded = Zeroizing::new(Vec::with_capacity(512));
        serde_json::to_writer(&mut *encoded, command)
            .map_err(|error| AppError::Internal(format!("encode TSK command: {error}")))?;
        encoded.push(b'\n');
        self.stdin.write_all(&encoded)?;
        self.stdin.flush()?;
        drop(encoded);
        loop {
            let line = match self.frames.recv_timeout(REQUEST_TIMEOUT) {
                Ok(Ok(line)) if !line.is_empty() => line,
                Ok(Ok(_)) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(AppError::Unavailable(format!(
                        "TSK worker stopped unexpectedly ({:?})",
                        self.child.try_wait()?
                    )));
                }
                Ok(Err(error)) => return Err(AppError::Io(error)),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let _ = self.child.kill();
                    return Err(AppError::Unavailable(format!(
                        "TSK worker request exceeded its {:?} deadline",
                        REQUEST_TIMEOUT
                    )));
                }
            };
            let frame: Value = serde_json::from_slice(&line).map_err(|_| {
                AppError::Unavailable("TSK worker returned malformed protocol JSON".into())
            })?;
            if frame.get("request_id").and_then(Value::as_str) != Some(request_id) {
                continue;
            }
            match frame.get("type").and_then(Value::as_str) {
                Some("progress" | "warning" | "complete") => continue,
                Some("error") => {
                    let code = frame
                        .get("code")
                        .and_then(Value::as_str)
                        .unwrap_or("TSK_ERROR");
                    let message = frame
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("TSK worker request failed");
                    return Err(AppError::Unavailable(format!("{code}: {message}")));
                }
                Some(actual) if actual == expected_type => return Ok(frame),
                Some(actual) => {
                    return Err(AppError::Unavailable(format!(
                        "TSK worker returned unexpected frame '{actual}'"
                    )));
                }
                None => {
                    return Err(AppError::Unavailable(
                        "TSK worker frame omitted type".into(),
                    ));
                }
            }
        }
    }

    fn close_best_effort(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ =
                self.request_payload(json!({"type":"close","handle":handle}), "closed", "handle");
        }
    }
}

impl Drop for TskWorkerClient {
    fn drop(&mut self) {
        self.close_best_effort();
        let request_id = Ulid::new().to_string();
        let _ = self.request(
            json!({"type":"shutdown","request_id":request_id}),
            "complete",
        );
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn read_bounded_frame(reader: &mut impl BufRead) -> std::io::Result<Vec<u8>> {
    let mut frame = Vec::with_capacity(1024);
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if frame.is_empty() {
                Ok(frame)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "TSK worker ended mid-frame",
                ))
            };
        }
        let take = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|position| position + 1)
            .unwrap_or(available.len());
        if frame.len().saturating_add(take) > MAX_FRAME_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "TSK worker frame exceeded its bound",
            ));
        }
        frame.extend_from_slice(&available[..take]);
        reader.consume(take);
        if frame.last() == Some(&b'\n') {
            return Ok(frame);
        }
    }
}

fn worker_program() -> OsString {
    if let Some(program) = env::var_os("MARTYRDOM_TSK_WORKER") {
        return program;
    }
    if let Ok(executable) = env::current_exe() {
        if let Some(parent) = executable.parent() {
            let sibling = parent.join(if cfg!(windows) {
                "martyrdom-tsk-worker.exe"
            } else {
                "martyrdom-tsk-worker"
            });
            if sibling.is_file() {
                return sibling.into_os_string();
            }
        }
    }
    "martyrdom-tsk-worker".into()
}

fn source_spec(spec: &DiskImageSpec) -> Value {
    json!({
        "kind":"image_files",
        "segments":spec.segments.iter().map(|path| json!({"path":path})).collect::<Vec<_>>(),
        "format_hint":format_hint(spec.format),
        "metadata":{},
    })
}

fn format_hint(format: &str) -> &str {
    match format {
        "Raw image" | "ISO image" | "NTFS image" => "raw",
        "Split raw image" => "split_raw",
        "Expert Witness image" => "ewf_e01",
        "AFF image" | "AFF segmented image" | "AFF metadata image" => "aff",
        "VMware disk candidate (representation required for sparse)" => "vmdk",
        "Virtual hard disk (VHD)" | "Fixed/raw-compatible virtual hard disk" => "vhd",
        _ => "unknown",
    }
}

fn string_field(value: &Value, field: &str) -> AppResult<String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| AppError::Unavailable(format!("TSK worker omitted {field}")))
}

fn volume_records(values: &[Value]) -> AppResult<Vec<BitlockerVolume>> {
    values
        .iter()
        .filter(|value| value.get("kind").and_then(Value::as_str) == Some("volume"))
        .map(|value| {
            Ok(BitlockerVolume {
                object_id: string_field(value, "object_id")?,
                name: string_field(value, "name")?,
                path: string_field(value, "path")?,
                offset: value.get("offset").and_then(Value::as_u64).ok_or_else(|| {
                    AppError::Unavailable("TSK worker volume omitted offset".into())
                })?,
                length: value.get("length").and_then(Value::as_u64).ok_or_else(|| {
                    AppError::Unavailable("TSK worker volume omitted length".into())
                })?,
                description: string_field(value, "description")?,
                allocated: value
                    .get("allocated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            })
        })
        .collect()
}

fn object_records(values: &[Value]) -> AppResult<Vec<BitlockerObject>> {
    values
        .iter()
        .map(|value| {
            let metadata = value.as_object().ok_or_else(|| {
                AppError::Unavailable("TSK worker returned invalid object".into())
            })?;
            Ok(BitlockerObject {
                object_id: string_field(value, "object_id")?,
                parent_id: value
                    .get("parent_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                name: string_field(value, "name")?,
                path: string_field(value, "path")?,
                allocation: value
                    .get("allocation")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_owned(),
                metadata: Value::Object(metadata.clone()),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locator_round_trip_is_source_scoped() {
        let id = encoded_file_id("SOURCE", "file:1:2:hello");
        assert_eq!(
            decoded_object_id("SOURCE", &id).unwrap().unwrap(),
            "file:1:2:hello"
        );
        assert!(decoded_object_id("OTHER", &id).is_none());
        assert!(is_encoded_file_id("SOURCE", &id));
        assert!(!is_encoded_file_id("OTHER", &id));
    }

    #[test]
    fn coordinator_format_names_map_to_worker_hints() {
        assert_eq!(format_hint("Raw image"), "raw");
        assert_eq!(format_hint("NTFS image"), "raw");
        assert_eq!(format_hint("Split raw image"), "split_raw");
        assert_eq!(format_hint("Expert Witness image"), "ewf_e01");
        assert_eq!(format_hint("AD1 logical image"), "unknown");
    }

    #[test]
    fn coordinator_read_bound_matches_worker_protocol() {
        assert_eq!(MAX_READ_BYTES, 4 * 1024 * 1024);
        assert!(MAX_FRAME_BYTES > (MAX_READ_BYTES as usize * 4 / 3));
    }

    #[test]
    fn source_unlock_debug_redacts_password() {
        let unlock: BitlockerSourceUnlock = serde_json::from_value(json!({
            "volumeObjectId":"volume:0:1",
            "recoveryPassword":"000000-000000-000000-000000-000000-000000-000000-000000"
        }))
        .unwrap();
        let rendered = format!("{unlock:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("000000-"));
    }

    #[test]
    fn bitlocker_leases_are_instance_scoped_and_isolated() {
        let leases_a = BitlockerLeases::default();
        let leases_b = BitlockerLeases::default();
        assert!(matches!(
            leases_a.root_objects("source-1"),
            Err(AppError::Unavailable(_))
        ));
        assert!(matches!(
            leases_a.read("source-1", "file-1", 0, (MAX_READ_BYTES as usize) + 1),
            Err(AppError::PayloadTooLarge(_))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let temp = tempfile::tempdir().unwrap();
            let image_path = temp.path().join("disk.dd");
            std::fs::write(&image_path, vec![0u8; 4096]).unwrap();
            let worker_path = temp.path().join("mock-tsk-worker.sh");
            let script = r#"#!/bin/sh
while IFS= read -r line; do
  rid=$(printf '%s\n' "$line" | sed -n 's/.*"request_id":"\([^"]*\)".*/\1/p')
  case "$line" in
    *'"type":"hello"'*)
      printf '{"type":"ready","request_id":"%s","protocol":"martyrdom.tsk-worker/v1"}\n' "$rid"
      ;;
    *'"type":"capabilities"'*)
      printf '{"type":"capabilities","request_id":"%s","capabilities":{"supports_bitlocker_recovery_password":true,"bitlocker_random_access_only":true}}\n' "$rid"
      ;;
    *'"type":"probe"'*)
      printf '{"type":"probe_result","request_id":"%s","probe":{"open_supported":true,"detected_format":"raw","identity":{"source_id":"img-1"}}}\n' "$rid"
      ;;
    *'"type":"open"'*)
      printf '{"type":"opened","request_id":"%s","opened":{"handle":"h1","identity":{"source_id":"img-1"},"root_objects":[{"object_id":"vol-1","kind":"volume","name":"Vol1","path":"/vol1","offset":0,"length":4096,"description":"BitLocker","allocated":true}]}}\n' "$rid"
      ;;
    *'"type":"unlock_bitlocker"'*)
      printf '{"type":"unlocked","request_id":"%s","unlocked":{"handle":"h2","read_only":true,"random_access":true,"root_objects":[{"object_id":"fs-1","kind":"file_system","name":"NTFS","path":"/","allocation":"allocated"}]}}\n' "$rid"
      ;;
    *'"type":"enumerate"'*)
      printf '{"type":"objects","request_id":"%s","page":{"objects":[{"object_id":"file-1","parent_id":"fs-1","kind":"file","name":"note.txt","path":"/note.txt","allocation":"allocated"}],"next_cursor":null}}\n' "$rid"
      ;;
    *'"type":"read"'*)
      printf '{"type":"bytes","request_id":"%s","read":{"offset":0,"requested_length":5,"returned_length":5,"data_base64":"aGVsbG8=","sha256":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"}}\n' "$rid"
      ;;
    *'"type":"close"'*)
      printf '{"type":"closed","request_id":"%s","handle":"h2"}\n' "$rid"
      ;;
    *'"type":"shutdown"'*)
      printf '{"type":"complete","request_id":"%s"}\n' "$rid"
      exit 0
      ;;
  esac
done
"#;
            std::fs::write(&worker_path, script).unwrap();
            let mut perms = std::fs::metadata(&worker_path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&worker_path, perms).unwrap();

            let spec = validate_disk_image(&image_path).unwrap();
            let make_unlock = || -> BitlockerSourceUnlock {
                serde_json::from_value(json!({
                    "volumeObjectId": "vol-1",
                    "recoveryPassword": "000000-000000-000000-000000-000000-000000-000000-000000"
                }))
                .unwrap()
            };

            leases_a
                .unlock_and_register_with_program(
                    "source-1",
                    &spec,
                    make_unlock(),
                    worker_path.as_os_str().to_owned(),
                )
                .unwrap();

            // A clone shares the same registry instance.
            let leases_a_clone = leases_a.clone();
            assert_eq!(leases_a_clone.root_objects("source-1").unwrap().len(), 1);
            let (objects, next) = leases_a_clone
                .enumerate("source-1", Some("fs-1"), None)
                .unwrap();
            assert_eq!(objects.len(), 1);
            assert!(next.is_none());
            assert_eq!(
                leases_a_clone.read("source-1", "file-1", 0, 5).unwrap(),
                b"hello"
            );

            // A separate instance does not see leases_a's registration.
            assert!(matches!(
                leases_b.root_objects("source-1"),
                Err(AppError::Unavailable(_))
            ));
            assert!(matches!(
                leases_b.enumerate("source-1", Some("fs-1"), None),
                Err(AppError::Unavailable(_))
            ));
            assert!(matches!(
                leases_b.read("source-1", "file-1", 0, 5),
                Err(AppError::Unavailable(_))
            ));

            // Removing from leases_b does not affect leases_a.
            leases_b.remove_lease("source-1");
            assert_eq!(leases_a.read("source-1", "file-1", 0, 5).unwrap(), b"hello");

            // leases_b can register the same source_id independently without conflict.
            leases_b
                .unlock_and_register_with_program(
                    "source-1",
                    &spec,
                    make_unlock(),
                    worker_path.as_os_str().to_owned(),
                )
                .unwrap();
            assert_eq!(leases_b.read("source-1", "file-1", 0, 5).unwrap(), b"hello");

            // Removing from leases_a removes from its clone, leaving leases_b intact.
            leases_a.remove_lease("source-1");
            assert!(matches!(
                leases_a_clone.read("source-1", "file-1", 0, 5),
                Err(AppError::Unavailable(_))
            ));
            assert_eq!(leases_b.read("source-1", "file-1", 0, 5).unwrap(), b"hello");
            leases_b.remove_lease("source-1");
        }
    }
}
