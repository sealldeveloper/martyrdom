//! Offline **classic** Teams desktop-config.json preference inventory. No
//! message, identity, token, session, or account extraction.
use std::{
    collections::HashSet, fs::{self, File, Metadata, OpenOptions}, io::{self, Read},
    path::Path, sync::atomic::{AtomicBool, Ordering},
};
use serde::{Deserialize, Deserializer, Serialize, de::{self, MapAccess, SeqAccess, Visitor}};
use serde_json::{Map, Value};
use thiserror::Error;
#[cfg(windows)]
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_OPEN_REPARSE_POINT, GetDriveTypeW, GetFileInformationByHandle,
};

pub mod protocol;
const ID: &str = "org.martyrdom.chat.teams-desktop-config";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_INPUT: u64 = 65_536;

#[derive(Debug, Error)]
pub enum Error {
    #[error("operation cancelled")] Cancelled,
    #[error("unsupported evidence location or staged file type")] Unsupported,
    #[error("staged input changed while reading")] Changed,
    #[error("input exceeds hard byte limit")] InputLimit,
    #[error("invalid configuration or source metadata")] Metadata,
    #[error("malformed or ambiguous JSON evidence")] Malformed,
    #[error("invalid or out-of-order protocol command")] Protocol,
    #[error("output limit reached")] OutputLimit,
    #[error("I/O operation failed")] Io(#[from] io::Error),
}
impl Error {
    fn code(&self) -> &'static str { match self {
        Self::Cancelled => "CANCELLED", Self::Unsupported => "UNSUPPORTED_INPUT",
        Self::Changed => "INPUT_CHANGED", Self::InputLimit => "INPUT_LIMIT",
        Self::Metadata => "INVALID_METADATA", Self::Malformed => "MALFORMED_EVIDENCE",
        Self::Protocol => "PROTOCOL_ERROR", Self::OutputLimit => "OUTPUT_LIMIT", Self::Io(_) => "IO_ERROR",
    } }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub input_id: String,
    pub staged_path: std::path::PathBuf,
    #[serde(default)] pub object_id: Option<Value>,
    #[serde(default)] pub companions: Vec<std::path::PathBuf>,
    #[serde(default)] pub metadata: Map<String, Value>,
}

#[derive(Debug, Default, Serialize)]
pub struct Stats { pub artifacts: u64, pub warnings: u64, pub bytes_read: u64 }
#[derive(Debug, Serialize)]
pub struct Artifact {
    #[serde(rename="type")] pub kind: &'static str,
    pub category: &'static str,
    pub sensitivity: &'static str,
    pub attributes: Attributes,
    pub provenance: Provenance,
}
#[derive(Debug, Serialize)]
pub struct Provenance { pub source: String, pub parser: &'static str, pub parser_version: &'static str }
#[derive(Debug, Serialize, Default)]
pub struct Preferences {
    #[serde(skip_serializing_if="Option::is_none")] pub open_as_hidden: Option<bool>,
    #[serde(skip_serializing_if="Option::is_none")] pub running_on_close: Option<bool>,
    #[serde(skip_serializing_if="Option::is_none")] pub disable_gpu: Option<bool>,
    #[serde(skip_serializing_if="Option::is_none")] pub register_as_im_provider: Option<bool>,
    #[serde(skip_serializing_if="Option::is_none")] pub enable_media_logging_preference_key: Option<bool>,
}
#[derive(Debug, Serialize)]
pub struct Attributes {
    pub application: &'static str,
    pub assessment: &'static str,
    pub preferences: Preferences,
    #[serde(skip_serializing_if="Option::is_none")] pub current_web_language: Option<String>,
    #[serde(skip_serializing_if="Option::is_none")] pub last_known_electron_version: Option<String>,
}
pub enum Observation { Warning(&'static str, &'static str), Artifact(Artifact) }

fn admissible_source(source: &str) -> bool {
    if source.len() > 4096 || source.is_empty() || source.chars().any(char::is_control) { return false; }
    let replaced = source.replace('\\', "/");
    let parts: Vec<_> = replaced.split('/').collect();
    if parts.iter().any(|s| s.is_empty() || *s == "." || *s == ".." || s.contains(':')) {
        // Allow a single drive letter only at the beginning.
        if !(parts.first().is_some_and(|p| p.is_empty()) &&
            parts[1..].iter().all(|s| !s.is_empty() && *s != "." && *s != ".." && !s.contains(':')))
            && !(parts.first().is_some_and(|p| p.len() == 2 && p.as_bytes()[0].is_ascii_alphabetic() && p.as_bytes()[1] == b':') &&
                parts[1..].iter().all(|s| !s.is_empty() && *s != "." && *s != ".." && !s.contains(':'))) {
            return false;
        }
    }
    let start = if parts[0].is_empty() || (parts[0].len() == 2 && parts[0].ends_with(':')) { 1 } else { 0 };
    let p = &parts[start..];
    p.len() == 7
        && p[0].eq_ignore_ascii_case("Users")
        && !p[1].is_empty() && p[1].len() <= 255
        && p[2].eq_ignore_ascii_case("AppData")
        && p[3].eq_ignore_ascii_case("Roaming")
        && p[4].eq_ignore_ascii_case("Microsoft")
        && p[5].eq_ignore_ascii_case("Teams")
        && p[6].eq_ignore_ascii_case("desktop-config.json")
}

fn declared_size(meta: &Map<String, Value>) -> Result<Option<u64>, Error> {
    meta.get("size").map(|v| v.as_u64().or_else(|| {
        let s = v.as_str()?;
        (s.len() <= 20 && !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten()
    }).ok_or(Error::Metadata)).transpose()
}

pub fn parse(input: &Input, cancelled: &AtomicBool) -> Result<(Stats, Vec<Observation>), Error> {
    parse_with_limit(input, cancelled, MAX_INPUT)
}

pub fn parse_with_limit(input: &Input, cancelled: &AtomicBool, max_input_bytes: u64) -> Result<(Stats, Vec<Observation>), Error> {
    if !(1..=MAX_INPUT).contains(&max_input_bytes) { return Err(Error::Metadata); }
    if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
    if !input.companions.is_empty() { /* Never open declared companions. */ }
    let source = input.metadata.get("source_path").and_then(Value::as_str).ok_or(Error::Metadata)?;
    if !admissible_source(source) { return Err(Error::Unsupported); }
    if input.metadata.contains_key("sourcePath") && input.metadata.get("sourcePath").and_then(Value::as_str) != Some(source) { return Err(Error::Metadata); }
    if input.metadata.get("basename").is_some_and(|v| v.as_str().is_none_or(|s| !s.eq_ignore_ascii_case("desktop-config.json"))) { return Err(Error::Metadata); }
    if input.metadata.contains_key("materialization") { return Err(Error::Unsupported); } // partial/prefix evidence is not a JSON document.
    let size = declared_size(&input.metadata)?;
    if size.is_some_and(|n| n > max_input_bytes) { return Err(Error::InputLimit); }
    let bytes = read_bounded(&input.staged_path, size, max_input_bytes, cancelled)?;
    let mut result = Stats { bytes_read: bytes.len() as u64, ..Stats::default() };
    let mut observations = Vec::new();
    if !input.companions.is_empty() {
        observations.push(Observation::Warning("COMPANIONS_IGNORED", "Declared companion files were not opened."));
    }
    let root = parse_json_unique(&bytes)?;
    let map = root.as_object().ok_or(Error::Malformed)?;
    let pref = match map.get("appPreferenceSettings") {
        Some(Value::Object(obj)) => Some(obj),
        Some(_) => return Err(Error::Malformed),
        None => None,
    };
    let mut preferences = Preferences::default();
    if let Some(pref) = pref {
        for (key, slot) in [
            ("openAsHidden", &mut preferences.open_as_hidden),
            ("runningOnClose", &mut preferences.running_on_close),
            ("disableGpu", &mut preferences.disable_gpu),
            ("registerAsIMProvider", &mut preferences.register_as_im_provider),
            ("enableMediaLoggingPreferenceKey", &mut preferences.enable_media_logging_preference_key),
        ] {
            if let Some(value) = pref.get(key) { *slot = Some(value.as_bool().ok_or(Error::Malformed)?); }
        }
    }
    let language = map.get("currentWebLanguage").map(|v| {
        let text = v.as_str().ok_or(Error::Malformed)?;
        if !(2..=24).contains(&text.len()) || !text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(Error::Malformed);
        }
        Ok(text.to_owned())
    }).transpose()?;
    let version = map.get("lastKnownElectronVersion").map(|v| {
        let text = v.as_str().ok_or(Error::Malformed)?;
        if !(3..=30).contains(&text.len()) || !text.bytes().all(|b| b.is_ascii_digit() || b == b'.') || !text.bytes().any(|b| b == b'.') {
            return Err(Error::Malformed);
        }
        Ok(text.to_owned())
    }).transpose()?;
    if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
    let has_preference = preferences.open_as_hidden.is_some() || preferences.running_on_close.is_some()
        || preferences.disable_gpu.is_some() || preferences.register_as_im_provider.is_some()
        || preferences.enable_media_logging_preference_key.is_some();
    if has_preference || language.is_some() || version.is_some() {
        let source = source.replace('\\', "/");
        observations.push(Observation::Artifact(Artifact {
            kind: "app.teams_desktop_config", category: "application", sensitivity: "sensitive",
            attributes: Attributes { application: "classic_microsoft_teams", assessment: "settings_on_disk_not_proof_of_execution", preferences,
                current_web_language: language, last_known_electron_version: version },
            provenance: Provenance { source, parser: ID, parser_version: VERSION },
        }));
        result.artifacts += 1;
    } else {
        observations.push(Observation::Warning("UNSUPPORTED_SCHEMA", "No validated, non-sensitive classic Teams setting was present; no usage inferred."));
        result.warnings += 1;
    }
    if input.companions.len() > 0 { result.warnings += 1; }
    Ok((result, observations))
}

#[cfg(unix)]
fn read_bounded(path: &Path, expected_size: Option<u64>, max_input_bytes: u64, cancelled: &AtomicBool) -> Result<Vec<u8>, Error> {
    let original = fs::symlink_metadata(path)?;
    if !original.file_type().is_file() { return Err(Error::Unsupported); }
    if original.len() > max_input_bytes { return Err(Error::InputLimit); }
    if expected_size.is_some_and(|s| s != original.len()) { return Err(Error::Metadata); }
    let mut file = open_no_follow(path)?;
    let opened = file.metadata()?;
    if !opened.file_type().is_file() || !same_file(&original, &opened) { return Err(Error::Changed); }
    let mut data = Vec::with_capacity(opened.len() as usize);
    let mut buf = [0_u8; 4096];
    while data.len() < opened.len() as usize {
        if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
        let take = (opened.len() as usize - data.len()).min(buf.len());
        let n = file.read(&mut buf[..take])?;
        if n == 0 { return Err(Error::Changed); }
        data.extend_from_slice(&buf[..n]);
    }
    if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
    let after = fs::symlink_metadata(path)?;
    if !after.file_type().is_file() || !same_file(&opened, &after) || !same_file(&opened, &file.metadata()?) { return Err(Error::Changed); }
    Ok(data)
}
#[cfg(unix)]
fn open_no_follow(path: &Path) -> Result<File, Error> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(path)?)
}
// Open the *final reparse point* itself, never its target. Ancestors must
// remain coordinator-controlled; this is not a full openat2-style walk.
#[cfg(windows)]
fn open_no_follow(path: &Path) -> Result<File, Error> {
    Ok(OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?)
}
#[cfg(unix)]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino() && a.len() == b.len()
        && a.mtime() == b.mtime() && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime() && a.ctime_nsec() == b.ctime_nsec()
}
#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    volume: u32, index_hi: u32, index_lo: u32,
    size_hi: u32, size_lo: u32, write_hi: u32, write_lo: u32,
}
#[cfg(windows)]
fn file_identity(file: &File) -> Result<FileIdentity, Error> {
    use std::mem::MaybeUninit;
    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: the owned file handle remains open while Windows writes the
    // entire structure; assume_init is reachable only on successful return.
    let success = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
    if success == 0 { return Err(Error::Io(io::Error::last_os_error())); }
    let info = unsafe { info.assume_init() };
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (info.nFileIndexHigh == 0 && info.nFileIndexLow == 0)
        || info.dwVolumeSerialNumber == 0 { return Err(Error::Unsupported); }
    Ok(FileIdentity {
        volume: info.dwVolumeSerialNumber,
        index_hi: info.nFileIndexHigh, index_lo: info.nFileIndexLow,
        size_hi: info.nFileSizeHigh, size_lo: info.nFileSizeLow,
        write_hi: info.ftLastWriteTime.dwHighDateTime,
        write_lo: info.ftLastWriteTime.dwLowDateTime,
    })
}
#[cfg(windows)]
fn read_bounded(path: &Path, expected_size: Option<u64>, max_input_bytes: u64, cancelled: &AtomicBool) -> Result<Vec<u8>, Error> {
    use std::path::{Component, Prefix};
    if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
    // A staged UNC/device path or mapped network drive would make this
    // network:false worker contact remote storage before it can reject a
    // reparse point. Only local drive-rooted coordinator staging is allowed.
    let letter = match path.components().next() {
        Some(Component::Prefix(prefix)) if path.is_absolute() => match prefix.kind() {
            Prefix::Disk(letter) => letter,
            _ => return Err(Error::Unsupported),
        },
        _ => return Err(Error::Unsupported),
    };
    if path.components().any(|component| matches!(component, Component::ParentDir)) {
        return Err(Error::Unsupported);
    }
    let drive_root = [letter as u16, b':' as u16, b'\\' as u16, 0];
    let drive_type = unsafe { GetDriveTypeW(drive_root.as_ptr()) };
    if !matches!(drive_type, 2 | 3) { return Err(Error::Unsupported); }
    let mut file = open_no_follow(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() { return Err(Error::Unsupported); }
    let before = file_identity(&file)?;
    if metadata.len() != (u64::from(before.size_hi) << 32 | u64::from(before.size_lo)) { return Err(Error::Changed); }
    if expected_size.is_some_and(|n| n != metadata.len()) { return Err(Error::Metadata); }
    if metadata.len() > max_input_bytes { return Err(Error::InputLimit); }
    let mut data = Vec::with_capacity(metadata.len() as usize);
    let mut buf = [0_u8; 4096];
    while data.len() < metadata.len() as usize {
        if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
        let take = (metadata.len() as usize - data.len()).min(buf.len());
        let n = file.read(&mut buf[..take])?;
        if n == 0 { return Err(Error::Changed); }
        data.extend_from_slice(&buf[..n]);
    }
    if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
    if file_identity(&file)? != before { return Err(Error::Changed); }
    let reopened = open_no_follow(path)?;
    if !reopened.metadata()?.file_type().is_file() || file_identity(&reopened)? != before { return Err(Error::Changed); }
    Ok(data)
}
#[cfg(not(any(unix, windows)))]
fn read_bounded(_path: &Path, _expected_size: Option<u64>, _max_input_bytes: u64, _cancelled: &AtomicBool) -> Result<Vec<u8>, Error> { Err(Error::Unsupported) }

pub(crate) fn parse_json_unique(bytes: &[u8]) -> Result<Value, Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = StrictValue::deserialize(&mut deserializer).map_err(|_| Error::Malformed)?.0;
    deserializer.end().map_err(|_| Error::Malformed)?;
    Ok(value)
}

// serde_json::Value silently accepts duplicate object keys. This deserializer
// rejects duplicates at *all* depths, including ignored/private subtrees.
struct StrictValue(Value);
impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit;
        impl<'de> Visitor<'de> for Visit {
            type Value = StrictValue;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "a JSON value with unique object keys") }
            fn visit_bool<E: de::Error>(self, x: bool) -> Result<Self::Value, E> { Ok(StrictValue(Value::Bool(x))) }
            fn visit_i64<E: de::Error>(self, x: i64) -> Result<Self::Value, E> { Ok(StrictValue(Value::from(x))) }
            fn visit_u64<E: de::Error>(self, x: u64) -> Result<Self::Value, E> { Ok(StrictValue(Value::from(x))) }
            fn visit_f64<E: de::Error>(self, x: f64) -> Result<Self::Value, E> { serde_json::Number::from_f64(x).map(Value::Number).map(StrictValue).ok_or_else(|| E::custom("non-finite number")) }
            fn visit_str<E: de::Error>(self, x: &str) -> Result<Self::Value, E> { Ok(StrictValue(Value::String(x.to_owned()))) }
            fn visit_string<E: de::Error>(self, x: String) -> Result<Self::Value, E> { Ok(StrictValue(Value::String(x))) }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> { Ok(StrictValue(Value::Null)) }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> { Ok(StrictValue(Value::Null)) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
                let mut list = Vec::new();
                while let Some(v) = a.next_element::<StrictValue>()? { list.push(v.0); }
                Ok(StrictValue(Value::Array(list)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
                let mut keys = HashSet::new();
                let mut out = Map::new();
                while let Some(key) = a.next_key::<String>()? {
                    if !keys.insert(key.clone()) { return Err(de::Error::custom("duplicate JSON key")); }
                    let value = a.next_value::<StrictValue>()?;
                    out.insert(key, value.0);
                }
                Ok(StrictValue(Value::Object(out)))
            }
        }
        d.deserialize_any(Visit)
    }
}
