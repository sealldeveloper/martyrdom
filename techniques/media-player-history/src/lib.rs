//! Opt-in, bounded offline forensic parser for VLC, mpv, and Windows Photos
//! media playback and library history artifacts.

pub mod mpv;
pub mod photos;
pub mod util;
pub mod vlc;

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    mpv::parse_mpv_watch_later,
    photos::{SQLITE_HEADER, parse_windows_photos_db},
    util::{
        MediaSourceClassification, decode_text, extract_user_profile, path_basename,
        validate_source_path,
    },
    vlc::{parse_vlc_qt_interface_ini, parse_vlc_xspf},
};

pub const PLUGIN_ID: &str = "org.martyrdom.media.player-history";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 100_000;
pub const MAX_RECORDS_CAP: usize = 100_000;

#[derive(Clone, Deserialize)]
pub struct InputMessage {
    pub input_id: String,
    #[serde(default)]
    pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub records_extracted: u64,
    pub truncated: bool,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub progress_updates: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress_updates
            .push((completed, total, message.to_owned()));
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParserConfig {
    pub max_input_bytes: u64,
    pub max_records: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl ParserConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "maxRecords"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_records = obj.get("maxRecords").map_or(Ok(DEFAULT_MAX_RECORDS), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_RECORDS_CAP as u64)
                .map(|n| n as usize)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            max_input_bytes,
            max_records,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid media player history parser configuration")]
    InvalidConfig,
    #[error("invalid or untrusted source path context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("malformed or unsupported media player artifact: {0}")]
    Malformed(&'static str),
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} byte limit")]
    OutputLimit(u64),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization failure: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::Malformed(_) => "MALFORMED_INPUT",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::InvalidConfig | Self::OutputLimit(_) | Self::Json(_)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    VlcIni,
    VlcXspf,
    MpvWatchLater,
    WindowsPhotosSqlite,
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() || opened_meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(bytes)
}

fn has_sqlite_magic(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut header = [0u8; 16];
    matches!(f.read_exact(&mut header), Ok(())) && &header == SQLITE_HEADER
}

fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(raw) = input.metadata.get("source_path") {
        let s = raw.as_str().ok_or(PluginError::InvalidContext)?;
        validate_source_path(s)?;
        return Ok(s.to_owned());
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    if fallback.is_empty() || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback)
}

fn classify_input(source_path: &str, staged_path: &Path) -> Result<InputKind, PluginError> {
    let normalized = source_path.replace('\\', "/").to_ascii_lowercase();
    let basename = path_basename(source_path).to_ascii_lowercase();

    if basename == "mediadb.v1.sqlite" || normalized.ends_with(".sqlite") || has_sqlite_magic(staged_path) {
        return Ok(InputKind::WindowsPhotosSqlite);
    }
    if basename == "vlc-qt-interface.ini" {
        return Ok(InputKind::VlcIni);
    }
    if basename == "ml.xspf" || basename.ends_with(".xspf") {
        return Ok(InputKind::VlcXspf);
    }
    if normalized.contains("mpv/watch_later/") {
        return Ok(InputKind::MpvWatchLater);
    }

    Err(PluginError::Malformed(
        "file is not a recognized VLC, mpv, or Windows Photos artifact",
    ))
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        map.insert(key.to_owned(), json!(v));
    }
}

fn insert_classification(map: &mut Map<String, Value>, cls: &MediaSourceClassification) {
    insert_opt_str(map, "scheme", cls.scheme.as_deref());
    insert_opt_str(map, "decoded_path", cls.decoded_path.as_deref());
    map.insert("is_network_source".into(), json!(cls.is_network_source));
    insert_opt_str(map, "drive_letter", cls.drive_letter.as_deref());
    map.insert(
        "is_removable_or_non_system_drive".into(),
        json!(cls.is_removable_or_non_system_drive),
    );
}

pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let source_path = resolve_source_path(input)?;
    let user_profile = extract_user_profile(&source_path);

    let kind = classify_input(&source_path, &input.staged_path)?;

    match kind {
        InputKind::WindowsPhotosSqlite => {
            let parsed =
                parse_windows_photos_db(input, config.max_input_bytes, config.max_records, cancelled)?;
            let mut emitted = 0u64;
            for item in parsed.items {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("player".into(), json!("windows_photos"));
                attributes.insert("source_artifact".into(), json!("windows_photos_mediadb"));
                insert_opt_str(&mut attributes, "file_name", item.file_name.as_deref());
                insert_opt_str(&mut attributes, "folder_path", item.folder_path.as_deref());
                insert_opt_str(&mut attributes, "full_path", item.full_path.as_deref());
                insert_opt_str(&mut attributes, "date_taken", item.date_taken.as_deref());
                insert_opt_str(&mut attributes, "date_created", item.date_created.as_deref());
                insert_opt_str(&mut attributes, "date_modified", item.date_modified.as_deref());
                if let Some(sz) = item.file_size {
                    attributes.insert("file_size".into(), json!(sz));
                }
                if let Some(w) = item.width {
                    attributes.insert("width".into(), json!(w));
                }
                if let Some(h) = item.height {
                    attributes.insert("height".into(), json!(h));
                }
                if let Some(lat) = item.latitude {
                    attributes.insert("latitude".into(), json!(lat));
                }
                if let Some(lon) = item.longitude {
                    attributes.insert("longitude".into(), json!(lon));
                }
                if let Some(dur) = item.duration_ticks {
                    attributes.insert("duration_ticks".into(), json!(dur));
                }
                if let Some(mt) = item.media_type {
                    attributes.insert("media_type".into(), json!(mt));
                }
                insert_opt_str(&mut attributes, "mime_type", item.mime_type.as_deref());
                insert_opt_str(
                    &mut attributes,
                    "camera_manufacturer",
                    item.camera_manufacturer.as_deref(),
                );
                insert_opt_str(&mut attributes, "camera_model", item.camera_model.as_deref());
                attributes.insert("wal_staged".into(), json!(parsed.wal_staged));
                attributes.insert("opened_immutable".into(), json!(parsed.opened_immutable));
                insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "media.library_item".into(),
                    category: "media".into(),
                    timestamp: item.timestamp,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline Windows Photos MediaDb.v1.sqlite parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: parsed.sha256.clone(),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }
            sink.progress(
                parsed.bytes_read,
                Some(parsed.bytes_read),
                "Windows Photos MediaDb.v1.sqlite parsing complete",
            )?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read: parsed.bytes_read,
                records_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
        InputKind::VlcIni => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let bytes_read = bytes.len() as u64;
            let sha256 = hex::encode(Sha256::digest(&bytes));
            let text = decode_text(&bytes)?;
            let parsed = parse_vlc_qt_interface_ini(&text, config.max_records, cancelled)?;
            let mut emitted = 0u64;

            for entry in parsed.entries {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("player".into(), json!("vlc"));
                attributes.insert("source_artifact".into(), json!("vlc_qt_interface_ini"));
                attributes.insert("mrl".into(), json!(entry.mrl));
                attributes.insert("history_index".into(), json!(entry.index));
                if let Some(ms) = entry.playback_position_ms {
                    attributes.insert("playback_position_ms".into(), json!(ms));
                }
                insert_classification(&mut attributes, &entry.classification);
                insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "media.playback_history".into(),
                    category: "media".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline VLC vlc-qt-interface.ini parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "VLC vlc-qt-interface.ini parsing complete",
            )?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                records_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
        InputKind::VlcXspf => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let bytes_read = bytes.len() as u64;
            let sha256 = hex::encode(Sha256::digest(&bytes));
            let text = decode_text(&bytes)?;
            let parsed = parse_vlc_xspf(&text, config.max_records, cancelled)?;
            let mut emitted = 0u64;

            for track in parsed.tracks {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("player".into(), json!("vlc"));
                attributes.insert("source_artifact".into(), json!("vlc_ml_xspf"));
                attributes.insert("location".into(), json!(track.location));
                attributes.insert("track_index".into(), json!(track.index));
                insert_opt_str(&mut attributes, "title", track.title.as_deref());
                insert_opt_str(&mut attributes, "creator", track.creator.as_deref());
                insert_opt_str(&mut attributes, "album", track.album.as_deref());
                if let Some(dur) = track.duration_ms {
                    attributes.insert("duration_ms".into(), json!(dur));
                }
                insert_classification(&mut attributes, &track.classification);
                insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "media.library_item".into(),
                    category: "media".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline VLC ml.xspf parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }
            sink.progress(bytes_read, Some(bytes_read), "VLC ml.xspf parsing complete")?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                records_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
        InputKind::MpvWatchLater => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let bytes_read = bytes.len() as u64;
            let sha256 = hex::encode(Sha256::digest(&bytes));
            let text = decode_text(&bytes)?;
            let entry = parse_mpv_watch_later(&source_path, &text)?;

            let mut attributes = Map::new();
            attributes.insert("player".into(), json!("mpv"));
            attributes.insert("source_artifact".into(), json!("mpv_watch_later"));
            attributes.insert("filename_hash".into(), json!(entry.filename_hash));
            attributes.insert("is_redirect_entry".into(), json!(entry.is_redirect_entry));
            insert_opt_str(&mut attributes, "media_path", entry.media_path.as_deref());
            if let Some(ref cls) = entry.classification {
                insert_classification(&mut attributes, cls);
            }
            if let Some(start) = entry.start_seconds {
                attributes.insert("start_seconds".into(), json!(start));
            }
            if let Some(vol) = entry.volume {
                attributes.insert("volume".into(), json!(vol));
            }
            if !entry.options.is_empty() {
                attributes.insert("options".into(), serde_json::to_value(&entry.options)?);
            }
            insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

            sink.artifact(Artifact {
                artifact_type: "media.playback_history".into(),
                category: "media".into(),
                timestamp: None,
                attributes,
                provenance: Provenance {
                    source: source_path,
                    input_id: input.input_id.clone(),
                    operation: "offline mpv watch_later parsing".into(),
                    parser: PLUGIN_ID.into(),
                    parser_version: PLUGIN_VERSION.into(),
                    sha256,
                },
                sensitivity: "private".into(),
            })?;
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "mpv watch_later parsing complete",
            )?;
            Ok(ParseStats {
                artifacts: 1,
                warnings: entry.warnings,
                bytes_read,
                records_extracted: 1,
                truncated: false,
                cancelled: false,
            })
        }
    }
}
