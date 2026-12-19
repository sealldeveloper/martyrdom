//! Opt-in offline forensic parser for location and fitness history artifacts:
//! - Google Takeout `Records.json`, Semantic Location History, and on-device `Timeline.json`
//! - Garmin FIT (`.fit`) binary activity files
//! - Garmin Training Center XML (`.tcx`)
//! - GPX (`.gpx`) tracks, routes, waypoints, and Apple Health workout routes
//! - Apple Health `export.xml` workouts and bounded key health records

pub mod apple_health;
pub mod fit;
pub mod geo;
pub mod google;
pub mod gpx;
pub mod model;
pub mod tcx;
pub mod time;
pub mod xml_util;

use std::{
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use sha2::{Digest, Sha256};

pub use model::{
    Artifact, ArtifactSink, CollectingSink, DEFAULT_MAX_HEALTH_RECORDS, DEFAULT_MAX_INPUT_BYTES,
    DEFAULT_MAX_RECORDS, Emitter, HARD_MAX_HEALTH_RECORDS, HARD_MAX_INPUT_BYTES, HARD_MAX_RECORDS,
    InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseStats, ParserConfig, PluginError, Provenance,
};

const STREAM_BUF_BYTES: usize = 64 * 1024;
const MAX_FIT_BYTES: u64 = 128 * 1024 * 1024;

/// Inspect, validate, hash, and stream-parse a staged location or fitness artifact file,
/// emitting `geo.location` and/or `health.activity_record` artifacts to `sink`.
pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let source = resolve_source_path(input)?;

    let lmeta = std::fs::symlink_metadata(&input.staged_path)?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    if lmeta.len() > config.max_input_bytes {
        return Err(PluginError::InputLimit);
    }

    let mut file = File::open(&input.staged_path)?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    if fmeta.len() > config.max_input_bytes {
        return Err(PluginError::InputLimit);
    }

    if fmeta.len() == 0 {
        return Ok(ParseStats::default());
    }

    // Pass 1: streaming SHA-256 over the already-opened file descriptor + capture leading sample.
    let (sha256, hashed_bytes, sample) =
        hash_and_sample(&mut file, config.max_input_bytes, &cancelled)?;
    file.seek(SeekFrom::Start(0))?;

    let mut emitter = Emitter::new(
        &source,
        &input.input_id,
        &sha256,
        hashed_bytes,
        config,
        cancelled,
        sink,
    );

    if fit::looks_like_fit(&sample) {
        let fit_limit = config.max_input_bytes.min(MAX_FIT_BYTES);
        if hashed_bytes > fit_limit {
            return Err(PluginError::InputLimit);
        }
        let mut bytes = Vec::with_capacity(hashed_bytes as usize);
        file.take(fit_limit).read_to_end(&mut bytes)?;
        fit::parse_fit_bytes(&bytes, &mut emitter)?;
        return Ok(emitter.stats);
    }

    let leading = first_significant_byte(&sample);
    match leading {
        Some(b'{') => {
            let reader =
                BufReader::with_capacity(STREAM_BUF_BYTES, file.take(config.max_input_bytes));
            google::parse_google_json(reader, &mut emitter)?;
            Ok(emitter.stats)
        }
        Some(b'<') => {
            let root = {
                let sniff_reader = BufReader::with_capacity(
                    16 * 1024,
                    (&mut file).take(config.max_input_bytes),
                );
                xml_util::sniff_xml_root(sniff_reader)?
            };
            file.seek(SeekFrom::Start(0))?;
            let reader =
                BufReader::with_capacity(STREAM_BUF_BYTES, file.take(config.max_input_bytes));
            match root.as_deref() {
                Some("TrainingCenterDatabase") => {
                    tcx::parse_tcx(reader, &mut emitter)?;
                    Ok(emitter.stats)
                }
                Some("gpx") => {
                    gpx::parse_gpx(reader, &source, &mut emitter)?;
                    Ok(emitter.stats)
                }
                Some("HealthData") => {
                    apple_health::parse_apple_health_export(reader, &mut emitter)?;
                    Ok(emitter.stats)
                }
                _ => Err(PluginError::UnsupportedInput),
            }
        }
        _ => Err(PluginError::UnsupportedInput),
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn hash_and_sample(
    file: &mut File,
    max_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<(String, u64, Vec<u8>), PluginError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_BUF_BYTES];
    let mut sample = Vec::with_capacity(512);
    let mut total: u64 = 0;

    loop {
        check_cancelled(cancelled)?;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(PluginError::InputLimit);
        }
        if sample.len() < 512 {
            let take = (512 - sample.len()).min(n);
            sample.extend_from_slice(&buf[..take]);
        }
        hasher.update(&buf[..n]);
    }

    Ok((hex::encode(hasher.finalize()), total, sample))
}

fn first_significant_byte(sample: &[u8]) -> Option<u8> {
    let slice = sample.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(sample);
    slice.iter().copied().find(|b| !b.is_ascii_whitespace())
}

fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(val) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
    {
        let s = val.as_str().ok_or(PluginError::InvalidContext)?;
        if s.is_empty() || s.len() > 4096 || s.chars().any(char::is_control) {
            return Err(PluginError::InvalidContext);
        }
        return Ok(s.replace('\\', "/"));
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    if fallback.is_empty() || fallback.len() > 4096 || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback.replace('\\', "/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strict_config_allowlist_and_bounds() {
        assert_eq!(
            ParserConfig::from_json(&serde_json::Value::Null).unwrap(),
            ParserConfig::default()
        );
        assert_eq!(
            ParserConfig::from_json(&json!({})).unwrap(),
            ParserConfig::default()
        );

        let custom = ParserConfig::from_json(&json!({
            "maxInputBytes": 2_097_152,
            "maxRecords": 500,
            "maxHealthRecords": 250
        }))
        .unwrap();
        assert_eq!(custom.max_input_bytes, 2_097_152);
        assert_eq!(custom.max_records, 500);
        assert_eq!(custom.max_health_records, 250);

        let err = ParserConfig::from_json(&json!({"secretKey": "do-not-echo"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("secretKey"));
        assert!(!err.to_string().contains("do-not-echo"));

        assert!(ParserConfig::from_json(&json!({"maxRecords": 0})).is_err());
        assert!(ParserConfig::from_json(&json!({"maxHealthRecords": 0})).is_err());
        assert!(ParserConfig::from_json(&json!({"maxRecords": HARD_MAX_RECORDS + 1})).is_err());
        assert!(
            ParserConfig::from_json(&json!({"maxHealthRecords": HARD_MAX_HEALTH_RECORDS + 1}))
                .is_err()
        );
        assert!(
            ParserConfig::from_json(&json!({"maxInputBytes": HARD_MAX_INPUT_BYTES + 1})).is_err()
        );
    }
}
