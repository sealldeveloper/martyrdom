use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use postmortem_browser_safari::{Artifact, PLUGIN_VERSION, ParseLimits, parse_input};
use serde::Deserialize;
use serde_json::{Map, Value, json};

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Message {
    Start {
        protocol: String,
        #[allow(dead_code)]
        run_id: String,
        #[serde(default)]
        config: WorkerConfig,
    },
    Input {
        input_id: String,
        staged_path: PathBuf,
        #[serde(default)]
        companions: Vec<PathBuf>,
        #[serde(default)]
        metadata: Map<String, Value>,
    },
    Cancel,
    Finish,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkerConfig {
    max_artifacts: Option<usize>,
    max_input_bytes: Option<u64>,
}

fn main() {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::channel::<Result<Message, String>>();
    let reader_cancelled = cancelled.clone();
    thread::spawn(move || {
        let stdin = io::stdin();
        for line in BufReader::new(stdin.lock()).lines() {
            let message = match line {
                Ok(line) => {
                    serde_json::from_str::<Message>(&line).map_err(|error| error.to_string())
                }
                Err(error) => Err(error.to_string()),
            };
            if matches!(message, Ok(Message::Cancel)) {
                reader_cancelled.store(true, Ordering::Relaxed);
            }
            if sender.send(message).is_err() {
                break;
            }
        }
    });

    let stdout = io::stdout();
    let mut output = BufWriter::new(stdout.lock());
    let mut started = false;
    let mut limits = ParseLimits::default();
    while let Ok(message) = receiver.recv() {
        let message = match message {
            Ok(message) => message,
            Err(error) => {
                emit(
                    &mut output,
                    json!({"type":"error","code":"INVALID_MESSAGE","message":error,"recoverable":true}),
                );
                continue;
            }
        };
        match message {
            Message::Start {
                protocol, config, ..
            } => {
                if protocol != "postmortem.plugin/v1" {
                    emit(
                        &mut output,
                        json!({"type":"error","code":"UNSUPPORTED_PROTOCOL","message":format!("unsupported protocol {protocol}"),"recoverable":false}),
                    );
                    continue;
                }
                limits = ParseLimits {
                    max_artifacts: config
                        .max_artifacts
                        .unwrap_or(1_000_000)
                        .clamp(1, 5_000_000),
                    max_input_bytes: config
                        .max_input_bytes
                        .unwrap_or(4 * 1024 * 1024 * 1024)
                        .clamp(1, 4 * 1024 * 1024 * 1024),
                };
                cancelled.store(false, Ordering::Relaxed);
                started = true;
                emit(
                    &mut output,
                    json!({"type":"ready","plugin_version":PLUGIN_VERSION}),
                );
            }
            Message::Input {
                input_id,
                staged_path,
                companions,
                metadata,
            } => {
                if !started {
                    emit(
                        &mut output,
                        json!({"type":"error","input_id":input_id,"code":"NOT_STARTED","message":"start must precede input","recoverable":true}),
                    );
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                let result = parse_input(
                    &staged_path,
                    &limits,
                    &cancelled,
                    |completed, total, message| {
                        emit(
                            &mut output,
                            json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                        );
                    },
                );
                match result {
                    Ok(mut parsed) => {
                        for artifact in &mut parsed.artifacts {
                            enrich(artifact, &metadata, companions.len());
                            emit(
                                &mut output,
                                json!({"type":"artifact","input_id":input_id,"artifact":artifact}),
                            );
                        }
                        for warning in &parsed.warnings {
                            emit(
                                &mut output,
                                json!({"type":"warning","input_id":input_id,"code":warning.code,"message":warning.message}),
                            );
                        }
                        emit(
                            &mut output,
                            json!({"type":"complete","input_id":input_id,"stats":{"artifacts":parsed.artifacts.len(),"warnings":parsed.warnings.len()}}),
                        );
                    }
                    Err(error) => {
                        let cancelled_run = cancelled.load(Ordering::Relaxed)
                            || error.to_string().contains("cancelled");
                        emit(
                            &mut output,
                            json!({"type":"error","input_id":input_id,"code":if cancelled_run {"CANCELLED"} else {"CORRUPT_OR_UNSUPPORTED_INPUT"},"message":error.to_string(),"recoverable":true}),
                        );
                    }
                }
            }
            Message::Cancel => cancelled.store(true, Ordering::Relaxed),
            Message::Finish => break,
        }
    }
}

fn enrich(artifact: &mut Artifact, metadata: &Map<String, Value>, companion_count: usize) {
    artifact
        .attributes
        .insert("browser_family".into(), Value::String("safari".into()));
    artifact
        .attributes
        .insert("browser".into(), Value::String("Safari".into()));
    let source_path = metadata_string(metadata, &["source_path", "sourcePath"]);
    let profile = metadata_string(metadata, &["profile", "profile_name", "profileName"])
        .or_else(|| source_path.as_deref().and_then(infer_safari_profile))
        .unwrap_or_else(|| "Default".into());
    let profile_path = metadata_string(
        metadata,
        &["profile_path", "profilePath", "source_root", "sourceRoot"],
    )
    .or_else(|| source_path.as_deref().and_then(infer_safari_profile_path));
    artifact
        .attributes
        .insert("profile".into(), Value::String(profile.clone()));
    artifact
        .attributes
        .insert("profile_name".into(), Value::String(profile));
    if let Some(profile_path) = profile_path {
        artifact
            .attributes
            .insert("profile_path".into(), Value::String(profile_path));
    }
    if let Some(source_path) = source_path {
        artifact
            .attributes
            .insert("source_path".into(), Value::String(source_path));
    }
    if let Some(value) = metadata
        .get("browser_version")
        .or_else(|| metadata.get("browserVersion"))
    {
        artifact
            .attributes
            .insert("browser_version".into(), value.clone());
    }
    artifact
        .attributes
        .insert("staged_companion_count".into(), json!(companion_count));
}

fn metadata_string(metadata: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| metadata.get(*key).and_then(Value::as_str))
        .map(ToOwned::to_owned)
}

fn infer_safari_profile(source_path: &str) -> Option<String> {
    let normalized = source_path.replace('\\', "/");
    let components = normalized
        .split('/')
        .filter(|component| !component.is_empty())
        .collect::<Vec<_>>();
    components
        .windows(2)
        .find(|pair| pair[0].eq_ignore_ascii_case("Profiles"))
        .map(|pair| pair[1].to_owned())
        .or_else(|| Some("Default".into()))
}

fn infer_safari_profile_path(source_path: &str) -> Option<String> {
    let normalized = source_path.replace('\\', "/");
    let components = normalized
        .split('/')
        .filter(|component| !component.is_empty())
        .collect::<Vec<_>>();
    let end = components
        .windows(2)
        .position(|pair| pair[0].eq_ignore_ascii_case("Profiles"))
        .map(|index| index + 1)
        .or_else(|| {
            components
                .iter()
                .position(|component| component.eq_ignore_ascii_case("Safari"))
        })
        .or_else(|| components.len().checked_sub(2))?;
    let joined = components[..=end].join("/");
    if normalized.starts_with("//") {
        Some(format!("//{joined}"))
    } else if normalized.starts_with('/') {
        Some(format!("/{joined}"))
    } else {
        Some(joined)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use postmortem_browser_safari::{Artifact, Provenance};

    fn artifact() -> Artifact {
        Artifact {
            artifact_type: "web.history".into(),
            category: "data".into(),
            timestamp: None,
            attributes: Map::new(),
            provenance: Provenance {
                table: "history_visits".into(),
                rowid: json!(1),
                schema_version: 1,
                columns: Vec::new(),
            },
            sensitivity: "private".into(),
        }
    }

    #[test]
    fn enriches_default_and_named_profiles_without_losing_spelling() {
        for (source, expected_profile, expected_path) in [
            (
                "/Users/Alice/Library/Safari/History.db",
                "Default",
                "/Users/Alice/Library/Safari",
            ),
            (
                "/Users/Alice/Library/Safari/Profiles/Work Profile/History.db",
                "Work Profile",
                "/Users/Alice/Library/Safari/Profiles/Work Profile",
            ),
            (
                "C:\\Evidence\\Library\\Safari\\History.db",
                "Default",
                "C:/Evidence/Library/Safari",
            ),
        ] {
            let mut metadata = Map::new();
            metadata.insert("source_path".into(), Value::String(source.into()));
            let mut value = artifact();
            enrich(&mut value, &metadata, 0);
            assert_eq!(value.attributes["profile"], expected_profile);
            assert_eq!(value.attributes["profile_name"], expected_profile);
            assert_eq!(value.attributes["profile_path"], expected_path);
        }
    }

    #[test]
    fn direct_profile_root_metadata_is_authoritative() {
        let mut metadata = Map::new();
        metadata.insert("source_path".into(), Value::String("History.db".into()));
        metadata.insert(
            "profile_name".into(),
            Value::String("Research Profile".into()),
        );
        metadata.insert(
            "profile_path".into(),
            Value::String("/mounted/direct-profile".into()),
        );
        let mut value = artifact();
        enrich(&mut value, &metadata, 2);
        assert_eq!(value.attributes["profile"], "Research Profile");
        assert_eq!(value.attributes["profile_path"], "/mounted/direct-profile");
    }
}

fn emit(output: &mut impl Write, value: Value) {
    if serde_json::to_writer(&mut *output, &value).is_ok() {
        let _ = output.write_all(b"\n");
        let _ = output.flush();
    }
}
