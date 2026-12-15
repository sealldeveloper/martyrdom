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

use martyrdom_browser_firefox::{
    Artifact, LoginDecryptConfig, PLUGIN_VERSION, ParseLimits, installed_xpi_path,
    parse_content_preferences, parse_cookies, parse_extensions, parse_favicons, parse_formhistory,
    parse_legacy_downloads, parse_logins_json, parse_permissions, parse_places, parse_preferences,
    parse_session, parse_signons, parse_web_storage, parse_xpi,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

#[derive(Deserialize)]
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

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkerConfig {
    max_artifacts: Option<usize>,
    max_input_bytes: Option<u64>,
    firefox_decrypt_logins: Option<bool>,
    firefox_primary_password: Option<Zeroizing<String>>,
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
                    let line = Zeroizing::new(line);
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
    let mut decrypt_logins = false;
    let mut primary_password = Zeroizing::new(String::new());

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
                if protocol != "martyrdom.plugin/v1" {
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
                decrypt_logins = config.firefox_decrypt_logins.unwrap_or(false);
                let candidate_password = config
                    .firefox_primary_password
                    .unwrap_or_else(|| Zeroizing::new(String::new()));
                if !decrypt_logins && !candidate_password.is_empty() {
                    started = false;
                    primary_password = Zeroizing::new(String::new());
                    emit(
                        &mut output,
                        json!({"type":"error","code":"INVALID_CONFIG","message":"Firefox Primary Password requires firefoxDecryptLogins=true","recoverable":false}),
                    );
                    continue;
                }
                if candidate_password.len() > 1024 || candidate_password.contains('\0') {
                    started = false;
                    primary_password = Zeroizing::new(String::new());
                    emit(
                        &mut output,
                        json!({"type":"error","code":"INVALID_CONFIG","message":"Firefox Primary Password must be at most 1024 bytes and contain no NUL byte","recoverable":false}),
                    );
                    continue;
                }
                primary_password = candidate_password;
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
                let basename = metadata
                    .get("basename")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| {
                        staged_path
                            .file_name()
                            .and_then(|value| value.to_str())
                            .map(str::to_owned)
                    })
                    .unwrap_or_default();
                let result = if basename.eq_ignore_ascii_case("places.sqlite") {
                    parse_places(
                        &staged_path,
                        &limits,
                        &cancelled,
                        |completed, total, message| {
                            emit(
                                &mut output,
                                json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                            );
                        },
                    )
                } else if basename.eq_ignore_ascii_case("downloads.sqlite") {
                    parse_legacy_downloads(
                        &staged_path,
                        &limits,
                        &cancelled,
                        |completed, total, message| {
                            emit(
                                &mut output,
                                json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                            );
                        },
                    )
                } else if basename.eq_ignore_ascii_case("favicons.sqlite") {
                    parse_favicons(
                        &staged_path,
                        &limits,
                        &cancelled,
                        |completed, total, message| {
                            emit(
                                &mut output,
                                json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                            );
                        },
                    )
                } else if basename.eq_ignore_ascii_case("cookies.sqlite") {
                    parse_cookies(
                        &staged_path,
                        &limits,
                        &cancelled,
                        |completed, total, message| {
                            emit(
                                &mut output,
                                json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                            );
                        },
                    )
                } else if basename.eq_ignore_ascii_case("signons.sqlite") {
                    parse_signons(
                        &staged_path,
                        &limits,
                        &cancelled,
                        &LoginDecryptConfig {
                            enabled: decrypt_logins,
                            primary_password: primary_password.as_str(),
                            companions: &companions,
                            metadata: Some(&metadata),
                        },
                        |completed, total, message| {
                            emit(
                                &mut output,
                                json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                            );
                        },
                    )
                } else if basename.eq_ignore_ascii_case("logins.json")
                    || basename.eq_ignore_ascii_case("logins-backup.json")
                {
                    parse_logins_json(
                        &staged_path,
                        &limits,
                        &cancelled,
                        &LoginDecryptConfig {
                            enabled: decrypt_logins,
                            primary_password: primary_password.as_str(),
                            companions: &companions,
                            metadata: Some(&metadata),
                        },
                        |completed, total, message| {
                            emit(
                                &mut output,
                                json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                            );
                        },
                    )
                } else if basename.eq_ignore_ascii_case("formhistory.sqlite") {
                    parse_formhistory(
                        &staged_path,
                        &limits,
                        &cancelled,
                        |completed, total, message| {
                            emit(
                                &mut output,
                                json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                            );
                        },
                    )
                } else if is_firefox_session_input(&basename, &metadata) {
                    parse_session(
                        &staged_path,
                        &limits,
                        &cancelled,
                        |completed, total, message| {
                            emit(
                                &mut output,
                                json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                            );
                        },
                    )
                } else if basename.eq_ignore_ascii_case("prefs.js")
                    || basename.eq_ignore_ascii_case("user.js")
                {
                    parse_preferences(
                        &staged_path,
                        &limits,
                        &cancelled,
                        |completed, total, message| {
                            emit(
                                &mut output,
                                json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                            );
                        },
                    )
                } else if basename.eq_ignore_ascii_case("content-prefs.sqlite") {
                    parse_content_preferences(
                        &staged_path,
                        &limits,
                        &cancelled,
                        |completed, total, message| {
                            emit(
                                &mut output,
                                json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                            );
                        },
                    )
                } else if basename.eq_ignore_ascii_case("webappsstore.sqlite")
                    || (basename.eq_ignore_ascii_case("data.sqlite")
                        && is_firefox_local_storage_path(&metadata))
                {
                    parse_web_storage(
                        &staged_path,
                        &limits,
                        &cancelled,
                        |completed, total, message| {
                            emit(
                                &mut output,
                                json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                            );
                        },
                    )
                } else if basename.eq_ignore_ascii_case("extensions.json")
                    || basename.eq_ignore_ascii_case("addons.json")
                {
                    parse_extensions(
                        &staged_path,
                        &limits,
                        &cancelled,
                        |completed, total, message| {
                            emit(
                                &mut output,
                                json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                            );
                        },
                    )
                } else if basename.to_ascii_lowercase().ends_with(".xpi")
                    && metadata
                        .get("source_path")
                        .and_then(Value::as_str)
                        .is_some_and(installed_xpi_path)
                {
                    parse_xpi(
                        &staged_path,
                        &limits,
                        &cancelled,
                        |completed, total, message| {
                            emit(
                                &mut output,
                                json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                            );
                        },
                    )
                } else if basename.eq_ignore_ascii_case("permissions.sqlite") {
                    parse_permissions(
                        &staged_path,
                        &limits,
                        &cancelled,
                        |completed, total, message| {
                            emit(
                                &mut output,
                                json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}),
                            );
                        },
                    )
                } else {
                    emit(
                        &mut output,
                        json!({"type":"error","input_id":input_id,"code":"UNSUPPORTED_INPUT","message":format!("unsupported Firefox database {basename:?}"),"recoverable":true}),
                    );
                    continue;
                };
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
                            json!({"type":"error","input_id":input_id,"code":if cancelled_run {"CANCELLED"} else {"CORRUPT_OR_UNSUPPORTED_DATABASE"},"message":error.to_string(),"recoverable":true}),
                        );
                    }
                }
            }
            Message::Cancel => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Message::Finish => break,
        }
    }
}

fn enrich(artifact: &mut Artifact, metadata: &Map<String, Value>, companion_count: usize) {
    artifact
        .attributes
        .insert("browser_family".into(), Value::String("firefox".into()));
    artifact.attributes.insert(
        "browser".into(),
        metadata
            .get("browser")
            .cloned()
            .unwrap_or_else(|| Value::String("Mozilla Firefox".into())),
    );
    artifact
        .attributes
        .insert("staged_companion_count".into(), json!(companion_count));
    for key in [
        "profile",
        "profile_name",
        "profile_path",
        "source_path",
        "browser_version",
    ] {
        if let Some(value) = metadata.get(key) {
            artifact.attributes.insert(key.into(), value.clone());
        }
    }

    if let Some(source_path) = metadata.get("source_path").and_then(Value::as_str)
        && let Some((profile_name, profile_path)) = infer_profile(source_path)
    {
        artifact
            .attributes
            .entry("profile")
            .or_insert_with(|| Value::String(profile_name.clone()));
        artifact
            .attributes
            .entry("profile_name")
            .or_insert_with(|| Value::String(profile_name));
        artifact
            .attributes
            .entry("profile_path")
            .or_insert_with(|| Value::String(profile_path));
    }
    if let Some(profile) = artifact.attributes.get("profile").cloned() {
        artifact.attributes.entry("profile_name").or_insert(profile);
    } else if let Some(profile_name) = artifact.attributes.get("profile_name").cloned() {
        artifact.attributes.entry("profile").or_insert(profile_name);
    }
}

fn is_firefox_session_input(basename: &str, metadata: &Map<String, Value>) -> bool {
    if basename.eq_ignore_ascii_case("sessionstore.js")
        || basename.eq_ignore_ascii_case("sessionstore.jsonlz4")
    {
        return true;
    }
    is_session_backup_basename(basename)
        && metadata
            .get("source_path")
            .and_then(Value::as_str)
            .map(|path| {
                path.replace('\\', "/")
                    .to_ascii_lowercase()
                    .contains("/sessionstore-backups/")
            })
            .unwrap_or(false)
}

fn is_session_backup_basename(basename: &str) -> bool {
    let basename = basename.to_ascii_lowercase();
    basename == "recovery.jsonlz4"
        || basename == "recovery.baklz4"
        || basename == "previous.jsonlz4"
        || basename
            .strip_prefix("upgrade.jsonlz4-")
            .is_some_and(|suffix| !suffix.is_empty())
}

fn is_firefox_local_storage_path(metadata: &Map<String, Value>) -> bool {
    metadata
        .get("source_path")
        .and_then(Value::as_str)
        .map(|path| {
            let path = path.replace('\\', "/").to_ascii_lowercase();
            path.contains("/storage/") && path.contains("/ls/")
        })
        .unwrap_or(false)
}

fn infer_profile(source_path: &str) -> Option<(String, String)> {
    let normalized = source_path.replace('\\', "/");
    let mut segments = normalized.split('/').collect::<Vec<_>>();
    let basename = segments.pop()?;
    if basename.to_ascii_lowercase().ends_with(".xpi") && installed_xpi_path(source_path) {
        segments.pop(); // the package lives directly inside the profile's extensions directory
    } else if ![
        "places.sqlite",
        "downloads.sqlite",
        "favicons.sqlite",
        "cookies.sqlite",
        "signons.sqlite",
        "logins.json",
        "logins-backup.json",
        "formhistory.sqlite",
        "sessionstore.js",
        "sessionstore.jsonlz4",
        "prefs.js",
        "user.js",
        "webappsstore.sqlite",
        "data.sqlite",
        "extensions.json",
        "permissions.sqlite",
        "content-prefs.sqlite",
        "addons.json",
    ]
    .iter()
    .any(|candidate| basename.eq_ignore_ascii_case(candidate))
        && !is_session_backup_basename(basename)
    {
        return None;
    }
    let profile_index = segments.iter().enumerate().find_map(|(index, segment)| {
        if segment.eq_ignore_ascii_case("profiles") {
            segments.get(index + 1).map(|_| index + 1)
        } else if segment.eq_ignore_ascii_case("firefox")
            && index > 0
            && segments[index - 1].eq_ignore_ascii_case(".mozilla")
        {
            segments.get(index + 1).map(|_| index + 1)
        } else {
            None
        }
    })?;
    let profile_name = segments.get(profile_index)?.to_string();
    let profile_path = segments[..=profile_index].join("/");
    (!profile_name.is_empty()).then_some((profile_name, profile_path))
}

#[cfg(test)]
mod xpi_profile_tests {
    use super::infer_profile;

    #[test]
    fn xpi_profile_attribution_uses_parent_of_extensions_directory() {
        assert_eq!(
            infer_profile("Users/alice/.mozilla/firefox/abc.default/extensions/addon@example.xpi"),
            Some((
                "abc.default".into(),
                "Users/alice/.mozilla/firefox/abc.default".into()
            ))
        );
        assert!(infer_profile("Users/alice/Downloads/addon@example.xpi").is_none());
    }
}

fn emit(output: &mut impl Write, value: Value) {
    if serde_json::to_writer(&mut *output, &value).is_ok() {
        let _ = output.write_all(b"\n");
        let _ = output.flush();
    }
}
