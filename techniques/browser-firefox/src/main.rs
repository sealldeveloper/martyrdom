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
    Artifact, LoginDecryptConfig, PLUGIN_VERSION, ParseLimits, browser_profile, installed_xpi_path,
    parse_content_preferences, parse_cookies, parse_extensions, parse_favicons, parse_formhistory,
    parse_legacy_downloads, parse_logins_json, parse_permissions, parse_places, parse_preferences,
    parse_session, parse_signons, parse_web_storage, parse_xpi,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

const STDOUT_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    plugin_version: &'a str,
}

#[derive(Serialize)]
struct ErrorFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_id: Option<&'a str>,
    code: &'a str,
    message: &'a str,
    recoverable: bool,
}

#[derive(Serialize)]
struct CompleteStats {
    artifacts: usize,
    warnings: usize,
}

#[derive(Serialize)]
struct CompleteFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    stats: CompleteStats,
}

#[derive(Serialize)]
struct ArtifactFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    artifact: &'a Artifact,
}

#[derive(Serialize)]
struct WarningFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    code: &'a str,
    message: &'a str,
}

#[derive(Serialize)]
struct ProgressFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    completed: u64,
    total: Option<u64>,
    message: &'a str,
}

struct ProtocolOutput<W> {
    writer: W,
    encoded: Vec<u8>,
}

impl<W: Write> ProtocolOutput<W> {
    fn new(writer: W) -> Self {
        Self {
            writer,
            encoded: Vec::with_capacity(4096),
        }
    }

    fn write_frame<T: Serialize>(&mut self, value: &T, flush: bool) {
        self.encoded.clear();
        if serde_json::to_writer(&mut self.encoded, value).is_ok() {
            self.encoded.push(b'\n');
            let _ = self.writer.write_all(&self.encoded);
            if flush {
                let _ = self.writer.flush();
            }
        }
    }

    fn frame<T: Serialize>(&mut self, value: &T) {
        self.write_frame(value, false);
    }

    fn control<T: Serialize>(&mut self, value: &T) {
        self.write_frame(value, true);
    }

    fn flush(&mut self) {
        let _ = self.writer.flush();
    }
}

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
    let mut output = ProtocolOutput::new(BufWriter::with_capacity(
        STDOUT_BUFFER_BYTES,
        stdout.lock(),
    ));
    let mut started = false;
    let mut limits = ParseLimits::default();
    let mut decrypt_logins = false;
    let mut primary_password = Zeroizing::new(String::new());

    while let Ok(message) = receiver.recv() {
        let message = match message {
            Ok(message) => message,
            Err(error) => {
                output.control(&ErrorFrame {
                    kind: "error",
                    input_id: None,
                    code: "INVALID_MESSAGE",
                    message: &error,
                    recoverable: true,
                });
                continue;
            }
        };
        match message {
            Message::Start {
                protocol, config, ..
            } => {
                if protocol != "martyrdom.plugin/v1" {
                    let message = format!("unsupported protocol {protocol}");
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: None,
                        code: "UNSUPPORTED_PROTOCOL",
                        message: &message,
                        recoverable: false,
                    });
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
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: None,
                        code: "INVALID_CONFIG",
                        message: "Firefox Primary Password requires firefoxDecryptLogins=true",
                        recoverable: false,
                    });
                    continue;
                }
                if candidate_password.len() > 1024 || candidate_password.contains('\0') {
                    started = false;
                    primary_password = Zeroizing::new(String::new());
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: None,
                        code: "INVALID_CONFIG",
                        message: "Firefox Primary Password must be at most 1024 bytes and contain no NUL byte",
                        recoverable: false,
                    });
                    continue;
                }
                primary_password = candidate_password;
                cancelled.store(false, Ordering::Relaxed);
                started = true;
                output.control(&ReadyFrame {
                    kind: "ready",
                    plugin_version: PLUGIN_VERSION,
                });
            }
            Message::Input {
                input_id,
                staged_path,
                companions,
                metadata,
            } => {
                if !started {
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: Some(&input_id),
                        code: "NOT_STARTED",
                        message: "start must precede input",
                        recoverable: true,
                    });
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
                let mut emit_progress = |completed: u64, total: Option<u64>, message: &str| {
                    output.control(&ProgressFrame {
                        kind: "progress",
                        input_id: &input_id,
                        completed,
                        total,
                        message,
                    });
                };
                let result = if basename.eq_ignore_ascii_case("places.sqlite") {
                    parse_places(&staged_path, &limits, &cancelled, &mut emit_progress)
                } else if basename.eq_ignore_ascii_case("downloads.sqlite") {
                    parse_legacy_downloads(&staged_path, &limits, &cancelled, &mut emit_progress)
                } else if basename.eq_ignore_ascii_case("favicons.sqlite") {
                    parse_favicons(&staged_path, &limits, &cancelled, &mut emit_progress)
                } else if basename.eq_ignore_ascii_case("cookies.sqlite") {
                    parse_cookies(&staged_path, &limits, &cancelled, &mut emit_progress)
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
                        &mut emit_progress,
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
                        &mut emit_progress,
                    )
                } else if basename.eq_ignore_ascii_case("formhistory.sqlite") {
                    parse_formhistory(&staged_path, &limits, &cancelled, &mut emit_progress)
                } else if is_firefox_session_input(&basename, &metadata) {
                    parse_session(&staged_path, &limits, &cancelled, &mut emit_progress)
                } else if basename.eq_ignore_ascii_case("prefs.js")
                    || basename.eq_ignore_ascii_case("user.js")
                {
                    parse_preferences(&staged_path, &limits, &cancelled, &mut emit_progress)
                } else if basename.eq_ignore_ascii_case("content-prefs.sqlite") {
                    parse_content_preferences(&staged_path, &limits, &cancelled, &mut emit_progress)
                } else if basename.eq_ignore_ascii_case("webappsstore.sqlite")
                    || (basename.eq_ignore_ascii_case("data.sqlite")
                        && is_firefox_local_storage_path(&metadata))
                {
                    parse_web_storage(&staged_path, &limits, &cancelled, &mut emit_progress)
                } else if basename.eq_ignore_ascii_case("extensions.json")
                    || basename.eq_ignore_ascii_case("addons.json")
                {
                    parse_extensions(&staged_path, &limits, &cancelled, &mut emit_progress)
                } else if basename.to_ascii_lowercase().ends_with(".xpi")
                    && metadata
                        .get("source_path")
                        .and_then(Value::as_str)
                        .is_some_and(installed_xpi_path)
                {
                    parse_xpi(&staged_path, &limits, &cancelled, &mut emit_progress)
                } else if basename.eq_ignore_ascii_case("permissions.sqlite") {
                    parse_permissions(&staged_path, &limits, &cancelled, &mut emit_progress)
                } else {
                    let message = format!("unsupported Firefox database {basename:?}");
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: Some(&input_id),
                        code: "UNSUPPORTED_INPUT",
                        message: &message,
                        recoverable: true,
                    });
                    continue;
                };
                match result {
                    Ok(mut parsed) => {
                        let enrichment = PreparedEnrichment::new(&metadata, companions.len());
                        for artifact in &mut parsed.artifacts {
                            enrichment.apply(artifact);
                            output.frame(&ArtifactFrame {
                                kind: "artifact",
                                input_id: &input_id,
                                artifact,
                            });
                        }
                        for warning in &parsed.warnings {
                            output.frame(&WarningFrame {
                                kind: "warning",
                                input_id: &input_id,
                                code: &warning.code,
                                message: &warning.message,
                            });
                        }
                        output.control(&CompleteFrame {
                            kind: "complete",
                            input_id: &input_id,
                            stats: CompleteStats {
                                artifacts: parsed.artifacts.len(),
                                warnings: parsed.warnings.len(),
                            },
                        });
                    }
                    Err(error) => {
                        let cancelled_run = cancelled.load(Ordering::Relaxed)
                            || error.to_string().contains("cancelled");
                        let message = error.to_string();
                        output.control(&ErrorFrame {
                            kind: "error",
                            input_id: Some(&input_id),
                            code: if cancelled_run {
                                "CANCELLED"
                            } else {
                                "CORRUPT_OR_UNSUPPORTED_DATABASE"
                            },
                            message: &message,
                            recoverable: true,
                        });
                    }
                }
            }
            Message::Cancel => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Message::Finish => break,
        }
    }
    output.flush();
}

struct PreparedEnrichment {
    always_insert: Vec<(&'static str, Value)>,
    default_profile: Option<Value>,
    default_profile_name: Option<Value>,
    default_profile_path: Option<Value>,
}

impl PreparedEnrichment {
    fn new(metadata: &Map<String, Value>, companion_count: usize) -> Self {
        // A recognized on-disk profile identifies its fork more reliably than a
        // generic caller-supplied browser label. Explicit profile-root imports have
        // no trustworthy vendor identity unless the caller supplies one.
        let inferred = metadata
            .get("source_path")
            .and_then(Value::as_str)
            .and_then(browser_profile::infer);
        let family = match inferred.as_ref().map(|profile| profile.browser) {
            Some("SeaMonkey") => "mozilla-suite",
            Some("Pale Moon") => "goanna",
            _ => "firefox",
        };
        let browser = inferred
            .as_ref()
            .map(|profile| Value::String(profile.browser.into()))
            .or_else(|| metadata.get("browser").cloned())
            .unwrap_or_else(|| Value::String("Firefox-family (unattributed)".into()));
        let mut always_insert = Vec::with_capacity(8);
        always_insert.push(("browser_family", Value::String(family.into())));
        always_insert.push(("browser", browser));
        always_insert.push(("staged_companion_count", Value::from(companion_count)));
        for key in [
            "profile",
            "profile_name",
            "profile_path",
            "source_path",
            "browser_version",
        ] {
            if let Some(value) = metadata.get(key) {
                always_insert.push((key, value.clone()));
            }
        }
        let (default_profile, default_profile_name, default_profile_path) = match inferred {
            Some(profile) => (
                Some(Value::String(profile.name.clone())),
                Some(Value::String(profile.name)),
                Some(Value::String(profile.path)),
            ),
            None => (None, None, None),
        };
        Self {
            always_insert,
            default_profile,
            default_profile_name,
            default_profile_path,
        }
    }

    fn apply(&self, artifact: &mut Artifact) {
        for (key, value) in &self.always_insert {
            artifact.attributes.insert((*key).into(), value.clone());
        }
        if let Some(profile) = &self.default_profile {
            artifact
                .attributes
                .entry("profile")
                .or_insert_with(|| profile.clone());
        }
        if let Some(profile_name) = &self.default_profile_name {
            artifact
                .attributes
                .entry("profile_name")
                .or_insert_with(|| profile_name.clone());
        }
        if let Some(profile_path) = &self.default_profile_path {
            artifact
                .attributes
                .entry("profile_path")
                .or_insert_with(|| profile_path.clone());
        }
        if let Some(profile) = artifact.attributes.get("profile").cloned() {
            artifact.attributes.entry("profile_name").or_insert(profile);
        } else if let Some(profile_name) = artifact.attributes.get("profile_name").cloned() {
            artifact.attributes.entry("profile").or_insert(profile_name);
        }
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

#[cfg(test)]
fn infer_profile(source_path: &str) -> Option<(String, String)> {
    browser_profile::infer(source_path).map(|profile| (profile.name, profile.path))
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


