use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::{
    bookmarks::parse_bookmarks,
    cookies::parse_cookies,
    decrypt::ChromiumDecryptConfig,
    favicons::parse_favicons,
    history::parse_history,
    logins::parse_logins,
    model::{
        Artifact, HARD_MAX_BOOKMARK_BYTES, InputMessage, ParseConfig, ParseStats, PluginError,
        Warning,
    },
    preferences::parse_preferences,
    sessions::parse_session,
    site_data::{parse_media_history, parse_shortcuts, parse_top_sites},
    web_data::parse_web_data,
    webview::parse_android_webview,
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;

    fn progress(
        &mut self,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress_messages: Vec<(u64, Option<u64>, String)>,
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
        self.progress_messages
            .push((completed, total, message.to_owned()));
        Ok(())
    }
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    parse_input_with_decryption(
        input,
        config,
        ChromiumDecryptConfig::default(),
        cancelled,
        sink,
    )
}

pub fn parse_input_with_decryption(
    input: &InputMessage,
    config: ParseConfig,
    decrypt: ChromiumDecryptConfig<'_>,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let metadata = std::fs::metadata(&input.staged_path)?;
    let limit = config.max_input_bytes;
    if metadata.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit,
        });
    }
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            input.staged_path.display()
        )));
    }

    let name = input
        .metadata
        .get("basename")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|value| value.to_str())
        })
        .unwrap_or_default();

    if name.eq_ignore_ascii_case("History") {
        parse_history(input, config, &cancelled, sink)
    } else if name.eq_ignore_ascii_case("Favicons") {
        parse_favicons(input, config, &cancelled, sink)
    } else if [
        "Cookies",
        "Network Cookies",
        "Extension Cookies",
        "Safe Browsing Cookies",
    ]
    .iter()
    .any(|candidate| name.eq_ignore_ascii_case(candidate))
    {
        parse_cookies(input, config, decrypt, &cancelled, sink)
    } else if ["Login Data", "Login Data For Account"]
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
    {
        parse_logins(input, config, decrypt, &cancelled, sink)
    } else if ["Web Data", "Account Web Data"]
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
    {
        parse_web_data(input, config, decrypt, &cancelled, sink)
    } else if name.eq_ignore_ascii_case("Preferences")
        || name.eq_ignore_ascii_case("Secure Preferences")
        || name.eq_ignore_ascii_case("Local State")
    {
        parse_preferences(input, config, &cancelled, sink)
    } else if is_session_name(name) {
        parse_session(input, config, &cancelled, sink)
    } else if name.eq_ignore_ascii_case("Top Sites") {
        parse_top_sites(input, config, &cancelled, sink)
    } else if name.eq_ignore_ascii_case("Shortcuts") {
        parse_shortcuts(input, config, &cancelled, sink)
    } else if name.eq_ignore_ascii_case("Media History") {
        parse_media_history(input, config, &cancelled, sink)
    } else if name.eq_ignore_ascii_case("webview.db") {
        parse_android_webview(input, config, &cancelled, sink)
    } else if name.eq_ignore_ascii_case("Bookmarks") || name.eq_ignore_ascii_case("Bookmarks.bak") {
        if metadata.len() > HARD_MAX_BOOKMARK_BYTES {
            return Err(PluginError::InputTooLarge {
                actual: metadata.len(),
                limit: HARD_MAX_BOOKMARK_BYTES,
            });
        }
        parse_bookmarks(input, config, &cancelled, sink)
    } else {
        Err(PluginError::UnsupportedInput(name.to_owned()))
    }
}

fn is_session_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "session"
        || lower == "tabs"
        || lower == "current session"
        || lower == "last session"
        || lower == "current tabs"
        || lower == "last tabs"
        || lower.starts_with("session_")
        || lower.starts_with("tabs_")
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) fn emit_artifact(
    artifact: Artifact,
    table: &str,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if stats.artifacts >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    sink.artifact(artifact)?;
    stats.record(table);
    Ok(())
}

pub(crate) fn emit_warning(
    code: &str,
    message: impl Into<String>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    sink.warning(Warning {
        code: code.to_owned(),
        message: message.into(),
    })?;
    stats.warnings += 1;
    Ok(())
}

pub(crate) fn maybe_progress(
    stats: &ParseStats,
    config: ParseConfig,
    message: &str,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if stats.artifacts > 0 && stats.artifacts.is_multiple_of(config.progress_interval) {
        sink.progress(stats.artifacts, None, message)?;
    }
    Ok(())
}
