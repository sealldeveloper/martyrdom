use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Map, Value};

use crate::{
    model::{
        Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Warning, input_basename,
        provenance, source_name,
    },
    plist_parser, sqlite_parser, text_parser,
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

#[derive(Default)]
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
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let metadata = std::fs::metadata(&input.staged_path)?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged input is not a regular file".into(),
        ));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    let source = source_name(input).to_ascii_lowercase();
    let basename = input_basename(input).to_ascii_lowercase();
    let mut stats = if let Some(stats) = crate::mac_library::parse(
        input, &source, &basename, config, cancelled, sink,
    )? {
        stats
    } else if let Some(stats) = crate::developer::parse(
        input, &source, &basename, config, cancelled, sink,
    )? {
        stats
    } else if basename == "registry.db"
        && (source.contains("/macports/") || source.trim_start_matches('/').split('/').count() <= 2)
    {
        sqlite_parser::parse_macports(input, config, cancelled, sink)?
    } else if basename == "install_receipt.json"
        && (source.contains("/cellar/") || source.contains("/caskroom/"))
    {
        text_parser::parse_homebrew_receipt(input, config, cancelled, sink)?
    } else if basename == "localtime" {
        text_parser::parse_tzfile(input, config, cancelled, sink)?
    } else if basename.ends_with("_history")
        || matches!(
            basename.as_str(),
            ".bash_history" | ".zsh_history" | ".sh_history" | "fish_history"
        )
    {
        text_parser::parse_shell_history(input, config, cancelled, sink)?
    } else if is_mount_file(&source, &basename) {
        text_parser::parse_mounts(input, config, cancelled, sink)?
    } else if is_scheduled_text(&source, &basename) {
        text_parser::parse_scheduled_text(input, config, cancelled, sink)?
    } else if is_shell_startup(&source, &basename) || source.contains("/etc/periodic/") {
        text_parser::parse_startup_script(input, config, cancelled, sink)?
    } else if basename.ends_with(".bom") && source.contains("/var/db/receipts/") {
        let mut stats = ParseStats {
            bytes_read: metadata.len(),
            records_seen: 1,
            ..ParseStats::default()
        };
        emit_warning(
            "BOM_PAYLOAD_NOT_EXPANDED",
            "Apple BOM payload paths require grouped receipt/BOM staging; this file was recognized but no install path was guessed",
            &mut stats,
            sink,
        )?;
        stats
    } else if basename.ends_with(".btm") {
        let mut stats = ParseStats {
            bytes_read: metadata.len(),
            records_seen: 1,
            ..ParseStats::default()
        };
        emit_warning(
            "BACKGROUND_ITEMS_FORMAT_UNSUPPORTED",
            "backgrounditems-v*.btm is recognized but its private format is not guessed",
            &mut stats,
            sink,
        )?;
        stats
    } else {
        plist_parser::parse_plist(input, config, cancelled, sink)?
    };
    if stats.bytes_read == 0 {
        stats.bytes_read = metadata.len();
    }
    sink.progress(
        metadata.len(),
        Some(metadata.len()),
        "macOS evidence parsed",
    )?;
    Ok(stats)
}

fn is_mount_file(source: &str, basename: &str) -> bool {
    basename == "fstab" || basename == "auto_master" || source.contains("/etc/auto_")
}
fn is_scheduled_text(source: &str, basename: &str) -> bool {
    basename == "crontab" || source.contains("/etc/cron.d/") || source.contains("/var/at/tabs/")
}
fn is_shell_startup(source: &str, basename: &str) -> bool {
    matches!(
        basename,
        ".profile"
            | ".bash_profile"
            | ".bash_login"
            | ".bashrc"
            | ".zshenv"
            | ".zprofile"
            | ".zshrc"
            | ".zlogin"
            | ".zlogout"
            | ".login"
            | ".cshrc"
            | ".tcshrc"
            | "profile"
            | "bashrc"
            | "bashrc_apple_terminal"
            | "zshenv"
            | "zprofile"
            | "zshrc"
            | "zshrc_apple_terminal"
            | "zlogin"
            | "zlogout"
            | "rc.local"
    ) && (source.contains("/users/")
        || source.contains("/etc/")
        || source.contains("/var/root/")
        || !source[1..].contains('/'))
}

pub fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub fn emit_artifact(
    artifact: Artifact,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if stats.artifacts >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    stats.record(&artifact.artifact_type);
    sink.artifact(artifact)
}

pub fn emit_warning(
    code: &str,
    message: impl Into<String>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    stats.warnings += 1;
    sink.warning(Warning {
        code: code.into(),
        message: message.into(),
    })
}

pub fn artifact(
    input: &InputMessage,
    artifact_type: &str,
    timestamp: Option<String>,
    attributes: Map<String, Value>,
    format: &str,
    locator: impl Into<String>,
    sensitivity: &str,
    byte_range: Option<(u64, u64)>,
) -> Artifact {
    Artifact {
        artifact_type: artifact_type.into(),
        category: "operating-system".into(),
        timestamp,
        attributes,
        provenance: provenance(input, format, locator, byte_range),
        sensitivity: sensitivity.into(),
    }
}

pub fn put_string(map: &mut Map<String, Value>, key: &str, value: impl Into<String>) {
    let value = value.into();
    if !value.trim().is_empty() {
        map.insert(key.into(), Value::String(value));
    }
}

pub fn safe_text(value: &str, max: usize) -> Option<String> {
    let value = value.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if value.is_empty() || value.len() > max || value.chars().any(|c| c == '\0') {
        None
    } else {
        Some(value.to_owned())
    }
}

pub fn looks_secret(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    [
        "password=",
        "passwd=",
        "token=",
        "secret=",
        "api_key=",
        "apikey=",
        "authorization:",
        "private_key",
        "aws_secret",
        "--password",
        "--passwd",
        "--token",
        "--secret",
        "bearer ",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}
