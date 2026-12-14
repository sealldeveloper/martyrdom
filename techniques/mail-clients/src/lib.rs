mod apple;
mod context;
mod message;
mod model;
mod outlook;
mod sqlite;
mod thunderbird;

use std::sync::{Arc, atomic::AtomicBool};

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Warning,
};
pub use outlook::{NoOutlookAdapter, OutlookAdapter, OutlookFormat};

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

#[derive(Debug, Default)]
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
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    parse_input_with_adapter(input, config, cancelled, sink, &NoOutlookAdapter)
}

pub fn parse_input_with_adapter(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
    adapter: &dyn OutlookAdapter,
) -> Result<ParseStats, PluginError> {
    validate_metadata(input)?;
    if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(PluginError::Cancelled);
    }
    let basename = model::basename(input);
    let lower = basename.to_ascii_lowercase();
    let source = model::source_path(input).to_ascii_lowercase();
    let mut stats = ParseStats::default();
    if lower == "prefs.js" {
        thunderbird::parse_prefs(input, config, cancelled, sink, &mut stats)?;
    } else if lower == "global-messages-db.sqlite" {
        thunderbird::parse_gloda(input, config, cancelled, sink, &mut stats)?;
    } else if lower.ends_with(".msf") {
        thunderbird::parse_msf(input, config, cancelled, sink, &mut stats)?;
    } else if lower == "envelope index" {
        apple::parse_envelope(input, config, cancelled, sink, &mut stats)?;
    } else if lower == "accounts.plist" {
        apple::parse_accounts(input, config, cancelled, sink, &mut stats)?;
    } else if lower.ends_with(".emlx") {
        apple::parse_emlx(input, config, cancelled, sink, &mut stats)?;
    } else if lower.ends_with(".pst") {
        outlook::parse(
            input,
            OutlookFormat::Pst,
            config,
            cancelled,
            sink,
            &mut stats,
            adapter,
        )?;
    } else if lower.ends_with(".ost") {
        outlook::parse(
            input,
            OutlookFormat::Ost,
            config,
            cancelled,
            sink,
            &mut stats,
            adapter,
        )?;
    } else if lower.ends_with(".msg") {
        outlook::parse(
            input,
            OutlookFormat::Msg,
            config,
            cancelled,
            sink,
            &mut stats,
            adapter,
        )?;
    } else if lower.ends_with(".mbox") || lower.ends_with(".mbx") || is_thunderbird_path(&source) {
        thunderbird::parse_mbox(input, config, cancelled, sink, &mut stats)?;
    } else {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a supported Thunderbird, Apple Mail, or Outlook evidence file",
            model::source_path(input)
        )));
    }
    Ok(stats)
}

fn validate_metadata(input: &InputMessage) -> Result<(), PluginError> {
    for key in ["allocated", "isAllocated"] {
        if input.metadata.get(key).and_then(serde_json::Value::as_bool) == Some(false) {
            return Err(PluginError::UnsupportedInput(
                "unallocated mail-client evidence is not parsed automatically".into(),
            ));
        }
    }
    for key in ["is_regular_file", "isRegularFile"] {
        if input.metadata.get(key).and_then(serde_json::Value::as_bool) == Some(false) {
            return Err(PluginError::UnsupportedInput(
                "input is not a regular file".into(),
            ));
        }
    }
    Ok(())
}
fn is_thunderbird_path(path: &str) -> bool {
    [
        "/thunderbird/profiles/",
        "/.thunderbird/",
        "/.mozilla-thunderbird/",
        "/imapmail/",
        "/mail/",
    ]
    .iter()
    .any(|marker| path.contains(marker))
}
