mod model;
mod packages;
mod parser;
mod text;
mod utmp;

use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::AtomicBool},
};

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink};
use parser::{Emitter, validate_regular_file};

pub struct LinuxLogsRun {
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    inputs: Vec<InputMessage>,
    stats: BTreeMap<String, ParseStats>,
    total_input_bytes: u64,
}
impl LinuxLogsRun {
    pub fn new(config: ParseConfig, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            config,
            cancelled,
            inputs: Vec::new(),
            stats: BTreeMap::new(),
            total_input_bytes: 0,
        }
    }
    pub fn ingest(&mut self, input: InputMessage) -> Result<(), PluginError> {
        if self.cancelled.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        if self.stats.contains_key(&input.input_id) {
            return Err(PluginError::Protocol(format!(
                "duplicate input_id {:?}",
                input.input_id
            )));
        }
        let n = validate_regular_file(&input, self.config)?;
        let next =
            self.total_input_bytes
                .checked_add(n)
                .ok_or(PluginError::TotalInputTooLarge {
                    actual: u64::MAX,
                    limit: self.config.max_total_input_bytes,
                })?;
        if next > self.config.max_total_input_bytes {
            return Err(PluginError::TotalInputTooLarge {
                actual: next,
                limit: self.config.max_total_input_bytes,
            });
        }
        self.total_input_bytes = next;
        self.stats
            .insert(input.input_id.clone(), ParseStats::default());
        self.inputs.push(input);
        Ok(())
    }
    pub fn finish(
        &mut self,
        sink: &mut dyn ArtifactSink,
    ) -> Result<BTreeMap<String, ParseStats>, PluginError> {
        let mut emitter = Emitter::new(self.config, self.cancelled.clone(), sink);
        for input in &self.inputs {
            emitter.check_cancelled()?;
            let kind = classify(&model::input_basename(input));
            let stats = self
                .stats
                .get_mut(&input.input_id)
                .expect("registered input");
            let result = match kind {
                Some("wtmp") | Some("btmp") | Some("utmp") => utmp::parse(
                    input,
                    kind.unwrap(),
                    self.config,
                    self.cancelled.clone(),
                    &mut emitter,
                    stats,
                ),
                Some(k) => text::parse(
                    input,
                    k,
                    self.config,
                    self.cancelled.clone(),
                    &mut emitter,
                    stats,
                ),
                None => Err(PluginError::UnsupportedInput(model::source_name(input))),
            };
            if let Err(error) = result {
                if !error.recoverable() {
                    return Err(error);
                }
                emitter.warning(input, error.code(), error.to_string(), stats)?;
            }
        }
        Ok(self.stats.clone())
    }
}

fn classify(name: &str) -> Option<&'static str> {
    let mut n = name.to_ascii_lowercase();
    if n.ends_with(".gz") {
        n.truncate(n.len() - 3)
    }
    if let Some((base, suffix)) = n.rsplit_once('.') {
        if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
            n = base.into();
        }
    }
    match n.as_str() {
        "auth.log" | "secure" => Some("auth"),
        "syslog" | "messages" => Some("system"),
        "audit.log" => Some("audit"),
        "dpkg.log" => Some("dpkg"),
        "history.log" => Some("apt"),
        "pacman.log" => Some("pacman"),
        "dnf.log" | "dnf.rpm.log" => Some("dnf"),
        "apk.log" => Some("apk"),
        "wtmp" => Some("wtmp"),
        "btmp" => Some("btmp"),
        "utmp" => Some("utmp"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::classify;
    #[test]
    fn classifies_rotations() {
        assert_eq!(classify("auth.log.3.gz"), Some("auth"));
        assert_eq!(classify("wtmp.1"), Some("wtmp"));
        assert_eq!(classify("messages.json"), None);
    }
}
