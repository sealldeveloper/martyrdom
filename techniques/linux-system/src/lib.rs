mod accounts;
mod desktop;
mod history;
mod model;
mod network;
mod packages;
mod parser;
mod startup;
mod system;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::AtomicBool},
};

pub use model::{
    Artifact, ErrorSummary, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats,
    PluginError, Provenance, Warning,
};
pub use parser::{ArtifactSink, CollectingSink};

use parser::{Emitter, validate_regular_file};

pub struct LinuxRun {
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    inputs: Vec<InputMessage>,
    stats_by_input: BTreeMap<String, ParseStats>,
    total_input_bytes: u64,
}

impl LinuxRun {
    pub fn new(config: ParseConfig, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            config,
            cancelled,
            inputs: Vec::new(),
            stats_by_input: BTreeMap::new(),
            total_input_bytes: 0,
        }
    }

    pub fn ingest(&mut self, input: InputMessage) -> Result<(), PluginError> {
        if self.cancelled.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        if self.stats_by_input.contains_key(&input.input_id) {
            return Err(PluginError::Protocol(format!(
                "duplicate input_id {:?}",
                input.input_id
            )));
        }
        let bytes = validate_regular_file(&input, self.config)?;
        let next =
            self.total_input_bytes
                .checked_add(bytes)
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
        self.stats_by_input.insert(
            input.input_id.clone(),
            ParseStats {
                bytes_read: 0,
                ..ParseStats::default()
            },
        );
        self.inputs.push(input);
        Ok(())
    }

    pub fn finish(
        &mut self,
        sink: &mut dyn ArtifactSink,
    ) -> Result<BTreeMap<String, ParseStats>, PluginError> {
        let mut emitter = Emitter::new(self.config, self.cancelled.clone(), sink);
        emitter.check_cancelled()?;
        let (host, system_handled) = system::parse_and_emit(
            &self.inputs,
            self.config,
            self.cancelled.clone(),
            &mut emitter,
            &mut self.stats_by_input,
        )?;
        let account_handled = accounts::parse_and_emit(
            &self.inputs,
            &host,
            self.config,
            self.cancelled.clone(),
            &mut emitter,
            &mut self.stats_by_input,
        )?;
        let package_handled = packages::parse_and_emit(
            &self.inputs,
            self.config,
            self.cancelled.clone(),
            &mut emitter,
            &mut self.stats_by_input,
        )?;
        let startup_handled = startup::parse_and_emit(
            &self.inputs,
            self.config,
            self.cancelled.clone(),
            &mut emitter,
            &mut self.stats_by_input,
        )?;
        let network_handled = network::parse_and_emit(
            &self.inputs,
            self.config,
            self.cancelled.clone(),
            &mut emitter,
            &mut self.stats_by_input,
        )?;
        let history_handled = history::parse_and_emit(
            &self.inputs,
            self.config,
            self.cancelled.clone(),
            &mut emitter,
            &mut self.stats_by_input,
        )?;
        let handled = system_handled
            .into_iter()
            .chain(account_handled)
            .chain(package_handled)
            .chain(startup_handled)
            .chain(network_handled)
            .chain(history_handled)
            .collect::<BTreeSet<_>>();
        for input in &self.inputs {
            if !handled.contains(&input.input_id) {
                let stats = self
                    .stats_by_input
                    .entry(input.input_id.clone())
                    .or_default();
                if desktop::parse(input, &mut emitter, stats)? {
                    continue;
                }
                stats.bytes_read = std::fs::metadata(&input.staged_path)?.len();
                emitter.warning(
                    input,
                    "UNSUPPORTED_INPUT",
                    format!(
                        "selected input {} did not match a supported Linux evidence layout",
                        crate::model::source_name(input)
                    ),
                    stats,
                )?;
            }
        }
        Ok(self.stats_by_input.clone())
    }
}
