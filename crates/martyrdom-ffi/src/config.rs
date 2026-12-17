use std::{num::NonZeroUsize, path::PathBuf};

use martyrdom_api::Config;
use martyrdom_evidence::NoAtimePolicy;
use serde::Deserialize;

use crate::types::{FfiError, FfiResult};

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FfiConfig {
    pub data_dir: Option<PathBuf>,
    pub control_db: Option<PathBuf>,
    pub analytics_db: Option<PathBuf>,
    pub bundle_root: Option<PathBuf>,
    pub ingest_batch_rows: Option<usize>,
    pub max_ingest_jobs: Option<usize>,
    pub analysis_worker_slots: Option<usize>,
    pub max_content_bytes: Option<u64>,
    pub evidence_no_atime: Option<String>,
    pub event_backlog: Option<usize>,
    pub technique_bin_dir: Option<PathBuf>,
    pub technique_root: Option<PathBuf>,
    /// Set to "" (empty string) to explicitly disable development technique discovery.
    pub technique_dev_root: Option<String>,
    pub technique_resource_dir: Option<PathBuf>,
    pub hash_lookup_config: Option<PathBuf>,
    pub tsk_icat_program: Option<PathBuf>,
    pub tsk_fls_program: Option<PathBuf>,
    pub max_technique_inputs: Option<usize>,
    pub max_technique_stage_bytes: Option<u64>,
    pub max_derived_files: Option<usize>,
    pub max_derived_bytes: Option<u64>,
    pub max_derived_depth: Option<u32>,
}

impl FfiConfig {
    pub(crate) fn into_config(self) -> FfiResult<Config> {
        let mut config = match self.data_dir {
            Some(dir) => Config::for_data_dir(dir),
            None => Config::from_native_env()?,
        };
        if let Some(bundle_root) = self.bundle_root {
            config = config.with_bundle_root(bundle_root);
        }
        if let Some(path) = self.control_db {
            config.control_db = path;
        }
        if let Some(path) = self.analytics_db {
            config.analytics_db = path;
        }
        if let Some(value) = self.ingest_batch_rows {
            config.ingest_batch_rows = value.clamp(100, 100_000);
        }
        if let Some(value) = self.max_ingest_jobs {
            config.max_ingest_jobs = value.clamp(1, 8);
        }
        if let Some(slots) = self.analysis_worker_slots {
            if slots == 0 || slots > 12 {
                return Err(FfiError::bad_request(
                    "analysisWorkerSlots must be between 1 and 12",
                ));
            }
            config.analysis_worker_slots = NonZeroUsize::new(slots);
        }
        if let Some(value) = self.max_content_bytes {
            config.max_content_bytes = value.clamp(4_096, 64 * 1024 * 1024);
        }
        if let Some(policy) = self.evidence_no_atime {
            config.evidence_no_atime = match policy.trim().to_ascii_lowercase().as_str() {
                "disabled" => NoAtimePolicy::Disabled,
                "best-effort" | "best_effort" => NoAtimePolicy::BestEffort,
                "required" => NoAtimePolicy::Required,
                _ => {
                    return Err(FfiError::bad_request(
                        "evidenceNoAtime must be disabled, best-effort, or required",
                    ));
                }
            };
        }
        if let Some(value) = self.event_backlog {
            config.event_backlog = value.clamp(256, 65_536);
        }
        if let Some(path) = self.technique_bin_dir {
            config.technique_bin_dir = Some(path);
        }
        if let Some(path) = self.technique_root {
            config.technique_root = Some(path);
        }
        if let Some(dev_root) = self.technique_dev_root {
            config.technique_dev_root = if dev_root.is_empty() {
                None
            } else {
                Some(PathBuf::from(dev_root))
            };
        }
        if let Some(path) = self.technique_resource_dir {
            config.technique_resource_dir = path;
        }
        if let Some(path) = self.hash_lookup_config {
            config.hash_lookup_config = Some(path);
        }
        if let Some(path) = self.tsk_icat_program {
            config.tsk_icat_program = Some(path);
        }
        if let Some(path) = self.tsk_fls_program {
            config.tsk_fls_program = Some(path);
        }
        if let Some(value) = self.max_technique_inputs {
            config.max_technique_inputs = value.clamp(1, 100_000);
        }
        if let Some(value) = self.max_technique_stage_bytes {
            config.max_technique_stage_bytes = value.clamp(1024 * 1024, 64 * 1024 * 1024 * 1024);
        }
        if let Some(value) = self.max_derived_files {
            config.max_derived_files = value.clamp(1, 100_000);
        }
        if let Some(value) = self.max_derived_bytes {
            config.max_derived_bytes = value.clamp(1024 * 1024, 64 * 1024 * 1024 * 1024);
        }
        if let Some(value) = self.max_derived_depth {
            config.max_derived_depth = value.clamp(1, 16);
        }
        Ok(config)
    }
}
