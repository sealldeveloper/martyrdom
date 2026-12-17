use std::{env, net::SocketAddr, path::PathBuf};

use martyrdom_evidence::NoAtimePolicy;

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone)]
pub struct Config {
    pub data_dir: PathBuf,
    pub control_db: PathBuf,
    pub analytics_db: PathBuf,
    pub bind: SocketAddr,
    pub ingest_batch_rows: usize,
    pub max_ingest_jobs: usize,
    /// Explicit analysis concurrency for deterministic embedding/tests. None
    /// retains adaptive CPU/memory admission; explicit values are capped at 12.
    pub analysis_worker_slots: Option<std::num::NonZeroUsize>,
    pub max_content_bytes: u64,
    /// No-atime policy applied to capability-based logical evidence previews.
    pub evidence_no_atime: NoAtimePolicy,
    pub event_backlog: usize,
    pub technique_bin_dir: Option<PathBuf>,
    /// Optional packaged technique root (`<root>/<package>/technique.json`).
    pub technique_root: Option<PathBuf>,
    /// Development technique root. Defaults to the repository `techniques/`
    /// directory for source builds and may be disabled with an empty value.
    pub technique_dev_root: Option<PathBuf>,
    /// Coordinator-owned resources made available to selected techniques.
    pub technique_resource_dir: PathBuf,
    /// Optional coordinator-owned hash lookup configuration JSON.
    pub hash_lookup_config: Option<PathBuf>,
    pub tsk_icat_program: Option<PathBuf>,
    pub tsk_fls_program: Option<PathBuf>,
    pub max_technique_inputs: usize,
    pub max_technique_stage_bytes: u64,
    /// Maximum number of claimed derived files from one worker invocation.
    pub max_derived_files: usize,
    /// Maximum total bytes claimed by one worker invocation.
    pub max_derived_bytes: u64,
    /// Maximum parent/child derivation depth, including recursive archives.
    pub max_derived_depth: u32,
}

impl Config {
    /// HTTP startup validates its loopback listener address as before.
    pub fn from_env() -> AppResult<Self> {
        let bind = env::var("MARTYRDOM_BIND")
            .unwrap_or_else(|_| "127.0.0.1:8080".to_owned())
            .parse()
            .map_err(|error| AppError::BadRequest(format!("invalid MARTYRDOM_BIND: {error}")))?;
        Self::from_env_with_bind(bind)
    }

    /// Native startup uses every coordinator setting except the HTTP listener.
    /// A malformed MARTYRDOM_BIND must never stop an application that does
    /// not open a socket; the placeholder is never bound by NativeCore.
    pub fn from_native_env() -> AppResult<Self> {
        Self::from_env_with_bind("127.0.0.1:0".parse().expect("valid loopback address"))
    }

    fn from_env_with_bind(bind: SocketAddr) -> AppResult<Self> {
        let data_dir = env::var_os("MARTYRDOM_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| dirs_home().join(".local").join("share").join("martyrdom"));
        let mut config = Self {
            control_db: env::var_os("MARTYRDOM_CONTROL_DB")
                .map(PathBuf::from)
                .unwrap_or_else(|| data_dir.join("control.sqlite")),
            analytics_db: env::var_os("MARTYRDOM_ANALYTICS_DB")
                .map(PathBuf::from)
                .unwrap_or_else(|| data_dir.join("analytics.duckdb")),
            ingest_batch_rows: env_usize("MARTYRDOM_INGEST_BATCH_ROWS", 5_000).clamp(100, 100_000),
            max_ingest_jobs: env_usize("MARTYRDOM_MAX_INGEST_JOBS", 2).clamp(1, 8),
            analysis_worker_slots: None,
            max_content_bytes: env_u64("MARTYRDOM_MAX_CONTENT_BYTES", 4 * 1024 * 1024)
                .clamp(4_096, 64 * 1024 * 1024),
            evidence_no_atime: evidence_no_atime_from_env()?,
            event_backlog: env_usize("MARTYRDOM_EVENT_BACKLOG", 4_096).clamp(256, 65_536),
            technique_bin_dir: None,
            technique_root: None,
            technique_dev_root: Some(default_technique_dev_root()),
            technique_resource_dir: env::var_os("MARTYRDOM_TECHNIQUE_RESOURCE_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| data_dir.join("technique-resources")),
            hash_lookup_config: nonempty_env_path("MARTYRDOM_HASH_LOOKUP_CONFIG"),
            tsk_icat_program: None,
            tsk_fls_program: None,
            max_technique_inputs: env_usize("MARTYRDOM_MAX_TECHNIQUE_INPUTS", 10_000)
                .clamp(1, 100_000),
            max_technique_stage_bytes: env_u64(
                "MARTYRDOM_MAX_TECHNIQUE_STAGE_BYTES",
                8 * 1024 * 1024 * 1024,
            )
            .clamp(1024 * 1024, 64 * 1024 * 1024 * 1024),
            max_derived_files: env_usize("MARTYRDOM_MAX_DERIVED_FILES", 10_000).clamp(1, 100_000),
            max_derived_bytes: env_u64("MARTYRDOM_MAX_DERIVED_BYTES", 4 * 1024 * 1024 * 1024)
                .clamp(1024 * 1024, 64 * 1024 * 1024 * 1024),
            max_derived_depth: env_u64("MARTYRDOM_MAX_DERIVED_DEPTH", 4).clamp(1, 16) as u32,
            data_dir,
            bind,
        };
        if let Some(bundle_root) = nonempty_env_path("MARTYRDOM_BUNDLE_ROOT") {
            config = config.with_bundle_root(bundle_root);
        }
        if let Some(bin_dir) = env::var_os("MARTYRDOM_TECHNIQUE_BIN_DIR") {
            config.technique_bin_dir = Some(PathBuf::from(bin_dir));
        }
        if let Some(root) = nonempty_env_path("MARTYRDOM_TECHNIQUE_ROOT") {
            config.technique_root = Some(root);
        }
        if let Some(value) = env::var_os("MARTYRDOM_TECHNIQUE_DEV_ROOT") {
            config.technique_dev_root = (!value.is_empty()).then(|| PathBuf::from(value));
        }
        if let Some(icat) = env::var_os("MARTYRDOM_TSK_ICAT") {
            config.tsk_icat_program = Some(PathBuf::from(icat));
        }
        if let Some(fls) = env::var_os("MARTYRDOM_TSK_FLS") {
            config.tsk_fls_program = Some(PathBuf::from(fls));
        }
        Ok(config)
    }

    /// Configures packaged techniques and companion binaries from a single
    /// runtime bundle root (`<root>/techniques` and `<root>/bin`).
    pub fn with_bundle_root(mut self, root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let techniques = root.join("techniques");
        self.technique_root = Some(if techniques.is_dir() {
            techniques
        } else {
            root.clone()
        });
        self.technique_dev_root = None;
        let bin = root.join("bin");
        if bin.is_dir() {
            self.technique_bin_dir = Some(bin.clone());
            let icat = bin.join(if cfg!(windows) { "icat.exe" } else { "icat" });
            if self.tsk_icat_program.is_none() && icat.is_file() {
                self.tsk_icat_program = Some(icat);
            }
            let fls = bin.join(if cfg!(windows) { "fls.exe" } else { "fls" });
            if self.tsk_fls_program.is_none() && fls.is_file() {
                self.tsk_fls_program = Some(fls);
            }
        }
        self
    }

    pub fn for_data_dir(data_dir: PathBuf) -> Self {
        let technique_resource_dir = data_dir.join("technique-resources");
        Self {
            control_db: data_dir.join("control.sqlite"),
            analytics_db: data_dir.join("analytics.duckdb"),
            data_dir,
            bind: "127.0.0.1:0".parse().expect("valid loopback address"),
            ingest_batch_rows: 500,
            max_ingest_jobs: 2,
            analysis_worker_slots: None,
            max_content_bytes: 4 * 1024 * 1024,
            evidence_no_atime: default_evidence_no_atime(),
            event_backlog: 1_024,
            technique_bin_dir: None,
            technique_root: None,
            technique_dev_root: Some(default_technique_dev_root()),
            technique_resource_dir,
            hash_lookup_config: None,
            tsk_icat_program: None,
            tsk_fls_program: None,
            max_technique_inputs: 1_000,
            max_technique_stage_bytes: 512 * 1024 * 1024,
            max_derived_files: 1_000,
            max_derived_bytes: 512 * 1024 * 1024,
            max_derived_depth: 4,
        }
    }

    pub fn prepare(&self) -> AppResult<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        std::fs::create_dir_all(&self.technique_resource_dir)?;
        Ok(())
    }

    pub fn technique_roots(&self) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        if let Some(root) = &self.technique_root {
            roots.push(root.clone());
        }
        if let Some(root) = &self.technique_dev_root {
            roots.push(root.clone());
        }
        roots
    }
}

fn evidence_no_atime_from_env() -> AppResult<NoAtimePolicy> {
    let value = env::var("MARTYRDOM_EVIDENCE_NO_ATIME")
        .unwrap_or_else(|_| default_evidence_no_atime_name().to_owned());
    match value.trim().to_ascii_lowercase().as_str() {
        "disabled" => Ok(NoAtimePolicy::Disabled),
        "best-effort" | "best_effort" => Ok(NoAtimePolicy::BestEffort),
        "required" => Ok(NoAtimePolicy::Required),
        _ => Err(AppError::BadRequest(
            "MARTYRDOM_EVIDENCE_NO_ATIME must be disabled, best-effort, or required".into(),
        )),
    }
}

const fn default_evidence_no_atime() -> NoAtimePolicy {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        NoAtimePolicy::Required
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        NoAtimePolicy::Disabled
    }
}

const fn default_evidence_no_atime_name() -> &'static str {
    match default_evidence_no_atime() {
        NoAtimePolicy::Disabled => "disabled",
        NoAtimePolicy::BestEffort => "best-effort",
        NoAtimePolicy::Required => "required",
    }
}

fn default_technique_dev_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../techniques")
}

fn nonempty_env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn dirs_home() -> PathBuf {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn env_usize(name: &str, default: usize) -> usize {
    env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn env_u64(name: &str, default: u64) -> u64 {
    env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn with_bundle_root_resolves_techniques_bin_and_tsk_tools() {
        let temp = tempdir().unwrap();
        let bundle = temp.path().join("bundle");
        let techniques = bundle.join("techniques");
        let bin = bundle.join("bin");
        std::fs::create_dir_all(&techniques).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let icat_name = if cfg!(windows) { "icat.exe" } else { "icat" };
        let fls_name = if cfg!(windows) { "fls.exe" } else { "fls" };
        let icat = bin.join(icat_name);
        let fls = bin.join(fls_name);
        std::fs::write(&icat, b"").unwrap();
        std::fs::write(&fls, b"").unwrap();

        let config = Config::for_data_dir(temp.path().join("state")).with_bundle_root(&bundle);
        assert_eq!(config.technique_root, Some(techniques));
        assert_eq!(config.technique_dev_root, None);
        assert_eq!(config.technique_bin_dir, Some(bin));
        assert_eq!(config.tsk_icat_program, Some(icat));
        assert_eq!(config.tsk_fls_program, Some(fls.clone()));

        // Existing TSK tool overrides are preserved by with_bundle_root.
        let custom_icat = temp.path().join("custom-icat");
        let mut preset = Config::for_data_dir(temp.path().join("state-preset"));
        preset.tsk_icat_program = Some(custom_icat.clone());
        let preset = preset.with_bundle_root(&bundle);
        assert_eq!(preset.tsk_icat_program, Some(custom_icat));
        assert_eq!(preset.tsk_fls_program, Some(fls));
    }

    #[test]
    fn with_bundle_root_falls_back_to_root_when_subdirectories_absent() {
        let temp = tempdir().unwrap();
        let bundle = temp.path().join("flat-bundle");
        std::fs::create_dir_all(&bundle).unwrap();

        let config = Config::for_data_dir(temp.path().join("state")).with_bundle_root(&bundle);
        assert_eq!(config.technique_root, Some(bundle.clone()));
        assert_eq!(config.technique_dev_root, None);
        assert_eq!(config.technique_bin_dir, None);
        assert_eq!(config.tsk_icat_program, None);
        assert_eq!(config.tsk_fls_program, None);

        // An empty bin directory sets technique_bin_dir without inventing TSK paths.
        let bin = bundle.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let config = Config::for_data_dir(temp.path().join("state-bin")).with_bundle_root(&bundle);
        assert_eq!(config.technique_bin_dir, Some(bin));
        assert_eq!(config.tsk_icat_program, None);
        assert_eq!(config.tsk_fls_program, None);
    }
}
