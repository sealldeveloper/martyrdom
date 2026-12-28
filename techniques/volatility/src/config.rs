use crate::model::{PluginError, RawConfig};
use serde_json::Value;
use std::{path::PathBuf, time::Duration};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    Auto,
    External,
    Fake,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginCategory {
    Process,
    Module,
    Network,
    Service,
    Hive,
    Indicator,
}
impl PluginCategory {
    pub fn artifact_type(self) -> &'static str {
        match self {
            Self::Process => "memory.process",
            Self::Module => "memory.module",
            Self::Network => "memory.network",
            Self::Service => "memory.service",
            Self::Hive => "memory.hive",
            Self::Indicator => "memory.process_indicator",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginSpec {
    pub name: &'static str,
    pub category: PluginCategory,
}
use PluginCategory::*;
// The first three entries remain the default Windows inventory when plugins are omitted.
const V3: [PluginSpec; 42] = [
    PluginSpec {
        name: "windows.pslist.PsList",
        category: Process,
    },
    PluginSpec {
        name: "windows.modules.Modules",
        category: Module,
    },
    PluginSpec {
        name: "windows.netscan.NetScan",
        category: Network,
    },
    PluginSpec {
        name: "windows.psscan.PsScan",
        category: Process,
    },
    PluginSpec {
        name: "windows.pstree.PsTree",
        category: Process,
    },
    PluginSpec {
        name: "windows.cmdline.CmdLine",
        category: Process,
    },
    PluginSpec {
        name: "windows.envvars.Envars",
        category: Indicator,
    },
    PluginSpec {
        name: "windows.filescan.FileScan",
        category: Indicator,
    },
    PluginSpec {
        name: "windows.handles.Handles",
        category: Indicator,
    },
    PluginSpec {
        name: "windows.dlllist.DllList",
        category: Module,
    },
    PluginSpec {
        name: "windows.netstat.NetStat",
        category: Network,
    },
    PluginSpec {
        name: "windows.svcscan.SvcScan",
        category: Service,
    },
    PluginSpec {
        name: "windows.registry.hivelist.HiveList",
        category: Hive,
    },
    PluginSpec {
        name: "windows.registry.printkey.PrintKey",
        category: Hive,
    },
    PluginSpec {
        name: "windows.malfind.Malfind",
        category: Indicator,
    },
    PluginSpec {
        name: "linux.pslist.PsList",
        category: Process,
    },
    PluginSpec {
        name: "linux.pstree.PsTree",
        category: Process,
    },
    PluginSpec {
        name: "linux.psaux.PsAux",
        category: Process,
    },
    PluginSpec {
        name: "linux.envvars.Envvars",
        category: Indicator,
    },
    PluginSpec {
        name: "linux.lsof.Lsof",
        category: Indicator,
    },
    PluginSpec {
        name: "linux.pagecache.Files",
        category: Indicator,
    },
    PluginSpec {
        name: "linux.mountinfo.MountInfo",
        category: Indicator,
    },
    PluginSpec {
        name: "linux.elfs.Elfs",
        category: Module,
    },
    PluginSpec {
        name: "linux.proc.Maps",
        category: Module,
    },
    PluginSpec {
        name: "linux.lsmod.Lsmod",
        category: Module,
    },
    PluginSpec {
        name: "linux.hidden_modules.Hidden_modules",
        category: Module,
    },
    PluginSpec {
        name: "linux.sockstat.Sockstat",
        category: Network,
    },
    PluginSpec {
        name: "linux.bash.Bash",
        category: Indicator,
    },
    PluginSpec {
        name: "linux.malfind.Malfind",
        category: Indicator,
    },
    PluginSpec {
        name: "mac.pslist.PsList",
        category: Process,
    },
    PluginSpec {
        name: "mac.pstree.PsTree",
        category: Process,
    },
    PluginSpec {
        name: "mac.psaux.Psaux",
        category: Process,
    },
    PluginSpec {
        name: "mac.lsmod.Lsmod",
        category: Module,
    },
    PluginSpec {
        name: "mac.proc_maps.Maps",
        category: Module,
    },
    PluginSpec {
        name: "mac.netstat.Netstat",
        category: Network,
    },
    PluginSpec {
        name: "mac.ifconfig.Ifconfig",
        category: Network,
    },
    PluginSpec {
        name: "mac.bash.Bash",
        category: Indicator,
    },
    PluginSpec {
        name: "mac.envars.Envars",
        category: Indicator,
    },
    PluginSpec {
        name: "mac.lsof.Lsof",
        category: Indicator,
    },
    PluginSpec {
        name: "mac.list_files.List_Files",
        category: Indicator,
    },
    PluginSpec {
        name: "mac.mount.Mount",
        category: Indicator,
    },
    PluginSpec {
        name: "mac.malfind.Malfind",
        category: Indicator,
    },
];
const V2: [PluginSpec; 14] = [
    PluginSpec {
        name: "pslist",
        category: Process,
    },
    PluginSpec {
        name: "modules",
        category: Module,
    },
    PluginSpec {
        name: "netscan",
        category: Network,
    },
    PluginSpec {
        name: "psscan",
        category: Process,
    },
    PluginSpec {
        name: "pstree",
        category: Process,
    },
    PluginSpec {
        name: "psxview",
        category: Process,
    },
    PluginSpec {
        name: "cmdline",
        category: Process,
    },
    PluginSpec {
        name: "envars",
        category: Indicator,
    },
    PluginSpec {
        name: "filescan",
        category: Indicator,
    },
    PluginSpec {
        name: "cmdscan",
        category: Indicator,
    },
    PluginSpec {
        name: "consoles",
        category: Indicator,
    },
    PluginSpec {
        name: "svcscan",
        category: Service,
    },
    PluginSpec {
        name: "hivelist",
        category: Hive,
    },
    PluginSpec {
        name: "malfind",
        category: Indicator,
    },
];

#[derive(Debug, Clone)]
pub struct VolatilityConfig {
    pub(crate) backend: BackendKind,
    pub(crate) volatility_path: Option<PathBuf>,
    pub(crate) python_path: Option<PathBuf>,
    // Only v2 accepts (and requires) a profile.
    pub(crate) profile: Option<String>,
    pub(crate) legacy: Option<Box<Self>>,
    pub(crate) plugins: Vec<PluginSpec>,
    pub(crate) symbol_directories: Vec<PathBuf>,
    pub(crate) timeout: Duration,
    pub(crate) probe_timeout: Duration,
    pub(crate) max_input_bytes: u64,
    pub(crate) max_disk_bytes: u64,
    pub(crate) max_plugin_output_bytes: u64,
    pub(crate) max_rows: u64,
    pub(crate) max_row_bytes: usize,
    pub(crate) temp_directory: PathBuf,
}
impl VolatilityConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        use PluginError::InvalidConfig;
        let raw: RawConfig = serde_json::from_value(if value.is_null() {
            serde_json::json!({})
        } else {
            value.clone()
        })
        .map_err(|_| InvalidConfig("unknown or malformed Volatility configuration".into()))?;
        let backend = match raw.backend.as_deref().unwrap_or("auto") {
            "auto" => BackendKind::Auto,
            "external" => BackendKind::External,
            "fake" if raw.allow_test_backend => BackendKind::Fake,
            _ => return Err(InvalidConfig("invalid or disabled backend".into())),
        };
        if raw.python_path.is_some() && raw.volatility_path.is_none()
            || raw
                .volatility_path
                .iter()
                .chain(&raw.python_path)
                .chain(&raw.symbol_directories)
                .any(|p| {
                    !p.is_absolute()
                        || p.to_string_lossy().starts_with(['\\'])
                        || p.to_string_lossy().starts_with("//")
                })
            || raw.symbol_directories.len() > 32
            || raw
                .symbol_directories
                .iter()
                .any(|p| p.to_string_lossy().contains(';'))
        {
            return Err(InvalidConfig(
                "expected absolute local tool and symbol paths; pythonPath requires volatilityPath"
                    .into(),
            ));
        }
        if raw.include_volatility2 {
            if raw.volatility_version.unwrap_or(3) != 3 {
                return Err(InvalidConfig(
                    "includeVolatility2 requires Volatility 3".into(),
                ));
            }
            // Reuse each generation's normal validation, renderer and resource limits.
            let mut primary = value.clone();
            let fields = primary.as_object_mut().unwrap();
            fields.remove("includeVolatility2");
            fields.remove("profile");
            let mut config = Self::from_json(&primary)?;
            if !config.plugins[0].name.starts_with("windows.") {
                return Err(InvalidConfig("combined inventories require Windows".into()));
            }
            let names: Vec<_> = V2
                .iter()
                .filter(|p| {
                    // Match each selected Vol3 plugin to its Vol2 counterpart.
                    config.plugins.iter().any(|q| match (p.name, q.name) {
                        ("pslist", "windows.pslist.PsList")
                        | ("psscan", "windows.psscan.PsScan")
                        | ("pstree", "windows.pstree.PsTree")
                        | ("psxview", "windows.psscan.PsScan")
                        | ("cmdline", "windows.cmdline.CmdLine")
                        | ("envars", "windows.envvars.Envars")
                        | ("filescan", "windows.filescan.FileScan")
                        | ("modules", "windows.modules.Modules")
                        | ("netscan", "windows.netscan.NetScan")
                        | ("malfind", "windows.malfind.Malfind") => true,
                        _ => false,
                    })
                })
                .map(|p| p.name)
                .collect();
            if names.is_empty() {
                return Err(InvalidConfig(
                    "select a process, module or network inventory for Volatility 2".into(),
                ));
            }
            let mut legacy = value.clone();
            let fields = legacy.as_object_mut().unwrap();
            for key in [
                "includeVolatility2",
                "symbolDirectories",
                "volatilityPath",
                "pythonPath",
            ] {
                fields.remove(key);
            }
            legacy["volatilityVersion"] = serde_json::json!(2);
            legacy["plugins"] = serde_json::json!(names);
            config.legacy = Some(Box::new(Self::from_json(&legacy)?));
            return Ok(config);
        }
        let allowed: &[PluginSpec] = match raw.volatility_version.unwrap_or(3){
            3 if raw.profile.is_none()=>&V3,
            2 if backend!=BackendKind::Fake && raw.symbol_directories.is_empty() && raw.profile.as_ref().is_some_and(|p|p.starts_with("Win") && p.len()<=64 && p.bytes().all(|c|c.is_ascii_alphanumeric() || c==b'_'))=>&V2,
            _=>return Err(InvalidConfig("use volatilityVersion 3 without profile, or 2 with a Windows profile and no symbol directories".into()))
        };
        let plugins = if let Some(names) = raw.plugins {
            let selected: Vec<_> = allowed
                .iter()
                .copied()
                .filter(|spec| names.iter().any(|name| name == spec.name))
                .collect();
            if selected.is_empty() || selected.len() != names.len() {
                return Err(InvalidConfig(
                    "expected unique inventory names from the fixed allowlist".into(),
                ));
            }
            if raw.profile.is_none()
                && selected
                    .iter()
                    .any(|s| s.name.split('.').next() != selected[0].name.split('.').next())
            {
                return Err(InvalidConfig(
                    "select inventories for one operating system per run".into(),
                ));
            }
            selected
        } else {
            allowed[..3].to_vec()
        };
        let timeout = raw.timeout_seconds.unwrap_or(21600);
        let probe = raw.probe_timeout_seconds.unwrap_or(15);
        let max_input_bytes = raw.max_input_bytes.unwrap_or(8 << 40);
        let max_disk_bytes = raw.max_disk_bytes.unwrap_or(16 << 30);
        let mut max_plugin_output_bytes = raw.max_plugin_output_bytes.unwrap_or(2 << 30);
        // v2 returns a single JSON document rather than streaming JSONL.
        if raw.profile.is_some() {
            max_plugin_output_bytes = max_plugin_output_bytes.min(16 << 20);
        }
        let max_rows = raw.max_rows.unwrap_or(5_000_000);
        let max_row_bytes = raw.max_row_bytes.unwrap_or(4 << 20);
        if !(1..=86400).contains(&timeout)
            || !(1..=120).contains(&probe)
            || max_input_bytes == 0
            || !(1..=max_disk_bytes).contains(&max_plugin_output_bytes)
            || max_rows == 0
            || !(1024..=64 << 20).contains(&max_row_bytes)
        {
            return Err(InvalidConfig("invalid Volatility resource limits".into()));
        }
        Ok(Self {
            backend,
            legacy: None,
            volatility_path: raw.volatility_path,
            python_path: raw.python_path,
            profile: raw.profile,
            plugins,
            symbol_directories: raw.symbol_directories,
            timeout: Duration::from_secs(timeout),
            probe_timeout: Duration::from_secs(probe),
            max_input_bytes,
            max_disk_bytes,
            max_plugin_output_bytes,
            max_rows,
            max_row_bytes,
            temp_directory: raw.temp_directory.unwrap_or_else(std::env::temp_dir),
        })
    }
}
