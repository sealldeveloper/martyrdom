use eframe::egui;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[derive(Clone, Copy, Default, PartialEq)]
enum Platform {
    #[default]
    Windows,
    Linux,
    Mac,
}

#[derive(Clone, Copy, PartialEq)]
enum Engine {
    V3,
    V2,
    Both,
}

pub(super) struct MemoryOptions {
    engine: Engine,
    auto: bool,
    remote: bool,
    profile: String,
    platform: Platform,
    enabled: [bool; 7],
}

impl Default for MemoryOptions {
    fn default() -> Self {
        Self {
            engine: Engine::Both,
            auto: true,
            remote: true,
            profile: String::new(),
            platform: Platform::Windows,
            enabled: [true, true, true, true, true, true, true],
        }
    }
}

impl MemoryOptions {
    fn plugin_groups(&self) -> &'static [(&'static str, &'static [&'static str])] {
        if self.engine == Engine::V2 {
            return &[
                ("Processes & cmdline", &["pslist", "psscan", "pstree", "psxview", "cmdline"]),
                ("Kernel modules", &["modules"]),
                ("Network connections", &["netscan"]),
                ("Services", &["svcscan"]),
                ("Registry hives", &["hivelist"]),
                ("Malfind", &["malfind"]),
                ("Env, files & consoles", &["envars", "filescan", "cmdscan", "consoles"]),
            ];
        }
        match if self.auto || self.engine == Engine::Both {
            Platform::Windows
        } else {
            self.platform
        } {
            Platform::Windows => &[
                (
                    "Processes & cmdline",
                    &[
                        "windows.pslist.PsList",
                        "windows.psscan.PsScan",
                        "windows.pstree.PsTree",
                        "windows.cmdline.CmdLine",
                    ],
                ),
                (
                    "Kernel modules & DLLs",
                    &["windows.modules.Modules", "windows.dlllist.DllList"],
                ),
                (
                    "Network connections",
                    &["windows.netscan.NetScan", "windows.netstat.NetStat"],
                ),
                ("Services", &["windows.svcscan.SvcScan"]),
                ("Registry hives", &["windows.registry.hivelist.HiveList"]),
                ("Malfind", &["windows.malfind.Malfind"]),
                (
                    "Envvars & files",
                    &["windows.envvars.Envars", "windows.filescan.FileScan"],
                ),
            ],
            Platform::Linux => &[
                (
                    "Processes & cmdline",
                    &[
                        "linux.pslist.PsList",
                        "linux.pstree.PsTree",
                        "linux.psaux.PsAux",
                    ],
                ),
                (
                    "Kernel modules & ELFs",
                    &[
                        "linux.lsmod.Lsmod",
                        "linux.hidden_modules.Hidden_modules",
                        "linux.elfs.Elfs",
                    ],
                ),
                ("Network connections", &["linux.sockstat.Sockstat"]),
                ("Bash & Malfind", &["linux.bash.Bash", "linux.malfind.Malfind"]),
                (
                    "Envvars, files & mounts",
                    &[
                        "linux.envvars.Envvars",
                        "linux.lsof.Lsof",
                        "linux.mountinfo.MountInfo",
                    ],
                ),
            ],
            Platform::Mac => &[
                (
                    "Processes & cmdline",
                    &["mac.pslist.PsList", "mac.pstree.PsTree", "mac.psaux.Psaux"],
                ),
                ("Kernel modules & maps", &["mac.lsmod.Lsmod", "mac.proc_maps.Maps"]),
                ("Network & interfaces", &["mac.netstat.Netstat", "mac.ifconfig.Ifconfig"]),
                ("Bash & Malfind", &["mac.bash.Bash", "mac.malfind.Malfind"]),
                (
                    "Envvars, files & mounts",
                    &["mac.envars.Envars", "mac.lsof.Lsof", "mac.mount.Mount"],
                ),
            ],
        }
    }

    pub fn config(&self, kind: &str, ids: &Option<Vec<String>>) -> Option<Value> {
        if kind != "memory-dump"
            || ids
                .as_ref()
                .is_some_and(|list| !list.iter().any(|id| id == "org.martyrdom.volatility"))
        {
            return None;
        }
        let mut plugins: Vec<&'static str> = Vec::new();
        for ((_, group), on) in self.plugin_groups().iter().zip(self.enabled) {
            if on {
                plugins.extend_from_slice(group);
            }
        }
        let mut config = json!({"plugins":plugins, "volatilityVersion": if self.engine == Engine::V2 { 2 } else { 3 }});
        if self.engine != Engine::V3 && !self.profile.trim().is_empty() {
            config["profile"] = json!(self.profile.trim());
        }
        if self.engine == Engine::Both {
            config["includeVolatility2"] = json!(true);
        }
        if self.engine != Engine::V2 {
            config["remoteIsf"] = json!(self.remote);
            if self.remote {
                config["remoteIsfUrl"] = json!(crate::NativeCore::REMOTE_ISF_URL);
            }
        }
        if self.auto {
            config["autoDetectOs"] = json!(true);
        }
        Some(config)
    }

    pub fn valid(&self) -> bool {
        let p = self.profile.trim();
        let count = self.plugin_groups().len();
        let profile_ok = if p.is_empty() {
            self.engine == Engine::V3 || self.auto
        } else {
            p.starts_with("Win")
                && (4..=64).contains(&p.len())
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        self.enabled[..count].contains(&true) && profile_ok
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        ui.strong("Volatility inventory");
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.engine, Engine::Both, "Both (Vol3 + Vol2)");
            ui.selectable_value(&mut self.engine, Engine::V3, "Volatility 3");
            ui.selectable_value(&mut self.engine, Engine::V2, "Volatility 2");
            ui.checkbox(&mut self.auto, "Auto detect OS & profile");
        });
        ui.horizontal_wrapped(|ui| {
            if self.engine != Engine::V3 {
                ui.label("Windows profile");
                ui.add(
                    egui::TextEdit::singleline(&mut self.profile)
                        .desired_width(180.)
                        .hint_text(if self.auto {
                            "Auto (or e.g. Win7SP1x86)"
                        } else {
                            "Win7SP1x64"
                        })
                        .char_limit(64),
                );
            } else if !self.auto {
                ui.selectable_value(&mut self.platform, Platform::Windows, "Windows");
                ui.selectable_value(&mut self.platform, Platform::Linux, "Linux");
                ui.selectable_value(&mut self.platform, Platform::Mac, "macOS");
            }
        });
        ui.horizontal_wrapped(|ui| {
            let groups = self.plugin_groups();
            for (on, (label, _)) in self.enabled[..groups.len()].iter_mut().zip(groups) {
                ui.checkbox(on, *label);
            }
        });
        if !self.valid() {
            let message = if self.engine != Engine::V3 && !self.auto {
                "Select an inventory and supply a Windows profile (or enable Auto detect OS & profile)."
            } else {
                "Select at least one inventory."
            };
            ui.colored_label(ui.visuals().warn_fg_color, message);
        }
        ui.weak("Runs Volatility 3 automatically and also passes the detected Windows profile to Volatility 2 when available.");
        if self.auto {
            ui.weak("OS detection maps selected inventories automatically for Windows, Linux, and macOS.");
        }
        if self.engine != Engine::V2 {
            let url = crate::NativeCore::REMOTE_ISF_URL;
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.remote, "Use remote ISF index");
                if self.remote && ui.small_button("Copy URL").clicked() {
                    ui.ctx().copy_text(url.into());
                }
            });
            if self.remote {
                ui.add(
                    egui::Label::new(egui::RichText::new(url).monospace())
                        .wrap()
                        .selectable(true),
                );
                ui.weak("Volatility 3 uses matching symbols downloaded during Linux and macOS analysis. GitHub may see the kernel build. Windows uses local symbols only.");
            }
            ui.collapsing("Local symbols", symbols);
        }
    }
}

const MAX_ISF: u64 = 128 * 1024 * 1024;
const OS_DIRS: [&str; 3] = ["windows", "linux", "mac"];

// Structural checks for uncompressed kernel ISFs. Volatility checks the exact
// schema, symbol identity and compatibility with the dump when it runs.
fn isf_os(data: &[u8]) -> Option<&'static str> {
    let v: Value = serde_json::from_slice(data).ok()?;
    if !matches!(
        v["metadata"]["format"].as_str()?,
        "6.0.0" | "6.1.0" | "6.2.0" | "6.3.0"
    ) {
        return None;
    }
    for field in ["base_types", "user_types", "symbols", "enums"] {
        let map = v[field].as_object()?;
        if (field != "enums" && map.is_empty()) || !map.values().all(Value::is_object) {
            return None;
        }
    }
    if !v["symbols"]
        .as_object()?
        .values()
        .all(|s| s["address"].is_u64())
        || !v["base_types"].as_object()?.values().all(|t| {
            t["size"].is_u64()
                && t["kind"].is_string()
                && t["signed"].is_boolean()
                && matches!(t["endian"].as_str(), Some("big" | "little"))
        })
        || !v["user_types"].as_object()?.values().all(|t| {
            t["size"].is_u64()
                && t["kind"].is_string()
                && t["fields"].as_object().is_some_and(|fields| {
                    fields
                        .values()
                        .all(|f| f["offset"].is_u64() && f["type"]["kind"].is_string())
                })
        })
        || !v["enums"]
            .as_object()?
            .values()
            .all(|e| e["size"].is_u64() && e["base"].is_string() && e["constants"].is_object())
    {
        return None;
    }
    if let Some(win) = v["metadata"].get("windows") {
        let pdb = &win["pdb"];
        let guid = pdb["GUID"].as_str()?;
        let database = pdb["database"].as_str()?;
        return (guid.len() == 32
            && guid.bytes().all(|b| b.is_ascii_hexdigit())
            && pdb["machine_type"].is_u64()
            && (1..=u32::MAX as u64).contains(&pdb["age"].as_u64()?)
            && database.to_ascii_lowercase().ends_with(".pdb")
            && database
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
        .then_some("windows");
    }
    // Vol3 identifies Linux and macOS by base64-encoded kernel banners.
    for (key, prefix, os) in [
        ("linux_banner", "TGludXggdmVyc2lvbi", "linux"),
        ("version", "RGFyd2luIEtlcm5lbC", "mac"),
    ] {
        if let Some(banner) = v["symbols"][key]["constant_data"].as_str()
            && banner.starts_with(prefix)
            && banner.len() % 4 == 0
            && banner.len() - banner.trim_end_matches('=').len() <= 2
            && banner
                .trim_end_matches('=')
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        {
            return Some(os);
        }
    }
    None
}

fn directory(path: &Path, create: bool) -> io::Result<bool> {
    if create {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        if let Err(e) = builder.create(path)
            && e.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(e);
        }
    }
    match path.symlink_metadata() {
        Ok(m) if m.is_dir() => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound && !create => Ok(false),
        _ => Err(io::Error::other(
            "Expected a local symbol directory, not a link or file.",
        )),
    }
}

fn import(root: &Path, input: &Path) -> io::Result<()> {
    if !input.is_absolute()
        || input.to_string_lossy().starts_with(['\\'])
        || input.to_string_lossy().starts_with("//")
        || !input.symlink_metadata()?.is_file()
        || input
            .extension()
            .is_none_or(|s| !s.eq_ignore_ascii_case("json"))
    {
        return Err(io::Error::other("Choose a local .json file, not a link."));
    }
    let mut data = Vec::new();
    fs::File::open(input)?
        .take(MAX_ISF + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > MAX_ISF {
        return Err(io::Error::other("Symbol file exceeds 128 MiB."));
    }
    let os = isf_os(&data).ok_or_else(|| {
        io::Error::other(
            "Expected ISF 6.0 to 6.3 with kernel symbol tables and a PDB identity or OS banner.",
        )
    })?;
    directory(root, true)?;
    let folder = root.join(os);
    directory(&folder, true)?;
    // Never use paths or filenames supplied by the symbol file.
    let target = folder.join(format!("{:x}.json", Sha256::digest(&data)));
    let mut tmp = tempfile::NamedTempFile::new_in(folder)?;
    tmp.write_all(&data)?;
    tmp.persist_noclobber(target).map_err(|e| e.error)?;
    Ok(())
}

fn inspect(root: &Path) -> io::Result<String> {
    let mut counts = [0usize; 3];
    if directory(root, false)? {
        for (os, count) in OS_DIRS.iter().zip(&mut counts) {
            let folder = root.join(os);
            if directory(&folder, false)? {
                for entry in folder.read_dir()? {
                    let entry = entry?;
                    if entry.file_type()?.is_file()
                        && entry.path().extension().is_some_and(|s| s == "json")
                    {
                        *count += 1;
                    }
                }
            }
        }
    }
    let [windows, linux, mac] = counts;
    Ok(format!(
        "Cached files: Windows {windows} · Linux {linux} · macOS {mac}"
    ))
}

#[derive(Default)]
struct Cache {
    busy: bool,
    summary: String,
    error: Option<String>,
}

pub fn symbols(ui: &mut egui::Ui) {
    ui.strong("Volatility 3 symbols");
    let Some(root) = crate::NativeCore::memory_symbol_root() else {
        ui.label("No compatible local home directory.");
        return;
    };
    ui.add(egui::Label::new(root.display().to_string()).truncate())
        .on_hover_text(root.display().to_string());
    ui.weak("Import trusted kernel ISF JSON (6.0 to 6.3, up to 128 MiB). Shared across cases for future runs. Manual import is offline. File counts do not confirm a match.");
    let id = egui::Id::unique("memory-symbols-cache");
    let state = ui
        .ctx()
        .data_mut(|d| d.get_temp_mut_or_default::<Arc<Mutex<Cache>>>(id).clone());
    let mut cache = state.lock().unwrap();
    let mut refresh = cache.summary.is_empty() && cache.error.is_none();
    let mut input: Option<PathBuf> = None;
    ui.horizontal_wrapped(|ui| {
        if cache.busy {
            ui.spinner();
            ui.label("Checking symbols…");
        } else {
            refresh |= ui.button("Refresh").clicked();
            if ui.button("Import ISF…").clicked() {
                input = rfd::FileDialog::new()
                    .add_filter("ISF JSON", &["json"])
                    .pick_file();
            }
        }
        ui.label(&cache.summary);
    });
    if let Some(error) = &cache.error {
        ui.colored_label(ui.visuals().error_fg_color, error);
    }
    if !cache.busy && (refresh || input.is_some()) {
        cache.busy = true;
        cache.error = None;
        let result = state.clone();
        let ctx = ui.ctx().clone();
        if let Err(e) = std::thread::Builder::new()
            .name("offline-symbols".into())
            .spawn(move || {
                let imported = input.map(|path| import(&root, &path)).transpose();
                let summary = inspect(&root);
                let mut cache = result.lock().unwrap();
                cache.busy = false;
                cache.error = imported
                    .as_ref()
                    .err()
                    .or_else(|| summary.as_ref().err())
                    .map(ToString::to_string);
                cache.summary = summary.unwrap_or_default();
                drop(cache);
                ctx.request_repaint();
            })
        {
            cache.busy = false;
            cache.error = Some(e.to_string());
        }
    }
}

#[test]
fn memory_selection() {
    let mut options = MemoryOptions::default();
    assert!(options.valid());
    assert!(options.config("directory", &None).is_none());
    assert!(
        options
            .config(
                "memory-dump",
                &Some(vec!["org.martyrdom.memory-overview".into()])
            )
            .is_none()
    );
    let default_cfg = options.config("memory-dump", &None).unwrap();
    assert_eq!(default_cfg["volatilityVersion"], 3);
    assert_eq!(default_cfg["includeVolatility2"], true);
    assert_eq!(default_cfg["autoDetectOs"], true);
    assert_eq!(default_cfg["remoteIsf"], true);
    assert_eq!(default_cfg["remoteIsfUrl"], crate::NativeCore::REMOTE_ISF_URL);

    options.engine = Engine::V3;
    options.auto = false;
    options.platform = Platform::Linux;
    options.enabled = [true, true, false, false, false, false, false];
    assert_eq!(
        options.config("memory-dump", &None).unwrap()["plugins"],
        json!([
            "linux.pslist.PsList",
            "linux.pstree.PsTree",
            "linux.psaux.PsAux",
            "linux.lsmod.Lsmod",
            "linux.hidden_modules.Hidden_modules",
            "linux.elfs.Elfs"
        ])
    );
    options.platform = Platform::Mac;
    options.enabled = [false, false, false, false, false, true, true];
    assert!(!options.valid());
    options.engine = Engine::V2;
    assert!(!options.valid());
    options.profile = "Win7SP1x64".into();
    options.enabled = [false, true, false, false, false, false, false];
    assert!(options.valid());
    let legacy = options.config("memory-dump", &None).unwrap();
    assert_eq!(legacy["plugins"], json!(["modules"]));
    assert!(legacy.get("remoteIsf").is_none());
    assert!(legacy.get("remoteIsfUrl").is_none());
    options.engine = Engine::Both;
    options.auto = true;
    options.remote = false;
    let offline = options.config("memory-dump", &None).unwrap();
    assert_eq!(offline["remoteIsf"], false);
    assert!(offline.get("remoteIsfUrl").is_none());
}

#[test]
fn offline_symbol_import() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("symbols");
    let input = tmp.path().join("linux.json");
    fs::write(&input, b"{}").unwrap();
    assert!(import(&root, &input).is_err());
    assert!(!root.exists());
    let mut sample = json!({
        "metadata":{"format":"6.2.0"},
        "base_types":{"int":{"size":4,"kind":"int","signed":true,"endian":"little"}},
        "user_types":{"test":{"kind":"struct","size":4,"fields":{}}}, "enums":{},
        "symbols":{"linux_banner":{"address":1,"constant_data":"TGludXggdmVyc2lvbiAx"}}
    });
    fs::write(&input, sample.to_string()).unwrap();
    import(&root, &input).unwrap();
    assert!(import(&root, &input).is_err());
    assert!(inspect(&root).unwrap().contains("Linux 1"));
    sample["metadata"]["windows"] = json!({"pdb":{"database":"ntkrnlmp.pdb","GUID":"0123456789abcdef0123456789abcdef","age":1,"machine_type":34404}});
    assert_eq!(isf_os(sample.to_string().as_bytes()), Some("windows"));
    sample["metadata"]["windows"]["pdb"]["database"] = json!("../nt.pdb");
    assert_eq!(isf_os(sample.to_string().as_bytes()), None);
}
