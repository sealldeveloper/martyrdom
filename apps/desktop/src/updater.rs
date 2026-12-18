//! Opt-in installation of complete native release packages, never individual workers.
use eframe::egui;
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

const API: &str = "https://api.github.com/repos/sealldeveloper/martyrdom/releases/latest";
const RELEASES: &str = "https://github.com/sealldeveloper/martyrdom/releases";
const MAX_PACKAGE: u64 = 2 * 1024 * 1024 * 1024;
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Package {
    Windows,
    Mac,
    Deb,
    Rpm,
    Portable,
    AppImage,
    Managed,
}

impl Package {
    fn suffix(self) -> &'static str {
        match self {
            Self::Windows => "-setup.exe",
            Self::Mac => ".dmg",
            Self::Deb => ".deb",
            Self::Rpm => ".rpm",
            Self::Portable => ".tar.gz",
            Self::AppImage => ".AppImage",
            Self::Managed => "",
        }
    }
    fn instruction(self) -> &'static str {
        match self {
            Self::Windows => {
                "Quit Martyrdom, then open the verified setup program to update the complete installation."
            }
            Self::Mac => {
                "Quit Martyrdom, open the verified disk image, then drag Martyrdom into Applications and confirm replacement."
            }
            Self::Deb | Self::Rpm => {
                "Quit Martyrdom, then open the verified package in your system installer. Administrator confirmation may be required."
            }
            Self::AppImage => {
                "Download the complete AppImage, quit Martyrdom, then replace your old AppImage with this verified file. The matching workers are included."
            }
            Self::Portable => {
                "Portable install: download the complete bundle, quit Martyrdom, then extract it into a new folder. Do not mix workers from different versions."
            }
            Self::Managed => {
                "This installation is managed by Flatpak. Update it through your software manager; in-app replacement is disabled."
            }
        }
    }
}

fn native_package() -> Package {
    if cfg!(target_os = "windows") {
        Package::Windows
    } else if cfg!(target_os = "macos") {
        Package::Mac
    } else if std::env::var_os("FLATPAK_ID").is_some() {
        Package::Managed
    } else if std::env::var_os("APPIMAGE").is_some() {
        Package::AppImage
    } else if std::env::current_exe()
        .ok()
        .is_some_and(|p| p.starts_with("/opt/martyrdom"))
    {
        if Path::new("/etc/debian_version").exists() {
            Package::Deb
        } else if Path::new("/etc/redhat-release").exists() {
            Package::Rpm
        } else {
            Package::Portable
        }
    } else {
        Package::Portable
    }
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    size: u64,
    browser_download_url: String,
}
#[derive(Deserialize)]
struct Manifest {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}
#[derive(Clone, Debug)]
struct Release {
    version: Version,
    tag: String,
    name: String,
    url: String,
    size: u64,
    digest: [u8; 32],
}

fn agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(5)
        .timeout_global(Some(timeout))
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_per_read(Some(Duration::from_secs(30)))
        .build()
        .into()
}

fn read_bounded(reader: impl Read, limit: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("Release response exceeded its size limit".into());
    }
    Ok(bytes)
}

fn get_small(url: &str) -> Result<Vec<u8>, String> {
    let response = agent(Duration::from_secs(60))
        .get(url)
        .header("User-Agent", "Martyrdom-desktop-updater")
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| e.to_string())?;
    read_bounded(response.into_body().into_reader(), 2 * 1024 * 1024)
}

fn newer(manifest: &Manifest, current: &str) -> Result<Option<Version>, String> {
    let current =
        Version::parse(current).map_err(|_| "The running build has an invalid version")?;
    let candidate = Version::parse(
        manifest
            .tag_name
            .strip_prefix('v')
            .unwrap_or(&manifest.tag_name),
    )
    .map_err(|_| "Latest release has an invalid version")?;
    if manifest.draft || manifest.prerelease || !candidate.pre.is_empty() || candidate <= current {
        return Ok(None);
    }
    Ok(Some(candidate))
}

fn asset<'a>(manifest: &'a Manifest, name: &str) -> Result<&'a Asset, String> {
    let expected = format!("{RELEASES}/download/{}/{name}", manifest.tag_name);
    let matches: Vec<_> = manifest.assets.iter().filter(|a| a.name == name).collect();
    if matches.len() != 1 || matches[0].browser_download_url != expected {
        return Err(format!(
            "Release is missing a unique official asset: {name}"
        ));
    }
    Ok(matches[0])
}

fn checksum(bytes: &[u8], name: &str) -> Result<[u8; 32], String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "Invalid release checksums")?;
    let mut found = None;
    for line in text.lines() {
        let Some((hash, file)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        if file.trim_start().trim_start_matches('*') != name {
            continue;
        }
        if found.is_some() || hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Ambiguous or invalid release checksum".into());
        }
        let mut digest = [0; 32];
        for (index, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hash[index * 2..index * 2 + 2], 16)
                .map_err(|_| "Invalid release checksum")?;
        }
        found = Some(digest);
    }
    found.ok_or_else(|| "No checksum for the selected package; refusing download".into())
}

fn package_name(
    version: &Version,
    package: Package,
    os: &str,
    arch: &str,
) -> Result<String, String> {
    if !matches!(arch, "x86_64" | "aarch64") || !matches!(os, "windows" | "macos" | "linux") {
        return Err("Automatic updates are not available for this platform".into());
    }
    Ok(format!(
        "Martyrdom-{version}-{os}-{arch}{}",
        package.suffix()
    ))
}

fn check(current: &str, package: Package, os: &str, arch: &str) -> Result<Option<Release>, String> {
    let bytes = get_small(API)?;
    let manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|_| "Invalid release response")?;
    let Some(version) = newer(&manifest, current)? else {
        return Ok(None);
    };
    if !matches!(arch, "x86_64" | "aarch64") || !matches!(os, "windows" | "macos" | "linux") {
        return Err("Automatic updates are not available for this platform".into());
    }
    // SemVer parsing rejects paths; canonicalize the tag to disallow URL syntax/build metadata.
    if manifest.tag_name != version.to_string() && manifest.tag_name != format!("v{version}") {
        return Err("Unsupported release tag".into());
    }
    if !version.build.is_empty() {
        return Err("Unsupported release build metadata".into());
    }
    if package == Package::Managed {
        return Ok(Some(Release {
            version,
            tag: manifest.tag_name,
            name: String::new(),
            url: String::new(),
            size: 0,
            digest: [0; 32],
        }));
    }
    let name = package_name(&version, package, os, arch)?;
    let selected = asset(&manifest, &name)?;
    if selected.size == 0 || selected.size > MAX_PACKAGE {
        return Err("Unexpected update package size".into());
    }
    let sums = asset(&manifest, "SHA256SUMS")?;
    let digest = checksum(&get_small(&sums.browser_download_url)?, &name)?;
    Ok(Some(Release {
        version,
        tag: manifest.tag_name.clone(),
        name,
        url: selected.browser_download_url.clone(),
        size: selected.size,
        digest,
    }))
}

#[derive(Debug)]
struct Downloaded {
    directory: tempfile::TempDir,
    path: PathBuf,
}

fn copy_verified(
    mut reader: impl Read,
    mut output: impl Write,
    release: &Release,
    progress: &AtomicU64,
    cancelled: &AtomicBool,
) -> Result<(), String> {
    let mut hasher = Sha256::new();
    let mut total = 0;
    let mut buffer = vec![0_u8; 128 * 1024];
    loop {
        if cancelled.load(Ordering::Relaxed) {
            return Err("Download cancelled".into());
        }
        let count = reader.read(&mut buffer).map_err(|e| e.to_string())?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > release.size || total > MAX_PACKAGE {
            return Err("Update package exceeded its declared size".into());
        }
        output
            .write_all(&buffer[..count])
            .map_err(|e| e.to_string())?;
        hasher.update(&buffer[..count]);
        progress.store(total, Ordering::Relaxed);
    }
    if total != release.size || hasher.finalize().as_slice() != release.digest {
        return Err("Update package verification failed. Nothing was installed.".into());
    }
    Ok(())
}

fn download(
    release: &Release,
    progress: &AtomicU64,
    cancelled: &AtomicBool,
) -> Result<Downloaded, String> {
    let directory = tempfile::Builder::new()
        .prefix("martyrdom-update-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    let path = directory.path().join(&release.name);
    let response = agent(Duration::from_secs(30 * 60))
        .get(&release.url)
        .header("User-Agent", "Martyrdom-desktop-updater")
        .call()
        .map_err(|e| e.to_string())?;
    let mut file = File::options()
        .create_new(true)
        .write(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    copy_verified(
        response.into_body().into_reader(),
        &mut file,
        release,
        progress,
        cancelled,
    )?;
    file.sync_all().map_err(|e| e.to_string())?;
    drop(file);
    mark_internet_download(&path, &release.url)?;
    #[cfg(unix)]
    if release.name.ends_with(".AppImage") {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    Ok(Downloaded { directory, path })
}

fn mark_internet_download(path: &Path, url: &str) -> Result<(), String> {
    // Preserve normal OS downloaded-file checks instead of bypassing them.
    #[cfg(target_os = "windows")]
    {
        let mut zone = path.as_os_str().to_os_string();
        zone.push(":Zone.Identifier");
        std::fs::write(
            zone,
            format!("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl={url}\r\n"),
        )
        .map_err(|e| format!("Cannot mark the installer as an Internet download: {e}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("/usr/bin/xattr")
            .args(["-w", "com.apple.quarantine", "0083;00000000;Martyrdom;"])
            .arg(path)
            .status()
            .map_err(|e| e.to_string())?;
        if !status.success() {
            return Err("Cannot apply macOS download quarantine".into());
        }
    }
    let _ = (path, url);
    Ok(())
}

#[cfg(target_os = "windows")]
fn open_package(path: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    let file: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let verb = [b'o' as u16, b'p' as u16, b'e' as u16, b'n' as u16, 0];
    // Use the native shell association, not CreateProcess or a command shell,
    // so Internet-zone marking and normal SmartScreen/installer checks apply.
    // SAFETY: both strings are owned, NUL-terminated and live for the call.
    // No returned process handle is owned: ShellExecuteW returns a status value.
    let status = unsafe {
        windows_sys::Win32::UI::Shell::ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL,
        )
    } as usize;
    if status <= 32 {
        return Err(format!(
            "Windows declined the installer handoff (code {status}); the verified download is kept."
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn open_package(path: &Path) -> Result<(), String> {
    // No command shell, elevation, or silent installer switches.
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut c = std::process::Command::new("/usr/bin/open");
        c.arg(path);
        c
    };
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let mut command = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(path);
        c
    };
    let mut child = command
        .spawn()
        .map_err(|e| format!("Cannot open update package: {e}"))?;
    #[cfg(not(target_os = "windows"))]
    {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                if !status.success() {
                    return Err("The system could not open the package. The verified download is kept so you can retry or open it manually.".into());
                }
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(
                    "The system installer handoff timed out. The verified download is kept.".into(),
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    Ok(())
}

#[derive(Debug)]
enum Reply {
    Checked(Option<Release>),
    Downloaded(Downloaded),
    Installation(Downloaded, Result<(), String>),
    FolderOpened(PathBuf),
}

pub(crate) struct Updater {
    current: &'static str,
    #[cfg(debug_assertions)]
    preview: bool,
    package: Package,
    pub(crate) open: bool,
    available: Option<Release>,
    downloaded: Option<Downloaded>,
    receiver: Option<mpsc::Receiver<Result<Reply, String>>>,
    progress: Arc<AtomicU64>,
    cancelled: Arc<AtomicBool>,
    downloading: bool,
    message: String,
    last_check: Instant,
    automatic: bool,
    closing: bool,
    installing: bool,
    install_requested: bool,
}

impl Updater {
    pub(crate) fn new(ctx: egui::Context, current: &'static str) -> Self {
        let automatic = !cfg!(any(debug_assertions, test))
            && std::env::var_os("MARTYRDOM_DISABLE_UPDATE_CHECK").is_none();
        let mut this = Self {
            current,
            #[cfg(debug_assertions)]
            preview: std::env::args_os().any(|arg| arg == "--preview-update-window"),
            package: native_package(),
            open: false,
            available: None,
            downloaded: None,
            receiver: None,
            progress: Arc::new(AtomicU64::new(0)),
            cancelled: Arc::new(AtomicBool::new(false)),
            downloading: false,
            message: "Not checked yet".into(),
            last_check: Instant::now(),
            automatic,
            closing: false,
            installing: false,
            install_requested: false,
        };
        #[cfg(debug_assertions)]
        if this.preview {
            this.automatic = false;
            this.open = true;
            this.message = "UI preview only — downloads and installation are disabled.".into();
            this.available = Some(Release {
                version: Version::new(99, 0, 0),
                tag: "v99.0.0".into(),
                name: String::new(),
                url: String::new(),
                size: 0,
                digest: [0; 32],
            });
        }
        if automatic {
            this.start_check(ctx);
        }
        this
    }

    pub(crate) fn closing(&self) -> bool {
        self.closing
    }

    fn start_check(&mut self, ctx: egui::Context) {
        if self.receiver.is_some() {
            return;
        }
        self.last_check = Instant::now();
        self.message = "Checking GitHub for the latest stable release…".into();
        let (tx, rx) = mpsc::channel();
        let (current, package) = (self.current, self.package);
        match std::thread::Builder::new()
            .name("release-check".into())
            .spawn(move || {
                let reply = check(
                    current,
                    package,
                    std::env::consts::OS,
                    std::env::consts::ARCH,
                )
                .map(Reply::Checked);
                let _ = tx.send(reply);
                ctx.request_repaint();
            }) {
            Ok(_) => self.receiver = Some(rx),
            Err(e) => self.message = format!("Could not start update check: {e}"),
        }
    }

    fn start_download(&mut self, ctx: egui::Context) {
        let Some(release) = self.available.clone() else {
            return;
        };
        if self.receiver.is_some() {
            return;
        }
        self.progress.store(0, Ordering::Relaxed);
        self.cancelled.store(false, Ordering::Relaxed);
        let progress = Arc::clone(&self.progress);
        let cancelled = Arc::clone(&self.cancelled);
        let (tx, rx) = mpsc::channel();
        match std::thread::Builder::new()
            .name("release-download".into())
            .spawn(move || {
                let reply = download(&release, &progress, &cancelled).map(Reply::Downloaded);
                let _ = tx.send(reply);
                ctx.request_repaint();
            }) {
            Ok(_) => {
                self.receiver = Some(rx);
                self.downloading = true;
                self.message.clear();
            }
            Err(e) => self.message = format!("Could not start update download: {e}"),
        }
    }

    pub(crate) fn preparing(&self) -> bool {
        self.installing
    }
    pub(crate) fn install_worker_running(&self) -> bool {
        self.installing && self.receiver.is_some()
    }
    pub(crate) fn take_install_request(&mut self) -> bool {
        std::mem::take(&mut self.install_requested)
    }
    pub(crate) fn preparation_failed(&mut self, message: String) {
        self.installing = false;
        self.install_requested = false;
        self.message = message;
    }

    pub(crate) fn authorize_install(&mut self, ctx: egui::Context) {
        if !self.installing || self.receiver.is_some() {
            return;
        }
        let Some(package) = self.downloaded.take() else {
            return;
        };
        let Some(release) = self.available.clone() else {
            return;
        };
        let (tx, rx) = mpsc::channel();
        self.message = "Rechecking the complete package before opening the installer…".into();
        match std::thread::Builder::new()
            .name("release-install".into())
            .spawn(move || {
                let result = (|| {
                    let info =
                        std::fs::symlink_metadata(&package.path).map_err(|e| e.to_string())?;
                    if !info.is_file() {
                        return Err("Downloaded package is no longer a regular file".into());
                    }
                    let file = File::open(&package.path).map_err(|e| e.to_string())?;
                    copy_verified(
                        file,
                        std::io::sink(),
                        &release,
                        &AtomicU64::new(0),
                        &AtomicBool::new(false),
                    )?;
                    let result = open_package(&package.path);
                    Ok(Reply::Installation(package, result))
                })();
                let _ = tx.send(result);
                ctx.request_repaint();
            }) {
            Ok(_) => self.receiver = Some(rx),
            Err(e) => self.preparation_failed(format!("Could not start installation: {e}")),
        }
    }

    pub(crate) fn ui(&mut self, ctx: &egui::Context, safe_to_install: bool) {
        if let Some(rx) = &self.receiver {
            match rx.try_recv() {
                Ok(reply) => {
                    self.receiver = None;
                    self.downloading = false;
                    match reply {
                        Ok(Reply::Checked(release)) => {
                            self.message = if release.is_some() {
                                "A newer stable release is available."
                            } else {
                                "You are up to date."
                            }
                            .into();
                            self.downloaded = None;
                            self.available = release;
                            if self.available.is_some() {
                                self.open = true;
                            }
                        }
                        Ok(Reply::Downloaded(package)) => {
                            self.downloaded = Some(package);
                            self.message =
                                "Download verified against the release SHA256SUMS.".into();
                            self.open = true;
                        }
                        Ok(Reply::Installation(package, result)) => {
                            if let Err(error) = result {
                                self.preparation_failed(error);
                                self.downloaded = Some(package);
                            } else if !safe_to_install || !self.installing {
                                // Main holds the quiescence lock throughout this worker.
                                self.preparation_failed("Installer dispatched, but shutdown readiness changed. Quit manually when safe.".into());
                                let _ = package.directory.keep();
                            } else {
                                // The native installer retains its source after this process quits.
                                let _ = package.directory.keep();
                                self.message = "Installer opened. Closing Martyrdom…".into();
                                self.closing = true;
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        }
                        Ok(Reply::FolderOpened(directory)) => {
                            self.message = format!("Saved in {}", directory.display())
                        }
                        Err(error) => self.preparation_failed(format!("Update: {error}")),
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.receiver = None;
                    self.downloading = false;
                    self.preparation_failed("Update worker stopped. You can retry.".into());
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if self.automatic
            && self.receiver.is_none()
            && self.available.is_none()
            && self.last_check.elapsed() >= CHECK_INTERVAL
        {
            self.start_check(ctx.clone());
        }
        if self.receiver.is_some() {
            ctx.request_repaint_after(Duration::from_secs(1));
        } else if self.automatic && self.available.is_none() {
            ctx.request_repaint_after(CHECK_INTERVAL.saturating_sub(self.last_check.elapsed()));
        }
        if !self.open {
            return;
        }
        let mut open = self.open;
        egui::Window::new("Software updates").open(&mut open).default_width(460.).resizable(false).show(ctx, |ui| {
            #[cfg(debug_assertions)]
            if self.preview { ui.disable(); }
            ui.label(format!("Installed version: {}", self.current));
            ui.label(&self.message);
            if let Some(release) = self.available.clone() {
                ui.heading(format!("Martyrdom {} is available", release.version));
                ui.hyperlink_to("Release notes", format!("{RELEASES}/tag/{}", release.tag));
                ui.label(self.package.instruction());
                if self.installing {
                    ui.spinner();
                    ui.label(if self.receiver.is_some() { "Verifying and opening the installer…" } else { "Waiting for saved preferences and the core worker readiness check…" });
                    if self.receiver.is_none() && ui.button("Cancel installation preparation").clicked() {
                        self.preparation_failed("Installation preparation cancelled. Nothing was installed.".into());
                    }
                } else if self.downloading {
                    let bytes = self.progress.load(Ordering::Relaxed);
                    ui.add(egui::ProgressBar::new(bytes as f32 / release.size.max(1) as f32)
                        .text(format!("{:.1} / {:.1} MiB", bytes as f64 / 1048576., release.size as f64 / 1048576.)));
                    if ui.button("Cancel download").clicked() { self.cancelled.store(true, Ordering::Relaxed); }
                } else if let Some(package) = &self.downloaded {
                    // Installation stays separate from download and never runs with an open case.
                    ui.label(format!("Verified package: {}", package.path.display()));
                    if matches!(self.package, Package::Portable | Package::AppImage) {
                        if ui.button("Keep download and open folder").clicked() {
                            let package = self.downloaded.take().unwrap();
                            let directory = package.directory.keep();
                            let (tx, rx) = mpsc::channel();
                            self.receiver = Some(rx);
                            let ctx = ctx.clone();
                            self.message = format!("Saved in {}", directory.display());
                            let _ = std::thread::Builder::new().name("update-folder".into()).spawn(move || {
                                let result = open_package(&directory).map(|()| Reply::FolderOpened(directory));
                                let _ = tx.send(result);
                                ctx.request_repaint();
                            });
                        }
                    } else {
                        ui.label("The native installer may ask you to confirm installation. Martyrdom will quit after the installer opens.");
                        if ui.add_enabled(self.receiver.is_none(), egui::Button::new("Quit and open installer")).clicked() {
                            self.installing = true;
                            self.install_requested = true;
                            self.message = "Preparing a safe installation handoff…".into();
                        }
                        ui.label("Your case preferences are saved first. Installation waits for pending work and checks analysis jobs in every case.");
                    }
                } else if self.package != Package::Managed && ui.add_enabled(self.receiver.is_none(), egui::Button::new("Download update")).clicked() {
                    self.start_download(ctx.clone());
                }
            }
            ui.separator();
            if ui.add_enabled(self.receiver.is_none() && self.downloaded.is_none(), egui::Button::new("Check for updates")).clicked() {
                self.start_check(ctx.clone());
            }
            ui.checkbox(&mut self.automatic, "Check automatically this session (once every 24 hours)");
            ui.small("Checks contact GitHub anonymously. Downloads require confirmation. No case or evidence data is sent. Set MARTYRDOM_DISABLE_UPDATE_CHECK=1 to disable startup checks.");
            ui.hyperlink_to("All releases", RELEASES);
        });
        if !open && self.installing {
            if self.receiver.is_none() {
                self.preparation_failed(
                    "Installation preparation cancelled. Nothing was installed.".into(),
                );
            } else {
                open = true;
            }
        }
        self.open = open;
    }
}

impl Drop for Updater {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn manifest(tag: &str) -> Manifest {
        Manifest {
            tag_name: tag.into(),
            draft: false,
            prerelease: false,
            assets: vec![],
        }
    }
    #[test]
    fn versions_never_downgrade_or_offer_prereleases() {
        for tag in ["v1.0.0", "v0.9.9", "v1.1.0-rc.1"] {
            assert!(newer(&manifest(tag), "1.0.0").unwrap().is_none());
        }
        assert_eq!(
            newer(&manifest("v1.10.0"), "1.9.0").unwrap(),
            Some(Version::new(1, 10, 0))
        );
        let mut m = manifest("v2.0.0");
        m.draft = true;
        assert!(newer(&m, "1.0.0").unwrap().is_none());
        m.draft = false;
        m.prerelease = true;
        assert!(newer(&m, "1.0.0").unwrap().is_none());
        assert!(newer(&manifest("../../payload"), "1.0.0").is_err());
        assert!(newer(&manifest("v2.0.0"), "garbage").is_err());
    }
    #[test]
    fn checksums_require_one_exact_filename_and_valid_digest() {
        let hash = "ab".repeat(32);
        assert_eq!(
            checksum(format!("{hash}  file.exe\n").as_bytes(), "file.exe").unwrap(),
            [0xab; 32]
        );
        assert!(checksum(format!("{hash}  other.exe\n").as_bytes(), "file.exe").is_err());
        assert!(
            checksum(
                format!("{hash}  file.exe\n{hash}  file.exe").as_bytes(),
                "file.exe"
            )
            .is_err()
        );
        assert!(checksum(b"xyz file.exe", "file.exe").is_err());
        assert!(
            checksum(
                format!("{} file.exe", "é".repeat(32)).as_bytes(),
                "file.exe"
            )
            .is_err()
        );
    }
    #[test]
    fn asset_origin_name_and_uniqueness_are_enforced() {
        let mut m = manifest("v1.1.0");
        m.assets.push(Asset {
            name: "file.exe".into(),
            size: 10,
            browser_download_url: format!("{RELEASES}/download/v1.1.0/file.exe"),
        });
        assert!(asset(&m, "file.exe").is_ok());
        m.assets[0].browser_download_url = "https://attacker.invalid/file.exe".into();
        assert!(asset(&m, "file.exe").is_err());
        assert!(asset(&m, "missing.exe").is_err());
    }
    #[test]
    fn bounded_responses_reject_oversize() {
        assert_eq!(read_bounded(&b"abc"[..], 3).unwrap(), b"abc");
        assert!(read_bounded(&b"abcd"[..], 3).is_err());
    }
    #[test]
    fn downloads_fail_closed_on_corruption_truncation_oversize_and_cancel() {
        let data = b"complete package including workers";
        let mut release = Release {
            version: Version::new(1, 1, 0),
            tag: "v1.1.0".into(),
            name: "fixture".into(),
            url: String::new(),
            size: data.len() as u64,
            digest: Sha256::digest(data).into(),
        };
        let progress = AtomicU64::new(0);
        let cancel = AtomicBool::new(false);
        let mut output = Vec::new();
        copy_verified(&data[..], &mut output, &release, &progress, &cancel).unwrap();
        assert_eq!(output, data);
        assert_eq!(progress.load(Ordering::Relaxed), release.size);
        for input in [&b"corrupted"[..], &data[..data.len() - 1]] {
            assert!(copy_verified(input, Vec::new(), &release, &progress, &cancel).is_err());
        }
        release.size -= 1;
        assert!(copy_verified(&data[..], Vec::new(), &release, &progress, &cancel).is_err());
        release.size += 1;
        release.digest[0] ^= 1;
        assert!(copy_verified(&data[..], Vec::new(), &release, &progress, &cancel).is_err());
        cancel.store(true, Ordering::Relaxed);
        assert!(copy_verified(&data[..], Vec::new(), &release, &progress, &cancel).is_err());
    }
    fn fixture_release() -> Release {
        Release {
            version: Version::new(2, 0, 0),
            tag: "v2.0.0".into(),
            name: "fixture.tar.gz".into(),
            url: String::new(),
            size: 7,
            digest: Sha256::digest(b"fixture").into(),
        }
    }

    fn render(updater: &mut Updater, ctx: &egui::Context, safe: bool) -> Vec<String> {
        let mut labels = Vec::new();
        for _ in 0..3 {
            let mut output = ctx.run_ui(Default::default(), |ui| updater.ui(ui.ctx(), safe));
            output.textures_delta.clear();
            labels = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                    _ => None,
                })
                .collect();
        }
        labels
    }

    #[test]
    fn update_reply_opens_prompt_without_downloading_or_installing() {
        let ctx = egui::Context::default();
        let mut updater = Updater::new(ctx.clone(), "1.0.0");
        let (tx, rx) = mpsc::channel();
        updater.receiver = Some(rx);
        tx.send(Ok(Reply::Checked(Some(fixture_release()))))
            .unwrap();
        let labels = render(&mut updater, &ctx, false);
        assert!(updater.open);
        assert!(
            labels
                .iter()
                .any(|text| text.contains("2.0.0 is available")),
            "{labels:?}"
        );
        assert!(updater.receiver.is_none());
        assert!(updater.downloaded.is_none());
        assert!(!updater.closing());
    }

    #[test]
    fn failed_installer_dispatch_retains_download_and_keeps_app_open() {
        let ctx = egui::Context::default();
        let mut updater = Updater::new(ctx.clone(), "1.0.0");
        updater.available = Some(fixture_release());
        updater.package = Package::Windows;
        updater.open = true;
        updater.installing = true;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("fixture");
        std::fs::write(&path, b"fixture").unwrap();
        let (tx, rx) = mpsc::channel();
        updater.receiver = Some(rx);
        tx.send(Ok(Reply::Installation(
            Downloaded {
                directory,
                path: path.clone(),
            },
            Err("installer failure".into()),
        )))
        .unwrap();
        let labels = render(&mut updater, &ctx, false);
        assert!(!updater.closing());
        assert!(updater.downloaded.is_some());
        assert!(path.exists());
        assert!(
            labels.iter().any(|text| text.contains("installer failure")),
            "{labels:?}"
        );
    }

    #[test]
    fn disconnected_worker_is_recoverable_and_offline_error_does_not_force_prompt() {
        let ctx = egui::Context::default();
        let mut updater = Updater::new(ctx.clone(), "1.0.0");
        let (tx, rx) = mpsc::channel();
        updater.receiver = Some(rx);
        drop(tx);
        render(&mut updater, &ctx, false);
        assert!(updater.receiver.is_none());
        assert!(updater.message.contains("retry"));
        assert!(!updater.open);
    }

    #[test]
    #[ignore = "explicit live GitHub check; downloads only small release metadata, never installs"]
    fn live_latest_release_has_verified_native_package() {
        let release = check("0.0.0", Package::Windows, "windows", "x86_64")
            .unwrap()
            .unwrap();
        assert!(release.size > 0);
        assert!(release.url.starts_with(RELEASES));
    }

    #[test]
    fn native_packages_include_platform_installers() {
        for arch in ["x86_64", "aarch64"] {
            for (os, package, suffix) in [
                ("windows", Package::Windows, "-setup.exe"),
                ("macos", Package::Mac, ".dmg"),
                ("linux", Package::Portable, ".tar.gz"),
                ("linux", Package::AppImage, ".AppImage"),
                ("linux", Package::Deb, ".deb"),
                ("linux", Package::Rpm, ".rpm"),
            ] {
                assert_eq!(
                    package_name(&Version::new(1, 2, 3), package, os, arch).unwrap(),
                    format!("Martyrdom-1.2.3-{os}-{arch}{suffix}")
                );
            }
        }
        assert!(
            package_name(
                &Version::new(1, 0, 0),
                Package::Portable,
                "linux",
                "riscv64"
            )
            .is_err()
        );
        assert_eq!(Package::Windows.suffix(), "-setup.exe");
        assert_eq!(Package::Mac.suffix(), ".dmg");
        assert_eq!(Package::Deb.suffix(), ".deb");
        assert_eq!(Package::Rpm.suffix(), ".rpm");
    }
}
