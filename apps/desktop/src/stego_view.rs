//! Bounded, on-demand steganography toolkit runner for single or multi-selected
//! image and audio evidence files (built-in pure-Rust analysis + optional host
//! toolkits such as `zsteg`, `steghide`, `stegoveritas`, `binwalk`, `exiftool`,
//! `pngcheck`, `strings`, `outguess`, and `stegseek`, with an optional
//! ephemeral password that is never saved to disk or the case database).

use std::{
    ffi::OsString,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Stdio},
    time::{Duration, Instant},
};

use martyrdom_api::NativeCore;

use super::{Command, Desktop, FileRecord, Result, egui};

const MAX_STEGO_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TOOL_OUTPUT_CHARS: usize = 32_000;

#[derive(Clone, Debug)]
pub(super) struct StegoTarget {
    pub case_id: String,
    pub file_id: String,
    pub name: String,
    pub path: String,
    pub mime_type: String,
    pub size: Option<u64>,
}

impl StegoTarget {
    pub(super) fn from_file(file: &FileRecord) -> Self {
        Self {
            case_id: file.case_id.clone(),
            file_id: file.id.clone(),
            name: file.name.clone(),
            path: file.path.clone(),
            mime_type: file.mime_type.clone(),
            size: file.size,
        }
    }
}

pub(super) fn is_stego_candidate(name: &str, mime: &str) -> bool {
    let m = mime.to_ascii_lowercase();
    if m.starts_with("image/") || m.starts_with("audio/") {
        return true;
    }
    let ext = Path::new(name)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "bmp"
            | "gif"
            | "webp"
            | "tif"
            | "tiff"
            | "ico"
            | "wav"
            | "flac"
            | "mp3"
            | "au"
            | "aif"
            | "aiff"
            | "ogg"
            | "m4a"
            | "ape"
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ToolSelection {
    pub builtin: bool,
    pub zsteg: bool,
    pub steghide: bool,
    pub stegoveritas: bool,
    pub binwalk: bool,
    pub exiftool: bool,
    pub pngcheck: bool,
    pub strings: bool,
    pub outguess: bool,
    pub stegseek: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) struct ToolAvailability {
    pub zsteg: Option<OsString>,
    pub steghide: Option<OsString>,
    pub stegoveritas: Option<OsString>,
    pub binwalk: Option<OsString>,
    pub exiftool: Option<OsString>,
    pub pngcheck: Option<OsString>,
    pub strings: Option<OsString>,
    pub outguess: Option<OsString>,
    pub stegseek: Option<OsString>,
}

impl ToolAvailability {
    fn probe() -> Self {
        Self {
            zsteg: find_tool(&["zsteg"]),
            steghide: find_tool(&["steghide"]),
            stegoveritas: find_tool(&["stegoveritas"]),
            binwalk: find_tool(&["binwalk"]),
            exiftool: find_tool(&["exiftool"]),
            pngcheck: find_tool(&["pngcheck"]),
            strings: find_tool(&["strings"]),
            outguess: find_tool(&["outguess"]),
            stegseek: find_tool(&["stegseek"]),
        }
    }

    fn default_selection(&self) -> ToolSelection {
        ToolSelection {
            builtin: true,
            zsteg: self.zsteg.is_some(),
            steghide: self.steghide.is_some(),
            stegoveritas: false, // slower suite; user opts in with one click
            binwalk: self.binwalk.is_some(),
            exiftool: self.exiftool.is_some(),
            pngcheck: self.pngcheck.is_some(),
            strings: self.strings.is_some(),
            outguess: self.outguess.is_some(),
            stegseek: false,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct RunRequest {
    pub generation: u64,
    pub targets: Vec<StegoTarget>,
    pub password: String,
    pub tools: ToolSelection,
    pub availability: ToolAvailability,
}

#[derive(Clone, Debug)]
pub(super) struct ToolOutput {
    pub tool: String,
    pub ok: bool,
    pub summary: String,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub(super) struct ExtractedOutput {
    pub source_name: String,
    pub tool: String,
    pub filename: String,
    pub size: u64,
    pub temp_path: PathBuf,
}

#[derive(Clone, Debug)]
pub(super) struct FileReport {
    pub name: String,
    pub path: String,
    pub outputs: Vec<ToolOutput>,
    pub extracted: Vec<ExtractedOutput>,
}

#[derive(Clone, Debug)]
pub(super) struct RunReport {
    pub workspace_dir: PathBuf,
    pub files: Vec<FileReport>,
}

pub(super) struct StegoToolkit {
    pub open: bool,
    generation: u64,
    targets: Vec<StegoTarget>,
    password: String,
    show_password: bool,
    availability: Option<ToolAvailability>,
    selection: ToolSelection,
    running: bool,
    report: Option<Result<RunReport>>,
    save_notice: Option<String>,
}

impl Default for StegoToolkit {
    fn default() -> Self {
        Self {
            open: false,
            generation: 0,
            targets: Vec::new(),
            password: String::new(),
            show_password: false,
            availability: None,
            selection: ToolSelection {
                builtin: true,
                zsteg: false,
                steghide: false,
                stegoveritas: false,
                binwalk: false,
                exiftool: false,
                pngcheck: false,
                strings: false,
                outguess: false,
                stegseek: false,
            },
            running: false,
            report: None,
            save_notice: None,
        }
    }
}

impl StegoToolkit {
    fn cleanup_report(&mut self) {
        if let Some(Ok(report)) = self.report.take() {
            let _ = fs::remove_dir_all(&report.workspace_dir);
        }
        self.save_notice = None;
    }

    pub(super) fn open_for(&mut self, targets: Vec<StegoTarget>) {
        if targets.is_empty() {
            return;
        }
        self.cleanup_report();
        if self.availability.is_none() {
            let avail = ToolAvailability::probe();
            self.selection = avail.default_selection();
            self.availability = Some(avail);
        }
        self.targets = targets;
        self.running = false;
        self.open = true;
    }

    pub(super) fn receive(&mut self, generation: u64, result: Result<RunReport>) {
        if generation != self.generation {
            if let Ok(report) = result {
                let _ = fs::remove_dir_all(&report.workspace_dir);
            }
            return;
        }
        self.cleanup_report();
        self.running = false;
        self.report = Some(result);
    }

    pub(super) fn close(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.running = false;
        self.password.clear();
        self.show_password = false;
        self.cleanup_report();
        self.open = false;
    }
}

impl Drop for StegoToolkit {
    fn drop(&mut self) {
        self.cleanup_report();
    }
}

impl Desktop {
    pub(super) fn stego_dialog(&mut self, ctx: &egui::Context) {
        if !self.stego.open {
            return;
        }
        let mut start_request: Option<RunRequest> = None;
        let mut close_now = false;
        let modal = egui::Modal::new(egui::Id::unique("stego-toolkit-modal")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 60.).clamp(380., 860.));
            let count = self.stego.targets.len();
            ui.horizontal(|ui| {
                ui.heading("Steganography toolkit");
                ui.weak(format!(
                    "· {count} file{}",
                    if count == 1 { "" } else { "s" }
                ));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close").clicked() {
                        close_now = true;
                    }
                });
            });
            if count == 1 {
                ui.small(&self.stego.targets[0].path);
            } else {
                let preview_names: Vec<&str> = self
                    .stego
                    .targets
                    .iter()
                    .take(5)
                    .map(|t| t.name.as_str())
                    .collect();
                let suffix = if count > 5 {
                    format!(" (+{} more)", count - 5)
                } else {
                    String::new()
                };
                ui.small(format!("{}{}", preview_names.join(", "), suffix));
            }
            ui.separator();

            // Optional ephemeral password
            ui.horizontal(|ui| {
                ui.label("Optional password:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.stego.password)
                        .password(!self.stego.show_password)
                        .hint_text("Leave blank to try empty/no password")
                        .desired_width((ui.available_width() - 90.).clamp(120., 360.)),
                );
                ui.checkbox(&mut self.stego.show_password, "Show");
            });
            ui.weak("Runs on read-only staged copies. Passwords stay in memory and are never saved.");
            ui.add_space(6.);

            // Toolkit checkboxes
            let avail = self
                .stego
                .availability
                .clone()
                .unwrap_or_default();
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(
                    &mut self.stego.selection.builtin,
                    "Built-in (LSB, chunks, DeepSound/audio, trailing data)",
                );
                tool_checkbox(ui, &mut self.stego.selection.zsteg, "zsteg (PNG/BMP)", avail.zsteg.is_some());
                tool_checkbox(ui, &mut self.stego.selection.steghide, "steghide", avail.steghide.is_some());
                tool_checkbox(ui, &mut self.stego.selection.stegoveritas, "stegoveritas", avail.stegoveritas.is_some());
                tool_checkbox(ui, &mut self.stego.selection.binwalk, "binwalk", avail.binwalk.is_some());
                tool_checkbox(ui, &mut self.stego.selection.exiftool, "exiftool", avail.exiftool.is_some());
                tool_checkbox(ui, &mut self.stego.selection.pngcheck, "pngcheck", avail.pngcheck.is_some());
                tool_checkbox(ui, &mut self.stego.selection.strings, "strings", avail.strings.is_some());
                tool_checkbox(ui, &mut self.stego.selection.outguess, "outguess", avail.outguess.is_some());
                tool_checkbox(ui, &mut self.stego.selection.stegseek, "stegseek", avail.stegseek.is_some());
            });
            ui.add_space(6.);

            let any_selected = self.stego.selection.builtin
                || self.stego.selection.zsteg
                || self.stego.selection.steghide
                || self.stego.selection.stegoveritas
                || self.stego.selection.binwalk
                || self.stego.selection.exiftool
                || self.stego.selection.pngcheck
                || self.stego.selection.strings
                || self.stego.selection.outguess
                || self.stego.selection.stegseek;
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !self.stego.running && any_selected,
                        egui::Button::new("Run selected toolkits"),
                    )
                    .clicked()
                {
                    self.stego.generation = self.stego.generation.wrapping_add(1);
                    start_request = Some(RunRequest {
                        generation: self.stego.generation,
                        targets: self.stego.targets.clone(),
                        password: self.stego.password.clone(),
                        tools: self.stego.selection,
                        availability: avail.clone(),
                    });
                }
                if self.stego.running {
                    ui.spinner();
                    ui.label("Running steganography toolkits...");
                }
                if let Some(Ok(report)) = &self.stego.report {
                    let extracted_count: usize =
                        report.files.iter().map(|f| f.extracted.len()).sum();
                    if extracted_count > 0
                        && ui
                            .button(format!(
                                "Save {extracted_count} extracted output{}…",
                                if extracted_count == 1 { "" } else { "s" }
                            ))
                            .clicked()
                        && let Some(dest) = rfd::FileDialog::new().pick_folder()
                    {
                        self.stego.save_notice = Some(save_extracted_outputs(report, &dest));
                    }
                }
            });
            if let Some(notice) = &self.stego.save_notice {
                ui.colored_label(super::theme::ACCENT, notice);
            }

            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("stego-results-scroll")
                .max_height((ctx.content_rect().height() - 320.).clamp(160., 500.))
                .auto_shrink([false, false])
                .show(ui, |ui| match &self.stego.report {
                    None if !self.stego.running => {
                        ui.weak("Select toolkits above and click Run selected toolkits.");
                    }
                    None => {}
                    Some(Err(err)) => {
                        ui.colored_label(ui.visuals().error_fg_color, err);
                    }
                    Some(Ok(report)) => {
                        for (idx, file) in report.files.iter().enumerate() {
                            egui::CollapsingHeader::new(format!(
                                "{} ({} tool{}, {} extracted)",
                                file.name,
                                file.outputs.len(),
                                if file.outputs.len() == 1 { "" } else { "s" },
                                file.extracted.len()
                            ))
                            .id_salt(("stego-file", idx, &file.name))
                            .default_open(report.files.len() <= 3)
                            .show(ui, |ui| {
                                ui.small(&file.path);
                                if !file.extracted.is_empty() {
                                    ui.strong("Extracted outputs:");
                                    for item in &file.extracted {
                                        ui.small(format!(
                                            "  [{}] {} ({} B)",
                                            item.tool, item.filename, item.size
                                        ));
                                    }
                                    ui.add_space(4.);
                                }
                                for out in &file.outputs {
                                    egui::CollapsingHeader::new(format!(
                                        "{}: {}",
                                        out.tool, out.summary
                                    ))
                                    .id_salt(("stego-tool", idx, &out.tool))
                                    .default_open(!out.detail.is_empty() && out.ok)
                                    .show(ui, |ui| {
                                        if out.detail.is_empty() {
                                            ui.weak("No output.");
                                        } else {
                                            ui.add(
                                                egui::Label::new(
                                                    egui::RichText::new(&out.detail).monospace(),
                                                )
                                                .selectable(true)
                                                .wrap(),
                                            );
                                        }
                                    });
                                }
                            });
                        }
                    }
                });
        });

        if let Some(req) = start_request {
            if self.dispatch(Command::RunStego(req)) {
                self.stego.running = true;
                self.stego.save_notice = None;
                ctx.request_repaint();
            } else {
                self.error = Some("Steganography worker unavailable".into());
            }
        }
        if close_now || modal.should_close() {
            self.stego.close();
        }
    }
}

fn tool_checkbox(ui: &mut egui::Ui, value: &mut bool, label: &str, available: bool) {
    if !available {
        *value = false;
    }
    ui.add_enabled(available, egui::Checkbox::new(value, label))
        .on_disabled_hover_text(format!("{label} is not installed on PATH"));
}

fn save_extracted_outputs(report: &RunReport, dest: &Path) -> String {
    let mut saved = 0usize;
    let mut errors = 0usize;
    for file in &report.files {
        for item in &file.extracted {
            let safe_src: String = item
                .source_name
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
                .collect();
            let safe_name: String = item
                .filename
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
                .collect();
            let mut candidate = dest.join(format!("{safe_src}_{}_{safe_name}", item.tool));
            let mut suffix = 2u32;
            while candidate.exists() {
                candidate = dest.join(format!("{safe_src}_{}_{suffix}_{safe_name}", item.tool));
                suffix += 1;
            }
            if fs::copy(&item.temp_path, &candidate).is_ok() {
                saved += 1;
            } else {
                errors += 1;
            }
        }
    }
    if errors == 0 {
        format!("Saved {saved} extracted file(s) to {}", dest.display())
    } else {
        format!("Saved {saved} file(s), {errors} failed")
    }
}

#[allow(unused_mut)]
fn bg_cmd(program: impl AsRef<std::ffi::OsStr>) -> ProcessCommand {
    let mut cmd = ProcessCommand::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

fn find_tool(candidates: &[&str]) -> Option<OsString> {
    for name in candidates {
        let ok = bg_cmd(name)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
            || bg_cmd(name)
                .arg("--help")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok();
        if ok {
            return Some(OsString::from(name));
        }
    }
    None
}

fn run_command_bounded(mut cmd: ProcessCommand, timeout: Duration) -> (bool, String) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let Ok(mut child) = cmd.spawn() else {
        return (false, "Failed to launch tool".into());
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return (false, format!("Timed out after {}s", timeout.as_secs()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return (false, format!("Monitor error: {e}"));
            }
        }
    }
    let Ok(output) = child.wait_with_output() else {
        return (false, "Failed to collect output".into());
    };
    let mut combined = String::new();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stdout.trim().is_empty() {
        combined.push_str(stdout.trim());
    }
    if !stderr.trim().is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(stderr.trim());
    }
    if combined.len() > MAX_TOOL_OUTPUT_CHARS {
        combined.truncate(MAX_TOOL_OUTPUT_CHARS);
        combined.push_str("\n...[output truncated]");
    }
    (output.status.success(), combined)
}

fn stage_file(core: &NativeCore, target: &StegoTarget, max_content_bytes: u64, dest: &Path) -> Result<Vec<u8>> {
    let record = core
        .get_file(&target.case_id, &target.file_id)
        .map_err(|e| e.to_string())?;
    let size = record.size.unwrap_or(0);
    if size == 0 {
        return Err("File is empty".into());
    }
    if size > MAX_STEGO_FILE_BYTES {
        return Err("File exceeds 64 MiB steganography toolkit limit".into());
    }
    let mut bytes = Vec::with_capacity(size as usize);
    let mut offset = 0u64;
    let chunk = max_content_bytes.clamp(65536, 4 * 1024 * 1024);
    while offset < size {
        let len = (size - offset).min(chunk);
        let slice = core
            .read_file_range(&target.case_id, &target.file_id, offset, len)
            .map_err(|e| e.to_string())?;
        if slice.bytes.is_empty() {
            break;
        }
        bytes.extend_from_slice(&slice.bytes);
        offset += slice.bytes.len() as u64;
    }
    let mut file = File::create(dest).map_err(|e| e.to_string())?;
    file.write_all(&bytes).map_err(|e| e.to_string())?;
    Ok(bytes)
}

fn run_builtin_analysis(name: &str, bytes: &[u8]) -> ToolOutput {
    let mut findings: Vec<String> = Vec::new();
    // 1. PNG chunks + trailing data after IEND
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        let mut pos = 8usize;
        while pos + 12 <= bytes.len() {
            let len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            let ctype = &bytes[pos + 4..pos + 8];
            let data_start = pos + 8;
            let data_end = data_start.saturating_add(len);
            if data_end + 4 > bytes.len() {
                findings.push(format!("Truncated PNG chunk {:?} at offset {pos}", String::from_utf8_lossy(ctype)));
                break;
            }
            if matches!(ctype, b"tEXt" | b"iTXt" | b"zTXt") {
                let snippet = String::from_utf8_lossy(&bytes[data_start..data_end.min(data_start + 512)]);
                findings.push(format!(
                    "PNG {} chunk ({len} B @ {pos}): {}",
                    String::from_utf8_lossy(ctype),
                    snippet.replace('\0', " = ")
                ));
            }
            pos = data_end + 4;
            if ctype == b"IEND" {
                if pos < bytes.len() {
                    findings.push(format!(
                        "Trailing data after PNG IEND: {} bytes at offset {pos}",
                        bytes.len() - pos
                    ));
                }
                break;
            }
        }
    }
    // 2. JPEG comments + trailing data after EOI (FF D9)
    if bytes.starts_with(&[0xFF, 0xD8]) {
        if let Some(eoi) = bytes.windows(2).rposition(|w| w == [0xFF, 0xD9]) {
            let after = eoi + 2;
            if after < bytes.len() {
                findings.push(format!(
                    "Trailing data after JPEG EOI: {} bytes at offset {after}",
                    bytes.len() - after
                ));
            }
        }
    }
    // 3. BMP trailing data beyond bfSize / pixel array
    if bytes.starts_with(b"BM") && bytes.len() >= 14 {
        let bf_size = u32::from_le_bytes(bytes[2..6].try_into().unwrap()) as usize;
        if bf_size > 0 && bf_size < bytes.len() {
            findings.push(format!(
                "Trailing data after BMP header bfSize: {} bytes at offset {bf_size}",
                bytes.len() - bf_size
            ));
        }
    }
    // 4. WAV / Audio DeepSound & trailing RIFF check
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        let riff_size = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize + 8;
        if riff_size < bytes.len() {
            findings.push(format!(
                "Trailing data after WAV RIFF container: {} bytes at offset {riff_size}",
                bytes.len() - riff_size
            ));
        }
        if bytes.windows(4).any(|w| w == b"DSCF") {
            findings.push("DeepSound container marker (DSCF) detected in WAV audio!".into());
        }
        // Check WAV LSB distribution in data chunk
        if let Some(pos) = bytes.windows(4).position(|w| w == b"data")
            && pos + 8 <= bytes.len()
        {
            let data = &bytes[pos + 8..];
            let sample_len = data.len().min(4096);
            let mut lsb_bytes = Vec::with_capacity(sample_len / 16);
            let mut acc = 0u8;
            let mut bits = 0u8;
            for ch in data[..sample_len].chunks_exact(2) {
                acc = (acc << 1) | (ch[0] & 1);
                bits += 1;
                if bits == 8 {
                    lsb_bytes.push(acc);
                    acc = 0;
                    bits = 0;
                }
            }
            let printable = lsb_bytes.iter().filter(|b| b.is_ascii_graphic() || **b == b' ').count();
            if lsb_bytes.len() >= 16 && printable * 100 / lsb_bytes.len() >= 80 {
                findings.push(format!(
                    "High printable ASCII ratio in WAV LSB stream: {:?}",
                    String::from_utf8_lossy(&lsb_bytes[..lsb_bytes.len().min(96)])
                ));
            }
        }
    }
    // 5. Embedded file signatures (after offset 16)
    for (sig, label) in [
        (b"PK\x03\x04".as_slice(), "Embedded ZIP archive"),
        (b"7z\xBC\xAF\x27\x1C".as_slice(), "Embedded 7-Zip archive"),
        (b"Rar!\x1A\x07".as_slice(), "Embedded RAR archive"),
        (b"\x89PNG\r\n\x1a\n".as_slice(), "Embedded PNG image"),
        (b"%PDF-".as_slice(), "Embedded PDF document"),
    ] {
        if bytes.len() > 16
            && let Some(pos) = bytes[16..].windows(sig.len()).position(|w| w == sig)
        {
            findings.push(format!("{label} signature at offset {}", pos + 16));
        }
    }

    let summary = if findings.is_empty() {
        format!("No anomalies detected in {name} ({} B)", bytes.len())
    } else {
        format!("{} finding(s)", findings.len())
    };
    ToolOutput {
        tool: "built-in".into(),
        ok: true,
        summary,
        detail: findings.join("\n"),
    }
}

pub(super) fn execute(core: &NativeCore, req: RunRequest, max_content_bytes: u64) -> Result<RunReport> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let workspace_dir = std::env::temp_dir().join(format!(
        "martyrdom-stego-{}-{stamp}",
        std::process::id()
    ));
    fs::create_dir_all(&workspace_dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&workspace_dir, fs::Permissions::from_mode(0o700));
    }

    let mut file_reports = Vec::with_capacity(req.targets.len());
    for (idx, target) in req.targets.iter().enumerate() {
        let item_dir = workspace_dir.join(format!("item_{idx}"));
        fs::create_dir_all(&item_dir).map_err(|e| e.to_string())?;
        let safe_name: String = target
            .name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
            .collect();
        let safe_name = if safe_name.is_empty() {
            format!("file_{idx}.bin")
        } else {
            safe_name
        };
        let staged_path = item_dir.join(&safe_name);
        let mut outputs = Vec::new();
        let mut extracted = Vec::new();

        let bytes = match stage_file(core, target, max_content_bytes, &staged_path) {
            Ok(b) => b,
            Err(e) => {
                outputs.push(ToolOutput {
                    tool: "staging".into(),
                    ok: false,
                    summary: "Failed to read file".into(),
                    detail: e,
                });
                file_reports.push(FileReport {
                    name: target.name.clone(),
                    path: target.path.clone(),
                    outputs,
                    extracted,
                });
                continue;
            }
        };

        if req.tools.builtin {
            outputs.push(run_builtin_analysis(&target.name, &bytes));
        }

        if req.tools.exiftool
            && let Some(prog) = &req.availability.exiftool
        {
            let mut cmd = ProcessCommand::new(prog);
            cmd.arg(&staged_path);
            let (ok, detail) = run_command_bounded(cmd, Duration::from_secs(20));
            outputs.push(ToolOutput {
                tool: "exiftool".into(),
                ok,
                summary: if ok { "Metadata extracted".into() } else { "Failed".into() },
                detail,
            });
        }

        if req.tools.zsteg
            && let Some(prog) = &req.availability.zsteg
            && (safe_name.to_ascii_lowercase().ends_with(".png")
                || safe_name.to_ascii_lowercase().ends_with(".bmp")
                || target.mime_type.contains("png")
                || target.mime_type.contains("bmp"))
        {
            let mut cmd = ProcessCommand::new(prog);
            cmd.args(["-a", "--no-color"]).arg(&staged_path);
            let (ok, detail) = run_command_bounded(cmd, Duration::from_secs(30));
            let lines = detail.lines().count();
            outputs.push(ToolOutput {
                tool: "zsteg".into(),
                ok,
                summary: if ok { format!("{lines} line(s)") } else { "Failed".into() },
                detail,
            });
        }

        if req.tools.steghide
            && let Some(prog) = &req.availability.steghide
        {
            let out_file = item_dir.join("steghide_extracted.bin");
            let mut cmd = ProcessCommand::new(prog);
            cmd.args(["extract", "-sf"])
                .arg(&staged_path)
                .arg("-p")
                .arg(&req.password)
                .arg("-xf")
                .arg(&out_file)
                .arg("-f");
            let (ok, detail) = run_command_bounded(cmd, Duration::from_secs(25));
            let summary = if ok && out_file.is_file() {
                let sz = fs::metadata(&out_file).map(|m| m.len()).unwrap_or(0);
                extracted.push(ExtractedOutput {
                    source_name: target.name.clone(),
                    tool: "steghide".into(),
                    filename: "steghide_extracted.bin".into(),
                    size: sz,
                    temp_path: out_file,
                });
                format!("Extracted payload ({sz} B)")
            } else {
                "No steghide payload extracted".into()
            };
            outputs.push(ToolOutput {
                tool: "steghide".into(),
                ok,
                summary,
                detail,
            });
        }

        if req.tools.binwalk
            && let Some(prog) = &req.availability.binwalk
        {
            let mut cmd = ProcessCommand::new(prog);
            cmd.arg(&staged_path);
            let (ok, detail) = run_command_bounded(cmd, Duration::from_secs(30));
            outputs.push(ToolOutput {
                tool: "binwalk".into(),
                ok,
                summary: if ok { "Scan complete".into() } else { "Failed".into() },
                detail,
            });
        }

        if req.tools.pngcheck
            && let Some(prog) = &req.availability.pngcheck
            && (safe_name.to_ascii_lowercase().ends_with(".png")
                || target.mime_type.contains("png"))
        {
            let mut cmd = ProcessCommand::new(prog);
            cmd.arg("-v").arg(&staged_path);
            let (ok, detail) = run_command_bounded(cmd, Duration::from_secs(20));
            outputs.push(ToolOutput {
                tool: "pngcheck".into(),
                ok,
                summary: if ok { "Valid PNG structure".into() } else { "Warnings/errors found".into() },
                detail,
            });
        }

        if req.tools.strings
            && let Some(prog) = &req.availability.strings
        {
            let mut cmd = ProcessCommand::new(prog);
            cmd.args(["-n", "6"]).arg(&staged_path);
            let (ok, detail) = run_command_bounded(cmd, Duration::from_secs(15));
            outputs.push(ToolOutput {
                tool: "strings".into(),
                ok,
                summary: format!("{} line(s)", detail.lines().count()),
                detail,
            });
        }

        if req.tools.outguess
            && let Some(prog) = &req.availability.outguess
        {
            let out_file = item_dir.join("outguess_extracted.bin");
            let mut cmd = ProcessCommand::new(prog);
            if !req.password.is_empty() {
                cmd.arg("-k").arg(&req.password);
            }
            cmd.arg("-r").arg(&staged_path).arg(&out_file);
            let (ok, detail) = run_command_bounded(cmd, Duration::from_secs(25));
            if ok && out_file.is_file() {
                let sz = fs::metadata(&out_file).map(|m| m.len()).unwrap_or(0);
                if sz > 0 {
                    extracted.push(ExtractedOutput {
                        source_name: target.name.clone(),
                        tool: "outguess".into(),
                        filename: "outguess_extracted.bin".into(),
                        size: sz,
                        temp_path: out_file,
                    });
                }
            }
            outputs.push(ToolOutput {
                tool: "outguess".into(),
                ok,
                summary: if ok { "Complete".into() } else { "No payload".into() },
                detail,
            });
        }

        if req.tools.stegseek
            && let Some(prog) = &req.availability.stegseek
        {
            let out_file = item_dir.join("stegseek_extracted.bin");
            let mut cmd = ProcessCommand::new(prog);
            cmd.arg("--seed")
                .arg(&staged_path)
                .arg(&out_file);
            let (ok, detail) = run_command_bounded(cmd, Duration::from_secs(30));
            if ok && out_file.is_file() {
                let sz = fs::metadata(&out_file).map(|m| m.len()).unwrap_or(0);
                if sz > 0 {
                    extracted.push(ExtractedOutput {
                        source_name: target.name.clone(),
                        tool: "stegseek".into(),
                        filename: "stegseek_extracted.bin".into(),
                        size: sz,
                        temp_path: out_file,
                    });
                }
            }
            outputs.push(ToolOutput {
                tool: "stegseek".into(),
                ok,
                summary: if ok { "Seed check complete".into() } else { "No match".into() },
                detail,
            });
        }

        if req.tools.stegoveritas
            && let Some(prog) = &req.availability.stegoveritas
        {
            let sv_dir = item_dir.join("stegoveritas_out");
            let _ = fs::create_dir_all(&sv_dir);
            let mut cmd = ProcessCommand::new(prog);
            cmd.arg(&staged_path).arg("-out").arg(&sv_dir);
            let (ok, detail) = run_command_bounded(cmd, Duration::from_secs(90));
            if let Ok(entries) = fs::read_dir(&sv_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                        let fname = entry.file_name().to_string_lossy().into_owned();
                        extracted.push(ExtractedOutput {
                            source_name: target.name.clone(),
                            tool: "stegoveritas".into(),
                            filename: fname,
                            size: sz,
                            temp_path: p,
                        });
                    }
                }
            }
            outputs.push(ToolOutput {
                tool: "stegoveritas".into(),
                ok,
                summary: if ok { "Analysis complete".into() } else { "Finished with warnings".into() },
                detail,
            });
        }

        file_reports.push(FileReport {
            name: target.name.clone(),
            path: target.path.clone(),
            outputs,
            extracted,
        });
    }

    Ok(RunReport {
        workspace_dir,
        files: file_reports,
    })
}
