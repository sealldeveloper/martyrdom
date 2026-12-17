//! Offline, Linux-only firmware import. Tools never get a writable host directory.
use eframe::egui;
use martyrdom_workbench::firmware::{
    FirmwareScan, PreparedFirmware, extract_scan, scan_image,
};
use std::{
    io,
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver},
};

#[allow(dead_code)]
mod inventory;
#[allow(dead_code)]
mod overlay;

fn invalid(reason: &str) -> io::Error {
    io::Error::other(reason)
}

#[derive(Default)]
pub struct Dialog {
    source: String,
    destination: String,
    scan: Option<FirmwareScan>,
    index: usize,
    second: Option<usize>,
    compare: bool,
    pending: Option<Receiver<io::Result<Outcome>>>,
    error: Option<String>,
}

enum Outcome {
    Scanned(FirmwareScan),
    Prepared(PreparedFirmware),
}

#[cfg(test)]
mod tests;

impl Dialog {
    fn start(
        &mut self,
        ctx: egui::Context,
        f: impl FnOnce() -> io::Result<Outcome> + Send + 'static,
    ) {
        let (tx, rx) = mpsc::channel();
        self.pending = Some(rx);
        self.error = None;
        std::thread::spawn(move || {
            let _ = tx.send(f());
            ctx.request_repaint();
        });
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, path: &str) -> Option<(String, String)> {
        if self.source != path {
            *self = Self {
                source: path.into(),
                ..Self::default()
            };
        }
        ui.weak("Binwalk · Flash filesystems · up to 512 MiB");
        if let Some(rx) = &self.pending {
            let result = match rx.try_recv() {
                Ok(result) => result,
                Err(mpsc::TryRecvError::Empty) => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Reading firmware…");
                    });
                    return None;
                }
                Err(_) => Err(invalid("Firmware worker stopped")),
            };
            self.pending = None;
            match result {
                Ok(Outcome::Scanned(scan)) => self.scan = Some(scan),
                Ok(Outcome::Prepared(out)) => {
                    let root = out.folder.path().join("rootfs");
                    let name = out.display_name();
                    let root = root.to_str()?.to_owned();
                    let _ = out.folder.keep();
                    return Some((root, name));
                }
                Err(e) => self.error = Some(e.to_string()),
            }
        }
        if ui
            .add_enabled(!path.is_empty(), egui::Button::new("Scan firmware"))
            .clicked()
        {
            self.scan = None;
            self.index = 0;
            self.second = None;
            let source = self.source.clone();
            self.start(ui.ctx().clone(), move || {
                scan_image(Path::new(&source))
                    .map(Outcome::Scanned)
                    .map_err(io::Error::other)
            });
        }
        if let Some(scan) = &self.scan {
            let roots = scan.roots();
            let length = scan.length();
            let entropy = scan.entropy();
            ui.small(format!("SHA-256: {}", scan.digest()));
            for (offset, kind) in scan.other() {
                ui.weak(format!("{kind} at 0x{offset:X} · detection only"));
            }
            let (rect, response) =
                ui.allocate_exact_size(egui::vec2(ui.available_width(), 24.), egui::Sense::click());
            let x = |v: u64| rect.left() + rect.width() * (v as f32 / length as f32);
            ui.painter()
                .rect_filled(rect, 2., ui.visuals().extreme_bg_color);
            for (i, &(start, len, _)) in roots.iter().enumerate() {
                let area = egui::Rect::from_x_y_ranges(x(start)..=x(start + len), rect.y_range());
                ui.painter().rect_filled(
                    area,
                    1.,
                    if self.index == i {
                        ui.visuals().selection.bg_fill
                    } else {
                        ui.visuals().widgets.inactive.bg_fill
                    },
                );
                if response.clicked()
                    && response
                        .interact_pointer_pos()
                        .is_some_and(|p| area.contains(p))
                {
                    self.index = i;
                }
            }
            for (i, &h) in entropy.iter().enumerate() {
                let left = i as u64 * 65536;
                ui.painter().hline(
                    x(left)..=x((left + 65536).min(length)),
                    rect.bottom() - 2. - h * 2.5,
                    (1., ui.visuals().text_color()),
                );
            }
            if let Some(pos) = response.hover_pos() {
                let at = (((pos.x - rect.left()) / rect.width() * length as f32) as u64)
                    .min(length - 1);
                if let Some(h) = entropy.get(at as usize / 65536) {
                    response.on_hover_text(format!(
                        "0x{at:X} · entropy {h:.2} bits/byte (64 KiB window)"
                    ));
                }
            }
            if roots.is_empty() {
                ui.label("No supported filesystem found.");
            } else {
                for (i, (offset, size, kind)) in roots.iter().enumerate() {
                    ui.radio_value(
                        &mut self.index,
                        i,
                        format!("{kind} · 0x{offset:X} · {size} byte slice"),
                    );
                }
                if self.second == Some(self.index) {
                    self.second = None;
                }
                if roots.len() > 1 {
                    egui::ComboBox::from_label("Second layer")
                        .selected_text(
                            self.second
                                .map(|i| format!("{} 0x{:X}", roots[i].2, roots[i].0))
                                .unwrap_or_else(|| "None".into()),
                        )
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.second, None, "None");
                            for (i, (offset, _, kind)) in roots.iter().enumerate() {
                                if self.index != i {
                                    ui.selectable_value(
                                        &mut self.second,
                                        Some(i),
                                        format!("{kind} 0x{offset:X}"),
                                    );
                                }
                            }
                        });
                    if self.second.is_some() {
                        ui.horizontal(|ui| {
                            ui.radio_value(&mut self.compare, false, "Apply overlay");
                            ui.radio_value(&mut self.compare, true, "Compare full snapshots");
                        });
                        ui.weak("Regular files only. Overlay uses .wh. markers, not device nodes or xattrs. Both layers are saved separately.");
                    }
                }
                ui.label("Save a permanent copy outside the workspace. Only regular files and directories are imported. Keep this folder for analysis, even after closing the case.");
                ui.horizontal(|ui| {
                    if ui.button("Output folder…").clicked()
                        && let Some(p) = rfd::FileDialog::new().pick_folder()
                    {
                        self.destination = p.to_str().unwrap_or_default().into();
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.destination)
                            .desired_width(f32::INFINITY),
                    );
                });
                if ui
                    .add_enabled(
                        !self.destination.is_empty(),
                        egui::Button::new("Extract and review directory"),
                    )
                    .clicked()
                {
                    let scan = self.scan.take().unwrap();
                    let index = self.index;
                    let parent = PathBuf::from(&self.destination);
                    let source = self.source.clone();
                    let (second, compare) = (self.second, self.compare);
                    self.start(ui.ctx().clone(), move || {
                        extract_scan(&scan, index, &parent, &source, second, compare)
                            .map(Outcome::Prepared)
                            .map_err(io::Error::other)
                    });
                }
            }
        }
        if let Some(error) = &self.error {
            ui.colored_label(ui.visuals().error_fg_color, error);
        }
        None
    }
}
