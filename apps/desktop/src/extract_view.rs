use super::{Command, Desktop, FileRecord, Path, PathBuf, egui};

#[derive(Clone, Debug)]
pub(super) enum BatchExtractTarget {
    File(FileRecord),
    FileId {
        case_id: String,
        file_id: String,
        label: String,
    },
}

#[derive(Default)]
pub(super) struct Extraction {
    pub pending: Option<FileRecord>,
    pub pending_batch: Vec<BatchExtractTarget>,
    pub busy: bool,
    destination: String,
    name: String,
    total: Option<u64>,
    progress: std::sync::Arc<super::extract::Progress>,
    pub result: Option<super::Result<String>>,
}

fn size(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut n = bytes as f64;
    for unit in ["KiB", "MiB", "GiB", "TiB"] {
        n /= 1024.;
        if n < 1024. || unit == "TiB" {
            return format!("{n:.1} {unit}");
        }
    }
    unreachable!()
}

impl Extraction {
    fn status(&mut self, ctx: &egui::Context) {
        if !self.busy && self.result.is_none() {
            return;
        }
        let (bytes, files, folders) = self.progress.counts();
        let mut counts = format!("{files} file{}", if files == 1 { "" } else { "s" });
        if folders > 0 {
            counts.push_str(&format!(
                " · {folders} folder{}",
                if folders == 1 { "" } else { "s" }
            ));
        }
        let mut dismiss = false;
        egui::Area::new(egui::Id::unique("extraction-status"))
            .anchor(egui::Align2::RIGHT_BOTTOM, [-16., -38.])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::popup(ui.style())
                    .inner_margin(12)
                    .show(ui, |ui| {
                        ui.set_width((ctx.content_rect().width() - 64.).clamp(160., 340.));
                        if let Some(result) = &self.result {
                            ui.horizontal(|ui| {
                                if result.is_ok() {
                                    ui.strong("Extraction complete");
                                } else {
                                    ui.colored_label(
                                        ui.visuals().error_fg_color,
                                        "Extraction failed",
                                    );
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        dismiss = ui.small_button("Dismiss").clicked();
                                    },
                                );
                            });
                            if result.is_ok() {
                                ui.weak(format!("{counts} · {}", size(bytes)));
                            }
                            let message = match result {
                                Ok(s) | Err(s) => s,
                            };
                            egui::ScrollArea::vertical().max_height(96.).show(ui, |ui| {
                                ui.add(egui::Label::new(message).wrap().selectable(true));
                            });
                        } else {
                            ctx.request_repaint_after(std::time::Duration::from_millis(100));
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(format!("Extracting {}", self.name))
                                            .strong(),
                                    )
                                    .truncate(),
                                );
                            });
                            if let Some(total) = self.total.filter(|n| *n > 0) {
                                let fraction = bytes as f64 / total as f64;
                                let label = if bytes == total {
                                    "Finishing…".into()
                                } else {
                                    format!("{}%", (fraction * 100.) as u32)
                                };
                                ui.label(format!("{} of {} · {label}", size(bytes), size(total)));
                                ui.add(egui::ProgressBar::new(fraction as f32).desired_height(6.));
                            } else {
                                ui.label(format!("{counts} · {} copied", size(bytes)));
                            }
                        }
                    });
            });
        if dismiss {
            self.result = None;
        }
    }
}

impl Desktop {
    pub(super) fn extract_button(&self, ui: &mut egui::Ui, file: &FileRecord) -> bool {
        if !self
            .sources
            .iter()
            .any(|s| s.id == file.data_source_id && s.kind == "disk-image")
        {
            return false;
        }
        let label = match file.kind.as_str() {
            "directory" => "Extract folder tree…",
            "file" => "Extract file…",
            _ => return false,
        };
        let ready =
            self.sources_verified && !self.extraction.busy && self.deletion_pending.is_none();
        if ui.add_enabled(ready, egui::Button::new(label)).clicked() {
            ui.close();
            return true;
        }
        false
    }

    pub(super) fn extract_dialog(&mut self, ctx: &egui::Context) {
        self.extraction.status(ctx);
        if !self.extraction.pending_batch.is_empty() {
            if self.deletion_pending.is_some() {
                self.extraction.pending_batch.clear();
                return;
            }
            let count = self.extraction.pending_batch.len();
            let mut start = false;
            let mut cancel = false;
            let destination = &mut self.extraction.destination;
            let modal = egui::Modal::new(egui::Id::unique("extract-batch-entries")).show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width() - 56.).clamp(240., 480.));
                ui.heading(format!(
                    "Extract {count} selected file{}",
                    if count == 1 { "" } else { "s" }
                ));
                let preview: Vec<&str> = self
                    .extraction
                    .pending_batch
                    .iter()
                    .take(5)
                    .map(|item| match item {
                        BatchExtractTarget::File(f) => f.name.as_str(),
                        BatchExtractTarget::FileId { label, .. } => label.as_str(),
                    })
                    .collect();
                let more = if count > 5 {
                    format!(" (+{} more)", count - 5)
                } else {
                    String::new()
                };
                ui.add(egui::Label::new(format!("{}{}", preview.join(", "), more)).wrap());
                ui.add_space(6.);
                ui.label("Destination folder");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(destination)
                            .hint_text("Absolute path to an existing folder")
                            .desired_width((ui.available_width() - 85.).max(100.)),
                    );
                    if ui.button("Browse…").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_folder()
                    {
                        if let Some(path) = path.to_str() {
                            *destination = path.to_owned();
                        } else {
                            destination.clear();
                        }
                    }
                });
                ui.weak("Copies each selected file into the destination folder without overwriting existing files.");
                ui.horizontal(|ui| {
                    cancel = ui.button("Cancel").clicked();
                    start = ui
                        .add_enabled(
                            self.sources_verified && Path::new(destination).is_absolute(),
                            egui::Button::new(format!("Extract {count} files")),
                        )
                        .clicked();
                });
            });
            if start {
                let items = std::mem::take(&mut self.extraction.pending_batch);
                let progress = std::sync::Arc::new(super::extract::Progress::default());
                let command = Command::ExtractBatch(
                    items,
                    PathBuf::from(destination.as_str()),
                    progress.clone(),
                );
                if self.dispatch(command) {
                    self.extraction.busy = true;
                    self.extraction.progress = progress;
                    self.extraction.name = format!("{count} files");
                    self.extraction.total = None;
                    self.extraction.result = None;
                    ctx.request_repaint();
                } else {
                    self.error = Some("Extraction worker unavailable".into());
                }
            } else if cancel || modal.should_close() {
                self.extraction.pending_batch.clear();
            }
            return;
        }
        let Some(file) = self.extraction.pending.as_ref() else {
            return;
        };
        if self.active_case.as_ref() != Some(&file.case_id) || self.deletion_pending.is_some() {
            self.extraction.pending = None;
            return;
        }
        let mut start = false;
        let mut cancel = false;
        let destination = &mut self.extraction.destination;
        let modal = egui::Modal::new(egui::Id::unique("extract-image-entry")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 56.).clamp(220., 460.));
            let tree = file.kind == "directory";
            ui.heading(if tree { "Extract folder tree" } else { "Extract file" });
            ui.add(egui::Label::new(super::artifact_display::path(&file.path)).wrap());
            ui.add_space(6.);
            ui.label("Destination folder");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(destination).hint_text("Absolute path to an existing folder").desired_width((ui.available_width()-85.).max(100.)));
                if ui.button("Browse…").clicked()
                    && let Some(path) = rfd::FileDialog::new().pick_folder() {
                    if let Some(path) = path.to_str() { *destination = path.to_owned(); }
                    else { destination.clear(); }
                }
            });
            ui.weak(if tree { "Copies this folder and its contents, keeping the folder structure. Existing items are never overwritten." } else { "Copies only this file, using its original name. Existing files are never overwritten." });
            if matches!(file.allocation.as_str(), "deleted" | "unallocated") {
                ui.label("Recovered data may be incomplete or overwritten.");
            }
            ui.horizontal(|ui| {
                cancel = ui.button("Cancel").clicked();
                start = ui.add_enabled(self.sources_verified && Path::new(destination).is_absolute(), egui::Button::new("Extract")).clicked();
            });
        });
        if start {
            let name = file.name.clone();
            let total = if file.kind == "file" { file.size } else { None };
            let progress = std::sync::Arc::new(super::extract::Progress::default());
            let command = Command::Extract(
                Box::new(file.clone()),
                PathBuf::from(destination.as_str()),
                progress.clone(),
            );
            if self.dispatch(command) {
                self.extraction.busy = true;
                self.extraction.progress = progress;
                self.extraction.name = name;
                self.extraction.total = total;
                self.extraction.result = None;
                ctx.request_repaint();
                self.extraction.pending = None;
            } else {
                self.error = Some("Extraction worker unavailable".into());
            }
        } else if cancel || modal.should_close() {
            self.extraction.pending = None;
        }
    }
}
