//! On-demand read-only visual preview and PNG export for carved images
//! (`memory.carved_image`) and raw DWM/GDI pixel surfaces (`memory.framebuffer`)
//! recovered from memory and process dumps.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use eframe::egui;
use super::{ArtifactRecord, DataSourceRecord};

const MAX_CARVED_PREVIEW_BYTES: usize = 32 * 1024 * 1024;
const MAX_FRAMEBUFFER_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_FRAMEBUFFER_HEIGHT: usize = 2160;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    Bgra,
    Rgba,
    Bgr24,
    Rgb24,
    Rgb565,
}

impl PixelFormat {
    fn label(self) -> &'static str {
        match self {
            Self::Bgra => "BGRA / BGRX (32-bit)",
            Self::Rgba => "RGBA / RGBX (32-bit)",
            Self::Bgr24 => "BGR (24-bit)",
            Self::Rgb24 => "RGB (24-bit)",
            Self::Rgb565 => "RGB565 (16-bit)",
        }
    }

    fn bytes_per_pixel(self) -> usize {
        match self {
            Self::Bgra | Self::Rgba => 4,
            Self::Bgr24 | Self::Rgb24 => 3,
            Self::Rgb565 => 2,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct CarvedCacheKey {
    artifact_id: String,
    source_path: String,
    offset: u64,
    size: u64,
}

#[derive(Clone, PartialEq, Eq)]
struct FramebufferRenderKey {
    artifact_id: String,
    source_path: String,
    effective_offset: u64,
    read_len: usize,
    width: usize,
    format: PixelFormat,
    flip_y: bool,
    force_opaque: bool,
}

pub struct MemoryMediaViewer {
    carved_key: Option<CarvedCacheKey>,
    carved_raw: Vec<u8>,
    carved_texture: Option<egui::TextureHandle>,
    carved_dims: [usize; 2],
    carved_error: Option<String>,
    zoom: f32,

    fb_artifact_id: String,
    fb_width: usize,
    fb_offset_delta: i64,
    fb_format: PixelFormat,
    fb_flip_y: bool,
    fb_force_opaque: bool,
    fb_raw_key: Option<(String, u64, usize)>,
    fb_raw: Vec<u8>,
    fb_render_key: Option<FramebufferRenderKey>,
    fb_rgba: Vec<u8>,
    fb_dims: [usize; 2],
    fb_texture: Option<egui::TextureHandle>,
    fb_error: Option<String>,
    status_note: Option<String>,
}

impl Default for MemoryMediaViewer {
    fn default() -> Self {
        Self {
            carved_key: None,
            carved_raw: Vec::new(),
            carved_texture: None,
            carved_dims: [0, 0],
            carved_error: None,
            zoom: 1.0,
            fb_artifact_id: String::new(),
            fb_width: 1280,
            fb_offset_delta: 0,
            fb_format: PixelFormat::Bgra,
            fb_flip_y: false,
            fb_force_opaque: true,
            fb_raw_key: None,
            fb_raw: Vec::new(),
            fb_render_key: None,
            fb_rgba: Vec::new(),
            fb_dims: [0, 0],
            fb_texture: None,
            fb_error: None,
            status_note: None,
        }
    }
}

impl MemoryMediaViewer {
    pub fn supports(artifact: &ArtifactRecord) -> bool {
        matches!(
            artifact.artifact_type.as_str(),
            "memory.carved_image" | "memory.framebuffer"
        )
    }

    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        artifact: &ArtifactRecord,
        sources: &[DataSourceRecord],
    ) {
        let Some(source) = sources.iter().find(|s| s.id == artifact.data_source_id) else {
            ui.weak("Source file unavailable for visual preview.");
            return;
        };
        let source_path = if !source.canonical_path.is_empty() {
            source.canonical_path.as_str()
        } else {
            source.path.as_str()
        };
        match artifact.artifact_type.as_str() {
            "memory.carved_image" => self.show_carved_image(ui, artifact, source_path),
            "memory.framebuffer" => self.show_framebuffer(ui, artifact, source_path),
            _ => {}
        }
    }

    fn show_carved_image(
        &mut self,
        ui: &mut egui::Ui,
        artifact: &ArtifactRecord,
        source_path: &str,
    ) {
        let attrs = &artifact.details["attributes"];
        let offset = attrs["offset_bytes"].as_u64().unwrap_or(0);
        let size = attrs["size_bytes"].as_u64().unwrap_or(0);
        let fmt = attrs["format"].as_str().unwrap_or("png");
        let key = CarvedCacheKey {
            artifact_id: artifact.id.clone(),
            source_path: source_path.to_owned(),
            offset,
            size,
        };
        if self.carved_key.as_ref() != Some(&key) {
            self.carved_key = Some(key);
            self.carved_raw.clear();
            self.carved_texture = None;
            self.carved_dims = [0, 0];
            self.carved_error = None;
            self.status_note = None;
            self.zoom = 1.0;

            if size == 0 || size as usize > MAX_CARVED_PREVIEW_BYTES {
                self.carved_error = Some("Carved image size exceeds 32 MiB preview bound.".into());
            } else {
                match read_file_slice(Path::new(source_path), offset, size as usize) {
                    Ok(bytes) => match image::load_from_memory(&bytes) {
                        Ok(img) => {
                            let rgba = img.to_rgba8();
                            let dims = [rgba.width() as usize, rgba.height() as usize];
                            let color = egui::ColorImage::from_rgba_unmultiplied(dims, rgba.as_raw());
                            self.carved_texture = Some(ui.ctx().load_texture(
                                format!("memory-carved-{}", artifact.id),
                                color,
                                egui::TextureOptions::LINEAR,
                            ));
                            self.carved_dims = dims;
                            self.carved_raw = bytes;
                        }
                        Err(err) => {
                            self.carved_raw = bytes;
                            self.carved_error = Some(format!("Image decode failed: {err}"));
                        }
                    },
                    Err(err) => {
                        self.carved_error = Some(format!("Could not read dump bytes: {err}"));
                    }
                }
            }
        }

        ui.horizontal_wrapped(|ui| {
            ui.strong(format!(
                "Carved {} ({}x{} · {:#x} · {} bytes)",
                fmt.to_ascii_uppercase(),
                self.carved_dims[0],
                self.carved_dims[1],
                offset,
                size
            ));
            ui.separator();
            if ui.selectable_label((self.zoom - 0.0).abs() < 0.01, "Fit").clicked() {
                self.zoom = 0.0;
            }
            if ui.selectable_label((self.zoom - 1.0).abs() < 0.01, "100%").clicked() {
                self.zoom = 1.0;
            }
            if ui.selectable_label((self.zoom - 2.0).abs() < 0.01, "200%").clicked() {
                self.zoom = 2.0;
            }
            if !self.carved_raw.is_empty() && ui.button("Save image...").clicked() {
                let default_name = format!("carved_{offset:#x}.{fmt}");
                if let Some(dest) = rfd::FileDialog::new()
                    .set_file_name(&default_name)
                    .save_file()
                {
                    match std::fs::write(&dest, &self.carved_raw) {
                        Ok(()) => {
                            self.status_note = Some(format!("Saved to {}", dest.display()));
                        }
                        Err(err) => {
                            self.status_note = Some(format!("Save failed: {err}"));
                        }
                    }
                }
            }
        });
        if let Some(note) = &self.status_note {
            ui.small(note);
        }
        if let Some(err) = &self.carved_error {
            ui.colored_label(ui.visuals().warn_fg_color, err);
            return;
        }
        if let Some(tex) = &self.carved_texture {
            let [w, h] = self.carved_dims;
            let avail_w = ui.available_width().max(160.);
            let draw_size = if self.zoom <= 0.0 || (w as f32 * self.zoom) > avail_w && self.zoom == 1.0
            {
                let scale = (avail_w / (w.max(1) as f32)).min(1.0);
                egui::vec2(w as f32 * scale, h as f32 * scale)
            } else {
                egui::vec2(w as f32 * self.zoom, h as f32 * self.zoom)
            };
            egui::ScrollArea::both()
                .id_salt(("mem-carved-img", &artifact.id))
                .max_height(420.)
                .show(ui, |ui| {
                    ui.image((tex.id(), draw_size));
                });
        }
    }

    fn show_framebuffer(
        &mut self,
        ui: &mut egui::Ui,
        artifact: &ArtifactRecord,
        source_path: &str,
    ) {
        let attrs = &artifact.details["attributes"];
        let base_offset = attrs["offset_bytes"].as_u64().unwrap_or(0);
        let region_size = attrs["size_bytes"].as_u64().unwrap_or(0);
        let est_width = attrs["estimated_width"]
            .as_u64()
            .unwrap_or(1280)
            .clamp(64, 2560) as usize;

        if self.fb_artifact_id != artifact.id {
            self.fb_artifact_id = artifact.id.clone();
            self.fb_width = est_width;
            self.fb_offset_delta = 0;
            self.fb_format = PixelFormat::Bgra;
            self.fb_flip_y = false;
            self.fb_force_opaque = true;
            self.fb_render_key = None;
            self.fb_error = None;
            self.status_note = None;
        }

        ui.horizontal_wrapped(|ui| {
            ui.strong("Raw framebuffer viewer");
            ui.label("Width (px):");
            ui.add(egui::DragValue::new(&mut self.fb_width).range(64..=2560).speed(2));
            for delta in [-16i32, -4, -1, 1, 4, 16] {
                let lbl = if delta > 0 {
                    format!("+{delta}")
                } else {
                    delta.to_string()
                };
                if ui.small_button(lbl).clicked() {
                    self.fb_width = (self.fb_width as i32 + delta).clamp(64, 2560) as usize;
                }
            }
            egui::ComboBox::from_id_salt(("fb-fmt", &artifact.id))
                .selected_text(self.fb_format.label())
                .show_ui(ui, |ui| {
                    for fmt in [
                        PixelFormat::Bgra,
                        PixelFormat::Rgba,
                        PixelFormat::Bgr24,
                        PixelFormat::Rgb24,
                        PixelFormat::Rgb565,
                    ] {
                        ui.selectable_value(&mut self.fb_format, fmt, fmt.label());
                    }
                });
            ui.checkbox(&mut self.fb_flip_y, "Flip Y");
            ui.checkbox(&mut self.fb_force_opaque, "Opaque alpha");
        });

        ui.horizontal_wrapped(|ui| {
            ui.small("Presets:");
            for preset in [640usize, 800, 1024, 1200, 1240, 1280, 1366, 1440, 1600, 1920] {
                if ui
                    .selectable_label(self.fb_width == preset, preset.to_string())
                    .clicked()
                {
                    self.fb_width = preset;
                }
            }
        });

        let effective_offset = if self.fb_offset_delta >= 0 {
            base_offset.saturating_add(self.fb_offset_delta as u64)
        } else {
            base_offset.saturating_sub(self.fb_offset_delta.unsigned_abs())
        };

        ui.horizontal_wrapped(|ui| {
            ui.small(format!("Offset: {effective_offset:#x} (delta {:+})", self.fb_offset_delta));
            for delta in [-65536i64, -4096, -256, -4] {
                if ui.small_button(delta.to_string()).clicked() {
                    self.fb_offset_delta = self.fb_offset_delta.saturating_add(delta);
                }
            }
            if ui.small_button("Reset").clicked() {
                self.fb_offset_delta = 0;
            }
            for delta in [4i64, 256, 4096, 65536] {
                if ui.small_button(format!("+{delta}")).clicked() {
                    self.fb_offset_delta = self.fb_offset_delta.saturating_add(delta);
                }
            }
            if !self.fb_rgba.is_empty() && self.fb_dims[0] > 0 && self.fb_dims[1] > 0 {
                if ui.button("Save as PNG...").clicked() {
                    let default_name = format!(
                        "framebuffer_{effective_offset:#x}_{}x{}.png",
                        self.fb_dims[0], self.fb_dims[1]
                    );
                    if let Some(dest) = rfd::FileDialog::new()
                        .set_file_name(&default_name)
                        .save_file()
                    {
                        match image::RgbaImage::from_raw(
                            self.fb_dims[0] as u32,
                            self.fb_dims[1] as u32,
                            self.fb_rgba.clone(),
                        ) {
                            Some(img) => {
                                match img.save_with_format(&dest, image::ImageFormat::Png) {
                                    Ok(()) => {
                                        self.status_note =
                                            Some(format!("Saved PNG to {}", dest.display()));
                                    }
                                    Err(err) => {
                                        self.status_note = Some(format!("Save failed: {err}"));
                                    }
                                }
                            }
                            None => {
                                self.status_note = Some("Invalid RGBA dimensions.".into());
                            }
                        }
                    }
                }
            }
        });

        let read_len = (region_size as usize).clamp(256 * 1024, MAX_FRAMEBUFFER_READ_BYTES);
        let raw_key = (source_path.to_owned(), effective_offset, read_len);
        if self.fb_raw_key.as_ref() != Some(&raw_key) {
            self.fb_raw_key = Some(raw_key);
            self.fb_render_key = None;
            self.fb_error = None;
            match read_file_slice_best_effort(Path::new(source_path), effective_offset, read_len) {
                Ok(bytes) => {
                    self.fb_raw = bytes;
                }
                Err(err) => {
                    self.fb_raw.clear();
                    self.fb_error = Some(format!("Could not read dump region: {err}"));
                }
            }
        }

        if let Some(note) = &self.status_note {
            ui.small(note);
        }
        if let Some(err) = &self.fb_error {
            ui.colored_label(ui.visuals().warn_fg_color, err);
            return;
        }

        let render_key = FramebufferRenderKey {
            artifact_id: artifact.id.clone(),
            source_path: source_path.to_owned(),
            effective_offset,
            read_len: self.fb_raw.len(),
            width: self.fb_width,
            format: self.fb_format,
            flip_y: self.fb_flip_y,
            force_opaque: self.fb_force_opaque,
        };
        if self.fb_render_key.as_ref() != Some(&render_key) {
            self.fb_render_key = Some(render_key);
            let bpp = self.fb_format.bytes_per_pixel();
            let row_bytes = self.fb_width.saturating_mul(bpp);
            let rows = if row_bytes > 0 {
                (self.fb_raw.len() / row_bytes).min(MAX_FRAMEBUFFER_HEIGHT)
            } else {
                0
            };
            if rows == 0 {
                self.fb_texture = None;
                self.fb_rgba.clear();
                self.fb_dims = [0, 0];
            } else {
                let rgba = decode_raw_pixels(
                    &self.fb_raw,
                    self.fb_width,
                    rows,
                    self.fb_format,
                    self.fb_flip_y,
                    self.fb_force_opaque,
                );
                let dims = [self.fb_width, rows];
                let color = egui::ColorImage::from_rgba_unmultiplied(dims, &rgba);
                self.fb_texture = Some(ui.ctx().load_texture(
                    format!("memory-fb-{}", artifact.id),
                    color,
                    egui::TextureOptions::NEAREST,
                ));
                self.fb_rgba = rgba;
                self.fb_dims = dims;
            }
        }

        if let Some(tex) = &self.fb_texture {
            let [w, h] = self.fb_dims;
            let avail_w = ui.available_width().max(160.);
            let scale = (avail_w / (w.max(1) as f32)).min(1.0);
            let draw_size = egui::vec2(w as f32 * scale, h as f32 * scale);
            ui.weak(format!("Rendered {w}x{h} px ({})", self.fb_format.label()));
            egui::ScrollArea::both()
                .id_salt(("mem-fb-img", &artifact.id))
                .max_height(420.)
                .show(ui, |ui| {
                    ui.image((tex.id(), draw_size));
                });
        }
    }
}

fn read_file_slice(path: &Path, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn read_file_slice_best_effort(path: &Path, offset: u64, max_len: usize) -> std::io::Result<Vec<u8>> {
    let mut f = File::open(path)?;
    let total = f.metadata()?.len();
    if offset >= total {
        return Ok(Vec::new());
    }
    let to_read = ((total - offset) as usize).min(max_len);
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; to_read];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn decode_raw_pixels(
    raw: &[u8],
    width: usize,
    height: usize,
    fmt: PixelFormat,
    flip_y: bool,
    force_opaque: bool,
) -> Vec<u8> {
    let bpp = fmt.bytes_per_pixel();
    let row_bytes = width * bpp;
    let mut out = vec![0u8; width * height * 4];
    for y in 0..height {
        let src_y = if flip_y { height - 1 - y } else { y };
        let src_row = &raw[src_y * row_bytes..(src_y + 1) * row_bytes];
        let dst_row = &mut out[y * width * 4..(y + 1) * width * 4];
        match fmt {
            PixelFormat::Bgra => {
                for x in 0..width {
                    let s = x * 4;
                    dst_row[s] = src_row[s + 2];
                    dst_row[s + 1] = src_row[s + 1];
                    dst_row[s + 2] = src_row[s];
                    dst_row[s + 3] = if force_opaque { 255 } else { src_row[s + 3] };
                }
            }
            PixelFormat::Rgba => {
                for x in 0..width {
                    let s = x * 4;
                    dst_row[s] = src_row[s];
                    dst_row[s + 1] = src_row[s + 1];
                    dst_row[s + 2] = src_row[s + 2];
                    dst_row[s + 3] = if force_opaque { 255 } else { src_row[s + 3] };
                }
            }
            PixelFormat::Bgr24 => {
                for x in 0..width {
                    let s = x * 3;
                    let d = x * 4;
                    dst_row[d] = src_row[s + 2];
                    dst_row[d + 1] = src_row[s + 1];
                    dst_row[d + 2] = src_row[s];
                    dst_row[d + 3] = 255;
                }
            }
            PixelFormat::Rgb24 => {
                for x in 0..width {
                    let s = x * 3;
                    let d = x * 4;
                    dst_row[d] = src_row[s];
                    dst_row[d + 1] = src_row[s + 1];
                    dst_row[d + 2] = src_row[s + 2];
                    dst_row[d + 3] = 255;
                }
            }
            PixelFormat::Rgb565 => {
                for x in 0..width {
                    let s = x * 2;
                    let d = x * 4;
                    let v = u16::from_le_bytes([src_row[s], src_row[s + 1]]);
                    dst_row[d] = (((v >> 11) & 0x1f) * 255 / 31) as u8;
                    dst_row[d + 1] = (((v >> 5) & 0x3f) * 255 / 63) as u8;
                    dst_row[d + 2] = ((v & 0x1f) * 255 / 31) as u8;
                    dst_row[d + 3] = 255;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_bgra_with_flip_and_opaque_alpha() {
        // 2x2 BGRA: row0 = blue, green; row1 = red, white (with alpha 0)
        let raw = [
            255, 0, 0, 0, 0, 255, 0, 0, // row 0
            0, 0, 255, 0, 255, 255, 255, 0, // row 1
        ];
        let rgba = decode_raw_pixels(&raw, 2, 2, PixelFormat::Bgra, true, true);
        // Flipped: first pixel is red with alpha 255
        assert_eq!(&rgba[0..4], &[255, 0, 0, 255]);
        assert_eq!(&rgba[4..8], &[255, 255, 255, 255]);
        assert_eq!(&rgba[8..12], &[0, 0, 255, 255]);
        assert_eq!(&rgba[12..16], &[0, 255, 0, 255]);
    }
}
