//! Read-only viewer for an already decoded, bounded evidence texture. The caller
//! handles reloads and resets the view when the evidence identity changes.

use eframe::egui::{self, TextureHandle, Vec2, vec2};
use std::f32::consts::{FRAC_PI_2, PI};

#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct ImageViewControls {
    /// None tracks the available size as the inspector resizes.
    scale: Option<f32>,
    quarter_turns: u8,
    pan: Vec2,
}

impl ImageViewControls {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Returns true only when the user requests a reload.
    pub fn show(&mut self, ui: &mut egui::Ui, texture: &TextureHandle) -> bool {
        let mut step = 1.0;
        let reload = ui
            .horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 3.0;
                if Tool::Left.button(ui, false) {
                    self.rotate(3);
                }
                if Tool::Right.button(ui, false) {
                    self.rotate(1);
                }
                if Tool::Fit.button(ui, self.scale.is_none()) {
                    self.scale = None;
                    self.pan = Vec2::ZERO;
                }
                if Tool::Actual.button(ui, self.scale == Some(1.0)) {
                    self.scale = Some(1.0);
                    self.pan = Vec2::ZERO;
                }
                if Tool::Out.button(ui, false) {
                    step = 1.0 / 1.25;
                }
                if Tool::In.button(ui, false) {
                    step = 1.25;
                }
                Tool::Reload.button(ui, false)
            })
            .inner;

        let [width, height] = texture.resolution();
        if !(1..=4096).contains(&width) || !(1..=4096).contains(&height) {
            ui.label("Invalid image dimensions");
            return reload;
        }
        let size = ui.available_size();
        if !size.is_finite() || size.x <= 0.0 || size.y <= 0.0 {
            return reload;
        }
        let (viewport, response) = ui.allocate_exact_size(size, egui::Sense::drag());
        let mut anchor = Vec2::ZERO;
        if let Some(pointer) = response.hover_pos()
            && !crate::autoscroll::is_active(ui.ctx())
        {
            let dy = ui.input_mut(|i| std::mem::take(&mut i.smooth_scroll_delta.y));
            if dy != 0.0 {
                anchor = pointer - viewport.center();
                step = (dy * 0.005).clamp(-2.0, 2.0).exp();
            }
        }
        let original = vec2(width as f32, height as f32);
        let scale = self.update_view(original, size, step, anchor, response.drag_delta());
        if self.scale.is_some() {
            let cursor = if response.dragged() {
                egui::CursorIcon::Grabbing
            } else {
                egui::CursorIcon::Grab
            };
            response.on_hover_cursor(cursor);
        }

        let center = viewport.center() + self.pan;
        let mut mesh = egui::Mesh::with_texture(texture.id());
        mesh.add_rect_with_uv(
            egui::Rect::from_center_size(center, original * scale),
            egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1.0, 1.0)),
            egui::Color32::WHITE,
        );
        mesh.rotate(
            egui::emath::Rot2::from_angle(f32::from(self.quarter_turns) * FRAC_PI_2),
            center,
        );
        ui.painter_at(viewport).add(egui::Shape::mesh(mesh));
        reload
    }

    fn rotate(&mut self, turns: u8) {
        self.quarter_turns = (self.quarter_turns + turns) % 4;
        self.pan = Vec2::ZERO;
    }

    fn update_view(
        &mut self,
        original: Vec2,
        viewport: Vec2,
        step: f32,
        anchor: Vec2,
        drag: Vec2,
    ) -> f32 {
        let rotated = if self.quarter_turns % 2 == 0 {
            original
        } else {
            vec2(original.y, original.x)
        };
        let fit = (viewport.x / rotated.x)
            .min(viewport.y / rotated.y)
            .min(1.0);
        let mut scale = self.scale.unwrap_or(fit);
        if step != 1.0 {
            let next = (scale * step).clamp(fit.min(0.05), 16.0);
            // Keep the same image point under the pointer until an edge is reached.
            self.pan = anchor + (self.pan - anchor) * (next / scale);
            self.scale = Some(next);
            scale = next;
        }
        let limit = (rotated * scale - viewport).max(Vec2::ZERO) * 0.5;
        self.pan = (self.pan + drag).clamp(-limit, limit);
        scale
    }
}

#[derive(Clone, Copy)]
enum Tool {
    Left,
    Right,
    Fit,
    Actual,
    Out,
    In,
    Reload,
}

impl Tool {
    fn button(self, ui: &mut egui::Ui, selected: bool) -> bool {
        let label = match self {
            Self::Left => "Rotate left",
            Self::Right => "Rotate right",
            Self::Fit => "Fit to inspector",
            Self::Actual => "Actual size (100%)",
            Self::Out => "Zoom out (scroll down)",
            Self::In => "Zoom in (scroll up)",
            Self::Reload => "Reload image",
        };
        let (rect, response) = ui.allocate_exact_size(Vec2::splat(26.0), egui::Sense::click());
        response
            .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), label));
        let visuals = ui.style().interact_selectable(&response, selected);
        let painter = ui.painter();
        if selected || response.hovered() || response.has_focus() {
            painter.rect(
                rect,
                4.0,
                visuals.weak_bg_fill,
                visuals.bg_stroke,
                egui::StrokeKind::Inside,
            );
        }
        let stroke = egui::Stroke::new(1.6, visuals.text_color());
        let point = |x, y| rect.center() + vec2(x, y);
        let line = |x, y, u, v| {
            painter.line_segment([point(x, y), point(u, v)], stroke);
        };
        match self {
            Self::Left | Self::Right => {
                let d = if matches!(self, Self::Left) {
                    -1.0
                } else {
                    1.0
                };
                let points = (0..=20)
                    .map(|i| {
                        let a = i as f32 * PI / 16.0;
                        point(-6.0 * d * a.sin(), -6.0 * a.cos())
                    })
                    .collect();
                painter.add(egui::Shape::line(points, stroke));
                line(0., -6., 5. * d, -6.);
                for y in [-9., -3.] {
                    line(5. * d, -6., 2. * d, y);
                }
            }
            Self::Fit => {
                for x in [-7., 7.] {
                    for y in [-7., 7.] {
                        line(x, y, x, y * 0.4);
                        line(x, y, x * 0.4, y);
                    }
                }
            }
            Self::Actual => {
                for x in [-5., 6.] {
                    line(x - 3., -2., x, -5.);
                    line(x, -5., x, 5.);
                }
                for y in [-2., 2.] {
                    painter.circle_filled(point(0., y), 1., stroke.color);
                }
            }
            Self::Out | Self::In => {
                painter.circle_stroke(point(-2., -2.), 5.5, stroke);
                line(2., 2., 7., 7.);
                line(-5., -2., 1., -2.);
                if matches!(self, Self::In) {
                    line(-2., -5., -2., 1.);
                }
            }
            Self::Reload => {
                for d in [-1., 1.] {
                    let points = (0..=12)
                        .map(|i| {
                            let a = i as f32 * PI / 16.0;
                            point(-6. * d * a.cos(), -6. * d * a.sin())
                        })
                        .collect();
                    painter.add(egui::Shape::line(points, stroke));
                    line(4.5 * d, -4. * d, 4.5 * d, -8. * d);
                    line(4.5 * d, -4. * d, 0.5 * d, -4. * d);
                }
            }
        }
        response.on_hover_text(label).clicked()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ZERO: Vec2 = Vec2::ZERO;

    #[test]
    fn fit_tracks_full_viewport_and_rotated_bounds_without_upscaling() {
        let mut view = ImageViewControls::default();
        let image = vec2(1600., 400.);
        let pane = vec2(400., 800.);
        assert_eq!(view.update_view(image, pane, 1., ZERO, ZERO), 0.25);
        view.rotate(3);
        assert_eq!(view.update_view(image, pane, 1., ZERO, ZERO), 0.5);
        assert_eq!(view.update_view(image, pane * 3., 1., ZERO, ZERO), 1.);
        view.rotate(1);
        assert_eq!(view, ImageViewControls::default());
    }

    #[test]
    fn zoom_anchors_at_pointer_and_recenters_when_zooming_out() {
        let mut view = ImageViewControls::default();
        let size = Vec2::splat(500.);
        let pointer = vec2(50., -80.);
        assert_eq!(view.update_view(size, size, 2., pointer, ZERO), 2.);
        assert_eq!(view.pan, -pointer);
        assert_eq!(view.update_view(size, size, 0.5, pointer, ZERO), 1.);
        assert_eq!(view.pan, ZERO);
    }

    #[test]
    fn pan_only_moves_overflowing_axes_and_reset_clears_zoom() {
        let mut view = ImageViewControls::default();
        view.rotate(1);
        let image = vec2(800., 200.);
        let pane = Vec2::splat(400.);
        view.update_view(image, pane, 2., ZERO, vec2(500., -500.));
        assert_eq!(view.pan, vec2(0., -200.));
        assert_eq!(view.update_view(image, pane, 100., ZERO, ZERO), 16.);
        assert_eq!(view.update_view(image, pane, 0.001, ZERO, ZERO), 0.05);
        assert_eq!(view.pan, ZERO);
        view.reset();
        assert_eq!(view, ImageViewControls::default());
    }
}
