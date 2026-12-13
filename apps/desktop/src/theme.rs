//! Native equivalents of the workbench tokens in apps/web/src/styles.css.
use eframe::egui::{self, Color32, Stroke, Vec2, vec2};

pub const BG: Color32 = Color32::from_rgb(23, 24, 23);
pub const SURFACE: Color32 = Color32::from_rgb(32, 34, 32);
pub const SUBTLE: Color32 = Color32::from_rgb(37, 40, 37);
pub const INSET: Color32 = Color32::from_rgb(43, 46, 43);
pub const BORDER: Color32 = Color32::from_rgb(57, 61, 58);
pub const STRONG: Color32 = Color32::from_rgb(81, 87, 82);
pub const TEXT: Color32 = Color32::from_rgb(236, 238, 236);
pub const SECONDARY: Color32 = Color32::from_rgb(190, 197, 192);
pub const MUTED: Color32 = Color32::from_rgb(146, 155, 149);
pub const ACCENT: Color32 = Color32::from_rgb(114, 168, 200);

pub fn paint_hive(ui: &egui::Ui, rect: egui::Rect, color: Color32) {
    let scale = rect.width().min(rect.height()) / 14.;
    for (x, y) in [(4., 7.), (10., 3.5), (10., 10.5)] {
        let center = rect.center() + vec2(x - 7., y - 7.) * scale;
        let points = (0..6)
            .map(|i| {
                let angle = std::f32::consts::PI / 3. * i as f32;
                center + vec2(angle.cos(), angle.sin()) * 3.45 * scale
            })
            .collect();
        ui.painter().add(egui::Shape::convex_polygon(
            points,
            color.gamma_multiply(0.2),
            Stroke::new(1.1, color),
        ));
    }
}
pub const PRIMARY: Color32 = Color32::from_rgb(53, 111, 145);
pub const SELECTED: Color32 = Color32::from_rgb(39, 58, 69);

pub fn install(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    let mut v = egui::Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = SURFACE;
    v.window_stroke = Stroke::new(1.0, STRONG);
    v.window_corner_radius = 6.into();
    v.faint_bg_color = SUBTLE;
    v.extreme_bg_color = SURFACE;
    v.text_edit_bg_color = Some(SURFACE);
    v.hyperlink_color = ACCENT;
    v.weak_text_color = Some(MUTED);
    v.warn_fg_color = Color32::from_rgb(219, 172, 100);
    v.error_fg_color = Color32::from_rgb(224, 128, 134);
    v.selection.bg_fill = SELECTED;
    v.selection.stroke = Stroke::new(1.0, ACCENT);
    let w = &mut v.widgets;
    for (widget, fill, stroke, fg) in [
        (&mut w.noninteractive, SUBTLE, BORDER, SECONDARY),
        (&mut w.inactive, SURFACE, STRONG, TEXT),
        (&mut w.hovered, Color32::from_rgb(44, 48, 45), ACCENT, TEXT),
        (
            &mut w.active,
            SELECTED,
            Color32::from_rgb(132, 196, 234),
            TEXT,
        ),
        (&mut w.open, SELECTED, ACCENT, TEXT),
    ] {
        widget.weak_bg_fill = fill;
        widget.bg_fill = fill;
        widget.bg_stroke = Stroke::new(1.0, stroke);
        widget.fg_stroke = Stroke::new(1.2, fg);
        widget.corner_radius = 3.into();
        widget.expansion = 0.0;
    }
    ctx.set_visuals(v);
    ctx.global_style_mut(|s| {
        // egui's 9 pt default makes counts, source metadata and progress
        // diagnostics difficult to read on a standard-density display.
        s.text_styles
            .insert(egui::TextStyle::Small, egui::FontId::proportional(11.5));
        s.spacing.item_spacing = vec2(7., 5.);
        s.spacing.button_padding = vec2(8., 4.);
        s.spacing.interact_size.y = 26.;
        s.spacing.window_margin = 14.into();
        s.spacing.combo_width = 88.;
        s.animation_time = 0.12;
    });
}

/// A modal and its popups are both foreground areas. When the dialog is
/// reopened, keep the menu above it, not underneath the modal backdrop.
pub fn popup_above_modal(parent: egui::LayerId, menu: &egui::Ui) {
    if parent.order == egui::Order::Foreground && parent != menu.layer_id() {
        menu.ctx().set_sublayer(parent, menu.layer_id());
    }
}

/// Pin tool controls while there's room for a useful results pane. Otherwise
/// let the enclosing scrollable window move controls and results together.
pub fn tool_results(ui: &mut egui::Ui, id: &'static str, contents: impl FnOnce(&mut egui::Ui)) {
    ui.spacing_mut().scroll.fade.strength = 0.;
    ui.spacing_mut().scroll.dormant_handle_opacity = 0.65;
    if ui.available_height() < 96. {
        ui.push_id(id, contents);
    } else {
        egui::ScrollArea::vertical().id_salt(id).show(ui, contents);
    }
}

pub fn panel() -> egui::Frame {
    egui::Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1., BORDER))
        .corner_radius(4)
        .inner_margin(7)
        .outer_margin(3)
}

pub fn strip(ui: &mut egui::Ui, contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(SUBTLE)
        .inner_margin(egui::Margin::symmetric(6, 4))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 3.;
                contents(ui);
            });
        });
}

/// Keep the placeholder inside the remaining pane, even when a splitter is dragged.
pub fn placeholder(ui: &mut egui::Ui, title: &str, help: &str, search: bool, reserve: f32) {
    let (rect, _) = ui.allocate_exact_size(
        vec2(
            ui.available_width(),
            (ui.available_height() - reserve).max(58.),
        ),
        egui::Sense::hover(),
    );
    let p = ui.painter_at(rect);
    let mid = rect.center();
    let icon = mid - vec2(0., 23.);
    let line = Stroke::new(1.4, SECONDARY);
    if rect.height() > 86. {
        p.circle(icon, 16., INSET, Stroke::new(1., BORDER));
        if search {
            p.circle_stroke(icon - Vec2::splat(1.5), 4.8, line);
            p.line_segment([icon + Vec2::splat(2.), icon + Vec2::splat(6.5)], line);
        } else {
            p.rect_stroke(
                egui::Rect::from_center_size(icon, vec2(10., 14.)),
                1,
                line,
                egui::StrokeKind::Inside,
            );
            p.line_segment([icon + vec2(1., -6.), icon + vec2(4., -3.)], line);
        }
    }
    p.text(
        mid + vec2(0., 7.),
        egui::Align2::CENTER_CENTER,
        title,
        egui::FontId::proportional(14.),
        TEXT,
    );
    p.text(
        mid + vec2(0., 26.),
        egui::Align2::CENTER_CENTER,
        help,
        egui::FontId::proportional(12.),
        MUTED,
    );
}
