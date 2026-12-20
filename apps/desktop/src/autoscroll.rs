//! Browser-style middle-mouse (scroll wheel click/hold) autoscroll for all
//! `egui::ScrollArea` views in the desktop workspace.
//!
//! Pressing and holding the middle mouse button anchors an autoscroll origin;
//! moving the pointer above/below (or left/right of) the anchor continuously
//! scrolls the `ScrollArea` under the anchor at a speed proportional to
//! distance, even if the cursor leaves that pane's rectangle. Releasing after
//! dragging (or holding >= 250 ms) stops scrolling immediately. A quick tap
//! without moving latches autoscroll on until the next click or Escape.

use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, CursorIcon, Event, Key, LayerId, Modifiers, MouseWheelSource, MouseWheelUnit, Order, PointerButton, Pos2, RawInput, Shape, Stroke, TouchPhase, Vec2, pos2, vec2};

const DEADZONE_PX: f32 = 10.0;
const LATCH_TAP_MAX_DURATION: Duration = Duration::from_millis(250);
const MAX_SCROLL_SPEED_PX_PER_SEC: f32 = 3600.0;
const MAX_FRAME_DT_SECS: f32 = 0.05;

fn active_flag_id() -> egui::Id {
    egui::Id::unique("martyrdom_middle_mouse_autoscroll_active")
}

/// Returns true while middle-mouse autoscroll is currently active.
pub(crate) fn is_active(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp::<bool>(active_flag_id()).unwrap_or(false))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Holding,
    Latched,
}

#[derive(Debug, Clone)]
struct ActiveState {
    origin: Pos2,
    started_at: Instant,
    last_tick: Instant,
    mode: Mode,
    moved_past_deadzone: bool,
}

#[derive(Debug, Default)]
pub(crate) struct MiddleMouseAutoscroll {
    active: Option<ActiveState>,
    real_pointer_pos: Option<Pos2>,
}

impl MiddleMouseAutoscroll {
    /// Intercepts raw pointer/key events before egui processes the frame,
    /// translating middle-mouse hold/drag (or quick-tap latch) into smooth
    /// `Event::MouseWheel` deltas targeted at the original anchor position.
    pub(crate) fn on_raw_input(&mut self, ctx: &egui::Context, raw_input: &mut RawInput) {
        self.on_raw_input_at(ctx, raw_input, Instant::now());
    }

    fn on_raw_input_at(&mut self, ctx: &egui::Context, raw_input: &mut RawInput, now: Instant) {
        let mut out = Vec::with_capacity(raw_input.events.len() + 3);
        let mut started = false;
        let mut ended = false;

        for event in raw_input.events.drain(..) {
            match &event {
                Event::PointerMoved(pos) => {
                    self.real_pointer_pos = Some(*pos);
                    if let Some(active) = &mut self.active {
                        if (*pos - active.origin).length() > DEADZONE_PX {
                            active.moved_past_deadzone = true;
                        }
                        // Suppress raw pointer movement while autoscrolling; we pin
                        // egui's pointer to `active.origin` below so the target
                        // ScrollArea remains hit-tested even outside its bounds.
                        continue;
                    }
                    out.push(event);
                }
                Event::PointerButton {
                    pos,
                    button: PointerButton::Middle,
                    pressed: true,
                    ..
                } => {
                    self.real_pointer_pos = Some(*pos);
                    if self.active.is_some() {
                        self.active = None;
                        ended = true;
                    } else {
                        self.active = Some(ActiveState {
                            origin: *pos,
                            started_at: now,
                            last_tick: now,
                            mode: Mode::Holding,
                            moved_past_deadzone: false,
                        });
                        started = true;
                    }
                    // Consume middle-click press.
                }
                Event::PointerButton {
                    pos,
                    button: PointerButton::Middle,
                    pressed: false,
                    ..
                } => {
                    self.real_pointer_pos = Some(*pos);
                    if let Some(active) = &mut self.active {
                        if active.mode == Mode::Holding {
                            let moved = active.moved_past_deadzone
                                || (*pos - active.origin).length() > DEADZONE_PX;
                            let held = now.saturating_duration_since(active.started_at)
                                >= LATCH_TAP_MAX_DURATION;
                            if moved || held {
                                self.active = None;
                                ended = true;
                            } else {
                                active.mode = Mode::Latched;
                            }
                        }
                        // Consume middle-click release while autoscrolling.
                    } else {
                        out.push(event);
                    }
                }
                Event::PointerButton {
                    pos,
                    pressed: true,
                    ..
                } => {
                    self.real_pointer_pos = Some(*pos);
                    if self.active.is_some() {
                        self.active = None;
                        ended = true;
                    }
                    out.push(event);
                }
                Event::PointerButton { pos, .. } => {
                    self.real_pointer_pos = Some(*pos);
                    out.push(event);
                }
                Event::Key {
                    key: Key::Escape,
                    pressed: true,
                    ..
                } => {
                    if self.active.is_some() {
                        self.active = None;
                        ended = true;
                        // Consume Escape so cancelling autoscroll does not dismiss dialogs.
                        continue;
                    }
                    out.push(event);
                }
                Event::WindowFocused(false) => {
                    if self.active.is_some() {
                        self.active = None;
                        ended = true;
                    }
                    out.push(event);
                }
                _ => out.push(event),
            }
        }

        if started && !ended {
            out.push(Event::MouseWheel {
                unit: MouseWheelUnit::Point,
                delta: Vec2::ZERO,
                phase: TouchPhase::Start,
                source: MouseWheelSource::Unknown,
                modifiers: Modifiers::NONE,
            });
        }

        if ended {
            out.push(Event::MouseWheel {
                unit: MouseWheelUnit::Point,
                delta: Vec2::ZERO,
                phase: TouchPhase::End,
                source: MouseWheelSource::Unknown,
                modifiers: Modifiers::NONE,
            });
            if let Some(pos) = self.real_pointer_pos {
                out.push(Event::PointerMoved(pos));
            }
        } else if let Some(active) = &mut self.active {
            // Pin egui's pointer to the original anchor so the exact ScrollArea
            // under the anchor continues receiving wheel deltas even when the
            // real cursor moves outside that ScrollArea.
            out.push(Event::PointerMoved(active.origin));

            let dt = now
                .saturating_duration_since(active.last_tick)
                .as_secs_f32()
                .clamp(0.0, MAX_FRAME_DT_SECS);
            active.last_tick = now;

            let offset = self.real_pointer_pos.unwrap_or(active.origin) - active.origin;
            if offset.length() > DEADZONE_PX {
                active.moved_past_deadzone = true;
            }
            let velocity = compute_velocity(offset);
            if velocity != Vec2::ZERO && dt > 0.0 {
                // egui ScrollArea applies `-smooth_scroll_delta` to scroll offset,
                // so dragging downward (+y offset) emits negative y wheel delta
                // to advance downward through the scrolled view.
                out.push(Event::MouseWheel {
                    unit: MouseWheelUnit::Point,
                    delta: -velocity * dt,
                    phase: TouchPhase::Move,
                    source: MouseWheelSource::Unknown,
                    modifiers: Modifiers::NONE,
                });
            }
            ctx.request_repaint();
        }

        raw_input.events = out;
        let active_now = self.active.is_some();
        ctx.data_mut(|d| d.insert_temp(active_flag_id(), active_now));
    }

    /// Draws the browser-style autoscroll origin anchor and sets the directional
    /// scroll cursor while autoscroll is active.
    pub(crate) fn paint_overlay(&self, ctx: &egui::Context) {
        let Some(active) = &self.active else {
            return;
        };
        let offset = self.real_pointer_pos.unwrap_or(active.origin) - active.origin;
        let velocity = compute_velocity(offset);

        let cursor = if velocity.y != 0.0 && velocity.x == 0.0 {
            CursorIcon::ResizeVertical
        } else if velocity.x != 0.0 && velocity.y == 0.0 {
            CursorIcon::ResizeHorizontal
        } else {
            CursorIcon::AllScroll
        };
        ctx.set_cursor_icon(cursor);

        let painter = ctx.layer_painter(LayerId::new(
            Order::Tooltip,
            egui::Id::unique("martyrdom_autoscroll_overlay"),
        ));
        let center = active.origin;
        let radius = 13.0_f32;
        let bg = Color32::from_rgba_unmultiplied(24, 28, 36, 224);
        let border = Color32::from_rgba_unmultiplied(186, 198, 214, 210);
        let idle_arrow = Color32::from_rgba_unmultiplied(210, 218, 230, 175);
        let active_arrow = ctx.global_style().visuals.selection.bg_fill;

        painter.circle_filled(center, radius, bg);
        painter.circle_stroke(center, radius, Stroke::new(1.2, border));
        painter.circle_filled(center, 2.2, border);

        let up_color = if velocity.y < 0.0 { active_arrow } else { idle_arrow };
        let down_color = if velocity.y > 0.0 { active_arrow } else { idle_arrow };
        let left_color = if velocity.x < 0.0 { active_arrow } else { idle_arrow };
        let right_color = if velocity.x > 0.0 { active_arrow } else { idle_arrow };

        // Up chevron
        painter.add(Shape::convex_polygon(
            vec![
                pos2(center.x, center.y - 9.0),
                pos2(center.x - 3.4, center.y - 5.2),
                pos2(center.x + 3.4, center.y - 5.2),
            ],
            up_color,
            Stroke::NONE,
        ));
        // Down chevron
        painter.add(Shape::convex_polygon(
            vec![
                pos2(center.x, center.y + 9.0),
                pos2(center.x - 3.4, center.y + 5.2),
                pos2(center.x + 3.4, center.y + 5.2),
            ],
            down_color,
            Stroke::NONE,
        ));
        // Left chevron
        painter.add(Shape::convex_polygon(
            vec![
                pos2(center.x - 9.0, center.y),
                pos2(center.x - 5.2, center.y - 3.4),
                pos2(center.x - 5.2, center.y + 3.4),
            ],
            left_color,
            Stroke::NONE,
        ));
        // Right chevron
        painter.add(Shape::convex_polygon(
            vec![
                pos2(center.x + 9.0, center.y),
                pos2(center.x + 5.2, center.y - 3.4),
                pos2(center.x + 5.2, center.y + 3.4),
            ],
            right_color,
            Stroke::NONE,
        ));
    }
}

fn axis_speed(delta: f32) -> f32 {
    let abs = delta.abs();
    if abs <= DEADZONE_PX {
        return 0.0;
    }
    let excess = abs - DEADZONE_PX;
    let speed = (excess * 5.5 + (excess / 16.0).powf(1.85) * 32.0).min(MAX_SCROLL_SPEED_PX_PER_SEC);
    delta.signum() * speed
}

fn compute_velocity(offset: Vec2) -> Vec2 {
    let mut vx = axis_speed(offset.x);
    let mut vy = axis_speed(offset.y);
    let ax = offset.x.abs();
    let ay = offset.y.abs();
    // Apply directional dominance so slight horizontal hand drift during
    // vertical scrolling does not leak into single-axis ScrollAreas.
    if ay > DEADZONE_PX && ax < ay * 0.4 {
        vx = 0.0;
    } else if ax > DEADZONE_PX && ay < ax * 0.4 {
        vy = 0.0;
    }
    vec2(vx, vy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_with(events: Vec<Event>) -> RawInput {
        RawInput {
            screen_rect: Some(egui::Rect::from_min_size(Pos2::ZERO, vec2(600.0, 300.0))),
            events,
            ..Default::default()
        }
    }

    #[test]
    fn hold_middle_drag_scrolls_down_and_up_even_outside_scroll_area_and_stops_on_release() {
        let ctx = egui::Context::default();
        let mut autoscroll = MiddleMouseAutoscroll::default();
        let t0 = Instant::now();
        let origin = pos2(120.0, 80.0);

        let mut render_frame = |mut raw: RawInput, t: Instant| -> f32 {
            autoscroll.on_raw_input_at(&ctx, &mut raw, t);
            let mut offset_y = 0.0;
            let mut out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    let area = egui::ScrollArea::vertical()
                        .id_salt("autoscroll_test")
                        .auto_shrink([false, false])
                        .max_height(160.0)
                        .show(ui, |ui| {
                            for i in 0..80 {
                                ui.label(format!("Row {i}"));
                            }
                        });
                    offset_y = area.state.clamped_offset().y;
                });
                autoscroll.paint_overlay(ui.ctx());
            });
            out.textures_delta.clear();
            offset_y
        };

        // Frame 0: initial layout.
        let y0 = render_frame(raw_with(vec![Event::PointerMoved(origin)]), t0);
        assert_eq!(y0, 0.0);

        // Frame 1: middle-click down at origin.
        let t1 = t0 + Duration::from_millis(16);
        let _ = render_frame(
            raw_with(vec![Event::PointerButton {
                pos: origin,
                button: PointerButton::Middle,
                pressed: true,
                modifiers: Modifiers::NONE,
            }]),
            t1,
        );
        assert!(is_active(&ctx));

        // Frame 2..4: drag cursor far below the ScrollArea (y=290 > 160); must still scroll down!
        let mut y_down = 0.0;
        for step in 1..=3 {
            let t = t1 + Duration::from_millis(20 * step);
            y_down = render_frame(
                raw_with(vec![Event::PointerMoved(pos2(120.0, 290.0))]),
                t,
            );
        }
        assert!(y_down > 20.0, "expected scroll offset to advance downward, got {y_down}");

        // Drag cursor above origin (y=10); must scroll back up!
        let mut y_up = y_down;
        for step in 4..=6 {
            let t = t1 + Duration::from_millis(20 * step);
            y_up = render_frame(
                raw_with(vec![Event::PointerMoved(pos2(120.0, 10.0))]),
                t,
            );
        }
        assert!(y_up < y_down, "expected scroll offset to decrease when dragging up: {y_up} vs {y_down}");

        // Release middle button after dragging: autoscroll must stop immediately.
        let t_rel = t1 + Duration::from_millis(140);
        let y_rel = render_frame(
            raw_with(vec![Event::PointerButton {
                pos: pos2(120.0, 10.0),
                button: PointerButton::Middle,
                pressed: false,
                modifiers: Modifiers::NONE,
            }]),
            t_rel,
        );
        assert!(!is_active(&ctx));

        // Subsequent frame with no wheel events must remain steady (no drift).
        let y_after = render_frame(raw_with(vec![]), t_rel + Duration::from_millis(20));
        assert!((y_after - y_rel).abs() < 0.01, "expected zero drift after release: {y_after} vs {y_rel}");
    }

    #[test]
    fn quick_middle_tap_latches_and_escape_cancels() {
        let ctx = egui::Context::default();
        let mut autoscroll = MiddleMouseAutoscroll::default();
        let t0 = Instant::now();
        let origin = pos2(100.0, 100.0);

        let mut r1 = raw_with(vec![Event::PointerButton {
            pos: origin,
            button: PointerButton::Middle,
            pressed: true,
            modifiers: Modifiers::NONE,
        }]);
        autoscroll.on_raw_input_at(&ctx, &mut r1, t0);
        assert!(is_active(&ctx));

        // Release within 80 ms without moving -> latches on.
        let mut r2 = raw_with(vec![Event::PointerButton {
            pos: origin,
            button: PointerButton::Middle,
            pressed: false,
            modifiers: Modifiers::NONE,
        }]);
        autoscroll.on_raw_input_at(&ctx, &mut r2, t0 + Duration::from_millis(80));
        assert!(is_active(&ctx));

        // Escape cancels and consumes Escape key.
        let mut r3 = raw_with(vec![Event::Key {
            key: Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        }]);
        autoscroll.on_raw_input_at(&ctx, &mut r3, t0 + Duration::from_millis(120));
        assert!(!is_active(&ctx));
        assert!(
            !r3.events
                .iter()
                .any(|e| matches!(e, Event::Key { key: Key::Escape, .. }))
        );
    }

    #[test]
    fn deadzone_produces_zero_velocity_and_dominance_filters_minor_drift() {
        assert_eq!(compute_velocity(vec2(5.0, -8.0)), Vec2::ZERO);
        let vertical = compute_velocity(vec2(14.0, 80.0));
        assert_eq!(vertical.x, 0.0);
        assert!(vertical.y > 0.0);
        let horizontal = compute_velocity(vec2(-80.0, 12.0));
        assert!(horizontal.x < 0.0);
        assert_eq!(horizontal.y, 0.0);
    }
}
