//! Selective, lightweight motion primitives built purely with egui's
//! animation state and `Painter`. Repaints are requested only while an
//! animation is actively moving so idle frames stay completely calm.

use std::time::{Duration, Instant};

use crate::theme::Theme;

/// 1. Tap pill glide: segmented pill tabs with a smoothly gliding background pill.
pub fn segmented_pills<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    theme: &Theme,
    id_salt: &str,
    selected: &mut T,
    items: &[(&str, T)],
) -> bool {
    let borrowed: Vec<(&str, T, Option<&str>)> =
        items.iter().map(|&(label, val)| (label, val, None)).collect();
    segmented_pills_inner(ui, theme, id_salt, selected, &borrowed)
}

fn segmented_pills_inner<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    theme: &Theme,
    id_salt: &str,
    selected: &mut T,
    items: &[(&str, T, Option<&str>)],
) -> bool {
    let mut changed = false;
    let group_id = ui.scope_id().with(id_salt);
    let track_bg = theme.pill_track();
    let active_bg = theme.palette.accent.gamma_multiply(if theme.palette.is_dark { 0.22 } else { 0.16 });

    egui::Frame::NONE
        .fill(track_bg)
        .corner_radius(egui::CornerRadius::same(14))
        .inner_margin(egui::Margin::symmetric(4, 3))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;

            let rects_and_vals: Vec<(egui::Rect, T, &str)> = ui
                .horizontal(|ui| {
                    let mut out = Vec::with_capacity(items.len());
                    for &(label, val, tip) in items {
                        let is_sel = *selected == val;
                        let text_color = if is_sel {
                            theme.palette.text
                        } else {
                            theme.palette.text_secondary
                        };
                        let galley = ui.painter().layout_no_wrap(
                            label.to_string(),
                            egui::FontId::proportional(13.0),
                            text_color,
                        );
                        let pad = egui::vec2(10.0, 4.0);
                        let desired = galley.size() + pad * 2.0;
                        let (rect, mut resp) = ui.allocate_exact_size(desired, egui::Sense::click());
                        if let Some(tip_text) = tip {
                            resp = resp.on_hover_text(tip_text);
                        }
                        if resp.clicked() && *selected != val {
                            *selected = val;
                            changed = true;
                        }
                        if resp.hovered() && !is_sel {
                            ui.painter().rect_filled(
                                rect,
                                egui::CornerRadius::same(11),
                                theme.hover_fill(),
                            );
                        }
                        out.push((rect, val, label));
                    }
                    out
                })
                .inner;

            if let Some((target_rect, _, _)) = rects_and_vals.iter().find(|(_, v, _)| *v == *selected) {
                let first_min_x = rects_and_vals.first().map(|r| r.0.min.x).unwrap_or(0.0);
                let rel_x = target_rect.min.x - first_min_x;
                let anim_x = ui.ctx().animate_value_with_time(
                    group_id.with("x"),
                    rel_x,
                    0.16,
                );
                let anim_w = ui.ctx().animate_value_with_time(
                    group_id.with("w"),
                    target_rect.width(),
                    0.16,
                );
                if (anim_x - rel_x).abs() > 0.4 || (anim_w - target_rect.width()).abs() > 0.4 {
                    ui.ctx().request_repaint();
                }
                let pill_rect = egui::Rect::from_min_size(
                    egui::pos2(first_min_x + anim_x, target_rect.min.y),
                    egui::vec2(anim_w, target_rect.height()),
                );
                ui.painter().rect_filled(
                    pill_rect,
                    egui::CornerRadius::same(11),
                    active_bg,
                );
            }

            // Paint tab labels on top of the gliding pill.
            for (rect, val, label) in rects_and_vals {
                let is_sel = val == *selected;
                let color = if is_sel {
                    theme.palette.text
                } else {
                    theme.palette.text_secondary
                };
                ui.painter().text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    label,
                    egui::FontId::proportional(13.0),
                    color,
                );
            }
        });

    changed
}

/// Item descriptor for metric tabs with optional fixed-width live numeric readouts.
pub struct TabItem<'a, T: Copy + PartialEq> {
    pub label: &'a str,
    pub value: T,
    pub icon: Option<crate::icons::Icon>,
    pub readout: Option<&'a str>,
    pub readout_color: Option<egui::Color32>,
    /// Worst-case width template (e.g. `"100%"` or `"999M"`) so changing numbers
    /// never shift neighboring tabs horizontally.
    pub readout_reserve: Option<&'a str>,
    pub tooltip: Option<&'a str>,
}

/// Segmented pill tabs that support muted fixed-width monospace inline readouts
/// and automatically keep tab spacing stable as live values change.
pub fn segmented_metric_tabs<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    theme: &Theme,
    id_salt: &str,
    selected: &mut T,
    items: &[TabItem<'_, T>],
    show_readouts: bool,
    paused_readouts: bool,
) -> bool {
    let mut changed = false;
    let group_id = ui.scope_id().with(id_salt);
    let track_bg = theme.pill_track();
    let active_bg = theme
        .palette
        .accent
        .gamma_multiply(if theme.palette.is_dark { 0.22 } else { 0.16 });
    let label_font = egui::FontId::proportional(crate::theme::type_scale::BODY);
    let digit_font = egui::FontId::monospace(crate::theme::type_scale::MICRO);
    let pad_x = 11.0;
    let pad_y = 5.5;
    let icon_sz = 15.5;
    let icon_gap = 6.0;
    let digit_gap = 6.0;
    let ppp = ui.ctx().pixels_per_point().max(1.0);
    let snap = |v: f32| (v * ppp).round() / ppp;

    // Shared reference cap-height vertical midlines so descenders (e.g. "y" in "Memory")
    // never drag a tab label upward relative to "CPU" / "Disk", and monospace digits sit
    // optically centered on that exact same midline across font fallbacks.
    let label_ref_mid = ui
        .painter()
        .layout_no_wrap("CPU".to_string(), label_font.clone(), theme.palette.text)
        .mesh_bounds
        .center()
        .y;
    let digit_ref_mid = ui
        .painter()
        .layout_no_wrap("100%".to_string(), digit_font.clone(), theme.palette.text)
        .mesh_bounds
        .center()
        .y;

    egui::Frame::NONE
        .fill(track_bg)
        .corner_radius(egui::CornerRadius::same(14))
        .inner_margin(egui::Margin::symmetric(4, 3))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;

            let layout_items: Vec<(egui::Rect, T, &TabItem<'_, T>, f32)> = ui
                .horizontal(|ui| {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        let is_sel = *selected == item.value;
                        let text_color = if is_sel {
                            theme.palette.text
                        } else {
                            theme.palette.text_secondary
                        };
                        let label_w = ui
                            .painter()
                            .layout_no_wrap(item.label.to_string(), label_font.clone(), text_color)
                            .size()
                            .x;
                        let digit_slot_w = if show_readouts && item.readout.is_some() {
                            let reserve = item.readout_reserve.unwrap_or("100%");
                            let res_w = ui
                                .painter()
                                .layout_no_wrap(
                                    reserve.to_string(),
                                    digit_font.clone(),
                                    text_color,
                                )
                                .size()
                                .x;
                            let cur_w = item
                                .readout
                                .map(|r| {
                                    ui.painter()
                                        .layout_no_wrap(
                                            r.to_string(),
                                            digit_font.clone(),
                                            text_color,
                                        )
                                        .size()
                                        .x
                                })
                                .unwrap_or(0.0);
                            res_w.max(cur_w)
                        } else {
                            0.0
                        };
                        let icon_w = if item.icon.is_some() {
                            icon_sz + icon_gap
                        } else {
                            0.0
                        };
                        let content_w = if digit_slot_w > 0.0 {
                            icon_w + label_w + digit_gap + digit_slot_w
                        } else {
                            icon_w + label_w
                        };
                        let desired = egui::vec2(content_w + pad_x * 2.0, 16.0 + pad_y * 2.0);
                        let (rect, mut resp) = ui.allocate_exact_size(desired, egui::Sense::click());
                        if let Some(tip_text) = item.tooltip {
                            resp = resp.on_hover_text(tip_text);
                        }
                        if resp.clicked() && *selected != item.value {
                            *selected = item.value;
                            changed = true;
                        }
                        if resp.hovered() && !is_sel {
                            let hover_rect = egui::Rect::from_min_max(
                                egui::pos2(snap(rect.min.x), snap(rect.min.y)),
                                egui::pos2(snap(rect.max.x), snap(rect.max.y)),
                            );
                            ui.painter().rect_filled(
                                hover_rect,
                                egui::CornerRadius::same(11),
                                theme.hover_fill(),
                            );
                        }
                        out.push((rect, item.value, item, digit_slot_w));
                    }
                    out
                })
                .inner;

            if let Some((target_rect, _, _, _)) =
                layout_items.iter().find(|(_, v, _, _)| *v == *selected)
            {
                let first_min_x = layout_items.first().map(|r| r.0.min.x).unwrap_or(0.0);
                let rel_x = target_rect.min.x - first_min_x;
                let anim_x = ui
                    .ctx()
                    .animate_value_with_time(group_id.with("x"), rel_x, 0.16);
                let anim_w = ui.ctx().animate_value_with_time(
                    group_id.with("w"),
                    target_rect.width(),
                    0.16,
                );
                if (anim_x - rel_x).abs() > 0.4 || (anim_w - target_rect.width()).abs() > 0.4 {
                    ui.ctx().request_repaint();
                }
                let pill_rect = egui::Rect::from_min_size(
                    egui::pos2(snap(first_min_x + anim_x), snap(target_rect.min.y)),
                    egui::vec2(snap(anim_w), snap(target_rect.height())),
                );
                ui.painter()
                    .rect_filled(pill_rect, egui::CornerRadius::same(11), active_bg);
            }

            // Paint label and digit readouts as two separate galleys locked to the
            // exact same physical-pixel vertical midline (`rect.center().y`).
            for (rect, val, item, digit_slot_w) in layout_items {
                let is_sel = val == *selected;
                let label_color = if is_sel {
                    theme.palette.text
                } else {
                    theme.palette.text_secondary
                };
                let label_galley = ui.painter().layout_no_wrap(
                    item.label.to_string(),
                    label_font.clone(),
                    label_color,
                );
                let label_y = snap(rect.center().y - label_ref_mid);
                let icon_offset = if let Some(icon) = item.icon {
                    let ir = egui::Rect::from_center_size(
                        egui::pos2(snap(rect.min.x + pad_x + icon_sz * 0.5), rect.center().y),
                        egui::vec2(icon_sz, icon_sz),
                    );
                    crate::icons::paint_icon(ui.painter(), ir, icon, label_color, 1.45);
                    icon_sz + icon_gap
                } else {
                    0.0
                };

                if digit_slot_w > 0.0 {
                    let label_x = snap(rect.min.x + pad_x + icon_offset);
                    ui.painter()
                        .galley(egui::pos2(label_x, label_y), label_galley, label_color);

                    if let Some(readout) = item.readout {
                        let digit_color = if paused_readouts {
                            theme
                                .chart
                                .med_a
                                .gamma_multiply(if is_sel { 0.92 } else { 0.72 })
                        } else if let Some(col) = item.readout_color {
                            col.gamma_multiply(if is_sel { 1.0 } else { 0.84 })
                        } else if is_sel {
                            theme.palette.text_secondary
                        } else {
                            theme.palette.text_secondary.gamma_multiply(0.76)
                        };
                        let digit_galley = ui.painter().layout_no_wrap(
                            readout.to_string(),
                            digit_font.clone(),
                            digit_color,
                        );
                        let digit_x = snap(rect.max.x - pad_x - digit_galley.size().x);
                        let digit_y = snap(rect.center().y - digit_ref_mid);
                        ui.painter()
                            .galley(egui::pos2(digit_x, digit_y), digit_galley, digit_color);
                    }
                } else {
                    let total_w = icon_offset + label_galley.size().x;
                    let start_x = snap(rect.center().x - total_w * 0.5);
                    if let Some(icon) = item.icon {
                        let ir = egui::Rect::from_center_size(
                            egui::pos2(start_x + icon_sz * 0.5, rect.center().y),
                            egui::vec2(icon_sz, icon_sz),
                        );
                        crate::icons::paint_icon(ui.painter(), ir, icon, label_color, 1.45);
                    }
                    ui.painter().galley(
                        egui::pos2(snap(start_x + icon_offset), label_y),
                        label_galley,
                        label_color,
                    );
                }
            }
        });

    changed
}

/// 2. Search expand: compact magnifying glass widening smoothly on click or Ctrl+F.
pub fn search_expand(
    ui: &mut egui::Ui,
    theme: &Theme,
    query: &mut String,
    expanded: &mut bool,
    hint: &str,
) {
    let id = ui.scope_id().with("search_expand");
    let ctrl_f = ui.input(|i| i.key_pressed(egui::Key::F) && i.modifiers.command);
    if ctrl_f {
        *expanded = true;
    }

    let should_open = *expanded || !query.is_empty();
    let t = ui.ctx().animate_bool_with_time_and_easing(
        id,
        should_open,
        0.18,
        egui::emath::easing::cubic_out,
    );
    if (should_open && t < 0.99) || (!should_open && t > 0.01) {
        ui.ctx().request_repaint();
    }

    let max_width = (ui.available_width() - 12.0).clamp(110.0, 210.0);
    let width = egui::lerp(30.0..=max_width, t);
    egui::Frame::NONE
        .fill(theme.pill_track())
        .corner_radius(egui::CornerRadius::same(14))
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.set_width(width);
            ui.horizontal(|ui| {
                let (icon_rect, icon_resp) =
                    ui.allocate_exact_size(egui::vec2(16.0, 18.0), egui::Sense::click());
                paint_search_icon(ui.painter(), icon_rect.center(), theme.palette.text_secondary);
                let icon_clicked = icon_resp.on_hover_text("Search apps (Ctrl+F)").clicked();
                if icon_clicked {
                    *expanded = !*expanded || !query.is_empty();
                }

                if t > 0.15 {
                    let edit = ui.add(
                        egui::TextEdit::singleline(query)
                            .hint_text(hint)
                            .frame(egui::Frame::NONE)
                            .desired_width((width - 44.0).max(40.0)),
                    );
                    if ctrl_f || (icon_clicked && *expanded) {
                        edit.request_focus();
                    }
                    if edit.lost_focus() && query.is_empty() {
                        *expanded = false;
                    }
                    if !query.is_empty() && ui.small_button("✕").clicked() {
                        query.clear();
                        *expanded = false;
                    }
                }
            });
        });
}

fn paint_search_icon(painter: &egui::Painter, center: egui::Pos2, color: egui::Color32) {
    let lens_center = center + egui::vec2(-1.5, -1.5);
    painter.circle_stroke(lens_center, 4.5, egui::Stroke::new(1.5, color));
    painter.line_segment(
        [
            lens_center + egui::vec2(3.2, 3.2),
            lens_center + egui::vec2(6.5, 6.5),
        ],
        egui::Stroke::new(1.5, color),
    );
}

/// Pure press-and-hold state machine shared by hold-to-confirm buttons.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct HoldConfirmState {
    pub started_at: Option<f64>,
    pub fired_this_press: bool,
}

/// Advances `state` for one frame. Returns `(progress_0_to_1, triggered_this_frame)`.
/// Fires **exactly once** per press once held for `hold_secs`, and resets cleanly
/// when released early or after completion.
pub fn advance_hold_state(
    state: &mut HoldConfirmState,
    now: f64,
    is_down: bool,
    hold_secs: f32,
) -> (f32, bool) {
    if !is_down {
        *state = HoldConfirmState::default();
        return (0.0, false);
    }
    if state.fired_this_press {
        return (1.0, false);
    }
    let t0 = *state.started_at.get_or_insert(now);
    let elapsed = (now - t0).max(0.0) as f32;
    let progress = (elapsed / hold_secs.max(0.01)).clamp(0.0, 1.0);
    if progress >= 1.0 {
        state.fired_this_press = true;
        (1.0, true)
    } else {
        (progress, false)
    }
}

/// Steps hold-to-confirm state inside `egui::Context` temp storage using one
/// consistent type (`HoldConfirmState`), requesting continuous repaints while held.
pub fn step_hold_confirm(
    ui: &egui::Ui,
    id: egui::Id,
    is_down: bool,
    hold_secs: f32,
) -> (f32, bool) {
    let mut state: HoldConfirmState = ui
        .data_mut(|d| d.get_temp::<HoldConfirmState>(id))
        .unwrap_or_default();
    let now = ui.input(|i| i.time);
    let (progress, triggered) = advance_hold_state(&mut state, now, is_down, hold_secs);
    if is_down {
        ui.data_mut(|d| d.insert_temp::<HoldConfirmState>(id, state));
        if !state.fired_this_press {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(16));
        }
    } else {
        ui.data_mut(|d| d.remove::<HoldConfirmState>(id));
    }
    (progress, triggered)
}

/// 3. Hold to confirm: requires ~0.6s press-and-hold with immediate visual feedback.
pub fn hold_to_confirm_button(
    ui: &mut egui::Ui,
    theme: &Theme,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    label: &str,
    holding_label: &str,
) -> bool {
    const HOLD_SECS: f32 = 0.6;
    let id = ui.scope_id().with(id_salt);

    let galley = ui.painter().layout_no_wrap(
        label.to_string(),
        egui::FontId::proportional(12.5),
        theme.palette.danger,
    );
    let desired = galley.size() + egui::vec2(20.0, 10.0);
    let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click_and_drag());

    let is_down = resp.is_pointer_button_down_on();
    let (progress, triggered) = step_hold_confirm(ui, id, is_down, HOLD_SECS);
    paint_hold_button(
        ui,
        theme,
        rect,
        label,
        holding_label,
        progress,
        is_down,
        resp.hovered(),
    );

    resp.on_hover_text("Press and hold ~0.6s to confirm");
    triggered
}

fn paint_hold_button(
    ui: &egui::Ui,
    theme: &Theme,
    rect: egui::Rect,
    label: &str,
    holding_label: &str,
    progress: f32,
    is_down: bool,
    hovered: bool,
) {
    let painter = ui.painter();
    let corner = egui::CornerRadius::same(8);
    let active = is_down || progress > 0.0;
    let bg = if active {
        theme.palette.danger.gamma_multiply(0.24)
    } else if hovered {
        theme.palette.danger.gamma_multiply(0.18)
    } else {
        theme.palette.danger.gamma_multiply(0.10)
    };
    painter.rect_filled(rect, corner, bg);
    painter.rect_stroke(
        rect,
        corner,
        egui::Stroke::new(
            if active { 1.5 } else { 1.0 },
            theme.palette.danger.gamma_multiply(if active {
                0.85
            } else if hovered {
                0.45
            } else {
                0.25
            }),
        ),
        egui::StrokeKind::Inside,
    );

    if active {
        // Immediate visible starter fill from frame 1 so holding never looks dead.
        let shown = progress.max(0.08);
        let fill_rect = egui::Rect::from_min_size(
            rect.min,
            egui::vec2(rect.width() * shown, rect.height()),
        );
        painter.rect_filled(fill_rect, corner, theme.palette.danger.gamma_multiply(0.45));
    }

    let text = if active { holding_label } else { label };
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        text,
        egui::FontId::proportional(12.5),
        if active {
            theme.palette.text
        } else {
            theme.palette.danger
        },
    );
}

/// 4. Toggle squash: compact pill switch with subtle thumb squash during travel.
pub fn squash_toggle(
    ui: &mut egui::Ui,
    theme: &Theme,
    id_salt: &str,
    on: &mut bool,
    label: &str,
) -> bool {
    squash_toggle_with_tip(ui, theme, id_salt, on, label, None)
}

/// Variant of `squash_toggle` with an optional hover tooltip on the switch & label.
pub fn squash_toggle_with_tip(
    ui: &mut egui::Ui,
    theme: &Theme,
    id_salt: &str,
    on: &mut bool,
    label: &str,
    tip: Option<&str>,
) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        let id = ui.scope_id().with(id_salt);
        let (rect, mut resp) = ui.allocate_exact_size(egui::vec2(34.0, 18.0), egui::Sense::click());
        if let Some(tip_text) = tip {
            resp = resp.on_hover_text(tip_text);
        }
        if resp.clicked() {
            *on = !*on;
            changed = true;
        }

        let t = ui.ctx().animate_bool_with_time_and_easing(
            id,
            *on,
            0.15,
            egui::emath::easing::cubic_out,
        );
        if (*on && t < 0.99) || (!*on && t > 0.01) {
            ui.ctx().request_repaint();
        }

        let track_color = if *on {
            theme.palette.accent.gamma_multiply(0.55)
        } else {
            theme.pill_track()
        };
        ui.painter()
            .rect_filled(rect, egui::CornerRadius::same(9), track_color);

        let squash = 4.0 * t * (1.0 - t); // Peaks at mid-travel, zero at rest.
        let thumb_w = 12.0 + squash * 4.5;
        let thumb_h = 12.0 - squash * 2.0;
        let travel = rect.width() - 18.0;
        let cx = rect.min.x + 9.0 + travel * t;
        let thumb_rect = egui::Rect::from_center_size(
            egui::pos2(cx, rect.center().y),
            egui::vec2(thumb_w, thumb_h),
        );
        ui.painter().rect_filled(
            thumb_rect,
            egui::CornerRadius::same(6),
            theme.palette.text,
        );

        let lbl_resp = ui.label(
            egui::RichText::new(label)
                .size(12.0)
                .color(theme.palette.text_secondary),
        );
        if let Some(tip_text) = tip {
            lbl_resp.on_hover_text(tip_text);
        }
    });
    changed
}

/// Phase state for 5. Button to progress.
#[derive(Debug, Clone, Copy, Default)]
pub enum ActionProgress {
    #[default]
    Idle,
    Working(Instant),
    Done(Instant),
}

impl ActionProgress {
    pub fn trigger(&mut self) {
        *self = ActionProgress::Working(Instant::now());
    }

    pub fn complete(&mut self) {
        *self = ActionProgress::Done(Instant::now());
    }
}

/// 5. Button to progress: brief inline spinner -> checkmark on async actions.
pub fn action_progress_button(
    ui: &mut egui::Ui,
    theme: &Theme,
    label: &str,
    state: &mut ActionProgress,
) -> bool {
    let (display, color) = match *state {
        ActionProgress::Idle => (label.to_string(), theme.palette.text),
        ActionProgress::Working(started) => {
            if started.elapsed() > Duration::from_secs(2) {
                *state = ActionProgress::Done(Instant::now());
                (format!("✓ {label}"), theme.palette.success)
            } else {
                ui.ctx().request_repaint_after(Duration::from_millis(60));
                let phase = ((started.elapsed().as_millis() / 120) % 4) as usize;
                let dots = ["⠋", "⠙", "⠹", "⠸"][phase];
                (format!("{dots} {label}"), theme.palette.accent)
            }
        }
        ActionProgress::Done(done_at) => {
            if done_at.elapsed() > Duration::from_millis(1200) {
                *state = ActionProgress::Idle;
                (label.to_string(), theme.palette.text)
            } else {
                ui.ctx().request_repaint_after(Duration::from_millis(120));
                (format!("✓ {label}"), theme.palette.success)
            }
        }
    };

    ui.add(
        egui::Button::new(egui::RichText::new(display).size(12.5).color(color))
            .fill(theme.pill_track())
            .stroke(egui::Stroke::NONE)
            .corner_radius(egui::CornerRadius::same(8)),
    )
    .clicked()
}

/// 6. Skeleton handoff: soft pulsing placeholder bars only while data is loading.
pub fn skeleton_lines(ui: &mut egui::Ui, theme: &Theme, count: usize) {
    let t = ui.input(|i| i.time) as f32;
    let pulse = 0.10 + 0.06 * (t * 3.0).sin().abs();
    ui.ctx().request_repaint_after(Duration::from_millis(50));

    let fill = theme.palette.text_secondary.gamma_multiply(pulse);
    for idx in 0..count {
        let frac = [0.85, 0.65, 0.75, 0.55][idx % 4];
        let w = (ui.available_width() * frac).max(80.0);
        let (rect, _) = ui.allocate_exact_size(egui::vec2(w, 16.0), egui::Sense::hover());
        ui.painter()
            .rect_filled(rect, egui::CornerRadius::same(6), fill);
        ui.add_space(4.0);
    }
}

/// 7. Origin-aware menu: soft pill trigger opening a smooth anchored popup.
pub fn origin_menu<R>(
    ui: &mut egui::Ui,
    theme: &Theme,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    trigger_text: &str,
    add_items: impl FnOnce(&mut egui::Ui) -> R,
) -> Option<R> {
    origin_menu_styled(ui, theme, id_salt, trigger_text, false, add_items)
}

/// Variant of `origin_menu` that renders as quiet muted text when `quiet` is
/// true (used for default `Allow All` rows until hovered or customized).
pub fn origin_menu_styled<R>(
    ui: &mut egui::Ui,
    theme: &Theme,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    trigger_text: &str,
    quiet: bool,
    add_items: impl FnOnce(&mut egui::Ui) -> R,
) -> Option<R> {
    let id = ui.scope_id().with(id_salt);
    let fill = if quiet {
        egui::Color32::TRANSPARENT
    } else {
        theme.pill_track()
    };
    let text_color = if quiet {
        theme.palette.text_secondary.gamma_multiply(0.8)
    } else {
        theme.palette.text
    };
    let mut btn = egui::Button::new(
        egui::RichText::new(format!("{trigger_text} ▾"))
            .size(12.5)
            .color(text_color),
    )
    .fill(fill)
    .stroke(egui::Stroke::NONE)
    .corner_radius(egui::CornerRadius::same(12));
    if !quiet {
        btn = btn.min_size(egui::vec2(0.0, 28.0));
    }
    let trigger = ui.add(btn);

    let is_open = egui::Popup::is_id_open(ui.ctx(), id);
    let t = ui.ctx().animate_bool_with_time_and_easing(
        id.with("menu_anim"),
        is_open,
        0.14,
        egui::emath::easing::cubic_out,
    );
    if (is_open && t < 0.99) || (!is_open && t > 0.01) {
        ui.ctx().request_repaint();
    }

    let frame = egui::Frame::NONE
        .fill(theme.palette.tokens.elevated)
        .stroke(egui::Stroke::new(1.0, theme.palette.tokens.border))
        .corner_radius(theme.palette.tokens.radius)
        .inner_margin(egui::Margin::same(6));

    egui::Popup::menu(&trigger)
        .id(id)
        .gap(4.0 + (1.0 - t) * 4.0)
        .frame(frame)
        .show(|ui| {
            ui.multiply_opacity(t.clamp(0.15, 1.0));
            add_items(ui)
        })
        .map(|inner| inner.inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hold_confirm_advances_fires_once_and_resets_on_release() {
        let mut st = HoldConfirmState::default();
        let (p0, fire0) = advance_hold_state(&mut st, 10.0, true, 0.6);
        assert_eq!(p0, 0.0);
        assert!(!fire0);
        let (p1, fire1) = advance_hold_state(&mut st, 10.3, true, 0.6);
        assert!((p1 - 0.5).abs() < 1e-4);
        assert!(!fire1);
        // Early release resets cleanly
        let (p_rel, fire_rel) = advance_hold_state(&mut st, 10.4, false, 0.6);
        assert_eq!(p_rel, 0.0);
        assert!(!fire_rel);
        assert_eq!(st, HoldConfirmState::default());

        // Full hold fires once at >= 0.6s and never re-fires while still held
        let (_, f1) = advance_hold_state(&mut st, 20.0, true, 0.6);
        let (_, f2) = advance_hold_state(&mut st, 20.3, true, 0.6);
        let (p_done, f3) = advance_hold_state(&mut st, 20.6, true, 0.6);
        let (p_held, f4) = advance_hold_state(&mut st, 21.5, true, 0.6);
        assert!(!f1 && !f2 && f3 && !f4);
        assert_eq!(p_done, 1.0);
        assert_eq!(p_held, 1.0);

        // Release resets so a subsequent hold can fire again
        let _ = advance_hold_state(&mut st, 21.6, false, 0.6);
        let (_, f5) = advance_hold_state(&mut st, 22.0, true, 0.6);
        let (_, f6) = advance_hold_state(&mut st, 22.65, true, 0.6);
        assert!(!f5 && f6);
    }

    #[test]
    fn step_hold_confirm_persists_state_in_egui_ctx() {
        let ctx = egui::Context::default();
        let id = egui::Id::unique("test_hold_confirm");
        let run_frame = |time: f64, is_down: bool| -> (f32, bool) {
            let mut input = egui::RawInput::default();
            input.time = Some(time);
            let mut out = (0.0, false);
            let mut full = ctx.run_ui(input, |ui| {
                out = step_hold_confirm(ui, id, is_down, 0.6);
            });
            full.textures_delta.clear();
            out
        };
        assert_eq!(run_frame(1.0, true), (0.0, false));
        let (p_mid, f_mid) = run_frame(1.3, true);
        assert!((p_mid - 0.5).abs() < 1e-3, "expected ~0.5 progress, got {p_mid}");
        assert!(!f_mid);
        let (p_end, f_end) = run_frame(1.65, true);
        assert_eq!(p_end, 1.0);
        assert!(f_end, "must fire once at >= 0.6s");
        assert_eq!(run_frame(2.0, true), (1.0, false));
        assert_eq!(run_frame(2.1, false), (0.0, false));
    }
}
