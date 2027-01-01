//! Minimal monochrome vector icons drawn directly with `egui::Painter`.
//!
//! Zero external crates, zero embedded bitmaps, and zero hardcoded colors:
//! callers always pass theme-derived colors from `theme.rs`.

use core_ipc::EventKind;

/// Compact icon set used across bottom nav, toolbar, metric pills, Inspector
/// action tiles, and privacy/network/event indicators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Monitor,
    Apps,
    Customize,
    Events,
    Live,
    Pause,
    Pin,
    Shield,
    Grid,
    Cpu,
    Memory,
    Gpu,
    Disk,
    Net,
    Processes,
    Temp,
    EndTask,
    Tree,
    Ban,
    Camera,
    Mic,
    Location,
    Flame,
    Warning,
    Globe,
    Bolt,
    PlusOne,
    Refresh,
}

/// Shared symbol + theme color pair for an [`EventKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventBadge {
    pub icon: Icon,
    pub color: egui::Color32,
}

/// Maps an [`EventKind`] to its monochrome indicator icon.
pub fn event_icon(kind: EventKind) -> Icon {
    match kind {
        EventKind::WebcamAccess => Icon::Camera,
        EventKind::MicrophoneAccess => Icon::Mic,
        EventKind::LocationAccess => Icon::Location,
        EventKind::NewConnection => Icon::Globe,
        EventKind::CriticalTemp => Icon::Flame,
        EventKind::FirewallBlock => Icon::Shield,
        EventKind::ManualPin => Icon::Pin,
        EventKind::ResourceSpike => Icon::Bolt,
        EventKind::UnsignedLaunch => Icon::Warning,
        EventKind::AppLaunchSummary => Icon::Processes,
        EventKind::NewAppLaunched => Icon::PlusOne,
        EventKind::AppUpdated => Icon::Refresh,
        EventKind::DriverServiceChange => Icon::Cpu,
        EventKind::HostsFileEdit
        | EventKind::StartupEntryEdit
        | EventKind::BrowserExtensionChange => Icon::Ban,
    }
}

/// Single shared source of truth mapping every [`EventKind`] to its vector
/// icon and theme-derived color across graph markers, hover tooltips, toasts,
/// the Events list, and Inspector activity rows.
pub fn event_badge(theme: &crate::theme::Theme, kind: EventKind) -> EventBadge {
    let color = match kind {
        EventKind::AppLaunchSummary => theme.chart.processes,
        EventKind::NewAppLaunched | EventKind::NewConnection => theme.chart.net_down,
        EventKind::UnsignedLaunch | EventKind::ResourceSpike => theme.chart.med_a,
        EventKind::AppUpdated => theme.chart.cpu,
        EventKind::DriverServiceChange => theme.chart.memory,
        EventKind::ManualPin => theme.palette.accent,
        EventKind::CriticalTemp | EventKind::FirewallBlock => theme.palette.danger,
        EventKind::WebcamAccess
        | EventKind::MicrophoneAccess
        | EventKind::LocationAccess
        | EventKind::HostsFileEdit
        | EventKind::StartupEntryEdit
        | EventKind::BrowserExtensionChange => theme.chart.high_a,
    };
    EventBadge {
        icon: event_icon(kind),
        color,
    }
}

/// Paints a compact circular badge containing the event's shared vector icon.
/// Used on graph markers and in the Events list so symbols stay identical.
pub fn paint_event_marker(
    painter: &egui::Painter,
    center: egui::Pos2,
    radius: f32,
    theme: &crate::theme::Theme,
    kind: EventKind,
) {
    let badge = event_badge(theme, kind);
    painter.circle_filled(center, radius, theme.palette.tokens.card);
    painter.circle_filled(center, radius, badge.color.gamma_multiply(0.16));
    painter.circle_stroke(center, radius, egui::Stroke::new(1.15, badge.color));
    let icon_side = (radius * 1.32).max(6.0);
    let icon_rect = egui::Rect::from_center_size(center, egui::vec2(icon_side, icon_side));
    paint_icon(painter, icon_rect, badge.icon, badge.color, 1.15);
}

/// Paints a crisp monochrome vector icon centered inside `rect`.
pub fn paint_icon(
    painter: &egui::Painter,
    rect: egui::Rect,
    icon: Icon,
    color: egui::Color32,
    stroke_w: f32,
) {
    let side = rect.width().min(rect.height()).max(6.0);
    let sq = egui::Rect::from_center_size(rect.center(), egui::vec2(side, side));
    let pt = |x: f32, y: f32| egui::pos2(sq.min.x + x * side, sq.min.y + y * side);
    let stroke = egui::Stroke::new(stroke_w.max(1.0), color);

    match icon {
        Icon::Monitor => {
            let screen = egui::Rect::from_min_max(pt(0.10, 0.16), pt(0.90, 0.70));
            painter.rect_stroke(screen, egui::CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
            painter.line_segment([pt(0.50, 0.70), pt(0.50, 0.85)], stroke);
            painter.line_segment([pt(0.30, 0.85), pt(0.70, 0.85)], stroke);
        }
        Icon::Apps => {
            for (x0, y0) in [(0.14, 0.14), (0.56, 0.14), (0.14, 0.56), (0.56, 0.56)] {
                let tile = egui::Rect::from_min_max(pt(x0, y0), pt(x0 + 0.30, y0 + 0.30));
                painter.rect_stroke(tile, egui::CornerRadius::same(1), stroke, egui::StrokeKind::Inside);
            }
        }
        Icon::Customize => {
            painter.line_segment([pt(0.12, 0.32), pt(0.88, 0.32)], stroke);
            painter.circle_filled(pt(0.34, 0.32), side * 0.11, color);
            painter.line_segment([pt(0.12, 0.68), pt(0.88, 0.68)], stroke);
            painter.circle_filled(pt(0.66, 0.68), side * 0.11, color);
        }
        Icon::Events => {
            let bell = vec![
                pt(0.20, 0.72),
                pt(0.26, 0.42),
                pt(0.36, 0.22),
                pt(0.50, 0.16),
                pt(0.64, 0.22),
                pt(0.74, 0.42),
                pt(0.80, 0.72),
            ];
            painter.add(egui::Shape::line(bell, stroke));
            painter.line_segment([pt(0.14, 0.72), pt(0.86, 0.72)], stroke);
            painter.circle_filled(pt(0.50, 0.84), side * 0.08, color);
        }
        Icon::Live => {
            let tri = vec![pt(0.26, 0.18), pt(0.82, 0.50), pt(0.26, 0.82)];
            painter.add(egui::Shape::convex_polygon(tri, color, egui::Stroke::NONE));
        }
        Icon::Pause => {
            let l = egui::Rect::from_min_max(pt(0.24, 0.18), pt(0.42, 0.82));
            let r = egui::Rect::from_min_max(pt(0.58, 0.18), pt(0.76, 0.82));
            painter.rect_filled(l, egui::CornerRadius::same(1), color);
            painter.rect_filled(r, egui::CornerRadius::same(1), color);
        }
        Icon::Pin => {
            painter.line_segment([pt(0.32, 0.16), pt(0.68, 0.16)], stroke);
            painter.line_segment([pt(0.38, 0.16), pt(0.32, 0.52)], stroke);
            painter.line_segment([pt(0.62, 0.16), pt(0.68, 0.52)], stroke);
            painter.line_segment([pt(0.22, 0.52), pt(0.78, 0.52)], stroke);
            painter.line_segment([pt(0.50, 0.52), pt(0.50, 0.88)], stroke);
        }
        Icon::Shield => {
            let outline = vec![
                pt(0.50, 0.12),
                pt(0.82, 0.24),
                pt(0.78, 0.56),
                pt(0.50, 0.88),
                pt(0.22, 0.56),
                pt(0.18, 0.24),
            ];
            painter.add(egui::Shape::closed_line(outline, stroke));
        }
        Icon::Grid => {
            for (x0, y0) in [(0.16, 0.16), (0.56, 0.16), (0.16, 0.56), (0.56, 0.56)] {
                let tile = egui::Rect::from_min_max(pt(x0, y0), pt(x0 + 0.26, y0 + 0.26));
                painter.rect_filled(tile, egui::CornerRadius::same(1), color);
            }
        }
        Icon::Cpu => {
            let body = egui::Rect::from_min_max(pt(0.26, 0.26), pt(0.74, 0.74));
            painter.rect_stroke(body, egui::CornerRadius::same(1), stroke, egui::StrokeKind::Inside);
            for t in [0.38, 0.62] {
                painter.line_segment([pt(t, 0.10), pt(t, 0.26)], stroke);
                painter.line_segment([pt(t, 0.74), pt(t, 0.90)], stroke);
                painter.line_segment([pt(0.10, t), pt(0.26, t)], stroke);
                painter.line_segment([pt(0.74, t), pt(0.90, t)], stroke);
            }
        }
        Icon::Memory => {
            let body = egui::Rect::from_min_max(pt(0.10, 0.30), pt(0.90, 0.68));
            painter.rect_stroke(body, egui::CornerRadius::same(1), stroke, egui::StrokeKind::Inside);
            for x in [0.30, 0.50, 0.70] {
                painter.line_segment([pt(x, 0.68), pt(x, 0.84)], stroke);
            }
        }
        Icon::Gpu => {
            let body = egui::Rect::from_min_max(pt(0.10, 0.24), pt(0.90, 0.72));
            painter.rect_stroke(body, egui::CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
            painter.circle_stroke(pt(0.35, 0.48), side * 0.12, stroke);
            painter.circle_stroke(pt(0.67, 0.48), side * 0.12, stroke);
        }
        Icon::Disk => {
            let body = egui::Rect::from_min_max(pt(0.14, 0.20), pt(0.86, 0.80));
            painter.rect_stroke(body, egui::CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
            painter.line_segment([pt(0.14, 0.60), pt(0.86, 0.60)], stroke);
            painter.circle_filled(pt(0.70, 0.70), side * 0.055, color);
        }
        Icon::Net => {
            // Down arrow left, up arrow right.
            painter.line_segment([pt(0.32, 0.20), pt(0.32, 0.80)], stroke);
            painter.line_segment([pt(0.18, 0.64), pt(0.32, 0.80)], stroke);
            painter.line_segment([pt(0.46, 0.64), pt(0.32, 0.80)], stroke);
            painter.line_segment([pt(0.68, 0.80), pt(0.68, 0.20)], stroke);
            painter.line_segment([pt(0.54, 0.36), pt(0.68, 0.20)], stroke);
            painter.line_segment([pt(0.82, 0.36), pt(0.68, 0.20)], stroke);
        }
        Icon::Processes => {
            for y in [0.28, 0.50, 0.72] {
                painter.line_segment([pt(0.16, y), pt(0.84, y)], stroke);
            }
        }
        Icon::Temp => {
            painter.line_segment([pt(0.50, 0.14), pt(0.50, 0.62)], stroke);
            painter.circle_filled(pt(0.50, 0.74), side * 0.16, color);
        }
        Icon::EndTask => {
            painter.line_segment([pt(0.24, 0.24), pt(0.76, 0.76)], stroke);
            painter.line_segment([pt(0.76, 0.24), pt(0.24, 0.76)], stroke);
        }
        Icon::Tree => {
            painter.circle_filled(pt(0.26, 0.22), side * 0.09, color);
            painter.line_segment([pt(0.26, 0.31), pt(0.26, 0.74)], stroke);
            painter.line_segment([pt(0.26, 0.50), pt(0.66, 0.50)], stroke);
            painter.line_segment([pt(0.26, 0.74), pt(0.66, 0.74)], stroke);
            painter.circle_filled(pt(0.74, 0.50), side * 0.08, color);
            painter.circle_filled(pt(0.74, 0.74), side * 0.08, color);
        }
        Icon::Ban => {
            painter.circle_stroke(pt(0.50, 0.50), side * 0.35, stroke);
            painter.line_segment([pt(0.26, 0.74), pt(0.74, 0.26)], stroke);
        }
        Icon::Camera => {
            let body = egui::Rect::from_min_max(pt(0.12, 0.28), pt(0.88, 0.78));
            painter.rect_stroke(body, egui::CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
            painter.line_segment([pt(0.36, 0.28), pt(0.42, 0.18)], stroke);
            painter.line_segment([pt(0.42, 0.18), pt(0.58, 0.18)], stroke);
            painter.line_segment([pt(0.58, 0.18), pt(0.64, 0.28)], stroke);
            painter.circle_stroke(pt(0.50, 0.53), side * 0.13, stroke);
        }
        Icon::Mic => {
            let cap = egui::Rect::from_min_max(pt(0.36, 0.12), pt(0.64, 0.54));
            painter.rect_stroke(cap, egui::CornerRadius::same(4), stroke, egui::StrokeKind::Inside);
            let cradle = vec![
                pt(0.22, 0.44),
                pt(0.26, 0.62),
                pt(0.40, 0.72),
                pt(0.60, 0.72),
                pt(0.74, 0.62),
                pt(0.78, 0.44),
            ];
            painter.add(egui::Shape::line(cradle, stroke));
            painter.line_segment([pt(0.50, 0.72), pt(0.50, 0.88)], stroke);
            painter.line_segment([pt(0.34, 0.88), pt(0.66, 0.88)], stroke);
        }
        Icon::Location => {
            let pin = vec![
                pt(0.50, 0.88),
                pt(0.24, 0.52),
                pt(0.24, 0.34),
                pt(0.34, 0.18),
                pt(0.50, 0.14),
                pt(0.66, 0.18),
                pt(0.76, 0.34),
                pt(0.76, 0.52),
            ];
            painter.add(egui::Shape::closed_line(pin, stroke));
            painter.circle_filled(pt(0.50, 0.38), side * 0.10, color);
        }
        Icon::Flame => {
            let outer = vec![
                pt(0.50, 0.10),
                pt(0.72, 0.36),
                pt(0.80, 0.58),
                pt(0.70, 0.82),
                pt(0.50, 0.90),
                pt(0.30, 0.82),
                pt(0.20, 0.58),
                pt(0.28, 0.38),
                pt(0.40, 0.48),
            ];
            painter.add(egui::Shape::closed_line(outer, stroke));
            let inner = vec![
                pt(0.50, 0.52),
                pt(0.60, 0.68),
                pt(0.50, 0.80),
                pt(0.40, 0.68),
            ];
            painter.add(egui::Shape::convex_polygon(inner, color, egui::Stroke::NONE));
        }
        Icon::Warning => {
            let tri = vec![pt(0.50, 0.14), pt(0.88, 0.84), pt(0.12, 0.84)];
            painter.add(egui::Shape::closed_line(tri, stroke));
            painter.line_segment([pt(0.50, 0.40), pt(0.50, 0.62)], stroke);
            painter.circle_filled(pt(0.50, 0.74), side * 0.06, color);
        }
        Icon::Globe => {
            painter.circle_stroke(pt(0.50, 0.50), side * 0.36, stroke);
            painter.line_segment([pt(0.14, 0.50), pt(0.86, 0.50)], stroke);
            let left_arc = vec![
                pt(0.50, 0.14),
                pt(0.34, 0.34),
                pt(0.34, 0.66),
                pt(0.50, 0.86),
            ];
            let right_arc = vec![
                pt(0.50, 0.14),
                pt(0.66, 0.34),
                pt(0.66, 0.66),
                pt(0.50, 0.86),
            ];
            painter.add(egui::Shape::line(left_arc, stroke));
            painter.add(egui::Shape::line(right_arc, stroke));
        }
        Icon::Bolt => {
            let bolt = vec![
                pt(0.58, 0.12),
                pt(0.24, 0.54),
                pt(0.50, 0.54),
                pt(0.42, 0.88),
                pt(0.76, 0.44),
                pt(0.50, 0.44),
            ];
            painter.add(egui::Shape::convex_polygon(bolt, color, egui::Stroke::NONE));
        }
        Icon::PlusOne => {
            // Crisp "+1" badge for new app launch counts.
            painter.line_segment([pt(0.16, 0.50), pt(0.46, 0.50)], stroke);
            painter.line_segment([pt(0.31, 0.35), pt(0.31, 0.65)], stroke);
            painter.line_segment([pt(0.60, 0.32), pt(0.72, 0.24)], stroke);
            painter.line_segment([pt(0.72, 0.24), pt(0.72, 0.76)], stroke);
            painter.line_segment([pt(0.58, 0.76), pt(0.86, 0.76)], stroke);
        }
        Icon::Refresh => {
            // Circular arrow for app updates.
            let arc = vec![
                pt(0.76, 0.34),
                pt(0.64, 0.18),
                pt(0.44, 0.16),
                pt(0.24, 0.28),
                pt(0.18, 0.50),
                pt(0.26, 0.72),
                pt(0.48, 0.84),
                pt(0.70, 0.76),
                pt(0.80, 0.58),
            ];
            painter.add(egui::Shape::line(arc, stroke));
            painter.line_segment([pt(0.60, 0.36), pt(0.78, 0.36)], stroke);
            painter.line_segment([pt(0.78, 0.18), pt(0.78, 0.36)], stroke);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_renders_without_panicking() {
        let all = [
            Icon::Monitor,
            Icon::Apps,
            Icon::Customize,
            Icon::Events,
            Icon::Live,
            Icon::Pause,
            Icon::Pin,
            Icon::Shield,
            Icon::Grid,
            Icon::Cpu,
            Icon::Memory,
            Icon::Gpu,
            Icon::Disk,
            Icon::Net,
            Icon::Processes,
            Icon::Temp,
            Icon::EndTask,
            Icon::Tree,
            Icon::Ban,
            Icon::Camera,
            Icon::Mic,
            Icon::Location,
            Icon::Flame,
            Icon::Warning,
            Icon::Globe,
            Icon::Bolt,
            Icon::PlusOne,
            Icon::Refresh,
        ];
        let theme = crate::theme::Theme::from_index(0);
        let ctx = egui::Context::default();
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                for icon in all {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
                    paint_icon(ui.painter(), r, icon, egui::Color32::WHITE, 1.3);
                }
                let (m, _) = ui.allocate_exact_size(egui::vec2(20.0, 20.0), egui::Sense::hover());
                paint_event_marker(ui.painter(), m.center(), 8.0, &theme, EventKind::CriticalTemp);
            });
        });
        let shapes = ctx.tessellate(out.shapes, out.pixels_per_point);
        out.textures_delta.clear();
        assert!(!shapes.is_empty());
    }

    #[test]
    fn event_badge_maps_distinct_symbols_and_theme_colors() {
        let theme = crate::theme::Theme::from_index(0);
        assert_eq!(event_badge(&theme, EventKind::AppLaunchSummary).icon, Icon::Processes);
        assert_eq!(event_badge(&theme, EventKind::NewAppLaunched).icon, Icon::PlusOne);
        assert_eq!(event_badge(&theme, EventKind::NewAppLaunched).color, theme.chart.net_down);
        assert_eq!(event_badge(&theme, EventKind::AppUpdated).icon, Icon::Refresh);
        assert_eq!(event_badge(&theme, EventKind::AppUpdated).color, theme.chart.cpu);
        assert_eq!(event_badge(&theme, EventKind::DriverServiceChange).icon, Icon::Cpu);
        assert_eq!(event_badge(&theme, EventKind::DriverServiceChange).color, theme.chart.memory);
        assert_eq!(event_badge(&theme, EventKind::CriticalTemp).icon, Icon::Flame);
        assert_eq!(event_badge(&theme, EventKind::UnsignedLaunch).icon, Icon::Warning);
        assert_eq!(event_badge(&theme, EventKind::NewConnection).icon, Icon::Globe);
        assert_eq!(event_badge(&theme, EventKind::ResourceSpike).icon, Icon::Bolt);
        assert_eq!(event_badge(&theme, EventKind::FirewallBlock).icon, Icon::Shield);
        assert_eq!(event_badge(&theme, EventKind::ManualPin).icon, Icon::Pin);
        assert_eq!(event_badge(&theme, EventKind::WebcamAccess).icon, Icon::Camera);
        assert_eq!(event_badge(&theme, EventKind::MicrophoneAccess).icon, Icon::Mic);
        assert_eq!(event_badge(&theme, EventKind::LocationAccess).icon, Icon::Location);
        assert_eq!(event_badge(&theme, EventKind::AppUpdated).icon, Icon::Refresh);
        assert_eq!(event_badge(&theme, EventKind::CriticalTemp).color, theme.palette.danger);
        assert_eq!(event_badge(&theme, EventKind::NewConnection).color, theme.chart.net_down);
    }
}
