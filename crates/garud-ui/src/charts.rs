//! Custom `egui::Painter` + `egui::Mesh` animated gradient charts,
//! dual-track feathered heat-zone ramps, floating `Order::Tooltip` readouts,
//! click-to-pause graph inspection (`Order::Foreground`), and Bento Grid layout.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use core_ipc::{EventPin, PeakTask, ProcessRecord, TelemetryFrame};

use crate::lanes::{
    collect_visible_pins, compact_event_line, format_local_clock,
    local_offset_seconds, plain_event_tooltip, short_gpu_label, EventFilter,
    MetricTab, Range, TelemetrySeries,
};
use crate::motion;
use crate::process_table::{paint_app_badge_sized, process_name, ProcessKey};
use crate::theme::{ChartScale, DashboardGrid, Theme, UiConfig};

/// Shared control height for the timeline scrubber strip and adjacent toolbar pills.
pub(crate) const TIMELINE_BAR_HEIGHT: f32 = 28.0;

#[derive(Debug, Clone, Copy, PartialEq)]
enum ScrubDragMode {
    Pan { grab_offset_s: f64, span_s: f64 },
    ResizeLeft { fixed_end_s: f64 },
    ResizeRight { fixed_start_s: f64 },
}

/// Formats a duration in seconds compactly for scrubber tooltips and custom range pills.
pub(crate) fn format_duration_compact(secs: f64) -> String {
    let total = secs.round().max(1.0) as i64;
    if total < 60 {
        format!("{total}s")
    } else if total < 3600 {
        let m = total / 60;
        let s = total % 60;
        if s == 0 {
            format!("{m}m")
        } else {
            format!("{m}m {s}s")
        }
    } else if total < 86_400 {
        let h = total / 3600;
        let m = (total % 3600) / 60;
        if m == 0 {
            format!("{h}h")
        } else {
            format!("{h}h {m}m")
        }
    } else {
        let d = total / 86_400;
        let h = (total % 86_400) / 3600;
        if h == 0 {
            format!("{d}d")
        } else {
            format!("{d}d {h}h")
        }
    }
}

/// Formats X-axis clock ticks so short ranges include seconds and adjacent
/// duplicate labels (e.g. `15:49  15:50  15:50`) are omitted cleanly.
fn build_distinct_axis_ticks(
    x_min: f64,
    span_x: f64,
    tick_fracs: &[(f32, egui::Align2)],
    show_seconds: bool,
) -> Vec<(f32, egui::Align2, String)> {
    let use_secs = show_seconds || span_x < 120.0;
    let mut out: Vec<(f32, egui::Align2, String)> = Vec::with_capacity(tick_fracs.len());
    for &(frac, align) in tick_fracs {
        let x_val = x_min + span_x * frac as f64;
        let label = format_local_clock(x_val, use_secs);
        if out.last().is_some_and(|(_, _, prev)| prev == &label) {
            continue;
        }
        out.push((frac, align, label));
    }
    out
}

/// Selects the smallest clock-friendly tick interval (in seconds) that keeps
/// adjacent ticks separated by at least `~26 px`.
fn choose_tick_step_sec(span_sec: f64, width_px: f32) -> f64 {
    const CANDIDATES: [f64; 15] = [
        10.0, 15.0, 30.0, 60.0, 120.0, 300.0, 600.0, 900.0, 1800.0, 3600.0, 7200.0, 14_400.0,
        21_600.0, 43_200.0, 86_400.0,
    ];
    let min_step = span_sec * (26.0 / f64::from(width_px.max(1.0)));
    CANDIDATES
        .iter()
        .copied()
        .find(|&step| step >= min_step)
        .unwrap_or(86_400.0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BentoKind {
    Cpu,
    Memory,
    Gpu(Option<usize>),
    Disk,
    Net,
    Events,
}

#[derive(Debug, Clone)]
pub struct PinnedChartHover {
    pub kind: BentoKind,
    pub timestamp_sec: f64,
    pub anchor: egui::Pos2,
}

#[derive(Debug, Clone, Copy)]
pub struct HeatRamp {
    pub warn: f64,
    pub hot: f64,
    pub med: egui::Color32,
    pub high: egui::Color32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CurveStyle {
    /// Single-series & compound Series A: ~26% feathered vertical Mesh fill + 1.8 px solid stroke.
    PrimaryFill,
    /// Compound Series B: crisp 1.5 px solid line + subtle ~6% vertical Mesh fill.
    SecondarySolid,
    /// Calm background/auxiliary series (Processes count, Standby): soft fill/thin solid line, no heat shift.
    CalmFill,
    CalmSolid,
}

struct CurveSeries<'a> {
    label: &'a str,
    color: egui::Color32,
    style: CurveStyle,
    heat_ramp: Option<HeatRamp>,
    points: Vec<(f64, f64)>,
}

#[derive(Clone)]
struct GroupedPeakTask {
    name: String,
    count: usize,
    value: f64,
    pid: u32,
    image_path: String,
    live_key: Option<ProcessKey>,
}

struct HoverTipData {
    kind: BentoKind,
    anchor_px: egui::Pos2,
    clock: String,
    readings: Vec<(egui::Color32, String)>,
    events: Vec<(core_ipc::EventKind, String)>,
    peaks: Vec<GroupedPeakTask>,
}

/// Renders either the no-scroll Bento Grid (`All`) or the spacious hero chart
/// for a focused metric tab, plus the compact range menu, pause pill, and overview strip.
#[allow(clippy::too_many_arguments)]
pub fn render_dashboard(
    ui: &mut egui::Ui,
    theme: &Theme,
    config: &UiConfig,
    tab: MetricTab,
    series: &TelemetrySeries,
    events: &[EventPin],
    processes: &[ProcessRecord],
    icon_textures: &HashMap<String, Option<egui::TextureHandle>>,
    latest_snapshot: Option<&TelemetryFrame>,
    range: &mut Range,
    custom_window_sec: &mut Option<f64>,
    event_filter: &mut EventFilter,
    last_sample_at: Option<Instant>,
    paused: bool,
    online: bool,
    loading_history: bool,
    deep_zoom: &mut bool,
    zoomed: &mut bool,
    reset_zoom: &mut bool,
    hover_x: &mut Option<f64>,
    chart_frozen_ms: &mut Option<i64>,
    chart_view_end_ms: &mut Option<i64>,
    pinned_hover: &mut Option<PinnedChartHover>,
    select_process: &mut Option<ProcessKey>,
    delete_pin: &mut Option<(i64, String)>,
) -> bool {
    let mut range_changed = false;
    let active_window_sec = custom_window_sec
        .map(|s| s.round() as i64)
        .unwrap_or_else(|| range.seconds())
        .max(5);
    let effective_view_end = (*chart_view_end_ms).or(*chart_frozen_ms);
    let frames = series.frames_for_window_until(*range, active_window_sec, effective_view_end);

    if loading_history && !series.has_history_for(*range) {
        theme.card_frame(egui::Margin::same(14)).show(ui, |ui| {
            ui.label(
                egui::RichText::new("Loading history…")
                    .size(12.5)
                    .color(theme.palette.text_secondary),
            );
            ui.add_space(6.0);
            motion::skeleton_lines(ui, theme, 3);
        });
        return false;
    }

    if frames.is_empty() {
        theme.card_frame(egui::Margin::same(14)).show(ui, |ui| {
            ui.label(
                egui::RichText::new("Waiting for the first sample…")
                    .size(13.0)
                    .color(theme.palette.text_secondary),
            );
        });
        return false;
    }

    if tab != MetricTab::All && *deep_zoom {
        let changed = crate::lanes::render_telemetry_area(
            ui,
            theme,
            tab,
            series,
            events,
            latest_snapshot,
            range,
            ui.available_height() < 640.0,
            zoomed,
            reset_zoom,
            loading_history,
            config.show_cpu,
            custom_window_sec,
            chart_frozen_ms,
            pinned_hover,
        );
        ui.horizontal(|ui| {
            if ui.small_button("← Back to smooth hero chart").clicked() {
                *deep_zoom = false;
            }
        });
        return changed;
    }

    let focused = ui.input(|i| i.focused && !i.viewport().minimized.unwrap_or(false));
    let live_glide =
        *range == Range::Live && !paused && online && focused && chart_frozen_ms.is_none();
    let step_sec = (config.sampling_rate.as_ms() as f64 / 1000.0).max(0.25);
    let glide_offset = if live_glide {
        let age = last_sample_at
            .map(|t| t.elapsed().as_secs_f64().clamp(0.0, step_sec))
            .unwrap_or(step_sec);
        // Throttled ~30 fps live glide when active & focused; zero wakeups when idle/paused.
        ui.ctx().request_repaint_after(Duration::from_millis(33));
        (step_sec - age).clamp(0.0, step_sec)
    } else {
        0.0
    };

    let raw_last = frames
        .last()
        .map(|f| f.timestamp_ms as f64 / 1000.0)
        .unwrap_or(0.0);
    // Keep `x_max` pinned to the visible window's right edge (`chart_view_end_ms`),
    // decoupled from the parked playhead (`chart_frozen_ms`), so clicking or dragging
    // a paused marker parks it right where the user placed it without snapping to the edge.
    let x_max = match (*chart_view_end_ms).or(*chart_frozen_ms) {
        Some(end_ms) => (end_ms as f64 / 1000.0).max(raw_last),
        None => raw_last - glide_offset,
    };
    let prev_frozen_before_charts = *chart_frozen_ms;
    let first_sec = frames
        .first()
        .map(|f| f.timestamp_ms as f64 / 1000.0)
        .unwrap_or(x_max - 10.0);
    let x_min = if *range == Range::Live || custom_window_sec.is_some() {
        x_max - active_window_sec as f64
    } else {
        (x_max - active_window_sec as f64).min(first_sec)
    };

    let visible_pins = collect_visible_pins(&frames, events, x_min, raw_last);
    let filtered_pins: Vec<&EventPin> = if tab == MetricTab::Processes {
        visible_pins
            .iter()
            .copied()
            .filter(|pin| event_filter.matches(pin.kind))
            .collect()
    } else {
        visible_pins.clone()
    };

    let mut next_hover_x: Option<f64> = None;
    let mut hover_tip: Option<HoverTipData> = None;

    match tab {
        MetricTab::All => {
            let mut enabled = Vec::new();
            for id in &config.card_order {
                match id.as_str() {
                    "cpu" if config.show_cpu => enabled.push(BentoKind::Cpu),
                    "memory" if config.show_memory => enabled.push(BentoKind::Memory),
                    "gpu" if config.show_gpu => enabled.push(BentoKind::Gpu(None)),
                    "disk" if config.show_disk => enabled.push(BentoKind::Disk),
                    "net" if config.show_net => enabled.push(BentoKind::Net),
                    "events" if config.show_events => enabled.push(BentoKind::Events),
                    _ => {}
                }
            }
            if enabled.is_empty() {
                enabled.push(BentoKind::Cpu);
            }

            let avail_w = ui.available_width();
            let cols = match config.grid_layout {
                DashboardGrid::Grid2x2 => {
                    if avail_w >= 800.0 {
                        2
                    } else {
                        1
                    }
                }
                DashboardGrid::Grid3x2 => {
                    if avail_w >= 1280.0 {
                        3
                    } else if avail_w >= 800.0 {
                        2
                    } else {
                        1
                    }
                }
            };
            let rows = enabled.len().div_ceil(cols).max(1);
            let gap = crate::theme::space::SM;
            let split_frac = (f32::from(crate::theme::clamp_monitor_split_pct(
                config.monitor_split_pct,
            )) / 100.0)
                .clamp(0.25, 0.72);
            let max_total = (ui.available_height() - 150.0).max(240.0);
            let total_bento_h = (ui.available_height() * split_frac).clamp(200.0, max_total);
            let card_h = if cols == 1 {
                128.0
            } else {
                ((total_bento_h - gap * (rows.saturating_sub(1) as f32)) / rows as f32)
                    .clamp(108.0, 290.0)
            };
            let card_w = ((avail_w - gap * (cols.saturating_sub(1) as f32)) / cols as f32)
                .floor()
                .max(120.0)
                .min(avail_w.max(120.0));

            for chunk in enabled.chunks(cols) {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for &kind in chunk {
                        let (hovered, tip) = ui
                            .allocate_ui_with_layout(
                                egui::vec2(card_w, card_h),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.set_max_width(card_w);
                                    render_bento_card(
                                        ui,
                                        theme,
                                        config,
                                        kind,
                                        card_w,
                                        card_h,
                                        true,
                                        &frames,
                                        &visible_pins,
                                        processes,
                                        event_filter,
                                        x_min,
                                        x_max,
                                        *range,
                                        last_sample_at,
                                        live_glide,
                                        *hover_x,
                                        chart_frozen_ms,
                                        pinned_hover,
                                        select_process,
                                        delete_pin,
                                    )
                                },
                            )
                            .inner;
                        if hovered.is_some() {
                            next_hover_x = hovered;
                        }
                        if tip.is_some() {
                            hover_tip = tip;
                        }
                    }
                });
                ui.add_space(gap);
            }
        }
        MetricTab::Temps => {
            render_temps_view(
                ui,
                theme,
                config,
                latest_snapshot,
                &frames,
                x_min,
                x_max,
                paused,
                *range == Range::Live,
                chart_frozen_ms,
            );
            ui.add_space(6.0);
        }
        MetricTab::Power => {
            render_power_view(
                ui,
                theme,
                latest_snapshot,
                &frames,
                x_min,
                x_max,
                paused,
                *range == Range::Live,
                chart_frozen_ms,
            );
            ui.add_space(6.0);
        }
        MetricTab::Cpu => {
            let cpu_mode_id = egui::Id::unique("garud_cpu_view_mode");
            let mut cpu_mode = ui
                .ctx()
                .data(|d| d.get_temp::<CpuViewMode>(cpu_mode_id))
                .unwrap_or(CpuViewMode::Overall);
            if cpu_mode == CpuViewMode::PerCore {
                render_cpu_per_core_view(
                    ui,
                    theme,
                    config,
                    &mut cpu_mode,
                    latest_snapshot,
                    &frames,
                    x_min,
                    x_max,
                    paused,
                    *range == Range::Live,
                    chart_frozen_ms,
                );
                ui.ctx().data_mut(|d| d.insert_temp(cpu_mode_id, cpu_mode));
                ui.add_space(6.0);
            } else {
                let split_frac = (f32::from(crate::theme::clamp_monitor_split_pct(
                    config.monitor_split_pct,
                )) / 100.0)
                    .clamp(0.25, 0.72);
                let max_hero = (ui.available_height() - 165.0).max(185.0);
                let hero_h = (ui.available_height() * split_frac).clamp(150.0, max_hero);
                let hero_w = ui.available_width();
                let (hovered, tip) = render_bento_card(
                    ui,
                    theme,
                    config,
                    BentoKind::Cpu,
                    hero_w,
                    hero_h,
                    false,
                    &frames,
                    &filtered_pins,
                    processes,
                    event_filter,
                    x_min,
                    x_max,
                    *range,
                    last_sample_at,
                    live_glide,
                    *hover_x,
                    chart_frozen_ms,
                    pinned_hover,
                    select_process,
                    delete_pin,
                );
                next_hover_x = hovered;
                hover_tip = tip;
                ui.add_space(6.0);
            }
        }
        focused_tab => {
            let kind = match focused_tab {
                MetricTab::Cpu | MetricTab::All | MetricTab::Temps | MetricTab::Power => BentoKind::Cpu,
                MetricTab::Memory => BentoKind::Memory,
                MetricTab::Gpu => BentoKind::Gpu(None),
                MetricTab::GpuAdapter(idx) => BentoKind::Gpu(Some(idx)),
                MetricTab::Disk => BentoKind::Disk,
                MetricTab::Net => BentoKind::Net,
                MetricTab::Processes => BentoKind::Events,
            };
            let split_frac = (f32::from(crate::theme::clamp_monitor_split_pct(
                config.monitor_split_pct,
            )) / 100.0)
                .clamp(0.25, 0.72);
            let max_hero = (ui.available_height() - 165.0).max(185.0);
            let hero_h = (ui.available_height() * split_frac).clamp(150.0, max_hero);
            let hero_w = ui.available_width();
            let (hovered, tip) = render_bento_card(
                ui,
                theme,
                config,
                kind,
                hero_w,
                hero_h,
                false,
                &frames,
                &filtered_pins,
                processes,
                event_filter,
                x_min,
                x_max,
                *range,
                last_sample_at,
                live_glide,
                *hover_x,
                chart_frozen_ms,
                pinned_hover,
                select_process,
                delete_pin,
            );
            next_hover_x = hovered;
            hover_tip = tip;
            ui.add_space(6.0);
        }
    }

    *hover_x = next_hover_x;

    // If a chart click froze playback (or moved from live to paused), lock the
    // visible window's right edge so the marker stays right where clicked instead
    // of truncating the chart and snapping to the right edge.
    if prev_frozen_before_charts.is_none()
        && chart_frozen_ms.is_some()
        && chart_view_end_ms.is_none()
    {
        *chart_view_end_ms = Some((x_max * 1000.0).round() as i64);
    }

    // Esc unfreezes graph playback, clears custom handle resize, and closes pinned popup cleanly.
    if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
        *pinned_hover = None;
        *chart_frozen_ms = None;
        *chart_view_end_ms = None;
        *custom_window_sec = None;
    }

    // Compact range selector + Paused Jump-to-Live pill + Box Zoom + time mini-map scrubber.
    let range_label = match *custom_window_sec {
        Some(secs) => format_duration_compact(secs),
        None => range.label().to_string(),
    };
    let needed_ctrl_w = 104.0
        + if chart_frozen_ms.is_some() { 215.0 } else { 0.0 }
        + if tab != MetricTab::All { 92.0 } else { 0.0 };
    let stack_timeline = ui.available_width() < needed_ctrl_w + 250.0;
    let mini_frames = series.minimap_frames(*range);
    let is_live_edge = chart_frozen_ms.is_none() && chart_view_end_ms.is_none();

    #[allow(clippy::too_many_arguments)]
    fn draw_timeline_controls(
        ui: &mut egui::Ui,
        theme: &Theme,
        tab: MetricTab,
        range: &mut Range,
        range_label: &str,
        custom_window_sec: &mut Option<f64>,
        chart_frozen_ms: &mut Option<i64>,
        pinned_hover: &mut Option<PinnedChartHover>,
        deep_zoom: &mut bool,
        range_changed: &mut bool,
    ) {
        ui.spacing_mut().item_spacing.x = 6.0;
        if let Some(chosen) = motion::origin_menu(ui, theme, "range_menu", range_label, |ui| {
            let mut picked = None;
            for candidate in Range::ALL {
                if ui
                    .selectable_label(
                        custom_window_sec.is_none() && *range == candidate,
                        candidate.label(),
                    )
                    .clicked()
                {
                    picked = Some(candidate);
                    ui.close();
                }
            }
            picked
        })
        .flatten()
        {
            *custom_window_sec = None;
            if chosen != *range {
                *range = chosen;
                *range_changed = true;
            }
        }

        if let Some(frozen_ms) = *chart_frozen_ms {
            let clock = format_local_clock(frozen_ms as f64 / 1000.0, *range == Range::Live);
            if ui
                .add(
                    egui::Button::new(
                        egui::RichText::new(format!("Paused ({clock}) · Jump to Live"))
                            .size(12.5)
                            .color(theme.palette.text)
                            .strong(),
                    )
                    .fill(theme.chart.med_a.gamma_multiply(0.24))
                    .stroke(egui::Stroke::new(1.0, theme.chart.med_a.gamma_multiply(0.65)))
                    .corner_radius(egui::CornerRadius::same(12))
                    .min_size(egui::vec2(0.0, TIMELINE_BAR_HEIGHT)),
                )
                .on_hover_text("Resume live chart playback (Esc). Daemon recording never stopped.")
                .clicked()
            {
                *chart_frozen_ms = None;
                *pinned_hover = None;
                *custom_window_sec = None;
            }
        }

        if tab != MetricTab::All
            && ui
                .add(
                    egui::Button::new(
                        egui::RichText::new("Box Zoom")
                            .size(12.5)
                            .color(theme.palette.text_secondary),
                    )
                    .fill(theme.pill_track())
                    .stroke(egui::Stroke::NONE)
                    .corner_radius(egui::CornerRadius::same(12))
                    .min_size(egui::vec2(0.0, TIMELINE_BAR_HEIGHT)),
                )
                .on_hover_text("Switch to box-zoom plot for inspecting spikes")
                .clicked()
        {
            *deep_zoom = true;
        }
    }

    if stack_timeline {
        ui.horizontal_wrapped(|ui| {
            draw_timeline_controls(
                ui,
                theme,
                tab,
                range,
                &range_label,
                custom_window_sec,
                chart_frozen_ms,
                pinned_hover,
                deep_zoom,
                &mut range_changed,
            );
        });
        ui.add_space(6.0);
        render_slim_overview_with_view_end(
            ui,
            theme,
            tab,
            config.show_cpu,
            &mini_frames,
            latest_snapshot,
            (x_min, x_max),
            is_live_edge,
            custom_window_sec,
            chart_frozen_ms,
            chart_view_end_ms,
            pinned_hover,
        );
    } else {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.add_space(13.0);
                ui.horizontal(|ui| {
                    draw_timeline_controls(
                        ui,
                        theme,
                        tab,
                        range,
                        &range_label,
                        custom_window_sec,
                        chart_frozen_ms,
                        pinned_hover,
                        deep_zoom,
                        &mut range_changed,
                    );
                });
            });
            render_slim_overview_with_view_end(
                ui,
                theme,
                tab,
                config.show_cpu,
                &mini_frames,
                latest_snapshot,
                (x_min, x_max),
                is_live_edge,
                custom_window_sec,
                chart_frozen_ms,
                chart_view_end_ms,
                pinned_hover,
            );
        });
    }

    // Floating hover tooltip rendered at `Order::Tooltip` above all neighboring cards & tables.
    if let Some(tip) = hover_tip {
        render_floating_tooltip(ui.ctx(), ui.scope_id(), theme, icon_textures, &tip);
    }

    // Clicked/pinned Peak Tasks card rendered at `Order::Foreground`.
    if let Some(pinned) = pinned_hover.clone() {
        render_pinned_peak_card(
            ui,
            theme,
            &pinned,
            &frames,
            processes,
            icon_textures,
            *range == Range::Live,
            chart_frozen_ms,
            pinned_hover,
            select_process,
        );
    }

    if chart_frozen_ms.is_none() {
        *chart_view_end_ms = None;
    }
    range_changed
}

#[allow(clippy::too_many_arguments)]
fn render_bento_card(
    ui: &mut egui::Ui,
    theme: &Theme,
    config: &UiConfig,
    kind: BentoKind,
    width: f32,
    height: f32,
    compact_card: bool,
    frames: &[&TelemetryFrame],
    pins: &[&EventPin],
    processes: &[ProcessRecord],
    event_filter: &mut EventFilter,
    x_min: f64,
    x_max: f64,
    range: Range,
    last_sample_at: Option<Instant>,
    live_active: bool,
    shared_hover_x: Option<f64>,
    chart_frozen_ms: &mut Option<i64>,
    pinned_hover: &mut Option<PinnedChartHover>,
    select_process: &mut Option<ProcessKey>,
    delete_pin: &mut Option<(i64, String)>,
) -> (Option<f64>, Option<HoverTipData>) {
    let mut hovered_out = None;
    let mut tip_out = None;
    let latest = frames.last().copied();
    let show_seconds = range == Range::Live;

    let spec = build_card_spec(kind, theme, config, frames, pins, latest);
    let guide_85 = if !compact_card && config.heat_zones {
        spec.guide_hot_y
    } else {
        None
    };
    let kpi_color = spec.kpi_color;

    let pad_x = 12.0;
    let pad_top = 8.0;
    let cap_bar = build_capacity_bar(kind, theme, latest);
    let has_vram_hero = !compact_card
        && matches!(
            cap_bar,
            CardCapacityBar::GpuHero {
                vram: Some(_),
                ..
            }
        );
    let pad_bottom = if has_vram_hero { 14.0 } else { 8.0 };
    let inner_w = (width - pad_x * 2.0 - 2.0).max(120.0);
    let inner_h = (height - pad_top - pad_bottom - 2.0).max(86.0);

    let frame_resp = theme
        .card_frame(egui::Margin {
            left: pad_x as i8,
            right: pad_x as i8,
            top: pad_top as i8,
            bottom: pad_bottom as i8,
        })
        .show(ui, |ui| {
            ui.set_min_size(egui::vec2(inner_w, inner_h));
            ui.set_max_size(egui::vec2(inner_w, inner_h));

            // Row 1: title + tiny inline legend dots left, compact tabular KPI right.
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(&spec.title)
                        .size(13.5)
                        .color(theme.palette.text)
                        .strong(),
                );
                if kind == BentoKind::Cpu && !compact_card && inner_w >= 280.0 {
                    ui.add_space(6.0);
                    let cpu_mode_id = egui::Id::unique("garud_cpu_view_mode");
                    let mut cpu_mode = ui
                        .ctx()
                        .data(|d| d.get_temp::<CpuViewMode>(cpu_mode_id))
                        .unwrap_or(CpuViewMode::Overall);
                    motion::segmented_pills(
                        ui,
                        theme,
                        "cpu_view_pills",
                        &mut cpu_mode,
                        &CpuViewMode::ITEMS,
                    );
                    ui.ctx().data_mut(|d| d.insert_temp(cpu_mode_id, cpu_mode));
                }
                if kind == BentoKind::Events && !compact_card && inner_w >= 340.0 {
                    ui.add_space(6.0);
                    motion::segmented_pills(
                        ui,
                        theme,
                        "events_filter_pills",
                        event_filter,
                        &EventFilter::ITEMS,
                    );
                }
                if inner_w >= 255.0 {
                    for curve in &spec.curves {
                        let (r, _) =
                            ui.allocate_exact_size(egui::vec2(7.0, 10.0), egui::Sense::hover());
                        ui.painter().circle_filled(r.center(), 2.8, curve.color);
                        ui.label(
                            egui::RichText::new(curve.label)
                                .size(11.5)
                                .color(theme.palette.text_secondary),
                        );
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let kpi_size = if compact_card {
                        if spec.kpi.len() > 8 {
                            16.5
                        } else {
                            19.5
                        }
                    } else {
                        24.0
                    };
                    if !spec.kpi_parts.is_empty() {
                        let mut job = egui::text::LayoutJob::default();
                        let font = egui::FontId::monospace(kpi_size);
                        for (seg, col) in &spec.kpi_parts {
                            job.append(
                                seg,
                                0.0,
                                egui::TextFormat::simple(font.clone(), *col),
                            );
                        }
                        ui.label(job);
                    } else {
                        ui.label(
                            egui::RichText::new(&spec.kpi)
                                .monospace()
                                .size(kpi_size)
                                .color(kpi_color)
                                .strong(),
                        );
                    }
                });
            });

            if !spec.secondary.is_empty() || !spec.temp_badges.is_empty() {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if !spec.secondary.is_empty() {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&spec.secondary)
                                    .size(11.5)
                                    .color(theme.palette.text_secondary),
                            )
                            .truncate(),
                        );
                    }
                    let temp_size = if compact_card { 14.0 } else { 15.5 };
                    for (idx, (txt, temp_c, thr, base_col)) in spec.temp_badges.iter().enumerate() {
                        if idx > 0 || !spec.secondary.is_empty() {
                            ui.label(
                                egui::RichText::new("·")
                                    .size(11.5)
                                    .color(theme.palette.text_secondary.gamma_multiply(0.65)),
                            );
                        }
                        let col = temp_threshold_color(*temp_c, *thr, *base_col, theme);
                        ui.label(
                            egui::RichText::new(txt)
                                .monospace()
                                .size(temp_size)
                                .color(col)
                                .strong(),
                        );
                    }
                });
            }

            if kind == BentoKind::Events {
                let (h, t) = render_events_card_body(
                    ui,
                    theme,
                    compact_card,
                    &spec,
                    frames,
                    pins,
                    processes,
                    x_min,
                    x_max,
                    show_seconds,
                    last_sample_at,
                    live_active,
                    shared_hover_x,
                    chart_frozen_ms,
                    pinned_hover,
                    select_process,
                    delete_pin,
                );
                hovered_out = h;
                tip_out = t;
                return;
            }

            ui.add_space(4.0);
            let plot_h = ui.available_height().max(42.0);
            let plot_w = ui.available_width().max(80.0);
            let (plot_rect, resp) =
                ui.allocate_exact_size(egui::vec2(plot_w, plot_h), egui::Sense::click());

            let (h, t) = paint_chart_canvas(
                ui,
                theme,
                kind,
                plot_rect,
                &resp,
                frames,
                processes,
                x_min,
                x_max,
                spec.y_min,
                spec.y_max,
                &spec.y_top_lbl,
                &spec.y_bot_lbl,
                &spec.curves,
                spec.pin_markers,
                pins,
                compact_card,
                config.heat_zones,
                guide_85,
                show_seconds,
                last_sample_at,
                live_active,
                shared_hover_x,
                chart_frozen_ms,
                pinned_hover,
            );
            // Subtle idle-time headroom overlay on CPU graph when enabled.
            if kind == BentoKind::Cpu && config.show_idle_overlay && !compact_card {
                if let Some(f) = latest {
                    let idle_pct = (100.0 - f.cpu.usage_percent).clamp(0.0, 100.0);
                    let idle_h =
                        (plot_rect.height() * (idle_pct / 100.0)).clamp(0.0, plot_rect.height());
                    if idle_h > 6.0 {
                        let idle_rect = egui::Rect::from_min_size(
                            plot_rect.min,
                            egui::vec2(plot_rect.width(), idle_h),
                        );
                        ui.painter().rect_filled(
                            idle_rect,
                            egui::CornerRadius::ZERO,
                            theme.palette.text_secondary.gamma_multiply(0.045),
                        );
                        ui.painter().text(
                            egui::pos2(plot_rect.min.x + 6.0, plot_rect.min.y + 4.0),
                            egui::Align2::LEFT_TOP,
                            format!("Idle {idle_pct:.0}%"),
                            egui::FontId::monospace(crate::theme::type_scale::MICRO),
                            theme.palette.text_secondary.gamma_multiply(0.65),
                        );
                    }
                }
            }
            hovered_out = h;
            tip_out = t;
        });

    let card_rect = frame_resp.response.rect;
    theme.paint_card_highlight(ui.painter(), card_rect);
    render_card_capacity_bar(
        ui,
        theme,
        kind,
        card_rect,
        compact_card,
        &cap_bar,
        config.heat_zones,
        live_active,
    );
    (hovered_out, tip_out)
}

#[allow(clippy::too_many_arguments)]
fn render_events_card_body(
    ui: &mut egui::Ui,
    theme: &Theme,
    compact_card: bool,
    spec: &CardSpec<'_>,
    frames: &[&TelemetryFrame],
    pins: &[&EventPin],
    processes: &[ProcessRecord],
    x_min: f64,
    x_max: f64,
    show_seconds: bool,
    last_sample_at: Option<Instant>,
    live_active: bool,
    shared_hover_x: Option<f64>,
    chart_frozen_ms: &mut Option<i64>,
    pinned_hover: &mut Option<PinnedChartHover>,
    select_process: &mut Option<ProcessKey>,
    delete_pin: &mut Option<(i64, String)>,
) -> (Option<f64>, Option<HoverTipData>) {
    if compact_card {
        ui.add_space(4.0);
        let plot_h = ui.available_height().max(32.0);
        let plot_w = ui.available_width().max(80.0);
        let (plot_rect, resp) =
            ui.allocate_exact_size(egui::vec2(plot_w, plot_h), egui::Sense::click());
        paint_chart_canvas(
            ui,
            theme,
            BentoKind::Events,
            plot_rect,
            &resp,
            frames,
            processes,
            x_min,
            x_max,
            spec.y_min,
            spec.y_max,
            &spec.y_top_lbl,
            &spec.y_bot_lbl,
            &spec.curves,
            true,
            pins,
            true,
            false,
            None,
            show_seconds,
            last_sample_at,
            live_active,
            shared_hover_x,
            chart_frozen_ms,
            pinned_hover,
        )
    } else {
        let _ = (delete_pin, select_process);
        ui.add_space(4.0);
        let plot_h = ui.available_height().max(72.0);
        let plot_w = ui.available_width().max(80.0);
        let (plot_rect, resp) =
            ui.allocate_exact_size(egui::vec2(plot_w, plot_h), egui::Sense::click());
        paint_chart_canvas(
            ui,
            theme,
            BentoKind::Events,
            plot_rect,
            &resp,
            frames,
            processes,
            x_min,
            x_max,
            spec.y_min,
            spec.y_max,
            &spec.y_top_lbl,
            &spec.y_bot_lbl,
            &spec.curves,
            true,
            pins,
            false,
            false,
            None,
            show_seconds,
            last_sample_at,
            live_active,
            shared_hover_x,
            chart_frozen_ms,
            pinned_hover,
        )
    }
}

struct CardSpec<'a> {
    title: String,
    kpi: String,
    /// Optional per-segment colored KPI parts (used to color GPU 0 vs GPU 1 distinctly
    /// with a neutral `·` separator instead of painting both in one hue).
    kpi_parts: Vec<(String, egui::Color32)>,
    secondary: String,
    /// `(label, temp_c, threshold_c, base_accent)` rendered larger & gradient-colored.
    temp_badges: Vec<(String, f32, u16, egui::Color32)>,
    y_min: f64,
    y_max: f64,
    y_top_lbl: String,
    y_bot_lbl: String,
    curves: Vec<CurveSeries<'a>>,
    pin_markers: bool,
    guide_hot_y: Option<f64>,
    kpi_color: egui::Color32,
}

fn build_card_spec<'a>(
    kind: BentoKind,
    theme: &Theme,
    config: &UiConfig,
    frames: &[&TelemetryFrame],
    pins: &[&EventPin],
    latest: Option<&TelemetryFrame>,
) -> CardSpec<'a> {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MB: f64 = 1_000_000.0;
    const MBPS: f64 = 1_000_000.0;

    let ramp_a = |warn: f64, hot: f64| {
        Some(HeatRamp {
            warn,
            hot,
            med: theme.chart.med_a,
            high: theme.chart.high_a,
        })
    };
    let ramp_b = |warn: f64, hot: f64| {
        Some(HeatRamp {
            warn,
            hot,
            med: theme.chart.med_b,
            high: theme.chart.high_b,
        })
    };
    let scale = config.chart_scale;

    match kind {
        BentoKind::Cpu => {
            let pts: Vec<(f64, f64)> = frames
                .iter()
                .map(|f| (f.timestamp_ms as f64 / 1000.0, f.cpu.usage_percent as f64))
                .collect();
            let peak = pts.iter().map(|p| p.1).fold(0.0_f64, f64::max);
            let y_max = match scale {
                ChartScale::Full => 100.0,
                ChartScale::Zoomed => (peak * 1.35).clamp(15.0, 100.0),
            };
            let current = latest.map(|f| f.cpu.usage_percent).unwrap_or(0.0);
            let kpi = latest
                .map(|f| format!("{:.1}%", f.cpu.usage_percent))
                .unwrap_or_else(|| "—".to_string());
            let temp_badges = latest
                .and_then(|f| f.cpu.package_temp_c)
                .filter(|t| t.is_finite() && *t > 0.0)
                .map(|t| {
                    vec![(
                        format!("{t:.0}°C"),
                        t,
                        config.notifications.cpu_gpu_temp_c,
                        theme.chart.cpu,
                    )]
                })
                .unwrap_or_default();
            CardSpec {
                title: "CPU".to_string(),
                kpi,
                kpi_parts: Vec::new(),
                secondary: String::new(),
                temp_badges,
                y_min: 0.0,
                y_max,
                y_top_lbl: format!("{y_max:.0}%"),
                y_bot_lbl: "0%".to_string(),
                curves: vec![CurveSeries {
                    label: "Usage",
                    color: theme.chart.cpu,
                    style: CurveStyle::PrimaryFill,
                    heat_ramp: ramp_a(60.0, 85.0),
                    points: pts,
                }],
                pin_markers: true,
                guide_hot_y: Some(85.0),
                kpi_color: if latest.is_some() {
                    theme.usage_color(f64::from(current), 60.0, 85.0, theme.chart.cpu, config.heat_zones)
                } else {
                    theme.palette.text_secondary
                },
            }
        }
        BentoKind::Memory => {
            let used_pts: Vec<(f64, f64)> = frames
                .iter()
                .map(|f| (f.timestamp_ms as f64 / 1000.0, f.memory.ram_used_bytes as f64 / GIB))
                .collect();
            let cached_pts: Vec<(f64, f64)> = frames
                .iter()
                .map(|f| {
                    (
                        f.timestamp_ms as f64 / 1000.0,
                        f.memory.compressed_cached_bytes as f64 / GIB,
                    )
                })
                .collect();
            let total_gb = frames
                .iter()
                .map(|f| f.memory.ram_total_bytes as f64 / GIB)
                .fold(0.0_f64, f64::max)
                .max(1.0);
            let min_u = used_pts.iter().map(|p| p.1).fold(f64::INFINITY, f64::min);
            let max_u = used_pts.iter().map(|p| p.1).fold(0.0_f64, f64::max);
            let (y_min, y_max) = match scale {
                ChartScale::Full => (0.0, total_gb),
                ChartScale::Zoomed => {
                    if min_u.is_finite() && max_u >= min_u {
                        let span = (max_u - min_u).max(0.0);
                        let pad = (span * 0.35).max(0.45);
                        let lo = (min_u - pad).max(0.0);
                        let hi = (max_u + pad).max(lo + 1.0).min(total_gb);
                        let lo = if hi - lo < 1.0 { (hi - 1.0).max(0.0) } else { lo };
                        (lo, hi)
                    } else {
                        (0.0, total_gb)
                    }
                }
            };
            let current_pct = latest
                .map(|f| {
                    if f.memory.ram_total_bytes > 0 {
                        (f.memory.ram_used_bytes as f64 / f.memory.ram_total_bytes as f64) * 100.0
                    } else {
                        0.0
                    }
                })
                .unwrap_or(0.0);
            let kpi = latest
                .map(|f| format!("{:.1} GB", f.memory.ram_used_bytes as f64 / GIB))
                .unwrap_or_else(|| "—".to_string());
            let secondary = latest
                .map(|f| {
                    format!(
                        "of {:.1} GB · Pagefile {:.1} GB",
                        f.memory.ram_total_bytes as f64 / GIB,
                        f.memory.pagefile_used_bytes as f64 / GIB
                    )
                })
                .unwrap_or_default();
            // Show Standby curve on Full scale (where 0..=total_gb holds both series);
            // omit it on Zoomed scale so Used keeps crisp variation instead of clamping
            // Standby flat to the floor. Standby stays visible in the bottom bar and tooltip.
            let mut curves = vec![CurveSeries {
                label: "Used",
                color: theme.chart.memory,
                style: CurveStyle::PrimaryFill,
                heat_ramp: ramp_a(total_gb * 0.70, total_gb * 0.88),
                points: used_pts,
            }];
            if scale == ChartScale::Full {
                curves.push(CurveSeries {
                    label: "Standby",
                    color: theme.palette.accent,
                    style: CurveStyle::CalmSolid,
                    heat_ramp: None,
                    points: cached_pts,
                });
            }
            CardSpec {
                title: "Memory".to_string(),
                kpi,
                kpi_parts: Vec::new(),
                secondary,
                temp_badges: Vec::new(),
                y_min,
                y_max,
                y_top_lbl: format!("{y_max:.1} GB"),
                y_bot_lbl: format!("{y_min:.0} GB"),
                curves,
                pin_markers: false,
                guide_hot_y: Some(total_gb * 0.88),
                kpi_color: if latest.is_some() {
                    theme.usage_color(current_pct, 70.0, 88.0, theme.chart.memory, config.heat_zones)
                } else {
                    theme.palette.text_secondary
                },
            }
        }
        BentoKind::Gpu(Some(idx)) => {
            let pts: Vec<(f64, f64)> = frames
                .iter()
                .map(|f| {
                    let u = f.gpu.adapters.get(idx).map(|a| a.util_pct).unwrap_or(0.0);
                    (f.timestamp_ms as f64 / 1000.0, u as f64)
                })
                .collect();
            let vram_pct_pts: Vec<(f64, f64)> = frames
                .iter()
                .filter_map(|f| {
                    let a = f.gpu.adapters.get(idx)?;
                    (a.vram_total_mb > 0).then(|| {
                        (
                            f.timestamp_ms as f64 / 1000.0,
                            a.vram_used_mb as f64 / a.vram_total_mb as f64 * 100.0,
                        )
                    })
                })
                .collect();
            let peak = pts.iter().map(|p| p.1).fold(0.0_f64, f64::max);
            let y_max = match scale {
                ChartScale::Full => 100.0,
                ChartScale::Zoomed => (peak * 1.35).clamp(15.0, 100.0),
            };
            let adapter = latest.and_then(|f| f.gpu.adapters.get(idx));
            let title = adapter
                .map(|a| format!("GPU {} — {}", a.index, short_gpu_label(&a.name)))
                .unwrap_or_else(|| format!("GPU {idx}"));
            let current = adapter.map(|a| a.util_pct).unwrap_or(0.0);
            let kpi = adapter
                .map(|a| format!("{:.1}%", a.util_pct))
                .unwrap_or_else(|| "—".to_string());
            let base_color = if idx % 2 == 0 {
                theme.chart.gpu0
            } else {
                theme.chart.gpu1
            };
            let mut temp_badges = Vec::new();
            let secondary = adapter
                .map(|a| {
                    let kind_str = if a.is_discrete { "Discrete" } else { "Integrated" };
                    let vram_str = if a.vram_total_mb > 0 {
                        format!(
                            "{:.1}/{:.1} GB VRAM",
                            a.vram_used_mb as f64 / 1024.0,
                            a.vram_total_mb as f64 / 1024.0
                        )
                    } else {
                        "Shared VRAM".to_string()
                    };
                    if let Some(t) = a.temp_c.filter(|t| t.is_finite() && *t > 0.0) {
                        temp_badges.push((
                            format!("{t:.0}°C"),
                            t,
                            config.notifications.cpu_gpu_temp_c,
                            base_color,
                        ));
                        format!("{kind_str} · {vram_str}")
                    } else {
                        format!("{kind_str} · {vram_str} · Temp —")
                    }
                })
                .unwrap_or_default();
            // Focused GPU 0 / GPU 1 tabs use the single-series Series A heat ramp.
            let mut curves = vec![CurveSeries {
                label: "Usage",
                color: base_color,
                style: CurveStyle::PrimaryFill,
                heat_ramp: ramp_a(60.0, 85.0),
                points: pts,
            }];
            if !vram_pct_pts.is_empty() {
                curves.push(CurveSeries {
                    label: "VRAM %",
                    color: theme.chart.memory,
                    style: CurveStyle::CalmSolid,
                    heat_ramp: None,
                    points: vram_pct_pts,
                });
            }
            CardSpec {
                title,
                kpi,
                kpi_parts: Vec::new(),
                secondary,
                temp_badges,
                y_min: 0.0,
                y_max,
                y_top_lbl: format!("{y_max:.0}%"),
                y_bot_lbl: "0%".to_string(),
                curves,
                pin_markers: false,
                guide_hot_y: Some(85.0),
                kpi_color: if adapter.is_some() {
                    theme.usage_color(f64::from(current), 60.0, 85.0, base_color, config.heat_zones)
                } else {
                    theme.palette.text_secondary
                },
            }
        }
        BentoKind::Gpu(None) => {
            let adapter_count = latest.map(|f| f.gpu.adapters.len()).unwrap_or(0);
            if adapter_count > 1 {
                let a0_pts: Vec<(f64, f64)> = frames
                    .iter()
                    .map(|f| {
                        (
                            f.timestamp_ms as f64 / 1000.0,
                            f.gpu.adapters.first().map(|a| a.util_pct).unwrap_or(0.0) as f64,
                        )
                    })
                    .collect();
                let a1_pts: Vec<(f64, f64)> = frames
                    .iter()
                    .map(|f| {
                        (
                            f.timestamp_ms as f64 / 1000.0,
                            f.gpu.adapters.get(1).map(|a| a.util_pct).unwrap_or(0.0) as f64,
                        )
                    })
                    .collect();
                let peak = a0_pts
                    .iter()
                    .chain(a1_pts.iter())
                    .map(|p| p.1)
                    .fold(0.0_f64, f64::max);
                let y_max = match scale {
                    ChartScale::Full => 100.0,
                    ChartScale::Zoomed => (peak * 1.35).clamp(15.0, 100.0),
                };
                let mut temp_badges = Vec::new();
                let mut kpi_parts = Vec::new();
                let (kpi, secondary, kpi_color) = latest
                    .map(|f| {
                        let a0 = &f.gpu.adapters[0];
                        let a1 = &f.gpu.adapters[1];
                        let kpi = format!("{:.0}% · {:.0}%", a0.util_pct, a1.util_pct);
                        let c0 = theme.usage_color(
                            f64::from(a0.util_pct),
                            60.0,
                            85.0,
                            theme.chart.gpu0,
                            config.heat_zones,
                        );
                        let c1 = theme.usage_color(
                            f64::from(a1.util_pct),
                            60.0,
                            85.0,
                            theme.chart.gpu1,
                            config.heat_zones,
                        );
                        kpi_parts.push((format!("{:.0}%", a0.util_pct), c0));
                        kpi_parts.push((
                            " · ".to_string(),
                            theme.palette.text_secondary.gamma_multiply(0.70),
                        ));
                        kpi_parts.push((format!("{:.0}%", a1.util_pct), c1));
                        let mut sec_parts = Vec::new();
                        for (a, col) in [(a0, theme.chart.gpu0), (a1, theme.chart.gpu1)] {
                            let s = short_gpu_label(&a.name);
                            if let Some(t) = a.temp_c.filter(|t| t.is_finite() && *t > 0.0) {
                                temp_badges.push((
                                    format!("G{} {t:.0}°", a.index),
                                    t,
                                    config.notifications.cpu_gpu_temp_c,
                                    col,
                                ));
                                sec_parts.push(format!("G{} {s}", a.index));
                            } else {
                                sec_parts.push(format!(
                                    "G{} {s} {:.1}G",
                                    a.index,
                                    a.vram_used_mb as f64 / 1024.0
                                ));
                            }
                        }
                        let (max_util, max_base) = if a1.util_pct > a0.util_pct {
                            (a1.util_pct, theme.chart.gpu1)
                        } else {
                            (a0.util_pct, theme.chart.gpu0)
                        };
                        let col = theme.usage_color(
                            f64::from(max_util),
                            60.0,
                            85.0,
                            max_base,
                            config.heat_zones,
                        );
                        (kpi, sec_parts.join(" · "), col)
                    })
                    .unwrap_or_else(|| ("—".to_string(), String::new(), theme.palette.text_secondary));
                CardSpec {
                    title: "GPU".to_string(),
                    kpi,
                    kpi_parts,
                    secondary,
                    temp_badges,
                    y_min: 0.0,
                    y_max,
                    y_top_lbl: format!("{y_max:.0}%"),
                    y_bot_lbl: "0%".to_string(),
                    curves: vec![
                        CurveSeries {
                            label: "G0",
                            color: theme.chart.gpu0,
                            style: CurveStyle::PrimaryFill,
                            heat_ramp: ramp_a(60.0, 85.0),
                            points: a0_pts,
                        },
                        CurveSeries {
                            label: "G1",
                            color: theme.chart.gpu1,
                            style: CurveStyle::SecondarySolid,
                            heat_ramp: ramp_b(60.0, 85.0),
                            points: a1_pts,
                        },
                    ],
                    pin_markers: false,
                    guide_hot_y: Some(85.0),
                    kpi_color,
                }
            } else {
                let pts: Vec<(f64, f64)> = frames
                    .iter()
                    .map(|f| (f.timestamp_ms as f64 / 1000.0, f.gpu.usage_percent as f64))
                    .collect();
                let peak = pts.iter().map(|p| p.1).fold(0.0_f64, f64::max);
                let y_max = match scale {
                    ChartScale::Full => 100.0,
                    ChartScale::Zoomed => (peak * 1.35).clamp(15.0, 100.0),
                };
                let current = latest.map(|f| f.gpu.usage_percent).unwrap_or(0.0);
                let kpi = latest
                    .map(|f| format!("{:.1}%", f.gpu.usage_percent))
                    .unwrap_or_else(|| "—".to_string());
                let mut temp_badges = Vec::new();
                let secondary = latest
                    .map(|f| {
                        let mut parts = Vec::new();
                        if f.gpu.vram_total_bytes > 0 {
                            parts.push(format!(
                                "{:.1}/{:.1} GB VRAM",
                                f.gpu.vram_used_bytes as f64 / GIB,
                                f.gpu.vram_total_bytes as f64 / GIB
                            ));
                        }
                        if let Some(t) = f.gpu.temp_c.filter(|t| t.is_finite() && *t > 0.0) {
                            temp_badges.push((
                                format!("{t:.0}°C"),
                                t,
                                config.notifications.cpu_gpu_temp_c,
                                theme.chart.gpu0,
                            ));
                        }
                        parts.join(" · ")
                    })
                    .unwrap_or_default();
                CardSpec {
                    title: "GPU".to_string(),
                    kpi,
                    kpi_parts: Vec::new(),
                    secondary,
                    temp_badges,
                    y_min: 0.0,
                    y_max,
                    y_top_lbl: format!("{y_max:.0}%"),
                    y_bot_lbl: "0%".to_string(),
                    curves: vec![CurveSeries {
                        label: "GPU",
                        color: theme.chart.gpu0,
                        style: CurveStyle::PrimaryFill,
                        heat_ramp: ramp_a(60.0, 85.0),
                        points: pts,
                    }],
                    pin_markers: false,
                    guide_hot_y: Some(85.0),
                    kpi_color: if latest.is_some() {
                        theme.usage_color(f64::from(current), 60.0, 85.0, theme.chart.gpu0, config.heat_zones)
                    } else {
                        theme.palette.text_secondary
                    },
                }
            }
        }
        BentoKind::Disk => {
            let read_pts: Vec<(f64, f64)> = frames
                .iter()
                .map(|f| (f.timestamp_ms as f64 / 1000.0, f.disk.read_bytes_per_sec as f64 / MB))
                .collect();
            let write_pts: Vec<(f64, f64)> = frames
                .iter()
                .map(|f| (f.timestamp_ms as f64 / 1000.0, f.disk.write_bytes_per_sec as f64 / MB))
                .collect();
            let peak = read_pts
                .iter()
                .chain(write_pts.iter())
                .map(|p| p.1)
                .fold(0.0_f64, f64::max);
            let y_max = (peak * 1.25).max(match scale {
                ChartScale::Full => 10.0,
                ChartScale::Zoomed => 2.0,
            });
            let total_mb_s = latest
                .map(|f| (f.disk.read_bytes_per_sec + f.disk.write_bytes_per_sec) as f64 / MB)
                .unwrap_or(0.0);
            let kpi = latest
                .map(|_| format!("{total_mb_s:.1} MB/s"))
                .unwrap_or_else(|| "—".to_string());
            let mut temp_badges = Vec::new();
            let secondary = latest
                .map(|f| {
                    if let Some(t) = f.disk.temp_c.filter(|t| t.is_finite() && *t > 0.0) {
                        temp_badges.push((
                            format!("{t:.0}°C"),
                            t,
                            config.notifications.disk_temp_c,
                            theme.chart.disk_read,
                        ));
                    }
                    format!(
                        "R {:.1} · W {:.1} MB/s",
                        f.disk.read_bytes_per_sec as f64 / MB,
                        f.disk.write_bytes_per_sec as f64 / MB
                    )
                })
                .unwrap_or_default();
            CardSpec {
                title: "Disk".to_string(),
                kpi,
                kpi_parts: Vec::new(),
                secondary,
                temp_badges,
                y_min: 0.0,
                y_max,
                y_top_lbl: format!("{y_max:.1}"),
                y_bot_lbl: "0".to_string(),
                curves: vec![
                    CurveSeries {
                        label: "Read",
                        color: theme.chart.disk_read,
                        style: CurveStyle::PrimaryFill,
                        // Keep Read and Write clearly distinct even during spikes.
                        heat_ramp: None,
                        points: read_pts,
                    },
                    CurveSeries {
                        label: "Write",
                        color: theme.chart.disk_write,
                        style: CurveStyle::SecondarySolid,
                        heat_ramp: None,
                        points: write_pts,
                    },
                ],
                pin_markers: false,
                guide_hot_y: Some(250.0),
                kpi_color: if latest.is_some() {
                    theme.chart.disk_read
                } else {
                    theme.palette.text_secondary
                },
            }
        }
        BentoKind::Net => {
            let down_pts: Vec<(f64, f64)> = frames
                .iter()
                .map(|f| {
                    (
                        f.timestamp_ms as f64 / 1000.0,
                        f.network.down_bytes_per_sec as f64 * 8.0 / MBPS,
                    )
                })
                .collect();
            let up_pts: Vec<(f64, f64)> = frames
                .iter()
                .map(|f| {
                    (
                        f.timestamp_ms as f64 / 1000.0,
                        f.network.up_bytes_per_sec as f64 * 8.0 / MBPS,
                    )
                })
                .collect();
            let peak = down_pts
                .iter()
                .chain(up_pts.iter())
                .map(|p| p.1)
                .fold(0.0_f64, f64::max);
            let y_max = (peak * 1.25).max(match scale {
                ChartScale::Full => 10.0,
                ChartScale::Zoomed => 1.0,
            });
            let total_mbps = latest
                .map(|f| {
                    (f.network.down_bytes_per_sec + f.network.up_bytes_per_sec) as f64 * 8.0 / MBPS
                })
                .unwrap_or(0.0);
            let kpi = latest
                .map(|_| format!("{total_mbps:.1} Mbps"))
                .unwrap_or_else(|| "—".to_string());
            let secondary = latest
                .map(|f| {
                    format!(
                        "↓ {:.1} · ↑ {:.1} Mbps",
                        f.network.down_bytes_per_sec as f64 * 8.0 / MBPS,
                        f.network.up_bytes_per_sec as f64 * 8.0 / MBPS
                    )
                })
                .unwrap_or_default();

            let hot_mbps = config.net_heat.thresholds().map(|(_, h)| h);
            CardSpec {
                title: "Network".to_string(),
                kpi,
                kpi_parts: Vec::new(),
                secondary,
                temp_badges: Vec::new(),
                y_min: 0.0,
                y_max,
                y_top_lbl: format!("{y_max:.1}"),
                y_bot_lbl: "0".to_string(),
                curves: vec![
                    CurveSeries {
                        label: "Down",
                        color: theme.chart.net_down,
                        style: CurveStyle::PrimaryFill,
                        // Keep Down and Up clearly distinct even during spikes.
                        heat_ramp: None,
                        points: down_pts,
                    },
                    CurveSeries {
                        label: "Up",
                        color: theme.chart.net_up,
                        style: CurveStyle::SecondarySolid,
                        heat_ramp: None,
                        points: up_pts,
                    },
                ],
                pin_markers: false,
                guide_hot_y: hot_mbps,
                kpi_color: if latest.is_some() {
                    theme.chart.net_down
                } else {
                    theme.palette.text_secondary
                },
            }
        }
        BentoKind::Events => {
            let proc_pts: Vec<(f64, f64)> = frames
                .iter()
                .map(|f| (f.timestamp_ms as f64 / 1000.0, f.process_count as f64))
                .collect();
            let proc_min = proc_pts.iter().map(|p| p.1).fold(f64::INFINITY, f64::min);
            let proc_max = proc_pts.iter().map(|p| p.1).fold(0.0_f64, f64::max);
            let y_min = if proc_min.is_finite() && proc_max > 0.0 {
                (proc_min - 10.0).max(0.0)
            } else {
                0.0
            };
            let y_max = (proc_max + 12.0).max(y_min + 20.0);
            let cur_procs = latest.map(|f| f.process_count).unwrap_or(0);
            let kpi = latest
                .map(|_| format!("{cur_procs}"))
                .unwrap_or_else(|| "—".to_string());
            let secondary = if pins.is_empty() {
                "All quiet".to_string()
            } else {
                format!("{} recent events", pins.len())
            };
            CardSpec {
                title: "Processes".to_string(),
                kpi,
                kpi_parts: Vec::new(),
                secondary,
                temp_badges: Vec::new(),
                y_min,
                y_max,
                y_top_lbl: format!("{y_max:.0}"),
                y_bot_lbl: format!("{y_min:.0}"),
                curves: vec![CurveSeries {
                    label: "Procs",
                    color: theme.chart.processes,
                    style: CurveStyle::CalmFill,
                    heat_ramp: None,
                    points: proc_pts,
                }],
                pin_markers: true,
                guide_hot_y: None,
                kpi_color: if latest.is_some() {
                    theme.chart.processes
                } else {
                    theme.palette.text_secondary
                },
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_chart_canvas(
    ui: &mut egui::Ui,
    theme: &Theme,
    kind: BentoKind,
    rect: egui::Rect,
    resp: &egui::Response,
    frames: &[&TelemetryFrame],
    processes: &[ProcessRecord],
    x_min: f64,
    x_max: f64,
    y_min: f64,
    y_max: f64,
    y_top_lbl: &str,
    y_bot_lbl: &str,
    curves: &[CurveSeries<'_>],
    show_pins: bool,
    pins: &[&EventPin],
    compact_card: bool,
    heat_zones: bool,
    guide_hot_y: Option<f64>,
    show_seconds: bool,
    last_sample_at: Option<Instant>,
    live_active: bool,
    shared_hover_x: Option<f64>,
    chart_frozen_ms: &mut Option<i64>,
    pinned_hover: &mut Option<PinnedChartHover>,
) -> (Option<f64>, Option<HoverTipData>) {
    let painter = ui.painter();
    let bottom_pad = if compact_card { 14.0 } else { 19.0 };
    let right_pad = if y_top_lbl.is_empty() { 4.0 } else { 44.0 };
    let plot_rect = egui::Rect::from_min_max(
        rect.min + egui::vec2(2.0, 2.0),
        rect.max - egui::vec2(right_pad, bottom_pad),
    );
    if plot_rect.width() <= 16.0 || plot_rect.height() <= 10.0 {
        return (None, None);
    }
    // Leave 6 px right inner padding on the plotted curve domain so the circular live dot
    // and its subtle ring are never sliced in half at the right edge.
    let curve_right = (plot_rect.max.x - 6.0).max(plot_rect.min.x + 8.0);
    let curve_width = (curve_right - plot_rect.min.x).max(1.0);

    let grid_color = theme.grid_line();
    for frac in [0.0_f32, 0.5, 1.0] {
        let y = plot_rect.max.y - frac * plot_rect.height();
        painter.line_segment(
            [egui::pos2(plot_rect.min.x, y), egui::pos2(plot_rect.max.x, y)],
            egui::Stroke::new(1.0, grid_color),
        );
    }

    let y_span = (y_max - y_min).max(0.0001);
    let span_x = (x_max - x_min).max(1.0);
    let to_screen = |x: f64, y: f64| -> egui::Pos2 {
        let tx = ((x - x_min) / span_x) as f32;
        let ty = ((y - y_min) / y_span).clamp(0.0, 1.0) as f32;
        egui::pos2(
            plot_rect.min.x + tx * curve_width,
            plot_rect.max.y - ty * plot_rect.height(),
        )
    };

    if let Some(gy) = guide_hot_y {
        if gy >= y_min && gy <= y_max {
            let y_px = to_screen(x_min, gy).y;
            let dash = 5.0_f32;
            let gap = 4.0_f32;
            let mut x = plot_rect.min.x;
            let dash_color = theme.chart.high_a.gamma_multiply(0.35);
            while x < plot_rect.max.x {
                let x_end = (x + dash).min(plot_rect.max.x);
                painter.line_segment(
                    [egui::pos2(x, y_px), egui::pos2(x_end, y_px)],
                    egui::Stroke::new(1.0, dash_color),
                );
                x += dash + gap;
            }
        }
    }

    if !y_top_lbl.is_empty() {
        painter.text(
            egui::pos2(rect.max.x, plot_rect.min.y + 2.0),
            egui::Align2::RIGHT_TOP,
            y_top_lbl,
            egui::FontId::monospace(11.0),
            theme.palette.text_secondary.gamma_multiply(0.80),
        );
    }
    if !y_bot_lbl.is_empty() {
        painter.text(
            egui::pos2(rect.max.x, plot_rect.max.y),
            egui::Align2::RIGHT_BOTTOM,
            y_bot_lbl,
            egui::FontId::monospace(11.0),
            theme.palette.text_secondary.gamma_multiply(0.80),
        );
    }

    // Intermediate X-axis timestamps + faint quarter grid ticks on Hero & Bento charts.
    if !compact_card {
        let tick_fracs: &[(f32, egui::Align2)] = if curve_width >= 400.0 {
            &[
                (0.0, egui::Align2::LEFT_BOTTOM),
                (0.25, egui::Align2::CENTER_BOTTOM),
                (0.5, egui::Align2::CENTER_BOTTOM),
                (0.75, egui::Align2::CENTER_BOTTOM),
                (1.0, egui::Align2::RIGHT_BOTTOM),
            ]
        } else {
            &[
                (0.0, egui::Align2::LEFT_BOTTOM),
                (0.5, egui::Align2::CENTER_BOTTOM),
                (1.0, egui::Align2::RIGHT_BOTTOM),
            ]
        };
        for (frac, align, label) in build_distinct_axis_ticks(x_min, span_x, tick_fracs, show_seconds) {
            let x_px = plot_rect.min.x + curve_width * frac;
            if frac > 0.0 && frac < 1.0 {
                painter.line_segment(
                    [
                        egui::pos2(x_px, plot_rect.min.y),
                        egui::pos2(x_px, plot_rect.max.y),
                    ],
                    egui::Stroke::new(1.0, theme.grid_line().gamma_multiply(0.55)),
                );
            }
            painter.text(
                egui::pos2(x_px, rect.max.y),
                align,
                label,
                egui::FontId::monospace(11.0),
                theme.palette.text_secondary.gamma_multiply(0.82),
            );
        }
    } else {
        let tick_fracs: &[(f32, egui::Align2)] = if curve_width >= 210.0 {
            &[
                (0.0, egui::Align2::LEFT_BOTTOM),
                (0.5, egui::Align2::CENTER_BOTTOM),
                (1.0, egui::Align2::RIGHT_BOTTOM),
            ]
        } else {
            &[
                (0.0, egui::Align2::LEFT_BOTTOM),
                (1.0, egui::Align2::RIGHT_BOTTOM),
            ]
        };
        for (frac, align, label) in build_distinct_axis_ticks(x_min, span_x, tick_fracs, false) {
            let x_px = plot_rect.min.x + curve_width * frac;
            if frac > 0.0 && frac < 1.0 {
                painter.line_segment(
                    [
                        egui::pos2(x_px, plot_rect.max.y - 3.0),
                        egui::pos2(x_px, plot_rect.max.y),
                    ],
                    egui::Stroke::new(1.0, theme.palette.text_secondary.gamma_multiply(0.35)),
                );
            }
            painter.text(
                egui::pos2(x_px, rect.max.y),
                align,
                label,
                egui::FontId::monospace(crate::theme::type_scale::MICRO),
                theme.palette.text_secondary.gamma_multiply(0.75),
            );
        }
    }

    let clipped = painter.with_clip_rect(plot_rect);
    let dot_clip = painter.with_clip_rect(plot_rect.expand2(egui::vec2(2.0, 4.0)));

    for curve in curves {
        let smoothed = smooth_catmull_rom(&curve.points, y_min, y_max);
        let screen_pts: Vec<egui::Pos2> =
            smoothed.iter().map(|&(x, y)| to_screen(x, y)).collect();
        if screen_pts.len() >= 2 {
            let active_ramp = if heat_zones { curve.heat_ramp } else { None };
            match (active_ramp, curve.style) {
                (Some(ramp), CurveStyle::PrimaryFill) => {
                    paint_feathered_heat_fill(
                        &clipped,
                        &smoothed,
                        &to_screen,
                        plot_rect.max.y,
                        y_min,
                        curve.color,
                        ramp,
                        0.26,
                    );
                    paint_feathered_solid_line(&clipped, &smoothed, &to_screen, curve.color, Some(ramp), 1.8);
                }
                (Some(ramp), CurveStyle::SecondarySolid) => {
                    paint_feathered_heat_fill(
                        &clipped,
                        &smoothed,
                        &to_screen,
                        plot_rect.max.y,
                        y_min,
                        curve.color,
                        ramp,
                        0.06,
                    );
                    paint_feathered_solid_line(&clipped, &smoothed, &to_screen, curve.color, Some(ramp), 1.5);
                }
                (None, CurveStyle::PrimaryFill) => {
                    paint_mesh_gradient(&clipped, &screen_pts, plot_rect.max.y, curve.color);
                    clipped.add(egui::Shape::line(
                        screen_pts.clone(),
                        egui::Stroke::new(1.8, curve.color),
                    ));
                }
                (None, CurveStyle::SecondarySolid) => {
                    paint_mesh_gradient_alpha(&clipped, &screen_pts, plot_rect.max.y, curve.color, 0.06);
                    clipped.add(egui::Shape::line(
                        screen_pts.clone(),
                        egui::Stroke::new(1.5, curve.color),
                    ));
                }
                (_, CurveStyle::CalmSolid) => {
                    clipped.add(egui::Shape::line(
                        screen_pts.clone(),
                        egui::Stroke::new(1.25, curve.color.gamma_multiply(0.9)),
                    ));
                }
                (_, CurveStyle::CalmFill) => {
                    paint_mesh_gradient_alpha(&clipped, &screen_pts, plot_rect.max.y, curve.color, 0.16);
                    clipped.add(egui::Shape::line(
                        screen_pts.clone(),
                        egui::Stroke::new(1.5, curve.color),
                    ));
                }
            }
        }

        if live_active {
            if let Some(&last_pos) = screen_pts.last() {
                let last_val = smoothed.last().map(|p| p.1).unwrap_or(0.0);
                let dot_color = if let (true, Some(ramp)) = (heat_zones, curve.heat_ramp) {
                    ramp_color(last_val, curve.color, ramp)
                } else {
                    curve.color
                };
                let age = last_sample_at
                    .map(|t| t.elapsed().as_secs_f32())
                    .unwrap_or(1.0);
                if age < 0.65 {
                    let pulse = 1.0 - (age / 0.65);
                    dot_clip.circle_stroke(
                        last_pos,
                        3.5 + pulse * 5.0,
                        egui::Stroke::new(1.2, dot_color.gamma_multiply(0.5 * pulse)),
                    );
                }
                dot_clip.circle_filled(last_pos, 3.0, dot_color);
            }
        }
    }

    // Event markers: shared circular icon badges along the active curve.
    if show_pins {
        let base_pts = curves.first().map(|c| c.points.as_slice()).unwrap_or(&[]);
        let marker_r = if plot_rect.height() >= 140.0 { 8.0 } else { 6.5 };
        for pin in pins {
            let x_s = pin.timestamp_ms as f64 / 1000.0;
            let y_val = nearest_value(base_pts, x_s).unwrap_or(y_min + y_span * 0.52);
            let px = to_screen(x_s, y_val);
            let badge = crate::icons::event_badge(theme, pin.kind);
            if pin.kind == core_ipc::EventKind::ManualPin {
                // Distinct stem + matching pin badge for manual user notes.
                let stem_top = plot_rect.min.y + marker_r + 2.0;
                dot_clip.line_segment(
                    [
                        egui::pos2(px.x, stem_top + marker_r),
                        egui::pos2(px.x, plot_rect.max.y),
                    ],
                    egui::Stroke::new(1.2, badge.color.gamma_multiply(0.55)),
                );
                crate::icons::paint_event_marker(
                    &dot_clip,
                    egui::pos2(px.x, stem_top),
                    marker_r,
                    theme,
                    pin.kind,
                );
            } else {
                let cy = px
                    .y
                    .clamp(plot_rect.min.y + marker_r, plot_rect.max.y - marker_r);
                crate::icons::paint_event_marker(
                    &dot_clip,
                    egui::pos2(px.x, cy),
                    marker_r,
                    theme,
                    pin.kind,
                );
            }
        }
    }

    // Hover crosshair & click-to-pause freeze
    let local_hover = resp.hover_pos().and_then(|pos| {
        plot_rect.contains(pos).then(|| {
            let frac = ((pos.x - plot_rect.min.x) / curve_width).clamp(0.0, 1.0) as f64;
            (x_min + frac * span_x, pos)
        })
    });

    if resp.clicked() {
        if let Some(click_pos) = resp.interact_pointer_pos() {
            if plot_rect.contains(click_pos) {
                let frac = ((click_pos.x - plot_rect.min.x) / curve_width).clamp(0.0, 1.0) as f64;
                let hx = x_min + frac * span_x;
                let snap_ms = nearest_frame(frames, hx)
                    .map(|f| f.timestamp_ms)
                    .unwrap_or((hx * 1000.0).round() as i64);
                *chart_frozen_ms = Some(snap_ms);
                *pinned_hover = Some(PinnedChartHover {
                    kind,
                    timestamp_sec: hx,
                    anchor: click_pos,
                });
            }
        }
    }

    // Paused crosshair marker (stays visible while inspecting paused history even when cursor moves away).
    if let Some(frozen_ms) = *chart_frozen_ms {
        let fx = frozen_ms as f64 / 1000.0;
        if fx >= x_min && fx <= x_max {
            let fx_px = to_screen(fx, y_min).x;
            let pause_col = theme.chart.med_a.gamma_multiply(0.75);
            clipped.line_segment(
                [
                    egui::pos2(fx_px, plot_rect.min.y),
                    egui::pos2(fx_px, plot_rect.max.y),
                ],
                egui::Stroke::new(1.25, pause_col),
            );
            if let Some(primary) = curves.first() {
                if let Some(val) = nearest_value(&primary.points, fx) {
                    let pt = to_screen(fx, val);
                    dot_clip.circle_filled(pt, 3.5, theme.chart.med_a);
                    dot_clip.circle_stroke(
                        pt,
                        3.5,
                        egui::Stroke::new(1.0, theme.palette.tokens.card),
                    );
                }
            }
            if !compact_card {
                let tag = format!("Paused {}", format_local_clock(fx, show_seconds));
                let tag_galley = painter.layout_no_wrap(
                    tag,
                    egui::FontId::monospace(crate::theme::type_scale::MICRO),
                    theme.palette.text,
                );
                let pill_w = tag_galley.size().x + 10.0;
                let pill_x = (fx_px - pill_w * 0.5)
                    .clamp(plot_rect.min.x + 2.0, (plot_rect.max.x - pill_w - 2.0).max(plot_rect.min.x + 2.0));
                let pill_rect = egui::Rect::from_min_size(
                    egui::pos2(pill_x, plot_rect.min.y + 2.0),
                    egui::vec2(pill_w, 16.0),
                );
                painter.rect_filled(
                    pill_rect,
                    egui::CornerRadius::same(4),
                    theme.chart.med_a.gamma_multiply(0.28),
                );
                painter.galley(
                    egui::pos2(pill_rect.min.x + 5.0, pill_rect.min.y + 2.0),
                    tag_galley,
                    theme.palette.text,
                );
            }
        }
    }

    let local_hover_x = local_hover.map(|v| v.0);
    let active_x = local_hover_x.or(shared_hover_x);
    let mut tip_out = None;

    if let Some(hx) = active_x {
        if hx >= x_min && hx <= x_max {
            let x_px = to_screen(hx, y_min).x;
            let cross_col = theme.palette.text_secondary.gamma_multiply(0.55);
            clipped.line_segment(
                [egui::pos2(x_px, plot_rect.min.y), egui::pos2(x_px, plot_rect.max.y)],
                egui::Stroke::new(1.0, cross_col),
            );
            if let Some((_, cursor_pos)) = local_hover {
                if let Some(primary) = curves.first() {
                    if let Some(val) = nearest_value(&primary.points, hx) {
                        let y_px = to_screen(hx, val).y;
                        clipped.line_segment(
                            [egui::pos2(plot_rect.min.x, y_px), egui::pos2(plot_rect.max.x, y_px)],
                            egui::Stroke::new(1.0, theme.palette.text_secondary.gamma_multiply(0.25)),
                        );
                    }
                }
                for curve in curves {
                    if let Some(val) = nearest_value(&curve.points, hx) {
                        let pt = to_screen(hx, val);
                        dot_clip.circle_filled(pt, 3.2, curve.color);
                        dot_clip.circle_stroke(
                            pt,
                            3.2,
                            egui::Stroke::new(1.0, theme.palette.tokens.card),
                        );
                    }
                }
                tip_out = Some(build_hover_tip_data(
                    kind,
                    hx,
                    egui::pos2(x_px + 12.0, cursor_pos.y.min(plot_rect.max.y - 10.0)),
                    frames,
                    processes,
                    curves,
                    pins,
                    show_pins,
                    show_seconds,
                ));
            }
        }
    }

    (local_hover_x, tip_out)
}

fn curve_unit(kind: BentoKind, label: &str) -> &'static str {
    match kind {
        BentoKind::Cpu | BentoKind::Gpu(_) => "%",
        BentoKind::Memory => " GB",
        BentoKind::Disk => " MB/s",
        BentoKind::Net => " Mbps",
        BentoKind::Events => {
            let _ = label;
            ""
        }
    }
}

fn resolve_process_image<'a>(processes: &'a [ProcessRecord], task: &PeakTask) -> &'a str {
    if task.pid > 0 {
        if let Some(p) = processes.iter().find(|p| p.pid == task.pid) {
            return &p.image_path;
        }
    }
    processes
        .iter()
        .find(|p| process_name(&p.image_path).eq_ignore_ascii_case(&task.name))
        .map(|p| p.image_path.as_str())
        .unwrap_or("")
}

/// Identifies synthetic honest-remainder rows emitted by `garud-daemon` so
/// popups never merge them into real apps or label them `(exited)`.
fn is_remainder_task(task: &PeakTask) -> bool {
    task.pid == 0
        && matches!(
            task.name.as_str(),
            "System / Kernel I/O"
                | "Kernel / Link Overhead"
                | "System / Interrupts / Short-lived"
                | "Kernel / DWM / Short-lived"
                | "Kernel / Drivers / Unmapped"
                | "Short-lived processes"
        )
}

fn is_remainder_name(name: &str) -> bool {
    matches!(
        name,
        "System / Kernel I/O"
            | "Kernel / Link Overhead"
            | "System / Interrupts / Short-lived"
            | "Kernel / DWM / Short-lived"
            | "Kernel / Drivers / Unmapped"
            | "Short-lived processes"
    )
}

/// Deduplicates duplicate PIDs and groups multi-PID apps (e.g. multiple `brave.exe` workers)
/// into a single combined entry sorted by descending value, keeping synthetic remainder
/// rows cleanly at the bottom so totals visibly reconcile with the plotted curve.
fn group_peak_tasks(
    kind: BentoKind,
    peaks: &[PeakTask],
    processes: &[ProcessRecord],
) -> Vec<GroupedPeakTask> {
    let mut by_pid: Vec<&PeakTask> = Vec::new();
    let mut remainders: Vec<GroupedPeakTask> = Vec::new();
    for task in peaks {
        if is_remainder_task(task) {
            remainders.push(GroupedPeakTask {
                name: task.name.clone(),
                count: 1,
                value: task.value,
                pid: 0,
                image_path: String::new(),
                live_key: None,
            });
            continue;
        }
        if task.pid > 0 {
            if let Some(existing) = by_pid
                .iter_mut()
                .find(|e| e.pid == task.pid && e.start_time_ms == task.start_time_ms)
            {
                if task.value > existing.value {
                    *existing = task;
                }
                continue;
            }
        }
        by_pid.push(task);
    }

    // Step 2: group multiple PIDs sharing the same executable name + live/exited status.
    let mut groups: Vec<GroupedPeakTask> = Vec::new();
    for task in by_pid {
        let live_key = find_live_process(processes, task);
        let is_live = live_key.is_some();
        let norm = task.name.to_ascii_lowercase();
        let image_path = resolve_process_image(processes, task).to_string();

        if let Some(grp) = groups
            .iter_mut()
            .find(|g| g.name.to_ascii_lowercase() == norm && g.live_key.is_some() == is_live)
        {
            grp.count += 1;
            grp.value = match kind {
                BentoKind::Cpu | BentoKind::Gpu(_) => (grp.value + task.value).min(100.0),
                _ => grp.value + task.value,
            };
            if grp.image_path.is_empty() && !image_path.is_empty() {
                grp.image_path = image_path;
            }
            if grp.live_key.is_none() && live_key.is_some() {
                grp.live_key = live_key;
                grp.pid = task.pid;
            }
        } else {
            groups.push(GroupedPeakTask {
                name: task.name.clone(),
                count: 1,
                value: task.value,
                pid: task.pid,
                image_path,
                live_key,
            });
        }
    }

    groups.sort_by(|a, b| b.value.total_cmp(&a.value));
    groups.extend(remainders);
    groups
}

#[allow(clippy::too_many_arguments)]
fn build_hover_tip_data(
    kind: BentoKind,
    hx: f64,
    anchor_px: egui::Pos2,
    frames: &[&TelemetryFrame],
    processes: &[ProcessRecord],
    curves: &[CurveSeries<'_>],
    pins: &[&EventPin],
    show_pins: bool,
    show_seconds: bool,
) -> HoverTipData {
    let clock = format_local_clock(hx, show_seconds);
    let mut readings = Vec::new();
    for curve in curves {
        if let Some(val) = nearest_value(&curve.points, hx) {
            let unit = curve_unit(kind, curve.label);
            let formatted = if matches!(kind, BentoKind::Events) {
                format!("{}: {:.0}{unit}", curve.label, val)
            } else {
                format!("{}: {:.1}{unit}", curve.label, val)
            };
            readings.push((curve.color, formatted));
        }
    }

    let mut events = Vec::new();
    if show_pins {
        let mut seen: HashSet<String> = HashSet::new();
        let mut nearby: Vec<&EventPin> = pins
            .iter()
            .copied()
            .filter(|p| (p.timestamp_ms as f64 / 1000.0 - hx).abs() <= 4.0)
            .collect();
        nearby.sort_by_key(|p| ((p.timestamp_ms as f64 / 1000.0 - hx).abs() * 1000.0) as i64);
        for pin in nearby {
            let line = compact_event_line(pin);
            if seen.insert(line.clone()) {
                events.push((pin.kind, line));
                if events.len() >= 2 {
                    break;
                }
            }
        }
    }

    let peaks = nearest_frame(frames, hx)
        .map(|frame| {
            let grouped = group_peak_tasks(kind, peaks_for_frame(kind, frame), processes);
            let mut apps: Vec<GroupedPeakTask> = grouped
                .iter()
                .filter(|g| !is_remainder_name(&g.name))
                .cloned()
                .take(4)
                .collect();
            let rems: Vec<GroupedPeakTask> = grouped
                .into_iter()
                .filter(|g| is_remainder_name(&g.name))
                .collect();
            apps.extend(rems);
            apps
        })
        .unwrap_or_default();

    HoverTipData {
        kind,
        anchor_px,
        clock,
        readings,
        events,
        peaks,
    }
}

/// Renders hover tooltips at `Order::Tooltip` above all neighboring cards and tables,
/// using `TextWrapMode::Extend` so rows never collapse into 1 word per line, and
/// flipping leftward/upward near viewport edges so content never clips.
fn render_floating_tooltip(
    ctx: &egui::Context,
    scope_id: egui::Id,
    theme: &Theme,
    icon_textures: &HashMap<String, Option<egui::TextureHandle>>,
    tip: &HoverTipData,
) {
    let screen = ctx.content_rect();
    let max_tip_w = (screen.width() - 24.0).clamp(180.0, 380.0);
    let font = egui::FontId::monospace(12.0);

    let mut longest_w = ctx.fonts_mut(|f| {
        f.layout_no_wrap(tip.clock.clone(), font.clone(), theme.palette.text)
            .size()
            .x
    });
    for (_, line) in &tip.readings {
        let w = ctx.fonts_mut(|f| {
            f.layout_no_wrap(line.clone(), font.clone(), theme.palette.text)
                .size()
                .x
                + 14.0
        });
        longest_w = longest_w.max(w);
    }
    for (_, line) in &tip.events {
        let w = ctx.fonts_mut(|f| {
            f.layout_no_wrap(line.clone(), font.clone(), theme.palette.text)
                .size()
                .x
                + 14.0
        });
        longest_w = longest_w.max(w);
    }
    for task in &tip.peaks {
        let count_suffix = if task.count > 1 {
            format!(" ×{}", task.count)
        } else {
            String::new()
        };
        let exited = if task.live_key.is_some() { "" } else { " (exited)" };
        let row_str = format!(
            "{}{}{}  {}",
            task.name,
            count_suffix,
            exited,
            format_peak_value(tip.kind, task.value)
        );
        let w = ctx.fonts_mut(|f| {
            f.layout_no_wrap(row_str, font.clone(), theme.palette.text)
                .size()
                .x
                + 30.0
        });
        longest_w = longest_w.max(w);
    }
    if !tip.peaks.is_empty() {
        let hint_w = ctx.fonts_mut(|f| {
            f.layout_no_wrap(
                "Click chart to pause & inspect".to_string(),
                egui::FontId::proportional(11.5),
                theme.palette.text_secondary,
            )
            .size()
            .x
        });
        longest_w = longest_w.max(hint_w);
    }

    let box_w = (longest_w + 24.0).min(max_tip_w);
    let line_count = 1
        + tip.readings.len()
        + tip.events.len()
        + if tip.peaks.is_empty() {
            0
        } else {
            2 + tip.peaks.len()
        };
    let box_h = line_count as f32 * 20.0 + 18.0;

    let x = if tip.anchor_px.x + box_w <= screen.max.x - 8.0 {
        tip.anchor_px.x
    } else {
        (tip.anchor_px.x - 24.0 - box_w).max(screen.min.x + 8.0)
    };
    let y = if tip.anchor_px.y + box_h <= screen.max.y - 8.0 {
        tip.anchor_px.y
    } else {
        (tip.anchor_px.y - box_h - 8.0).max(screen.min.y + 8.0)
    };

    egui::Area::new(scope_id.with(("garud_chart_tooltip", tip.kind)))
        .order(egui::Order::Tooltip)
        .interactable(false)
        .fixed_pos(egui::pos2(x, y))
        .show(ctx, |ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            egui::Frame::NONE
                .fill(theme.palette.tokens.elevated.gamma_multiply(0.98))
                .stroke(egui::Stroke::new(1.0, theme.palette.tokens.border))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.set_min_width(box_w - 20.0);
                    ui.set_max_width(max_tip_w);
                    ui.label(
                        egui::RichText::new(&tip.clock)
                            .monospace()
                            .size(12.0)
                            .color(theme.palette.text)
                            .strong(),
                    );
                    for (col, line) in &tip.readings {
                        ui.horizontal(|ui| {
                            let (r, _) =
                                ui.allocate_exact_size(egui::vec2(8.0, 12.0), egui::Sense::hover());
                            ui.painter().circle_filled(r.center(), 3.0, *col);
                            ui.label(
                                egui::RichText::new(line)
                                    .monospace()
                                    .size(12.0)
                                    .color(theme.palette.text),
                            );
                        });
                    }
                    for (ev_kind, ev) in &tip.events {
                        ui.horizontal(|ui| {
                            let (r, _) =
                                ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                            crate::icons::paint_event_marker(
                                ui.painter(),
                                r.center(),
                                6.5,
                                theme,
                                *ev_kind,
                            );
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(ev)
                                        .size(12.0)
                                        .color(theme.palette.text),
                                )
                                .wrap(),
                            );
                        });
                    }
                    if !tip.peaks.is_empty() {
                        ui.add_space(3.0);
                        let heading = if matches!(tip.kind, BentoKind::Memory) {
                            "Peak tasks (shared WS)"
                        } else {
                            "Peak tasks"
                        };
                        ui.label(
                            egui::RichText::new(heading)
                                .size(11.5)
                                .color(theme.palette.text_secondary)
                                .strong(),
                        );
                        for task in &tip.peaks {
                            let is_rem = is_remainder_name(&task.name);
                            let count_suffix = if !is_rem && task.count > 1 {
                                format!(" ×{}", task.count)
                            } else {
                                String::new()
                            };
                            let exited = if is_rem || task.live_key.is_some() {
                                ""
                            } else {
                                " (exited)"
                            };
                            let val_txt = format_peak_value(tip.kind, task.value);
                            ui.horizontal(|ui| {
                                if is_rem {
                                    let (ir, _) = ui.allocate_exact_size(
                                        egui::vec2(15.0, 15.0),
                                        egui::Sense::hover(),
                                    );
                                    crate::icons::paint_icon(
                                        ui.painter(),
                                        ir,
                                        crate::icons::Icon::Cpu,
                                        theme.palette.text_secondary,
                                        1.2,
                                    );
                                } else {
                                    paint_app_badge_sized(
                                        ui,
                                        theme,
                                        icon_textures,
                                        &task.image_path,
                                        &task.name,
                                        task.live_key.is_none(),
                                        15.0,
                                    );
                                }
                                ui.label(
                                    egui::RichText::new(format!(
                                        "{}{count_suffix}{exited}",
                                        task.name
                                    ))
                                    .size(12.0)
                                    .color(if !is_rem && task.live_key.is_some() {
                                        theme.palette.text
                                    } else {
                                        theme.palette.text_secondary
                                    }),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            egui::RichText::new(val_txt)
                                                .monospace()
                                                .size(12.0)
                                                .color(if is_rem {
                                                    theme.palette.text_secondary
                                                } else {
                                                    theme.palette.accent
                                                }),
                                        );
                                    },
                                );
                            });
                        }
                        ui.add_space(2.0);
                        ui.label(
                            egui::RichText::new("Click chart to pause & inspect")
                                .size(11.5)
                                .color(theme.palette.text_secondary),
                        );
                    }
                });
        });
}

fn peaks_for_frame<'a>(kind: BentoKind, frame: &'a TelemetryFrame) -> &'a [PeakTask] {
    match kind {
        BentoKind::Cpu => &frame.peaks.cpu,
        BentoKind::Memory => &frame.peaks.memory,
        BentoKind::Disk => &frame.peaks.disk,
        BentoKind::Net => &frame.peaks.net,
        BentoKind::Gpu(Some(idx)) => frame
            .peaks
            .gpu_adapters
            .get(idx)
            .map(Vec::as_slice)
            .unwrap_or(&frame.peaks.gpu),
        BentoKind::Gpu(None) => &frame.peaks.gpu,
        BentoKind::Events => &[],
    }
}

fn format_peak_value(kind: BentoKind, val: f64) -> String {
    match kind {
        BentoKind::Cpu | BentoKind::Gpu(_) => format!("{val:.1}%"),
        BentoKind::Memory => {
            if val >= 1024.0 * 1024.0 * 1024.0 {
                format!("{:.1} GB", val / (1024.0 * 1024.0 * 1024.0))
            } else {
                format!("{:.0} MB", val / (1024.0 * 1024.0))
            }
        }
        BentoKind::Disk => format!("{:.1} MB/s", val / 1_000_000.0),
        BentoKind::Net => format!("{:.1} Mbps", val * 8.0 / 1_000_000.0),
        BentoKind::Events => format!("{val:.0}"),
    }
}

fn find_live_process(processes: &[ProcessRecord], task: &PeakTask) -> Option<ProcessKey> {
    if task.pid == 0 {
        return None;
    }
    processes
        .iter()
        .find(|p| {
            p.pid == task.pid
                && p.end_time_ms.is_none()
                && (task.start_time_ms == 0
                    || p.start_time_ms == 0
                    || p.start_time_ms == task.start_time_ms)
        })
        .map(|p| (p.pid, p.start_time_ms))
}

fn nearest_frame<'a>(frames: &[&'a TelemetryFrame], target_x: f64) -> Option<&'a TelemetryFrame> {
    frames.iter().copied().min_by(|a, b| {
        ((a.timestamp_ms as f64 / 1000.0) - target_x)
            .abs()
            .total_cmp(&((b.timestamp_ms as f64 / 1000.0) - target_x).abs())
    })
}

#[allow(clippy::too_many_arguments)]
fn render_pinned_peak_card(
    ui: &mut egui::Ui,
    theme: &Theme,
    pinned: &PinnedChartHover,
    frames: &[&TelemetryFrame],
    processes: &[ProcessRecord],
    icon_textures: &HashMap<String, Option<egui::TextureHandle>>,
    show_seconds: bool,
    chart_frozen_ms: &mut Option<i64>,
    pinned_hover: &mut Option<PinnedChartHover>,
    select_process: &mut Option<ProcessKey>,
) {
    let Some(frame) = nearest_frame(frames, pinned.timestamp_sec) else {
        *pinned_hover = None;
        return;
    };
    let grouped_peaks = group_peak_tasks(pinned.kind, peaks_for_frame(pinned.kind, frame), processes);
    let clock = format_local_clock(frame.timestamp_ms as f64 / 1000.0, show_seconds);
    let title = match pinned.kind {
        BentoKind::Cpu => format!("CPU at {clock} · {:.1}%", frame.cpu.usage_percent),
        BentoKind::Memory => format!(
            "Memory at {clock} · {:.1} GB (shared WS)",
            frame.memory.ram_used_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
        ),
        BentoKind::Gpu(Some(idx)) => frame
            .gpu
            .adapters
            .get(idx)
            .map(|a| format!("GPU {} at {clock} · {:.1}%", a.index, a.util_pct))
            .unwrap_or_else(|| format!("GPU at {clock}")),
        BentoKind::Gpu(None) => format!("GPU at {clock} · {:.1}%", frame.gpu.usage_percent),
        BentoKind::Disk => format!(
            "Disk at {clock} · {:.1} MB/s",
            (frame.disk.read_bytes_per_sec + frame.disk.write_bytes_per_sec) as f64 / 1_000_000.0
        ),
        BentoKind::Net => format!(
            "Network at {clock} · {:.1} Mbps",
            (frame.network.down_bytes_per_sec + frame.network.up_bytes_per_sec) as f64 * 8.0
                / 1_000_000.0
        ),
        BentoKind::Events => format!("Processes at {clock} · {}", frame.process_count),
    };

    let screen = ui.ctx().content_rect();
    let est_w = (screen.width() - 16.0).clamp(220.0, 295.0);
    let est_h = (64.0 + grouped_peaks.len() as f32 * 28.0).min(260.0);
    let x = if pinned.anchor.x + est_w <= screen.max.x - 8.0 {
        pinned.anchor.x
    } else {
        (pinned.anchor.x - est_w - 8.0).max(screen.min.x + 8.0)
    };
    let y = if pinned.anchor.y + est_h <= screen.max.y - 8.0 {
        pinned.anchor.y
    } else {
        (pinned.anchor.y - est_h - 8.0).max(screen.min.y + 8.0)
    };

    egui::Area::new(ui.scope_id().with("pinned_peak_tasks"))
        .order(egui::Order::Foreground)
        .fixed_pos(egui::pos2(x, y))
        .show(ui.ctx(), |ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            egui::Frame::NONE
                .fill(theme.palette.tokens.elevated)
                .stroke(egui::Stroke::new(1.0, theme.palette.tokens.border))
                .corner_radius(theme.palette.tokens.radius)
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_min_width((est_w - 40.0).max(190.0));
                    ui.set_max_width(est_w);
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(title)
                                .size(13.0)
                                .color(theme.palette.text)
                                .strong(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .small_button("✕")
                                .on_hover_text("Close and resume live chart")
                                .clicked()
                            {
                                *pinned_hover = None;
                                *chart_frozen_ms = None;
                            }
                        });
                    });
                    ui.add_space(4.0);
                    if grouped_peaks.is_empty() {
                        ui.label(
                            egui::RichText::new("No recorded peak tasks for this sample.")
                                .size(12.0)
                                .color(theme.palette.text_secondary),
                        );
                    } else {
                        for task in grouped_peaks {
                            let val_txt = format_peak_value(pinned.kind, task.value);
                            let count_suffix = if task.count > 1 {
                                format!(" ×{}", task.count)
                            } else {
                                String::new()
                            };
                            if let Some(key) = task.live_key {
                                ui.horizontal(|ui| {
                                    paint_app_badge_sized(
                                        ui,
                                        theme,
                                        icon_textures,
                                        &task.image_path,
                                        &task.name,
                                        false,
                                        15.0,
                                    );
                                    let label = format!("{}{count_suffix}  ({val_txt})", task.name);
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                egui::RichText::new(label)
                                                    .size(12.0)
                                                    .color(theme.palette.accent),
                                            )
                                            .fill(theme.pill_track())
                                            .stroke(egui::Stroke::NONE),
                                        )
                                        .on_hover_text(format!("PID {} · Click to inspect", task.pid))
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .clicked()
                                    {
                                        *select_process = Some(key);
                                        *pinned_hover = None;
                                    }
                                });
                            } else if is_remainder_name(&task.name) {
                                ui.horizontal(|ui| {
                                    let (ir, _) = ui.allocate_exact_size(
                                        egui::vec2(15.0, 15.0),
                                        egui::Sense::hover(),
                                    );
                                    crate::icons::paint_icon(
                                        ui.painter(),
                                        ir,
                                        crate::icons::Icon::Cpu,
                                        theme.palette.text_secondary,
                                        1.2,
                                    );
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "{}  ({val_txt})",
                                            task.name
                                        ))
                                        .size(12.0)
                                        .color(theme.palette.text_secondary),
                                    );
                                });
                            } else {
                                ui.horizontal(|ui| {
                                    paint_app_badge_sized(
                                        ui,
                                        theme,
                                        icon_textures,
                                        &task.image_path,
                                        &task.name,
                                        true,
                                        15.0,
                                    );
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "{}{count_suffix} (exited) · {val_txt}",
                                            task.name
                                        ))
                                        .size(12.0)
                                        .color(theme.palette.text_secondary),
                                    );
                                });
                            }
                        }
                    }
                });
        });
}

fn nearest_value(pts: &[(f64, f64)], target_x: f64) -> Option<f64> {
    pts.iter()
        .min_by(|a, b| (a.0 - target_x).abs().total_cmp(&(b.0 - target_x).abs()))
        .map(|p| p.1)
}

/// Subdivides a curve via clamped Catmull-Rom interpolation for smooth curves.
pub fn smooth_catmull_rom(pts: &[(f64, f64)], min_y: f64, max_y: f64) -> Vec<(f64, f64)> {
    if pts.len() < 3 {
        return pts.to_vec();
    }
    const STEPS: usize = 5;
    let mut out = Vec::with_capacity(pts.len() * STEPS);
    let n = pts.len();
    for i in 0..n - 1 {
        let p0 = if i == 0 { pts[0] } else { pts[i - 1] };
        let p1 = pts[i];
        let p2 = pts[i + 1];
        let p3 = if i + 2 < n { pts[i + 2] } else { pts[n - 1] };

        for s in 0..STEPS {
            let t = s as f64 / STEPS as f64;
            let t2 = t * t;
            let t3 = t2 * t;
            let x = p1.0 + (p2.0 - p1.0) * t;
            let y = 0.5
                * ((2.0 * p1.1)
                    + (-p0.1 + p2.1) * t
                    + (2.0 * p0.1 - 5.0 * p1.1 + 4.0 * p2.1 - p3.1) * t2
                    + (-p0.1 + 3.0 * p1.1 - 3.0 * p2.1 + p3.1) * t3);
            out.push((x, y.clamp(min_y, max_y)));
        }
    }
    if let Some(&last) = pts.last() {
        out.push((last.0, last.1.clamp(min_y, max_y)));
    }
    out
}

/// Computes smooth feathered color for `val` along `base -> ramp.med -> ramp.high`
/// with gradual soft transitions around `warn` and `hot` so there are zero hard stripes.
pub fn ramp_color(val: f64, base: egui::Color32, ramp: HeatRamp) -> egui::Color32 {
    crate::theme::usage_ramp_color(val, ramp.warn, ramp.hot, base, ramp.med, ramp.high)
}

/// Subdivides segments that cross heat transition bands so vertex gradients stay silky smooth.
fn subdivide_for_heat(pts: &[(f64, f64)], ramp: HeatRamp) -> Vec<(f64, f64)> {
    if pts.len() < 2 {
        return pts.to_vec();
    }
    let span = ((ramp.hot - ramp.warn) * 0.25).max(1.0);
    let mut out = Vec::with_capacity(pts.len() * 2);
    for win in pts.windows(2) {
        let (x0, y0) = win[0];
        let (x1, y1) = win[1];
        let dy = (y1 - y0).abs();
        let steps = if dy > span {
            ((dy / span).ceil() as usize).clamp(2, 8)
        } else {
            1
        };
        for s in 0..steps {
            let t = s as f64 / steps as f64;
            out.push((x0 + (x1 - x0) * t, y0 + (y1 - y0) * t));
        }
    }
    if let Some(&last) = pts.last() {
        out.push(last);
    }
    out
}

/// Paints a smooth 4-stop feathered vertical `egui::Mesh` (`top_alpha` at the curve -> 0% at floor).
#[allow(clippy::too_many_arguments)]
fn paint_feathered_heat_fill(
    painter: &egui::Painter,
    smoothed: &[(f64, f64)],
    to_screen: &dyn Fn(f64, f64) -> egui::Pos2,
    floor_y: f32,
    y_min: f64,
    base: egui::Color32,
    ramp: HeatRamp,
    top_alpha: f32,
) {
    let pts = subdivide_for_heat(smoothed, ramp);
    if pts.len() < 2 {
        return;
    }

    const STOPS: usize = 4;
    let mut mesh = egui::Mesh::default();
    mesh.reserve_vertices(pts.len() * STOPS);
    mesh.reserve_triangles((pts.len() - 1) * (STOPS - 1) * 2);

    let stops = [
        (0.0_f32, top_alpha),
        (0.35, top_alpha * 0.615),
        (0.70, top_alpha * 0.23),
        (1.0, 0.0),
    ];

    for &(x, y_val) in &pts {
        let top = to_screen(x, y_val);
        let top_y = top.y.min(floor_y);
        for (frac_down, alpha) in stops {
            let y_px = top_y + (floor_y - top_y) * frac_down;
            let sample_val = y_val + (y_min - y_val) * f64::from(frac_down);
            let col = if alpha <= 0.0 {
                egui::Color32::TRANSPARENT
            } else {
                ramp_color(sample_val, base, ramp).gamma_multiply(alpha)
            };
            mesh.colored_vertex(egui::pos2(top.x, y_px), col);
        }
    }

    for col_idx in 0..pts.len() - 1 {
        let c0 = (col_idx * STOPS) as u32;
        let c1 = ((col_idx + 1) * STOPS) as u32;
        for row in 0..(STOPS as u32 - 1) {
            mesh.add_triangle(c0 + row, c1 + row, c0 + row + 1);
            mesh.add_triangle(c1 + row, c1 + row + 1, c0 + row + 1);
        }
    }
    painter.add(egui::Shape::mesh(mesh));
}

fn paint_feathered_solid_line(
    painter: &egui::Painter,
    smoothed: &[(f64, f64)],
    to_screen: &dyn Fn(f64, f64) -> egui::Pos2,
    base: egui::Color32,
    ramp: Option<HeatRamp>,
    width: f32,
) {
    let pts = match ramp {
        Some(r) => subdivide_for_heat(smoothed, r),
        None => smoothed.to_vec(),
    };
    for win in pts.windows(2) {
        let mid_val = 0.5 * (win[0].1 + win[1].1);
        let col = match ramp {
            Some(r) => ramp_color(mid_val, base, r),
            None => base,
        };
        painter.line_segment(
            [to_screen(win[0].0, win[0].1), to_screen(win[1].0, win[1].1)],
            egui::Stroke::new(width, col),
        );
    }
}

/// Paints a smooth vertical vertex gradient under a curve using `egui::Mesh`
/// (~26% accent alpha at the curve -> 0% transparent at `floor_y`).
pub fn paint_mesh_gradient(
    painter: &egui::Painter,
    curve: &[egui::Pos2],
    floor_y: f32,
    accent: egui::Color32,
) {
    paint_mesh_gradient_alpha(painter, curve, floor_y, accent, 0.26);
}

fn paint_mesh_gradient_alpha(
    painter: &egui::Painter,
    curve: &[egui::Pos2],
    floor_y: f32,
    accent: egui::Color32,
    top_alpha: f32,
) {
    if curve.len() < 2 {
        return;
    }
    let top_color = accent.gamma_multiply(top_alpha);
    let bot_color = egui::Color32::TRANSPARENT;

    let mut mesh = egui::Mesh::default();
    mesh.reserve_vertices(curve.len() * 2);
    mesh.reserve_triangles((curve.len() - 1) * 2);

    for &pt in curve {
        let clamped_y = pt.y.min(floor_y);
        mesh.colored_vertex(egui::pos2(pt.x, clamped_y), top_color);
        mesh.colored_vertex(egui::pos2(pt.x, floor_y), bot_color);
    }

    for i in 0..curve.len() - 1 {
        let base = (i * 2) as u32;
        mesh.add_triangle(base, base + 2, base + 1);
        mesh.add_triangle(base + 2, base + 3, base + 1);
    }
    painter.add(egui::Shape::mesh(mesh));
}

struct CapBarSegment {
    id_tag: &'static str,
    frac: f64,
    base: egui::Color32,
    ramp: HeatRamp,
    scale_max: f64,
    tooltip: String,
}

enum CardCapacityBar {
    None,
    Single(CapBarSegment),
    Split {
        left: CapBarSegment,
        right: CapBarSegment,
    },
    GpuHero {
        util: CapBarSegment,
        vram: Option<CapBarSegment>,
    },
}

fn build_capacity_bar(
    kind: BentoKind,
    theme: &Theme,
    latest: Option<&TelemetryFrame>,
) -> CardCapacityBar {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MB: f64 = 1_000_000.0;

    let ramp_a = |warn: f64, hot: f64| HeatRamp {
        warn,
        hot,
        med: theme.chart.med_a,
        high: theme.chart.high_a,
    };
    let ramp_b = |warn: f64, hot: f64| HeatRamp {
        warn,
        hot,
        med: theme.chart.med_b,
        high: theme.chart.high_b,
    };

    match kind {
        BentoKind::Cpu => {
            let pct = latest.map(|f| f.cpu.usage_percent as f64).unwrap_or(0.0);
            CardCapacityBar::Single(CapBarSegment {
                id_tag: "cap_cpu",
                frac: (pct / 100.0).clamp(0.0, 1.0),
                base: theme.chart.cpu,
                ramp: ramp_a(60.0, 85.0),
                scale_max: 100.0,
                tooltip: format!("CPU capacity: {pct:.1}%"),
            })
        }
        BentoKind::Memory => {
            let (used_gb, standby_gb, total_gb) = latest
                .map(|f| {
                    (
                        f.memory.ram_used_bytes as f64 / GIB,
                        f.memory.compressed_cached_bytes as f64 / GIB,
                        f.memory.ram_total_bytes as f64 / GIB,
                    )
                })
                .unwrap_or((0.0, 0.0, 0.0));
            let frac = if total_gb > 0.0 {
                (used_gb / total_gb).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let free_gb = (total_gb - used_gb - standby_gb).max(0.0);
            let pct = frac * 100.0;
            let tooltip = if total_gb > 0.0 {
                format!(
                    "Memory composition\nUsed: {used_gb:.1} GB ({pct:.0}%)\nStandby / Compressed: {standby_gb:.1} GB\nFree: {free_gb:.1} GB"
                )
            } else {
                "Memory composition".to_string()
            };
            CardCapacityBar::Single(CapBarSegment {
                id_tag: "cap_mem",
                frac,
                base: theme.chart.memory,
                ramp: ramp_a(70.0, 88.0),
                scale_max: 100.0,
                tooltip,
            })
        }
        BentoKind::Gpu(None) => {
            if let Some(f) = latest.filter(|f| f.gpu.adapters.len() > 1) {
                let a0 = &f.gpu.adapters[0];
                let a1 = &f.gpu.adapters[1];
                CardCapacityBar::Split {
                    left: CapBarSegment {
                        id_tag: "cap_gpu0",
                        frac: (a0.util_pct as f64 / 100.0).clamp(0.0, 1.0),
                        base: theme.chart.gpu0,
                        ramp: ramp_a(60.0, 85.0),
                        scale_max: 100.0,
                        tooltip: format!(
                            "GPU {} ({}): {:.1}%",
                            a0.index,
                            short_gpu_label(&a0.name),
                            a0.util_pct
                        ),
                    },
                    right: CapBarSegment {
                        id_tag: "cap_gpu1",
                        frac: (a1.util_pct as f64 / 100.0).clamp(0.0, 1.0),
                        base: theme.chart.gpu1,
                        ramp: ramp_b(60.0, 85.0),
                        scale_max: 100.0,
                        tooltip: format!(
                            "GPU {} ({}): {:.1}%",
                            a1.index,
                            short_gpu_label(&a1.name),
                            a1.util_pct
                        ),
                    },
                }
            } else {
                let pct = latest.map(|f| f.gpu.usage_percent as f64).unwrap_or(0.0);
                CardCapacityBar::Single(CapBarSegment {
                    id_tag: "cap_gpu",
                    frac: (pct / 100.0).clamp(0.0, 1.0),
                    base: theme.chart.gpu0,
                    ramp: ramp_a(60.0, 85.0),
                    scale_max: 100.0,
                    tooltip: format!("GPU utilization: {pct:.1}%"),
                })
            }
        }
        BentoKind::Gpu(Some(idx)) => {
            let adapter = latest.and_then(|f| f.gpu.adapters.get(idx));
            let pct = adapter.map(|a| a.util_pct as f64).unwrap_or(0.0);
            let base = if idx % 2 == 0 {
                theme.chart.gpu0
            } else {
                theme.chart.gpu1
            };
            let tip = adapter
                .map(|a| {
                    format!(
                        "GPU {} ({}): {:.1}%",
                        a.index,
                        short_gpu_label(&a.name),
                        a.util_pct
                    )
                })
                .unwrap_or_else(|| format!("GPU {idx}: —"));
            let vram = adapter.and_then(|a| {
                (a.vram_total_mb > 0).then(|| {
                    let vram_frac = (a.vram_used_mb as f64 / a.vram_total_mb as f64).clamp(0.0, 1.0);
                    CapBarSegment {
                        id_tag: "cap_gpu_vram",
                        frac: vram_frac,
                        base: theme.chart.memory,
                        ramp: ramp_a(70.0, 88.0),
                        scale_max: 100.0,
                        tooltip: format!(
                            "VRAM {:.1} / {:.1} GB",
                            a.vram_used_mb as f64 / 1024.0,
                            a.vram_total_mb as f64 / 1024.0
                        ),
                    }
                })
            });
            CardCapacityBar::GpuHero {
                util: CapBarSegment {
                    id_tag: if idx % 2 == 0 { "cap_gpu_h0" } else { "cap_gpu_h1" },
                    frac: (pct / 100.0).clamp(0.0, 1.0),
                    base,
                    ramp: ramp_a(60.0, 85.0),
                    scale_max: 100.0,
                    tooltip: tip,
                },
                vram,
            }
        }
        BentoKind::Disk => {
            let total_mb_s = latest
                .map(|f| (f.disk.read_bytes_per_sec + f.disk.write_bytes_per_sec) as f64 / MB)
                .unwrap_or(0.0);
            CardCapacityBar::Single(CapBarSegment {
                id_tag: "cap_disk",
                frac: (total_mb_s / 250.0).clamp(0.0, 1.0),
                base: theme.chart.disk_read,
                ramp: ramp_a(50.0, 250.0),
                scale_max: 250.0,
                tooltip: format!(
                    "Disk throughput load: {total_mb_s:.1} / 250 MB/s (throughput scale, not a fixed drive cap)"
                ),
            })
        }
        BentoKind::Net | BentoKind::Events => CardCapacityBar::None,
    }
}

fn animate_cap_frac(ui: &egui::Ui, id: egui::Id, target_frac: f32, live_active: bool) -> f32 {
    let target = target_frac.clamp(0.0, 1.0);
    let dur = if live_active { 0.22 } else { 0.0 };
    let anim = ui.ctx().animate_value_with_time(id, target, dur);
    if live_active && (anim - target).abs() > 0.002 {
        ui.ctx().request_repaint();
    }
    anim.clamp(0.0, 1.0)
}

#[allow(clippy::too_many_arguments)]
fn paint_rounded_bottom_band(
    painter: &egui::Painter,
    outer_left: f32,
    outer_right: f32,
    radius_left: f32,
    radius_right: f32,
    y_top: f32,
    y_bot: f32,
    fill_left: f32,
    fill_right: f32,
    color_at: &dyn Fn(f32) -> egui::Color32,
) {
    if fill_right <= fill_left || y_bot <= y_top || outer_right <= outer_left {
        return;
    }

    const ROWS: usize = 4;
    const COLS: usize = 8;
    let span = (fill_right - fill_left).max(0.001);
    let mut mesh = egui::Mesh::default();
    mesh.reserve_vertices((ROWS + 1) * (COLS + 1));
    mesh.reserve_triangles(ROWS * COLS * 2);

    let corner_inset = |r: f32, dy: f32| -> f32 {
        if r <= 0.0 || dy >= r {
            0.0
        } else {
            r - (r * r - (r - dy) * (r - dy)).max(0.0).sqrt()
        }
    };

    for row in 0..=ROWS {
        let vy = row as f32 / ROWS as f32;
        let y = y_top + (y_bot - y_top) * vy;
        let dy = (y_bot - y).max(0.0);
        let row_min_x = (outer_left + corner_inset(radius_left, dy)).max(fill_left);
        let row_max_x = (outer_right - corner_inset(radius_right, dy)).min(fill_right);
        let seg_w = (row_max_x - row_min_x).max(0.0);

        for col in 0..=COLS {
            let vc = col as f32 / COLS as f32;
            let x = row_min_x + seg_w * vc;
            let frac_along = ((x - fill_left) / span).clamp(0.0, 1.0);
            mesh.colored_vertex(egui::pos2(x, y), color_at(frac_along));
        }
    }

    let stride = (COLS + 1) as u32;
    for row in 0..ROWS as u32 {
        for col in 0..COLS as u32 {
            let a = row * stride + col;
            let b = a + 1;
            let c = (row + 1) * stride + col;
            let d = c + 1;
            mesh.add_triangle(a, b, c);
            mesh.add_triangle(b, d, c);
        }
    }
    painter.add(egui::Shape::mesh(mesh));
}

#[allow(clippy::too_many_arguments)]
fn paint_cap_segment_in_band(
    ui: &egui::Ui,
    theme: &Theme,
    id: egui::Id,
    outer_left: f32,
    outer_right: f32,
    radius_left: f32,
    radius_right: f32,
    seg_left: f32,
    seg_right: f32,
    y_top: f32,
    y_bot: f32,
    seg: &CapBarSegment,
    heat_zones: bool,
    live_active: bool,
    with_tooltip: bool,
) {
    let painter = ui.painter();
    let track_color = theme.palette.text_secondary.gamma_multiply(0.09);
    paint_rounded_bottom_band(
        painter,
        outer_left,
        outer_right,
        radius_left,
        radius_right,
        y_top,
        y_bot,
        seg_left,
        seg_right,
        &|_| track_color,
    );

    let anim_frac = animate_cap_frac(ui, id, seg.frac as f32, live_active);
    let seg_w = (seg_right - seg_left).max(0.0);
    if anim_frac > 0.002 && seg_w > 1.0 {
        let min_visible = if seg_left <= outer_left + 1.0 {
            radius_left * 0.45 + 2.0
        } else {
            2.0
        };
        let fill_right = (seg_left + seg_w * anim_frac).max(seg_left + min_visible).min(seg_right);
        paint_rounded_bottom_band(
            painter,
            outer_left,
            outer_right,
            radius_left,
            radius_right,
            y_top,
            y_bot,
            seg_left,
            fill_right,
            &|t_along| {
                let t_full = (t_along * anim_frac).clamp(0.0, 1.0);
                if heat_zones {
                    ramp_color(f64::from(t_full) * seg.scale_max, seg.base, seg.ramp)
                } else {
                    seg.base
                }
            },
        );
    }

    if with_tooltip {
        let hit_rect = egui::Rect::from_min_max(
            egui::pos2(seg_left, y_top - 1.0),
            egui::pos2(seg_right, y_bot + 1.0),
        );
        ui.interact(hit_rect, id.with("tip"), egui::Sense::hover())
            .on_hover_text(seg.tooltip.clone());
    }
}

#[allow(clippy::too_many_arguments)]
fn render_card_capacity_bar(
    ui: &mut egui::Ui,
    theme: &Theme,
    kind: BentoKind,
    card_rect: egui::Rect,
    compact_card: bool,
    cap_bar: &CardCapacityBar,
    heat_zones: bool,
    live_active: bool,
) {
    if matches!(cap_bar, CardCapacityBar::None) {
        return;
    }
    let inset = if theme.palette.is_dark { 0.0 } else { 0.5 };
    let outer_left = card_rect.min.x + inset;
    let outer_right = card_rect.max.x - inset;
    let radius = (theme.palette.tokens.radius - inset).max(0.0);
    let bar_h = if compact_card { 3.0 } else { 3.5 };
    let y_bot = card_rect.max.y - inset;
    let y_top = y_bot - bar_h;
    let base_id = ui.scope_id().with(kind);

    match cap_bar {
        CardCapacityBar::None => {}
        CardCapacityBar::Single(seg) => {
            paint_cap_segment_in_band(
                ui,
                theme,
                base_id.with(seg.id_tag),
                outer_left,
                outer_right,
                radius,
                radius,
                outer_left,
                outer_right,
                y_top,
                y_bot,
                seg,
                heat_zones,
                live_active,
                true,
            );
        }
        CardCapacityBar::Split { left, right } => {
            let mid = 0.5 * (outer_left + outer_right);
            let left_end = (mid - 2.0).max(outer_left + 4.0);
            let right_start = (mid + 2.0).min(outer_right - 4.0);
            paint_cap_segment_in_band(
                ui,
                theme,
                base_id.with(left.id_tag),
                outer_left,
                outer_right,
                radius,
                0.0,
                outer_left,
                left_end,
                y_top,
                y_bot,
                left,
                heat_zones,
                live_active,
                true,
            );
            paint_cap_segment_in_band(
                ui,
                theme,
                base_id.with(right.id_tag),
                outer_left,
                outer_right,
                0.0,
                radius,
                right_start,
                outer_right,
                y_top,
                y_bot,
                right,
                heat_zones,
                live_active,
                true,
            );
        }
        CardCapacityBar::GpuHero { util, vram } => {
            paint_cap_segment_in_band(
                ui,
                theme,
                base_id.with(util.id_tag),
                outer_left,
                outer_right,
                radius,
                radius,
                outer_left,
                outer_right,
                y_top,
                y_bot,
                util,
                heat_zones,
                live_active,
                true,
            );
            if let Some(vram_seg) = vram {
                let v_left = card_rect.min.x + 12.0;
                let v_right = (card_rect.max.x - 12.0).max(v_left + 12.0);
                let v_bot = y_top - 2.5;
                let v_top = v_bot - 3.0;
                paint_cap_segment_in_band(
                    ui,
                    theme,
                    base_id.with(vram_seg.id_tag),
                    v_left,
                    v_right,
                    1.5,
                    1.5,
                    v_left,
                    v_right,
                    v_top,
                    v_bot,
                    vram_seg,
                    heat_zones,
                    live_active,
                    true,
                );
            }
        }
    }
}

fn downsample_minimap_points(raw: Vec<(f64, f32)>, max_pts: usize) -> Vec<(f64, f32)> {
    if raw.len() <= max_pts || max_pts < 4 {
        return raw;
    }
    let mut out = Vec::with_capacity(max_pts);
    let inner = max_pts - 2;
    let last_idx = raw.len() - 1;
    out.push(raw[0]);
    for b in 0..inner {
        let start = 1 + (b * (last_idx - 1)) / inner;
        let end = (1 + ((b + 1) * (last_idx - 1)) / inner).max(start + 1).min(last_idx);
        let mut best = raw[start];
        for &pt in &raw[start..end] {
            if pt.1 > best.1 {
                best = pt;
            }
        }
        out.push(best);
    }
    out.push(raw[last_idx]);
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_slim_overview(
    ui: &mut egui::Ui,
    theme: &Theme,
    tab: MetricTab,
    show_cpu_card: bool,
    mini_frames: &[&TelemetryFrame],
    latest: Option<&TelemetryFrame>,
    view_bounds: (f64, f64),
    is_live_edge: bool,
    custom_window_sec: &mut Option<f64>,
    chart_frozen_ms: &mut Option<i64>,
    pinned_hover: &mut Option<PinnedChartHover>,
) -> bool {
    let mut view_end = *chart_frozen_ms;
    render_slim_overview_with_view_end(
        ui,
        theme,
        tab,
        show_cpu_card,
        mini_frames,
        latest,
        view_bounds,
        is_live_edge,
        custom_window_sec,
        chart_frozen_ms,
        &mut view_end,
        pinned_hover,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_slim_overview_with_view_end(
    ui: &mut egui::Ui,
    theme: &Theme,
    tab: MetricTab,
    show_cpu_card: bool,
    mini_frames: &[&TelemetryFrame],
    latest: Option<&TelemetryFrame>,
    view_bounds: (f64, f64),
    is_live_edge: bool,
    custom_window_sec: &mut Option<f64>,
    chart_frozen_ms: &mut Option<i64>,
    chart_view_end_ms: &mut Option<i64>,
    pinned_hover: &mut Option<PinnedChartHover>,
) -> bool {
    // Vertical anatomy:
    //   [0..8]   headroom for the amber paused diamond cap above the floating frame
    //   [8..42]  floating selection frame (overhangs rail by 5 px above and 5 px below)
    //   [13..37] recessed 24 px track rail containing waveform + inactive dim veils
    //   [43..60] clean tick marks & clock-aligned timestamps below the rail/frame
    const SCRUB_TOTAL_H: f32 = 60.0;
    const LENS_TOP_OFF: f32 = 8.0;
    const LENS_OVERHANG: f32 = 5.0;
    const RAIL_H: f32 = 24.0;
    const RAIL_TOP_OFF: f32 = LENS_TOP_OFF + LENS_OVERHANG;

    let strip_w = ui.available_width().max(80.0);
    let (rect, resp) = ui.allocate_exact_size(
        egui::vec2(strip_w, SCRUB_TOTAL_H),
        egui::Sense::click_and_drag(),
    );
    let rail_rect = egui::Rect::from_min_max(
        egui::pos2(rect.min.x, rect.min.y + RAIL_TOP_OFF),
        egui::pos2(rect.max.x, rect.min.y + RAIL_TOP_OFF + RAIL_H),
    );
    let lens_top_y = rect.min.y + LENS_TOP_OFF;
    let lens_bottom_y = rail_rect.max.y + LENS_OVERHANG;

    let (color, raw_pts, y_min, y_max): (egui::Color32, Vec<(f64, f32)>, f32, f32) = match tab {
        MetricTab::All | MetricTab::Cpu => {
            let pts = mini_frames
                .iter()
                .map(|f| (f.timestamp_ms as f64 / 1000.0, f.cpu.usage_percent))
                .collect();
            (theme.chart.cpu, pts, 0.0, 100.0)
        }
        MetricTab::Memory => {
            let pts = mini_frames
                .iter()
                .map(|f| {
                    let pct = if f.memory.ram_total_bytes > 0 {
                        f.memory.ram_used_bytes as f32 / f.memory.ram_total_bytes as f32 * 100.0
                    } else {
                        0.0
                    };
                    (f.timestamp_ms as f64 / 1000.0, pct)
                })
                .collect();
            (theme.chart.memory, pts, 0.0, 100.0)
        }
        MetricTab::Gpu => {
            let pts = mini_frames
                .iter()
                .map(|f| (f.timestamp_ms as f64 / 1000.0, f.gpu.usage_percent))
                .collect();
            (theme.chart.gpu0, pts, 0.0, 100.0)
        }
        MetricTab::GpuAdapter(idx) => {
            let pts = mini_frames
                .iter()
                .map(|f| {
                    (
                        f.timestamp_ms as f64 / 1000.0,
                        f.gpu.adapters.get(idx).map(|a| a.util_pct).unwrap_or(0.0),
                    )
                })
                .collect();
            let c = if idx % 2 == 0 {
                theme.chart.gpu0
            } else {
                theme.chart.gpu1
            };
            (c, pts, 0.0, 100.0)
        }
        MetricTab::Disk => {
            let pts: Vec<(f64, f32)> = mini_frames
                .iter()
                .map(|f| {
                    (
                        f.timestamp_ms as f64 / 1000.0,
                        (f.disk.read_bytes_per_sec + f.disk.write_bytes_per_sec) as f32 / 1_000_000.0,
                    )
                })
                .collect();
            let peak = pts.iter().map(|p| p.1).fold(1.0_f32, f32::max);
            (theme.chart.disk_read, pts, 0.0, peak)
        }
        MetricTab::Net => {
            let pts: Vec<(f64, f32)> = mini_frames
                .iter()
                .map(|f| {
                    (
                        f.timestamp_ms as f64 / 1000.0,
                        (f.network.down_bytes_per_sec + f.network.up_bytes_per_sec) as f32 * 8.0
                            / 1_000_000.0,
                    )
                })
                .collect();
            let peak = pts.iter().map(|p| p.1).fold(1.0_f32, f32::max);
            (theme.chart.net_down, pts, 0.0, peak)
        }
        MetricTab::Processes => {
            let pts: Vec<(f64, f32)> = mini_frames
                .iter()
                .map(|f| (f.timestamp_ms as f64 / 1000.0, f.process_count as f32))
                .collect();
            let lo = pts.iter().map(|p| p.1).fold(f32::INFINITY, f32::min);
            let hi = pts.iter().map(|p| p.1).fold(0.0_f32, f32::max);
            let ymin = if lo.is_finite() && hi > 0.0 {
                (lo - 10.0).max(0.0)
            } else {
                0.0
            };
            let ymax = (hi + 12.0).max(ymin + 20.0);
            (theme.chart.processes, pts, ymin, ymax)
        }
        MetricTab::Temps => {
            let pts: Vec<(f64, f32)> = mini_frames
                .iter()
                .filter_map(|f| {
                    let hot = [
                        f.cpu.package_temp_c,
                        f.disk.temp_c,
                        f.gpu.adapters.iter().filter_map(|a| a.temp_c).reduce(f32::max),
                    ]
                    .into_iter()
                    .flatten()
                    .reduce(f32::max)?;
                    Some((f.timestamp_ms as f64 / 1000.0, hot))
                })
                .collect();
            let hi = pts.iter().map(|p| p.1).fold(90.0_f32, f32::max);
            (theme.subsystem.temp, pts, 20.0, hi.max(90.0))
        }
        MetricTab::Power => {
            let pts: Vec<(f64, f32)> = mini_frames
                .iter()
                .filter_map(|f| Some((f.timestamp_ms as f64 / 1000.0, f.battery.percent?)))
                .collect();
            (theme.chart.net_down, pts, 0.0, 100.0)
        }
    };

    let (view_x_min, view_x_max) = view_bounds;
    let view_span = (view_x_max - view_x_min).max(1.0);
    let first_s = mini_frames
        .first()
        .map(|f| f.timestamp_ms as f64 / 1000.0)
        .unwrap_or(view_x_min);
    let last_s = mini_frames
        .last()
        .map(|f| f.timestamp_ms as f64 / 1000.0)
        .unwrap_or(view_x_max);
    let mini_x_min = first_s.min(view_x_min);
    let mini_x_max = last_s.max(view_x_max);
    let mini_span = (mini_x_max - mini_x_min).max(view_span).max(1.0);
    let show_secs = mini_span < 120.0;

    let show_cpu_fallback = tab == MetricTab::All && !show_cpu_card;
    let left_text = format_local_clock(mini_x_min, show_secs);
    let right_text = if show_cpu_fallback {
        latest
            .map(|f| format!("CPU {:.1}%", f.cpu.usage_percent))
            .unwrap_or_else(|| format_local_clock(mini_x_max, show_secs))
    } else {
        format_local_clock(mini_x_max, show_secs)
    };

    let painter = ui.painter();
    let rail_bg = if theme.palette.is_dark {
        egui::Color32::from_black_alpha(96)
    } else {
        egui::Color32::from_black_alpha(18)
    };
    let rail_stroke = egui::Stroke::new(
        1.0,
        theme
            .palette
            .tokens
            .border
            .gamma_multiply(if resp.hovered() || resp.dragged() {
                0.78
            } else if theme.palette.is_dark {
                0.50
            } else {
                0.65
            }),
    );
    // Recessed track rail (shorter tube behind the taller floating selection frame).
    painter.rect(
        rail_rect,
        egui::CornerRadius::same(7),
        rail_bg,
        rail_stroke,
        egui::StrokeKind::Inside,
    );
    // Subtle inner top groove shadow to sell the recessed rail depth.
    painter.line_segment(
        [
            egui::pos2(rail_rect.min.x + 7.0, rail_rect.min.y + 1.0),
            egui::pos2(rail_rect.max.x - 7.0, rail_rect.min.y + 1.0),
        ],
        egui::Stroke::new(
            1.0,
            egui::Color32::from_black_alpha(if theme.palette.is_dark { 72 } else { 20 }),
        ),
    );

    let font = egui::FontId::monospace(11.0);
    let left_w = painter
        .layout_no_wrap(left_text.clone(), font.clone(), theme.palette.text_secondary)
        .size()
        .x;
    let right_w = painter
        .layout_no_wrap(right_text.clone(), font.clone(), theme.palette.text_secondary)
        .size()
        .x;
    let min_side_w = if show_secs { 58.0 } else { 42.0 };
    let left_slot = 10.0 + left_w.max(min_side_w) + 8.0;
    let right_slot = if show_cpu_fallback {
        (right_w + 12.0).max(94.0) + 10.0
    } else {
        10.0 + right_w.max(min_side_w) + 8.0
    };
    let graph_min_x = rail_rect.min.x + left_slot;
    let graph_max_x = (rail_rect.max.x - right_slot).max(graph_min_x + 12.0);
    let graph_rect = egui::Rect::from_min_max(
        egui::pos2(graph_min_x, rail_rect.min.y + 2.0),
        egui::pos2(graph_max_x, rail_rect.max.y - 2.0),
    );
    let full_track_rect = egui::Rect::from_min_max(
        egui::pos2(graph_min_x, rail_rect.min.y + 1.0),
        egui::pos2(graph_max_x, rail_rect.max.y - 1.0),
    );

    let sampled = downsample_minimap_points(raw_pts, 180);
    if sampled.len() >= 2 && graph_rect.width() > 16.0 {
        let y_span = (y_max - y_min).max(0.001);
        let pts: Vec<egui::Pos2> = sampled
            .iter()
            .map(|&(x_s, v)| {
                let tx = ((x_s - mini_x_min) / mini_span).clamp(0.0, 1.0) as f32;
                let ty = ((v - y_min) / y_span).clamp(0.0, 1.0);
                egui::pos2(
                    graph_rect.min.x + tx * graph_rect.width(),
                    graph_rect.max.y - ty * graph_rect.height(),
                )
            })
            .collect();

        let clipped = painter.with_clip_rect(graph_rect);
        paint_mesh_gradient_alpha(&clipped, &pts, graph_rect.max.y, color, 0.22);
        clipped.add(egui::Shape::line(
            pts,
            egui::Stroke::new(1.3, color.gamma_multiply(0.86)),
        ));
    }

    // Compute active lens screen coordinates before drawing ticks/markers/interactions.
    let f0 = ((view_x_min - mini_x_min) / mini_span).clamp(0.0, 1.0) as f32;
    let f1 = ((view_x_max - mini_x_min) / mini_span).clamp(0.0, 1.0) as f32;
    let raw_w = (f1 - f0) * graph_rect.width();
    let lens_w = raw_w.clamp(16.0, graph_rect.width().max(16.0));
    let vx1 = if is_live_edge && f1 >= 0.995 {
        graph_rect.max.x
    } else {
        (graph_rect.min.x + f1 * graph_rect.width())
            .max(graph_rect.min.x + lens_w)
            .min(graph_rect.max.x)
    };
    let vx0 = (vx1 - lens_w).max(graph_rect.min.x);
    let frozen_px = chart_frozen_ms.map(|frozen_ms| {
        let ff = ((frozen_ms as f64 / 1000.0 - mini_x_min) / mini_span).clamp(0.0, 1.0) as f32;
        (graph_rect.min.x + ff * graph_rect.width())
            .clamp(graph_rect.min.x + 1.0, graph_rect.max.x - 1.0)
    });

    // Clean dedicated row below the rail & overhanging frame for ticks and timestamps.
    if graph_rect.width() > 36.0 {
        let tick_top_y = lens_bottom_y + 1.5;
        let step_s = choose_tick_step_sec(mini_span, graph_rect.width());
        let tz_off = local_offset_seconds() as f64;
        let first_tick_local = ((mini_x_min + tz_off) / step_s).ceil() * step_s;
        let mut t = first_tick_local - tz_off;
        let tick_col = theme.palette.text_secondary.gamma_multiply(0.38);
        let tick_label_col = theme.palette.text_secondary.gamma_multiply(0.68);
        let tick_font = egui::FontId::monospace(crate::theme::type_scale::MICRO);
        let mut last_tick_x = f32::NEG_INFINITY;
        let mut last_label_right = graph_rect.min.x - 2.0;
        let mut tick_count = 0usize;

        while t < mini_x_max && tick_count < 64 {
            let f = ((t - mini_x_min) / mini_span) as f32;
            let tx = graph_rect.min.x + f * graph_rect.width();
            if tx > graph_rect.min.x + 8.0
                && tx < graph_rect.max.x - 8.0
                && tx - last_tick_x >= 20.0
            {
                let is_major = (t + tz_off).rem_euclid(step_s * 2.0) < 1.0
                    || step_s >= 300.0 && graph_rect.width() >= 220.0;
                let tick_h = if is_major { 4.0 } else { 2.5 };
                painter.line_segment(
                    [
                        egui::pos2(tx, tick_top_y),
                        egui::pos2(tx, tick_top_y + tick_h),
                    ],
                    egui::Stroke::new(1.0, tick_col),
                );
                last_tick_x = tx;

                if is_major && graph_rect.width() >= 220.0 {
                    let lbl = format_local_clock(t, step_s < 60.0);
                    let lw = painter
                        .layout_no_wrap(lbl.clone(), tick_font.clone(), tick_label_col)
                        .size()
                        .x;
                    let lx_left = tx - lw * 0.5;
                    let lx_right = tx + lw * 0.5;
                    if lx_left > last_label_right + 18.0 && lx_right < graph_rect.max.x - 4.0 {
                        painter.text(
                            egui::pos2(tx, tick_top_y + 4.5),
                            egui::Align2::CENTER_TOP,
                            lbl,
                            tick_font.clone(),
                            tick_label_col,
                        );
                        last_label_right = lx_right;
                    }
                }
            }
            t += step_s;
            tick_count += 1;
        }
    }

    // Track drag mode (pan vs resize left/right handle) cleanly in egui temp memory.
    let drag_id = ui.scope_id().with("minimap_scrub_drag");
    let mut active_drag = ui.data(|d| d.get_temp::<ScrubDragMode>(drag_id));
    let handle_hit = (lens_w * 0.30).clamp(10.0, 14.0);
    let mid_lens = 0.5 * (vx0 + vx1);
    let hits_left = |x: f32| (x - vx0).abs() <= handle_hit && x < mid_lens;
    let hits_right = |x: f32| (x - vx1).abs() <= handle_hit && x >= mid_lens;
    let hits_inside = |x: f32| x > vx0 && x < vx1;

    let hover_x = resp.hover_pos().map(|p| p.x);
    let hover_left = hover_x.is_some_and(hits_left)
        || matches!(active_drag, Some(ScrubDragMode::ResizeLeft { .. }));
    let hover_right = hover_x.is_some_and(hits_right)
        || matches!(active_drag, Some(ScrubDragMode::ResizeRight { .. }));
    let hover_inside = !hover_left && !hover_right && hover_x.is_some_and(hits_inside);

    // Dimmed inactive regions inside the rail, then taller floating frame overhanging above & below.
    if graph_rect.width() > 16.0 {
        if (vx1 - vx0) < graph_rect.width() - 2.0 {
            let dim_veil = if theme.palette.is_dark {
                egui::Color32::from_black_alpha(104)
            } else {
                egui::Color32::from_black_alpha(32)
            };
            if vx0 > full_track_rect.min.x + 0.5 {
                painter.rect_filled(
                    egui::Rect::from_min_max(
                        full_track_rect.min,
                        egui::pos2(vx0, full_track_rect.max.y),
                    ),
                    egui::CornerRadius {
                        nw: 5,
                        sw: 5,
                        ne: 0,
                        se: 0,
                    },
                    dim_veil,
                );
            }
            if vx1 < full_track_rect.max.x - 0.5 {
                painter.rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(vx1, full_track_rect.min.y),
                        full_track_rect.max,
                    ),
                    egui::CornerRadius {
                        nw: 0,
                        sw: 0,
                        ne: 5,
                        se: 5,
                    },
                    dim_veil,
                );
            }
        }

        let lens_rect = egui::Rect::from_min_max(
            egui::pos2(vx0, lens_top_y),
            egui::pos2(vx1, lens_bottom_y),
        );
        let is_paused = chart_frozen_ms.is_some();
        let accent = if is_paused {
            theme.chart.med_a
        } else {
            color
        };

        // Soft drop shadow beneath the overhanging frame so it clearly floats above the rail.
        let shadow_rect = lens_rect.translate(egui::vec2(0.0, 2.0)).expand2(egui::vec2(1.0, 0.5));
        painter.rect_filled(
            shadow_rect,
            egui::CornerRadius::same(7),
            egui::Color32::from_black_alpha(if theme.palette.is_dark { 82 } else { 28 }),
        );

        let lens_fill = accent.gamma_multiply(if hover_inside {
            if theme.palette.is_dark { 0.16 } else { 0.12 }
        } else if theme.palette.is_dark {
            0.10
        } else {
            0.07
        });
        let lens_stroke = egui::Stroke::new(
            1.4,
            if is_paused {
                theme.chart.med_a.gamma_multiply(0.92)
            } else if hover_inside || hover_left || hover_right {
                accent.gamma_multiply(0.88)
            } else {
                theme.palette.text_secondary.gamma_multiply(0.62)
            },
        );
        painter.rect(
            lens_rect,
            egui::CornerRadius::same(6),
            lens_fill,
            lens_stroke,
            egui::StrokeKind::Inside,
        );
        // Crisp 1 px top sheen inside the overhanging frame.
        if lens_rect.width() > 16.0 {
            painter.line_segment(
                [
                    egui::pos2(lens_rect.min.x + 7.0, lens_rect.min.y + 1.5),
                    egui::pos2(lens_rect.max.x - 7.0, lens_rect.min.y + 1.5),
                ],
                egui::Stroke::new(
                    1.0,
                    egui::Color32::from_white_alpha(if theme.palette.is_dark { 36 } else { 90 }),
                ),
            );
        }

        // Sturdy pill grab handles with dual vertical grip lines straddling the frame edges.
        let handle_h = (lens_rect.height() - 8.0).max(14.0);
        let draw_handle = |cx: f32, active: bool| {
            let hw = if active { 10.5 } else { 8.5 };
            let clamped_cx = cx.clamp(rail_rect.min.x + 5.0, rail_rect.max.x - 5.0);
            let h_rect = egui::Rect::from_center_size(
                egui::pos2(clamped_cx, lens_rect.center().y),
                egui::vec2(hw, handle_h),
            );
            painter.rect_filled(
                h_rect.translate(egui::vec2(0.0, 1.0)),
                egui::CornerRadius::same(4),
                egui::Color32::from_black_alpha(if theme.palette.is_dark { 90 } else { 32 }),
            );
            let h_fill = if active {
                accent
            } else if is_paused {
                theme.chart.med_a.gamma_multiply(0.92)
            } else if theme.palette.is_dark {
                theme.palette.tokens.elevated
            } else {
                theme.palette.tokens.card
            };
            let h_stroke = egui::Stroke::new(
                1.0,
                if active {
                    accent
                } else {
                    theme.palette.text_secondary.gamma_multiply(0.75)
                },
            );
            painter.rect(
                h_rect,
                egui::CornerRadius::same(4),
                h_fill,
                h_stroke,
                egui::StrokeKind::Inside,
            );
            let grip_col = if active {
                theme.palette.tokens.canvas.gamma_multiply(0.78)
            } else {
                theme.palette.text_secondary.gamma_multiply(0.72)
            };
            let gy0 = h_rect.center().y - 4.5;
            let gy1 = h_rect.center().y + 4.5;
            for dx in [-1.5_f32, 1.5_f32] {
                painter.line_segment(
                    [
                        egui::pos2(h_rect.center().x + dx, gy0),
                        egui::pos2(h_rect.center().x + dx, gy1),
                    ],
                    egui::Stroke::new(1.0, grip_col),
                );
            }
        };
        draw_handle(vx0, hover_left);
        if frozen_px.is_none() {
            draw_handle(vx1, hover_right);
        }

        // Amber paused needle passing straight through the overhanging frame,
        // with its diamond cap perched cleanly just above the top border.
        if let Some(px) = frozen_px {
            let pin_w = if hover_right { 3.0 } else { 2.0 };
            painter.line_segment(
                [
                    egui::pos2(px, lens_rect.min.y),
                    egui::pos2(px, lens_rect.max.y + 0.5),
                ],
                egui::Stroke::new(pin_w, theme.chart.med_a),
            );
            let cap_r = if hover_right { 4.2 } else { 3.8 };
            let cap_bottom = lens_rect.min.y + 0.2;
            let cap = vec![
                egui::pos2(px, cap_bottom - cap_r * 2.0),
                egui::pos2(px + cap_r, cap_bottom - cap_r),
                egui::pos2(px, cap_bottom),
                egui::pos2(px - cap_r, cap_bottom - cap_r),
            ];
            painter.add(egui::Shape::convex_polygon(
                cap,
                theme.chart.med_a,
                egui::Stroke::new(0.8, theme.palette.tokens.canvas.gamma_multiply(0.55)),
            ));
        } else if is_live_edge && vx1 >= graph_rect.max.x - 1.5 {
            painter.line_segment(
                [
                    egui::pos2(vx1 - 0.5, lens_rect.min.y + 2.0),
                    egui::pos2(vx1 - 0.5, lens_rect.max.y - 2.0),
                ],
                egui::Stroke::new(1.5, theme.palette.text_secondary.gamma_multiply(0.68)),
            );
        }
    }

    // Compact flanking start / end labels centered cleanly beside the recessed rail.
    painter.text(
        rail_rect.left_center() + egui::vec2(10.0, 0.0),
        egui::Align2::LEFT_CENTER,
        left_text,
        font.clone(),
        theme.palette.text_secondary,
    );
    painter.text(
        rail_rect.right_center() - egui::vec2(10.0, 0.0),
        egui::Align2::RIGHT_CENTER,
        right_text,
        font,
        theme.palette.text_secondary,
    );

    // Cursor feedback for resize handles, panning inside the active bracket, and click-to-jump.
    if resp.hovered() || resp.dragged() {
        let icon = if hover_left || hover_right {
            egui::CursorIcon::ResizeHorizontal
        } else if matches!(active_drag, Some(ScrubDragMode::Pan { .. })) {
            egui::CursorIcon::Grabbing
        } else if hover_inside && lens_w < graph_rect.width() - 2.0 {
            egui::CursorIcon::Grab
        } else {
            egui::CursorIcon::PointingHand
        };
        ui.ctx().set_cursor_icon(icon);
    }

    // Interaction: click-to-jump, drag-inside to pan, and drag left/right edge handles to resize.
    let mut scrubbed = false;
    let min_span_s = (mini_span * 0.04).max(10.0).min(mini_span);
    let snap_live_eps = (mini_span * 0.008).clamp(1.0, 5.0);
    let x_to_sec = |px: f32| -> f64 {
        let frac = ((px - graph_rect.min.x) / graph_rect.width().max(1.0)).clamp(0.0, 1.0) as f64;
        mini_x_min + frac * mini_span
    };

    if resp.drag_started() && graph_rect.width() > 4.0 {
        let origin_x = ui
            .input(|i| i.pointer.press_origin())
            .map(|p| p.x)
            .or_else(|| resp.interact_pointer_pos().map(|p| p.x));
        if let Some(ox) = origin_x {
            let os = x_to_sec(ox);
            let mode = if hits_left(ox) {
                ScrubDragMode::ResizeLeft {
                    fixed_end_s: view_x_max,
                }
            } else if hits_right(ox) {
                ScrubDragMode::ResizeRight {
                    fixed_start_s: view_x_min,
                }
            } else if hits_inside(ox) {
                ScrubDragMode::Pan {
                    grab_offset_s: os - view_x_max,
                    span_s: view_span,
                }
            } else {
                // Started dragging outside the bracket: park the playhead at the pointer
                // and center the visible window around it, then pan the window smoothly.
                let min_end_s = (mini_x_min + view_span).min(mini_x_max);
                let end_s = (os + view_span * 0.5).clamp(min_end_s, mini_x_max);
                *chart_frozen_ms = Some((os * 1000.0).round() as i64);
                *chart_view_end_ms = Some((end_s * 1000.0).round() as i64);
                *pinned_hover = None;
                scrubbed = true;
                ScrubDragMode::Pan {
                    grab_offset_s: os - end_s,
                    span_s: view_span,
                }
            };
            active_drag = Some(mode);
            ui.data_mut(|d| d.insert_temp(drag_id, mode));
        }
    }

    if resp.dragged() && graph_rect.width() > 4.0 {
        if let (Some(mode), Some(pos)) = (active_drag, resp.interact_pointer_pos()) {
            let pointer_s = x_to_sec(pos.x);
            match mode {
                ScrubDragMode::ResizeLeft { fixed_end_s } => {
                    let max_start = (fixed_end_s - min_span_s).max(mini_x_min);
                    let new_start = pointer_s.clamp(mini_x_min, max_start);
                    let new_span = (fixed_end_s - new_start).clamp(min_span_s, mini_span);
                    *custom_window_sec = Some(new_span);
                    if chart_frozen_ms.is_some() && chart_view_end_ms.is_none() {
                        *chart_view_end_ms = Some((fixed_end_s * 1000.0).round() as i64);
                    }
                    scrubbed = true;
                }
                ScrubDragMode::ResizeRight { fixed_start_s } => {
                    let min_end = (fixed_start_s + min_span_s).min(mini_x_max);
                    let new_end = pointer_s.clamp(min_end, mini_x_max);
                    let new_span = (new_end - fixed_start_s).clamp(min_span_s, mini_span);
                    *custom_window_sec = Some(new_span);
                    if new_end >= mini_x_max - snap_live_eps {
                        *chart_view_end_ms = None;
                        if chart_frozen_ms.is_some_and(|f| (f as f64 / 1000.0) >= mini_x_max - snap_live_eps) {
                            *chart_frozen_ms = None;
                        }
                    } else {
                        *chart_view_end_ms = Some((new_end * 1000.0).round() as i64);
                        if chart_frozen_ms.is_none() {
                            *chart_frozen_ms = Some((new_end * 1000.0).round() as i64);
                        }
                    }
                    *pinned_hover = None;
                    scrubbed = true;
                }
                ScrubDragMode::Pan {
                    grab_offset_s,
                    span_s,
                } => {
                    let min_end_s = (mini_x_min + span_s).min(mini_x_max);
                    let new_end = (pointer_s - grab_offset_s).clamp(min_end_s, mini_x_max);
                    if new_end >= mini_x_max - snap_live_eps && chart_frozen_ms.is_none() {
                        *chart_view_end_ms = None;
                    } else {
                        *chart_view_end_ms = Some((new_end * 1000.0).round() as i64);
                        // Keep the paused playhead parked on its exact timestamp while panning;
                        // only initialize it if we started panning from Live.
                        if chart_frozen_ms.is_none() {
                            *chart_frozen_ms = Some((new_end * 1000.0).round() as i64);
                        }
                    }
                    *pinned_hover = None;
                    scrubbed = true;
                }
            }
            ui.ctx().request_repaint();
        }
    }

    if resp.drag_stopped() || (!resp.dragged() && active_drag.is_some()) {
        ui.data_mut(|d| d.remove::<ScrubDragMode>(drag_id));
        active_drag = None;
    }

    if resp.clicked() && graph_rect.width() > 4.0 {
        if let Some(pos) = resp.interact_pointer_pos() {
            let clicked_s = x_to_sec(pos.x);
            // Park the inspected timestamp marker directly where clicked.
            // Keep the current window steady if clicking inside the bracket;
            // only slide the window if clicking outside it.
            *chart_frozen_ms = Some((clicked_s * 1000.0).round() as i64);
            if clicked_s >= view_x_min && clicked_s <= view_x_max {
                if chart_view_end_ms.is_none() {
                    *chart_view_end_ms = Some((view_x_max * 1000.0).round() as i64);
                }
            } else {
                let min_end_s = (mini_x_min + view_span).min(mini_x_max);
                let end_s = (clicked_s + view_span * 0.5).clamp(min_end_s, mini_x_max);
                *chart_view_end_ms = Some((end_s * 1000.0).round() as i64);
            }
            *pinned_hover = None;
            scrubbed = true;
            ui.ctx().request_repaint();
        }
    }

    // Immediate subtle hover / scrubbing timestamp preview pill right above the strip.
    let preview_pos = resp
        .dragged()
        .then(|| resp.interact_pointer_pos())
        .flatten()
        .or_else(|| resp.hover_pos())
        .filter(|p| {
            egui::Rect::from_min_max(
                egui::pos2(graph_rect.min.x - 8.0, lens_top_y - 4.0),
                egui::pos2(graph_rect.max.x + 8.0, lens_bottom_y + 4.0),
            )
            .contains(*p)
        });
    if let Some(ppos) = preview_pos {
        let clamped_x = ppos.x.clamp(graph_rect.min.x, graph_rect.max.x);
        painter.line_segment(
            [
                egui::pos2(clamped_x, rail_rect.min.y + 1.0),
                egui::pos2(clamped_x, rail_rect.max.y - 1.0),
            ],
            egui::Stroke::new(1.0, theme.palette.text_secondary.gamma_multiply(0.38)),
        );
        let preview_text = match active_drag {
            Some(ScrubDragMode::ResizeLeft { fixed_end_s }) => {
                let s = x_to_sec(clamped_x).clamp(mini_x_min, (fixed_end_s - min_span_s).max(mini_x_min));
                format!(
                    "{} · {}",
                    format_local_clock(s, show_secs || mini_span < 300.0),
                    format_duration_compact(fixed_end_s - s)
                )
            }
            Some(ScrubDragMode::ResizeRight { fixed_start_s }) => {
                let e = x_to_sec(clamped_x).clamp((fixed_start_s + min_span_s).min(mini_x_max), mini_x_max);
                format!(
                    "{} · {}",
                    format_local_clock(e, show_secs || mini_span < 300.0),
                    format_duration_compact(e - fixed_start_s)
                )
            }
            Some(ScrubDragMode::Pan {
                grab_offset_s,
                span_s,
            }) => {
                let min_end = (mini_x_min + span_s).min(mini_x_max);
                let e = (x_to_sec(clamped_x) - grab_offset_s).clamp(min_end, mini_x_max);
                let s = (e - span_s).max(mini_x_min);
                format!(
                    "{} – {}",
                    format_local_clock(s, show_secs),
                    format_local_clock(e, show_secs)
                )
            }
            None => format_local_clock(x_to_sec(clamped_x), true),
        };
        let p_font = egui::FontId::monospace(crate::theme::type_scale::MICRO);
        let p_w = painter
            .layout_no_wrap(preview_text.clone(), p_font.clone(), theme.palette.text)
            .size()
            .x
            + 12.0;
        let screen = ui.ctx().content_rect();
        let pill_x = (clamped_x - p_w * 0.5)
            .clamp(screen.min.x + 6.0, (screen.max.x - p_w - 6.0).max(screen.min.x + 6.0));
        let pill_y = (lens_top_y - 24.0).max(screen.min.y + 4.0);
        egui::Area::new(ui.scope_id().with("minimap_hover_preview"))
            .order(egui::Order::Tooltip)
            .interactable(false)
            .fixed_pos(egui::pos2(pill_x, pill_y))
            .show(ui.ctx(), |ui| {
                egui::Frame::NONE
                    .fill(theme.palette.tokens.elevated.gamma_multiply(0.96))
                    .stroke(egui::Stroke::new(1.0, theme.palette.tokens.border))
                    .corner_radius(egui::CornerRadius::same(6))
                    .inner_margin(egui::Margin::symmetric(6, 2))
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(preview_text)
                                .monospace()
                                .size(crate::theme::type_scale::MICRO)
                                .color(theme.palette.text),
                        );
                    });
            });
    }

    resp.on_hover_text(
        "Click to jump · Drag bracket to pan · Drag edges to resize window",
    );
    scrubbed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catmull_rom_clamps_within_bounds_and_preserves_endpoints() {
        let pts = vec![(0.0, 0.0), (1.0, 100.0), (2.0, 0.0), (3.0, 0.0)];
        let smooth = smooth_catmull_rom(&pts, 0.0, 100.0);
        assert!(smooth.len() > pts.len());
        for &(_x, y) in &smooth {
            assert!((0.0..=100.0).contains(&y));
        }
        assert_eq!(smooth.first().unwrap().0, 0.0);
        assert_eq!(smooth.last().unwrap().0, 3.0);
    }

    #[test]
    fn feathered_heat_ramp_blends_smoothly_across_thresholds() {
        let theme = Theme::from_index(0);
        let ramp = HeatRamp {
            warn: 60.0,
            hot: 85.0,
            med: theme.chart.med_a,
            high: theme.chart.high_a,
        };
        assert_eq!(ramp_color(20.0, theme.chart.cpu, ramp), theme.chart.cpu);
        assert_eq!(ramp_color(98.0, theme.chart.cpu, ramp), theme.chart.high_a);
        let mid = ramp_color(72.5, theme.chart.cpu, ramp);
        assert_ne!(mid, theme.chart.cpu);
        assert_ne!(mid, theme.chart.high_a);
    }

    #[test]
    fn capacity_bars_match_subsystem_rules() {
        let theme = Theme::from_index(0);
        let mut frame = TelemetryFrame::default();
        frame.cpu.usage_percent = 42.0;
        frame.memory.ram_used_bytes = 8 * 1024 * 1024 * 1024;
        frame.memory.compressed_cached_bytes = 4 * 1024 * 1024 * 1024;
        frame.memory.ram_total_bytes = 16 * 1024 * 1024 * 1024;
        frame.disk.read_bytes_per_sec = 100_000_000;
        frame.disk.write_bytes_per_sec = 25_000_000;
        frame.gpu.adapters = vec![
            core_ipc::GpuAdapterSample {
                index: 0,
                luid: "0".into(),
                name: "Radeon".into(),
                is_discrete: false,
                util_pct: 20.0,
                vram_used_mb: 512,
                vram_total_mb: 2048,
                temp_c: None,
            },
            core_ipc::GpuAdapterSample {
                index: 1,
                luid: "1".into(),
                name: "RTX 3050".into(),
                is_discrete: true,
                util_pct: 75.0,
                vram_used_mb: 1400,
                vram_total_mb: 4096,
                temp_c: None,
            },
        ];

        assert!(matches!(
            build_capacity_bar(BentoKind::Cpu, &theme, Some(&frame)),
            CardCapacityBar::Single(ref s) if (s.frac - 0.42).abs() < 1e-4
        ));
        assert!(matches!(
            build_capacity_bar(BentoKind::Memory, &theme, Some(&frame)),
            CardCapacityBar::Single(ref s)
                if (s.frac - 0.5).abs() < 1e-4
                    && s.ramp.warn == 70.0
                    && s.ramp.hot == 88.0
                    && s.tooltip.contains("Standby / Compressed")
        ));
        assert!(matches!(
            build_capacity_bar(BentoKind::Gpu(None), &theme, Some(&frame)),
            CardCapacityBar::Split { ref left, ref right }
                if (left.frac - 0.2).abs() < 1e-4 && (right.frac - 0.75).abs() < 1e-4
        ));
        assert!(matches!(
            build_capacity_bar(BentoKind::Gpu(Some(1)), &theme, Some(&frame)),
            CardCapacityBar::GpuHero { ref util, vram: Some(ref vram) }
                if (util.frac - 0.75).abs() < 1e-4 && (vram.frac - (1400.0 / 4096.0)).abs() < 1e-4
        ));
        assert!(matches!(
            build_capacity_bar(BentoKind::Disk, &theme, Some(&frame)),
            CardCapacityBar::Single(ref s) if (s.frac - 0.5).abs() < 1e-4 && s.tooltip.contains("throughput load")
        ));
        assert!(matches!(
            build_capacity_bar(BentoKind::Net, &theme, Some(&frame)),
            CardCapacityBar::None
        ));
        assert!(matches!(
            build_capacity_bar(BentoKind::Events, &theme, Some(&frame)),
            CardCapacityBar::None
        ));
    }

    #[test]
    fn memory_zoomed_keeps_used_readable_without_clamping_standby() {
        let theme = Theme::from_index(0);
        let gib = 1024.0 * 1024.0 * 1024.0;
        let mut f1 = TelemetryFrame::default();
        f1.timestamp_ms = 1_000;
        f1.memory.ram_total_bytes = (15.4 * gib) as u64;
        f1.memory.ram_used_bytes = (9.2 * gib) as u64;
        f1.memory.compressed_cached_bytes = (5.3 * gib) as u64;

        let mut f2 = f1.clone();
        f2.timestamp_ms = 2_000;
        f2.memory.ram_used_bytes = (9.9 * gib) as u64;
        f2.memory.compressed_cached_bytes = (5.1 * gib) as u64;

        let refs = vec![&f1, &f2];
        let mut cfg = UiConfig::default();

        cfg.chart_scale = ChartScale::Full;
        let full = build_card_spec(BentoKind::Memory, &theme, &cfg, &refs, &[], Some(&f2));
        assert_eq!(full.y_min, 0.0);
        assert_eq!(full.curves.len(), 2);
        assert_eq!(full.curves[1].label, "Standby");

        cfg.chart_scale = ChartScale::Zoomed;
        let zoomed = build_card_spec(BentoKind::Memory, &theme, &cfg, &refs, &[], Some(&f2));
        // Standby curve omitted on Zoomed so it cannot clamp flat on the floor.
        assert_eq!(zoomed.curves.len(), 1);
        assert_eq!(zoomed.curves[0].label, "Used");
        let y_span = zoomed.y_max - zoomed.y_min;
        assert!(y_span <= 2.0, "expected tight Zoomed span, got {y_span}");
        assert!(zoomed.y_min < 9.2 && zoomed.y_max > 9.9);
    }

    #[test]
    fn group_peak_tasks_dedupes_pids_and_combines_same_app() {
        let peaks = vec![
            PeakTask {
                pid: 100,
                start_time_ms: 1,
                name: "brave.exe".into(),
                value: 3.5,
            },
            PeakTask {
                pid: 100,
                start_time_ms: 1,
                name: "brave.exe".into(),
                value: 4.0,
            },
            PeakTask {
                pid: 101,
                start_time_ms: 2,
                name: "brave.exe".into(),
                value: 2.5,
            },
        ];
        let grouped = group_peak_tasks(BentoKind::Cpu, &peaks, &[]);
        assert_eq!(grouped.len(), 1);
        assert_eq!(grouped[0].count, 2);
        assert!((grouped[0].value - 6.5).abs() < 1e-4);
    }

    #[test]
    fn choose_tick_step_sec_keeps_ticks_readable() {
        // 15 min across 600 px -> ~60s ticks (>= 26 px apart)
        let s1 = choose_tick_step_sec(900.0, 600.0);
        assert!((s1 / 900.0) * 600.0 >= 26.0);
        // 15 min across narrow 120 px -> coarser ticks still >= 26 px apart
        let s2 = choose_tick_step_sec(900.0, 120.0);
        assert!(s2 > s1);
        assert!((s2 / 900.0) * 120.0 >= 26.0);

        // Short 60 s span uses seconds so adjacent ticks never duplicate as HH:MM.
        let fracs = [
            (0.0, egui::Align2::LEFT_BOTTOM),
            (0.5, egui::Align2::CENTER_BOTTOM),
            (1.0, egui::Align2::RIGHT_BOTTOM),
        ];
        let ticks = build_distinct_axis_ticks(1_700_000_010.0, 60.0, &fracs, false);
        assert_eq!(ticks.len(), 3);
        assert_ne!(ticks[0].2, ticks[1].2);
        assert_ne!(ticks[1].2, ticks[2].2);

        // Zero span collapses duplicates cleanly to one label.
        let collapsed = build_distinct_axis_ticks(1_700_000_000.0, 0.0, &fracs, false);
        assert_eq!(collapsed.len(), 1);
    }

    #[test]
    fn format_duration_compact_formats_ranges() {
        assert_eq!(format_duration_compact(45.0), "45s");
        assert_eq!(format_duration_compact(120.0), "2m");
        assert_eq!(format_duration_compact(270.0), "4m 30s");
        assert_eq!(format_duration_compact(7200.0), "2h");
        assert_eq!(format_duration_compact(9000.0), "2h 30m");
        assert_eq!(format_duration_compact(90_000.0), "1d 1h");
    }

    #[test]
    fn format_temp_status_handles_missing_normal_and_hot() {
        assert_eq!(format_temp_status(None, 85), ("N/A".to_string(), false));
        assert_eq!(format_temp_status(Some(54.2), 85), ("54 °C".to_string(), false));
        assert_eq!(format_temp_status(Some(85.0), 85), ("85 °C".to_string(), true));
        assert_eq!(format_temp_status(Some(67.6), 65), ("68 °C".to_string(), true));
    }

    #[test]
    fn temp_threshold_color_blends_cool_warn_and_hot() {
        let theme = Theme::from_index(0);
        let base = theme.chart.cpu;
        assert_eq!(temp_threshold_color(45.0, 85, base, &theme), base);
        assert_eq!(temp_threshold_color(90.0, 85, base, &theme), theme.chart.high_a);
        let mid = temp_threshold_color(70.0, 85, base, &theme);
        assert_ne!(mid, base);
        assert_ne!(mid, theme.chart.high_a);
    }

    #[test]
    fn temps_grid_layout_stays_within_width_across_breakpoints() {
        // Wide viewport: 3 columns, capped sensibly.
        let (cols_w, w_w) = temps_grid_layout(1500.0, 4, 10.0);
        assert_eq!(cols_w, 3);
        assert!(w_w <= 420.0);
        assert!((w_w * cols_w as f32 + 10.0 * (cols_w - 1) as f32) <= 1500.0);

        // Medium / wide-min viewport (>= 780 px): 3 equal columns.
        let (cols_m, w_m) = temps_grid_layout(780.0, 4, 10.0);
        assert_eq!(cols_m, 3);
        assert!((w_m * 3.0 + 20.0) <= 780.0);

        // Inspector drawer open (~600 px main pane): 2 equal columns.
        let (cols_d, w_d) = temps_grid_layout(600.0, 4, 10.0);
        assert_eq!(cols_d, 2);
        assert!((w_d * 2.0 + 10.0) <= 600.0);

        // Narrow snapped width (520 px): 2 equal columns, zero overflow.
        let (cols_520, w_520) = temps_grid_layout(520.0, 4, 10.0);
        assert_eq!(cols_520, 2);
        assert!((w_520 * 2.0 + 10.0) <= 520.0);

        // Very narrow (< 500 px): 1 column, exact width.
        let (cols_n, w_n) = temps_grid_layout(380.0, 4, 10.0);
        assert_eq!(cols_n, 1);
        assert!((w_n - 380.0).abs() < 0.01);
    }

    #[test]
    fn compute_temp_stats_tracks_min_peak_and_ignores_invalid() {
        assert_eq!(compute_temp_stats(&[]), None);
        assert_eq!(compute_temp_stats(&[(1.0, 0.0), (2.0, f32::NAN)]), None);

        let stats = compute_temp_stats(&[(1.0, 48.0), (2.0, 67.5), (3.0, 52.0), (4.0, 67.5)])
            .expect("expected valid stats");
        assert!((stats.min_c - 48.0).abs() < 1e-4);
        assert!((stats.peak_c - 67.5).abs() < 1e-4);
        // Latest tied peak is selected for the marker.
        assert_eq!(stats.peak_idx, 3);
    }

    #[test]
    fn core_grid_layout_stays_within_width_for_many_cores() {
        let (cols_w, w_w) = core_grid_layout(1200.0, 16, 8.0);
        assert_eq!(cols_w, 6);
        assert!((w_w * cols_w as f32 + 8.0 * (cols_w - 1) as f32) <= 1200.0);

        let (cols_m, w_m) = core_grid_layout(800.0, 8, 8.0);
        assert_eq!(cols_m, 4);
        assert!((w_m * cols_m as f32 + 8.0 * (cols_m - 1) as f32) <= 800.0);

        let (cols_520, w_520) = core_grid_layout(520.0, 12, 8.0);
        assert_eq!(cols_520, 3);
        assert!((w_520 * cols_520 as f32 + 8.0 * (cols_520 - 1) as f32) <= 520.0);

        let (cols_n, w_n) = core_grid_layout(260.0, 4, 8.0);
        assert_eq!(cols_n, 1);
        assert!((w_n - 260.0).abs() < 0.01);
    }

    #[test]
    fn exited_event_record_builds_selectable_record_only_for_exited_exe() {
        let pin = EventPin {
            timestamp_ms: 1_700_000_000_000,
            kind: core_ipc::EventKind::UnsignedLaunch,
            subject: "garud-probe.exe".to_string(),
            detail: "Started unsigned (PID 7777)".to_string(),
        };
        let ev = ResolvedEvent {
            pin: &pin,
            proc_rec: None,
            app_name: Some("garud-probe.exe".to_string()),
            publisher_label: Some("Unsigned".to_string()),
            is_unsigned: true,
        };
        let rec = exited_event_record(&ev).expect("exited .exe must be selectable");
        assert_eq!(rec.pid, 7777);
        assert_eq!(rec.image_path, "garud-probe.exe");
        assert!(rec.end_time_ms.is_some());
        assert_eq!(rec.publisher, None);

        // Non-.exe entries stay non-selectable.
        let ev_bad = ResolvedEvent {
            pin: &pin,
            proc_rec: None,
            app_name: Some("not-an-app".to_string()),
            publisher_label: ev.publisher_label.clone(),
            is_unsigned: true,
        };
        assert!(exited_event_record(&ev_bad).is_none());
        let ev_live = ResolvedEvent {
            proc_rec: Some(&rec),
            ..ev
        };
        assert!(exited_event_record(&ev_live).is_none());
    }

    #[test]
    fn events_tooltip_detail_and_single_launch_avoid_unknown_and_repetition() {
        let exited_unsigned = EventPin {
            timestamp_ms: 1_700_000_000_000,
            kind: core_ipc::EventKind::UnsignedLaunch,
            subject: "cargo.exe".to_string(),
            detail: "Started unsigned app cargo.exe (PID 20520)".to_string(),
        };
        let resolved = resolve_event(&exited_unsigned, &[]);
        assert_eq!(resolved.app_name.as_deref(), Some("cargo.exe"));
        let tip = events_row_tooltip(&resolved, None);
        assert!(tip.contains("cargo.exe started (unsigned)"));
        assert!(!tip.contains("Unknown app"));
        assert_eq!(
            compact_event_detail(&exited_unsigned, Some("cargo.exe")),
            "Started unsigned (PID 20520)"
        );

        let old_single = EventPin {
            timestamp_ms: 1_700_000_001_000,
            kind: core_ipc::EventKind::AppLaunchSummary,
            subject: "1 app".to_string(),
            detail: "1 app launched (brave.exe)".to_string(),
        };
        assert_eq!(resolve_event(&old_single, &[]).app_name.as_deref(), Some("brave.exe"));
        assert_eq!(compact_event_detail(&old_single, Some("brave.exe")), "Launched");

        let new_single = EventPin {
            timestamp_ms: 1_700_000_002_000,
            kind: core_ipc::EventKind::AppLaunchSummary,
            subject: "brave.exe".to_string(),
            detail: "1 launch · 1 app (brave.exe)".to_string(),
        };
        assert_eq!(resolve_event(&new_single, &[]).app_name.as_deref(), Some("brave.exe"));
        assert_eq!(compact_event_detail(&new_single, Some("brave.exe")), "Launched");
    }

    #[test]
    fn resolve_and_filter_events_handles_app_publisher_search_and_cutoff() {
        let proc_signed = ProcessRecord {
            pid: 4242,
            parent_pid: 1,
            image_path: r"C:\Apps\brave.exe".to_string(),
            command_line: String::new(),
            working_directory: String::new(),
            start_time_ms: 100,
            end_time_ms: None,
            exit_code: None,
            user: String::new(),
            session_id: 1,
            integrity: core_ipc::IntegrityLevel::Medium,
            signature: core_ipc::SignatureStatus::Verified,
            publisher: Some("Brave Software".to_string()),
        };
        let events = vec![
            EventPin {
                timestamp_ms: 1_000,
                kind: core_ipc::EventKind::NewConnection,
                subject: "brave.exe".to_string(),
                detail: "brave.exe (PID 4242) connected to 1.1.1.1:443".to_string(),
            },
            EventPin {
                timestamp_ms: 2_000,
                kind: core_ipc::EventKind::UnsignedLaunch,
                subject: "tool.exe".to_string(),
                detail: "Started unsigned app tool.exe (PID 999)".to_string(),
            },
            EventPin {
                timestamp_ms: 3_000,
                kind: core_ipc::EventKind::CriticalTemp,
                subject: "CPU".to_string(),
                detail: "CPU temperature stayed high at 90 °C".to_string(),
            },
        ];
        let procs = vec![proc_signed];

        let (apps, pubs) = event_filter_options(&events, &procs, None, false);
        assert_eq!(apps, vec!["brave.exe", "tool.exe"]);
        assert_eq!(pubs, vec!["Brave Software", "Unsigned"]);

        // Cutoff hides older events while keeping newer ones.
        let after_cut = filter_resolved_events(
            &events,
            &procs,
            EventFilter::All,
            &EventsViewFilters::default(),
            Some(1_500),
            false,
        );
        assert_eq!(after_cut.len(), 2);

        // Publisher filter matches verified publisher cleanly.
        let pub_only = filter_resolved_events(
            &events,
            &procs,
            EventFilter::All,
            &EventsViewFilters {
                search: String::new(),
                app: None,
                publisher: Some("Brave Software".to_string()),
                hidden_kinds: HashSet::new(),
            },
            None,
            false,
        );
        assert_eq!(pub_only.len(), 1);
        assert_eq!(pub_only[0].proc_rec.map(|p| p.pid), Some(4242));

        // App + search filter matches exited unsigned exe fallback.
        let unsigned_only = filter_resolved_events(
            &events,
            &procs,
            EventFilter::All,
            &EventsViewFilters {
                search: "999".to_string(),
                app: Some("tool.exe".to_string()),
                publisher: Some("Unsigned".to_string()),
                hidden_kinds: HashSet::new(),
            },
            None,
            false,
        );
        assert_eq!(unsigned_only.len(), 1);
        assert!(unsigned_only[0].is_unsigned);
        assert!(unsigned_only[0].proc_rec.is_none());

        // Multi-select hidden_kinds excludes checked-off event types.
        let mut hide_unsigned = HashSet::new();
        hide_unsigned.insert(core_ipc::EventKind::UnsignedLaunch);
        let filtered_multi = filter_resolved_events(
            &events,
            &procs,
            EventFilter::All,
            &EventsViewFilters {
                hidden_kinds: hide_unsigned,
                ..EventsViewFilters::default()
            },
            None,
            false,
        );
        assert_eq!(filtered_multi.len(), 2);
        assert!(filtered_multi.iter().all(|e| e.pin.kind != core_ipc::EventKind::UnsignedLaunch));

        // AppLaunchSummary is hidden by default and visible when opted in.
        let burst = vec![EventPin {
            timestamp_ms: 2_000,
            kind: core_ipc::EventKind::AppLaunchSummary,
            subject: "3 apps".to_string(),
            detail: "5 launches · 3 apps (a.exe, b.exe, c.exe)".to_string(),
        }];
        assert!(filter_resolved_events(&burst, &[], EventFilter::All, &EventsViewFilters::default(), None, false).is_empty());
        assert_eq!(filter_resolved_events(&burst, &[], EventFilter::All, &EventsViewFilters::default(), None, true).len(), 1);

        // Date group headers format Today, Yesterday, and older dates cleanly.
        let now_ms = 1_798_500_000_000i64; // 2026-12-28 UTC
        assert_eq!(format_event_date_header_with_offset(now_ms, now_ms, 0), "Today");
        assert_eq!(
            format_event_date_header_with_offset(now_ms - 86_400_000, now_ms, 0),
            "Yesterday"
        );
        assert_eq!(
            format_event_date_header_with_offset(now_ms - 3 * 86_400_000, now_ms, 0),
            "Dec 25, 2026"
        );
        assert_eq!(event_kind_label(core_ipc::EventKind::NewAppLaunched), "New App Launched");
        assert_eq!(event_kind_label(core_ipc::EventKind::AppUpdated), "App Updated");
        assert_eq!(event_kind_label(core_ipc::EventKind::LocationAccess), "Location Accessed");
    }
}

/// Complete multi-select Events filter catalogue.
pub const EVENT_FILTER_TYPES: [(&str, core_ipc::EventKind); 15] = [
    ("Network Connection", core_ipc::EventKind::NewConnection),
    ("Hosts File Monitor", core_ipc::EventKind::HostsFileEdit),
    ("New Startup Item", core_ipc::EventKind::StartupEntryEdit),
    ("Critical Temperature", core_ipc::EventKind::CriticalTemp),
    ("Graph Pin Added", core_ipc::EventKind::ManualPin),
    ("New Browser Extension", core_ipc::EventKind::BrowserExtensionChange),
    ("New App Launched", core_ipc::EventKind::NewAppLaunched),
    ("App Updated", core_ipc::EventKind::AppUpdated),
    ("Camera Accessed", core_ipc::EventKind::WebcamAccess),
    ("Microphone Accessed", core_ipc::EventKind::MicrophoneAccess),
    ("Location Accessed", core_ipc::EventKind::LocationAccess),
    ("Driver / Service Changed", core_ipc::EventKind::DriverServiceChange),
    ("Unsigned Launch", core_ipc::EventKind::UnsignedLaunch),
    ("Firewall Block", core_ipc::EventKind::FirewallBlock),
    ("Resource Spike", core_ipc::EventKind::ResourceSpike),
];

/// UI-side filter state for the standalone Events view.
#[derive(Debug, Clone, Default)]
pub struct EventsViewFilters {
    pub search: String,
    pub app: Option<String>,
    pub publisher: Option<String>,
    /// Event kinds unchecked in the multi-select dropdown (empty = all shown).
    pub hidden_kinds: HashSet<core_ipc::EventKind>,
}

/// Extracted process metadata linked to a single [`EventPin`].
pub struct ResolvedEvent<'a> {
    pub pin: &'a EventPin,
    pub proc_rec: Option<&'a ProcessRecord>,
    pub app_name: Option<String>,
    pub publisher_label: Option<String>,
    pub is_unsigned: bool,
}

fn event_pid_hint(detail: &str) -> Option<u32> {
    let start = detail.find("(PID ")?;
    let rest = &detail[start + 5..];
    let end = rest.find(')')?;
    rest[..end].trim().parse::<u32>().ok().filter(|&p| p != 0)
}

fn event_exe_fallback(subject: &str) -> Option<String> {
    let trimmed = subject.trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = process_name(trimmed);
    let lower = base.to_ascii_lowercase();
    if lower.ends_with(".exe") {
        Some(base.to_string())
    } else {
        None
    }
}

fn single_app_from_launch_summary(pin: &EventPin) -> Option<String> {
    if pin.kind != core_ipc::EventKind::AppLaunchSummary {
        return None;
    }
    let subj = pin.subject.trim();
    if subj.to_ascii_lowercase().ends_with(".exe") {
        return Some(process_name(subj).to_string());
    }
    let detail = pin.detail.trim();
    let is_single = detail.starts_with("1 app launched (")
        || detail.starts_with("1 launch · 1 app (");
    if !is_single {
        return None;
    }
    let start = detail.find('(')?;
    let end = detail[start + 1..].find(')')?;
    let inside = detail[start + 1..start + 1 + end].trim();
    if !inside.contains(',') && inside.to_ascii_lowercase().ends_with(".exe") {
        Some(process_name(inside).to_string())
    } else {
        None
    }
}

/// Builds a concise detail line for the Events list, avoiding verbatim
/// repetition of an app name already displayed in the row chip.
pub(crate) fn compact_event_detail(pin: &EventPin, shown_app: Option<&str>) -> String {
    let raw = pin.detail.trim();
    let Some(app) = shown_app.map(str::trim).filter(|s| !s.is_empty()) else {
        return raw.to_string();
    };
    if pin.kind == core_ipc::EventKind::UnsignedLaunch {
        // "Started unsigned app cargo.exe (PID 20520)" -> "Started unsigned (PID 20520)"
        let needle_app = format!("Started unsigned app {app}");
        if let Some(rest) = raw
            .get(..needle_app.len())
            .filter(|h| h.eq_ignore_ascii_case(&needle_app))
            .and_then(|_| raw.get(needle_app.len()..))
        {
            return format!("Started unsigned{}", rest);
        }
        let exe_base = process_name(app);
        let needle_exe = format!("Started unsigned app {exe_base}");
        if let Some(rest) = raw
            .get(..needle_exe.len())
            .filter(|h| h.eq_ignore_ascii_case(&needle_exe))
            .and_then(|_| raw.get(needle_exe.len()..))
        {
            return format!("Started unsigned{}", rest);
        }
    }
    if pin.kind == core_ipc::EventKind::AppLaunchSummary && single_app_from_launch_summary(pin).is_some() {
        return "Launched".to_string();
    }
    // Strip a leading "<exe> " prefix (e.g. "curl.exe (PID 20) connected to ...").
    let exe_base = process_name(app);
    for prefix in [app, exe_base] {
        if let Some(rest) = raw
            .get(..prefix.len())
            .filter(|h| h.eq_ignore_ascii_case(prefix))
            .and_then(|_| raw.get(prefix.len()..))
            .map(str::trim_start)
        {
            if !rest.is_empty() {
                return rest.to_string();
            }
        }
    }
    raw.to_string()
}

/// Formats the Events row hover tooltip, naming the resolved `.exe` instead of
/// `"Unknown app"` even after the process has exited.
pub(crate) fn events_row_tooltip(ev: &ResolvedEvent<'_>, display_name: Option<&str>) -> String {
    let pin = ev.pin;
    let time = format_local_clock(pin.timestamp_ms as f64 / 1000.0, true);
    let mut tip = if pin.kind == core_ipc::EventKind::UnsignedLaunch {
        if let Some(name) = display_name.or(ev.app_name.as_deref()) {
            let det = compact_event_detail(pin, Some(name));
            if det.is_empty() {
                format!("{name} started (unsigned) at {time}")
            } else {
                format!("{name} started (unsigned) at {time}\n{det}")
            }
        } else {
            plain_event_tooltip(pin, true)
        }
    } else {
        plain_event_tooltip(pin, true)
    };
    if let Some(p) = ev.proc_rec {
        let sig_note = if ev.is_unsigned && pin.kind != core_ipc::EventKind::UnsignedLaunch {
            " · Unsigned"
        } else {
            ""
        };
        tip.push_str(&format!("\nPID {}{sig_note} · {}", p.pid, p.image_path));
        tip.push_str("\nClick to open Inspector");
    }
    tip
}

/// Matches an [`EventPin`] to a live [`ProcessRecord`] (by PID hint first, then
/// executable basename or full path) and derives its display/publisher metadata.
pub fn resolve_event<'a>(pin: &'a EventPin, processes: &'a [ProcessRecord]) -> ResolvedEvent<'a> {
    let single_launch_exe = single_app_from_launch_summary(pin);
    let proc_rec = event_pid_hint(&pin.detail)
        .and_then(|pid| processes.iter().find(|p| p.pid == pid))
        .or_else(|| {
            let lookup = single_launch_exe.as_deref().unwrap_or(pin.subject.trim());
            if lookup.is_empty() {
                return None;
            }
            processes.iter().find(|p| {
                process_name(&p.image_path).eq_ignore_ascii_case(lookup)
                    || p.image_path.eq_ignore_ascii_case(lookup)
            })
        });

    if let Some(p) = proc_rec {
        let name = process_name(&p.image_path).to_string();
        let pub_clean = p
            .publisher
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "_");
        let is_unsigned = matches!(
            p.signature,
            core_ipc::SignatureStatus::Unsigned | core_ipc::SignatureStatus::Invalid
        );
        let publisher_label = if let Some(pub_name) = pub_clean {
            Some(pub_name.to_string())
        } else if is_unsigned {
            Some("Unsigned".to_string())
        } else {
            None
        };
        ResolvedEvent {
            pin,
            proc_rec: Some(p),
            app_name: (!name.is_empty()).then_some(name),
            publisher_label,
            is_unsigned,
        }
    } else {
        let app_name = single_launch_exe.or_else(|| event_exe_fallback(&pin.subject));
        let is_unsigned = pin.kind == core_ipc::EventKind::UnsignedLaunch
            || (pin.kind == core_ipc::EventKind::NewAppLaunched
                && pin.detail.to_ascii_lowercase().contains("unsigned"));
        ResolvedEvent {
            pin,
            proc_rec: None,
            app_name,
            publisher_label: is_unsigned.then(|| "Unsigned".to_string()),
            is_unsigned,
        }
    }
}

/// Clean plain-English label right-aligned on each Events row.
pub fn event_kind_label(kind: core_ipc::EventKind) -> &'static str {
    match kind {
        core_ipc::EventKind::WebcamAccess => "Camera Accessed",
        core_ipc::EventKind::MicrophoneAccess => "Microphone Accessed",
        core_ipc::EventKind::LocationAccess => "Location Accessed",
        core_ipc::EventKind::UnsignedLaunch => "Unsigned Launch",
        core_ipc::EventKind::FirewallBlock => "Firewall Block",
        core_ipc::EventKind::HostsFileEdit => "Hosts Edited",
        core_ipc::EventKind::StartupEntryEdit => "Startup Changed",
        core_ipc::EventKind::BrowserExtensionChange => "Extension Changed",
        core_ipc::EventKind::ResourceSpike => "Resource Spike",
        core_ipc::EventKind::AppLaunchSummary => "App Launches",
        core_ipc::EventKind::ManualPin => "Manual Pin",
        core_ipc::EventKind::NewConnection => "New Connection",
        core_ipc::EventKind::CriticalTemp => "Critical Temp",
        core_ipc::EventKind::AppUpdated => "App Updated",
        core_ipc::EventKind::NewAppLaunched => "New App Launched",
        core_ipc::EventKind::DriverServiceChange => "Driver / Service Changed",
    }
}

/// Converts Unix day number (days since 1970-01-01) to `(year, month, day)`.
fn civil_date_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

fn local_day_index(ts_ms: i64, offset_sec: i64) -> i64 {
    (ts_ms / 1000 + offset_sec).div_euclid(86_400)
}

/// Formats a date group header (`Today`, `Yesterday`, or `Mon DD, YYYY`).
pub(crate) fn format_event_date_header_with_offset(
    event_ms: i64,
    now_ms: i64,
    offset_sec: i64,
) -> String {
    let ev_day = local_day_index(event_ms, offset_sec);
    let now_day = local_day_index(now_ms, offset_sec);
    if ev_day == now_day {
        "Today".to_string()
    } else if ev_day + 1 == now_day {
        "Yesterday".to_string()
    } else {
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let (y, m, d) = civil_date_from_days(ev_day);
        let mon = MONTHS.get(m.saturating_sub(1) as usize).copied().unwrap_or("Jan");
        format!("{mon} {d}, {y}")
    }
}

/// Brief non-raw inline context shown beside the title on a calm Events row
/// (keeps hashes and PIDs inside the hover tooltip).
fn calm_event_subtitle(pin: &EventPin) -> Option<String> {
    match pin.kind {
        core_ipc::EventKind::ManualPin => {
            let note = pin.detail.trim();
            (!note.is_empty()).then(|| note.to_string())
        }
        core_ipc::EventKind::ResourceSpike
        | core_ipc::EventKind::CriticalTemp
        | core_ipc::EventKind::AppLaunchSummary
        | core_ipc::EventKind::DriverServiceChange => {
            let d = pin.detail.trim();
            (!d.is_empty()).then(|| d.to_string())
        }
        core_ipc::EventKind::NewConnection => {
            let d = pin.detail.trim();
            d.find("connected to ").map(|i| d[i..].to_string())
        }
        core_ipc::EventKind::AppUpdated
        | core_ipc::EventKind::NewAppLaunched
        | core_ipc::EventKind::UnsignedLaunch
        | core_ipc::EventKind::WebcamAccess
        | core_ipc::EventKind::MicrophoneAccess
        | core_ipc::EventKind::LocationAccess
        | core_ipc::EventKind::FirewallBlock
        | core_ipc::EventKind::HostsFileEdit
        | core_ipc::EventKind::StartupEntryEdit
        | core_ipc::EventKind::BrowserExtensionChange => None,
    }
}

/// Applies category, persisted clear cutoff, launch-burst visibility, search,
/// App, and Publisher filters.
pub fn filter_resolved_events<'a>(
    events: &'a [EventPin],
    processes: &'a [ProcessRecord],
    event_filter: EventFilter,
    filters: &EventsViewFilters,
    cleared_before_ms: Option<i64>,
    show_launch_summaries: bool,
) -> Vec<ResolvedEvent<'a>> {
    let search_lc = filters.search.trim().to_ascii_lowercase();
    events
        .iter()
        .filter(|pin| cleared_before_ms.is_none_or(|cut| pin.timestamp_ms > cut))
        .filter(|pin| show_launch_summaries || pin.kind != core_ipc::EventKind::AppLaunchSummary)
        .filter(|pin| !filters.hidden_kinds.contains(&pin.kind))
        .filter(|pin| event_filter.matches(pin.kind))
        .map(|pin| resolve_event(pin, processes))
        .filter(|ev| {
            if let Some(app) = filters.app.as_deref() {
                if !ev
                    .app_name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(app))
                {
                    return false;
                }
            }
            if let Some(pub_f) = filters.publisher.as_deref() {
                if !ev
                    .publisher_label
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(pub_f))
                {
                    return false;
                }
            }
            if !search_lc.is_empty() {
                let hay_detail = ev.pin.detail.to_ascii_lowercase();
                let hay_subj = ev.pin.subject.to_ascii_lowercase();
                let hay_app = ev
                    .app_name
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let hay_pub = ev
                    .publisher_label
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !hay_detail.contains(&search_lc)
                    && !hay_subj.contains(&search_lc)
                    && !hay_app.contains(&search_lc)
                    && !hay_pub.contains(&search_lc)
                {
                    return false;
                }
            }
            true
        })
        .collect()
}

/// Collects sorted unique `(app_names, publisher_labels)` across visible events
/// for the Events tab filter dropdowns.
pub fn event_filter_options(
    events: &[EventPin],
    processes: &[ProcessRecord],
    cleared_before_ms: Option<i64>,
    show_launch_summaries: bool,
) -> (Vec<String>, Vec<String>) {
    let mut apps: HashSet<String> = HashSet::new();
    let mut pubs: HashSet<String> = HashSet::new();
    for pin in events {
        if cleared_before_ms.is_some_and(|cut| pin.timestamp_ms <= cut) {
            continue;
        }
        if !show_launch_summaries && pin.kind == core_ipc::EventKind::AppLaunchSummary {
            continue;
        }
        let ev = resolve_event(pin, processes);
        if let Some(a) = ev.app_name {
            apps.insert(a);
        }
        if let Some(p) = ev.publisher_label {
            pubs.insert(p);
        }
    }
    let mut apps_vec: Vec<String> = apps.into_iter().collect();
    apps_vec.sort_by_key(|a| a.to_ascii_lowercase());
    let mut pubs_vec: Vec<String> = pubs.into_iter().collect();
    pubs_vec.sort_by_key(|p| p.to_ascii_lowercase());
    (apps_vec, pubs_vec)
}

/// Builds a minimal exited `ProcessRecord` for an `Events` row whose live
/// process already exited, so users can open Inspector and toggle `Block launch` /
/// `Unblock launch` (while keeping live actions disabled).
pub fn exited_event_record(ev: &ResolvedEvent<'_>) -> Option<ProcessRecord> {
    if ev.proc_rec.is_some() {
        return None;
    }
    let exe = ev.app_name.as_deref()?.trim();
    if exe.len() < 5 || !exe.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    let pid = event_pid_hint(&ev.pin.detail).unwrap_or(0);
    Some(ProcessRecord {
        pid,
        parent_pid: 0,
        image_path: exe.to_string(),
        command_line: String::new(),
        working_directory: String::new(),
        start_time_ms: ev.pin.timestamp_ms,
        end_time_ms: Some(ev.pin.timestamp_ms),
        exit_code: None,
        user: String::new(),
        session_id: 0,
        integrity: core_ipc::IntegrityLevel::Medium,
        signature: if ev.is_unsigned {
            core_ipc::SignatureStatus::Unsigned
        } else {
            core_ipc::SignatureStatus::Verified
        },
        publisher: ev
            .publisher_label
            .clone()
            .filter(|p| !p.eq_ignore_ascii_case("Unsigned")),
    })
}

/// Standalone chronological Events timeline view (no graph or scrubber).
#[allow(clippy::too_many_arguments)]
pub fn render_events_view(
    ui: &mut egui::Ui,
    theme: &Theme,
    events: &[EventPin],
    processes: &[ProcessRecord],
    icon_textures: &HashMap<String, Option<egui::TextureHandle>>,
    friendly_name_hint: Option<(&str, &str)>,
    event_filter: &mut EventFilter,
    filters: &EventsViewFilters,
    cleared_before_ms: Option<i64>,
    show_launch_summaries: bool,
    now_ms: i64,
    select_process: &mut Option<ProcessKey>,
    select_exited: &mut Option<ProcessRecord>,
    restore_cleared: &mut bool,
    delete_pin: &mut Option<(i64, String)>,
    show_header: bool,
) {
    let filtered = filter_resolved_events(
        events,
        processes,
        *event_filter,
        filters,
        cleared_before_ms,
        show_launch_summaries,
    );
    let outer_w = ui.available_width().max(120.0);
    let inner_w = (outer_w - 30.0).max(90.0);

    let resp = theme.card_frame(egui::Margin::same(14)).show(ui, |ui| {
        ui.set_max_width(inner_w);
        if show_header {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new("Events")
                        .size(crate::theme::type_scale::SECTION)
                        .color(theme.palette.text)
                        .strong(),
                );
                ui.add_space(6.0);
                motion::segmented_pills(
                    ui,
                    theme,
                    "events_view_filter_pills",
                    event_filter,
                    &EventFilter::ITEMS,
                );
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(format!("{} events", filtered.len()))
                        .size(crate::theme::type_scale::LABEL)
                        .color(theme.palette.text_secondary),
                );
            });
            ui.add_space(10.0);
        }

        if filtered.is_empty() {
            ui.horizontal_wrapped(|ui| {
                let msg = if cleared_before_ms.is_some()
                    && filters.search.trim().is_empty()
                    && filters.app.is_none()
                    && filters.publisher.is_none()
                {
                    "Events cleared — new activity will appear here."
                } else {
                    "All quiet — no events match this view."
                };
                ui.label(
                    egui::RichText::new(msg)
                        .size(crate::theme::type_scale::BODY)
                        .color(theme.palette.text_secondary),
                );
                if cleared_before_ms.is_some()
                    && ui
                        .small_button("Show older")
                        .on_hover_text("Reset the Events clear cutoff")
                        .clicked()
                {
                    *restore_cleared = true;
                }
            });
            return;
        }

        let max_h = (ui.available_height() - 8.0).max(200.0);
        let tz_offset = local_offset_seconds();
        egui::ScrollArea::vertical()
            .id_salt("events_timeline_vscroll")
            .max_height(max_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut last_day: Option<i64> = None;
                for ev in filtered.iter().rev() {
                    let pin = ev.pin;
                    let ev_day = local_day_index(pin.timestamp_ms, tz_offset);
                    if last_day != Some(ev_day) {
                        if last_day.is_some() {
                            ui.add_space(6.0);
                        }
                        last_day = Some(ev_day);
                        let header_text =
                            format_event_date_header_with_offset(pin.timestamp_ms, now_ms, tz_offset);
                        ui.horizontal(|ui| {
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new(header_text)
                                    .size(crate::theme::type_scale::LABEL)
                                    .color(theme.palette.text_secondary)
                                    .strong(),
                            );
                        });
                        ui.add_space(2.0);
                        let line_w = (inner_w - 16.0).max(80.0);
                        let (lr, _) = ui.allocate_exact_size(
                            egui::vec2(line_w, 1.0),
                            egui::Sense::hover(),
                        );
                        ui.painter().line_segment(
                            [lr.left_center(), lr.right_center()],
                            egui::Stroke::new(1.0, theme.palette.tokens.border.gamma_multiply(0.5)),
                        );
                        ui.add_space(2.0);
                    }

                    let clock = format_local_clock(pin.timestamp_ms as f64 / 1000.0, true);
                    let image_path = ev.proc_rec.map(|p| p.image_path.as_str()).unwrap_or("");
                    let display_name = ev.app_name.as_deref().map(|exe| {
                        if let Some((hint_path, hint_label)) = friendly_name_hint {
                            if !image_path.is_empty()
                                && image_path.eq_ignore_ascii_case(hint_path)
                                && !hint_label.trim().is_empty()
                            {
                                return hint_label;
                            }
                        }
                        exe
                    });
                    let exited_candidate = exited_event_record(ev);
                    let row_clickable = ev.proc_rec.is_some() || exited_candidate.is_some();
                    let badge = crate::icons::event_badge(theme, pin.kind);
                    let right_label = event_kind_label(pin.kind);
                    let subtitle = calm_event_subtitle(pin);
                    let title_text = display_name
                        .or(ev.app_name.as_deref())
                        .unwrap_or_else(|| pin.subject.trim());

                    let row_w = (inner_w - 16.0).max(80.0);
                    let is_attention = matches!(
                        pin.kind,
                        core_ipc::EventKind::UnsignedLaunch
                            | core_ipc::EventKind::FirewallBlock
                            | core_ipc::EventKind::CriticalTemp
                            | core_ipc::EventKind::WebcamAccess
                            | core_ipc::EventKind::MicrophoneAccess
                            | core_ipc::EventKind::LocationAccess
                            | core_ipc::EventKind::HostsFileEdit
                            | core_ipc::EventKind::StartupEntryEdit
                            | core_ipc::EventKind::BrowserExtensionChange
                            | core_ipc::EventKind::DriverServiceChange
                    );
                    let right_label_col = if is_attention {
                        badge.color
                    } else {
                        theme.palette.text_secondary
                    };
                    let narrow_row = row_w < 540.0;
                    let row_frame = egui::Frame::NONE
                        .fill(egui::Color32::TRANSPARENT)
                        .corner_radius(egui::CornerRadius::same(crate::theme::radius::SM as u8))
                        .inner_margin(egui::Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ui.set_min_width(row_w);
                            ui.set_max_width(row_w);
                            if narrow_row {
                                // Clean 2-line wrap on narrow/snapped windows so titles and labels never collide.
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing = egui::vec2(7.0, 2.0);
                                    let (badge_r, _) = ui.allocate_exact_size(
                                        egui::vec2(22.0, 22.0),
                                        egui::Sense::hover(),
                                    );
                                    crate::icons::paint_event_marker(
                                        ui.painter(),
                                        badge_r.center(),
                                        9.5,
                                        theme,
                                        pin.kind,
                                    );
                                    ui.label(
                                        egui::RichText::new(clock)
                                            .monospace()
                                            .size(crate::theme::type_scale::MICRO)
                                            .color(theme.palette.text_secondary),
                                    );
                                    if let Some(app_exe) = ev.app_name.as_deref() {
                                        paint_app_badge_sized(
                                            ui,
                                            theme,
                                            icon_textures,
                                            image_path,
                                            app_exe,
                                            false,
                                            20.0,
                                        );
                                    }
                                    if !title_text.is_empty() {
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(title_text)
                                                    .size(crate::theme::type_scale::BODY)
                                                    .color(theme.palette.text)
                                                    .strong(),
                                            )
                                            .truncate(),
                                        );
                                    }
                                });
                                ui.horizontal(|ui| {
                                    ui.add_space(29.0);
                                    ui.spacing_mut().item_spacing = egui::vec2(8.0, 2.0);
                                    ui.label(
                                        egui::RichText::new(right_label)
                                            .size(crate::theme::type_scale::MICRO)
                                            .color(right_label_col),
                                    );
                                    if pin.kind == core_ipc::EventKind::NewAppLaunched && ev.is_unsigned {
                                        egui::Frame::NONE
                                            .fill(theme.chart.med_a.gamma_multiply(0.16))
                                            .corner_radius(egui::CornerRadius::same(8))
                                            .inner_margin(egui::Margin::symmetric(5, 1))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    egui::RichText::new("Unsigned")
                                                        .size(crate::theme::type_scale::MICRO)
                                                        .color(theme.chart.med_a)
                                                        .strong(),
                                                );
                                            });
                                    }
                                    if let Some(sub) = subtitle {
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(sub)
                                                    .size(crate::theme::type_scale::MICRO)
                                                    .color(theme.palette.text_secondary),
                                            )
                                            .truncate(),
                                        );
                                    }
                                });
                            } else {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing = egui::vec2(10.0, 2.0);
                                let (badge_r, _) = ui.allocate_exact_size(
                                    egui::vec2(24.0, 24.0),
                                    egui::Sense::hover(),
                                );
                                crate::icons::paint_event_marker(
                                    ui.painter(),
                                    badge_r.center(),
                                    10.5,
                                    theme,
                                    pin.kind,
                                );
                                ui.allocate_ui_with_layout(
                                    egui::vec2(68.0, 22.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.set_min_width(68.0);
                                        ui.set_max_width(68.0);
                                        ui.label(
                                            egui::RichText::new(clock)
                                                .monospace()
                                                .size(crate::theme::type_scale::MICRO)
                                                .color(theme.palette.text_secondary),
                                        );
                                    },
                                );
                                if let Some(app_exe) = ev.app_name.as_deref() {
                                    paint_app_badge_sized(
                                        ui,
                                        theme,
                                        icon_textures,
                                        image_path,
                                        app_exe,
                                        false,
                                        22.0,
                                    );
                                }
                                if !title_text.is_empty() {
                                    ui.label(
                                        egui::RichText::new(title_text)
                                            .size(crate::theme::type_scale::BODY)
                                            .color(theme.palette.text)
                                            .strong(),
                                    );
                                }
                                if pin.kind == core_ipc::EventKind::NewAppLaunched && ev.is_unsigned {
                                    egui::Frame::NONE
                                        .fill(theme.chart.med_a.gamma_multiply(0.16))
                                        .corner_radius(egui::CornerRadius::same(8))
                                        .inner_margin(egui::Margin::symmetric(6, 1))
                                        .show(ui, |ui| {
                                            ui.label(
                                                egui::RichText::new("Unsigned")
                                                    .size(crate::theme::type_scale::MICRO)
                                                    .color(theme.chart.med_a)
                                                    .strong(),
                                            );
                                        });
                                }
                                if let Some(sub) = subtitle {
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(sub)
                                                .size(crate::theme::type_scale::LABEL)
                                                .color(theme.palette.text_secondary),
                                        )
                                        .truncate(),
                                    );
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if pin.kind == core_ipc::EventKind::ManualPin
                                            && ui
                                                .add(
                                                    egui::Button::new(
                                                        egui::RichText::new("×")
                                                            .size(crate::theme::type_scale::LABEL)
                                                            .color(theme.palette.text_secondary),
                                                    )
                                                    .fill(egui::Color32::TRANSPARENT)
                                                    .stroke(egui::Stroke::NONE),
                                                )
                                                .on_hover_text("Delete manual pin")
                                                .clicked()
                                        {
                                            *delete_pin =
                                                Some((pin.timestamp_ms, pin.detail.clone()));
                                        }
                                        ui.label(
                                            egui::RichText::new(right_label)
                                                .size(crate::theme::type_scale::LABEL)
                                                .color(right_label_col),
                                        );
                                    },
                                );
                            });
                            }
                        });

                    let tip = events_row_tooltip(ev, display_name);
                    let row_resp = row_frame
                        .response
                        .interact(if row_clickable {
                            egui::Sense::click()
                        } else {
                            egui::Sense::hover()
                        })
                        .on_hover_text(tip);
                    if row_resp.hovered() && row_clickable {
                        ui.painter().rect_filled(
                            row_resp.rect,
                            egui::CornerRadius::same(6),
                            theme.hover_fill(),
                        );
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if row_resp.clicked() {
                        if let Some(p) = ev.proc_rec {
                            *select_process = Some((p.pid, p.start_time_ms));
                        } else if let Some(ex) = exited_candidate {
                            *select_exited = Some(ex);
                        }
                    }
                    ui.add_space(2.0);
                }
            });
    });
    theme.paint_card_highlight(ui.painter(), resp.response.rect);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpuViewMode {
    Overall,
    PerCore,
}

impl CpuViewMode {
    const ITEMS: [(&'static str, CpuViewMode); 2] = [
        ("Overall", CpuViewMode::Overall),
        ("Per-core", CpuViewMode::PerCore),
    ];
}

pub(crate) fn core_grid_layout(avail_w: f32, core_count: usize, gap: f32) -> (usize, f32) {
    let safe_w = avail_w.max(0.0);
    let max_cols = if safe_w >= 1100.0 && core_count >= 12 {
        6
    } else if safe_w >= 720.0 {
        4
    } else if safe_w >= 500.0 {
        3
    } else if safe_w >= 300.0 {
        2
    } else {
        1
    };
    let cols = max_cols.min(core_count.max(1)).max(1);
    let total_gap = gap * (cols.saturating_sub(1) as f32);
    let raw_w = ((safe_w - total_gap) / cols as f32).floor().max(0.0);
    (cols, raw_w.min(safe_w))
}

#[allow(clippy::too_many_arguments)]
fn render_cpu_per_core_view(
    ui: &mut egui::Ui,
    theme: &Theme,
    config: &UiConfig,
    cpu_mode: &mut CpuViewMode,
    latest_snapshot: Option<&TelemetryFrame>,
    frames: &[&TelemetryFrame],
    x_min: f64,
    x_max: f64,
    paused: bool,
    show_seconds: bool,
    chart_frozen_ms: &mut Option<i64>,
) {
    let is_frozen = paused || chart_frozen_ms.is_some();
    let snap = if is_frozen {
        frames.last().copied()
    } else {
        frames.last().copied().or(latest_snapshot)
    };
    let core_count = frames
        .iter()
        .map(|f| f.cpu.per_core_percent.len())
        .max()
        .unwrap_or_else(|| snap.map(|s| s.cpu.per_core_percent.len()).unwrap_or(0));
    let overall_pct = snap.map(|s| s.cpu.usage_percent).unwrap_or(0.0);

    let outer_w = ui.available_width().max(120.0);
    let outer_inner_w = (outer_w - 30.0).max(90.0);
    let max_scroll_h = (ui.ctx().content_rect().height() * 0.42).max(150.0);

    let resp = theme.card_frame(egui::Margin::same(14)).show(ui, |ui| {
        ui.set_max_width(outer_inner_w);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("CPU")
                    .size(crate::theme::type_scale::SECTION)
                    .color(theme.palette.text)
                    .strong(),
            );
            ui.add_space(6.0);
            motion::segmented_pills(
                ui,
                theme,
                "cpu_view_pills_per_core",
                cpu_mode,
                &CpuViewMode::ITEMS,
            );
            if let Some(t) = snap
                .and_then(|s| s.cpu.package_temp_c)
                .filter(|t| t.is_finite() && *t > 0.0)
            {
                ui.add_space(6.0);
                let col = temp_threshold_color(
                    t,
                    config.notifications.cpu_gpu_temp_c,
                    theme.chart.cpu,
                    theme,
                );
                ui.label(
                    egui::RichText::new(format!("{t:.0}°C"))
                        .monospace()
                        .size(15.5)
                        .color(col)
                        .strong(),
                );
            }
            ui.add_space(6.0);
            let overall_col = theme.usage_color(
                f64::from(overall_pct),
                60.0,
                85.0,
                theme.chart.cpu,
                config.heat_zones,
            );
            if core_count > 0 {
                ui.label(
                    egui::RichText::new(format!("{core_count} logical processors ·"))
                        .size(crate::theme::type_scale::LABEL)
                        .color(theme.palette.text_secondary),
                );
            }
            ui.label(
                egui::RichText::new(format!("{overall_pct:.1}%"))
                    .monospace()
                    .size(crate::theme::type_scale::LABEL)
                    .color(overall_col)
                    .strong(),
            );
            ui.label(
                egui::RichText::new("total")
                    .size(crate::theme::type_scale::LABEL)
                    .color(theme.palette.text_secondary),
            );
            if is_frozen {
                let ts_ms = chart_frozen_ms
                    .or_else(|| snap.map(|s| s.timestamp_ms))
                    .unwrap_or(0);
                let lbl = if ts_ms > 0 {
                    format!(
                        "· Paused {}",
                        format_local_clock(ts_ms as f64 / 1000.0, show_seconds)
                    )
                } else {
                    "· Paused".to_string()
                };
                ui.label(
                    egui::RichText::new(lbl)
                        .size(crate::theme::type_scale::MICRO)
                        .color(theme.subsystem.temp),
                );
            }
        });
        ui.add_space(8.0);

        if core_count == 0 {
            ui.label(
                egui::RichText::new("Per-core data unavailable for this time range.")
                    .size(crate::theme::type_scale::BODY)
                    .color(theme.palette.text_secondary),
            );
            return;
        }

        let core_indices: Vec<usize> = (0..core_count).collect();
        let heat_zones = config.heat_zones;

        egui::ScrollArea::vertical()
            .id_salt("cpu_cores_vscroll")
            .max_height(max_scroll_h)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                let gap = 8.0;
                let avail_w = ui.available_width().max(90.0);
                let (cols, card_w) = core_grid_layout(avail_w, core_count, gap);
                let card_inner_w = (card_w - 20.0).max(50.0);
                let card_h = 74.0;

                for chunk in core_indices.chunks(cols) {
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        for &core_idx in chunk {
                            let history: Vec<f32> = frames
                                .iter()
                                .filter_map(|f| f.cpu.per_core_percent.get(core_idx).copied())
                                .map(|v| if v.is_finite() { v.clamp(0.0, 100.0) } else { 0.0 })
                                .collect();
                            let current = history.last().copied().unwrap_or(0.0);
                            let peak = history.iter().copied().fold(0.0_f32, f32::max);
                            let tint = |pct: f32| {
                                theme.usage_color(
                                    f64::from(pct),
                                    60.0,
                                    85.0,
                                    theme.chart.cpu,
                                    heat_zones,
                                )
                            };
                            let val_col = tint(current);

                            ui.allocate_ui_with_layout(
                                egui::vec2(card_w, card_h),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.set_min_size(egui::vec2(card_w, card_h));
                                    ui.set_max_size(egui::vec2(card_w, card_h));
                                    egui::Frame::NONE
                                        .fill(theme.palette.tokens.elevated)
                                        .stroke(egui::Stroke::new(
                                            1.0,
                                            if heat_zones && current >= 85.0 {
                                                theme.chart.high_a.gamma_multiply(0.55)
                                            } else {
                                                theme.palette.tokens.border
                                            },
                                        ))
                                        .corner_radius(egui::CornerRadius::same(7))
                                        .inner_margin(egui::Margin::symmetric(9, 7))
                                        .show(ui, |ui| {
                                            ui.set_width(card_inner_w);
                                            ui.set_max_width(card_inner_w);

                                            // Line 1: core label left, live % right.
                                            let (hdr_rect, _) = ui.allocate_exact_size(
                                                egui::vec2(card_inner_w, 16.0),
                                                egui::Sense::hover(),
                                            );
                                            let mid_y = hdr_rect.center().y;
                                            ui.painter().text(
                                                egui::pos2(hdr_rect.min.x, mid_y),
                                                egui::Align2::LEFT_CENTER,
                                                format!("CPU {core_idx}"),
                                                egui::FontId::proportional(
                                                    crate::theme::type_scale::MICRO,
                                                ),
                                                theme.palette.text_secondary,
                                            );
                                            ui.painter().text(
                                                egui::pos2(hdr_rect.max.x, mid_y),
                                                egui::Align2::RIGHT_CENTER,
                                                format!("{current:.0}%"),
                                                egui::FontId::monospace(
                                                    crate::theme::type_scale::LABEL,
                                                ),
                                                val_col,
                                            );

                                            ui.add_space(4.0);

                                            // Line 2: 0..100% live mini-graph.
                                            let graph_h = 38.0;
                                            let (graph_rect, graph_resp) = ui.allocate_exact_size(
                                                egui::vec2(card_inner_w, graph_h),
                                                egui::Sense::click(),
                                            );
                                            if graph_resp.clicked() && x_max > x_min {
                                                if let Some(pos) = graph_resp.interact_pointer_pos() {
                                                    let frac = ((pos.x - graph_rect.min.x)
                                                        / graph_rect.width().max(1.0))
                                                    .clamp(0.0, 1.0)
                                                        as f64;
                                                    *chart_frozen_ms = Some(
                                                        ((x_min + frac * (x_max - x_min)) * 1000.0)
                                                            .round()
                                                            as i64,
                                                    );
                                                }
                                            }
                                            ui.painter().rect_filled(
                                                graph_rect,
                                                egui::CornerRadius::same(4),
                                                theme.pill_track().gamma_multiply(0.45),
                                            );
                                            let mid_guide_y = graph_rect.center().y;
                                            ui.painter().line_segment(
                                                [
                                                    egui::pos2(graph_rect.min.x + 2.0, mid_guide_y),
                                                    egui::pos2(graph_rect.max.x - 2.0, mid_guide_y),
                                                ],
                                                egui::Stroke::new(
                                                    1.0,
                                                    theme.palette.tokens.border.gamma_multiply(0.35),
                                                ),
                                            );
                                            if !history.is_empty() {
                                                let pad_x = 2.0;
                                                let pad_y = 3.0;
                                                let left = graph_rect.min.x + pad_x;
                                                let right = graph_rect.max.x - pad_x;
                                                let top = graph_rect.min.y + pad_y;
                                                let bot = graph_rect.max.y - pad_y;
                                                let n = history.len();
                                                let pts: Vec<egui::Pos2> = history
                                                    .iter()
                                                    .enumerate()
                                                    .map(|(i, &pct)| {
                                                        let xf = if n <= 1 {
                                                            1.0
                                                        } else {
                                                            i as f32 / (n - 1) as f32
                                                        };
                                                        let yf = (pct / 100.0).clamp(0.0, 1.0);
                                                        egui::pos2(
                                                            left + xf * (right - left),
                                                            bot - yf * (bot - top),
                                                        )
                                                    })
                                                    .collect();
                                                let accent = tint(current);
                                                if pts.len() >= 2 {
                                                    let mut mesh = egui::Mesh::default();
                                                    let top_col = accent.gamma_multiply(0.24);
                                                    let bot_col = egui::Color32::TRANSPARENT;
                                                    for p in &pts {
                                                        let idx = mesh.vertices.len() as u32;
                                                        mesh.vertices.push(egui::epaint::Vertex {
                                                            pos: *p,
                                                            uv: egui::epaint::WHITE_UV,
                                                            color: top_col,
                                                        });
                                                        mesh.vertices.push(egui::epaint::Vertex {
                                                            pos: egui::pos2(
                                                                p.x,
                                                                graph_rect.max.y - 1.0,
                                                            ),
                                                            uv: egui::epaint::WHITE_UV,
                                                            color: bot_col,
                                                        });
                                                        if idx >= 2 {
                                                            mesh.add_triangle(idx - 2, idx - 1, idx);
                                                            mesh.add_triangle(idx - 1, idx + 1, idx);
                                                        }
                                                    }
                                                    ui.painter().add(egui::Shape::mesh(mesh));
                                                    ui.painter().add(egui::Shape::line(
                                                        pts,
                                                        egui::Stroke::new(1.3, accent),
                                                    ));
                                                } else if let Some(&p) = pts.first() {
                                                    ui.painter().circle_filled(p, 2.2, accent);
                                                }
                                            }
                                            graph_resp.on_hover_text(format!(
                                                "CPU {core_idx}\nNow: {current:.1}%\nPeak: {peak:.1}%"
                                            ));
                                        });
                                },
                            );
                        }
                    });
                    ui.add_space(gap);
                }
            });
    });
    theme.paint_card_highlight(ui.painter(), resp.response.rect);
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct TempStats {
    min_c: f32,
    peak_c: f32,
    peak_idx: usize,
}

fn compute_temp_stats(samples: &[(f64, f32)]) -> Option<TempStats> {
    let mut min_c = f32::INFINITY;
    let mut peak_c = f32::NEG_INFINITY;
    let mut peak_idx = 0;
    let mut found = false;
    for (idx, &(_, t)) in samples.iter().enumerate() {
        if t.is_finite() && t > 0.0 {
            if !found {
                min_c = t;
                peak_c = t;
                peak_idx = idx;
                found = true;
            } else {
                if t < min_c {
                    min_c = t;
                }
                if t >= peak_c {
                    peak_c = t;
                    peak_idx = idx;
                }
            }
        }
    }
    found.then_some(TempStats {
        min_c,
        peak_c,
        peak_idx,
    })
}

/// Computes `(cols, card_outer_w)` for the `Temps` card grid strictly within
/// `avail_w`, keeping cards equal-width and preventing overflow on narrow or
/// drawer-split viewports.
pub(crate) fn temps_grid_layout(avail_w: f32, item_count: usize, gap: f32) -> (usize, f32) {
    let safe_w = avail_w.max(0.0);
    let max_cols = if safe_w >= 780.0 {
        3
    } else if safe_w >= 500.0 {
        2
    } else {
        1
    };
    let cols = max_cols.min(item_count.max(1)).max(1);
    let total_gap = gap * (cols.saturating_sub(1) as f32);
    let raw_w = ((safe_w - total_gap) / cols as f32).floor().max(0.0);
    let cap = if cols == 1 { safe_w } else { 420.0 };
    let card_w = raw_w.min(cap).min(safe_w);
    (cols, card_w)
}

/// Maps a sensor temperature to its bar/graph gradient color against `threshold_c`
/// using the shared usage ramp in `theme.rs`.
pub(crate) fn temp_threshold_color(
    temp_c: f32,
    threshold_c: u16,
    base: egui::Color32,
    theme: &Theme,
) -> egui::Color32 {
    theme.temp_color(temp_c, threshold_c, base)
}

pub(crate) fn format_temp_status(temp_c: Option<f32>, threshold_c: u16) -> (String, bool) {
    match temp_c.filter(|t| t.is_finite() && *t > 0.0) {
        Some(t) => (format!("{t:.0} °C"), t >= f32::from(threshold_c)),
        None => ("N/A".to_string(), false),
    }
}

/// Battery & Power monitor view: live charge %, W draw, AC/DC status,
/// battery health (wear / cycles / capacities), and charge + watt history.
#[allow(clippy::too_many_arguments)]
fn render_power_view(
    ui: &mut egui::Ui,
    theme: &Theme,
    latest_snapshot: Option<&TelemetryFrame>,
    frames: &[&TelemetryFrame],
    x_min: f64,
    x_max: f64,
    paused: bool,
    show_seconds: bool,
    chart_frozen_ms: &mut Option<i64>,
) {
    let is_frozen = paused || chart_frozen_ms.is_some();
    let snap = if is_frozen {
        frames.last().copied()
    } else {
        frames.last().copied().or(latest_snapshot)
    };
    let bat = snap.map(|s| s.battery).unwrap_or_default();
    let outer_w = ui.available_width().max(120.0);
    let inner_w = (outer_w - 30.0).max(90.0);

    let resp = theme.card_frame(egui::Margin::same(14)).show(ui, |ui| {
        ui.set_max_width(inner_w);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("Battery & Power")
                    .size(crate::theme::type_scale::SECTION)
                    .color(theme.palette.text)
                    .strong(),
            );
            if let Some(pct) = bat.percent {
                let pct_col = if pct <= 20.0 {
                    theme.palette.danger
                } else if pct <= 40.0 {
                    theme.chart.med_a
                } else {
                    theme.chart.net_down
                };
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(format!("{pct:.0}%"))
                        .monospace()
                        .size(16.0)
                        .color(pct_col)
                        .strong(),
                );
            }
            if let Some(mw) = bat.power_draw_mw.filter(|w| w.is_finite() && *w > 0.0) {
                ui.label(
                    egui::RichText::new(format!("· {:.1} W", mw / 1000.0))
                        .monospace()
                        .size(14.5)
                        .color(theme.subsystem.temp)
                        .strong(),
                );
            }
            let status_text = match (bat.on_ac_power, bat.charging) {
                (Some(true), Some(true)) => "AC · Charging",
                (Some(true), _) => "AC Power",
                (Some(false), _) => "Battery (DC)",
                _ => "Power status unknown",
            };
            ui.label(
                egui::RichText::new(format!("· {status_text}"))
                    .size(crate::theme::type_scale::LABEL)
                    .color(theme.palette.text_secondary),
            );
            if is_frozen {
                let ts_ms = chart_frozen_ms
                    .or_else(|| snap.map(|s| s.timestamp_ms))
                    .unwrap_or(0);
                let lbl = if ts_ms > 0 {
                    format!(
                        "· Paused {}",
                        format_local_clock(ts_ms as f64 / 1000.0, show_seconds)
                    )
                } else {
                    "· Paused".to_string()
                };
                ui.label(
                    egui::RichText::new(lbl)
                        .size(crate::theme::type_scale::MICRO)
                        .color(theme.subsystem.temp),
                );
            }
        });
        ui.add_space(10.0);

        // Metric tiles row
        let gap = 8.0;
        let cols = if inner_w >= 680.0 {
            4
        } else if inner_w >= 360.0 {
            2
        } else {
            1
        };
        let tile_w = ((inner_w - gap * (cols - 1) as f32) / cols as f32).floor().max(80.0);
        let tiles: [(&str, String, String, egui::Color32); 4] = [
            (
                "CHARGE",
                bat.percent
                    .map(|p| format!("{p:.0}%"))
                    .unwrap_or_else(|| "AC / No bat".to_string()),
                match (bat.remaining_capacity_mwh, bat.full_charged_capacity_mwh) {
                    (Some(r), Some(f)) => format!("{:.1} / {:.1} Wh", r as f32 / 1000.0, f as f32 / 1000.0),
                    _ => "Remaining capacity —".to_string(),
                },
                theme.chart.net_down,
            ),
            (
                "POWER DRAW",
                bat.power_draw_mw
                    .map(|mw| format!("{:.1} W", mw / 1000.0))
                    .unwrap_or_else(|| "—".to_string()),
                bat.voltage_mv
                    .map(|mv| format!("{:.2} V", mv as f32 / 1000.0))
                    .unwrap_or_else(|| "Est. per-app below".to_string()),
                theme.subsystem.temp,
            ),
            (
                "HEALTH",
                bat.wear_percent
                    .map(|w| format!("{:.0}%", (100.0 - w).clamp(0.0, 100.0)))
                    .unwrap_or_else(|| "—".to_string()),
                bat.wear_percent
                    .map(|w| format!("Wear {w:.1}%"))
                    .unwrap_or_else(|| "IOCTL unavailable".to_string()),
                theme.chart.cpu,
            ),
            (
                "CYCLES / DESIGN",
                bat.cycle_count
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "—".to_string()),
                bat.design_capacity_mwh
                    .map(|d| format!("Design {:.1} Wh", d as f32 / 1000.0))
                    .unwrap_or_else(|| "Design capacity —".to_string()),
                theme.chart.memory,
            ),
        ];

        for chunk in tiles.chunks(cols) {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for (lbl, val, sub, col) in chunk {
                    egui::Frame::NONE
                        .fill(theme.palette.tokens.elevated)
                        .stroke(egui::Stroke::new(1.0, theme.palette.tokens.border))
                        .corner_radius(egui::CornerRadius::same(7))
                        .inner_margin(egui::Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            ui.set_min_width((tile_w - 22.0).max(50.0));
                            ui.set_max_width((tile_w - 22.0).max(50.0));
                            ui.label(
                                egui::RichText::new(*lbl)
                                    .size(crate::theme::type_scale::MICRO)
                                    .color(theme.palette.text_secondary),
                            );
                            ui.label(
                                egui::RichText::new(val)
                                    .monospace()
                                    .size(18.0)
                                    .color(*col)
                                    .strong(),
                            );
                            ui.label(
                                egui::RichText::new(sub)
                                    .size(crate::theme::type_scale::MICRO)
                                    .color(theme.palette.text_secondary),
                            );
                        });
                }
            });
            ui.add_space(6.0);
        }

        // Charge / Power history mini-graph
        let watt_pts: Vec<(f64, f32)> = frames
            .iter()
            .filter_map(|f| Some((f.timestamp_ms as f64 / 1000.0, f.battery.power_draw_mw? / 1000.0)))
            .collect();
        let pct_pts: Vec<(f64, f32)> = frames
            .iter()
            .filter_map(|f| Some((f.timestamp_ms as f64 / 1000.0, f.battery.percent?)))
            .collect();
        let (title, pts, lo, hi, color, unit) = if watt_pts.len() >= 2 {
            let max_w = watt_pts.iter().map(|p| p.1).fold(10.0_f32, f32::max);
            ("Power Draw History (W)", watt_pts, 0.0_f32, max_w * 1.15, theme.subsystem.temp, "W")
        } else {
            ("Battery Charge History (%)", pct_pts, 0.0_f32, 100.0_f32, theme.chart.net_down, "%")
        };

        ui.label(
            egui::RichText::new(title)
                .size(crate::theme::type_scale::LABEL)
                .color(theme.palette.text_secondary),
        );
        ui.add_space(3.0);
        let graph_h = 88.0;
        let (graph_rect, graph_resp) =
            ui.allocate_exact_size(egui::vec2(inner_w, graph_h), egui::Sense::click());
        if graph_resp.clicked() && x_max > x_min {
            if let Some(pos) = graph_resp.interact_pointer_pos() {
                let frac = ((pos.x - graph_rect.min.x) / graph_rect.width().max(1.0))
                    .clamp(0.0, 1.0) as f64;
                *chart_frozen_ms = Some(((x_min + frac * (x_max - x_min)) * 1000.0).round() as i64);
            }
        }
        ui.painter().rect_filled(
            graph_rect,
            egui::CornerRadius::same(6),
            theme.pill_track().gamma_multiply(0.45),
        );
        if pts.len() >= 2 {
            let span_x = (x_max - x_min).max(1.0);
            let pad = 6.0;
            let left = graph_rect.min.x + pad;
            let right = graph_rect.max.x - pad;
            let top = graph_rect.min.y + pad;
            let bot = graph_rect.max.y - pad;
            let screen_pts: Vec<egui::Pos2> = pts
                .iter()
                .map(|&(ts, val)| {
                    let xf = ((ts - x_min) / span_x).clamp(0.0, 1.0) as f32;
                    let yf = ((val - lo) / (hi - lo).max(0.1)).clamp(0.0, 1.0);
                    egui::pos2(left + xf * (right - left), bot - yf * (bot - top))
                })
                .collect();
            let mut mesh = egui::Mesh::default();
            let top_col = color.gamma_multiply(0.24);
            let bot_col = egui::Color32::TRANSPARENT;
            for p in &screen_pts {
                let idx = mesh.vertices.len() as u32;
                mesh.vertices.push(egui::epaint::Vertex {
                    pos: *p,
                    uv: egui::epaint::WHITE_UV,
                    color: top_col,
                });
                mesh.vertices.push(egui::epaint::Vertex {
                    pos: egui::pos2(p.x, graph_rect.max.y - 2.0),
                    uv: egui::epaint::WHITE_UV,
                    color: bot_col,
                });
                if idx >= 2 {
                    mesh.add_triangle(idx - 2, idx - 1, idx);
                    mesh.add_triangle(idx - 1, idx + 1, idx);
                }
            }
            ui.painter().add(egui::Shape::mesh(mesh));
            ui.painter()
                .add(egui::Shape::line(screen_pts, egui::Stroke::new(1.6, color)));
            if let Some((_, last_v)) = pts.last() {
                graph_resp.on_hover_text(format!("Latest: {last_v:.1} {unit}\nClick to pause"));
            }
        } else {
            ui.painter().text(
                graph_rect.center(),
                egui::Align2::CENTER_CENTER,
                "Waiting for battery / power samples…",
                egui::FontId::proportional(crate::theme::type_scale::LABEL),
                theme.palette.text_secondary,
            );
        }
    });
    theme.paint_card_highlight(ui.painter(), resp.response.rect);
}

#[allow(clippy::too_many_arguments)]
fn render_temps_view(
    ui: &mut egui::Ui,
    theme: &Theme,
    config: &UiConfig,
    latest_snapshot: Option<&TelemetryFrame>,
    frames: &[&TelemetryFrame],
    x_min: f64,
    x_max: f64,
    paused: bool,
    show_seconds: bool,
    chart_frozen_ms: &mut Option<i64>,
) {
    let is_frozen = paused || chart_frozen_ms.is_some();
    let snap = if is_frozen {
        frames.last().copied()
    } else {
        frames.last().copied().or(latest_snapshot)
    };
    let cpu_thr = config.notifications.cpu_gpu_temp_c;
    let disk_thr = config.notifications.disk_temp_c;
    struct TempRow {
        name: String,
        temp_c: Option<f32>,
        thr: u16,
        accent: egui::Color32,
        history: Vec<(f64, f32)>,
    }

    let collect_history = |extract: &dyn Fn(&TelemetryFrame) -> Option<f32>| -> Vec<(f64, f32)> {
        frames
            .iter()
            .filter_map(|f| {
                let t = extract(f)?;
                (t.is_finite() && t > 0.0).then_some((f.timestamp_ms as f64 / 1000.0, t))
            })
            .collect()
    };

    let mut rows: Vec<TempRow> = Vec::new();
    rows.push(TempRow {
        name: "CPU Package".to_string(),
        temp_c: snap.and_then(|s| s.cpu.package_temp_c),
        thr: cpu_thr,
        accent: theme.chart.cpu,
        history: collect_history(&|f| f.cpu.package_temp_c),
    });
    if let Some(s) = snap {
        if s.gpu.adapters.is_empty() {
            rows.push(TempRow {
                name: "GPU".to_string(),
                temp_c: None,
                thr: cpu_thr,
                accent: theme.chart.gpu0,
                history: Vec::new(),
            });
        } else {
            for (idx, a) in s.gpu.adapters.iter().enumerate() {
                let short = crate::lanes::short_gpu_label(&a.name);
                let col = if idx == 0 {
                    theme.chart.gpu0
                } else {
                    theme.chart.gpu1
                };
                rows.push(TempRow {
                    name: format!("GPU {} ({short})", a.index),
                    temp_c: a.temp_c,
                    thr: cpu_thr,
                    accent: col,
                    history: collect_history(&|f| f.gpu.adapters.get(idx).and_then(|ad| ad.temp_c)),
                });
            }
        }
    } else {
        rows.push(TempRow {
            name: "GPU".to_string(),
            temp_c: None,
            thr: cpu_thr,
            accent: theme.chart.gpu0,
            history: Vec::new(),
        });
    }
    rows.push(TempRow {
        name: "Disk (NVMe / SMART)".to_string(),
        temp_c: snap.and_then(|s| s.disk.temp_c),
        thr: disk_thr,
        accent: theme.chart.disk_read,
        history: collect_history(&|f| f.disk.temp_c),
    });

    let outer_w = ui.available_width().max(120.0);
    let outer_inner_w = (outer_w - 30.0).max(90.0);
    let max_scroll_h = (ui.ctx().content_rect().height() * 0.42).max(150.0);
    let hottest = rows
        .iter()
        .filter_map(|r| r.temp_c.filter(|t| t.is_finite() && *t > 0.0).map(|t| (t, r.thr, r.accent)))
        .max_by(|a, b| a.0.total_cmp(&b.0));

    let resp = theme.card_frame(egui::Margin::same(14)).show(ui, |ui| {
        ui.set_max_width(outer_inner_w);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("Temperatures")
                    .size(crate::theme::type_scale::SECTION)
                    .color(theme.palette.text)
                    .strong(),
            );
            if let Some((t, thr, base)) = hottest {
                ui.add_space(6.0);
                let col = temp_threshold_color(t, thr, base, theme);
                ui.label(
                    egui::RichText::new(format!("{t:.0}°C"))
                        .monospace()
                        .size(16.0)
                        .color(col)
                        .strong(),
                );
            }
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(format!(
                    "Alert thresholds: CPU/GPU {cpu_thr} °C · Disk {disk_thr} °C"
                ))
                .size(crate::theme::type_scale::LABEL)
                .color(theme.palette.text_secondary),
            );
            if is_frozen {
                let ts_ms = chart_frozen_ms
                    .or_else(|| snap.map(|s| s.timestamp_ms))
                    .unwrap_or(0);
                let lbl = if ts_ms > 0 {
                    format!(
                        "· Paused {}",
                        format_local_clock(ts_ms as f64 / 1000.0, show_seconds)
                    )
                } else {
                    "· Paused".to_string()
                };
                ui.label(
                    egui::RichText::new(lbl)
                        .size(crate::theme::type_scale::MICRO)
                        .color(theme.subsystem.temp),
                );
            }
        });
        ui.add_space(10.0);

        egui::ScrollArea::vertical()
            .id_salt("temps_cards_vscroll")
            .max_height(max_scroll_h)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                let gap = 10.0;
                let avail_w = ui.available_width().max(90.0);
                let (cols, card_w) = temps_grid_layout(avail_w, rows.len(), gap);
                let card_inner_w = (card_w - 26.0).max(60.0);
                let card_h = 116.0;
                let card_inner_h = card_h - 22.0; // 10px top + 10px bottom margin + 2px stroke

                for chunk in rows.chunks(cols) {
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(gap, 0.0);
                        for row in chunk {
                            let name = &row.name;
                            let temp_c = row.temp_c;
                            let thr = row.thr;
                            let accent = row.accent;
                            let stats = compute_temp_stats(&row.history);
                            let (val_txt, is_hot) = format_temp_status(temp_c, thr);
                            let pct = temp_c
                                .filter(|t| t.is_finite() && *t > 0.0)
                                .map(|t| (t / (f32::from(thr) * 1.15).max(1.0)).clamp(0.0, 1.0))
                                .unwrap_or(0.0);
                            let temp_tint = |t: f32| temp_threshold_color(t, thr, accent, theme);
                            let val_color = temp_c
                                .filter(|t| t.is_finite() && *t > 0.0)
                                .map(temp_tint)
                                .unwrap_or(theme.palette.text_secondary);

                            ui.allocate_ui_with_layout(
                                egui::vec2(card_w, card_h),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.set_min_size(egui::vec2(card_w, card_h));
                                    ui.set_max_size(egui::vec2(card_w, card_h));
                                    egui::Frame::NONE
                                        .fill(theme.palette.tokens.elevated)
                                        .stroke(egui::Stroke::new(
                                            1.0,
                                            if is_hot {
                                                theme.chart.high_a.gamma_multiply(0.55)
                                            } else {
                                                theme.palette.tokens.border
                                            },
                                        ))
                                        .corner_radius(egui::CornerRadius::same(8))
                                        .inner_margin(egui::Margin::symmetric(12, 10))
                                        .show(ui, |ui| {
                                            ui.spacing_mut().item_spacing.y = 0.0;
                                            ui.set_min_size(egui::vec2(card_inner_w, card_inner_h));
                                            ui.set_max_size(egui::vec2(card_inner_w, card_inner_h));

                                            // Line 1: dot + sensor name (truncated) left, large temp value right-aligned.
                                            let header_h = 24.0;
                                            let (hdr_rect, hdr_resp) = ui.allocate_exact_size(
                                                egui::vec2(card_inner_w, header_h),
                                                egui::Sense::hover(),
                                            );
                                            let mid_y = hdr_rect.center().y;
                                            let val_font = egui::FontId::monospace(20.0);
                                            let val_galley = ui.painter().layout_no_wrap(
                                                val_txt.clone(),
                                                val_font,
                                                val_color,
                                            );
                                            let val_w = val_galley.size().x;
                                            let val_pos = egui::pos2(
                                                hdr_rect.max.x - val_w,
                                                mid_y - val_galley.size().y * 0.5,
                                            );
                                            ui.painter().galley(val_pos, val_galley, val_color);

                                            let dot_x = hdr_rect.min.x + 4.0;
                                            ui.painter().circle_filled(
                                                egui::pos2(dot_x, mid_y),
                                                3.2,
                                                accent,
                                            );
                                            let name_left = hdr_rect.min.x + 13.0;
                                            let name_max_w =
                                                (hdr_rect.max.x - val_w - 8.0 - name_left)
                                                    .max(0.0);
                                            if name_max_w > 4.0 {
                                                let mut job =
                                                    egui::text::LayoutJob::simple_singleline(
                                                        name.clone(),
                                                        egui::FontId::proportional(
                                                            crate::theme::type_scale::LABEL,
                                                        ),
                                                        theme.palette.text_secondary,
                                                    );
                                                job.wrap = egui::text::TextWrapping {
                                                    max_width: name_max_w,
                                                    max_rows: 1,
                                                    break_anywhere: false,
                                                    overflow_character: Some('…'),
                                                };
                                                let name_galley = ui.painter().layout_job(job);
                                                let name_pos = egui::pos2(
                                                    name_left,
                                                    mid_y - name_galley.size().y * 0.5,
                                                );
                                                ui.painter().galley(
                                                    name_pos,
                                                    name_galley,
                                                    theme.palette.text_secondary,
                                                );
                                            }
                                            hdr_resp.on_hover_text(format!("{name}: {val_txt}"));

                                            ui.add_space(5.0);

                                            // Line 2: mini history graph with peak marker.
                                            let graph_h = 34.0;
                                            let (graph_rect, graph_resp) = ui.allocate_exact_size(
                                                egui::vec2(card_inner_w, graph_h),
                                                egui::Sense::click(),
                                            );
                                            if graph_resp.clicked() && x_max > x_min {
                                                if let Some(pos) = graph_resp.interact_pointer_pos() {
                                                    let frac = ((pos.x - graph_rect.min.x)
                                                        / graph_rect.width().max(1.0))
                                                    .clamp(0.0, 1.0)
                                                        as f64;
                                                    *chart_frozen_ms = Some(
                                                        ((x_min + frac * (x_max - x_min)) * 1000.0)
                                                            .round()
                                                            as i64,
                                                    );
                                                }
                                            }
                                            ui.painter().rect_filled(
                                                graph_rect,
                                                egui::CornerRadius::same(4),
                                                theme.pill_track().gamma_multiply(0.45),
                                            );
                                            if let Some(st) = stats {
                                                let y_pad = 5.0;
                                                let x_pad = 4.0;
                                                let inner_top = graph_rect.min.y + y_pad;
                                                let inner_bot = graph_rect.max.y - y_pad;
                                                let inner_left = graph_rect.min.x + x_pad;
                                                let inner_right = graph_rect.max.x - x_pad;
                                                let lo = (st.min_c - 4.0).max(0.0);
                                                let hi = (st.peak_c + 4.0).max(lo + 10.0);
                                                let y_of = |t: f32| {
                                                    let frac = ((t - lo) / (hi - lo)).clamp(0.0, 1.0);
                                                    inner_bot - frac * (inner_bot - inner_top)
                                                };
                                                let thr_f = f32::from(thr);
                                                if thr_f >= lo && thr_f <= hi {
                                                    let ty = y_of(thr_f);
                                                    ui.painter().line_segment(
                                                        [
                                                            egui::pos2(inner_left, ty),
                                                            egui::pos2(inner_right, ty),
                                                        ],
                                                        egui::Stroke::new(
                                                            1.0,
                                                            theme.chart.high_a.gamma_multiply(0.38),
                                                        ),
                                                    );
                                                }
                                                let t_min = row
                                                    .history
                                                    .first()
                                                    .map(|p| p.0)
                                                    .unwrap_or(0.0);
                                                let t_max = row
                                                    .history
                                                    .last()
                                                    .map(|p| p.0)
                                                    .unwrap_or(t_min + 1.0);
                                                let t_span = (t_max - t_min).max(1e-3);
                                                let x_of = |ts: f64, idx: usize| {
                                                    if row.history.len() <= 1 {
                                                        (inner_left + inner_right) * 0.5
                                                    } else if t_max > t_min {
                                                        let frac = ((ts - t_min) / t_span)
                                                            .clamp(0.0, 1.0)
                                                            as f32;
                                                        inner_left + frac * (inner_right - inner_left)
                                                    } else {
                                                        let frac = idx as f32
                                                            / (row.history.len() - 1) as f32;
                                                        inner_left + frac * (inner_right - inner_left)
                                                    }
                                                };
                                                let pts: Vec<egui::Pos2> = row
                                                    .history
                                                    .iter()
                                                    .enumerate()
                                                    .map(|(i, &(ts, temp))| {
                                                        egui::pos2(x_of(ts, i), y_of(temp))
                                                    })
                                                    .collect();
                                                let line_col = temp_tint(st.peak_c);
                                                if pts.len() >= 2 {
                                                    let mut mesh = egui::Mesh::default();
                                                    let top_col = line_col.gamma_multiply(0.24);
                                                    let bot_col = egui::Color32::TRANSPARENT;
                                                    for p in &pts {
                                                        let idx = mesh.vertices.len() as u32;
                                                        mesh.vertices.push(egui::epaint::Vertex {
                                                            pos: *p,
                                                            uv: egui::epaint::WHITE_UV,
                                                            color: top_col,
                                                        });
                                                        mesh.vertices.push(egui::epaint::Vertex {
                                                            pos: egui::pos2(
                                                                p.x,
                                                                graph_rect.max.y - 1.0,
                                                            ),
                                                            uv: egui::epaint::WHITE_UV,
                                                            color: bot_col,
                                                        });
                                                        if idx >= 2 {
                                                            mesh.add_triangle(idx - 2, idx - 1, idx);
                                                            mesh.add_triangle(idx - 1, idx + 1, idx);
                                                        }
                                                    }
                                                    ui.painter().add(egui::Shape::mesh(mesh));
                                                    ui.painter().add(egui::Shape::line(
                                                        pts.clone(),
                                                        egui::Stroke::new(1.5, accent),
                                                    ));
                                                }
                                                if let Some(&peak_pos) = pts.get(st.peak_idx) {
                                                    ui.painter().circle_filled(
                                                        peak_pos,
                                                        4.5,
                                                        line_col.gamma_multiply(0.28),
                                                    );
                                                    ui.painter().circle_filled(
                                                        peak_pos,
                                                        2.6,
                                                        line_col,
                                                    );
                                                    ui.painter().circle_stroke(
                                                        peak_pos,
                                                        2.6,
                                                        egui::Stroke::new(
                                                            0.9,
                                                            theme.palette.tokens.elevated,
                                                        ),
                                                    );
                                                }
                                                graph_resp.on_hover_text(format!(
                                                    "{name}\nNow: {val_txt}\nMin: {:.0} °C · Peak: {:.0} °C\nThreshold: {thr} °C",
                                                    st.min_c, st.peak_c
                                                ));
                                            } else {
                                                ui.painter().text(
                                                    graph_rect.center(),
                                                    egui::Align2::CENTER_CENTER,
                                                    "No history yet",
                                                    egui::FontId::proportional(
                                                        crate::theme::type_scale::MICRO,
                                                    ),
                                                    theme.palette.text_secondary.gamma_multiply(0.7),
                                                );
                                            }

                                            ui.add_space(5.0);

                                            // Line 3: full-width thin temperature bar.
                                            let (bar_rect, _) = ui.allocate_exact_size(
                                                egui::vec2(card_inner_w, 4.0),
                                                egui::Sense::hover(),
                                            );
                                            ui.painter().rect_filled(
                                                bar_rect,
                                                egui::CornerRadius::same(2),
                                                theme.pill_track(),
                                            );
                                            if pct > 0.0 {
                                                let fill_col = temp_c.map(temp_tint).unwrap_or(accent);
                                                let fill = egui::Rect::from_min_size(
                                                    bar_rect.min,
                                                    egui::vec2(
                                                        bar_rect.width() * pct,
                                                        bar_rect.height(),
                                                    ),
                                                );
                                                ui.painter().rect_filled(
                                                    fill,
                                                    egui::CornerRadius::same(2),
                                                    fill_col,
                                                );
                                            }

                                            ui.add_space(5.0);

                                            // Line 4: Min / Peak left, Threshold right (single-line).
                                            let (foot_rect, _) = ui.allocate_exact_size(
                                                egui::vec2(card_inner_w, 16.0),
                                                egui::Sense::hover(),
                                            );
                                            let fmid = foot_rect.center().y;
                                            let foot_font = egui::FontId::proportional(
                                                crate::theme::type_scale::MICRO,
                                            );
                                            let muted =
                                                theme.palette.text_secondary.gamma_multiply(0.85);
                                            let thr_txt = format!("Thr {thr}°");
                                            let thr_g = ui.painter().layout_no_wrap(
                                                thr_txt,
                                                foot_font.clone(),
                                                muted,
                                            );
                                            let thr_w = thr_g.size().x;
                                            ui.painter().galley(
                                                egui::pos2(
                                                    foot_rect.max.x - thr_w,
                                                    fmid - thr_g.size().y * 0.5,
                                                ),
                                                thr_g,
                                                muted,
                                            );
                                            let stats_txt = match stats {
                                                Some(st) => format!(
                                                    "Min {:.0}° · Peak {:.0}°",
                                                    st.min_c, st.peak_c
                                                ),
                                                None => "Min — · Peak —".to_string(),
                                            };
                                            let stats_col = stats
                                                .filter(|st| st.peak_c >= f32::from(thr))
                                                .map(|_| theme.chart.high_a)
                                                .unwrap_or(muted);
                                            let stats_max_w =
                                                (foot_rect.max.x - thr_w - 6.0 - foot_rect.min.x)
                                                    .max(0.0);
                                            if stats_max_w > 4.0 {
                                                let mut sjob =
                                                    egui::text::LayoutJob::simple_singleline(
                                                        stats_txt,
                                                        foot_font,
                                                        stats_col,
                                                    );
                                                sjob.wrap = egui::text::TextWrapping {
                                                    max_width: stats_max_w,
                                                    max_rows: 1,
                                                    break_anywhere: false,
                                                    overflow_character: Some('…'),
                                                };
                                                let sg = ui.painter().layout_job(sjob);
                                                ui.painter().galley(
                                                    egui::pos2(
                                                        foot_rect.min.x,
                                                        fmid - sg.size().y * 0.5,
                                                    ),
                                                    sg,
                                                    stats_col,
                                                );
                                            }
                                        });
                                },
                            );
                        }
                    });
                    ui.add_space(gap);
                }
            });
        if snap.is_some_and(|s| s.disk.temp_c.is_none()) {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(
                        "Disk temperature reports N/A when the drive/controller does not expose NVMe/SMART temperature to Windows.",
                    )
                    .size(crate::theme::type_scale::MICRO)
                    .color(theme.palette.text_secondary.gamma_multiply(0.85)),
                )
                .wrap(),
            );
        }
    });
    theme.paint_card_highlight(ui.painter(), resp.response.rect);
}
