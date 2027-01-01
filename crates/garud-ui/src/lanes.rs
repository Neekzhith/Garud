//! Hero telemetry chart and 6 linked stacked lanes (`AGENTS.md` Rule Set 2.2).
//!
//! Defaults to a single spacious hero chart for the selected metric tab; the
//! `All` tab expands into all six linked lanes sharing X-axis, crosshair, and
//! click-drag zoom.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use core_ipc::{EventKind, EventPin, HistoryResolution, TelemetryFrame};
use egui_plot::{HoverPosition, Line, MarkerShape, Plot, PlotPoints, Points};

use crate::motion;
use crate::theme::Theme;

/// Filter chips inside the Events tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventFilter {
    All,
    Alerts,
    Apps,
    Spikes,
}

impl EventFilter {
    pub const ITEMS: [(&'static str, EventFilter); 4] = [
        ("All", EventFilter::All),
        ("Alerts", EventFilter::Alerts),
        ("Apps", EventFilter::Apps),
        ("Spikes", EventFilter::Spikes),
    ];

    pub fn matches(self, kind: EventKind) -> bool {
        match self {
            EventFilter::All => true,
            EventFilter::Alerts => matches!(
                kind,
                EventKind::WebcamAccess
                    | EventKind::MicrophoneAccess
                    | EventKind::LocationAccess
                    | EventKind::UnsignedLaunch
                    | EventKind::FirewallBlock
                    | EventKind::HostsFileEdit
                    | EventKind::StartupEntryEdit
                    | EventKind::BrowserExtensionChange
            ),
            EventFilter::Apps => {
                matches!(
                    kind,
                    EventKind::UnsignedLaunch
                        | EventKind::NewAppLaunched
                        | EventKind::AppUpdated
                        | EventKind::AppLaunchSummary
                )
            }
            EventFilter::Spikes => matches!(kind, EventKind::ResourceSpike),
        }
    }
}

/// Top metric/view tabs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricTab {
    All,
    Cpu,
    Memory,
    Gpu,
    GpuAdapter(usize),
    Disk,
    Net,
    Processes,
    Temps,
    Power,
}

impl MetricTab {
    /// Builds dynamic top tabs, expanding `GPU` into `GPU 0`, `GPU 1`, ... when
    /// more than one hardware GPU adapter is reported.
    pub fn items_for_snapshot(
        snapshot: Option<&TelemetryFrame>,
    ) -> Vec<(String, MetricTab, Option<String>)> {
        let mut items = vec![
            ("All".to_string(), MetricTab::All, None),
            ("CPU".to_string(), MetricTab::Cpu, None),
            ("Memory".to_string(), MetricTab::Memory, None),
        ];

        let adapters = snapshot.map(|s| s.gpu.adapters.as_slice()).unwrap_or(&[]);
        if adapters.len() > 1 {
            for (idx, adapter) in adapters.iter().enumerate() {
                let short = short_gpu_label(&adapter.name);
                let kind = if adapter.is_discrete {
                    "Discrete"
                } else {
                    "Integrated"
                };
                let tip = if short.eq_ignore_ascii_case(&adapter.name) {
                    format!("{} · {kind}", adapter.name)
                } else {
                    format!("{short} · {} ({kind})", adapter.name)
                };
                items.push((
                    format!("GPU {}", adapter.index),
                    MetricTab::GpuAdapter(idx),
                    Some(tip),
                ));
            }
        } else {
            let tip = adapters.first().map(|a| {
                let short = short_gpu_label(&a.name);
                format!("{short} · {}", a.name)
            });
            items.push(("GPU".to_string(), MetricTab::Gpu, tip));
        }

        items.push(("Disk".to_string(), MetricTab::Disk, None));
        items.push(("Net".to_string(), MetricTab::Net, None));
        items.push(("Processes".to_string(), MetricTab::Processes, None));
        items.push(("Temps".to_string(), MetricTab::Temps, None));
        items.push(("Power".to_string(), MetricTab::Power, None));
        items
    }
}

/// Condenses long DXGI adapter names (e.g. `NVIDIA GeForce RTX 3050 Laptop GPU` -> `RTX 3050`).
pub fn short_gpu_label(name: &str) -> String {
    let cleaned = name
        .replace("(TM)", "")
        .replace("(R)", "")
        .replace("Laptop GPU", "")
        .replace("Graphics", "");
    let trimmed = cleaned.trim();
    if let Some(pos) = trimmed.find("RTX ") {
        return trimmed[pos..].trim().to_string();
    }
    if let Some(pos) = trimmed.find("GTX ") {
        return trimmed[pos..].trim().to_string();
    }
    if let Some(pos) = trimmed.find("Radeon") {
        let rest = trimmed[pos..].split_whitespace().take(2).collect::<Vec<_>>();
        return rest.join(" ");
    }
    if let Some(pos) = trimmed.find("Arc ") {
        let rest = trimmed[pos..].split_whitespace().take(2).collect::<Vec<_>>();
        return rest.join(" ");
    }
    if trimmed.is_empty() {
        "GPU".to_string()
    } else {
        trimmed.split_whitespace().take(3).collect::<Vec<_>>().join(" ")
    }
}

/// How far back the telemetry lanes reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Live,
    Minutes15,
    Hour,
    Day,
    Week,
    Month,
}

impl Range {
    pub const ALL: [Range; 6] = [
        Range::Live,
        Range::Minutes15,
        Range::Hour,
        Range::Day,
        Range::Week,
        Range::Month,
    ];

    pub const fn seconds(self) -> i64 {
        match self {
            Range::Live => 60,
            Range::Minutes15 => 15 * 60,
            Range::Hour => 3600,
            Range::Day => 86_400,
            Range::Week => 7 * 86_400,
            Range::Month => 30 * 86_400,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Range::Live => "Live (1m)",
            Range::Minutes15 => "15 min",
            Range::Hour => "1 hour",
            Range::Day => "24 hours",
            Range::Week => "7 days",
            Range::Month => "30 days",
        }
    }

    pub const fn history_resolution(self) -> Option<HistoryResolution> {
        match self {
            Range::Live => None,
            Range::Minutes15 | Range::Hour => Some(HistoryResolution::Second),
            Range::Day | Range::Week => Some(HistoryResolution::TenSeconds),
            Range::Month => Some(HistoryResolution::Minute),
        }
    }

    /// Wider context window & fetch resolution for the bottom time mini-map.
    /// Returns `(span_seconds, optional_fetch_resolution)`.
    pub const fn minimap_context(self) -> (i64, Option<HistoryResolution>) {
        match self {
            Range::Live => (15 * 60, Some(HistoryResolution::Second)),
            Range::Minutes15 => (3 * 3600, Some(HistoryResolution::TenSeconds)),
            Range::Hour => (24 * 3600, Some(HistoryResolution::TenSeconds)),
            Range::Day => (7 * 86_400, Some(HistoryResolution::Minute)),
            Range::Week => (30 * 86_400, Some(HistoryResolution::Minute)),
            Range::Month => (30 * 86_400, None),
        }
    }

    pub const fn minimap_span_seconds(self) -> i64 {
        self.minimap_context().0
    }
}

/// Rolling telemetry buffer combining live 1 Hz samples and daemon history.
#[derive(Default)]
pub struct TelemetrySeries {
    live: Vec<TelemetryFrame>,
    history: Vec<TelemetryFrame>,
    history_span_seconds: Option<i64>,
    minimap_history: Vec<TelemetryFrame>,
    minimap_span_seconds: Option<i64>,
}

impl TelemetrySeries {
    pub fn push_live(&mut self, frame: TelemetryFrame) {
        if self
            .live
            .last()
            .is_some_and(|prev| prev.timestamp_ms == frame.timestamp_ms)
        {
            return;
        }
        self.live.push(frame);
        const MAX_LIVE: usize = 4 * 3600;
        if self.live.len() > MAX_LIVE {
            let excess = self.live.len() - MAX_LIVE;
            self.live.drain(..excess);
        }
    }

    pub fn set_history(&mut self, span_seconds: i64, mut frames: Vec<TelemetryFrame>) {
        frames.sort_by_key(|frame| frame.timestamp_ms);
        self.history = frames;
        self.history_span_seconds = Some(span_seconds);
    }

    pub fn set_minimap_history(&mut self, span_seconds: i64, mut frames: Vec<TelemetryFrame>) {
        frames.sort_by_key(|frame| frame.timestamp_ms);
        self.minimap_history = frames;
        self.minimap_span_seconds = Some(span_seconds);
    }

    pub fn has_history_for(&self, range: Range) -> bool {
        range == Range::Live || self.history_span_seconds == Some(range.seconds())
    }

    /// Returns frames for `[cutoff, newest]`, allowing click-to-pause chart viewing
    /// while `push_live` continues buffering daemon samples uninterrupted.
    #[cfg(test)]
    pub fn frames_for_range_until(
        &self,
        range: Range,
        max_ms: Option<i64>,
    ) -> Vec<&TelemetryFrame> {
        self.frames_for_window_until(range, range.seconds(), max_ms)
    }

    /// Returns frames for a custom window span (in seconds) ending at `max_ms`
    /// (or the newest sample when `None`), transparently bridging `minimap_history`,
    /// `history`, and `live` when dragging/resizing the scrubber lens.
    pub fn frames_for_window_until(
        &self,
        range: Range,
        window_seconds: i64,
        max_ms: Option<i64>,
    ) -> Vec<&TelemetryFrame> {
        let span_ms = window_seconds.max(1).saturating_mul(1000);
        let newest_live = self.live.last().map(|f| f.timestamp_ms).unwrap_or(0);
        let newest_hist = self.history.last().map(|f| f.timestamp_ms).unwrap_or(0);
        let newest_mini = self
            .minimap_history
            .last()
            .map(|f| f.timestamp_ms)
            .unwrap_or(0);
        let newest_all = newest_live.max(newest_hist).max(newest_mini);
        if newest_all == 0 {
            return Vec::new();
        }
        let newest = max_ms.map(|m| m.min(newest_all)).unwrap_or(newest_all);
        let cutoff = newest.saturating_sub(span_ms);

        let use_history = range != Range::Live && self.history_span_seconds == Some(range.seconds());
        if !use_history {
            let live_covers_cutoff = self
                .live
                .first()
                .is_some_and(|f| f.timestamp_ms <= cutoff);
            if live_covers_cutoff || (self.minimap_history.is_empty() && self.history.is_empty()) {
                return self
                    .live
                    .iter()
                    .filter(|frame| frame.timestamp_ms >= cutoff && frame.timestamp_ms <= newest)
                    .collect();
            }
            let mut by_ts: BTreeMap<i64, &TelemetryFrame> = BTreeMap::new();
            for frame in &self.minimap_history {
                if frame.timestamp_ms >= cutoff && frame.timestamp_ms <= newest {
                    by_ts.insert(frame.timestamp_ms, frame);
                }
            }
            for frame in &self.history {
                if frame.timestamp_ms >= cutoff && frame.timestamp_ms <= newest {
                    by_ts.insert(frame.timestamp_ms, frame);
                }
            }
            for frame in &self.live {
                if frame.timestamp_ms >= cutoff && frame.timestamp_ms <= newest {
                    by_ts.insert(frame.timestamp_ms, frame);
                }
            }
            return by_ts.into_values().collect();
        }

        let mut by_ts: BTreeMap<i64, &TelemetryFrame> = BTreeMap::new();
        if self.history.first().is_none_or(|f| cutoff < f.timestamp_ms) {
            for frame in &self.minimap_history {
                if frame.timestamp_ms >= cutoff && frame.timestamp_ms <= newest {
                    by_ts.insert(frame.timestamp_ms, frame);
                }
            }
        }
        for frame in &self.history {
            if frame.timestamp_ms >= cutoff && frame.timestamp_ms <= newest {
                by_ts.insert(frame.timestamp_ms, frame);
            }
        }
        for frame in &self.live {
            if frame.timestamp_ms >= cutoff && frame.timestamp_ms <= newest {
                by_ts.insert(frame.timestamp_ms, frame);
            }
        }
        by_ts.into_values().collect()
    }

    /// Returns frames spanning the wider mini-map context window (e.g. 15m for Live,
    /// 3h for 15m, 24h for 1h), falling back cleanly to whatever buffered history exists.
    pub fn minimap_frames(&self, range: Range) -> Vec<&TelemetryFrame> {
        let mini_span_ms = range.minimap_span_seconds().saturating_mul(1000);
        let newest_live = self.live.last().map(|f| f.timestamp_ms).unwrap_or(0);
        let newest_hist = self.history.last().map(|f| f.timestamp_ms).unwrap_or(0);
        let newest_mini = self
            .minimap_history
            .last()
            .map(|f| f.timestamp_ms)
            .unwrap_or(0);
        let newest_all = newest_live.max(newest_hist).max(newest_mini);
        if newest_all == 0 {
            return Vec::new();
        }
        let cutoff = newest_all.saturating_sub(mini_span_ms);

        let mut by_ts: BTreeMap<i64, &TelemetryFrame> = BTreeMap::new();
        for frame in &self.minimap_history {
            if frame.timestamp_ms >= cutoff && frame.timestamp_ms <= newest_all {
                by_ts.insert(frame.timestamp_ms, frame);
            }
        }
        for frame in &self.history {
            if frame.timestamp_ms >= cutoff && frame.timestamp_ms <= newest_all {
                by_ts.insert(frame.timestamp_ms, frame);
            }
        }
        for frame in &self.live {
            if frame.timestamp_ms >= cutoff && frame.timestamp_ms <= newest_all {
                by_ts.insert(frame.timestamp_ms, frame);
            }
        }
        by_ts.into_values().collect()
    }
}

/// Renders either the single spacious hero chart or the 6 linked stacked lanes,
/// plus the compact range dropdown and slim time mini-map underneath.
#[allow(clippy::too_many_arguments)]
pub fn render_telemetry_area(
    ui: &mut egui::Ui,
    theme: &Theme,
    tab: MetricTab,
    series: &TelemetrySeries,
    events: &[EventPin],
    latest_snapshot: Option<&TelemetryFrame>,
    range: &mut Range,
    compact: bool,
    zoomed: &mut bool,
    reset_zoom: &mut bool,
    loading_history: bool,
    show_cpu_card: bool,
    custom_window_sec: &mut Option<f64>,
    chart_frozen_ms: &mut Option<i64>,
    pinned_hover: &mut Option<crate::charts::PinnedChartHover>,
) -> bool {
    let mut range_changed = false;
    let active_window_sec = custom_window_sec
        .map(|s| s.round() as i64)
        .unwrap_or_else(|| range.seconds())
        .max(5);
    let frames = series.frames_for_window_until(*range, active_window_sec, *chart_frozen_ms);

    if loading_history && !series.has_history_for(*range) {
        egui::Frame::NONE
            .fill(theme.palette.tokens.elevated)
            .corner_radius(theme.palette.tokens.radius)
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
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
        egui::Frame::NONE
            .fill(theme.palette.tokens.elevated)
            .corner_radius(theme.palette.tokens.radius)
            .inner_margin(egui::Margin::same(14))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("Waiting for the first sample…")
                        .size(13.0)
                        .color(theme.palette.text_secondary),
                );
            });
        return false;
    }

    let first_sec = frames.first().map(|f| f.timestamp_ms as f64 / 1000.0).unwrap_or(0.0);
    let last_sec = frames.last().map(|f| f.timestamp_ms as f64 / 1000.0).unwrap_or(0.0);
    let visible_pins = collect_visible_pins(&frames, events, first_sec, last_sec);

    let axis_group = ui.scope_id().with("garud_lanes_axis");
    let cursor_group = ui.scope_id().with("garud_lanes_cursor");
    let show_seconds = *range == Range::Live;
    let reset = *reset_zoom;
    *reset_zoom = false;

    let zoom_bounds = match tab {
        MetricTab::All => {
            let lane_h = if compact { 58.0 } else { 82.0 };
            let pin_h = if compact { 44.0 } else { 52.0 };
            render_cpu_lane(ui, theme, &frames, &visible_pins, lane_h, axis_group, cursor_group, false, show_seconds, reset, zoomed);
            render_memory_lane(ui, theme, &frames, lane_h, axis_group, cursor_group, false, show_seconds, reset, zoomed);
            render_gpu_lane(ui, theme, &frames, None, lane_h, axis_group, cursor_group, false, show_seconds, reset, zoomed);
            render_disk_lane(ui, theme, &frames, lane_h, axis_group, cursor_group, false, show_seconds, reset, zoomed);
            render_net_lane(ui, theme, &frames, lane_h, axis_group, cursor_group, false, show_seconds, reset, zoomed);
            render_events_lane(ui, theme, &visible_pins, pin_h, axis_group, cursor_group, show_seconds, reset, zoomed)
        }
        MetricTab::Cpu => {
            let hero_h = if compact { 150.0 } else { 215.0 };
            render_cpu_lane(ui, theme, &frames, &visible_pins, hero_h, axis_group, cursor_group, true, show_seconds, reset, zoomed)
        }
        MetricTab::Memory => {
            let hero_h = if compact { 150.0 } else { 215.0 };
            render_memory_lane(ui, theme, &frames, hero_h, axis_group, cursor_group, true, show_seconds, reset, zoomed)
        }
        MetricTab::Gpu => {
            let hero_h = if compact { 150.0 } else { 215.0 };
            render_gpu_lane(ui, theme, &frames, None, hero_h, axis_group, cursor_group, true, show_seconds, reset, zoomed)
        }
        MetricTab::GpuAdapter(idx) => {
            let hero_h = if compact { 150.0 } else { 215.0 };
            render_gpu_lane(ui, theme, &frames, Some(idx), hero_h, axis_group, cursor_group, true, show_seconds, reset, zoomed)
        }
        MetricTab::Disk => {
            let hero_h = if compact { 150.0 } else { 215.0 };
            render_disk_lane(ui, theme, &frames, hero_h, axis_group, cursor_group, true, show_seconds, reset, zoomed)
        }
        MetricTab::Net => {
            let hero_h = if compact { 150.0 } else { 215.0 };
            render_net_lane(ui, theme, &frames, hero_h, axis_group, cursor_group, true, show_seconds, reset, zoomed)
        }
        MetricTab::Processes => {
            let hero_h = if compact { 140.0 } else { 190.0 };
            render_events_lane(ui, theme, &visible_pins, hero_h, axis_group, cursor_group, show_seconds, reset, zoomed)
        }
        MetricTab::Temps => {
            ui.label(
                egui::RichText::new("Temperature view does not use deep zoom.")
                    .size(12.0)
                    .color(theme.palette.text_secondary),
            );
            None
        }
        MetricTab::Power => {
            ui.label(
                egui::RichText::new("Battery & Power view does not use deep zoom.")
                    .size(12.0)
                    .color(theme.palette.text_secondary),
            );
            None
        }
    };

    // Compact time-range dropdown + slim overview strip right below the chart.
    ui.add_space(6.0);
    let mini_frames = series.minimap_frames(*range);
    let view_bounds = zoom_bounds
        .filter(|(a, b)| *zoomed && b > a)
        .unwrap_or((first_sec, last_sec));
    let is_live_edge = !*zoomed && chart_frozen_ms.is_none();
    let narrow_bar = ui.available_width() < 560.0 || (*zoomed && ui.available_width() < 640.0);
    #[allow(clippy::too_many_arguments)]
    fn draw_controls(
        ui: &mut egui::Ui,
        theme: &Theme,
        range: &mut Range,
        custom_window_sec: &mut Option<f64>,
        zoomed: &mut bool,
        reset_zoom: &mut bool,
        range_changed: &mut bool,
    ) {
        ui.spacing_mut().item_spacing.x = 6.0;
        let range_label = match *custom_window_sec {
            Some(secs) => crate::charts::format_duration_compact(secs),
            None => range.label().to_string(),
        };
        if let Some(chosen) = motion::origin_menu(ui, theme, "range_menu", &range_label, |ui| {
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

        if *zoomed
            && ui
                .add(
                    egui::Button::new(
                        egui::RichText::new("Reset Zoom")
                            .size(12.5)
                            .color(theme.palette.text),
                    )
                    .fill(theme.pill_track())
                    .stroke(egui::Stroke::NONE)
                    .corner_radius(egui::CornerRadius::same(12))
                    .min_size(egui::vec2(0.0, crate::charts::TIMELINE_BAR_HEIGHT)),
                )
                .clicked()
        {
            *reset_zoom = true;
            *zoomed = false;
            *custom_window_sec = None;
        }
    }
    if narrow_bar {
        ui.horizontal_wrapped(|ui| {
            draw_controls(
                ui,
                theme,
                range,
                custom_window_sec,
                zoomed,
                reset_zoom,
                &mut range_changed,
            );
        });
        ui.add_space(4.0);
        if crate::charts::render_slim_overview(
            ui,
            theme,
            tab,
            show_cpu_card,
            &mini_frames,
            latest_snapshot,
            view_bounds,
            is_live_edge,
            custom_window_sec,
            chart_frozen_ms,
            pinned_hover,
        ) {
            *reset_zoom = true;
            *zoomed = false;
        }
    } else {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    draw_controls(
                        ui,
                        theme,
                        range,
                        custom_window_sec,
                        zoomed,
                        reset_zoom,
                        &mut range_changed,
                    );
                });
            });
            if crate::charts::render_slim_overview(
                ui,
                theme,
                tab,
                show_cpu_card,
                &mini_frames,
                latest_snapshot,
                view_bounds,
                is_live_edge,
                custom_window_sec,
                chart_frozen_ms,
                pinned_hover,
            ) {
                *reset_zoom = true;
                *zoomed = false;
            }
        });
    }

    range_changed
}

#[allow(clippy::too_many_arguments)]
fn render_cpu_lane(
    ui: &mut egui::Ui,
    theme: &Theme,
    frames: &[&TelemetryFrame],
    pins: &[&EventPin],
    height: f32,
    axis_group: egui::Id,
    cursor_group: egui::Id,
    show_x_axis: bool,
    show_seconds: bool,
    reset: bool,
    zoomed: &mut bool,
) -> Option<(f64, f64)> {
    let latest = frames.last().copied();
    let any_temp = frames.iter().any(|f| f.cpu.package_temp_c.is_some());
    let summary = latest
        .map(|f| match f.cpu.package_temp_c {
            Some(t) => format!("{:.1}% · {:.0}°C", f.cpu.usage_percent, t),
            None => format!("{:.1}%", f.cpu.usage_percent),
        })
        .unwrap_or_default();

    let mut legend: Vec<(egui::Color32, &str)> = vec![(theme.subsystem.cpu, "CPU %")];
    if any_temp {
        legend.push((theme.subsystem.temp, "Temp °C"));
    }

    let cpu_pts: Vec<[f64; 2]> = frames
        .iter()
        .map(|f| [f.timestamp_ms as f64 / 1000.0, f.cpu.usage_percent as f64])
        .collect();
    let temp_pts: Vec<[f64; 2]> = frames
        .iter()
        .filter_map(|f| {
            f.cpu
                .package_temp_c
                .map(|t| [f.timestamp_ms as f64 / 1000.0, t as f64])
        })
        .collect();
    let pin_coords: Vec<[f64; 2]> = if show_x_axis {
        pins.iter()
            .map(|pin| {
                let x = pin.timestamp_ms as f64 / 1000.0;
                let y = spike_pin_y(frames, pin.timestamp_ms);
                [x, y]
            })
            .collect()
    } else {
        Vec::new()
    };

    lane_card(ui, theme, "CPU", &summary, &legend, |ui| {
        let mut plot = clean_plot(
            "lane_cpu",
            theme,
            height,
            axis_group,
            cursor_group,
            show_x_axis,
            show_seconds,
            reset,
        )
        .default_y_bounds(0.0, 100.0)
        .include_y(0.0)
        .include_y(100.0);

        if show_x_axis && !pins.is_empty() {
            let pins_owned: Vec<EventPin> = pins.iter().map(|p| (*p).clone()).collect();
            plot = plot.label_formatter(move |pos| match pos {
                HoverPosition::NearDataPoint {
                    plot_name, index, ..
                } if *plot_name == "Events" => pins_owned
                    .get(*index)
                    .map(|p| plain_event_tooltip(p, true)),
                _ => None,
            });
        }

        let resp = plot.show(ui, |plot_ui| {
            plot_ui.line(
                Line::new("CPU %", PlotPoints::from(cpu_pts))
                    .color(theme.subsystem.cpu)
                    .fill(0.0)
                    .fill_alpha(0.18),
            );
            if any_temp {
                plot_ui.line(
                    Line::new("Temp °C", PlotPoints::from(temp_pts)).color(theme.subsystem.temp),
                );
            }
            if !pin_coords.is_empty() {
                plot_ui.points(
                    Points::new("Events", PlotPoints::from(pin_coords))
                        .color(theme.subsystem.alert)
                        .radius(4.0)
                        .filled(true)
                        .shape(MarkerShape::Circle),
                );
            }
        });
        if resp.response.dragged() {
            *zoomed = true;
        }
        let b = resp.transform.bounds();
        (b.max()[0] > b.min()[0]).then(|| (b.min()[0], b.max()[0]))
    })
}

#[allow(clippy::too_many_arguments)]
fn render_memory_lane(
    ui: &mut egui::Ui,
    theme: &Theme,
    frames: &[&TelemetryFrame],
    height: f32,
    axis_group: egui::Id,
    cursor_group: egui::Id,
    show_x_axis: bool,
    show_seconds: bool,
    reset: bool,
    zoomed: &mut bool,
) -> Option<(f64, f64)> {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let total_gb = frames
        .iter()
        .map(|f| f.memory.ram_total_bytes as f64 / GIB)
        .fold(0.0_f64, f64::max)
        .max(1.0);

    let latest = frames.last().copied();
    let summary = latest
        .map(|f| {
            format!(
                "{:.1} of {:.1} GB used · Pagefile {:.1} GB",
                f.memory.ram_used_bytes as f64 / GIB,
                f.memory.ram_total_bytes as f64 / GIB,
                f.memory.pagefile_used_bytes as f64 / GIB,
            )
        })
        .unwrap_or_default();

    let legend = [
        (theme.subsystem.ram, "Memory used"),
        (theme.palette.accent, "Standby / Compressed"),
        (theme.subsystem.temp, "Pagefile"),
    ];

    let ram_pts: Vec<[f64; 2]> = frames
        .iter()
        .map(|f| [f.timestamp_ms as f64 / 1000.0, f.memory.ram_used_bytes as f64 / GIB])
        .collect();
    let cached_pts: Vec<[f64; 2]> = frames
        .iter()
        .map(|f| {
            [
                f.timestamp_ms as f64 / 1000.0,
                f.memory.compressed_cached_bytes as f64 / GIB,
            ]
        })
        .collect();
    let swap_pts: Vec<[f64; 2]> = frames
        .iter()
        .map(|f| {
            [
                f.timestamp_ms as f64 / 1000.0,
                f.memory.pagefile_used_bytes as f64 / GIB,
            ]
        })
        .collect();

    lane_card(ui, theme, "Memory", &summary, &legend, |ui| {
        let plot = clean_plot(
            "lane_mem",
            theme,
            height,
            axis_group,
            cursor_group,
            show_x_axis,
            show_seconds,
            reset,
        )
        .default_y_bounds(0.0, total_gb)
        .include_y(0.0)
        .include_y(total_gb);

        let resp = plot.show(ui, |plot_ui| {
            plot_ui.line(
                Line::new("Memory used", PlotPoints::from(ram_pts))
                    .color(theme.subsystem.ram)
                    .fill(0.0)
                    .fill_alpha(0.18),
            );
            plot_ui.line(
                Line::new("Standby / Compressed", PlotPoints::from(cached_pts))
                    .color(theme.palette.accent),
            );
            plot_ui.line(
                Line::new("Swap", PlotPoints::from(swap_pts)).color(theme.subsystem.temp),
            );
        });
        if resp.response.dragged() {
            *zoomed = true;
        }
        let b = resp.transform.bounds();
        (b.max()[0] > b.min()[0]).then(|| (b.min()[0], b.max()[0]))
    })
}

#[allow(clippy::too_many_arguments)]
fn render_gpu_lane(
    ui: &mut egui::Ui,
    theme: &Theme,
    frames: &[&TelemetryFrame],
    adapter_index: Option<usize>,
    height: f32,
    axis_group: egui::Id,
    cursor_group: egui::Id,
    show_x_axis: bool,
    show_seconds: bool,
    reset: bool,
    zoomed: &mut bool,
) -> Option<(f64, f64)> {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let latest = frames.last().copied();
    let adapter_sample = |f: &TelemetryFrame| -> (f32, f64, f64, Option<f32>) {
        if let Some(a) = adapter_index.and_then(|i| f.gpu.adapters.get(i)) {
            (
                a.util_pct,
                a.vram_used_mb as f64 / 1024.0,
                a.vram_total_mb as f64 / 1024.0,
                a.temp_c,
            )
        } else {
            (
                f.gpu.usage_percent,
                f.gpu.vram_used_bytes as f64 / GIB,
                f.gpu.vram_total_bytes as f64 / GIB,
                f.gpu.temp_c,
            )
        }
    };
    let has_vram = frames.iter().any(|f| adapter_sample(f).2 > 0.0);
    let has_temp = frames.iter().any(|f| adapter_sample(f).3.is_some());

    let title = adapter_index
        .and_then(|idx| latest.and_then(|f| f.gpu.adapters.get(idx)))
        .map(|a| format!("GPU {} — {}", a.index, short_gpu_label(&a.name)))
        .unwrap_or_else(|| "GPU".to_string());

    let summary = latest
        .map(|f| {
            let (util, vused, vtot, temp) = adapter_sample(f);
            let mut parts = vec![format!("{util:.1}%")];
            if vtot > 0.0 {
                parts.push(format!("{vused:.1} of {vtot:.1} GB video memory"));
            }
            if let Some(t) = temp {
                parts.push(format!("{t:.0}°C"));
            }
            parts.join(" · ")
        })
        .unwrap_or_default();

    let mut legend = vec![(theme.subsystem.gpu, "GPU %")];
    if has_vram {
        legend.push((theme.palette.accent, "Video memory %"));
    }
    if has_temp {
        legend.push((theme.subsystem.temp, "Temp °C"));
    }

    let gpu_pts: Vec<[f64; 2]> = frames
        .iter()
        .map(|f| [f.timestamp_ms as f64 / 1000.0, adapter_sample(f).0 as f64])
        .collect();
    let vram_pts: Vec<[f64; 2]> = frames
        .iter()
        .filter_map(|f| {
            let (_, vused, vtot, _) = adapter_sample(f);
            (vtot > 0.0).then(|| [f.timestamp_ms as f64 / 1000.0, vused / vtot * 100.0])
        })
        .collect();
    let temp_pts: Vec<[f64; 2]> = frames
        .iter()
        .filter_map(|f| {
            adapter_sample(f)
                .3
                .map(|t| [f.timestamp_ms as f64 / 1000.0, t as f64])
        })
        .collect();

    lane_card(ui, theme, &title, &summary, &legend, |ui| {
        let plot = clean_plot(
            "lane_gpu",
            theme,
            height,
            axis_group,
            cursor_group,
            show_x_axis,
            show_seconds,
            reset,
        )
        .default_y_bounds(0.0, 100.0)
        .include_y(0.0)
        .include_y(100.0);

        let resp = plot.show(ui, |plot_ui| {
            plot_ui.line(
                Line::new("GPU %", PlotPoints::from(gpu_pts))
                    .color(theme.subsystem.gpu)
                    .fill(0.0)
                    .fill_alpha(0.18),
            );
            if has_vram {
                plot_ui.line(
                    Line::new("Video memory %", PlotPoints::from(vram_pts))
                        .color(theme.palette.accent),
                );
            }
            if has_temp {
                plot_ui.line(
                    Line::new("Temp °C", PlotPoints::from(temp_pts)).color(theme.subsystem.temp),
                );
            }
        });
        if resp.response.dragged() {
            *zoomed = true;
        }
        let b = resp.transform.bounds();
        (b.max()[0] > b.min()[0]).then(|| (b.min()[0], b.max()[0]))
    })
}

#[allow(clippy::too_many_arguments)]
fn render_disk_lane(
    ui: &mut egui::Ui,
    theme: &Theme,
    frames: &[&TelemetryFrame],
    height: f32,
    axis_group: egui::Id,
    cursor_group: egui::Id,
    show_x_axis: bool,
    show_seconds: bool,
    reset: bool,
    zoomed: &mut bool,
) -> Option<(f64, f64)> {
    const MB: f64 = 1_000_000.0;
    let latest = frames.last().copied();
    let summary = latest
        .map(|f| {
            format!(
                "Read {:.1} MB/s · Write {:.1} MB/s",
                f.disk.read_bytes_per_sec as f64 / MB,
                f.disk.write_bytes_per_sec as f64 / MB,
            )
        })
        .unwrap_or_default();

    let legend = [
        (theme.subsystem.disk_read, "Read MB/s"),
        (theme.subsystem.disk_write, "Write MB/s"),
    ];
    let read_pts: Vec<[f64; 2]> = frames
        .iter()
        .map(|f| [f.timestamp_ms as f64 / 1000.0, f.disk.read_bytes_per_sec as f64 / MB])
        .collect();
    let write_pts: Vec<[f64; 2]> = frames
        .iter()
        .map(|f| [f.timestamp_ms as f64 / 1000.0, f.disk.write_bytes_per_sec as f64 / MB])
        .collect();

    lane_card(ui, theme, "Disk", &summary, &legend, |ui| {
        let plot = clean_plot(
            "lane_disk",
            theme,
            height,
            axis_group,
            cursor_group,
            show_x_axis,
            show_seconds,
            reset,
        )
        .include_y(0.0);

        let resp = plot.show(ui, |plot_ui| {
            plot_ui.line(
                Line::new("Read MB/s", PlotPoints::from(read_pts))
                    .color(theme.subsystem.disk_read)
                    .fill(0.0)
                    .fill_alpha(0.18),
            );
            plot_ui.line(
                Line::new("Write MB/s", PlotPoints::from(write_pts))
                    .color(theme.subsystem.disk_write)
                    .fill(0.0)
                    .fill_alpha(0.12),
            );
        });
        if resp.response.dragged() {
            *zoomed = true;
        }
        let b = resp.transform.bounds();
        (b.max()[0] > b.min()[0]).then(|| (b.min()[0], b.max()[0]))
    })
}

#[allow(clippy::too_many_arguments)]
fn render_net_lane(
    ui: &mut egui::Ui,
    theme: &Theme,
    frames: &[&TelemetryFrame],
    height: f32,
    axis_group: egui::Id,
    cursor_group: egui::Id,
    show_x_axis: bool,
    show_seconds: bool,
    reset: bool,
    zoomed: &mut bool,
) -> Option<(f64, f64)> {
    const MBPS: f64 = 1_000_000.0;
    let latest = frames.last().copied();
    let summary = latest
        .map(|f| {
            format!(
                "Down {:.1} Mbps · Up {:.1} Mbps",
                f.network.down_bytes_per_sec as f64 * 8.0 / MBPS,
                f.network.up_bytes_per_sec as f64 * 8.0 / MBPS,
            )
        })
        .unwrap_or_default();

    let legend = [
        (theme.subsystem.network_down, "Download Mbps"),
        (theme.subsystem.network_up, "Upload Mbps"),
    ];
    let down_pts: Vec<[f64; 2]> = frames
        .iter()
        .map(|f| {
            [
                f.timestamp_ms as f64 / 1000.0,
                f.network.down_bytes_per_sec as f64 * 8.0 / MBPS,
            ]
        })
        .collect();
    let up_pts: Vec<[f64; 2]> = frames
        .iter()
        .map(|f| {
            [
                f.timestamp_ms as f64 / 1000.0,
                f.network.up_bytes_per_sec as f64 * 8.0 / MBPS,
            ]
        })
        .collect();

    lane_card(ui, theme, "Network", &summary, &legend, |ui| {
        let plot = clean_plot(
            "lane_net",
            theme,
            height,
            axis_group,
            cursor_group,
            show_x_axis,
            show_seconds,
            reset,
        )
        .include_y(0.0);

        let resp = plot.show(ui, |plot_ui| {
            plot_ui.line(
                Line::new("Download Mbps", PlotPoints::from(down_pts))
                    .color(theme.subsystem.network_down)
                    .fill(0.0)
                    .fill_alpha(0.18),
            );
            plot_ui.line(
                Line::new("Upload Mbps", PlotPoints::from(up_pts))
                    .color(theme.subsystem.network_up)
                    .fill(0.0)
                    .fill_alpha(0.12),
            );
        });
        if resp.response.dragged() {
            *zoomed = true;
        }
        let b = resp.transform.bounds();
        (b.max()[0] > b.min()[0]).then(|| (b.min()[0], b.max()[0]))
    })
}

#[allow(clippy::too_many_arguments)]
fn render_events_lane(
    ui: &mut egui::Ui,
    theme: &Theme,
    pins: &[&EventPin],
    height: f32,
    axis_group: egui::Id,
    cursor_group: egui::Id,
    show_seconds: bool,
    reset: bool,
    zoomed: &mut bool,
) -> Option<(f64, f64)> {
    let summary = match pins.len() {
        0 => "Quiet — no alerts in this window".to_string(),
        1 => "1 event".to_string(),
        n => format!("{n} events"),
    };
    let legend = [(theme.subsystem.alert, "Alerts & privacy")];
    let pin_coords: Vec<[f64; 2]> = pins
        .iter()
        .map(|pin| [pin.timestamp_ms as f64 / 1000.0, 0.55])
        .collect();
    let pins_owned: Vec<EventPin> = pins.iter().map(|p| (*p).clone()).collect();

    lane_card(ui, theme, "Events", &summary, &legend, |ui| {
        let plot = clean_plot(
            "lane_events",
            theme,
            height,
            axis_group,
            cursor_group,
            true,
            show_seconds,
            reset,
        )
        .show_axes([true, false])
        .show_grid([false, false])
        .default_y_bounds(0.0, 1.0)
        .include_y(0.0)
        .include_y(1.0)
        .label_formatter(move |pos| match pos {
            HoverPosition::NearDataPoint { index, .. } => pins_owned
                .get(*index)
                .map(|p| plain_event_tooltip(p, show_seconds)),
            HoverPosition::Elsewhere { position } => {
                Some(format_local_clock(position.x, show_seconds))
            }
        });

        let resp = plot.show(ui, |plot_ui| {
            if !pin_coords.is_empty() {
                plot_ui.points(
                    Points::new("Events", PlotPoints::from(pin_coords))
                        .color(theme.subsystem.alert)
                        .radius(4.5)
                        .filled(true)
                        .shape(MarkerShape::Circle),
                );
            }
        });
        if resp.response.dragged() {
            *zoomed = true;
        }
        let b = resp.transform.bounds();
        (b.max()[0] > b.min()[0]).then(|| (b.min()[0], b.max()[0]))
    })
}

#[allow(clippy::too_many_arguments)]
fn clean_plot<'a>(
    id: &'a str,
    theme: &Theme,
    height: f32,
    axis_group: egui::Id,
    cursor_group: egui::Id,
    show_x_axis: bool,
    show_seconds: bool,
    reset: bool,
) -> Plot<'a> {
    let mut plot = Plot::new(id)
        .height(height)
        .show_background(false)
        .show_grid([false, true])
        .grid_color(theme.grid_line())
        .show_axes([show_x_axis, true])
        .link_axis(axis_group, [true, false])
        .link_cursor(cursor_group, [true, false])
        .allow_zoom([true, false])
        .allow_drag([true, false])
        .allow_boxed_zoom(true)
        .x_axis_formatter(move |mark, _range| format_local_clock(mark.value, show_seconds));
    if reset {
        plot = plot.reset();
    }
    plot
}

fn lane_card<R>(
    ui: &mut egui::Ui,
    theme: &Theme,
    title: &str,
    summary: &str,
    legend_dots: &[(egui::Color32, &str)],
    add_plot: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let out = egui::Frame::NONE
        .fill(theme.palette.tokens.elevated)
        .corner_radius(theme.palette.tokens.radius)
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(title)
                        .size(13.0)
                        .color(theme.palette.text)
                        .strong(),
                );
                ui.add_space(6.0);
                for &(dot_color, dot_label) in legend_dots {
                    let (r, _) =
                        ui.allocate_exact_size(egui::vec2(8.0, 12.0), egui::Sense::hover());
                    ui.painter().circle_filled(r.center(), 3.2, dot_color);
                    ui.label(
                        egui::RichText::new(dot_label)
                            .size(11.5)
                            .color(theme.palette.text_secondary),
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new(summary)
                            .monospace()
                            .size(12.0)
                            .color(theme.palette.text),
                    );
                });
            });
            ui.add_space(2.0);
            add_plot(ui)
        })
        .inner;
    ui.add_space(4.0);
    out
}

pub fn collect_visible_pins<'a>(
    frames: &[&'a TelemetryFrame],
    events: &'a [EventPin],
    first_sec: f64,
    last_sec: f64,
) -> Vec<&'a EventPin> {
    let mut visible: Vec<&'a EventPin> = Vec::new();
    for event in events {
        let ts = event.timestamp_ms as f64 / 1000.0;
        if ts >= first_sec && ts <= last_sec {
            visible.push(event);
        }
    }
    for frame in frames {
        for event in &frame.events {
            let already = visible.iter().any(|existing| {
                existing.timestamp_ms == event.timestamp_ms
                    && existing.kind == event.kind
                    && existing.subject == event.subject
            });
            if !already {
                visible.push(event);
            }
        }
    }
    visible.sort_by_key(|pin| pin.timestamp_ms);
    visible
}

fn spike_pin_y(frames: &[&TelemetryFrame], ts_ms: i64) -> f64 {
    let nearest = frames
        .iter()
        .min_by_key(|f| (f.timestamp_ms - ts_ms).abs())
        .map(|f| f.cpu.usage_percent as f64)
        .unwrap_or(10.0);
    (nearest + 8.0).clamp(12.0, 96.0)
}

pub fn plain_event_tooltip(pin: &EventPin, show_seconds: bool) -> String {
    let what = match pin.kind {
        EventKind::WebcamAccess => "Camera used",
        EventKind::MicrophoneAccess => "Microphone used",
        EventKind::LocationAccess => "Location checked",
        EventKind::UnsignedLaunch => "Unknown app started",
        EventKind::FirewallBlock => "Connection blocked",
        EventKind::HostsFileEdit => "Network hosts edited",
        EventKind::StartupEntryEdit => "Startup apps changed",
        EventKind::BrowserExtensionChange => "Browser extension changed",
        EventKind::ResourceSpike => "Resource peak",
        EventKind::AppLaunchSummary => "App launches",
        EventKind::ManualPin => "Pinned note",
        EventKind::NewConnection => "New connection",
        EventKind::CriticalTemp => "Critical temperature",
        EventKind::AppUpdated => "App updated",
        EventKind::NewAppLaunched => "New app launched",
        EventKind::DriverServiceChange => "Driver or service changed",
    };
    let time = format_local_clock(pin.timestamp_ms as f64 / 1000.0, show_seconds);
    let subj = pin.subject.trim();
    let det = pin.detail.trim();
    if det.is_empty() {
        format!("{what} at {time}\n{subj}")
    } else if subj.is_empty() || det.to_ascii_lowercase().contains(&subj.to_ascii_lowercase()) {
        format!("{what} at {time}\n{det}")
    } else {
        format!("{what} at {time}\n{subj} — {det}")
    }
}

/// Concise single-line event label for hover tooltips (avoids repeating the header clock/subject).
pub fn compact_event_line(pin: &EventPin) -> String {
    let what = match pin.kind {
        EventKind::WebcamAccess => "Camera used",
        EventKind::MicrophoneAccess => "Microphone used",
        EventKind::LocationAccess => "Location checked",
        EventKind::UnsignedLaunch => "Unknown app",
        EventKind::FirewallBlock => "Blocked",
        EventKind::HostsFileEdit => "Hosts edited",
        EventKind::StartupEntryEdit => "Startup changed",
        EventKind::BrowserExtensionChange => "Extension changed",
        EventKind::ResourceSpike => "Peak",
        EventKind::AppLaunchSummary => "Launches",
        EventKind::ManualPin => "Pin",
        EventKind::NewConnection => "Connection",
        EventKind::CriticalTemp => "High temp",
        EventKind::AppUpdated => "Updated",
        EventKind::NewAppLaunched => "New app",
        EventKind::DriverServiceChange => "Driver/Service",
    };
    let subj = pin.subject.trim();
    let det = pin.detail.trim();
    if det.is_empty() {
        if subj.is_empty() {
            what.to_string()
        } else {
            format!("{what}: {subj}")
        }
    } else if subj.is_empty() || det.to_ascii_lowercase().contains(&subj.to_ascii_lowercase()) {
        format!("{what}: {det}")
    } else {
        format!("{what}: {subj} — {det}")
    }
}

/// Returns local UTC offset in seconds (from Windows `ActiveTimeBias`), cached once.
pub fn local_offset_seconds() -> i64 {
    static OFFSET: OnceLock<i64> = OnceLock::new();
    *OFFSET.get_or_init(|| {
        let mut cmd = std::process::Command::new("reg");
        cmd.args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
            "/v",
            "ActiveTimeBias",
        ]);
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW prevents flashing a console window from the GUI app.
            cmd.creation_flags(0x0800_0000);
        }
        let Ok(out) = cmd.output() else {
            return 0;
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        for token in stdout.split_whitespace() {
            if let Some(hex) = token.strip_prefix("0x") {
                if let Ok(raw) = u32::from_str_radix(hex, 16) {
                    let bias_minutes = raw as i32 as i64;
                    return -bias_minutes * 60;
                }
            }
        }
        0
    })
}

pub fn format_local_clock(unix_sec: f64, with_seconds: bool) -> String {
    let local_sec = (unix_sec.round() as i64).saturating_add(local_offset_seconds());
    let secs_of_day = local_sec.rem_euclid(86_400);
    let hours = secs_of_day / 3600;
    let mins = (secs_of_day % 3600) / 60;
    let secs = secs_of_day % 60;
    if with_seconds {
        format!("{hours:02}:{mins:02}:{secs:02}")
    } else {
        format!("{hours:02}:{mins:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(ts: i64, cpu: f32) -> TelemetryFrame {
        let mut f = TelemetryFrame::default();
        f.timestamp_ms = ts;
        f.cpu.usage_percent = cpu;
        f
    }

    #[test]
    fn series_merges_history_and_live_without_duplicates() {
        let mut series = TelemetrySeries::default();
        series.set_history(900, vec![frame(1_000_000, 10.0), frame(1_010_000, 20.0)]);
        series.push_live(frame(1_010_000, 22.0));
        series.push_live(frame(1_020_000, 30.0));

        let merged = series.frames_for_range_until(Range::Minutes15, None);
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].timestamp_ms, 1_000_000);
        assert_eq!(merged[1].cpu.usage_percent, 22.0);
        assert_eq!(merged[2].timestamp_ms, 1_020_000);
    }

    #[test]
    fn range_picks_expected_history_resolution() {
        assert_eq!(Range::Live.history_resolution(), None);
        assert_eq!(
            Range::Minutes15.history_resolution(),
            Some(HistoryResolution::Second)
        );
        assert_eq!(
            Range::Day.history_resolution(),
            Some(HistoryResolution::TenSeconds)
        );
        assert_eq!(
            Range::Month.history_resolution(),
            Some(HistoryResolution::Minute)
        );
    }

    #[test]
    fn minimap_uses_wider_context_and_supports_paused_scrubbing() {
        assert_eq!(Range::Live.minimap_span_seconds(), 15 * 60);
        assert_eq!(Range::Minutes15.minimap_span_seconds(), 3 * 3600);
        assert_eq!(Range::Hour.minimap_span_seconds(), 24 * 3600);
        assert_eq!(Range::Day.minimap_span_seconds(), 7 * 86_400);
        assert_eq!(Range::Week.minimap_span_seconds(), 30 * 86_400);
        assert_eq!(Range::Month.minimap_span_seconds(), 30 * 86_400);

        let mut series = TelemetrySeries::default();
        // 10m ago inside 15m minimap history + 10s ago live.
        series.set_minimap_history(15 * 60, vec![frame(1_000_000, 12.0), frame(1_300_000, 44.0)]);
        series.push_live(frame(1_600_000, 18.0));

        let mini = series.minimap_frames(Range::Live);
        assert_eq!(mini.len(), 3);
        let scrubbed = series.frames_for_range_until(Range::Live, Some(1_300_000));
        assert_eq!(scrubbed.len(), 1);
        assert_eq!(scrubbed[0].cpu.usage_percent, 44.0);
    }

    #[test]
    fn manual_pin_formats_distinct_tooltip_and_compact_line() {
        let pin = EventPin {
            timestamp_ms: 1_700_000_000_000,
            kind: EventKind::ManualPin,
            subject: "Manual pin".to_string(),
            detail: "Started release build".to_string(),
        };
        let tip = plain_event_tooltip(&pin, true);
        assert!(tip.contains("Pinned note at"), "{tip}");
        assert!(tip.contains("Started release build"), "{tip}");
        let compact = compact_event_line(&pin);
        assert!(compact.contains("Pin:"), "{compact}");
        assert!(compact.contains("Started release build"), "{compact}");
    }
}
